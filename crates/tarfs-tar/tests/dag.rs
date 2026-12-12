//! DAG ordering, LCA, cycle/missing-parent rejection, tree flattening and the composite index.
#![allow(clippy::disallowed_methods)]

mod common;

use common::*;
use std::collections::HashMap;
use std::fs;
use tarfs_tar::{
    seal_index, CompositeIndexDb, EntryKind, LayerDag, LayerIndex,
};

fn empty_layer(id: &str, parents: &[&str]) -> LayerIndex {
    LayerIndex {
        layer_id: id.into(),
        parents: parents.iter().map(|p| p.to_string()).collect(),
        view_name: "main".into(),
        message: String::new(),
        created_at: "2026-11-08T00:00:00Z".into(),
        entries: vec![],
    }
}

fn dag_of(layers: Vec<LayerIndex>) -> LayerDag {
    LayerDag { layers: layers.into_iter().map(|l| (l.layer_id.clone(), l)).collect() }
}

fn pos(order: &[String], id: &str) -> usize {
    order.iter().position(|x| x == id).unwrap_or_else(|| panic!("{id} missing from {order:?}"))
}

#[test]
fn linear_branch_and_merge_topological_order_is_deterministic() {
    let dag = dag_of(vec![
        empty_layer("L1", &[]),
        empty_layer("L2", &["L1"]),
        empty_layer("A", &["L2"]),
        empty_layer("B", &["L2"]),
        empty_layer("M", &["A", "B"]),
        empty_layer("N", &["B", "A"]),
    ]);
    assert_eq!(dag.topological_order("L2").unwrap(), ["L1", "L2"]);
    let m = dag.topological_order("M").unwrap();
    assert_eq!(m, ["L1", "L2", "A", "B", "M"], "first parent's history first, head last");
    let n = dag.topological_order("N").unwrap();
    assert_eq!(n, ["L1", "L2", "B", "A", "N"], "order follows recorded parent order");
    for id in ["L2", "A", "B"] {
        assert!(pos(&m, id) < pos(&m, "M"));
    }
    assert_eq!(dag.topological_order("M").unwrap(), m, "repeatable");
    assert!(dag.topological_order("nope").is_err());
}

#[test]
fn lca_handles_linear_branch_merge_ties_and_unrelated_histories() {
    let dag = dag_of(vec![
        empty_layer("L0", &[]),
        empty_layer("L1", &["L0"]),
        empty_layer("A", &["L1"]),
        empty_layer("B", &["L1"]),
        empty_layer("A2", &["A"]),
        empty_layer("M", &["A", "B"]),
        empty_layer("C", &["A2"]),
        // criss-cross: two merges of the same pair
        empty_layer("X", &["A", "B"]),
        empty_layer("Y", &["B", "A"]),
        empty_layer("Z", &[]),
    ]);
    let lca = |a: &str, b: &str| dag.find_lca(Some(a), Some(b));
    assert_eq!(lca("A", "A").as_deref(), Some("A"));
    assert_eq!(lca("A2", "A").as_deref(), Some("A"), "ancestor is its own LCA");
    assert_eq!(lca("A2", "B").as_deref(), Some("L1"));
    assert_eq!(lca("B", "A2").as_deref(), Some("L1"), "symmetric");
    assert_eq!(lca("M", "C").as_deref(), Some("A"), "merge ancestry: A is closest common ancestor");
    assert_eq!(lca("X", "Y").as_deref(), Some("A"), "tie between A and B -> smallest id");
    assert_eq!(lca("Y", "X").as_deref(), Some("A"));
    assert_eq!(lca("A", "Z"), None, "unrelated histories");
    assert_eq!(dag.find_lca(None, Some("A")), None);
    assert_eq!(dag.find_lca(Some("ghost"), Some("A")), None);
}

#[test]
fn missing_parents_and_cycles_are_rejected() {
    let v = TestVault::new();
    v.write("L1", &[], vec![v.new_file("a", b"a")]);
    v.write("Orphan", &["ghost"], vec![]);
    let err = LayerDag::load_reachable(&v.dir, &v.mk, &["Orphan".into()]).unwrap_err();
    assert!(format!("{err:#}").contains("ghost"), "{err:#}");
    assert!(LayerDag::load_reachable(&v.dir, &v.mk, &["absent".into()]).is_err());
    assert!(LayerDag::load_reachable(&v.dir, &v.mk, &["L1".into()]).is_ok());

    // Cycles cannot be produced by the writer (parents must pre-exist); forge sidecars directly.
    fs::create_dir_all(v.layers_dir()).unwrap();
    for (id, parents) in [("C1", vec!["C2"]), ("C2", vec!["C1"]), ("D1", vec!["D2"]), ("D2", vec!["D3"]), ("D3", vec!["D1"])] {
        let enc = seal_index(&v.mk, &empty_layer(id, &parents)).unwrap();
        fs::write(v.idx_path(id), enc).unwrap();
    }
    for root in ["C1", "C2", "D1"] {
        let err = LayerDag::load_reachable(&v.dir, &v.mk, &[root.into()]).unwrap_err();
        assert!(format!("{err:#}").contains("cycle"), "{root}: {err:#}");
    }
    // A diamond (shared ancestor) is not a cycle.
    let diamond = dag_of(vec![
        empty_layer("R", &[]), empty_layer("P", &["R"]), empty_layer("Q", &["R"]), empty_layer("S", &["P", "Q"]),
    ]);
    assert_eq!(diamond.topological_order("S").unwrap().len(), 4);
    // Missing parent inside an in-memory DAG.
    assert!(dag_of(vec![empty_layer("S", &["nope"])]).topological_order("S").is_err());
}

#[test]
fn very_long_history_does_not_overflow_the_stack() {
    let n: usize = 20_000;
    let layers: Vec<_> = (0..n)
        .map(|i| {
            let parent = format!("L{}", i.saturating_sub(1));
            if i == 0 { empty_layer("L0", &[]) } else { empty_layer(&format!("L{i}"), &[parent.as_str()]) }
        })
        .collect();
    let dag = dag_of(layers);
    let order = dag.topological_order(&format!("L{}", n - 1)).unwrap();
    assert_eq!(order.len(), n);
    assert_eq!(order[0], "L0");
    assert_eq!(dag.find_lca(Some("L19999"), Some("L5")).as_deref(), Some("L5"));
}

#[test]
fn flattening_applies_overwrite_whiteout_and_merge_precedence() {
    let v = TestVault::new();
    v.write("L1", &[], vec![
        v.dir_item("d"),
        v.new_file("d/a", b"a1"),
        v.new_file("d/sub/b", b"b1"),
        v.new_file("keep", b"k1"),
        v.new_file("x", b"x1"),
    ]);
    // Overwrite, delete a whole subtree, and replace a deleted path within one layer.
    v.write("L2", &["L1"], vec![
        v.new_file("d/a", b"a2"),
        v.whiteout("d/sub"),
        v.whiteout("x"),
        v.new_file("x", b"x2"),
        v.whiteout("keep"),
    ]);
    // Re-create a previously deleted path in a later layer.
    v.write("L3", &["L2"], vec![v.new_file("keep", b"k3")]);
    // Diverging branch + merge.
    v.write("B", &["L1"], vec![v.new_file("d/a", b"a-branch"), v.new_file("only_b", b"ob")]);
    v.write("M", &["L3", "B"], vec![v.new_file("d/a", b"a-merged")]);

    let heads: Vec<String> = ["L3", "M"].map(String::from).to_vec();
    let dag = LayerDag::load_reachable(&v.dir, &v.mk, &heads).unwrap();
    let r = v.reader();
    let read = |t: &HashMap<String, _>, p: &str| r.read_full_file(&t[p]).unwrap();

    let t3 = dag.materialize_tree(Some("L3")).unwrap();
    assert_eq!(read(&t3, "d/a"), b"a2");
    assert_eq!(read(&t3, "x"), b"x2");
    assert_eq!(read(&t3, "keep"), b"k3");
    assert!(!t3.contains_key("d/sub/b"), "whiteout removes subtree");
    assert!(t3.contains_key("d") && t3.contains_key("d/a"));

    let t2 = dag.materialize_tree(Some("L2")).unwrap();
    assert!(!t2.contains_key("keep"));

    let tm = dag.materialize_tree(Some("M")).unwrap();
    assert_eq!(read(&tm, "d/a"), b"a-merged", "merge layer's own entry wins");
    assert_eq!(read(&tm, "only_b"), b"ob");
    assert_eq!(read(&tm, "keep"), b"k3");
    assert!(!tm.contains_key("d/sub/b"));
    assert!(dag.materialize_tree(None).unwrap().is_empty());
    assert!(dag.materialize_tree(Some("ghost")).is_err());
    assert!(tm.values().all(|e| e.kind != EntryKind::Whiteout));
}

#[test]
fn composite_index_resolves_paths_and_replaces_contents() {
    let v = TestVault::new();
    v.write("L1", &[], vec![
        v.dir_item("d"), v.new_file("d/b.txt", b"b"), v.new_file("d/a.txt", b"a"), v.new_file("top", b"t"),
    ]);
    v.write("L2", &["L1"], vec![v.whiteout("d/a.txt"), v.new_file("d/c.txt", b"c")]);
    let dag = LayerDag::load_reachable(&v.dir, &v.mk, &["L2".into()]).unwrap();

    let mut db = CompositeIndexDb::open(&v.tmp.path().join("idx/composite.db")).unwrap();
    assert_eq!(db.built_for_head().unwrap(), None);
    db.rebuild_from_dag(&dag, Some("L2")).unwrap();
    assert_eq!(db.built_for_head().unwrap().as_deref(), Some("L2"));

    fn names(db: &CompositeIndexDb, dir: &str) -> Vec<String> {
        db.list_children(dir).unwrap().into_iter().map(|e| e.path).collect()
    }
    assert_eq!(names(&db, "d"), ["d/b.txt", "d/c.txt"], "sorted, whiteout applied");
    assert_eq!(names(&db, "/d/"), ["d/b.txt", "d/c.txt"], "path normalization");
    assert_eq!(names(&db, ""), ["d", "top"]);
    assert!(db.get_entry("d/a.txt").unwrap().is_none());
    assert!(db.get_entry("/top").unwrap().is_some());
    assert!(db.get_entry("").unwrap().is_none());
    assert!(db.get_entry("d/b.txt'; DROP TABLE composite_entries;--").unwrap().is_none());
    assert_eq!(db.all_entries().unwrap().len(), 4);

    // Rebuilding for an older head replaces everything.
    let dag1 = LayerDag::load_reachable(&v.dir, &v.mk, &["L1".into()]).unwrap();
    db.rebuild_from_dag(&dag1, Some("L1")).unwrap();
    assert_eq!(names(&db, "d"), ["d/a.txt", "d/b.txt"]);
    db.rebuild_from_dag(&dag1, None).unwrap();
    assert_eq!(db.all_entries().unwrap().len(), 0);
    assert_eq!(db.built_for_head().unwrap(), None);

    // Persisted across reopen; mismatched/invalid keys rejected without touching contents.
    db.rebuild_from_dag(&dag, Some("L2")).unwrap();
    drop(db);
    let mut db = CompositeIndexDb::open(&v.tmp.path().join("idx/composite.db")).unwrap();
    assert_eq!(db.all_entries().unwrap().len(), 4);
    let mut bad = dag.materialize_tree(Some("L2")).unwrap();
    let e = bad.remove("top").unwrap();
    bad.insert("../escape".into(), e.clone());
    assert!(db.rebuild_from_tree(&bad).is_err());
    bad.remove("../escape");
    bad.insert("other".into(), e);
    assert!(db.rebuild_from_tree(&bad).is_err());
    assert_eq!(db.all_entries().unwrap().len(), 4);
}

#[test]
fn lca_shortcut_graph_selects_true_lowest_common_ancestor() {
    // Construct the DAG shortcut graph:
    // L0 is an ancestor of L_low (L0 -> L1 -> L2 -> L3 -> L_low).
    // Both A and B have shortcut edges directly from L0:
    // A has parents [L0, L_low].
    // B has parents [L0, E4], where E4 descends from L_low (L_low -> E1 -> E2 -> E3 -> E4).
    // Both L0 and L_low are common ancestors of A and B.
    // L_low is a descendant of L0, so L_low is strictly lower in the DAG than L0.
    // However, L0's distance sum is (1 + 1 = 2), while L_low's distance sum is (1 + 5 = 6).
    // The LCA algorithm MUST select L_low (the true LCA), NOT the redundant ancestor L0.
    let dag = dag_of(vec![
        empty_layer("L0", &[]),
        empty_layer("L1", &["L0"]),
        empty_layer("L2", &["L1"]),
        empty_layer("L3", &["L2"]),
        empty_layer("L_low", &["L3"]),
        empty_layer("E1", &["L_low"]),
        empty_layer("E2", &["E1"]),
        empty_layer("E3", &["E2"]),
        empty_layer("E4", &["E3"]),
        empty_layer("A", &["L0", "L_low"]),
        empty_layer("B", &["L0", "E4"]),
    ]);

    let lca = dag.find_lca(Some("A"), Some("B"));
    assert_eq!(
        lca.as_deref(),
        Some("L_low"),
        "find_lca must pick L_low (the true lowest common ancestor), not L0 (which is an ancestor of L_low)"
    );
}

#[test]
fn dag_reachable_recovers_missing_and_corrupt_sidecars() {
    let v = TestVault::new();
    v.write("L1", &[], vec![v.new_file("f1", b"content 1")]);
    v.write("L2", &["L1"], vec![v.new_file("f2", b"content 2")]);
    v.write("L3", &["L2"], vec![v.new_file("f3", b"content 3")]);

    // Delete L1 sidecar
    fs::remove_file(v.idx_path("L1")).unwrap();
    assert!(!v.idx_path("L1").exists());

    // Corrupt L2 sidecar
    fs::write(v.idx_path("L2"), b"garbled corrupted sidecar bytes").unwrap();

    // Loading reachable DAG from L3 must succeed by recovering L1 and L2 from their .tar files
    let dag = LayerDag::load_reachable(&v.dir, &v.mk, &["L3".into()]).unwrap();
    assert_eq!(dag.topological_order("L3").unwrap(), ["L1", "L2", "L3"]);

    // Both sidecars must now be restored
    assert!(v.idx_path("L1").exists());
    let l2_recovered = fs::read(v.idx_path("L2")).unwrap();
    assert_ne!(l2_recovered, b"garbled corrupted sidecar bytes");

    let tree = dag.materialize_tree(Some("L3")).unwrap();
    assert_eq!(tree.len(), 3);
    assert!(tree.contains_key("f1"));
    assert!(tree.contains_key("f2"));
    assert!(tree.contains_key("f3"));
}
