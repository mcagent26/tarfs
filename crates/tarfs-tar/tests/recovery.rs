//! Index sidecar recovery, corruption rejection, and view head persistence.
#![allow(clippy::disallowed_methods)]

mod common;

use common::*;
use std::fs;
use tar::{ Archive, Builder, Header };
use tarfs_crypto::MasterKey;
use tarfs_tar::{
    ensure_metadata_size, list_layer_ids, load_layer_index, load_layer_index_with_recovery, open_index,
    rebuild_index_from_tar, seal_index, validate_metadata_size, EntryKind, LayerIndex, NewLayerItem, ViewHead,
};

fn sample(v: &TestVault) -> (LayerIndex, LayerIndex) {
    let l1 = v.write("L1", &[], vec![
        v.dir_item("d"),
        v.new_file("d/a.txt", &gen(1, 100_000)),
        v.new_file("d/empty", b""),
        NewLayerItem::Symlink { path: "ln".into(), target: "d/a.txt".into(), uid: 1, gid: 2, mtime_sec: 3 },
    ]);
    let l2 = v.write("L2", &["L1"], vec![v.whiteout("d/a.txt"), v.new_file("n", b"new")]);
    (l1, l2)
}

fn meta_range(v: &TestVault, layer: &str) -> (u64, u64) {
    let bytes = fs::read(v.tar_path(layer)).unwrap();
    let mut a = Archive::new(&bytes[..]);
    for e in a.entries().unwrap() {
        let e = e.unwrap();
        if e.path().unwrap().to_string_lossy() == ".tarfs_meta.enc" {
            return (e.raw_file_position(), e.size());
        }
    }
    panic!("no meta");
}

#[test]
fn missing_sidecar_is_recovered_with_entries_parents_and_whiteouts() {
    let v = TestVault::new();
    let (l1, l2) = sample(&v);
    for (id, want) in [("L1", &l1), ("L2", &l2)] {
        let sidecar = fs::read(v.idx_path(id)).unwrap();
        fs::remove_file(v.idx_path(id)).unwrap();
        assert!(load_layer_index(&v.dir, &v.mk, id).is_err());
        let got = load_layer_index_with_recovery(&v.dir, &v.mk, id).unwrap();
        assert_eq!(got.entries, want.entries);
        assert_eq!(got.parents, want.parents);
        assert_eq!(got.view_name, want.view_name);
        assert_eq!(got.created_at, want.created_at);
        assert_eq!(fs::read(v.idx_path(id)).unwrap(), sidecar, "sidecar restored byte-identically");
    }
    assert!(l2.entries.iter().any(|e| e.kind == EntryKind::Whiteout));
}

#[test]
fn corrupt_sidecar_falls_back_to_tar_and_is_rewritten() {
    let v = TestVault::new();
    let (l1, _) = sample(&v);
    let good = fs::read(v.idx_path("L1")).unwrap();
    for mutate in [
        |b: &mut Vec<u8>| { let n = b.len() / 2; b[n] ^= 1 },
        |b: &mut Vec<u8>| b.truncate(b.len() - 1),
        |b: &mut Vec<u8>| b.clear(),
        |b: &mut Vec<u8>| b.extend_from_slice(b"junk"),
    ] {
        let mut bad = good.clone();
        mutate(&mut bad);
        fs::write(v.idx_path("L1"), &bad).unwrap();
        assert!(load_layer_index(&v.dir, &v.mk, "L1").is_err());
        let got = load_layer_index_with_recovery(&v.dir, &v.mk, "L1").unwrap();
        assert_eq!(got.entries, l1.entries);
        assert_eq!(fs::read(v.idx_path("L1")).unwrap(), good);
    }
}

#[test]
fn wrong_key_fails_everywhere() {
    let v = TestVault::new();
    sample(&v);
    let other = MasterKey::generate();
    assert!(load_layer_index(&v.dir, &other, "L1").is_err());
    assert!(rebuild_index_from_tar(&v.dir, &other, "L1").is_err());
    assert!(load_layer_index_with_recovery(&v.dir, &other, "L1").is_err());
    // A failed recovery must not clobber the sidecar.
    assert!(load_layer_index(&v.dir, &v.mk, "L1").is_ok());
}

#[test]
fn truncated_archives_are_rejected_never_partial() {
    let v = TestVault::new();
    sample(&v);
    let full = fs::read(v.tar_path("L1")).unwrap();
    let (meta_pos, meta_len) = meta_range(&v, "L1");
    let cuts = [
        0,
        1,
        511,
        512,
        600,
        full.len() / 2,
        (meta_pos - 512) as usize,       // meta header gone
        meta_pos as usize,               // header only
        (meta_pos + meta_len / 2) as usize, // meta payload cut
        (meta_pos + meta_len - 1) as usize,
    ];
    for cut in cuts {
        fs::write(v.tar_path("L1"), &full[..cut]).unwrap();
        let _ = fs::remove_file(v.idx_path("L1"));
        assert!(rebuild_index_from_tar(&v.dir, &v.mk, "L1").is_err(), "cut at {cut}");
        assert!(!v.idx_path("L1").exists(), "no sidecar from broken archive (cut {cut})");
    }
}

#[test]
fn corrupt_embedded_metadata_and_blob_headers_are_rejected() {
    let v = TestVault::new();
    sample(&v);
    let full = fs::read(v.tar_path("L1")).unwrap();
    let (meta_pos, meta_len) = meta_range(&v, "L1");

    for off in [meta_pos, meta_pos + meta_len / 2, meta_pos + meta_len - 1] {
        let mut bad = full.clone();
        bad[off as usize] ^= 0x80;
        fs::write(v.tar_path("L1"), &bad).unwrap();
        fs::remove_file(v.idx_path("L1")).ok();
        assert!(rebuild_index_from_tar(&v.dir, &v.mk, "L1").is_err(), "flip at {off}");
        assert!(!v.idx_path("L1").exists());
    }
    // Corrupt the first blob's USTAR header checksum area.
    let mut bad = full.clone();
    bad[150] ^= 0xFF;
    fs::write(v.tar_path("L1"), &bad).unwrap();
    assert!(rebuild_index_from_tar(&v.dir, &v.mk, "L1").is_err());
    // Trailing junk entry after meta is rejected.
    let mut b = Builder::new(Vec::new());
    let mut h = Header::new_ustar();
    h.set_path("blobs/extra.enc").unwrap();
    h.set_size(0);
    h.set_cksum();
    b.append(&h, &b""[..]).unwrap();
    let extra = b.into_inner().unwrap();
    let mut with_extra = full[..full.len() - 1024].to_vec();
    with_extra.extend_from_slice(&extra);
    with_extra.extend_from_slice(&[0u8; 1024]);
    fs::write(v.tar_path("L1"), &with_extra).unwrap();
    assert!(rebuild_index_from_tar(&v.dir, &v.mk, "L1").is_err());
}

#[test]
fn index_bound_to_its_layer_id_cannot_be_substituted() {
    let v = TestVault::new();
    sample(&v);
    // L2's tar and sidecar presented as another layer id fail authentication (AAD + subkey).
    fs::copy(v.tar_path("L2"), v.tar_path("L9")).unwrap();
    fs::copy(v.idx_path("L2"), v.idx_path("L9")).unwrap();
    assert!(load_layer_index(&v.dir, &v.mk, "L9").is_err());
    assert!(rebuild_index_from_tar(&v.dir, &v.mk, "L9").is_err());
}

#[test]
fn index_with_offsets_that_do_not_match_the_archive_is_rejected() {
    let v = TestVault::new();
    let (l1, _) = sample(&v);
    let full = fs::read(v.tar_path("L1")).unwrap();
    let (meta_pos, _) = meta_range(&v, "L1");

    let forge = |mutate: &dyn Fn(&mut LayerIndex)| {
        let mut idx = l1.clone();
        mutate(&mut idx);
        let enc = seal_index(&v.mk, &idx).unwrap(); // structurally valid, but lies about the tar
        let mut b = Builder::new(Vec::new());
        let mut h = Header::new_ustar();
        h.set_path(".tarfs_meta.enc").unwrap();
        h.set_size(enc.len() as u64);
        h.set_cksum();
        b.append(&h, &enc[..]).unwrap();
        let mut out = full[..(meta_pos - 512) as usize].to_vec();
        out.extend_from_slice(&b.into_inner().unwrap());
        fs::write(v.tar_path("L1"), out).unwrap();
        fs::remove_file(v.idx_path("L1")).ok();
        rebuild_index_from_tar(&v.dir, &v.mk, "L1")
    };
    // Control: an unmodified index round-trips through the forging path.
    assert!(forge(&|_| {}).is_ok());
    assert!(forge(&|i| i.entries.iter_mut().find(|e| e.path == "d/a.txt").unwrap().tar_offset += 512).is_err());
    assert!(forge(&|i| i.entries.iter_mut().find(|e| e.path == "d/a.txt").unwrap().file_id = [7; 16]).is_err());
}

#[test]
fn malformed_indexes_are_refused_before_sealing() {
    let v = TestVault::new();
    let (l1, _) = sample(&v);
    let mut cases: Vec<LayerIndex> = Vec::new();
    for edit in [
        (|e: &mut tarfs_tar::LayerEntry| e.path = "../x".into()) as fn(&mut tarfs_tar::LayerEntry),
        |e| e.tar_length += 1,
        |e| e.tar_offset = 100,
        |e| e.tar_offset = u64::MAX - 511 - 511 + 1,
        |e| e.blake3_hex = "xyz".into(),
        |e| e.size = u64::MAX,
        |e| e.file_id = [0; 16],
    ] {
        let mut i = l1.clone();
        let f = i.entries.iter_mut().find(|e| e.kind == EntryKind::File && e.size > 0).unwrap();
        edit(f);
        cases.push(i);
    }
    let mut dup = l1.clone();
    dup.entries.push(dup.entries[1].clone());
    cases.push(dup);
    for c in cases {
        assert!(seal_index(&v.mk, &c).is_err());
    }

    // Invalid RFC 3339 timestamp must be rejected before sealing
    let mut bad_ts = l1.clone();
    bad_ts.created_at = "not-a-timestamp".into();
    assert!(seal_index(&v.mk, &bad_ts).is_err());
}

#[test]
fn seal_and_open_index_enforces_metadata_size_limit() {
    let v = TestVault::new();
    let idx = LayerIndex {
        layer_id: "L_huge".into(),
        parents: vec![],
        view_name: "main".into(),
        message: "huge index".into(),
        created_at: "2026-11-08T00:00:00Z".into(),
        entries: vec![],
    };

    // Valid index within limits seals and opens successfully
    let enc = seal_index(&v.mk, &idx).unwrap();
    assert!(enc.len() as u64 <= tarfs_tar::validate::MAX_METADATA_BYTES);
    let opened = open_index(&v.mk, "L_huge", &enc).unwrap();
    assert_eq!(opened.layer_id, "L_huge");

    // Exact boundary checks for metadata size validation helper without allocating 1 GiB
    assert!(ensure_metadata_size(tarfs_tar::validate::MAX_METADATA_BYTES, "L_huge").is_ok());
    let err = ensure_metadata_size(tarfs_tar::validate::MAX_METADATA_BYTES + 1, "L_huge").unwrap_err();
    assert!(err.to_string().contains("exceeds maximum metadata size"));

    // Also test generic metadata size validator boundary
    assert!(validate_metadata_size("View head", tarfs_tar::validate::MAX_METADATA_BYTES).is_ok());
    let err2 = validate_metadata_size("View head", tarfs_tar::validate::MAX_METADATA_BYTES + 1).unwrap_err();
    assert!(err2.to_string().contains("exceeds maximum metadata size"));

    // Verify load_layer_index rejects an on-disk sidecar exceeding MAX_METADATA_BYTES via sparse file
    fs::create_dir_all(v.layers_dir()).unwrap();
    let sparse_sidecar = v.dir.join("layers").join("L_oversized.idx.enc");
    let f = fs::File::create(&sparse_sidecar).unwrap();
    f.set_len(tarfs_tar::validate::MAX_METADATA_BYTES + 1).unwrap();
    drop(f);
    let load_err = load_layer_index(&v.dir, &v.mk, "L_oversized").unwrap_err();
    assert!(load_err.to_string().contains("exceeds maximum metadata size"));

    // Verify rebuild_index_from_tar rejects an archive claiming an oversized .tarfs_meta.enc
    let oversized_tar = v.dir.join("layers").join("L_tar_oversized.tar");
    let mut b = Builder::new(fs::File::create(&oversized_tar).unwrap());
    let mut header = Header::new_ustar();
    header.set_path(".tarfs_meta.enc").unwrap();
    header.set_size(tarfs_tar::validate::MAX_METADATA_BYTES + 1);
    header.set_cksum();
    // Tar entry with header only, no body
    b.append(&header, &b""[..]).unwrap();
    drop(b);
    let rebuild_err = rebuild_index_from_tar(&v.dir, &v.mk, "L_tar_oversized").unwrap_err();
    assert!(rebuild_err.to_string().contains("exceeds maximum metadata size"));

    // Invalid layer id or corrupt ciphertext rejected
    assert!(seal_index(&v.mk, &LayerIndex { layer_id: "../bad".into(), ..idx.clone() }).is_err());
    assert!(open_index(&v.mk, "L_huge", &vec![0u8; 100]).is_err());
}

#[test]
fn view_heads_are_atomic_authenticated_and_bound_to_their_name() {
    let v = TestVault::new();
    let head = |name: &str, layer: Option<&str>| ViewHead {
        view_name: name.into(),
        head_layer_id: layer.map(String::from),
        parent_heads: Vec::new(),
        generation: if layer.is_some() { 1 } else { 0 },
        updated_at: "2026-11-08T00:00:00Z".into(),
    };
    head("main", Some("L1")).save(&v.dir, &v.mk).unwrap();
    head("laptop", None).save(&v.dir, &v.mk).unwrap();
    head("main", Some("L2")).save(&v.dir, &v.mk).unwrap(); // atomic replace
    let heads = fs::read_dir(v.dir.join("heads")).unwrap().count();
    assert_eq!(heads, 2, "no temp files left behind");
    assert_eq!(ViewHead::load(&v.dir, "main", &v.mk).unwrap().head_layer_id.as_deref(), Some("L2"));
    assert_eq!(ViewHead::list_views(&v.dir, &v.mk).unwrap().len(), 2);

    assert!(head("../evil", None).save(&v.dir, &v.mk).is_err());
    assert!(head("ok", Some("../L1")).save(&v.dir, &v.mk).is_err());
    assert!(ViewHead::load(&v.dir, "../main", &v.mk).is_err());
    assert!(ViewHead::load(&v.dir, "main", &MasterKey::generate()).is_err());

    // A head copied under another view name fails authentication.
    let heads_dir = v.dir.join("heads");
    fs::copy(heads_dir.join("main.head.enc"), heads_dir.join("other.head.enc")).unwrap();
    assert!(ViewHead::load(&v.dir, "other", &v.mk).is_err());
    assert!(ViewHead::list_views(&v.dir, &v.mk).is_err(), "corrupt head is an error, not skipped");
    fs::remove_file(heads_dir.join("other.head.enc")).unwrap();

    // Stray staged temp files are ignored.
    fs::write(heads_dir.join(".main.head.enc.tmp.deadbeef"), b"partial").unwrap();
    assert_eq!(ViewHead::list_views(&v.dir, &v.mk).unwrap().len(), 2);
    fs::create_dir_all(v.layers_dir()).unwrap();
    fs::write(v.layers_dir().join(".L7.tar.tmp.deadbeef"), b"partial").unwrap();
    assert_eq!(list_layer_ids(&v.dir).unwrap().into_iter().collect::<Vec<_>>(), Vec::<String>::new());
}
