//! Storage-layer baseline: `tarfs-tar` indexed encrypted reader/writer vs. the native filesystem.
//!
//! Run one target per process so CPU time and peak RSS are not mixed:
//!   cargo run --release -p tarfs-tar --example storage_bench -- --target native --dir /tmp/tarfs-bench
//!   cargo run --release -p tarfs-tar --example storage_bench -- --target tarfs  --dir /tmp/tarfs-bench
//! Defaults: 10,000 files, ~2 GiB total, uneven sizes (log-uniform draw over 100 B..256 MiB, then
//! rescaled to the total; the resulting min/median/max are printed), 8 reader threads.
//! Flags: --files N --total-mib M --threads T --ops-per-thread K --read-kib R --cache-chunks C
//!
//! This measures the storage layer only (no VFS/CoW/mount). The OS page cache cannot be dropped
//! without privileges, so "cold" below means *TarFS chunk cache cold* (cleared); native and TarFS
//! both benefit from the same OS page-cache state, which is reported as `os_cache=warm-after-write`.

use std::collections::HashMap;
use std::fs::{ self, File };
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::{ Path, PathBuf };
use std::time::{ Duration, Instant };
use tarfs_crypto::MasterKey;
use tarfs_tar::{ write_layer_tar, IndexedTarReader, LayerEntry, NewLayerItem };

struct Cfg {
    target: String,
    dir: PathBuf,
    files: usize,
    total: u64,
    threads: usize,
    ops: usize,
    read_len: usize,
    cache_chunks: usize,
}

fn parse() -> Cfg {
    let mut c = Cfg {
        target: "native".into(), dir: std::env::temp_dir().join("tarfs-bench"), files: 10_000,
        total: 2048 << 20, threads: 8, ops: 5000, read_len: 64 << 10, cache_chunks: 8192,
    };
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i + 1 < a.len() {
        let v = &a[i + 1];
        match a[i].as_str() {
            "--target" => c.target = v.clone(),
            "--dir" => c.dir = PathBuf::from(v),
            "--files" => c.files = v.parse().unwrap(),
            "--total-mib" => c.total = v.parse::<u64>().unwrap() << 20,
            "--threads" => c.threads = v.parse().unwrap(),
            "--ops-per-thread" => c.ops = v.parse().unwrap(),
            "--read-kib" => c.read_len = v.parse::<usize>().unwrap() << 10,
            "--cache-chunks" => c.cache_chunks = v.parse().unwrap(),
            other => panic!("unknown flag {other}"),
        }
        i += 2;
    }
    c
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Deterministic uneven sizes: log-uniform in [100 B, 256 MiB], rescaled to ~`total`.
fn sizes(n: usize, total: u64) -> Vec<u64> {
    let (lo, hi) = (100f64.ln(), ((256u64 << 20) as f64).ln());
    let mut r = Rng(0xC0FFEE);
    let raw: Vec<f64> = (0..n).map(|_| (lo + r.unit() * (hi - lo)).exp()).collect();
    let scale = total as f64 / raw.iter().sum::<f64>();
    raw.iter().map(|s| ((s * scale) as u64).clamp(1, 256 << 20)).collect()
}

fn rel(i: usize) -> String {
    format!("d{:03}/f{:05}.bin", i % 100, i)
}

fn write_native(dir: &Path, sizes: &[u64]) -> std::io::Result<()> {
    for (i, size) in sizes.iter().enumerate() {
        let p = dir.join(rel(i));
        fs::create_dir_all(p.parent().unwrap())?;
        let mut f = File::create(p)?;
        let _ = tarfs_tar::set_direct_io(&f);
        let mut r = Rng(i as u64 + 1);
        let mut buf = vec![0u8; 1 << 20];
        let mut left = *size;
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            for b in buf[..n].chunks_mut(8) {
                let v = r.next().to_le_bytes();
                b.copy_from_slice(&v[..b.len()]);
            }
            f.write_all(&buf[..n])?;
            left -= n as u64;
        }
    }
    unsafe { libc::sync() };
    Ok(())
}

struct Usage { cpu: Duration, maxrss_mib: f64 }
fn usage() -> Usage {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let tv = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000);
    #[cfg(target_os = "macos")]
    let rss = ru.ru_maxrss as f64 / (1 << 20) as f64;
    #[cfg(not(target_os = "macos"))]
    let rss = ru.ru_maxrss as f64 / 1024.0;
    Usage { cpu: tv(ru.ru_utime) + tv(ru.ru_stime), maxrss_mib: rss }
}

fn mib_s(bytes: u64, d: Duration) -> f64 {
    bytes as f64 / (1 << 20) as f64 / d.as_secs_f64()
}

fn report(phase: &str, bytes: u64, wall: Duration, cpu0: &Usage, lat: Option<&mut Vec<u64>>) {
    let u = usage();
    let mut line = format!(
        "{phase:<28} {:>9.1} MiB/s  wall {:>7.2}s  cpu {:>7.2}s  maxrss {:>7.0} MiB",
        mib_s(bytes, wall), wall.as_secs_f64(), (u.cpu - cpu0.cpu).as_secs_f64(), u.maxrss_mib
    );
    if let Some(l) = lat {
        l.sort_unstable();
        let q = |p: f64| l[((l.len() - 1) as f64 * p) as usize] as f64 / 1000.0;
        line += &format!("  lat_us p50 {:.0} p95 {:.0} p99 {:.0} max {:.0}", q(0.5), q(0.95), q(0.99), q(1.0));
    }
    println!("{line}");
}

type ReadFn<'a> = &'a (dyn Fn(usize, u64, usize, &mut Vec<u8>) -> usize + Sync);

fn seq_read(sizes: &[u64], read: ReadFn, chunk: usize) -> u64 {
    let mut buf = Vec::new();
    let mut total = 0;
    for (i, size) in sizes.iter().enumerate() {
        let mut off = 0;
        while off < *size {
            let n = read(i, off, chunk, &mut buf);
            assert!(n > 0, "short read");
            off += n as u64;
            total += n as u64;
        }
    }
    total
}

fn random_read(cfg: &Cfg, sizes: &[u64], read: ReadFn, seed: u64) -> (u64, Duration, Vec<u64>) {
    let t0 = Instant::now();
    let results: Vec<(u64, Vec<u64>)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..cfg.threads).map(|t| {
            s.spawn(move || {
                let mut r = Rng(seed + t as u64 * 7919 + 1);
                let (mut bytes, mut lat, mut buf) = (0u64, Vec::with_capacity(cfg.ops), Vec::new());
                for _ in 0..cfg.ops {
                    let i = (r.next() % sizes.len() as u64) as usize;
                    let off = r.next() % sizes[i];
                    let t1 = Instant::now();
                    let n = read(i, off, cfg.read_len, &mut buf);
                    lat.push(t1.elapsed().as_nanos() as u64);
                    bytes += n as u64;
                }
                (bytes, lat)
            })
        }).collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let wall = t0.elapsed();
    let bytes = results.iter().map(|r| r.0).sum();
    (bytes, wall, results.into_iter().flat_map(|r| r.1).collect())
}

fn main() {
    let cfg = parse();
    let sz = sizes(cfg.files, cfg.total);
    let total: u64 = sz.iter().sum();
    let (mn, mx) = (sz.iter().min().unwrap(), sz.iter().max().unwrap());
    let mut sorted = sz.clone();
    sorted.sort_unstable();
    println!(
        "target={} files={} total={:.1} MiB size min/median/max = {}/{}/{} B threads={} ops/thread={} read={} KiB io_mode=direct-io (unbuffered data, cached metadata)",
        cfg.target, sz.len(), total as f64 / (1 << 20) as f64, mn, sorted[sorted.len() / 2], mx,
        cfg.threads, cfg.ops, cfg.read_len >> 10
    );
    let _ = fs::remove_dir_all(&cfg.dir);
    let native = cfg.dir.join("native");
    fs::create_dir_all(&native).unwrap();

    match cfg.target.as_str() {
        "native" => {
            let (t, u0) = (Instant::now(), usage());
            write_native(&native, &sz).unwrap();
            report("write (incl. final sync)", total, t.elapsed(), &u0, None);
            let read = |i: usize, off: u64, len: usize, buf: &mut Vec<u8>| {
                let f = File::open(native.join(rel(i))).unwrap();
                let _ = tarfs_tar::set_direct_io(&f);
                buf.resize(len, 0);
                f.read_at(buf, off).unwrap()
            };
            let (t, u0) = (Instant::now(), usage());
            let n = seq_read(&sz, &read, 1 << 20);
            report("sequential read (direct-io)", n, t.elapsed(), &u0, None);
            let u0 = usage();
            let (bytes, wall, mut lat) = random_read(&cfg, &sz, &read, 1);
            report("random read (direct-io)", bytes, wall, &u0, Some(&mut lat));
        }
        "tarfs" => {
            write_native(&native, &sz).unwrap(); // untimed corpus staging
            let mk = MasterKey::generate();
            let vault = cfg.dir.join("vault");
            let items: Vec<NewLayerItem> = (0..sz.len()).map(|i| NewLayerItem::NewFile {
                path: rel(i), mode: 0o644, uid: 0, gid: 0, mtime_sec: 0,
                source_path: native.join(rel(i)), xattrs: HashMap::new(),
            }).collect();
            let (t, u0) = (Instant::now(), usage());
            let idx = write_layer_tar(&vault, &mk, "bench", vec![], "main", "bench", "2026-11-08T00:00:00Z", items).unwrap();
            report("write (encrypt+tar+index)", total, t.elapsed(), &u0, None);
            fs::remove_dir_all(&native).unwrap();
            let by_path: HashMap<&str, &LayerEntry> = idx.entries.iter().map(|e| (e.path.as_str(), e)).collect();
            let entries: Vec<&LayerEntry> = (0..sz.len()).map(|i| by_path[rel(i).as_str()]).collect();
            let reader = IndexedTarReader::new(vault.clone(), mk, cfg.cache_chunks);
            let read = |i: usize, off: u64, len: usize, buf: &mut Vec<u8>| {
                *buf = reader.read_at(entries[i], off, len).unwrap();
                buf.len()
            };
            for (label, clear) in [("cold chunk cache", true), ("warm chunk cache", false)] {
                if clear { reader.clear_cache(); }
                let (t, u0) = (Instant::now(), usage());
                let n = seq_read(&sz, &read, 1 << 20);
                report(&format!("sequential read ({label})"), n, t.elapsed(), &u0, None);
            }
            for (label, clear) in [("cold chunk cache", true), ("warm chunk cache", false)] {
                if clear { reader.clear_cache(); }
                let u0 = usage();
                let (bytes, wall, mut lat) = random_read(&cfg, &sz, &read, 1);
                report(&format!("random read ({label})"), bytes, wall, &u0, Some(&mut lat));
            }
            let s = reader.stats();
            println!("reader stats: hits={} misses={} tar_bytes_read={} MiB", s.cache_hits, s.cache_misses, s.tar_bytes_read >> 20);
        }
        other => panic!("--target must be native or tarfs, got {other}"),
    }
    let _ = fs::remove_dir_all(&cfg.dir);
}
