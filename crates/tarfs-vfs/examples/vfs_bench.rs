//! VFS-layer benchmark: `tarfs-vfs` Multi-View Union VFS & Copy-on-Write vs. the native filesystem.
//!
//! Measures:
//! 1. Native vs. VFS sequential read.
//! 2. First-write Full-File Copy-on-Write (copying unmodified lower layer file to `upper/`).
//! 3. Subsequent write to already-staged file.
//! 4. 8-thread concurrent random-read streams (cold/warm cache).
//! 5. Throughput (MiB/s), latency percentiles (p50/p95/p99/max), CPU time, and peak RSS memory.

use std::fs::{ self, File };
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::{ Path, PathBuf };
use std::sync::Arc;
use std::time::{ Duration, Instant };
use tarfs_vfs::{ TarFsView, VaultManager };

struct Cfg {
    target: String,
    dir: PathBuf,
    files: usize,
    total: u64,
    threads: usize,
    ops: usize,
    read_len: usize,
}

fn parse() -> Cfg {
    let mut c = Cfg {
        target: "vfs".into(),
        dir: std::env::temp_dir().join("tarfs-vfs-bench"),
        files: 10_000,
        total: 2048 << 20,
        threads: 8,
        ops: 5000,
        read_len: 64 << 10,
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

fn sizes(n: usize, total: u64) -> Vec<u64> {
    let (lo, hi) = (100f64.ln(), ((256u64 << 20) as f64).ln());
    let mut r = Rng(0xC0FFEE);
    let raw: Vec<f64> = (0..n).map(|_| (lo + r.unit() * (hi - lo)).exp()).collect();
    let scale = total as f64 / raw.iter().sum::<f64>();
    raw.iter()
        .map(|s| ((s * scale) as u64).clamp(1, 256 << 20))
        .collect()
}

fn rel(i: usize) -> String {
    format!("d{:03}/f{:05}.bin", i % 100, i)
}

struct Usage {
    cpu: Duration,
    maxrss_mib: f64,
}

fn usage() -> Usage {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let tv = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000);
    #[cfg(target_os = "macos")]
    let rss = ru.ru_maxrss as f64 / (1 << 20) as f64;
    #[cfg(not(target_os = "macos"))]
    let rss = ru.ru_maxrss as f64 / 1024.0;
    Usage {
        cpu: tv(ru.ru_utime) + tv(ru.ru_stime),
        maxrss_mib: rss,
    }
}

fn mib_s(bytes: u64, d: Duration) -> f64 {
    bytes as f64 / (1 << 20) as f64 / d.as_secs_f64()
}

fn report(phase: &str, bytes: u64, wall: Duration, cpu0: &Usage, lat: Option<&mut Vec<u64>>) -> (f64, f64, f64, f64, f64, f64, f64, f64) {
    let u = usage();
    let speed = mib_s(bytes, wall);
    let wall_s = wall.as_secs_f64();
    let cpu_s = (u.cpu - cpu0.cpu).as_secs_f64();
    let rss = u.maxrss_mib;
    let mut p50 = 0.0;
    let mut p95 = 0.0;
    let mut p99 = 0.0;
    let mut max = 0.0;

    let mut line = format!(
        "{phase:<32} {:>9.1} MiB/s  wall {:>7.2}s  cpu {:>7.2}s  maxrss {:>7.0} MiB",
        speed, wall_s, cpu_s, rss
    );
    if let Some(l) = lat {
        l.sort_unstable();
        let q = |p: f64| l[((l.len() - 1) as f64 * p) as usize] as f64 / 1000.0;
        p50 = q(0.5);
        p95 = q(0.95);
        p99 = q(0.99);
        max = q(1.0);
        line += &format!(
            "  lat_us p50 {:.0} p95 {:.0} p99 {:.0} max {:.0}",
            p50, p95, p99, max
        );
    }
    println!("{line}");
    (speed, wall_s, cpu_s, rss, p50, p95, p99, max)
}

#[derive(Default, Clone)]
struct RunMetrics {
    write_mibs: f64,
    write_wall_s: f64,
    write_cpu_s: f64,
    seq_read_mibs: f64,
    seq_read_wall_s: f64,
    seq_read_cpu_s: f64,
    rand_read_mibs: f64,
    rand_read_wall_s: f64,
    rand_read_cpu_s: f64,
    rand_p50_us: f64,
    rand_p95_us: f64,
    rand_p99_us: f64,
    rand_max_us: f64,
    cow_mibs: f64,
    staged_mibs: f64,
    peak_rss_mib: f64,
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

fn run_native(cfg: &Cfg, sz: &[u64], total: u64) -> RunMetrics {
    let mut m = RunMetrics::default();
    let native_dir = cfg.dir.join("native");
    let _ = fs::remove_dir_all(&native_dir);
    fs::create_dir_all(&native_dir).unwrap();

    let (t, u0) = (Instant::now(), usage());
    write_native(&native_dir, sz).unwrap();
    let (s, w, c, rss, ..) = report("native write (direct-io, sync)", total, t.elapsed(), &u0, None);
    m.write_mibs = s;
    m.write_wall_s = w;
    m.write_cpu_s = c;
    m.peak_rss_mib = rss;

    let read_fn = |i: usize, off: u64, len: usize, buf: &mut Vec<u8>| {
        let p = native_dir.join(rel(i));
        let f = File::open(p).unwrap();
        let _ = tarfs_tar::set_direct_io(&f);
        buf.resize(len, 0);
        f.read_at(buf, off).unwrap()
    };

    // Sequential read
    let (t, u0) = (Instant::now(), usage());
    let mut read_bytes = 0u64;
    let mut buf = vec![0u8; 1 << 20];
    for (i, size) in sz.iter().enumerate() {
        let p = native_dir.join(rel(i));
        let f = File::open(p).unwrap();
        let _ = tarfs_tar::set_direct_io(&f);
        let mut off = 0u64;
        while off < *size {
            let n = f.read_at(&mut buf, off).unwrap();
            off += n as u64;
            read_bytes += n as u64;
        }
    }
    let (s, w, c, rss, ..) = report("native seq read (direct-io)", read_bytes, t.elapsed(), &u0, None);
    m.seq_read_mibs = s;
    m.seq_read_wall_s = w;
    m.seq_read_cpu_s = c;
    m.peak_rss_mib = m.peak_rss_mib.max(rss);

    // Random read
    let sz_ref = sz;
    let (t0, u0) = (Instant::now(), usage());
    let results: Vec<(u64, Vec<u64>)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..cfg.threads)
            .map(|tid| {
                s.spawn(move || {
                    let mut r = Rng(100 + tid as u64 * 7919);
                    let mut bytes = 0u64;
                    let mut lat = Vec::with_capacity(cfg.ops);
                    let mut buf = vec![0u8; cfg.read_len];
                    for _ in 0..cfg.ops {
                        let i = (r.next() % sz_ref.len() as u64) as usize;
                        let off = r.next() % sz_ref[i];
                        let t1 = Instant::now();
                        let n = read_fn(i, off, cfg.read_len, &mut buf);
                        lat.push(t1.elapsed().as_nanos() as u64);
                        bytes += n as u64;
                    }
                    (bytes, lat)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let bytes_rand = results.iter().map(|r| r.0).sum();
    let mut lat: Vec<u64> = results.into_iter().flat_map(|r| r.1).collect();
    let (s, w, c, rss, p50, p95, p99, mx) = report(
        "native rand read (direct-io)",
        bytes_rand,
        t0.elapsed(),
        &u0,
        Some(&mut lat),
    );
    m.rand_read_mibs = s;
    m.rand_read_wall_s = w;
    m.rand_read_cpu_s = c;
    m.rand_p50_us = p50;
    m.rand_p95_us = p95;
    m.rand_p99_us = p99;
    m.rand_max_us = mx;
    m.peak_rss_mib = m.peak_rss_mib.max(rss);

    // Sample write (100 files)
    let sample_files = 100.min(cfg.files);
    let sample_bytes: u64 = (0..sample_files).map(|i| sz[i]).sum();
    let (t, u0) = (Instant::now(), usage());
    for i in 0..sample_files {
        let p = native_dir.join(rel(i));
        let f = fs::OpenOptions::new().write(true).open(p).unwrap();
        let _ = tarfs_tar::set_direct_io(&f);
        f.write_all_at(b"X", 0).unwrap();
    }
    let (s, ..) = report("native sample write (100 files)", sample_bytes, t.elapsed(), &u0, None);
    m.cow_mibs = s;
    m
}

fn run_vfs(cfg: &Cfg, sz: &[u64], total: u64) -> RunMetrics {
    let mut m = RunMetrics::default();
    let vault_dir = cfg.dir.join("vault");
    let cache_dir = cfg.dir.join("cache");
    let _ = fs::remove_dir_all(&vault_dir);
    let _ = fs::remove_dir_all(&cache_dir);
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "bench-passphrase", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    // Stage files into VFS (upper CoW generation)
    let (t, u0) = (Instant::now(), usage());
    for (i, size) in sz.iter().enumerate() {
        let mut r = Rng(i as u64 + 1);
        let mut buf = vec![0u8; *size as usize];
        for b in buf.chunks_mut(8) {
            let v = r.next().to_le_bytes();
            b.copy_from_slice(&v[..b.len()]);
        }
        view.write_full_file(&rel(i), &buf).unwrap();
    }
    let (s, w, c, rss, ..) = report("vfs write (upper direct-io)", total, t.elapsed(), &u0, None);
    m.write_mibs = s;
    m.write_wall_s = w;
    m.write_cpu_s = c;
    m.peak_rss_mib = rss;

    // Snapshot into immutable layer 1
    let (t, u0) = (Instant::now(), usage());
    let _snap = view.snapshot("Benchmark layer 1", false).unwrap();
    let (_, _, _, rss, ..) = report("vfs snapshot layer 1", total, t.elapsed(), &u0, None);
    m.peak_rss_mib = m.peak_rss_mib.max(rss);

    // Sequential read through VFS view (via open_file_with_flags)
    let (t, u0) = (Instant::now(), usage());
    let mut read_bytes = 0u64;
    let mut buf = vec![0u8; 1 << 20];
    for (i, size) in sz.iter().enumerate() {
        let handle = view.open_file_with_flags(&rel(i), libc::O_RDONLY).unwrap();
        let mut off = 0u64;
        while off < *size {
            let chunk = 1 << 20;
            let to_read = chunk.min((*size - off) as usize);
            let n = handle.read(&view, off, &mut buf[..to_read]).unwrap();
            off += n as u64;
            read_bytes += n as u64;
        }
    }
    let (s, w, c, rss, ..) = report("vfs seq read (direct-io)", read_bytes, t.elapsed(), &u0, None);
    m.seq_read_mibs = s;
    m.seq_read_wall_s = w;
    m.seq_read_cpu_s = c;
    m.peak_rss_mib = m.peak_rss_mib.max(rss);

    // Random read through VFS view (multi-threaded)
    let (t0, u0) = (Instant::now(), usage());
    let view_arc: Arc<TarFsView> = view.clone();
    let sz_ref = sz;
    let results: Vec<(u64, Vec<u64>)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..cfg.threads)
            .map(|tid| {
                let v = view_arc.clone();
                s.spawn(move || {
                    let mut r = Rng(200 + tid as u64 * 7919);
                    let mut bytes = 0u64;
                    let mut lat = Vec::with_capacity(cfg.ops);
                    for _ in 0..cfg.ops {
                        let i = (r.next() % sz_ref.len() as u64) as usize;
                        let off = r.next() % sz_ref[i];
                        let t1 = Instant::now();
                        let data = v.read(&rel(i), off, cfg.read_len).unwrap();
                        lat.push(t1.elapsed().as_nanos() as u64);
                        bytes += data.len() as u64;
                    }
                    (bytes, lat)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let bytes_rand = results.iter().map(|r| r.0).sum();
    let mut lat: Vec<u64> = results.into_iter().flat_map(|r| r.1).collect();
    let (s, w, c, rss, p50, p95, p99, mx) = report(
        "vfs rand read (direct-io)",
        bytes_rand,
        t0.elapsed(),
        &u0,
        Some(&mut lat),
    );
    m.rand_read_mibs = s;
    m.rand_read_wall_s = w;
    m.rand_read_cpu_s = c;
    m.rand_p50_us = p50;
    m.rand_p95_us = p95;
    m.rand_p99_us = p99;
    m.rand_max_us = mx;
    m.peak_rss_mib = m.peak_rss_mib.max(rss);

    // Measure first-write Copy-on-Write (CoW copy-up) vs. writes to already-staged file
    let sample_files = 100.min(cfg.files);
    let cow_bytes: u64 = (0..sample_files).map(|i| sz[i]).sum();

    // First-write CoW: writing 1 byte triggers full-file copy-up to upper/
    let (t, u0) = (Instant::now(), usage());
    for i in 0..sample_files {
        view.write(&rel(i), 0, b"X").unwrap();
    }
    let (s, ..) = report("vfs first-write CoW (100 files)", cow_bytes, t.elapsed(), &u0, None);
    m.cow_mibs = s;

    // Subsequent write to already-staged file
    let (t, u0) = (Instant::now(), usage());
    for i in 0..sample_files {
        view.write(&rel(i), 0, b"Y").unwrap();
    }
    let (s, ..) = report("vfs staged write (100 files)", sample_files as u64, t.elapsed(), &u0, None);
    m.staged_mibs = s;
    m
}

fn main() {
    let cfg = parse();
    let sz = sizes(cfg.files, cfg.total);
    let total: u64 = sz.iter().sum();
    let (mn, mx) = (sz.iter().min().unwrap(), sz.iter().max().unwrap());
    let mut sorted = sz.clone();
    sorted.sort_unstable();
    println!(
        "target={} files={} total={:.1} MiB min/med/max={}/{}/{} B threads={} ops/thread={} read={} KiB",
        cfg.target,
        sz.len(),
        total as f64 / (1 << 20) as f64,
        mn,
        sorted[sorted.len() / 2],
        mx,
        cfg.threads,
        cfg.ops,
        cfg.read_len >> 10
    );

    fs::create_dir_all(&cfg.dir).unwrap();

    match cfg.target.as_str() {
        "native" => {
            run_native(&cfg, &sz, total);
        }
        "vfs" => {
            run_vfs(&cfg, &sz, total);
        }
        "both" => {
            println!("\n=== Running Native Baseline (Direct-I/O) ===");
            let nm = run_native(&cfg, &sz, total);
            println!("\n=== Running TarFS VFS (Direct-I/O Data, Cached Meta) ===");
            let vm = run_vfs(&cfg, &sz, total);

            println!("\n### Paired Benchmark Comparison (Direct-I/O Data, Cached Metadata)");
            println!("| Phase | Native (Direct-I/O) | TarFS VFS (Direct-I/O Data, Cached Meta) |");
            println!("| :--- | :--- | :--- |");
            println!(
                "| Sequential Write (sync) | {:.1} MiB/s ({:.2}s wall, {:.2}s cpu) | {:.1} MiB/s ({:.2}s wall, {:.2}s cpu, WAL sync) |",
                nm.write_mibs, nm.write_wall_s, nm.write_cpu_s,
                vm.write_mibs, vm.write_wall_s, vm.write_cpu_s
            );
            println!(
                "| Sequential Read | {:.1} MiB/s ({:.2}s wall, {:.2}s cpu) | {:.1} MiB/s ({:.2}s wall, {:.2}s cpu) |",
                nm.seq_read_mibs, nm.seq_read_wall_s, nm.seq_read_cpu_s,
                vm.seq_read_mibs, vm.seq_read_wall_s, vm.seq_read_cpu_s
            );
            println!(
                "| Random Read ({} th) | {:.1} MiB/s (p50/p95/p99/max {:.0}/{:.0}/{:.0}/{:.0} µs) | {:.1} MiB/s (p50/p95/p99/max {:.0}/{:.0}/{:.0}/{:.0} µs) |",
                cfg.threads,
                nm.rand_read_mibs, nm.rand_p50_us, nm.rand_p95_us, nm.rand_p99_us, nm.rand_max_us,
                vm.rand_read_mibs, vm.rand_p50_us, vm.rand_p95_us, vm.rand_p99_us, vm.rand_max_us
            );
            println!(
                "| Sample 1st-Write CoW (100 files) | {:.1} MiB/s | {:.1} MiB/s (full-file copy-up to upper/) |",
                nm.cow_mibs, vm.cow_mibs
            );
            println!(
                "| Subsequent Staged Write (100 files) | n/a (in-place) | in-place upper mutation |"
            );
            println!(
                "| Peak RSS Memory | {:.0} MiB | {:.0} MiB |",
                nm.peak_rss_mib, vm.peak_rss_mib
            );
        }
        other => panic!("unknown target {other}"),
    }
}
