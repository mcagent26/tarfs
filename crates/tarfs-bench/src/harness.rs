//! High-resolution timing, latency percentiles, and resource sampling harness.

use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// High-resolution latency histogram tracking nanosecond-accurate percentiles.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatencyHistogram {
    pub count: usize,
    pub min_ns: u64,
    pub p50_ns: u64,
    pub p90_ns: u64,
    pub p99_ns: u64,
    pub p999_ns: u64,
    pub max_ns: u64,
    pub mean_ns: u64,
    pub total_ns: u64,
}

impl LatencyHistogram {
    /// Construct a latency histogram from a slice of nanosecond samples.
    pub fn from_samples(mut samples: Vec<u64>) -> Self {
        if samples.is_empty() {
            return Self::default();
        }

        samples.sort_unstable();
        let count = samples.len();
        let total_ns: u64 = samples.iter().sum();
        let mean_ns = total_ns / (count as u64);

        let min_ns = samples[0];
        let p50_ns = samples[count / 2];
        let p90_ns = samples[(count * 90) / 100];
        let p99_ns = samples[(count * 99) / 100];
        let p999_ns = samples[((count * 999) / 1000).min(count - 1)];
        let max_ns = samples[count - 1];

        Self {
            count,
            min_ns,
            p50_ns,
            p90_ns,
            p99_ns,
            p999_ns,
            max_ns,
            mean_ns,
            total_ns,
        }
    }

    /// Latency at median (p50) in microseconds.
    pub fn p50_us(&self) -> f64 {
        self.p50_ns as f64 / 1_000.0
    }

    /// Latency at 99th percentile (p99) in microseconds.
    pub fn p99_us(&self) -> f64 {
        self.p99_ns as f64 / 1_000.0
    }

    /// Average latency in microseconds.
    pub fn mean_us(&self) -> f64 {
        self.mean_ns as f64 / 1_000.0
    }

    /// Maximum latency in microseconds.
    pub fn max_us(&self) -> f64 {
        self.max_ns as f64 / 1_000.0
    }

    /// Calculate operations per second over a total elapsed time.
    pub fn ops_per_sec(&self, total_duration: Duration) -> f64 {
        let secs = total_duration.as_secs_f64();
        if secs > 0.0 {
            (self.count as f64) / secs
        } else {
            0.0
        }
    }
}

/// Nanosecond-resolution monotonic elapsed timer.
pub struct Timer {
    start: Instant,
}

impl Timer {
    pub fn start() -> Self {
        Self {
            start: Instant::now(),
        }
    }

    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    pub fn elapsed_ns(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }
}

/// Sampler for memory (RSS) and resource consumption.
pub struct RssSampler;

impl RssSampler {
    /// Sample the current resident set size (RSS) in bytes.
    pub fn current_rss_bytes() -> u64 {
        #[cfg(target_os = "macos")]
        {
            #[allow(deprecated)]
            unsafe {
                let mut task_info_data: libc::mach_task_basic_info = std::mem::zeroed();
                let mut count = (std::mem::size_of::<libc::mach_task_basic_info>()
                    / std::mem::size_of::<libc::natural_t>()) as libc::mach_msg_type_number_t;
                let ret = libc::task_info(
                    libc::mach_task_self(),
                    libc::MACH_TASK_BASIC_INFO,
                    &mut task_info_data as *mut _ as libc::task_info_t,
                    &mut count,
                );
                if ret == libc::KERN_SUCCESS {
                    return task_info_data.resident_size;
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
                let parts: Vec<&str> = statm.split_whitespace().collect();
                if parts.len() >= 2 {
                    if let Ok(pages) = parts[1].parse::<u64>() {
                        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                        let page_size = if page_size > 0 { page_size as u64 } else { 4096 };
                        return pages * page_size;
                    }
                }
            }
        }
        // Fallback to getrusage
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        let ret = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
        if ret == 0 {
            #[cfg(target_os = "macos")]
            {
                ru.ru_maxrss as u64
            }
            #[cfg(not(target_os = "macos"))]
            {
                (ru.ru_maxrss as u64) * 1024
            }
        } else {
            0
        }
    }

    /// Sample current RSS in megabytes (MiB).
    pub fn current_rss_mib() -> f64 {
        (Self::current_rss_bytes() as f64) / (1024.0 * 1024.0)
    }
}

/// Host machine environment information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineInfo {
    pub os: String,
    pub arch: String,
    pub cpu_count: usize,
}

impl Default for MachineInfo {
    fn default() -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            cpu_count: std::thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(1),
        }
    }
}
