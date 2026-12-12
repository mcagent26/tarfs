//! Shared refcounted on-demand buddy-coalescing `mmap` slab allocator and aggregate byte budget.

use tarfs_crypto::sync::MutexExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use thiserror::Error;

/// Default `mmap` arena size (1 MiB).
pub const DEFAULT_ARENA_BYTES: usize = 1024 * 1024;
/// Default minimum buddy block size for cloud transfers (256 KiB).
pub const DEFAULT_CLOUD_MIN_BLOCK_BYTES: usize = 256 * 1024;
/// Default minimum buddy block size for local mount operations (64 KiB).
pub const DEFAULT_LOCAL_MIN_BLOCK_BYTES: usize = 64 * 1024;

/// Error returned when acquiring a reservation or slab from `SlabPool`.
#[derive(Debug, Error)]
pub enum SlabError {
    #[error("Transfer cancelled while waiting for buffer budget: {0}")]
    Cancelled(String),

    #[error("Requested transfer buffer ({requested} bytes) exceeds aggregate budget ({max_bytes} bytes)")]
    ExceedsBudget { requested: usize, max_bytes: usize },
}

#[cfg(unix)]
struct MmapRegion {
    ptr: *mut u8,
    len: usize,
}

#[cfg(unix)]
unsafe impl Send for MmapRegion {}
#[cfg(unix)]
unsafe impl Sync for MmapRegion {}

#[cfg(unix)]
impl MmapRegion {
    fn new(len: usize) -> Self {
        let alloc_len = len.max(1);
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                alloc_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANON | libc::MAP_PRIVATE,
                -1,
                0,
            )
        };
        assert!(
            ptr != libc::MAP_FAILED,
            "mmap failed for slab arena of {alloc_len} bytes: {}",
            std::io::Error::last_os_error()
        );
        Self {
            ptr: ptr as *mut u8,
            len: alloc_len,
        }
    }

    fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }
}

#[cfg(unix)]
impl Drop for MmapRegion {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.ptr as *mut libc::c_void, self.len);
        }
    }
}

#[cfg(not(unix))]
struct MmapRegion {
    buf: std::cell::UnsafeCell<Vec<u8>>,
}

#[cfg(not(unix))]
unsafe impl Send for MmapRegion {}
#[cfg(not(unix))]
unsafe impl Sync for MmapRegion {}

#[cfg(not(unix))]
impl MmapRegion {
    fn new(len: usize) -> Self {
        Self {
            buf: std::cell::UnsafeCell::new(vec![0u8; len.max(1)]),
        }
    }

    fn as_ptr(&self) -> *mut u8 {
        unsafe { (*self.buf.get()).as_mut_ptr() }
    }
}

struct ArenaMeta {
    region: Arc<MmapRegion>,
    /// Bitmask of free blocks at each buddy order `0..num_orders`.
    free_bits: Vec<u32>,
}

struct PoolState {
    arenas: Vec<ArenaMeta>,
    /// Free block `(arena_id, byte_offset)` lists indexed by buddy order `0..num_orders`.
    free_lists: Vec<Vec<(usize, usize)>>,
    active_cap: usize,
    pooled_cap: usize,
    mapped_bytes: usize,
    raw_reserved: usize,
}

/// Shared aggregate byte budget and refcounted on-demand buddy-coalescing `mmap` slab allocator.
pub struct SlabPool {
    max_bytes: usize,
    arena_bytes: usize,
    min_block_bytes: usize,
    num_orders: usize,
    state: Mutex<PoolState>,
    cv: Condvar,
    active_transfers: AtomicUsize,
    peak_reserved_bytes: AtomicUsize,
    peak_total_slab_bytes: AtomicUsize,
    peak_mapped_bytes: AtomicUsize,
    slab_allocations: AtomicUsize,
    slab_hits: AtomicUsize,
}

/// Refcount guard keeping the on-demand slab pool warm while one or more operations are active.
/// When the last guard drops (`active_transfers` transitions 1 -> 0), all `mmap` arenas are unmapped.
pub struct PoolGuard {
    pool: Arc<SlabPool>,
}

impl Drop for PoolGuard {
    fn drop(&mut self) {
        if self.pool.active_transfers.fetch_sub(1, Ordering::SeqCst) == 1 {
            let mut st = self.pool.state.lock_or_recover();
            // Only unmap if no active slabs remain (defensive check).
            if st.active_cap == 0 {
                st.arenas.clear();
                for list in &mut st.free_lists {
                    list.clear();
                }
                st.pooled_cap = 0;
                st.mapped_bytes = 0;
                self.pool.cv.notify_all();
            }
        }
    }
}

/// RAII reservation handle that automatically releases reserved bytes back to `SlabPool`.
pub struct BufferReservation {
    pool: Arc<SlabPool>,
    bytes: usize,
}

impl BufferReservation {
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for BufferReservation {
    fn drop(&mut self) {
        if self.bytes > 0 {
            let mut st = self.pool.state.lock_or_recover();
            st.raw_reserved = st.raw_reserved.saturating_sub(self.bytes);
            self.pool.cv.notify_all();
        }
    }
}

/// RAII slab-backed buffer lease; when converted via `into_bytes()` (`bytes::Bytes::from_owner`),
/// the underlying buddy block is automatically returned and coalesced in the pool once consumers
/// finish (or unmapped immediately if no other operations remain active).
pub struct SlabLease {
    region: Option<Arc<MmapRegion>>,
    arena_id: usize,
    offset: usize,
    order: usize,
    block_size: usize,
    len: usize,
    pool: Arc<SlabPool>,
    _pool_guard: PoolGuard,
}

// `SlabLease` owns exclusive access to `[offset .. offset + block_size]` in `region`.
unsafe impl Send for SlabLease {}
unsafe impl Sync for SlabLease {}

impl SlabLease {
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let region = self.region.as_ref().expect("slab region present");
        unsafe { std::slice::from_raw_parts_mut(region.as_ptr().add(self.offset), self.len) }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn truncate(&mut self, new_len: usize) {
        if new_len < self.len {
            self.len = new_len;
        }
    }

    pub fn capacity(&self) -> usize {
        self.block_size
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn into_bytes(self) -> bytes::Bytes {
        bytes::Bytes::from_owner(self)
    }
}

impl AsRef<[u8]> for SlabLease {
    fn as_ref(&self) -> &[u8] {
        let region = self.region.as_ref().expect("slab region present");
        unsafe { std::slice::from_raw_parts(region.as_ptr().add(self.offset), self.len) }
    }
}

impl Drop for SlabLease {
    fn drop(&mut self) {
        if self.region.take().is_some() && self.block_size > 0 {
            let mut st = self.pool.state.lock_or_recover();
            st.active_cap = st.active_cap.saturating_sub(self.block_size);
            st.pooled_cap += self.block_size;
            self.pool
                .free_and_coalesce_locked(&mut st, self.arena_id, self.offset, self.order);
            self.pool.cv.notify_all();
        }
    }
}

fn floor_pow2(n: usize) -> usize {
    if n <= 1 {
        1
    } else {
        1usize << (usize::BITS - 1 - n.leading_zeros())
    }
}

impl SlabPool {
    /// Create a new buddy-coalescing `mmap` slab pool with `1 MiB` arenas and `256 KiB` minimum blocks
    /// (clamped if `max_bytes < 1 MiB`).
    pub fn new(max_bytes: usize) -> Self {
        Self::with_block_sizes(max_bytes, DEFAULT_ARENA_BYTES, DEFAULT_CLOUD_MIN_BLOCK_BYTES)
    }

    /// Create a buddy-coalescing `mmap` slab pool with explicit `arena_bytes` and `min_block_bytes`
    /// (both rounded down to powers of 2 and clamped to `max_bytes`).
    pub fn with_block_sizes(
        max_bytes: usize,
        arena_bytes: usize,
        min_block_bytes: usize,
    ) -> Self {
        let max_bytes = max_bytes.max(1);
        let arena_bytes = floor_pow2(arena_bytes.max(1).min(max_bytes));
        let min_block_bytes = floor_pow2(min_block_bytes.max(1).min(arena_bytes));
        let num_orders =
            (arena_bytes.trailing_zeros() - min_block_bytes.trailing_zeros()) as usize + 1;
        debug_assert!(
            (arena_bytes / min_block_bytes) <= 32,
            "arena_bytes / min_block_bytes must fit in u32 bitmask"
        );

        Self {
            max_bytes,
            arena_bytes,
            min_block_bytes,
            num_orders,
            state: Mutex::new(PoolState {
                arenas: Vec::new(),
                free_lists: vec![Vec::new(); num_orders],
                active_cap: 0,
                pooled_cap: 0,
                mapped_bytes: 0,
                raw_reserved: 0,
            }),
            cv: Condvar::new(),
            active_transfers: AtomicUsize::new(0),
            peak_reserved_bytes: AtomicUsize::new(0),
            peak_total_slab_bytes: AtomicUsize::new(0),
            peak_mapped_bytes: AtomicUsize::new(0),
            slab_allocations: AtomicUsize::new(0),
            slab_hits: AtomicUsize::new(0),
        }
    }

    pub fn acquire_pool_guard(self: &Arc<Self>) -> PoolGuard {
        self.active_transfers.fetch_add(1, Ordering::SeqCst);
        PoolGuard { pool: self.clone() }
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn arena_bytes(&self) -> usize {
        self.arena_bytes
    }

    pub fn min_block_bytes(&self) -> usize {
        self.min_block_bytes
    }

    pub fn active_slab_bytes(&self) -> usize {
        self.state.lock_or_recover().active_cap
    }

    pub fn pooled_bytes(&self) -> usize {
        self.state.lock_or_recover().pooled_cap
    }

    pub fn mapped_bytes(&self) -> usize {
        self.state.lock_or_recover().mapped_bytes
    }

    pub fn reserved_bytes(&self) -> usize {
        let st = self.state.lock_or_recover();
        st.active_cap + st.raw_reserved
    }

    pub fn peak_reserved_bytes(&self) -> usize {
        self.peak_reserved_bytes.load(Ordering::SeqCst)
    }

    pub fn peak_total_slab_bytes(&self) -> usize {
        self.peak_total_slab_bytes.load(Ordering::SeqCst)
    }

    pub fn peak_mapped_bytes(&self) -> usize {
        self.peak_mapped_bytes.load(Ordering::SeqCst)
    }

    pub fn slab_allocations(&self) -> usize {
        self.slab_allocations.load(Ordering::SeqCst)
    }

    pub fn slab_hits(&self) -> usize {
        self.slab_hits.load(Ordering::SeqCst)
    }

    pub fn active_transfers(&self) -> usize {
        self.active_transfers.load(Ordering::SeqCst)
    }

    fn order_for_len(&self, len: usize) -> usize {
        if len <= self.min_block_bytes {
            return 0;
        }
        let p2 = len.next_power_of_two();
        (p2.trailing_zeros() - self.min_block_bytes.trailing_zeros()) as usize
    }

    fn block_size_for_order(&self, order: usize) -> usize {
        self.min_block_bytes << order
    }

    fn free_and_coalesce_locked(
        &self,
        st: &mut PoolState,
        arena_id: usize,
        mut offset: usize,
        mut order: usize,
    ) {
        while order + 1 < self.num_orders {
            let bs = self.block_size_for_order(order);
            let idx = offset / bs;
            let buddy_idx = idx ^ 1;
            let buddy_bit = 1u32 << buddy_idx;
            if (st.arenas[arena_id].free_bits[order] & buddy_bit) == 0 {
                break;
            }
            // Buddy is free: coalesce!
            st.arenas[arena_id].free_bits[order] &= !buddy_bit;
            let buddy_offset = offset ^ bs;
            if let Some(pos) = st.free_lists[order]
                .iter()
                .position(|&(aid, off)| aid == arena_id && off == buddy_offset)
            {
                st.free_lists[order].swap_remove(pos);
            }
            offset &= !bs;
            order += 1;
        }

        let bs = self.block_size_for_order(order);
        let idx = offset / bs;
        st.arenas[arena_id].free_bits[order] |= 1u32 << idx;
        st.free_lists[order].push((arena_id, offset));
    }

    /// Check whether `orders_needed` (sorted or unsorted) can be satisfied simultaneously
    /// from existing free buddy blocks plus unmapped arenas within `self.max_bytes`.
    fn can_satisfy_orders(&self, st: &PoolState, orders_needed: &[usize]) -> bool {
        // Track available free blocks per order on a tiny stack array (max 6 orders: 64K..1M = 5).
        let mut avail = [0usize; 8];
        for o in 0..self.num_orders {
            avail[o] = st.free_lists[o].len();
        }
        let unmapped_arenas =
            self.max_bytes.saturating_sub(st.mapped_bytes + st.raw_reserved) / self.arena_bytes;
        avail[self.num_orders - 1] += unmapped_arenas;

        // Allocate largest requested orders first to avoid splitting unnecessarily in the simulation.
        let mut counts = [0usize; 8];
        for &o in orders_needed {
            counts[o] += 1;
        }
        for req_order in (0..self.num_orders).rev() {
            for _ in 0..counts[req_order] {
                let mut found = None;
                for o in req_order..self.num_orders {
                    if avail[o] > 0 {
                        found = Some(o);
                        break;
                    }
                }
                let Some(mut o) = found else {
                    return false;
                };
                avail[o] -= 1;
                while o > req_order {
                    o -= 1;
                    avail[o] += 1;
                }
            }
        }
        true
    }

    fn alloc_block_locked(
        self: &Arc<Self>,
        st: &mut PoolState,
        target_order: usize,
        len: usize,
        pool_guard: PoolGuard,
    ) -> SlabLease {
        let mut found_order = None;
        for o in target_order..self.num_orders {
            if !st.free_lists[o].is_empty() {
                found_order = Some(o);
                break;
            }
        }

        let (arena_id, offset, mut cur_order) = if let Some(o) = found_order {
            let (aid, off) = st.free_lists[o].pop().unwrap();
            let bs = self.block_size_for_order(o);
            st.arenas[aid].free_bits[o] &= !(1u32 << (off / bs));
            self.slab_hits.fetch_add(1, Ordering::SeqCst);
            (aid, off, o)
        } else {
            // Map a fresh 1 MiB arena on demand.
            debug_assert!(st.mapped_bytes + st.raw_reserved + self.arena_bytes <= self.max_bytes);
            let region = Arc::new(MmapRegion::new(self.arena_bytes));
            let arena_id = st.arenas.len();
            st.arenas.push(ArenaMeta {
                region,
                free_bits: vec![0u32; self.num_orders],
            });
            st.mapped_bytes += self.arena_bytes;
            st.pooled_cap += self.arena_bytes;
            self.slab_allocations.fetch_add(1, Ordering::SeqCst);
            self.peak_mapped_bytes
                .fetch_max(st.mapped_bytes, Ordering::SeqCst);
            (arena_id, 0, self.num_orders - 1)
        };

        // Split down to `target_order`, placing right-half buddies onto free lists.
        while cur_order > target_order {
            cur_order -= 1;
            let half_bs = self.block_size_for_order(cur_order);
            let buddy_off = offset + half_bs;
            let buddy_idx = buddy_off / half_bs;
            st.arenas[arena_id].free_bits[cur_order] |= 1u32 << buddy_idx;
            st.free_lists[cur_order].push((arena_id, buddy_off));
        }

        let block_size = self.block_size_for_order(target_order);
        st.pooled_cap = st.pooled_cap.saturating_sub(block_size);
        st.active_cap += block_size;
        self.peak_reserved_bytes
            .fetch_max(st.active_cap + st.raw_reserved, Ordering::SeqCst);
        self.peak_total_slab_bytes
            .fetch_max(st.active_cap + st.pooled_cap, Ordering::SeqCst);

        let region = st.arenas[arena_id].region.clone();
        SlabLease {
            region: Some(region),
            arena_id,
            offset,
            order: target_order,
            block_size,
            len,
            pool: self.clone(),
            _pool_guard: pool_guard,
        }
    }

    /// Acquire a single buddy-allocated slab of exact readable length `len` (`len <= arena_bytes`).
    pub fn acquire_slab(
        self: &Arc<Self>,
        len: usize,
        cancel: Option<&AtomicBool>,
    ) -> Result<SlabLease, SlabError> {
        if len > self.arena_bytes {
            return Err(SlabError::ExceedsBudget {
                requested: len,
                max_bytes: self.arena_bytes,
            });
        }
        let mut list = self.acquire_slabs(len, cancel)?;
        if list.is_empty() {
            return Ok(SlabLease {
                region: None,
                arena_id: 0,
                offset: 0,
                order: 0,
                block_size: 0,
                len: 0,
                pool: self.clone(),
                _pool_guard: self.acquire_pool_guard(),
            });
        }
        Ok(list.remove(0))
    }

    /// Atomically acquire a list of non-contiguous buddy-allocated slabs summing to `total_len`.
    /// Each slab has capacity at most `arena_bytes` (e.g. `1 MiB`), avoiding multi-chunk deadlock.
    pub fn acquire_slabs(
        self: &Arc<Self>,
        total_len: usize,
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<SlabLease>, SlabError> {
        if total_len == 0 {
            return Ok(Vec::new());
        }
        if total_len > self.max_bytes {
            return Err(SlabError::ExceedsBudget {
                requested: total_len,
                max_bytes: self.max_bytes,
            });
        }

        let mut chunk_lens = Vec::new();
        let mut orders_needed = Vec::new();
        let mut remaining = total_len;
        while remaining > 0 {
            let chunk_len = remaining.min(self.arena_bytes);
            chunk_lens.push(chunk_len);
            orders_needed.push(self.order_for_len(chunk_len));
            remaining -= chunk_len;
        }

        let pool_guard = self.acquire_pool_guard();
        let mut st = self.state.lock_or_recover();
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
                return Err(SlabError::Cancelled(
                    "Operation cancelled while waiting for slab buffer budget".to_string(),
                ));
            }
            if self.can_satisfy_orders(&st, &orders_needed) {
                let mut leases = Vec::with_capacity(chunk_lens.len());
                for (chunk_len, order) in chunk_lens.into_iter().zip(orders_needed.into_iter()) {
                    let lease = self.alloc_block_locked(
                        &mut st,
                        order,
                        chunk_len,
                        self.acquire_pool_guard(),
                    );
                    leases.push(lease);
                }
                drop(pool_guard);
                return Ok(leases);
            }
            let (next_st, _) = self
                .cv
                .wait_timeout(st, Duration::from_millis(25))
                .unwrap();
            st = next_st;
        }
    }

    /// Reserve `bytes` from the aggregate budget, blocking cleanly until space is available
    /// or `cancel` is triggered.
    pub fn reserve(
        self: &Arc<Self>,
        bytes: usize,
        cancel: Option<&AtomicBool>,
    ) -> Result<BufferReservation, SlabError> {
        if bytes == 0 {
            return Ok(BufferReservation {
                pool: self.clone(),
                bytes: 0,
            });
        }
        if bytes > self.max_bytes {
            return Err(SlabError::ExceedsBudget {
                requested: bytes,
                max_bytes: self.max_bytes,
            });
        }

        let mut st = self.state.lock_or_recover();
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
                return Err(SlabError::Cancelled(
                    "Operation cancelled while waiting for slab buffer budget".to_string(),
                ));
            }
            if st.mapped_bytes.max(st.active_cap) + st.raw_reserved + bytes <= self.max_bytes {
                st.raw_reserved += bytes;
                self.peak_reserved_bytes
                    .fetch_max(st.active_cap + st.raw_reserved, Ordering::SeqCst);
                return Ok(BufferReservation {
                    pool: self.clone(),
                    bytes,
                });
            }
            let (next_st, _) = self
                .cv
                .wait_timeout(st, Duration::from_millis(25))
                .unwrap();
            st = next_st;
        }
    }
}
