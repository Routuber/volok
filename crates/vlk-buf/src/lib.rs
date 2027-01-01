#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Zero-allocation cache-line-aligned packet buffer pool (`2048 B` per slot)
//! with strict per-session memory quotas and backpressure watermarks.
//!
//! Part of **Волок (`volok`)** — engineered by [Routuber.org](https://routuber.org).

use std::ops::Deref;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard};
use thiserror::Error;

/// Total size of every pre-allocated packet slot (aligned to 64-byte cache line).
pub const SLOT_SIZE: usize = 2048;
/// Reserved headroom for outer QUIC-frame / Noise / framing headers (`[0..96]`).
pub const HEADROOM: usize = 96;
/// Standard maximum L3/stream payload region (`[96..1596]`).
pub const MAX_PAYLOAD: usize = 1500;
/// Tailroom reserved for sizing padding, AEAD 16B tag, and FEC alignment (`[1596..2048]`).
pub const TAILROOM: usize = SLOT_SIZE - HEADROOM - MAX_PAYLOAD;

/// High-watermark ratio (`80%`) at which Split-TCP stops draining `smoltcp` (`rwnd -> 0`).
pub const BACKPRESSURE_HIGH_NUM: usize = 80;
/// Low-watermark ratio (`65%`) at which Split-TCP resumes draining `smoltcp`.
pub const BACKPRESSURE_LOW_NUM: usize = 65;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BufError {
    #[error("global packet pool exhausted (capacity {capacity} slots)")]
    PoolExhausted { capacity: usize },
    #[error("session memory quota exceeded ({limit_slots} slots = {limit_bytes} bytes)")]
    SessionQuotaExceeded {
        limit_slots: usize,
        limit_bytes: usize,
    },
    #[error("headroom overflow: requested {requested} bytes, available {available} bytes")]
    HeadroomOverflow { requested: usize, available: usize },
    #[error("tailroom overflow: requested {requested} bytes, available {available} bytes")]
    TailroomOverflow { requested: usize, available: usize },
}

/// 64-byte cache-line-aligned 2048-byte packet buffer.
#[repr(C, align(64))]
pub struct PacketSlot {
    pub data: [u8; SLOT_SIZE],
}

impl Default for PacketSlot {
    fn default() -> Self {
        Self {
            data: [0u8; SLOT_SIZE],
        }
    }
}

/// Per-client hard memory quota shared between FEC windows, reorder queues, and Split-TCP rings.
#[derive(Debug)]
pub struct SessionQuota {
    max_slots: usize,
    allocated_slots: AtomicUsize,
    peak_slots: AtomicUsize,
    rejected_allocs: AtomicU64,
}

impl SessionQuota {
    pub fn new(max_slots: usize) -> Arc<Self> {
        Arc::new(Self {
            max_slots: max_slots.max(1),
            allocated_slots: AtomicUsize::new(0),
            peak_slots: AtomicUsize::new(0),
            rejected_allocs: AtomicU64::new(0),
        })
    }

    pub fn with_max_bytes(max_bytes: usize) -> Arc<Self> {
        let slots = (max_bytes / SLOT_SIZE).max(1);
        Self::new(slots)
    }

    #[inline]
    pub fn max_slots(&self) -> usize {
        self.max_slots
    }

    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_slots * SLOT_SIZE
    }

    #[inline]
    pub fn allocated_slots(&self) -> usize {
        self.allocated_slots.load(Ordering::Acquire)
    }

    #[inline]
    pub fn allocated_bytes(&self) -> usize {
        self.allocated_slots() * SLOT_SIZE
    }

    #[inline]
    pub fn peak_slots(&self) -> usize {
        self.peak_slots.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn rejected_allocs(&self) -> u64 {
        self.rejected_allocs.load(Ordering::Relaxed)
    }

    /// Utilization percentage in `0..=100`.
    #[inline]
    pub fn utilization_pct(&self) -> usize {
        (self.allocated_slots() * 100) / self.max_slots
    }

    /// True when session buffer usage reaches `>= 80%` of quota (triggers Split-TCP Zero-Window).
    #[inline]
    pub fn should_apply_backpressure(&self) -> bool {
        self.allocated_slots() * 100 >= self.max_slots * BACKPRESSURE_HIGH_NUM
    }

    /// True when session buffer usage drops `<= 65%` of quota (releases Split-TCP Zero-Window).
    #[inline]
    pub fn can_release_backpressure(&self) -> bool {
        self.allocated_slots() * 100 <= self.max_slots * BACKPRESSURE_LOW_NUM
    }

    fn try_reserve(&self) -> Result<(), BufError> {
        let mut cur = self.allocated_slots.load(Ordering::Relaxed);
        loop {
            if cur >= self.max_slots {
                self.rejected_allocs.fetch_add(1, Ordering::Relaxed);
                return Err(BufError::SessionQuotaExceeded {
                    limit_slots: self.max_slots,
                    limit_bytes: self.max_bytes(),
                });
            }
            match self.allocated_slots.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    let next = cur + 1;
                    let mut peak = self.peak_slots.load(Ordering::Relaxed);
                    while next > peak {
                        match self.peak_slots.compare_exchange_weak(
                            peak,
                            next,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(actual) => peak = actual,
                        }
                    }
                    return Ok(());
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&self) {
        let prev = self.allocated_slots.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "SessionQuota underflow");
    }
}

struct SlotEntry {
    buf: RwLock<PacketSlot>,
    refcount: AtomicU32,
}

struct PoolInner {
    slots: Box<[SlotEntry]>,
    free_list: Mutex<Vec<u32>>,
    allocated_total: AtomicUsize,
    peak_total: AtomicUsize,
}

/// Pre-allocated zero-allocation arena of 2048-byte `PacketSlot`s.
#[derive(Clone)]
pub struct PacketPool {
    inner: Arc<PoolInner>,
}

impl PacketPool {
    /// Pre-allocates `capacity` cache-aligned 2048-byte packet slots up front.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let mut slots = Vec::with_capacity(cap);
        let mut free_list = Vec::with_capacity(cap);
        for idx in 0..cap {
            slots.push(SlotEntry {
                buf: RwLock::new(PacketSlot::default()),
                refcount: AtomicU32::new(0),
            });
            free_list.push((cap - 1 - idx) as u32);
        }
        Self {
            inner: Arc::new(PoolInner {
                slots: slots.into_boxed_slice(),
                free_list: Mutex::new(free_list),
                allocated_total: AtomicUsize::new(0),
                peak_total: AtomicUsize::new(0),
            }),
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.slots.len()
    }

    #[inline]
    pub fn allocated_slots(&self) -> usize {
        self.inner.allocated_total.load(Ordering::Acquire)
    }

    #[inline]
    pub fn free_slots(&self) -> usize {
        self.capacity().saturating_sub(self.allocated_slots())
    }

    #[inline]
    pub fn peak_slots(&self) -> usize {
        self.inner.peak_total.load(Ordering::Relaxed)
    }

    /// Returns the number of currently in-flight slots (must reach `0` upon clean session teardown).
    #[inline]
    pub fn in_flight_slots(&self) -> usize {
        self.allocated_slots()
    }

    /// Allocates a mutable packet slot with cursor positioned at `[HEADROOM .. HEADROOM]`.
    pub fn alloc(&self, quota: Option<&Arc<SessionQuota>>) -> Result<BufMut, BufError> {
        if let Some(q) = quota {
            q.try_reserve()?;
        }
        let slot_idx = {
            let mut free = self
                .inner
                .free_list
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            free.pop()
        };
        let Some(idx) = slot_idx else {
            if let Some(q) = quota {
                q.release();
            }
            return Err(BufError::PoolExhausted {
                capacity: self.capacity(),
            });
        };

        let prev_refs = self.inner.slots[idx as usize]
            .refcount
            .swap(1, Ordering::AcqRel);
        debug_assert_eq!(prev_refs, 0, "popped slot must have refcount 0");

        let next = self.inner.allocated_total.fetch_add(1, Ordering::AcqRel) + 1;
        let mut peak = self.inner.peak_total.load(Ordering::Relaxed);
        while next > peak {
            match self.inner.peak_total.compare_exchange_weak(
                peak,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }

        Ok(BufMut {
            pool: Arc::clone(&self.inner),
            quota: quota.cloned(),
            idx,
            start: HEADROOM as u16,
            end: HEADROOM as u16,
            frozen: false,
        })
    }

    /// Convenience helper: allocates a slot, copies `payload` at `HEADROOM`, and freezes it.
    pub fn alloc_from_slice(
        &self,
        payload: &[u8],
        quota: Option<&Arc<SessionQuota>>,
    ) -> Result<BufHandle, BufError> {
        let mut bm = self.alloc(quota)?;
        bm.put_slice(payload)?;
        Ok(bm.freeze())
    }
}

fn recycle_slot(pool: &PoolInner, quota: Option<&Arc<SessionQuota>>, idx: u32) {
    pool.allocated_total.fetch_sub(1, Ordering::AcqRel);
    if let Some(q) = quota {
        q.release();
    }
    let mut free = pool
        .free_list
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    free.push(idx);
}

/// Exclusive mutable builder over a single 2048-byte `PacketSlot` with zero-copy headroom/tailroom.
pub struct BufMut {
    pool: Arc<PoolInner>,
    quota: Option<Arc<SessionQuota>>,
    idx: u32,
    start: u16,
    end: u16,
    frozen: bool,
}

impl BufMut {
    #[inline]
    pub fn len(&self) -> usize {
        (self.end - self.start) as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    #[inline]
    pub fn headroom(&self) -> usize {
        self.start as usize
    }

    #[inline]
    pub fn tailroom(&self) -> usize {
        SLOT_SIZE - (self.end as usize)
    }

    #[inline]
    pub fn slot_index(&self) -> u32 {
        self.idx
    }

    /// Appends bytes into the payload/tailroom region without moving existing bytes.
    pub fn put_slice(&mut self, src: &[u8]) -> Result<(), BufError> {
        if src.len() > self.tailroom() {
            return Err(BufError::TailroomOverflow {
                requested: src.len(),
                available: self.tailroom(),
            });
        }
        let s = self.end as usize;
        let e = s + src.len();
        {
            let mut slot = self.pool.slots[self.idx as usize]
                .buf
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            slot.data[s..e].copy_from_slice(src);
        }
        self.end = e as u16;
        Ok(())
    }

    /// Appends `count` zero bytes into tailroom (for SIMD FEC 64B alignment or sizing padding).
    pub fn put_zeros(&mut self, count: usize) -> Result<(), BufError> {
        if count > self.tailroom() {
            return Err(BufError::TailroomOverflow {
                requested: count,
                available: self.tailroom(),
            });
        }
        let s = self.end as usize;
        let e = s + count;
        {
            let mut slot = self.pool.slots[self.idx as usize]
                .buf
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            slot.data[s..e].fill(0);
        }
        self.end = e as u16;
        Ok(())
    }

    /// Prepends outer wire/crypto header directly into headroom (`[start - len .. start]`) with zero payload copy!
    pub fn prepend_header(&mut self, hdr: &[u8]) -> Result<(), BufError> {
        if hdr.len() > self.headroom() {
            return Err(BufError::HeadroomOverflow {
                requested: hdr.len(),
                available: self.headroom(),
            });
        }
        let new_start = (self.start as usize) - hdr.len();
        let old_start = self.start as usize;
        {
            let mut slot = self.pool.slots[self.idx as usize]
                .buf
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            slot.data[new_start..old_start].copy_from_slice(hdr);
        }
        self.start = new_start as u16;
        Ok(())
    }

    /// Provides mutable access to the active slice `[start..end]` (e.g. for in-place AEAD encryption).
    pub fn with_mut_slice<F, R>(&mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let s = self.start as usize;
        let e = self.end as usize;
        let mut slot = self.pool.slots[self.idx as usize]
            .buf
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        f(&mut slot.data[s..e])
    }

    /// Seals this buffer into an immutable, cheaply-cloneable (`O(1)` atomic refcount) `BufHandle`.
    pub fn freeze(mut self) -> BufHandle {
        self.frozen = true;
        BufHandle {
            pool: Arc::clone(&self.pool),
            quota: self.quota.take(),
            idx: self.idx,
            start: self.start,
            end: self.end,
        }
    }
}

impl std::fmt::Debug for BufMut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BufMut")
            .field("idx", &self.idx)
            .field("start", &self.start)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl Drop for BufMut {
    fn drop(&mut self) {
        if !self.frozen {
            let prev = self.pool.slots[self.idx as usize]
                .refcount
                .fetch_sub(1, Ordering::AcqRel);
            debug_assert_eq!(prev, 1);
            recycle_slot(&self.pool, self.quota.as_ref(), self.idx);
        }
    }
}

/// Zero-copy read guard over a `BufHandle`'s active slice.
pub struct BufSliceGuard<'a> {
    guard: RwLockReadGuard<'a, PacketSlot>,
    start: usize,
    end: usize,
}

impl Deref for BufSliceGuard<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard.data[self.start..self.end]
    }
}

/// Reference-counted (`O(1)`, zero-heap-alloc clone) handle to an immutable slice inside a `PacketSlot`.
pub struct BufHandle {
    pool: Arc<PoolInner>,
    quota: Option<Arc<SessionQuota>>,
    idx: u32,
    start: u16,
    end: u16,
}

impl BufHandle {
    #[inline]
    pub fn len(&self) -> usize {
        (self.end - self.start) as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    #[inline]
    pub fn slot_index(&self) -> u32 {
        self.idx
    }

    #[inline]
    pub fn refcount(&self) -> u32 {
        self.pool.slots[self.idx as usize]
            .refcount
            .load(Ordering::Acquire)
    }

    /// Borrows the active packet bytes `[start..end]` directly from the pre-allocated arena.
    #[inline]
    pub fn as_slice(&self) -> BufSliceGuard<'_> {
        let guard = self.pool.slots[self.idx as usize]
            .buf
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        BufSliceGuard {
            guard,
            start: self.start as usize,
            end: self.end as usize,
        }
    }

    /// Creates a zero-copy sub-slice handle pointing into the same underlying `PacketSlot`.
    #[inline]
    pub fn slice(&self, offset: usize, len: usize) -> Self {
        self.subslice(offset, len)
    }

    /// Zero-copy sub-slice handle incrementing refcount once.
    pub fn subslice(&self, offset: usize, len: usize) -> Self {
        assert!(
            offset + len <= self.len(),
            "BufHandle::subslice out of bounds"
        );
        self.pool.slots[self.idx as usize]
            .refcount
            .fetch_add(1, Ordering::Relaxed);
        Self {
            pool: Arc::clone(&self.pool),
            quota: self.quota.clone(),
            idx: self.idx,
            start: self.start + (offset as u16),
            end: self.start + ((offset + len) as u16),
        }
    }
}

impl Clone for BufHandle {
    fn clone(&self) -> Self {
        let prev = self.pool.slots[self.idx as usize]
            .refcount
            .fetch_add(1, Ordering::Relaxed);
        debug_assert!((1..u32::MAX).contains(&prev));
        Self {
            pool: Arc::clone(&self.pool),
            quota: self.quota.clone(),
            idx: self.idx,
            start: self.start,
            end: self.end,
        }
    }
}

impl std::fmt::Debug for BufHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BufHandle")
            .field("idx", &self.idx)
            .field("start", &self.start)
            .field("end", &self.end)
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

impl Drop for BufHandle {
    fn drop(&mut self) {
        let prev = self.pool.slots[self.idx as usize]
            .refcount
            .fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev >= 1, "BufHandle refcount underflow");
        if prev == 1 {
            recycle_slot(&self.pool, self.quota.as_ref(), self.idx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn alignment_and_layout_invariants() {
        assert_eq!(size_of::<PacketSlot>(), 2048);
        assert_eq!(align_of::<PacketSlot>(), 64);
        assert_eq!(HEADROOM + MAX_PAYLOAD + TAILROOM, SLOT_SIZE);
        let slot = Box::new(PacketSlot::default());
        let addr = std::ptr::from_ref(&*slot) as usize;
        assert_eq!(
            addr % 64,
            0,
            "PacketSlot must be 64-byte cache-line aligned"
        );
    }

    #[test]
    fn zero_copy_prepend_append_slice_and_refcount_recycle() {
        let pool = PacketPool::new(8);
        let quota = SessionQuota::new(4);

        let mut b = pool.alloc(Some(&quota)).unwrap();
        assert_eq!(b.headroom(), 96);
        b.put_slice(b"hello-routuber").unwrap();
        b.prepend_header(&[0x43, 0x01, 0x02, 0x03]).unwrap();
        b.put_slice(&[0xAA; 16]).unwrap();

        let h1 = b.freeze();
        assert_eq!(pool.allocated_slots(), 1);
        assert_eq!(quota.allocated_slots(), 1);

        let h2 = h1.clone();
        let h_sub = h1.slice(4, 14);
        assert_eq!(pool.allocated_slots(), 1);
        assert_eq!(quota.allocated_slots(), 1);
        assert_eq!(h1.refcount(), 3);
        assert_eq!(&*h_sub.as_slice(), b"hello-routuber");

        drop(h1);
        drop(h_sub);
        assert_eq!(pool.allocated_slots(), 1);
        drop(h2);
        assert_eq!(pool.allocated_slots(), 0);
        assert_eq!(quota.allocated_slots(), 0);
        assert_eq!(pool.free_slots(), 8);
    }

    #[test]
    fn backpressure_watermarks_and_hard_quota_cap() {
        let pool = PacketPool::new(32);
        let quota = SessionQuota::new(10);
        let mut handles = Vec::new();

        for i in 0..8 {
            assert!(!quota.should_apply_backpressure(), "before 80% at {i}");
            handles.push(pool.alloc_from_slice(&[i as u8; 64], Some(&quota)).unwrap());
        }
        assert!(quota.should_apply_backpressure());

        for i in 8..10 {
            handles.push(pool.alloc_from_slice(&[i as u8; 64], Some(&quota)).unwrap());
        }
        let err = pool.alloc(Some(&quota)).unwrap_err();
        assert_eq!(
            err,
            BufError::SessionQuotaExceeded {
                limit_slots: 10,
                limit_bytes: 20480
            }
        );
        assert_eq!(quota.rejected_allocs(), 1);

        handles.truncate(6);
        assert!(quota.can_release_backpressure());
        handles.clear();
        assert_eq!(pool.in_flight_slots(), 0);
        assert_eq!(quota.allocated_slots(), 0);
    }

    proptest! {
        #[test]
        fn prop_no_slot_leaks_under_arbitrary_clones_and_drops(
            ops in prop::collection::vec((0u8..4, 0usize..1400, 0usize..80), 1..300)
        ) {
            let pool = PacketPool::new(16);
            let quota = SessionQuota::new(12);
            let mut live: Vec<BufHandle> = Vec::new();

            for (action, payload_len, hdr_len) in ops {
                match action {
                    0 | 1 => {
                        if let Ok(mut bm) = pool.alloc(Some(&quota)) {
                            let payload = vec![0x5Au8; payload_len];
                            let hdr = vec![0xA5u8; hdr_len];
                            bm.put_slice(&payload).unwrap();
                            bm.prepend_header(&hdr).unwrap();
                            live.push(bm.freeze());
                        }
                    }
                    2 => {
                        if let Some(last) = live.last().cloned() {
                            live.push(last);
                        }
                    }
                    _ => {
                        live.pop();
                    }
                }
                prop_assert!(quota.allocated_slots() <= 12);
                prop_assert!(pool.allocated_slots() <= 12);
            }
            live.clear();
            prop_assert_eq!(pool.in_flight_slots(), 0);
            prop_assert_eq!(quota.allocated_slots(), 0);
            prop_assert_eq!(pool.free_slots(), 16);
        }
    }
}
