//! This module defines memory regions

use crate::{
    aligned_memory::Pod,
    ebpf,
    error::{EbpfError, ProgramResult, StableResult},
    program::SBPFVersion,
    vm::{Config, ContextObject, EncryptedHostAddressToEbpfVm},
};
use std::fmt::Formatter;
use std::{cell::UnsafeCell, fmt, mem, ops::Range, ptr};

/// Callback executed before generate_access_violation()
pub type AccessViolationHandler =
    Box<dyn Fn(&mut dyn ContextObject, &mut MemoryRegion, u64, AccessType, u64, u64)>;
/// Fail always
#[allow(clippy::result_unit_err)]
pub fn default_access_violation_handler(
    _context_object: &mut dyn ContextObject,
    _region: &mut MemoryRegion,
    _region_max_len: u64,
    _access_type: AccessType,
    _vm_addr: u64,
    _len: u64,
) {
}

/// Types that can be used as backing memory for memory mappings.
///
/// ## Safety
///
/// The implementers must ensure that the returned address and byte length are contained by the
/// implementing type's objects.
pub unsafe trait HostMemoryObject {
    /// The provenance-exposed address in the host address space for this object.
    ///
    /// Normally this is just an address of the pointer.
    fn host(self) -> HostBuffer;
}

/// Types that can be directly mapped into VM memory space should implement this trait.
///
/// The blanket implementations of [`HostMemoryObject`] for `*const T` where `T: VmExposable` allow
/// exposing the implementing types to the guests directly.
pub trait VmExposable {}

/// Types that can be directly and mutably mapped into VM memory space.
///
/// The blanket implementations of [`HostMemoryObject`] for `*mut T` where `T: VmExposableMut` allow
/// mutably exposing the implementing types to the guests directly.
///
/// ## Safety
///
/// The type must not have any invariants that could be broken by the guest's modifications to the
/// data within objects of this type.
pub unsafe trait VmExposableMut {}

unsafe impl VmExposableMut for u8 {}
impl<T: VmExposableMut> VmExposable for T {}

unsafe impl<T: VmExposable> HostMemoryObject for *const T {
    fn host(self) -> HostBuffer {
        HostBuffer::Immutable(ptr::slice_from_raw_parts(
            self.cast(),
            std::mem::size_of::<T>(),
        ))
    }
}

unsafe impl<T: VmExposableMut> HostMemoryObject for *mut T {
    fn host(self) -> HostBuffer {
        HostBuffer::Mutable(ptr::slice_from_raw_parts_mut(
            self.cast(),
            std::mem::size_of::<T>(),
        ))
    }
}

unsafe impl<T: VmExposable> HostMemoryObject for *const [T] {
    fn host(self) -> HostBuffer {
        HostBuffer::Immutable(ptr::slice_from_raw_parts(
            self.cast(),
            self.len().checked_mul(core::mem::size_of::<T>()).unwrap(),
        ))
    }
}

unsafe impl<T: VmExposableMut> HostMemoryObject for *mut [T] {
    fn host(self) -> HostBuffer {
        HostBuffer::Mutable(ptr::slice_from_raw_parts_mut(
            self.cast(),
            self.len().checked_mul(core::mem::size_of::<T>()).unwrap(),
        ))
    }
}

unsafe impl<T: VmExposable, const N: usize> HostMemoryObject for *const [T; N] {
    fn host(self) -> HostBuffer {
        HostBuffer::Immutable(ptr::slice_from_raw_parts(
            self.cast(),
            N.checked_mul(core::mem::size_of::<T>()).unwrap(),
        ))
    }
}

unsafe impl<T: VmExposableMut, const N: usize> HostMemoryObject for *mut [T; N] {
    fn host(self) -> HostBuffer {
        HostBuffer::Mutable(ptr::slice_from_raw_parts_mut(
            self.cast(),
            N.checked_mul(core::mem::size_of::<T>()).unwrap(),
        ))
    }
}

/// Either mutable or immutable slice, returned by [`MemoryRegion::host_buffer`].
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
pub enum HostBuffer {
    /// The `MemoryRegion` is read-only.
    Immutable(*const [u8]),
    /// The `MemoryRegion` is writable (`AccessType::Store` is permitted.)
    Mutable(*mut [u8]),
}

impl HostBuffer {
    /// The length of this host buffer.
    pub fn len(&self) -> usize {
        match self {
            HostBuffer::Immutable(p) => p.len(),
            HostBuffer::Mutable(p) => p.len(),
        }
    }

    /// `true` if this host buffer has a length of 0.
    pub fn is_empty(&self) -> bool {
        match self {
            HostBuffer::Immutable(p) => p.is_empty(),
            HostBuffer::Mutable(p) => p.is_empty(),
        }
    }

    /// `true` if this is a `HostBuffer::Mutable`.
    pub fn is_mutable(&self) -> bool {
        matches!(self, HostBuffer::Mutable(_))
    }

    /// Make this host buffer mutable.
    ///
    /// # Safety
    ///
    /// This host buffer *must* have been initially constructed with a mutable pointer.
    pub unsafe fn mutable(self) -> Self {
        match self {
            HostBuffer::Immutable(p) => HostBuffer::Mutable(p.cast_mut()),
            HostBuffer::Mutable(_) => self,
        }
    }

    /// Make this host buffer immutable.
    pub fn immutable(self) -> Self {
        match self {
            HostBuffer::Immutable(_) => self,
            HostBuffer::Mutable(p) => Self::Immutable(p.cast_const()),
        }
    }

    /// Subslice this host buffer with the provided range.
    #[inline]
    pub fn get(self, range: std::ops::Range<usize>) -> Option<Self> {
        if range.end > self.len() {
            return None;
        }
        let new_len = range.len();
        unsafe {
            // SAFETY:
            //
            // Contract from `ptr::add`: If the computed offset is non-zero, then self
            // must be derived from a pointer to some allocation, and the entire memory
            // range between self and the result must be in bounds of that allocation.
            // In particular, this range must not "wrap around" the edge of the address
            // space.
            //
            // Evidence: We take care to ensure to only get here if the `begin_offset`
            // (and a stronger condition: `begin_offset + len`) would be within `len()`
            // of the base pointer.
            //
            // Contract from `ptr::add`: The offset in bytes, count * size_of::<T>(),
            // computed on mathematical integers (without "wrapping around"), must fit
            // in an isize.
            //
            // Evidence: Allocation size in Rust, including those of the region backing
            // memory here specifically, may not exceed `isize::MAX` bytes.
            Some(match self {
                HostBuffer::Immutable(p) => HostBuffer::Immutable(ptr::slice_from_raw_parts(
                    p.byte_add(range.start).cast(),
                    new_len,
                )),
                HostBuffer::Mutable(p) => HostBuffer::Mutable(ptr::slice_from_raw_parts_mut(
                    p.byte_add(range.start).cast(),
                    new_len,
                )),
            })
        }
    }

    /// Pointer to a slice of the host memory.
    #[inline(always)]
    pub fn ptr(self) -> *const [u8] {
        match self {
            HostBuffer::Immutable(p) => p,
            HostBuffer::Mutable(p) => p,
        }
    }

    /// Mutble pointer to a slice of the host memory.
    #[inline(always)]
    pub fn ptr_mut(self) -> *mut [u8] {
        match self {
            HostBuffer::Immutable(p) => {
                debug_assert!(false, "ptr_mut, but buffer is immutable");
                p.cast_mut()
            }
            HostBuffer::Mutable(p) => p,
        }
    }
}

unsafe impl HostMemoryObject for HostBuffer {
    fn host(self) -> HostBuffer {
        self
    }
}

/// Memory region for bounds checking and address translation
#[derive(Eq, PartialEq, Clone)]
pub struct MemoryRegion {
    host: HostBuffer,
    /// start virtual address
    vm_addr: u64,
    /// User defined payload for the [AccessViolationHandler]
    pub access_violation_handler_payload: Option<u16>,
}

impl MemoryRegion {
    /// Create a VM memory region with host `address` pointing to a `len` bytes of data.
    ///
    /// This region will be made available in the guest at `vm_addr`.
    fn new_internal(host: HostBuffer, vm_addr: u64) -> Self {
        MemoryRegion {
            host,
            vm_addr,
            access_violation_handler_payload: None,
        }
    }

    /// Creates a new, empty `MemoryRegion`.
    ///
    /// This does not require to provide any backing host memory.
    pub fn new_empty(vm_addr: u64) -> Self {
        const EMPTY: &[u8] = &[];
        Self::new_internal((&raw const *EMPTY).host(), vm_addr)
    }

    /// Creates a new `MemoryRegion` backed by the provided host memory.
    ///
    /// The backing memory must remain allocated for the duration of the returned `MemoryRegion`.
    pub fn new<HO: HostMemoryObject>(host: HO, vm_addr: u64) -> Self {
        Self::new_internal(host.host(), vm_addr)
    }

    /// Redirect this memory region to a different location in host memory.
    ///
    /// Depending on whether `HO` is mutable, the writability of the region is adjusted as well.
    ///
    /// # Safety
    ///
    /// If this `MemoryRegion` is a part of a [`MemoryMapping`] then, after redirection, this region
    /// must adhere to all the same contracts as the `MemoryRegion`s used for
    /// [`MemoryMapping::replace_region`].
    pub unsafe fn redirect<HO: HostMemoryObject>(&mut self, host: HO) {
        self.host = host.host();
    }

    /// Ensure that this memory region is immutable.
    pub fn make_immutable(&mut self) {
        unsafe {
            // SAFETY:
            // Contract from `MemoryRegion::redirect`: memory region must be live for
            // the duration of the mapping.
            //
            // Evidence: Since we aren't changing where the host buffer is pointing at,
            // the condition must already have been satisfied at the time this function was called
            // and thus remains satisfied.
            //
            // Contract from `MemoryRegion::redirect`: For `MemoryRegions` marked writable...
            //
            // Evidence: Memory region is no longer writable.
            self.redirect(self.host_buffer().immutable());
        }
    }

    /// Returns the vm address space covered by this MemoryRegion
    pub fn vm_addr_range(&self) -> Range<u64> {
        self.vm_addr..self.vm_addr.saturating_add(self.len() as u64)
    }

    /// Return the raw slice to the host memory that this memory region points at.
    ///
    /// This can be used to construct a new memory region.
    pub fn host_buffer(&self) -> HostBuffer {
        self.host
    }

    /// Length of this memory region in bytes.
    pub fn len(&self) -> usize {
        self.host.len()
    }

    /// Is the length of this memory region 0 bytes?
    pub fn is_empty(&self) -> bool {
        self.host.is_empty()
    }

    /// Convert a virtual machine address into a host slice.
    ///
    /// The returned slice will have exactly `len` bytes. If the provided `vm_addr` does not
    /// correlate to a valid subslice of this region, a `None` will be returned.
    #[inline]
    pub(crate) fn vm_to_host_buffer(&self, vm_addr: u64, len: u64) -> Option<HostBuffer> {
        // This can happen if a region starts at an offset from the base region
        // address, as `AlignedMemoryMapping::find_region` selects a region by
        // the upper bits of `vm_addr` alone.
        if vm_addr < self.vm_addr {
            return None;
        }

        let begin_offset = vm_addr.saturating_sub(self.vm_addr);
        if let Some(end_offset) = begin_offset.checked_add(len) {
            return self.host.get(begin_offset as usize..end_offset as usize);
        }
        None
    }

    /// Convert a virtual machine address into a host slice if the access type is permitted.
    ///
    /// See [`Self::vm_to_host_buffer`].
    #[inline(always)]
    fn map_fast(&self, access_type: AccessType, vm_addr: u64, len: u64) -> Option<HostBuffer> {
        if self.host.is_mutable() || access_type != AccessType::Store {
            self.vm_to_host_buffer(vm_addr, len)
        } else {
            None
        }
    }
}

impl fmt::Debug for MemoryRegion {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let vm_addr = self.vm_addr_range();
        let (host_addr, len, writable) = match self.host {
            HostBuffer::Immutable(p) => (p.addr() as u64, p.len() as u64, false),
            HostBuffer::Mutable(p) => (p.addr() as u64, p.len() as u64, true),
        };
        write!(
            f,
            "host_addr: {:#x?}-{:#x?}, vm_addr: {:#x?}-{:#x?}, len: {}, writable: {}, payload {:?}",
            host_addr,
            host_addr.saturating_add(len),
            vm_addr.start,
            vm_addr.end,
            len,
            writable,
            self.access_violation_handler_payload,
        )
    }
}

impl std::cmp::PartialOrd for MemoryRegion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::cmp::Ord for MemoryRegion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.vm_addr.cmp(&other.vm_addr)
    }
}

/// Type of memory access
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccessType {
    /// Read
    Load,
    /// Write
    Store,
}

impl std::fmt::Display for AccessType {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Self::Load => "reading",
            Self::Store => "writing",
        })
    }
}

/// Exact `vm_addr => region index` lookup for sorted region start addresses.
///
/// Answers "how many regions start at or below `vm_addr`", which identifies the last region
/// starting at or below `vm_addr` (the only region which may contain it). The answer depends
/// only on the start addresses of the regions, which can not change without re-initializing the
/// mapping, so it stays valid when regions are resized or redirected.
///
/// The address space is split into 4 GiB slabs (`vm_addr >> 32`, which is how the rodata, stack,
/// heap and input sections are laid out). Every slab has a small table of equally sized
/// power-of-two buckets, covering the start addresses in that slab. A table entry holds the
/// number of regions starting at or below the first address of its bucket, thus two consecutive
/// entries bracket the answer for all addresses in a bucket and typically are zero or one apart.
///
/// Layouts which would need too many slabs (very sparse ones) use a binary search instead.
#[derive(Debug, Default)]
struct RegionIndex {
    /// Region start addresses in ascending order (same order as the regions)
    starts: Vec<u64>,
    /// `slab_count` slab headers of `SLAB_HEADER_LEN` entries each, followed by the bucket
    /// tables of all the slabs. A bucket table has one entry per bucket and a final entry with
    /// the number of regions starting at or below the last address of the slab.
    table: Vec<u32>,
    /// Number of slabs which have a header and a bucket table
    slab_count: u64,
    /// The layout has no slab tables, all lookups use a binary search
    sparse: bool,
}

impl RegionIndex {
    /// log2 of the slab size
    const SLAB_SHIFT: u32 = 32;
    /// Header layout: bucket shift, index of the last bucket, offset of the bucket table
    const SLAB_HEADER_LEN: usize = 3;
    /// Slab tables are used if the layout needs at most this many slabs more than twice the
    /// number of regions.
    const MAX_EXTRA_SLABS: u64 = 8;
    /// Maximum number of regions for which slab tables are used
    const MAX_INDEXED_REGIONS: usize = 1 << 24;
    /// Maximum distance of two consecutive bucket table entries resolved without a binary search
    const MAX_LINEAR_SCAN: usize = 4;

    /// Removes all start addresses, every lookup returns 0 afterwards.
    fn clear(&mut self) {
        self.starts.clear();
        self.table.clear();
        self.slab_count = 0;
        self.sparse = false;
    }

    /// Builds the index, `starts` must be in ascending order.
    #[allow(clippy::arithmetic_side_effects)]
    fn build(&mut self, starts: impl Iterator<Item = u64>) {
        self.clear();
        self.starts.extend(starts);
        debug_assert!(self.starts.windows(2).all(|pair| pair[0] <= pair[1]));
        let number_of_regions = self.starts.len();
        let Some(last_start) = self.starts.last() else {
            return;
        };
        let slab_count = (last_start >> Self::SLAB_SHIFT) + 1;
        if number_of_regions > Self::MAX_INDEXED_REGIONS
            || slab_count > (number_of_regions as u64) * 2 + Self::MAX_EXTRA_SLABS
        {
            self.sparse = true;
            return;
        }
        // Every slab has a header and at least two bucket table entries, and all slabs together
        // have less than four buckets per region on top of that.
        self.table
            .reserve(slab_count as usize * (Self::SLAB_HEADER_LEN + 2) + number_of_regions * 4);
        self.table
            .resize(slab_count as usize * Self::SLAB_HEADER_LEN, 0);
        let mut begin = 0;
        for slab in 0..slab_count {
            let mut end = begin;
            while end < number_of_regions && self.starts[end] >> Self::SLAB_SHIFT == slab {
                end += 1;
            }
            let slab_base = slab << Self::SLAB_SHIFT;
            let (bucket_shift, bucket_count) = if end - begin <= 1 {
                // One bucket spanning the entire slab
                (Self::SLAB_SHIFT, 1)
            } else {
                // Two buckets per region on average. The buckets are as small as possible while
                // still covering all start addresses in the slab. Addresses beyond the last
                // start address are clamped into the last bucket.
                let bucket_count = ((end - begin) * 2).next_power_of_two();
                let start_bits = u64::BITS - (self.starts[end - 1] - slab_base).leading_zeros();
                (
                    start_bits.saturating_sub(bucket_count.trailing_zeros()),
                    bucket_count,
                )
            };
            let header = slab as usize * Self::SLAB_HEADER_LEN;
            self.table[header] = bucket_shift;
            self.table[header + 1] = bucket_count as u32 - 1;
            self.table[header + 2] = self.table.len() as u32;
            // An entry is the index of the first region which starts above the first address
            // of its bucket, that is the first region whose start address rounded up to a
            // bucket boundary is in a later bucket.
            let bucket_table = self.table.len();
            self.table
                .resize(bucket_table + bucket_count + 1, end as u32);
            let mut bucket = 0;
            for index in begin..end {
                let slab_offset = self.starts[index] - slab_base;
                let next_bucket =
                    ((slab_offset + ((1u64 << bucket_shift) - 1)) >> bucket_shift) as usize;
                if next_bucket > bucket {
                    self.table[bucket_table + bucket..bucket_table + next_bucket]
                        .fill(index as u32);
                    bucket = next_bucket;
                }
            }
            begin = end;
        }
        debug_assert_eq!(begin, number_of_regions);
        self.slab_count = slab_count;
    }

    /// Returns the number of start addresses which are less than or equal to `vm_addr`.
    #[inline(always)]
    fn count_at_or_below(&self, vm_addr: u64) -> usize {
        match self.count_at_or_below_in_slab(vm_addr) {
            Some(count) => count,
            None => self.count_at_or_below_without_slab(vm_addr),
        }
    }

    /// Same as [`Self::count_at_or_below`] for addresses in a slab with a bucket table, `None`
    /// for all other addresses.
    #[allow(clippy::arithmetic_side_effects)]
    #[inline(always)]
    fn count_at_or_below_in_slab(&self, vm_addr: u64) -> Option<usize> {
        let slab = vm_addr >> Self::SLAB_SHIFT;
        if slab >= self.slab_count {
            return None;
        }
        // Safety:
        // build() created a header for every slab below slab_count, and a bucket table of
        // (last_bucket + 2) entries at bucket_table for each of them. bucket is clamped to
        // last_bucket. All bucket table entries are at most starts.len() and are ascending, so
        // (count < upper_bound) implies that count is a valid index into starts.
        unsafe {
            let header = slab as usize * Self::SLAB_HEADER_LEN;
            let bucket_shift = *self.table.get_unchecked(header);
            let last_bucket = *self.table.get_unchecked(header + 1) as u64;
            let bucket_table = *self.table.get_unchecked(header + 2) as usize;
            let slab_offset = vm_addr & ((1u64 << Self::SLAB_SHIFT) - 1);
            let bucket = (slab_offset >> bucket_shift).min(last_bucket) as usize;
            let lower_bound = *self.table.get_unchecked(bucket_table + bucket) as usize;
            let upper_bound = *self.table.get_unchecked(bucket_table + bucket + 1) as usize;
            if upper_bound - lower_bound > Self::MAX_LINEAR_SCAN {
                return Some(
                    lower_bound
                        + self
                            .starts
                            .get_unchecked(lower_bound..upper_bound)
                            .partition_point(|start| *start <= vm_addr),
                );
            }
            // The answer is in lower_bound..=upper_bound and these are usually equal or one
            // apart.
            let mut count = lower_bound;
            while count < upper_bound && *self.starts.get_unchecked(count) <= vm_addr {
                count += 1;
            }
            Some(count)
        }
    }

    /// Same as [`Self::count_at_or_below`] for addresses in a slab without a bucket table.
    #[inline(never)]
    fn count_at_or_below_without_slab(&self, vm_addr: u64) -> usize {
        if self.sparse {
            self.starts.partition_point(|start| *start <= vm_addr)
        } else {
            // All regions start in a lower slab
            self.starts.len()
        }
    }
}

/// Memory mapping which allows mapping unaligned memory regions.
pub struct UnalignedMemoryMapping {
    /// Common parts
    regions: Box<[MemoryRegion]>,
    /// Finds the region index for a vm_addr
    region_index: RegionIndex,
    /// Cache of recent vm_addr => host memory translations
    cache: UnsafeCell<MappingCache>,
}

impl fmt::Debug for UnalignedMemoryMapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnalignedMemoryMapping")
            .field("regions", &self.regions)
            .field("cache", &self.cache)
            .finish()
    }
}

impl UnalignedMemoryMapping {
    /// Create an uninitialized UnalignedMapping
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    pub unsafe fn new_uninitialized(regions: Vec<MemoryRegion>) -> Self {
        Self {
            regions: regions.into_boxed_slice(),
            region_index: RegionIndex::default(),
            cache: UnsafeCell::new(MappingCache::new()),
        }
    }

    /// Creates a new MemoryMapping structure from the given regions
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    pub unsafe fn new(regions: Vec<MemoryRegion>) -> Result<Self, EbpfError> {
        let mut mapping = Self::new_uninitialized(regions);
        mapping.initialize()?;
        Ok(mapping)
    }

    /// Initialize the memory mapping
    pub fn initialize(&mut self) -> Result<(), EbpfError> {
        self.cache.get_mut().flush();
        // The index must never refer to more regions than there are, and is only populated once
        // the regions are known to be sorted.
        self.region_index.clear();
        self.regions.sort();
        let number_of_regions = self.regions.len();
        for index in 1..number_of_regions {
            let first = &self.regions[index.saturating_sub(1)];
            let second = &self.regions[index];
            if first.vm_addr_range().end > second.vm_addr {
                return Err(EbpfError::InvalidMemoryRegion(index));
            }
        }

        self.region_index
            .build(self.regions.iter().map(|region| region.vm_addr));
        Ok(())
    }

    /// Returns the `MemoryRegion` which may contain the given address.
    #[allow(clippy::arithmetic_side_effects)]
    #[inline(always)]
    pub fn find_region(&self, vm_addr: u64) -> Option<(usize, &MemoryRegion)> {
        let count = self.region_index.count_at_or_below(vm_addr);
        if count == 0 {
            return None;
        }
        let index = count - 1;
        // Safety:
        // count is at most the number of start addresses in the index, which is either 0 or the
        // number of regions: The index is only built in initialize() and regions is a boxed
        // slice, which can not change its length.
        Some((index, unsafe { self.regions.get_unchecked(index) }))
    }

    /// Returns the cached translation of the region which contains `vm_addr`.
    #[inline(always)]
    fn find_cached(&self, vm_addr: u64) -> Option<&MappingCacheEntry> {
        // Safety:
        // &mut references to the mapping cache are only created internally from methods that do not
        // invoke each other and do not return references into the cache. UnalignedMemoryMapping
        // is !Sync, so there is no &mut reference to the cache while the one below is alive.
        unsafe { &*self.cache.get() }.find(vm_addr)
    }

    /// Caches the region which contains `vm_addr` and returns its cache entry.
    ///
    /// This only handles the common case of an address inside of a region and in a slab with a
    /// bucket table, so that it compiles to a leaf function. Returns `None` in all other cases
    /// which have to be handled by [`Self::find_region_and_cache`] instead.
    ///
    /// `vm_addr` must not be in the cache already.
    #[allow(clippy::arithmetic_side_effects)]
    #[inline(always)]
    fn cache_region_in_slab(&self, vm_addr: u64) -> Option<MappingCacheEntry> {
        let count = self.region_index.count_at_or_below_in_slab(vm_addr)?;
        if count == 0 {
            return None;
        }
        // Safety:
        // Same as in find_region()
        let region = unsafe { self.regions.get_unchecked(count - 1) };
        let entry = MappingCacheEntry::new(region);
        if !entry.contains(vm_addr) {
            return None;
        }
        // Safety:
        // Same as in find_cached(), the reference is dropped before returning.
        unsafe { &mut *self.cache.get() }.insert(vm_addr, entry);
        Some(entry)
    }

    /// Returns the `MemoryRegion` which may contain the given address, and caches it if it does.
    ///
    /// `vm_addr` must not be in the cache already.
    #[allow(clippy::arithmetic_side_effects)]
    #[inline(always)]
    fn find_region_and_cache(&self, vm_addr: u64) -> Option<&MemoryRegion> {
        let (_index, region) = self.find_region(vm_addr)?;
        // find_region() only returns regions which start at or below vm_addr
        if vm_addr - region.vm_addr < region.len() as u64 {
            // Safety:
            // Same as in find_cached(), the reference is dropped before returning.
            unsafe { &mut *self.cache.get() }.insert(vm_addr, MappingCacheEntry::new(region));
        }
        Some(region)
    }

    /// Replaces the `MemoryRegion` at the given index
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    #[inline(always)]
    pub unsafe fn replace_region(
        &mut self,
        index: usize,
        region: MemoryRegion,
    ) -> Result<(), EbpfError> {
        self.regions[index] = region;
        self.cache.get_mut().flush();
        Ok(())
    }
}

/// Memory mapping that uses the upper half of an address to identify the
/// underlying memory region.
#[derive(Debug)]
pub struct AlignedMemoryMapping {
    regions: Vec<MemoryRegion>,
    virtual_address_bits: u32,
}

impl AlignedMemoryMapping {
    /// Creates a new initialized MemoryMapping structure from the given regions
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    pub unsafe fn new(regions: Vec<MemoryRegion>, region_size: usize) -> Result<Self, EbpfError> {
        let mut mapping = Self::new_uninitialized(regions, region_size);
        mapping.initialize()?;
        Ok(mapping)
    }

    /// Create an uninitialized MemoryMapping
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    pub unsafe fn new_uninitialized(regions: Vec<MemoryRegion>, region_size: usize) -> Self {
        debug_assert!(region_size.is_multiple_of(2));
        let virtual_address_bits = region_size.trailing_zeros();
        Self {
            regions,
            virtual_address_bits,
        }
    }

    /// Initialize the memory mapping by sorting its regions and filling gaps
    pub fn initialize(&mut self) -> Result<(), EbpfError> {
        static EMPTY_SLICE: &[u8] = &[];
        self.regions.sort();
        let mut expected_region_index = 0;
        while expected_region_index < self.regions.len() {
            let actual_region_index = self
                .regions
                .get(expected_region_index)
                .unwrap()
                .vm_addr
                .checked_shr(self.virtual_address_bits)
                .unwrap_or(0) as usize;
            if actual_region_index > expected_region_index {
                self.regions.insert(
                    expected_region_index,
                    MemoryRegion::new(
                        &raw const *EMPTY_SLICE,
                        (expected_region_index as u64)
                            .checked_shl(self.virtual_address_bits)
                            .unwrap_or(u64::MAX),
                    ),
                );
            } else if actual_region_index < expected_region_index {
                return Err(EbpfError::InvalidMemoryRegion(actual_region_index));
            }
            expected_region_index = expected_region_index.saturating_add(1);
        }

        Ok(())
    }

    /// Returns the `MemoryRegion` which may contain the given address.
    #[inline(always)]
    pub fn find_region(&self, vm_addr: u64) -> Option<(usize, &MemoryRegion)> {
        let index = vm_addr.wrapping_shr(self.virtual_address_bits) as usize;
        if index < self.regions.len() {
            // Safety: bounds check above
            let region = unsafe { self.regions.get_unchecked(index) };
            return Some((index, region));
        }
        None
    }

    /// Replaces the `MemoryRegion` at the given index
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    #[inline(always)]
    pub unsafe fn replace_region(
        &mut self,
        index: usize,
        region: MemoryRegion,
    ) -> Result<(), EbpfError> {
        let begin_index = region
            .vm_addr
            .checked_shr(self.virtual_address_bits)
            .unwrap_or(0) as usize;
        let end_index = region
            .vm_addr
            .saturating_add((region.len() as u64).saturating_sub(1))
            .checked_shr(self.virtual_address_bits)
            .unwrap_or(0) as usize;
        if begin_index != index || end_index != index {
            return Err(EbpfError::InvalidMemoryRegion(index));
        }
        self.regions[index] = region;
        Ok(())
    }
}

/// Common parts of [UnalignedMemoryMapping] and [AlignedMemoryMapping]
pub struct MemoryMapping {
    /// Access violation handler
    access_violation_handler: AccessViolationHandler,
    max_call_depth: i64,
    stack_frame_size: i64,
    /// Executable sbpf_version
    sbpf_version: SBPFVersion,
    initialized: bool,
    /// See [`Self::generation`]
    generation: u64,
    ty: MemoryMappingType,
}

/// Returns a value which no other call in this process returns (and which is never zero)
fn next_generation() -> u64 {
    use std::{
        cell::Cell,
        sync::atomic::{AtomicU64, Ordering},
    };
    // Every thread takes whole blocks from the global counter, so that this stays cheap and
    // does not bounce a cache line between threads which set up mappings concurrently.
    const BLOCK_SIZE: u64 = 1 << 16;
    static NEXT_BLOCK: AtomicU64 = AtomicU64::new(BLOCK_SIZE);
    thread_local! {
        static NEXT: Cell<u64> = const { Cell::new(0) };
    }
    NEXT.with(|next| {
        let mut generation = next.get();
        if generation % BLOCK_SIZE == 0 {
            generation = NEXT_BLOCK.fetch_add(BLOCK_SIZE, Ordering::Relaxed);
        }
        next.set(generation.wrapping_add(1));
        generation
    })
}

impl fmt::Debug for MemoryMapping {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryMapping")
            .field("max_call_depth", &self.max_call_depth)
            .field("stack_frame_size", &self.stack_frame_size)
            .field("sbpf_version", &self.sbpf_version)
            .field("ty", &self.ty)
            .finish()
    }
}

/// Maps virtual memory to host memory.
// The mapping cache is kept inline, boxing it would add an indirection to every memory access.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum MemoryMappingType {
    /// Aligned memory mapping which uses the upper half of an address to
    /// identify the underlying memory region.
    Aligned(AlignedMemoryMapping),
    /// Memory mapping that allows mapping unaligned memory regions.
    Unaligned(UnalignedMemoryMapping),
}

impl MemoryMapping {
    /// Creates a new memory mapping.
    ///
    /// Uses aligned or unaligned memory mapping depending on the value of
    /// `config.aligned_memory_mapping=true`.
    ///
    /// # Safety
    ///
    /// In addition to the requirements of [`MemoryMapping::new_uninitialized`], the provided
    /// `access_violation_handler` must return with its [`MemoryRegion`] unmodified, or initialized
    /// to another equally correct [`MemoryRegion`] as described in the safety invariants for
    /// `new_uninitialized`.
    pub unsafe fn new_with_access_violation_handler(
        regions: Vec<MemoryRegion>,
        config: &Config,
        sbpf_version: SBPFVersion,
        access_violation_handler: AccessViolationHandler,
    ) -> Result<Self, EbpfError> {
        let mut mapping =
            Self::new_uninitialized(regions, config, sbpf_version, access_violation_handler);
        mapping.initialize()?;
        Ok(mapping)
    }

    /// Creates an unitialized memory mapping
    ///
    /// # Safety
    ///
    /// The memory pointed to by the [`MemoryRegion`]s must point to a valid object live for the
    /// duration of this `MemoryMapping`.
    ///
    /// For `MemoryRegion`s marked writable, the memory pointed to by the memory region must accept
    /// arbitrary bytes being overwritten without it resulting in unsoundness (due to e.g. broken
    /// internal type invariants.)
    pub unsafe fn new_uninitialized(
        regions: Vec<MemoryRegion>,
        config: &Config,
        sbpf_version: SBPFVersion,
        access_violation_handler: AccessViolationHandler,
    ) -> Self {
        let ty = if sbpf_version >= SBPFVersion::V4 || config.aligned_memory_mapping {
            MemoryMappingType::Aligned(AlignedMemoryMapping::new_uninitialized(
                regions,
                config.aligned_region_size,
            ))
        } else {
            debug_assert!(
                sbpf_version <= SBPFVersion::V3,
                "SBPFv4 and later versions do not support unaligned memory"
            );
            MemoryMappingType::Unaligned(UnalignedMemoryMapping::new_uninitialized(regions))
        };

        Self {
            access_violation_handler: Box::new(access_violation_handler),
            max_call_depth: config.max_call_depth as i64,
            stack_frame_size: config.stack_frame_size as i64,
            sbpf_version,
            initialized: false,
            generation: next_generation(),
            ty,
        }
    }

    /// Creates a new memory mapping for tests and benches.
    ///
    /// `access_violation_handler` defaults to a function which always returns an error.
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    pub unsafe fn new(
        regions: Vec<MemoryRegion>,
        config: &Config,
        sbpf_version: SBPFVersion,
    ) -> Result<Self, EbpfError> {
        Self::new_with_access_violation_handler(
            regions,
            config,
            sbpf_version,
            Box::new(default_access_violation_handler),
        )
    }

    /// Map virtual memory to host memory.
    #[inline(always)]
    pub fn map(
        &self,
        access_type: AccessType,
        vm_addr: u64,
        len: u64,
    ) -> StableResult<HostBuffer, EbpfError> {
        match self.map_fast(access_type, vm_addr, len) {
            Some(host_buffer) => StableResult::Ok(host_buffer),
            None => StableResult::Err(self.map_error(access_type, vm_addr, len)),
        }
    }

    /// The error for why previous [`MemoryMapping::map_fast`] call returned `None` with the
    /// provided arguments.
    #[cold]
    fn map_error(&self, access_type: AccessType, vm_addr: u64, len: u64) -> EbpfError {
        let region = self.find_region(vm_addr).map(|(_index, region)| region);
        self.generate_access_violation_for(region, access_type, vm_addr, len)
    }

    /// Same as [`MemoryMapping::map`], with simpler ABI.
    #[inline(always)]
    fn map_fast(&self, access_type: AccessType, vm_addr: u64, len: u64) -> Option<HostBuffer> {
        debug_assert!(self.initialized);
        match &self.ty {
            MemoryMappingType::Aligned(inner) => {
                let (_index, region) = inner.find_region(vm_addr)?;
                region.map_fast(access_type, vm_addr, len)
            }
            MemoryMappingType::Unaligned(inner) => match inner.find_cached(vm_addr) {
                Some(entry) => entry.map_fast(access_type, vm_addr, len),
                None => Self::map_fast_cache_miss(inner, access_type, vm_addr, len),
            },
        }
    }

    /// Continuation of [`MemoryMapping::map_fast`] for addresses which are not in the cache.
    // This is out of line and a tail call, so that the callers of map_fast() do not need a stack
    // frame in case of a cache hit. In turn, this only handles what can be done without calling
    // another function and leaves the rest to map_fast_uncommon().
    #[inline(never)]
    fn map_fast_cache_miss(
        mapping: &UnalignedMemoryMapping,
        access_type: AccessType,
        vm_addr: u64,
        len: u64,
    ) -> Option<HostBuffer> {
        match mapping.cache_region_in_slab(vm_addr) {
            Some(entry) => entry.map_fast(access_type, vm_addr, len),
            None => Self::map_fast_uncommon(mapping, access_type, vm_addr, len),
        }
    }

    /// Continuation of [`MemoryMapping::map_fast_cache_miss`] for addresses which are not inside
    /// of a region or need a binary search to find their region.
    #[inline(never)]
    fn map_fast_uncommon(
        mapping: &UnalignedMemoryMapping,
        access_type: AccessType,
        vm_addr: u64,
        len: u64,
    ) -> Option<HostBuffer> {
        mapping
            .find_region_and_cache(vm_addr)?
            .map_fast(access_type, vm_addr, len)
    }

    /// Loads `size_of::<T>()` bytes at the given guest address without invoking the
    /// access_violation_handler.
    ///
    /// Returns `None` if the access is not allowed. [`Self::load_second_attempt`] may still succeed
    /// and will return an appropriate error for the guest.
    #[inline]
    pub fn load_first_attempt<T: Pod + Into<u64>>(&mut self, vm_addr: u64) -> Option<u64> {
        let len = mem::size_of::<T>() as u64;
        debug_assert!(len <= mem::size_of::<u64>() as u64);
        debug_assert!(self.initialized);
        let buf = match &self.ty {
            MemoryMappingType::Aligned(inner) => {
                let (_index, region) = inner.find_region(vm_addr)?;
                region.map_fast(AccessType::Load, vm_addr, len)?
            }
            MemoryMappingType::Unaligned(inner) => match inner.find_cached(vm_addr) {
                Some(entry) => entry.map_fast(AccessType::Load, vm_addr, len)?,
                None => return Self::load_first_attempt_cache_miss::<T>(inner, vm_addr),
            },
        };
        Some(unsafe { ptr::read_unaligned::<T>(buf.ptr().cast()) }.into())
    }

    /// Continuation of [`MemoryMapping::load_first_attempt`], see
    /// [`MemoryMapping::map_fast_cache_miss`].
    #[inline(never)]
    fn load_first_attempt_cache_miss<T: Pod + Into<u64>>(
        mapping: &UnalignedMemoryMapping,
        vm_addr: u64,
    ) -> Option<u64> {
        let len = mem::size_of::<T>() as u64;
        let buf = match mapping.cache_region_in_slab(vm_addr) {
            Some(entry) => entry.map_fast(AccessType::Load, vm_addr, len),
            None => Self::map_fast_uncommon(mapping, AccessType::Load, vm_addr, len),
        }?;
        Some(unsafe { ptr::read_unaligned::<T>(buf.ptr().cast()) }.into())
    }

    /// Stores `value` at the given guest address without invoking the access_violation_handler.
    ///
    /// Returns `true` if store succeeded. [`Self::store_second_attempt`] may still succeed even if
    /// `false` is returned.
    #[inline]
    pub fn store_first_attempt<T: Pod>(&mut self, value: T, vm_addr: u64) -> bool {
        let len = mem::size_of::<T>() as u64;
        debug_assert!(len <= mem::size_of::<u64>() as u64);
        debug_assert!(self.initialized);
        let buf = match &self.ty {
            MemoryMappingType::Aligned(inner) => inner
                .find_region(vm_addr)
                .and_then(|(_index, region)| region.map_fast(AccessType::Store, vm_addr, len)),
            MemoryMappingType::Unaligned(inner) => match inner.find_cached(vm_addr) {
                Some(entry) => entry.map_fast(AccessType::Store, vm_addr, len),
                None => return Self::store_first_attempt_cache_miss(inner, value, vm_addr),
            },
        };
        let Some(buf) = buf else {
            return false;
        };
        unsafe { ptr::write_unaligned::<T>(buf.ptr_mut().cast(), value) };
        true
    }

    /// Continuation of [`MemoryMapping::store_first_attempt`], see
    /// [`MemoryMapping::map_fast_cache_miss`].
    #[inline(never)]
    fn store_first_attempt_cache_miss<T: Pod>(
        mapping: &UnalignedMemoryMapping,
        value: T,
        vm_addr: u64,
    ) -> bool {
        let len = mem::size_of::<T>() as u64;
        let Some(buf) = (match mapping.cache_region_in_slab(vm_addr) {
            Some(entry) => entry.map_fast(AccessType::Store, vm_addr, len),
            None => Self::map_fast_uncommon(mapping, AccessType::Store, vm_addr, len),
        }) else {
            return false;
        };
        unsafe { ptr::write_unaligned::<T>(buf.ptr_mut().cast(), value) };
        true
    }

    /// Invokes access_violation_handler then loads `size_of::<T>()` bytes at the given guest address.
    #[cold]
    #[inline(never)]
    pub fn load_second_attempt<T: Pod + Into<u64>, C: ContextObject>(
        &mut self,
        vm_addr: u64,
        mut vm: EncryptedHostAddressToEbpfVm<C>,
    ) {
        unsafe {
            // SAFETY: Sound under the stacked lifetimes model – we've only one `VmAddress`.
            vm.with_vm(|vm| {
                let len = mem::size_of::<T>() as u64;
                debug_assert!(len <= mem::size_of::<u64>() as u64);
                debug_assert!(self.initialized);
                vm.program_result = match invoke_access_violation_handler_then_map(
                    vm.context(),
                    AccessType::Load,
                    vm_addr,
                    len,
                ) {
                    StableResult::Err(e) => ProgramResult::Err(e),
                    StableResult::Ok(buf) => {
                        ProgramResult::Ok(ptr::read_unaligned::<T>(buf.ptr().cast()).into())
                    }
                };
            })
        }
    }

    /// Invokes access_violation_handler then stores `value` at the given guest address.
    #[cold]
    #[inline(never)]
    pub fn store_second_attempt<T: Pod, C: ContextObject>(
        &mut self,
        value: T,
        vm_addr: u64,
        mut vm: EncryptedHostAddressToEbpfVm<C>,
    ) {
        unsafe {
            // SAFETY: Sound under the stacked lifetimes model – we've only one `VmAddress`.
            vm.with_vm(|vm| {
                let len = mem::size_of::<T>() as u64;
                debug_assert!(len <= mem::size_of::<u64>() as u64);
                debug_assert!(self.initialized);
                vm.program_result = match invoke_access_violation_handler_then_map(
                    vm.context(),
                    AccessType::Store,
                    vm_addr,
                    len,
                ) {
                    StableResult::Err(e) => ProgramResult::Err(e),
                    StableResult::Ok(buf) => {
                        ptr::write_unaligned::<T>(buf.ptr_mut().cast(), value);
                        StableResult::Ok(0)
                    }
                };
            })
        }
    }

    /// Returns the `MemoryRegion` which may contain the given address.
    #[inline(always)]
    pub fn find_region(&self, vm_addr: u64) -> Option<(usize, &MemoryRegion)> {
        debug_assert!(self.initialized);
        match &self.ty {
            MemoryMappingType::Aligned(inner) => inner.find_region(vm_addr),
            MemoryMappingType::Unaligned(inner) => inner.find_region(vm_addr),
        }
    }

    /// Describes the writable region which starts exactly at `vm_start` for the JIT's inline
    /// memory accesses, as `(host address of its first byte, length in bytes)`.
    ///
    /// The returned range is a subset of what [`Self::map_fast`] accepts for both
    /// [`AccessType::Load`] and [`AccessType::Store`]: every access `[vm_addr, vm_addr + n)`
    /// inside `[vm_start, vm_start + length)` would be resolved by [`Self::find_region`] to this
    /// very region, pass the writability check and stay inside its host buffer. A length of
    /// zero is returned if there is no such region (missing, read-only, empty, or the mapping
    /// is not initialized), which sends every access to the checked path.
    ///
    /// `index_hint` remembers where the region was found the last time.
    #[cfg_attr(
        not(all(feature = "jit", not(target_os = "windows"), target_arch = "x86_64")),
        allow(dead_code)
    )]
    #[inline]
    pub(crate) fn direct_access_region(&self, vm_start: u64, index_hint: &mut usize) -> (u64, u64) {
        const NONE: (u64, u64) = (0, 0);
        if !self.initialized {
            return NONE;
        }
        let (region, max_len) = match &self.ty {
            MemoryMappingType::Aligned(inner) => {
                // `AlignedMemoryMapping::find_region` selects the region by the upper bits of
                // the address alone, so the region must sit in the slot of `vm_start` and only
                // the addresses up to the end of that slot belong to it.
                let bits = inner.virtual_address_bits;
                if bits >= u64::BITS {
                    return NONE;
                }
                let index = vm_start.wrapping_shr(bits) as usize;
                *index_hint = index;
                let Some(region) = inner.regions.get(index) else {
                    return NONE;
                };
                let slot_size = 1u64.wrapping_shl(bits);
                (
                    region,
                    slot_size.wrapping_sub(vm_start & slot_size.wrapping_sub(1)),
                )
            }
            MemoryMappingType::Unaligned(inner) => {
                // `UnalignedMemoryMapping::find_region` selects the last region (in sorted
                // order) which starts at or below the address.
                let regions = &inner.regions;
                let next_start = |index: usize| {
                    regions
                        .get(index.wrapping_add(1))
                        .map_or(u64::MAX, |next| next.vm_addr)
                };
                let mut index = *index_hint;
                if !regions.get(index).is_some_and(|region| {
                    region.vm_addr == vm_start && next_start(index) > vm_start
                }) {
                    let Some(found) = regions
                        .partition_point(|region| region.vm_addr <= vm_start)
                        .checked_sub(1)
                    else {
                        return NONE;
                    };
                    index = found;
                    *index_hint = index;
                }
                // Safety: both branches above leave an in bounds index
                let region = &regions[index];
                // The region index of `UnalignedMemoryMapping::find_region` must agree
                debug_assert_eq!(
                    inner.find_region(vm_start).map(|(index, _region)| index),
                    Some(index)
                );
                (region, next_start(index).saturating_sub(vm_start))
            }
        };
        match region.host {
            HostBuffer::Mutable(host) if region.vm_addr == vm_start => (
                host.cast::<u8>().expose_provenance() as u64,
                (host.len() as u64).min(max_len),
            ),
            _ => NONE,
        }
    }

    /// Returns the `MemoryRegion`s in this mapping.
    #[inline(always)]
    pub fn get_regions(&self) -> &[MemoryRegion] {
        match &self.ty {
            MemoryMappingType::Aligned(inner) => &inner.regions,
            MemoryMappingType::Unaligned(inner) => &inner.regions,
        }
    }

    /// Returns the [`MemoryRegion`]s as mutable.
    ///
    /// Modifying the regions might break the initialization constraints, so this function
    /// uninitializes the mapping. The memory mappings must be initialized
    /// again with [`Self::initialize`] before further use.
    pub fn get_regions_mut(&mut self) -> &mut [MemoryRegion] {
        self.initialized = false;
        self.generation = next_generation();

        let regions = match &mut self.ty {
            MemoryMappingType::Aligned(inner) => inner.regions.as_mut_slice(),
            MemoryMappingType::Unaligned(inner) => {
                // The cache holds copies of the regions, which are about to change.
                inner.cache.get_mut().flush();
                &mut inner.regions
            }
        };

        regions
    }

    /// Replaces the `MemoryRegion` at the given index
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    #[inline(always)]
    pub unsafe fn replace_region(
        &mut self,
        index: usize,
        region: MemoryRegion,
    ) -> Result<(), EbpfError> {
        debug_assert!(self.initialized);
        let regions = self.get_regions();
        let next_region_start = regions
            .get(index.saturating_add(1))
            .map_or(u64::MAX, |next_region| next_region.vm_addr);
        if index >= regions.len()
            || regions[index].vm_addr != region.vm_addr
            || region.vm_addr_range().end > next_region_start
        {
            return Err(EbpfError::InvalidMemoryRegion(index));
        }
        self.generation = next_generation();
        match &mut self.ty {
            MemoryMappingType::Aligned(inner) => inner.replace_region(index, region),
            MemoryMappingType::Unaligned(inner) => inner.replace_region(index, region),
        }
    }

    /// Initialize the MemoryMapping
    pub fn initialize(&mut self) -> Result<(), EbpfError> {
        self.generation = next_generation();
        let result = match &mut self.ty {
            MemoryMappingType::Aligned(inner) => inner.initialize(),
            MemoryMappingType::Unaligned(inner) => inner.initialize(),
        };
        self.initialized = result.is_ok();
        result
    }

    /// Identifies the state of the regions of this mapping.
    ///
    /// The value changes with everything which can change which host memory a guest address
    /// maps to or whether it may be accessed: [`Self::initialize`], [`Self::replace_region`]
    /// (which is also how a region modified by the [`AccessViolationHandler`] gets back into
    /// the mapping) and [`Self::get_regions_mut`] (the only way to reach a
    /// [`MemoryRegion::redirect`] or [`MemoryRegion::make_immutable`] of a region inside of a
    /// mapping; the mapping stays uninitialized until the next [`Self::initialize`]). No two
    /// states of any two mappings in the process share a value, thus a mapping which is
    /// replaced wholesale by another one is told apart as well.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Offset of the field behind [`Self::generation`] for the JIT
    #[cfg(all(feature = "jit", not(target_os = "windows"), target_arch = "x86_64"))]
    pub(crate) const GENERATION_OFFSET: usize = mem::offset_of!(MemoryMapping, generation);

    #[cold]
    #[inline(never)]
    fn generate_access_violation_for(
        &self,
        region: Option<&MemoryRegion>,
        access_type: AccessType,
        vm_addr: u64,
        len: u64,
    ) -> EbpfError {
        let stack_frame = (vm_addr as i64)
            .saturating_sub(ebpf::MM_STACK_START as i64)
            .checked_div(self.stack_frame_size)
            .unwrap_or(0);
        if !self.sbpf_version.manual_stack_frame_bump()
            && (-1..self.max_call_depth.saturating_add(1)).contains(&stack_frame)
        {
            EbpfError::StackAccessViolation(access_type, vm_addr, len, stack_frame)
        } else {
            let region_name = match vm_addr & (!ebpf::MM_BYTECODE_START.saturating_sub(1)) {
                _ if region.map(|r| r.vm_addr_range().contains(&vm_addr)) != Some(true) => {
                    "unallocated"
                }
                ebpf::MM_BYTECODE_START => "program",
                ebpf::MM_STACK_START => "stack",
                ebpf::MM_HEAP_START => "heap",
                ebpf::MM_INPUT_START => "input",
                _ => "allocated",
            };
            EbpfError::AccessViolation(access_type, vm_addr, len, region_name)
        }
    }
}

// `#[cold]`, `#[inline(never)]` have been experimentally determined to improve mapping function
// throughput.
// In the future using a `rust-cold` calling convention would help this further.
#[cold]
#[inline(never)]
fn invoke_access_violation_handler_then_map<C: ContextObject>(
    context_object: &mut C,
    access_type: AccessType,
    vm_addr: u64,
    len: u64,
) -> StableResult<HostBuffer, EbpfError> {
    let memory_mapping = unsafe { context_object.active_mapping_ptr().as_mut() };
    let regions = memory_mapping.get_regions();
    let Some((region_index, region)) = memory_mapping.find_region(vm_addr) else {
        debug_assert!(memory_mapping.find_region(vm_addr).is_none());
        return StableResult::Err(memory_mapping.generate_access_violation_for(
            None,
            access_type,
            vm_addr,
            len,
        ));
    };
    let mut region = region.clone();
    let max_len = regions
        .get(region_index.saturating_add(1))
        .map_or(u64::MAX, |next_region| next_region.vm_addr)
        .saturating_sub(region.vm_addr);
    (memory_mapping.access_violation_handler)(
        context_object,
        &mut region,
        max_len,
        access_type,
        vm_addr,
        len,
    );
    let memory_mapping = unsafe { context_object.active_mapping_ptr().as_mut() };
    if region.host_buffer().is_mutable() || access_type != AccessType::Store {
        if let Some(host_buffer) = region.vm_to_host_buffer(vm_addr, len) {
            if let Err(err) = unsafe { memory_mapping.replace_region(region_index, region) } {
                return StableResult::Err(err);
            }
            return StableResult::Ok(host_buffer);
        }
    }
    // The handler did not change the region in the mapping, so the original one still applies.
    let region = memory_mapping.get_regions().get(region_index);
    StableResult::Err(memory_mapping.generate_access_violation_for(
        region,
        access_type,
        vm_addr,
        len,
    ))
}

/// Map virtual memory to host memory and potentially call the [AccessViolationHandler].
///
/// This requires the [MemoryMapping] to be mutable and
/// can cause previously translated addresses to become invalid.
pub fn map_with_access_violation_handler<C: ContextObject>(
    context_object: &mut C,
    access_type: AccessType,
    vm_addr: u64,
    len: u64,
) -> StableResult<HostBuffer, EbpfError> {
    let memory_mapping = unsafe { context_object.active_mapping_ptr().as_mut() };
    if let Some(host_buffer) = memory_mapping.map_fast(access_type, vm_addr, len) {
        return StableResult::Ok(host_buffer);
    }
    // The slow path is out of line, so that the code in there doesn't make the callers of the
    // fast path save and restore registers they otherwise do not need to. Note, that a single
    // call site for the cold path matters. Split it up and LLVM merges their results with the
    // fast path's through the stack.
    invoke_access_violation_handler_then_map(context_object, access_type, vm_addr, len)
}

/// Copy of the parts of a non-empty [MemoryRegion] which are needed to translate an access.
#[derive(Debug, Clone, Copy)]
struct MappingCacheEntry {
    /// Start virtual address of the region
    vm_addr: u64,
    /// Length of the region in bytes, 0 if the entry is unused
    len: u64,
    /// Start host address of the region
    host: *mut u8,
    /// The region is writable
    writable: bool,
}

impl MappingCacheEntry {
    /// An entry which does not match any address
    const EMPTY: Self = Self {
        vm_addr: 0,
        len: 0,
        host: ptr::null_mut(),
        writable: false,
    };

    #[inline(always)]
    fn new(region: &MemoryRegion) -> Self {
        let (host, len, writable) = match region.host {
            HostBuffer::Immutable(host) => (host.cast::<u8>().cast_mut(), host.len(), false),
            HostBuffer::Mutable(host) => (host.cast::<u8>(), host.len(), true),
        };
        Self {
            vm_addr: region.vm_addr,
            len: len as u64,
            host,
            writable,
        }
    }

    /// `true` if `vm_addr` is inside of the cached region.
    #[inline(always)]
    fn contains(&self, vm_addr: u64) -> bool {
        vm_addr.wrapping_sub(self.vm_addr) < self.len
    }

    /// Same as [`MemoryRegion::map_fast`] of the cached region.
    ///
    /// `vm_addr` must be inside of the cached region, see [`Self::contains`].
    #[allow(clippy::arithmetic_side_effects)]
    #[inline(always)]
    fn map_fast(&self, access_type: AccessType, vm_addr: u64, len: u64) -> Option<HostBuffer> {
        debug_assert!(self.contains(vm_addr));
        let begin_offset = vm_addr.wrapping_sub(self.vm_addr);
        // begin_offset < self.len, so this neither overflows nor does begin_offset + len if the
        // access is in bounds.
        if len > self.len - begin_offset || (access_type == AccessType::Store && !self.writable) {
            return None;
        }
        // Safety:
        // Same contract as in HostBuffer::get(): begin_offset..begin_offset + len was checked to
        // be within the host buffer of the region.
        let host = unsafe { self.host.add(begin_offset as usize) };
        Some(if self.writable {
            HostBuffer::Mutable(ptr::slice_from_raw_parts_mut(host, len as usize))
        } else {
            HostBuffer::Immutable(ptr::slice_from_raw_parts(host, len as usize))
        })
    }
}

/// Small set associative cache used to speed up unaligned memory mapping.
///
/// The set of an address is selected by the low bits of its 4 GiB slab number, so the rodata,
/// stack, heap and input sections do not evict each other.
#[derive(Debug)]
struct MappingCache {
    // The cached entries.
    sets: [[MappingCacheEntry; MappingCache::WAYS]; MappingCache::SETS],
    // The way of every set which is replaced by the next insertion.
    //
    // Sets are filled front to back, so that find() can always scan forward and sets which only
    // ever hold one region (such as the stack and the heap) hit on the first comparison.
    victims: [u8; MappingCache::SETS],
}

impl MappingCache {
    // both must be a power of two
    const SETS: usize = 8;
    const WAYS: usize = 4;

    fn new() -> MappingCache {
        MappingCache {
            sets: [[MappingCacheEntry::EMPTY; MappingCache::WAYS]; MappingCache::SETS],
            victims: [0; MappingCache::SETS],
        }
    }

    #[inline(always)]
    fn set_index(vm_addr: u64) -> usize {
        (vm_addr >> RegionIndex::SLAB_SHIFT) as usize % Self::SETS
    }

    /// Returns the entry of the region which contains `vm_addr`.
    #[inline(always)]
    fn find(&self, vm_addr: u64) -> Option<&MappingCacheEntry> {
        // Safety:
        // set_index() is guaranteed to be between 0..Self::SETS
        let set = unsafe { self.sets.get_unchecked(Self::set_index(vm_addr)) };
        set.iter().find(|entry| entry.contains(vm_addr))
    }

    /// Inserts the entry of the region which contains `vm_addr`, evicting the least recently
    /// inserted entry of its set.
    ///
    /// `vm_addr` must not be in the cache already.
    #[inline(always)]
    fn insert(&mut self, vm_addr: u64, entry: MappingCacheEntry) {
        const _: () = assert!(MappingCache::WAYS.is_power_of_two() && MappingCache::WAYS <= 128);
        debug_assert!(entry.contains(vm_addr));
        // A region which spans multiple slabs is cached in the set of every slab it is accessed
        // in, find() only looks into the set of the accessed address.
        let set_index = Self::set_index(vm_addr);
        // Safety:
        // set_index is guaranteed to be between 0..Self::SETS and
        // victim is guaranteed to be between 0..Self::WAYS
        unsafe {
            let victim = self.victims.get_unchecked_mut(set_index);
            *self
                .sets
                .get_unchecked_mut(set_index)
                .get_unchecked_mut(*victim as usize) = entry;
            *victim = victim.wrapping_add(1) & (Self::WAYS as u8).wrapping_sub(1);
        }
    }

    #[inline]
    fn flush(&mut self) {
        self.sets = [[MappingCacheEntry::EMPTY; MappingCache::WAYS]; MappingCache::SETS];
        self.victims = [0; MappingCache::SETS];
    }
}

#[cfg(test)]
mod test {
    use crate::{
        assert_error, ebpf::MM_REGION_SIZE, program::BuiltinProgram, test_utils::TestContextObject,
        vm::EbpfVm,
    };
    use rand::{rngs::SmallRng, seq::SliceRandom, Rng, SeedableRng};
    use std::{cell::RefCell, rc::Rc};

    use super::*;

    /// Reference for `RegionIndex::count_at_or_below` and thus for `find_region`.
    fn reference_count_at_or_below(starts: &[u64], vm_addr: u64) -> usize {
        starts.iter().filter(|start| **start <= vm_addr).count()
    }

    /// Reference for `MemoryMapping::find_region` of an unaligned mapping: a linear scan.
    fn reference_find_region(
        regions: &[MemoryRegion],
        vm_addr: u64,
    ) -> Option<(usize, &MemoryRegion)> {
        regions
            .iter()
            .enumerate()
            .rfind(|(_index, region)| region.vm_addr <= vm_addr)
    }

    /// Reference for `MemoryMapping::map_fast` of an unaligned mapping, without any cache.
    #[allow(clippy::arithmetic_side_effects)]
    fn reference_map(
        regions: &[MemoryRegion],
        access_type: AccessType,
        vm_addr: u64,
        len: u64,
    ) -> Option<HostBuffer> {
        let (_index, region) = reference_find_region(regions, vm_addr)?;
        if access_type == AccessType::Store && !region.host_buffer().is_mutable() {
            return None;
        }
        let begin_offset = vm_addr - region.vm_addr;
        let end_offset = begin_offset.checked_add(len)?;
        if end_offset > region.len() as u64 {
            return None;
        }
        Some(match region.host_buffer() {
            HostBuffer::Immutable(host) => HostBuffer::Immutable(ptr::slice_from_raw_parts(
                host.cast::<u8>().wrapping_add(begin_offset as usize),
                len as usize,
            )),
            HostBuffer::Mutable(host) => HostBuffer::Mutable(ptr::slice_from_raw_parts_mut(
                host.cast::<u8>().wrapping_add(begin_offset as usize),
                len as usize,
            )),
        })
    }

    /// Asserts that `mapping` behaves like the reference for the given access.
    #[allow(clippy::arithmetic_side_effects)]
    fn assert_matches_reference(
        mapping: &mut MemoryMapping,
        access_type: AccessType,
        vm_addr: u64,
        len: u64,
    ) {
        let regions = mapping.get_regions();
        let expected_region = reference_find_region(regions, vm_addr);
        assert_eq!(
            mapping
                .find_region(vm_addr)
                .map(|(index, region)| (index, ptr::from_ref(region))),
            expected_region.map(|(index, region)| (index, ptr::from_ref(region))),
            "find_region({vm_addr:#x}) in {regions:#?}",
        );
        let expected = reference_map(regions, access_type, vm_addr, len);
        match (mapping.map(access_type, vm_addr, len), expected) {
            (StableResult::Ok(actual), Some(expected)) => assert_eq!(actual, expected),
            (StableResult::Err(actual), None) => {
                let expected = mapping.generate_access_violation_for(
                    expected_region.map(|(_index, region)| region),
                    access_type,
                    vm_addr,
                    len,
                );
                assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
            }
            (actual, expected) => panic!(
                "map({:?}, {:#x}, {}) returned {:?} instead of {:?} in {:#?}",
                access_type, vm_addr, len, actual, expected, regions
            ),
        }

        macro_rules! check_first_attempt {
            ($ty:ty) => {
                let size = mem::size_of::<$ty>() as u64;
                let value = (vm_addr ^ len).wrapping_mul(0x9E3779B97F4A7C15) as $ty;
                let expected = reference_map(mapping.get_regions(), access_type, vm_addr, size);
                match access_type {
                    AccessType::Load => assert_eq!(
                        mapping.load_first_attempt::<$ty>(vm_addr),
                        expected.map(|host_buffer| unsafe {
                            ptr::read_unaligned::<$ty>(host_buffer.ptr().cast()) as u64
                        }),
                        "load_first_attempt::<{}>({vm_addr:#x})",
                        stringify!($ty),
                    ),
                    AccessType::Store => {
                        assert_eq!(
                            mapping.store_first_attempt::<$ty>(value, vm_addr),
                            expected.is_some(),
                            "store_first_attempt::<{}>({vm_addr:#x})",
                            stringify!($ty),
                        );
                        if let Some(host_buffer) = expected {
                            assert_eq!(
                                unsafe { ptr::read_unaligned::<$ty>(host_buffer.ptr().cast()) },
                                value
                            );
                        }
                    }
                }
            };
        }
        match len % 4 {
            0 => {
                check_first_attempt!(u8);
            }
            1 => {
                check_first_attempt!(u16);
            }
            2 => {
                check_first_attempt!(u32);
            }
            _ => {
                check_first_attempt!(u64);
            }
        }
    }

    /// Asserts that `MemoryMapping::direct_access_region` only describes what the reference
    /// (and thus `find_region` and `map`) resolves to the very same host memory for loads and
    /// stores, and that it does describe every writable region which is asked for by its start.
    #[allow(clippy::arithmetic_side_effects)]
    fn assert_direct_access_matches_reference(mapping: &MemoryMapping, prng: &mut SmallRng) {
        let regions = mapping.get_regions();
        let mut vm_starts = vec![0, ebpf::MM_STACK_START, ebpf::MM_HEAP_START, u64::MAX];
        for region in regions.iter() {
            vm_starts.extend([
                region.vm_addr,
                region.vm_addr.wrapping_add(1),
                region.vm_addr.wrapping_sub(1),
            ]);
        }
        for vm_start in vm_starts {
            // Stale, fresh and out of bounds hints must all give the same answer
            let mut results = [0, prng.gen_range(0..regions.len() + 2), usize::MAX].map(|hint| {
                let mut hint = hint;
                let result = mapping.direct_access_region(vm_start, &mut hint);
                (result, mapping.direct_access_region(vm_start, &mut hint))
            });
            results.sort();
            assert_eq!(results[0], results[2]);
            assert_eq!(results[0].0, results[0].1);
            let (host_start, direct_len) = results[0].0;
            let expected_region = reference_find_region(regions, vm_start)
                .filter(|(_index, region)| {
                    region.vm_addr == vm_start && region.host_buffer().is_mutable()
                })
                .map(|(index, region)| {
                    let next_start = regions.get(index + 1).map_or(u64::MAX, |next| next.vm_addr);
                    (
                        region.host_buffer().ptr().cast::<u8>() as u64,
                        (region.len() as u64).min(next_start - vm_start),
                    )
                });
            match expected_region {
                Some((expected_host_start, expected_len)) if expected_len > 0 => {
                    assert_eq!(
                        (host_start, direct_len),
                        (expected_host_start, expected_len)
                    );
                }
                _ => assert_eq!(direct_len, 0),
            }
            if direct_len == 0 {
                continue;
            }
            let (region_index, _region) = mapping.find_region(vm_start).unwrap();
            let mut offsets = vec![0, direct_len / 2, direct_len - 1];
            offsets.extend((1..=8).map(|distance| direct_len.saturating_sub(distance)));
            offsets.extend((0..8).map(|_| prng.gen_range(0..direct_len)));
            for offset in offsets {
                let vm_addr = vm_start + offset;
                assert_eq!(
                    mapping.find_region(vm_addr).map(|(index, _region)| index),
                    Some(region_index)
                );
                for len in [1, 2, 4, 8] {
                    for access_type in [AccessType::Load, AccessType::Store] {
                        let expected = reference_map(regions, access_type, vm_addr, len);
                        if offset + len <= direct_len {
                            let expected = expected.unwrap();
                            assert_eq!(expected.ptr().cast::<u8>() as u64, host_start + offset);
                            let StableResult::Ok(actual) = mapping.map(access_type, vm_addr, len)
                            else {
                                panic!("map({:?}, {:#x}, {}) failed", access_type, vm_addr, len);
                            };
                            assert_eq!(actual, expected);
                        }
                    }
                }
            }
        }
    }

    /// Generates sorted region start addresses in various arrangements.
    #[allow(clippy::arithmetic_side_effects)]
    fn generate_region_starts(prng: &mut SmallRng) -> Vec<u64> {
        let number_of_regions = match prng.gen_range(0..8) {
            0 => prng.gen_range(0..4),
            1 => prng.gen_range(100..300),
            _ => prng.gen_range(1..70),
        };
        let mut starts = Vec::with_capacity(number_of_regions);
        let mut vm_addr = match prng.gen_range(0..8) {
            0 => 0,
            1 => ebpf::MM_INPUT_START,
            2 => prng.gen::<u64>(),
            3 => u64::MAX - prng.gen_range(0..1u64 << 34),
            _ => prng.gen_range(0..1u64 << 34),
        };
        let typical_gap_bits = prng.gen_range(0..24);
        while starts.len() < number_of_regions {
            starts.push(vm_addr);
            let gap = match prng.gen_range(0..24) {
                // Regions without a length may start at the same address
                0 => 0,
                // Next slab
                1 => (1 << 32) - (vm_addr & 0xFFFF_FFFF),
                // Just below the next slab, so that the region can span the slab boundary
                5 => ((1u64 << 32) - (vm_addr & 0xFFFF_FFFF))
                    .saturating_sub(prng.gen_range(1..40))
                    .max(1),
                // Skips some slabs
                2 => prng.gen_range(0..1u64 << 35),
                // Far away
                3 if prng.gen_range(0..8) == 0 => prng.gen::<u64>() >> prng.gen_range(1..32),
                // A run of tiny regions which ends up in one bucket
                4 => {
                    for _ in 0..prng.gen_range(1..24) {
                        if starts.len() < number_of_regions {
                            vm_addr = vm_addr.saturating_add(prng.gen_range(0..3));
                            starts.push(vm_addr);
                        }
                    }
                    1
                }
                _ => prng.gen_range(1..=1u64 << typical_gap_bits),
            };
            let Some(next_vm_addr) = vm_addr.checked_add(gap) else {
                break;
            };
            vm_addr = next_vm_addr;
        }
        starts
    }

    /// Generates addresses at and around region boundaries, bucket boundaries, slab boundaries
    /// and in gaps.
    #[allow(clippy::arithmetic_side_effects)]
    fn generate_probe_addresses(prng: &mut SmallRng, starts: &[u64]) -> Vec<u64> {
        let mut vm_addrs = vec![0, 1, u64::MAX - 1, u64::MAX];
        for start in starts.iter() {
            for distance in [0, 1, 2, 7, 8, 9, 63, 64, 65] {
                vm_addrs.push(start.saturating_sub(distance));
                vm_addrs.push(start.saturating_add(distance));
            }
            let slab = start >> 32 << 32;
            vm_addrs.extend([
                slab.saturating_sub(1),
                slab,
                slab.saturating_add(u32::MAX as u64),
            ]);
            let boundary = start >> prng.gen_range(0..32) << prng.gen_range(0..32);
            vm_addrs.extend([
                boundary.saturating_sub(1),
                boundary,
                boundary.saturating_add(1),
            ]);
        }
        let first = starts.first().copied().unwrap_or(0);
        let last = starts.last().copied().unwrap_or(u64::MAX);
        for _ in 0..starts.len() * 4 + 16 {
            vm_addrs.push(prng.gen_range(first..=last));
            vm_addrs.push(prng.gen_range(first..=last.saturating_add(1 << 33)));
            vm_addrs.push(prng.gen::<u64>() >> prng.gen_range(0..40));
        }
        vm_addrs
    }

    #[test]
    #[allow(clippy::arithmetic_side_effects)]
    fn test_region_index_differential() {
        let mut prng = SmallRng::seed_from_u64(0x5B9F);
        let mut index = RegionIndex::default();
        assert_eq!(index.count_at_or_below(0), 0);
        assert_eq!(index.count_at_or_below(u64::MAX), 0);
        let (mut dense, mut sparse) = (0, 0);
        for _ in 0..3000 {
            let starts = generate_region_starts(&mut prng);
            // The index is reused, as it is by MemoryMapping::initialize()
            index.build(starts.iter().copied());
            if index.sparse {
                sparse += 1;
            } else {
                dense += 1;
            }
            for vm_addr in generate_probe_addresses(&mut prng, &starts) {
                assert_eq!(
                    index.count_at_or_below(vm_addr),
                    reference_count_at_or_below(&starts, vm_addr),
                    "vm_addr={vm_addr:#x} starts={starts:#x?}",
                );
            }
        }
        // Both kinds of lookup must have been covered
        assert!(
            dense > 500 && sparse > 500,
            "dense={} sparse={}",
            dense,
            sparse
        );

        index.clear();
        assert_eq!(index.count_at_or_below(0), 0);
        assert_eq!(index.count_at_or_below(u64::MAX), 0);
    }

    #[test]
    #[allow(clippy::arithmetic_side_effects)]
    fn test_region_index_layouts() {
        let mut index = RegionIndex::default();
        let check = |index: &RegionIndex, starts: &[u64]| {
            let mut vm_addrs = vec![0, u64::MAX];
            for start in starts.iter() {
                vm_addrs.extend([start.saturating_sub(1), *start, start.saturating_add(1)]);
                vm_addrs.extend((0..=64).map(|shift| start.saturating_add(1u64 << (shift % 64))));
            }
            for vm_addr in vm_addrs {
                assert_eq!(
                    index.count_at_or_below(vm_addr),
                    reference_count_at_or_below(starts, vm_addr),
                    "vm_addr={vm_addr:#x} starts={starts:#x?}",
                );
            }
        };

        // The layout of a program with 30 accounts
        let mut starts = vec![0, ebpf::MM_STACK_START, ebpf::MM_HEAP_START];
        for account in 0..30 {
            starts.push(ebpf::MM_INPUT_START + account * 11360);
            starts.push(ebpf::MM_INPUT_START + account * 11360 + 96);
        }
        starts.push(ebpf::MM_INPUT_START + 30 * 11360);
        index.build(starts.iter().copied());
        assert!(!index.sparse);
        assert_eq!(index.slab_count, 5);
        check(&index, &starts);

        // More regions in one bucket than are scanned linearly, and one far away in the same slab
        let mut starts = (0..100)
            .map(|i| ebpf::MM_INPUT_START + i * 3)
            .collect::<Vec<_>>();
        starts.push(ebpf::MM_INPUT_START + 0xFFFF_FFFF);
        index.build(starts.iter().copied());
        assert!(!index.sparse);
        check(&index, &starts);

        // Every region starts at the same address
        let starts = [ebpf::MM_STACK_START + 5; 9];
        index.build(starts.iter().copied());
        assert!(!index.sparse);
        check(&index, &starts);

        // A single region, first and last address of a slab
        for start in [0, 1, u32::MAX as u64, 1 << 32, (8 << 32) - 1] {
            index.build(std::iter::once(start));
            assert!(!index.sparse);
            check(&index, &[start]);
        }

        // Too sparse for slab tables
        for starts in [
            vec![10 << 32],
            vec![u64::MAX],
            vec![0, u64::MAX],
            vec![0, 1 << 32, 2 << 32, u64::MAX - 1, u64::MAX, u64::MAX],
        ] {
            index.build(starts.iter().copied());
            assert!(index.sparse);
            assert_eq!(index.slab_count, 0);
            check(&index, &starts);
        }
    }

    #[test]
    #[allow(clippy::arithmetic_side_effects)]
    fn test_mapping_cache() {
        let mut cache = MappingCache::new();
        let mut backing = [0u8; 64];
        let mut region = |vm_addr: u64, len: usize, writable: bool| {
            if writable {
                MemoryRegion::new(&raw mut backing[..len], vm_addr)
            } else {
                MemoryRegion::new(&raw const backing[..len], vm_addr)
            }
        };
        let find = |cache: &MappingCache, vm_addr: u64| {
            cache.find(vm_addr).map(|entry| (entry.vm_addr, entry.len))
        };
        assert_eq!(find(&cache, 0), None);
        assert_eq!(find(&cache, u64::MAX), None);

        // Entries only match the addresses inside of their region
        cache.insert(
            ebpf::MM_STACK_START + 10,
            MappingCacheEntry::new(&region(ebpf::MM_STACK_START + 10, 10, true)),
        );
        assert_eq!(find(&cache, ebpf::MM_STACK_START + 9), None);
        assert_eq!(
            find(&cache, ebpf::MM_STACK_START + 10),
            Some((ebpf::MM_STACK_START + 10, 10))
        );
        assert_eq!(
            find(&cache, ebpf::MM_STACK_START + 19),
            Some((ebpf::MM_STACK_START + 10, 10))
        );
        assert_eq!(find(&cache, ebpf::MM_STACK_START + 20), None);
        assert_eq!(find(&cache, 10), None);
        assert_eq!(find(&cache, ebpf::MM_STACK_START + (8 << 32) + 10), None);

        // Entries of empty regions never match
        let empty = MappingCacheEntry::new(&MemoryRegion::new_empty(ebpf::MM_HEAP_START));
        assert!(!empty.contains(ebpf::MM_HEAP_START));
        assert!(!MappingCacheEntry::EMPTY.contains(0));

        // Translation
        let writable = MappingCacheEntry::new(&region(ebpf::MM_INPUT_START, 16, true));
        let readonly = MappingCacheEntry::new(&region(ebpf::MM_INPUT_START, 16, false));
        for (entry, access_type, offset, len, allowed) in [
            (&writable, AccessType::Load, 0, 16, true),
            (&writable, AccessType::Store, 0, 16, true),
            (&writable, AccessType::Store, 0, 17, false),
            (&writable, AccessType::Store, 15, 1, true),
            (&writable, AccessType::Store, 15, 0, true),
            (&writable, AccessType::Store, 15, 2, false),
            (&writable, AccessType::Load, 15, u64::MAX, false),
            (&writable, AccessType::Load, 8, u64::MAX - 7, false),
            (&readonly, AccessType::Load, 8, 8, true),
            (&readonly, AccessType::Load, 8, 9, false),
            (&readonly, AccessType::Store, 8, 8, false),
            (&readonly, AccessType::Store, 8, 0, false),
        ] {
            let host_buffer = entry.map_fast(access_type, ebpf::MM_INPUT_START + offset, len);
            assert_eq!(host_buffer.is_some(), allowed);
            if let Some(host_buffer) = host_buffer {
                assert_eq!(host_buffer.is_mutable(), entry.writable);
                assert_eq!(host_buffer.len() as u64, len);
                assert_eq!(
                    host_buffer.ptr().cast::<u8>(),
                    entry.host.wrapping_add(offset as usize).cast_const()
                );
            }
        }

        // Sets do not evict each other, and a set evicts its least recently inserted entry
        for way in 0..MappingCache::WAYS as u64 {
            cache.insert(
                ebpf::MM_INPUT_START + way * 10,
                MappingCacheEntry::new(&region(ebpf::MM_INPUT_START + way * 10, 10, true)),
            );
        }
        for way in 0..MappingCache::WAYS as u64 {
            assert_eq!(
                find(&cache, ebpf::MM_INPUT_START + way * 10 + 9),
                Some((ebpf::MM_INPUT_START + way * 10, 10))
            );
        }
        assert!(find(&cache, ebpf::MM_STACK_START + 10).is_some());
        cache.insert(
            ebpf::MM_INPUT_START + 1000,
            MappingCacheEntry::new(&region(ebpf::MM_INPUT_START + 1000, 10, true)),
        );
        assert_eq!(find(&cache, ebpf::MM_INPUT_START), None);
        assert!(find(&cache, ebpf::MM_INPUT_START + 1000).is_some());
        for way in 1..MappingCache::WAYS as u64 {
            assert!(find(&cache, ebpf::MM_INPUT_START + way * 10).is_some());
        }
        assert!(find(&cache, ebpf::MM_STACK_START + 10).is_some());

        cache.flush();
        assert_eq!(find(&cache, ebpf::MM_STACK_START + 10), None);
        for way in 0..MappingCache::WAYS as u64 {
            assert_eq!(find(&cache, ebpf::MM_INPUT_START + way * 10), None);
        }
        assert_eq!(find(&cache, ebpf::MM_INPUT_START + 1000), None);
    }

    /// Backing memory for randomly generated regions, split into chunks of `CHUNK_LEN` bytes.
    struct Arena {
        memory: Vec<u8>,
    }

    #[allow(clippy::arithmetic_side_effects)]
    impl Arena {
        const CHUNK_LEN: usize = 80;

        fn new(chunks: usize) -> Self {
            Self {
                memory: (0..chunks * Self::CHUNK_LEN).map(|i| i as u8).collect(),
            }
        }

        /// Creates a region of at most `max_len` bytes which is backed by a random chunk.
        fn region(&mut self, prng: &mut SmallRng, vm_addr: u64, max_len: u64) -> MemoryRegion {
            let len = match prng.gen_range(0..8) {
                0 => 0,
                1 => max_len,
                _ => prng.gen_range(0..=max_len),
            }
            .min(Self::CHUNK_LEN as u64) as usize;
            let chunk = prng.gen_range(0..self.memory.len() / Self::CHUNK_LEN);
            let host = &mut self.memory[chunk * Self::CHUNK_LEN..][..len];
            if prng.gen_range(0..4) == 0 {
                MemoryRegion::new(&raw const *host, vm_addr)
            } else {
                MemoryRegion::new(&raw mut *host, vm_addr)
            }
        }
    }

    /// Generates accesses which hit the cache, the boundaries of the regions and the gaps.
    #[allow(clippy::arithmetic_side_effects)]
    fn generate_accesses(
        prng: &mut SmallRng,
        regions: &[MemoryRegion],
        count: usize,
    ) -> Vec<(AccessType, u64, u64)> {
        let mut accesses = Vec::with_capacity(count);
        while accesses.len() < count {
            let access_type = if prng.gen_range(0..2) == 0 {
                AccessType::Load
            } else {
                AccessType::Store
            };
            let vm_addr = match (prng.gen_range(0..16), regions.is_empty()) {
                (0, _) => prng.gen::<u64>() >> prng.gen_range(0..40),
                (1, _) => [0, u64::MAX, ebpf::MM_INPUT_START][prng.gen_range(0..3)],
                (_, true) => prng.gen::<u64>(),
                (_, false) => {
                    let region = &regions[prng.gen_range(0..regions.len())];
                    let range = region.vm_addr_range();
                    match prng.gen_range(0..8) {
                        0 => range.start.saturating_sub(prng.gen_range(1..10)),
                        1 => range.start,
                        2 => range.end.saturating_sub(prng.gen_range(1..10)),
                        3 => range.end,
                        4 => range.end.saturating_add(prng.gen_range(1..100)),
                        _ => prng.gen_range(range.start..=range.end),
                    }
                }
            };
            let len = match prng.gen_range(0..16) {
                0 => u64::MAX - prng.gen_range(0..16),
                1 => prng.gen_range(0..200),
                _ => prng.gen_range(0..12),
            };
            // Repeat some accesses, as real programs do
            for _ in 0..prng.gen_range(1..4) {
                accesses.push((access_type, vm_addr, len));
            }
        }
        accesses
    }

    #[test]
    #[allow(clippy::arithmetic_side_effects)]
    fn test_unaligned_map_differential() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mut prng = SmallRng::seed_from_u64(0xC0FFEE);
        let mut seen_generations = std::collections::HashSet::new();
        for _ in 0..400 {
            let starts = generate_region_starts(&mut prng);
            let mut arena = Arena::new(starts.len() * 2 + 4);
            let max_len = |starts: &[u64], index: usize| {
                starts
                    .get(index + 1)
                    .map_or(u64::MAX, |next_start| *next_start)
                    .saturating_sub(starts[index])
            };
            let mut regions = (0..starts.len())
                .map(|index| arena.region(&mut prng, starts[index], max_len(&starts, index)))
                .collect::<Vec<_>>();
            // Regions which start at the same address keep their order, all others are sorted
            // by MemoryMapping::initialize().
            if starts.windows(2).all(|pair| pair[0] < pair[1]) {
                regions.shuffle(&mut prng);
            }
            let mut mapping =
                unsafe { MemoryMapping::new(regions, &config, SBPFVersion::V3) }.unwrap();
            assert!(mapping
                .get_regions()
                .iter()
                .map(|region| region.vm_addr)
                .eq(starts.iter().copied()));

            for _round in 0..6 {
                for (access_type, vm_addr, len) in
                    generate_accesses(&mut prng, mapping.get_regions(), 300)
                {
                    assert_matches_reference(&mut mapping, access_type, vm_addr, len);
                }
                assert_direct_access_matches_reference(&mapping, &mut prng);
                if starts.is_empty() {
                    continue;
                }
                // Change some regions in every way the mapping allows, cached or not
                for _ in 0..prng.gen_range(1..4) {
                    let index = prng.gen_range(0..starts.len());
                    let generation = mapping.generation();
                    let mutation = prng.gen_range(0..4);
                    match mutation {
                        0 => {
                            // Resize and redirect, possibly changing the writability
                            let region =
                                arena.region(&mut prng, starts[index], max_len(&starts, index));
                            unsafe { mapping.replace_region(index, region) }.unwrap();
                        }
                        1 => {
                            let mut region = mapping.get_regions()[index].clone();
                            region.make_immutable();
                            unsafe { mapping.replace_region(index, region) }.unwrap();
                        }
                        2 => {
                            // Rejected replacements must not change anything
                            let region = arena.region(&mut prng, starts[index].wrapping_add(1), 8);
                            assert_error!(
                                unsafe { mapping.replace_region(index, region) },
                                "InvalidMemoryRegion({})",
                                index
                            );
                        }
                        _ => {
                            let region =
                                arena.region(&mut prng, starts[index], max_len(&starts, index));
                            mapping.get_regions_mut()[index] = region;
                            let mut hint = 0;
                            assert_eq!(mapping.direct_access_region(starts[index], &mut hint).1, 0);
                            assert_ne!(mapping.generation(), generation);
                            mapping.initialize().unwrap();
                        }
                    }
                    // Every change of the regions must be visible in the generation
                    if mutation != 2 {
                        assert_ne!(mapping.generation(), generation);
                        assert!(seen_generations.insert(mapping.generation()));
                    }
                    assert_direct_access_matches_reference(&mapping, &mut prng);
                }
            }
        }
    }

    #[test]
    #[allow(clippy::arithmetic_side_effects)]
    fn test_unaligned_map_access_violation_handler_differential() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mut prng = SmallRng::seed_from_u64(0xFACADE);
        for _ in 0..200 {
            let number_of_regions = prng.gen_range(1..40usize);
            // Every region is read-only and may grow to up to 64 bytes, like account data which
            // is copied on write and can be reallocated.
            let originals = (0..number_of_regions)
                .map(|index| vec![index as u8; prng.gen_range(0..32)])
                .collect::<Vec<_>>();
            let regions = originals
                .iter()
                .enumerate()
                .map(|(index, original)| {
                    let mut region = MemoryRegion::new(
                        &raw const original[..],
                        ebpf::MM_INPUT_START + index as u64 * 64,
                    );
                    region.access_violation_handler_payload = Some(index as u16);
                    region
                })
                .collect::<Vec<_>>();
            let copies = Rc::new(RefCell::new(vec![None::<Box<[u8; 64]>>; number_of_regions]));
            let handler_copies = Rc::clone(&copies);
            let handler_originals = originals.clone();
            let mut context_object = TestContextObject::new(0);
            context_object.memory_mapping = unsafe {
                MemoryMapping::new_with_access_violation_handler(
                    regions,
                    &config,
                    SBPFVersion::V3,
                    Box::new(
                        move |_, region, region_max_len, access_type, vm_addr, len| {
                            let index = region.access_violation_handler_payload.unwrap() as usize;
                            let offset = vm_addr - region.vm_addr_range().start;
                            let Some(end) = offset.checked_add(len) else {
                                return;
                            };
                            // Odd regions never become writable, even ones never grow beyond 48 bytes
                            if (access_type == AccessType::Store && index % 2 == 1)
                                || end > region_max_len.min(48)
                            {
                                return;
                            }
                            let mut copies = handler_copies.borrow_mut();
                            let copy = copies[index].get_or_insert_with(|| {
                                let mut copy = Box::new([0xEE; 64]);
                                copy[..handler_originals[index].len()]
                                    .copy_from_slice(&handler_originals[index]);
                                copy
                            });
                            let new_len = (end as usize).max(region.len());
                            if access_type == AccessType::Store || region.host_buffer().is_mutable()
                            {
                                region.redirect(&raw mut copy[..new_len]);
                            } else {
                                region.redirect(&raw const copy[..new_len]);
                            }
                        },
                    ),
                )
                .unwrap()
            };

            for _ in 0..600 {
                let access_type = if prng.gen_range(0..3) == 0 {
                    AccessType::Store
                } else {
                    AccessType::Load
                };
                let index = prng.gen_range(0..number_of_regions);
                let vm_addr = (ebpf::MM_INPUT_START + index as u64 * 64 + prng.gen_range(0..66))
                    .saturating_sub(prng.gen_range(0..2));
                let len = [0, 1, 2, 4, 8, 16, 60, u64::MAX][prng.gen_range(0..8)];
                // Populate the cache with what is about to be redirected by the handler
                let warm_up_len = prng.gen_range(0..4);
                assert_matches_reference(
                    &mut context_object.memory_mapping,
                    AccessType::Load,
                    vm_addr,
                    warm_up_len,
                );

                let expected_without_handler = reference_map(
                    context_object.memory_mapping.get_regions(),
                    access_type,
                    vm_addr,
                    len,
                );
                let regions_before = context_object.memory_mapping.get_regions().to_vec();
                let generation_before = context_object.memory_mapping.generation();
                let result = map_with_access_violation_handler(
                    &mut context_object,
                    access_type,
                    vm_addr,
                    len,
                );
                let mapping = &mut context_object.memory_mapping;
                // A region changed by the handler must be visible in the generation
                if mapping.get_regions() != regions_before.as_slice() {
                    assert_ne!(mapping.generation(), generation_before);
                    assert_direct_access_matches_reference(mapping, &mut prng);
                }
                // Whatever the handler did, the mapping must agree with its regions afterwards
                let expected = reference_map(mapping.get_regions(), access_type, vm_addr, len);
                match result {
                    StableResult::Ok(host_buffer) => {
                        assert_eq!(Some(host_buffer), expected);
                        if let Some(expected_without_handler) = expected_without_handler {
                            assert_eq!(host_buffer, expected_without_handler);
                        }
                    }
                    StableResult::Err(_) => {
                        assert_eq!(expected, None);
                        assert_eq!(expected_without_handler, None);
                    }
                }
                assert_matches_reference(mapping, access_type, vm_addr, len);
                for _ in 0..4 {
                    let index = prng.gen_range(0..number_of_regions);
                    let vm_addr = ebpf::MM_INPUT_START + index as u64 * 64 + prng.gen_range(0..66);
                    let access_type = if prng.gen_range(0..2) == 0 {
                        AccessType::Store
                    } else {
                        AccessType::Load
                    };
                    assert_matches_reference(mapping, access_type, vm_addr, prng.gen_range(0..12));
                }
            }
            // The handler must have redirected some regions
            assert!(copies.borrow().iter().any(|copy| copy.is_some()));
        }
    }

    #[test]
    #[allow(clippy::arithmetic_side_effects)]
    fn test_unaligned_map_redirected_region_is_not_cached() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let original = [1u8, 2, 3, 4];
        let mut replacement = [5u8, 6, 7, 8, 9, 10];
        let mut other = [11u8; 4];
        let mut mapping = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw const original, ebpf::MM_INPUT_START),
                    MemoryRegion::new(&raw mut other, ebpf::MM_INPUT_START + 8),
                ],
                &config,
                SBPFVersion::V3,
            )
        }
        .unwrap();

        // Cache both regions
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 1),
            Some(2)
        );
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 8),
            Some(11)
        );
        assert!(!mapping.store_first_attempt::<u8>(0, ebpf::MM_INPUT_START + 1));
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 4),
            None
        );

        // Redirect, grow and make writable
        unsafe {
            mapping.replace_region(
                0,
                MemoryRegion::new(&raw mut replacement, ebpf::MM_INPUT_START),
            )
        }
        .unwrap();
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 1),
            Some(6)
        );
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 5),
            Some(10)
        );
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 6),
            None
        );
        assert!(mapping.store_first_attempt::<u8>(42, ebpf::MM_INPUT_START + 1));
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 1),
            Some(42)
        );
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 8),
            Some(11)
        );

        // Shrink and make read-only again
        let mut region = mapping.get_regions()[0].clone();
        region.make_immutable();
        unsafe { region.redirect(region.host_buffer().get(0..2).unwrap()) };
        unsafe { mapping.replace_region(0, region) }.unwrap();
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 1),
            Some(42)
        );
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 2),
            None
        );
        assert!(!mapping.store_first_attempt::<u8>(0, ebpf::MM_INPUT_START + 1));
        assert_eq!(original, [1, 2, 3, 4]);

        // Changing the regions in place without initializing the mapping again must not leave
        // translations of the previous regions behind either.
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 9),
            Some(11)
        );
        mapping.get_regions_mut()[1] = MemoryRegion::new_empty(ebpf::MM_INPUT_START + 8);
        mapping.initialize().unwrap();
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 9),
            None
        );
        assert_eq!(
            mapping.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 1),
            Some(42)
        );
    }

    #[test]
    fn test_map_empty() {
        for aligned_memory_mapping in [false, true] {
            let config = Config {
                aligned_memory_mapping,
                ..Config::default()
            };
            let m = unsafe { MemoryMapping::new(vec![], &config, SBPFVersion::V3) }.unwrap();
            assert_error!(
                m.map(AccessType::Load, ebpf::MM_REGION_SIZE, 8),
                "AccessViolation"
            );
        }
    }

    #[test]
    fn test_unaligned_map_overlap() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mem1 = [1, 2, 3, 4];
        let mem2 = [5, 6];
        assert_error!(
            unsafe {
                MemoryMapping::new(
                    vec![
                        MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                        MemoryRegion::new(
                            &raw const mem2,
                            ebpf::MM_REGION_SIZE + mem1.len() as u64 - 1,
                        ),
                    ],
                    &config,
                    SBPFVersion::V3,
                )
            },
            "InvalidMemoryRegion(1)"
        );
        assert!(unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                ],
                &config,
                SBPFVersion::V3,
            )
        }
        .is_ok());
    }

    #[test]
    fn test_unaligned_map() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mut mem1 = [11];
        let mem2 = [22, 22];
        let mem3 = [33];
        let mem4 = [44, 44];
        let m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                    MemoryRegion::new(
                        &raw const mem3,
                        ebpf::MM_REGION_SIZE + (mem1.len() + mem2.len()) as u64,
                    ),
                    MemoryRegion::new(
                        &raw const mem4,
                        ebpf::MM_REGION_SIZE + (mem1.len() + mem2.len() + mem3.len()) as u64,
                    ),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };

        assert_eq!(
            m.map(AccessType::Load, ebpf::MM_REGION_SIZE, 1)
                .unwrap()
                .ptr()
                .addr(),
            mem1.as_ptr().addr()
        );

        assert_eq!(
            m.map(AccessType::Store, ebpf::MM_REGION_SIZE, 1)
                .unwrap()
                .ptr()
                .addr(),
            mem1.as_ptr().addr()
        );

        assert_error!(
            m.map(AccessType::Load, ebpf::MM_REGION_SIZE, 2),
            "AccessViolation"
        );

        assert_eq!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + mem1.len() as u64,
                1,
            )
            .unwrap()
            .ptr()
            .addr(),
            mem2.as_ptr().addr()
        );

        assert_eq!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + (mem1.len() + mem2.len()) as u64,
                1,
            )
            .unwrap()
            .ptr()
            .addr(),
            mem3.as_ptr().addr()
        );

        assert_eq!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + (mem1.len() + mem2.len() + mem3.len()) as u64,
                1,
            )
            .unwrap()
            .ptr()
            .addr(),
            mem4.as_ptr().addr()
        );

        assert_error!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + (mem1.len() + mem2.len() + mem3.len() + mem4.len()) as u64,
                1,
            ),
            "AccessViolation"
        );
    }

    #[test]
    fn test_unaligned_region() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };

        let mut mem1 = [0xFF; 4];
        let mem2 = [0xDD; 4];
        let m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + 4),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        assert!(m.find_region(ebpf::MM_REGION_SIZE - 1).is_none());
        assert_eq!(
            HostBuffer::Mutable(&raw mut mem1[..]),
            m.find_region(ebpf::MM_REGION_SIZE).unwrap().1.host,
        );
        assert_eq!(
            HostBuffer::Mutable(&raw mut mem1[..]),
            m.find_region(ebpf::MM_REGION_SIZE + 3).unwrap().1.host,
        );
        assert_eq!(
            HostBuffer::Immutable(&raw const mem2[..]),
            m.find_region(ebpf::MM_REGION_SIZE + 4).unwrap().1.host,
        );
        assert_eq!(
            HostBuffer::Immutable(&raw const mem2[..]),
            m.find_region(ebpf::MM_REGION_SIZE + 7).unwrap().1.host,
        );
        assert!(m.find_region(ebpf::MM_REGION_SIZE + 8).is_some());
    }

    #[test]
    fn test_aligned_region() {
        let config = Config {
            aligned_memory_mapping: true,
            ..Config::default()
        };

        let mut mem1 = [0xFF; 4];
        let mem2 = [0xDD; 4];
        let m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE * 2),
                ],
                &config,
                SBPFVersion::V4,
            )
            .unwrap()
        };
        assert_eq!(m.find_region(ebpf::MM_REGION_SIZE - 1).unwrap().1.len(), 0);
        assert_eq!(
            HostBuffer::Mutable(&raw mut mem1[..]),
            m.find_region(ebpf::MM_REGION_SIZE).unwrap().1.host,
        );
        assert_eq!(
            HostBuffer::Mutable(&raw mut mem1[..]),
            m.find_region(ebpf::MM_REGION_SIZE + 3).unwrap().1.host,
        );
        assert!(m.find_region(ebpf::MM_REGION_SIZE + 4).is_some());
        assert_eq!(
            HostBuffer::Immutable(&raw const mem2[..]),
            m.find_region(ebpf::MM_REGION_SIZE * 2).unwrap().1.host,
        );
        assert_eq!(
            HostBuffer::Immutable(&raw const mem2[..]),
            m.find_region(ebpf::MM_REGION_SIZE * 2 + 3).unwrap().1.host,
        );
        assert!(m.find_region(ebpf::MM_REGION_SIZE * 3 + 4).is_none());
    }

    #[test]
    fn test_unaligned_map_load() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mem1 = [0x11, 0x22];
        let mem2 = [0x33];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };

        assert_eq!(
            m.load_first_attempt::<u16>(ebpf::MM_REGION_SIZE).unwrap(),
            0x2211
        );
        assert_eq!(m.load_first_attempt::<u32>(ebpf::MM_REGION_SIZE), None);
        assert_eq!(m.load_first_attempt::<u32>(ebpf::MM_REGION_SIZE + 4), None);
    }

    #[test]
    fn test_unaligned_map_store() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mut mem1 = [0xff, 0xff];
        let mut mem2 = [0xff];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw mut mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };

        assert!(m.store_first_attempt(0x1122u16, ebpf::MM_REGION_SIZE));
        assert_eq!(
            m.load_first_attempt::<u16>(ebpf::MM_REGION_SIZE).unwrap(),
            0x1122
        );

        assert!(!m.store_first_attempt(0x33445566u32, ebpf::MM_REGION_SIZE));
    }

    #[test]
    fn test_unaligned_map_store_out_of_bounds() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };

        let mut mem1 = [0xFF];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE)],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        assert!(m.store_first_attempt(0x11u8, ebpf::MM_REGION_SIZE));
        assert!(!m.store_first_attempt(0x11u8, ebpf::MM_REGION_SIZE - 1));
        assert!(!m.store_first_attempt(0x11u8, ebpf::MM_REGION_SIZE + 1));
        // this gets us line coverage for the case where we're completely
        // outside the address space (the case above is just on the edge)
        assert!(!m.store_first_attempt(0x11u8, ebpf::MM_REGION_SIZE + 2));

        let mut mem1 = [0xFF; 4];
        let mut mem2 = [0xDD; 4];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw mut mem2, ebpf::MM_REGION_SIZE + 4),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        assert!(!m.store_first_attempt(0x1122334455667788u64, ebpf::MM_REGION_SIZE));
    }

    #[test]
    fn test_unaligned_map_load_out_of_bounds() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };

        let mem1 = [0xff];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE)],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        assert_eq!(
            m.load_first_attempt::<u8>(ebpf::MM_REGION_SIZE).unwrap(),
            0xff
        );
        assert_eq!(m.load_first_attempt::<u8>(ebpf::MM_REGION_SIZE - 1), None);
        assert_eq!(m.load_first_attempt::<u8>(ebpf::MM_REGION_SIZE + 1), None);
        assert_eq!(m.load_first_attempt::<u8>(ebpf::MM_REGION_SIZE + 2), None);

        let mem1 = [0xFF; 4];
        let mem2 = [0xDD; 4];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + 4),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        assert_eq!(m.load_first_attempt::<u64>(ebpf::MM_REGION_SIZE), None);
    }

    #[test]
    #[should_panic(expected = "AccessViolation")]
    fn test_store_readonly() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mut mem1 = [0xff, 0xff];
        let mem2 = [0xff, 0xff];
        let m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        m.map(AccessType::Store, ebpf::MM_REGION_SIZE, 4).unwrap();
    }

    #[test]
    fn test_unaligned_map_replace_region() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mem1 = [11];
        let mem2 = [22, 22];
        let mem3 = [33];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };

        assert_eq!(
            m.map(AccessType::Load, ebpf::MM_REGION_SIZE, 1)
                .unwrap()
                .ptr()
                .addr(),
            mem1.as_ptr().addr()
        );

        assert_eq!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + mem1.len() as u64,
                1,
            )
            .unwrap()
            .ptr()
            .addr(),
            mem2.as_ptr().addr()
        );

        assert_error!(
            unsafe {
                m.replace_region(
                    2,
                    MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                )
            },
            "InvalidMemoryRegion(2)"
        );

        let region_index = m
            .get_regions()
            .iter()
            .position(|mem| mem.vm_addr == ebpf::MM_REGION_SIZE + mem1.len() as u64)
            .unwrap();

        // old.vm_addr != new.vm_addr
        assert_error!(
            unsafe {
                m.replace_region(
                    region_index,
                    MemoryRegion::new(
                        &raw const mem3,
                        ebpf::MM_REGION_SIZE + mem1.len() as u64 + 1,
                    ),
                )
            },
            "InvalidMemoryRegion({})",
            region_index
        );

        unsafe {
            m.replace_region(
                region_index,
                MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE + mem1.len() as u64),
            )
            .unwrap()
        };

        assert_eq!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + mem1.len() as u64,
                1,
            )
            .unwrap()
            .ptr()
            .addr(),
            mem3.as_ptr().addr()
        );
    }

    #[test]
    fn test_aligned_map_replace_region() {
        let config = Config {
            aligned_memory_mapping: true,
            ..Config::default()
        };
        let mem1 = [11];
        let mem2 = [22, 22];
        let mem3 = [33, 33];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE * 2),
                ],
                &config,
                SBPFVersion::V4,
            )
            .unwrap()
        };

        assert_eq!(
            m.map(AccessType::Load, ebpf::MM_REGION_SIZE * 2, 1)
                .unwrap()
                .ptr()
                .addr(),
            mem2.as_ptr().addr()
        );

        // index > regions.len()
        assert_error!(
            unsafe {
                m.replace_region(
                    3,
                    MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE * 2),
                )
            },
            "InvalidMemoryRegion(3)"
        );

        // index != addr >> VIRTUAL_ADDRESS_BITS
        assert_error!(
            unsafe {
                m.replace_region(
                    2,
                    MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE * 3),
                )
            },
            "InvalidMemoryRegion(2)"
        );

        // index + len != addr >> VIRTUAL_ADDRESS_BITS
        assert_error!(
            unsafe {
                m.replace_region(
                    2,
                    MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE * 3 - 1),
                )
            },
            "InvalidMemoryRegion(2)"
        );

        unsafe {
            m.replace_region(
                2,
                MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE * 2),
            )
            .unwrap()
        };

        assert_eq!(
            m.map(AccessType::Load, ebpf::MM_REGION_SIZE * 2, 1)
                .unwrap()
                .ptr()
                .addr(),
            mem3.as_ptr().addr()
        );
    }

    #[test]
    fn test_aligned_initialize_variable_region_size() {
        // 128MB and 256MB regions
        for region_size in [1u64 << 27, 1u64 << 28] {
            let mut mem1 = [1u8; 4];
            let mem2 = [2u8; 4];
            let mut mapping = unsafe {
                AlignedMemoryMapping::new_uninitialized(
                    vec![
                        MemoryRegion::new(&raw mut mem1[..], 0),
                        MemoryRegion::new(&raw const mem2[..], region_size * 2),
                    ],
                    region_size as usize,
                )
            };
            assert!(mapping.initialize().is_ok());
            // the gap at slot 1 is filled with an empty region
            assert_eq!(mapping.regions.len(), 3);
            assert_eq!(mapping.regions[1].vm_addr, region_size);
            assert_eq!(mapping.regions[1].len(), 0);
            assert_eq!(
                HostBuffer::Mutable(&raw mut mem1[..]),
                mapping.regions[0].host,
            );
            assert_eq!(
                HostBuffer::Immutable(&raw const mem2[..]),
                mapping.regions[2].host,
            );

            // two regions in the same slot are rejected
            let mut mapping = unsafe {
                AlignedMemoryMapping::new_uninitialized(
                    vec![
                        MemoryRegion::new(&raw mut mem1[..], 0),
                        MemoryRegion::new(&raw const mem2[..], region_size / 2),
                    ],
                    region_size as usize,
                )
            };
            assert_error!(mapping.initialize(), "InvalidMemoryRegion(0)");
        }
    }

    #[test]
    fn test_aligned_find_region_variable_region_size() {
        // 128MB and 256MB regions
        for region_size in [1u64 << 27, 1u64 << 28] {
            let mem1 = [1u8; 4];
            let mem2 = [2u8; 4];
            let mapping = unsafe {
                AlignedMemoryMapping::new(
                    vec![
                        MemoryRegion::new(&raw const mem1[..], 0),
                        MemoryRegion::new(&raw const mem2[..], region_size * 2),
                    ],
                    region_size as usize,
                )
            }
            .unwrap();
            // slot 0
            assert_eq!(
                HostBuffer::Immutable(&raw const mem1[..]),
                mapping.find_region(0).unwrap().1.host,
            );
            assert_eq!(
                HostBuffer::Immutable(&raw const mem1[..]),
                mapping.find_region(region_size - 1).unwrap().1.host,
            );
            // slot 1 is the empty region inserted by initialize()
            assert_eq!(mapping.find_region(region_size).unwrap().0, 1);
            assert_eq!(mapping.find_region(region_size * 2 - 1).unwrap().1.len(), 0);
            // slot 2
            assert_eq!(
                HostBuffer::Immutable(&raw const mem2[..]),
                mapping.find_region(region_size * 2).unwrap().1.host,
            );
            assert_eq!(
                HostBuffer::Immutable(&raw const mem2[..]),
                mapping.find_region(region_size * 3 - 1).unwrap().1.host,
            );
            // beyond the last region
            assert!(mapping.find_region(region_size * 3).is_none());
        }
    }

    #[test]
    fn test_aligned_replace_region_variable_region_size() {
        // 128MB and 256MB regions
        for region_size in [1u64 << 27, 1u64 << 28] {
            let mem1 = [1u8; 4];
            let mem2 = [2u8; 4];
            let mem3 = [3u8; 4];
            let mut mapping = unsafe {
                AlignedMemoryMapping::new(
                    vec![
                        MemoryRegion::new(&raw const mem1[..], 0),
                        MemoryRegion::new(&raw const mem2[..], region_size * 2),
                    ],
                    region_size as usize,
                )
            }
            .unwrap();

            // index != addr >> virtual_address_bits
            assert_error!(
                unsafe { mapping.replace_region(1, MemoryRegion::new(&raw const mem3[..], 0)) },
                "InvalidMemoryRegion(1)"
            );

            // the region spans two slots
            assert_error!(
                unsafe {
                    mapping.replace_region(
                        2,
                        MemoryRegion::new(&raw const mem3[..], region_size * 3 - 2),
                    )
                },
                "InvalidMemoryRegion(2)"
            );

            // a valid replacement within slot 2
            unsafe {
                mapping
                    .replace_region(2, MemoryRegion::new(&raw const mem3[..], region_size * 2))
                    .unwrap()
            };
            assert_eq!(
                HostBuffer::Immutable(&raw const mem3[..]),
                mapping.find_region(region_size * 2).unwrap().1.host,
            );
        }
    }

    #[test]
    fn test_access_violation_handler_map() {
        for aligned_memory_mapping in [true, false] {
            let config = Config {
                aligned_memory_mapping,
                ..Config::default()
            };
            let original = [11, 22];
            let copied = Rc::new(RefCell::new(Vec::new()));
            let mut regions = vec![MemoryRegion::new(&raw const original, ebpf::MM_REGION_SIZE)];
            regions[0].access_violation_handler_payload = Some(0);

            let c = Rc::clone(&copied);
            let mut context_object = TestContextObject::new(0);
            context_object.memory_mapping = unsafe {
                MemoryMapping::new_with_access_violation_handler(
                    regions,
                    &config,
                    SBPFVersion::V3,
                    Box::new(move |_, region, _, _, _, _| {
                        let mut vec = c.borrow_mut();
                        vec.extend_from_slice(&original);
                        region.redirect(&raw mut vec[..]);
                    }),
                )
                .unwrap()
            };

            assert_eq!(
                map_with_access_violation_handler(
                    &mut context_object,
                    AccessType::Load,
                    ebpf::MM_REGION_SIZE,
                    1,
                )
                .unwrap()
                .ptr()
                .addr(),
                original.as_ptr().addr()
            );
            assert_eq!(
                map_with_access_violation_handler(
                    &mut context_object,
                    AccessType::Store,
                    ebpf::MM_REGION_SIZE,
                    1,
                )
                .unwrap()
                .ptr()
                .addr(),
                copied.borrow().as_ptr().addr()
            );
        }
    }

    #[test]
    fn test_access_violation_handler_load_store() {
        for aligned_memory_mapping in [true, false] {
            let config = Config {
                aligned_memory_mapping,
                ..Config::default()
            };
            let loader = std::sync::Arc::new(BuiltinProgram::new_mock());
            let original = [11, 22];
            let copied = Rc::new(RefCell::new(Vec::new()));
            let mut regions = vec![MemoryRegion::new(&raw const original, ebpf::MM_REGION_SIZE)];
            regions[0].access_violation_handler_payload = Some(0);

            let c = Rc::clone(&copied);
            let mut context_object = TestContextObject::new(0);
            context_object.memory_mapping = unsafe {
                MemoryMapping::new_with_access_violation_handler(
                    regions,
                    &config,
                    SBPFVersion::V3,
                    Box::new(move |_, region, _, _, _, _| {
                        let mut vec = c.borrow_mut();
                        vec.extend_from_slice(&original);
                        region.redirect(&raw mut vec[..]);
                    }),
                )
                .unwrap()
            };
            let mut vm = EbpfVm::new(
                loader,
                *config.enabled_sbpf_versions.end(),
                &mut context_object,
                0,
            );
            let memory_mapping = unsafe { vm.memory_mapping.as_mut() };

            assert_eq!(
                memory_mapping
                    .map(AccessType::Load, ebpf::MM_REGION_SIZE, 1)
                    .unwrap()
                    .ptr()
                    .addr(),
                original.as_ptr().addr()
            );
            assert_eq!(
                memory_mapping
                    .load_first_attempt::<u8>(ebpf::MM_REGION_SIZE)
                    .unwrap(),
                11
            );
            assert_eq!(
                memory_mapping
                    .load_first_attempt::<u8>(ebpf::MM_REGION_SIZE + 1)
                    .unwrap(),
                22
            );
            assert!(copied.borrow().is_empty());

            memory_mapping.store_second_attempt(
                33u8,
                ebpf::MM_REGION_SIZE,
                vm.encrypted_host_address(),
            );
            assert_eq!(original[0], 11);
            assert_eq!(
                memory_mapping
                    .load_first_attempt::<u8>(ebpf::MM_REGION_SIZE)
                    .unwrap(),
                33
            );
            assert_eq!(
                memory_mapping
                    .load_first_attempt::<u8>(ebpf::MM_REGION_SIZE + 1)
                    .unwrap(),
                22
            );
        }
    }

    #[test]
    fn test_access_violation_handler_region_id() {
        for aligned_memory_mapping in [true, false] {
            let config = Config {
                aligned_memory_mapping,
                ..Config::default()
            };
            let loader = std::sync::Arc::new(BuiltinProgram::new_mock());
            let original1 = [11, 22];
            let original2 = [33, 44];
            let copied = Rc::new(RefCell::new(Vec::new()));

            let mut regions = vec![
                MemoryRegion::new(&raw const original1, ebpf::MM_REGION_SIZE),
                MemoryRegion::new(&raw const original2, ebpf::MM_REGION_SIZE * 2),
            ];
            regions[0].access_violation_handler_payload = Some(42);

            let c = Rc::clone(&copied);
            let mut context_object = TestContextObject::new(0);
            context_object.memory_mapping = unsafe {
                MemoryMapping::new_with_access_violation_handler(
                    regions,
                    &config,
                    SBPFVersion::V3,
                    Box::new(move |_, region, _, _, _, _| {
                        // check that the argument passed to MemoryRegion::new is then passed to the
                        // callback
                        assert_eq!(region.access_violation_handler_payload, Some(42));
                        let mut vec = c.borrow_mut();
                        vec.extend_from_slice(&original1);
                        region.redirect(&raw mut vec[..]);
                    }),
                )
                .unwrap()
            };
            let mut vm = EbpfVm::new(
                loader,
                *config.enabled_sbpf_versions.end(),
                &mut context_object,
                0,
            );
            let memory_mapping = unsafe { vm.memory_mapping.as_mut() };

            memory_mapping.store_second_attempt(
                55u8,
                ebpf::MM_REGION_SIZE,
                vm.encrypted_host_address(),
            );
            assert_eq!(original1[0], 11);
            assert_eq!(
                memory_mapping
                    .load_first_attempt::<u8>(ebpf::MM_REGION_SIZE)
                    .unwrap(),
                55
            );
        }
    }

    #[test]
    #[should_panic(expected = "AccessViolation")]
    fn test_map_access_violation_handler_error() {
        let config = Config::default();
        let original = [11, 22];

        let m = unsafe {
            MemoryMapping::new_with_access_violation_handler(
                vec![MemoryRegion::new(&raw const original, ebpf::MM_REGION_SIZE)],
                &config,
                SBPFVersion::V4,
                Box::new(default_access_violation_handler),
            )
            .unwrap()
        };

        m.map(AccessType::Store, ebpf::MM_REGION_SIZE, 1).unwrap();
    }

    #[test]
    #[should_panic(expected = "AccessViolation")]
    fn test_store_access_violation_handler_error() {
        let config = Config::default();
        let original = [11, 22];

        let m = unsafe {
            MemoryMapping::new_with_access_violation_handler(
                vec![MemoryRegion::new(&raw const original, ebpf::MM_REGION_SIZE)],
                &config,
                SBPFVersion::V4,
                Box::new(default_access_violation_handler),
            )
            .unwrap()
        };

        m.map(AccessType::Store, ebpf::MM_REGION_SIZE, 1).unwrap();
    }

    #[test]
    fn test_access_violation_region_identification() {
        let config = Config::default();
        let original = [11, 22];
        let region = 0x10_0000_0000;
        let m = unsafe {
            MemoryMapping::new(
                vec![MemoryRegion::new(&raw const original, region)],
                &config,
                SBPFVersion::V4,
            )
            .unwrap()
        };
        let store_err_inbound = m.map(AccessType::Store, region, 1).unwrap_err();
        assert_eq!(
            store_err_inbound.to_string(),
            "Access violation writing 1 bytes at address 0x1000000000 (in allocated region)"
        );
        let store_err_oob = m.map(AccessType::Load, region + 3, 8).unwrap_err();
        assert_eq!(
            store_err_oob.to_string(),
            "Access violation reading 8 bytes at address 0x1000000003 (in unallocated region)"
        );
    }

    #[test]
    fn v4_aligned_mapping() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };

        let mem = [11, 12];
        let mapping = unsafe {
            MemoryMapping::new_with_access_violation_handler(
                vec![MemoryRegion::new(&raw const mem, ebpf::MM_REGION_SIZE)],
                &config,
                SBPFVersion::V4,
                Box::new(default_access_violation_handler),
            )
            .unwrap()
        };

        assert!(matches!(mapping.ty, MemoryMappingType::Aligned(_)));
    }

    #[test]
    fn test_different_region_sizes() {
        let mem1 = b"solana";
        let mem2 = b"is";
        let mem3 = b"cool";
        let mem4 = b"innit?";
        for region_size in [128 * 1024 * 1024, 256 * 1024 * 1024] {
            let mut mapping = unsafe {
                AlignedMemoryMapping::new_uninitialized(
                    vec![
                        MemoryRegion::new(&raw const mem1[..], region_size),
                        MemoryRegion::new(&raw const mem2[..], 2 * region_size),
                        MemoryRegion::new(&raw const mem3[..], 3 * region_size),
                    ],
                    region_size as usize,
                )
            };

            mapping.initialize().unwrap();
            let (index, region) = mapping.find_region(2 * region_size).unwrap();
            assert_eq!(index, 2);
            assert_eq!(region.host_buffer().ptr().cast::<u8>(), mem2.as_ptr());
            let mut new_region = region.clone();
            unsafe {
                new_region.redirect(&raw const mem4[..]);
                mapping.replace_region(2, new_region).unwrap();
            }

            let (index, region) = mapping.find_region(2 * region_size).unwrap();
            assert_eq!(index, 2);
            assert_eq!(region.host_buffer().ptr().cast::<u8>(), mem4.as_ptr());
        }
    }

    #[test]
    fn test_regression_initialize_flushes_mapping_cache() {
        for aligned in [true, false] {
            let config = Config {
                aligned_memory_mapping: aligned,
                ..Config::default()
            };
            let (a, b, c) = ([0xaau8; 8], [0xbbu8; 8], [0xccu8; 8]);
            let mut mapping = unsafe {
                MemoryMapping::new(
                    vec![
                        MemoryRegion::new(&raw const a[..], MM_REGION_SIZE),
                        MemoryRegion::new(&raw const b[..], 2 * MM_REGION_SIZE),
                        MemoryRegion::new(&raw const c[..], 3 * MM_REGION_SIZE),
                    ],
                    &config,
                    SBPFVersion::V3,
                )
            }
            .unwrap();
            let can_read = |m: &MemoryMapping, addr| {
                matches!(m.map(AccessType::Load, addr, 8), StableResult::Ok(_))
            };

            assert!(can_read(&mapping, 2 * MM_REGION_SIZE));
            mapping.get_regions_mut()[0] = MemoryRegion::new(&raw const a[..], 4 * MM_REGION_SIZE);
            mapping.initialize().unwrap();
            assert!(can_read(&mapping, 2 * MM_REGION_SIZE));
        }
    }
}
