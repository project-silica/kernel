#![allow(unsafe_code)]

use core::cell::Cell;

pub type Paddr = u64;

pub struct Phys {
    #[cfg(not(target_os = "none"))]
    base: *mut u8,
}

impl Phys {
    #[cfg(target_os = "none")]
    pub const unsafe fn direct_map() -> Phys {
        Phys {}
    }

    #[cfg(not(target_os = "none"))]
    pub const unsafe fn new(base: *mut u8) -> Phys {
        Phys { base }
    }

    #[cfg(target_os = "none")]
    #[inline(always)]
    pub fn ptr(&self, p: Paddr) -> *mut u8 {
        (crate::boot::PHYS_MAP_BASE as usize).wrapping_add(p as usize) as *mut u8
    }

    #[cfg(not(target_os = "none"))]
    #[inline(always)]
    pub fn ptr(&self, p: Paddr) -> *mut u8 {
        self.base.wrapping_add(p as usize)
    }

    pub(crate) fn obj<T: KObj>(&self, p: Paddr) -> &T {
        debug_assert!(p != 0 && p.is_multiple_of(core::mem::align_of::<T>() as u64));
        unsafe { &*self.ptr(p).cast::<T>() }
    }

    pub(crate) fn word(&self, p: Paddr) -> &Cell<u64> {
        debug_assert!(p != 0 && p.is_multiple_of(8));
        unsafe { &*self.ptr(p).cast::<Cell<u64>>() }
    }

    pub(crate) fn device_word(&self, p: Paddr) -> u32 {
        debug_assert!(p != 0 && p.is_multiple_of(4));
        unsafe { self.ptr(p).cast::<u32>().read_volatile() }
    }

    pub(crate) fn device_word_update(&self, p: Paddr, set: u32, clear: u32) {
        debug_assert!(p != 0 && p.is_multiple_of(4));
        let w = unsafe { &*self.ptr(p).cast::<core::sync::atomic::AtomicU32>() };
        if set != 0 {
            w.fetch_or(set, core::sync::atomic::Ordering::SeqCst);
        }
        if clear != 0 {
            w.fetch_and(!clear, core::sync::atomic::Ordering::SeqCst);
        }
    }

    pub fn zero(&self, p: Paddr, len: u64) {
        unsafe { core::ptr::write_bytes(self.ptr(p), 0, len as usize) }
    }

    pub fn write_bytes(&self, p: Paddr, data: &[u8]) {
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr(p), data.len()) }
    }

    pub fn write_val<T: Copy>(&self, p: Paddr, v: &T) {
        debug_assert!(p.is_multiple_of(core::mem::align_of::<T>() as u64));
        unsafe { core::ptr::copy_nonoverlapping(core::ptr::from_ref(v), self.ptr(p).cast::<T>(), 1) }
    }

    pub(crate) fn copy_words(&self, src: Paddr, dst: Paddr, words: usize) {
        debug_assert!(src != 0 && dst != 0 && src.is_multiple_of(8) && dst.is_multiple_of(8));
        unsafe { core::ptr::copy(self.ptr(src).cast::<u64>(), self.ptr(dst).cast::<u64>(), words) }
    }

    pub fn read_word(&self, p: Paddr) -> u64 {
        self.word(p).get()
    }

    pub unsafe fn bytes(&self, p: Paddr, len: u64) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ptr(p), len as usize) }
    }
}

pub(crate) trait KObj {}
