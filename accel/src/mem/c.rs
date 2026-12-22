//! The names compilers call to copy, set and compare memory, and the two
//! searches C has beside them, for programs on Silica: Rust ones have them
//! by the runtime they link, C ones by libc (`mlibc/sysdeps/silica/memory`).
//!
//! `compiler_builtins` has its own of most, weak, which these take the
//! place of. Those use `rep movsb` on amd64 (twice the time for 256 bytes,
//! and 45 ns before the first byte of a backward one, which is what every
//! insertion into a sorted array is) and eight bytes a step elsewhere.

use core::ffi::{c_char, c_int, c_void};

/// # Safety
/// The C contract: `src` is readable and `dest` writable for `n` bytes,
/// and the two do not overlap.
// The same as `memmove`, and not a call to it: the compiler makes one
// function of the two, and a call would go through a shared library's table.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    // SAFETY: the caller's contract, passed on.
    unsafe { super::copy(dest.cast(), src.cast(), n) };
    dest
}

/// # Safety
/// The C contract: `src` is readable and `dest` writable for `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    // SAFETY: the caller's contract, passed on.
    unsafe { super::copy(dest.cast(), src.cast(), n) };
    dest
}

/// # Safety
/// The C contract: `dest` is writable for `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dest: *mut c_void, byte: c_int, n: usize) -> *mut c_void {
    // SAFETY: the caller's contract, passed on. C takes the low byte.
    unsafe { super::fill(dest.cast(), byte as u8, n) };
    dest
}

/// # Safety
/// The C contract: `a` and `b` are readable for `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
    // SAFETY: the caller's contract, passed on.
    unsafe { super::compare(a.cast(), b.cast(), n) }
}

/// [`memcmp`] for who asks only whether they are the same.
///
/// # Safety
/// As [`memcmp`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
    // SAFETY: the caller's contract, passed on.
    c_int::from(!unsafe { super::equal(a.cast(), b.cast(), n) })
}

/// # Safety
/// The C contract: `a` is readable for `n` bytes, or up to and with the
/// first `byte`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memchr(a: *const c_void, byte: c_int, n: usize) -> *mut c_void {
    // SAFETY: the caller's contract, passed on.
    match unsafe { super::find(a.cast(), byte as u8, n) } {
        Some(i) => a.wrapping_byte_add(i).cast_mut(),
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// The C contract: a zero byte ends the string at `s`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: *const c_char) -> usize {
    // SAFETY: the caller's contract, passed on.
    unsafe { super::length(s.cast()) }
}
