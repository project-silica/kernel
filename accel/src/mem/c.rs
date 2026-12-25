use core::ffi::{c_char, c_int, c_void};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    unsafe { super::copy(dest.cast(), src.cast(), n) };
    dest
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    unsafe { super::copy(dest.cast(), src.cast(), n) };
    dest
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dest: *mut c_void, byte: c_int, n: usize) -> *mut c_void {
    unsafe { super::fill(dest.cast(), byte as u8, n) };
    dest
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
    unsafe { super::compare(a.cast(), b.cast(), n) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
    c_int::from(!unsafe { super::equal(a.cast(), b.cast(), n) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memchr(a: *const c_void, byte: c_int, n: usize) -> *mut c_void {
    match unsafe { super::find(a.cast(), byte as u8, n) } {
        Some(i) => a.wrapping_byte_add(i).cast_mut(),
        None => core::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: *const c_char) -> usize {
    unsafe { super::length(s.cast()) }
}
