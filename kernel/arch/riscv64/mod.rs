#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let _banner = kernel_core::BOOT_BANNER;
    panic(&"unsupported")
}

pub fn panic<T: ?Sized>(_info: &T) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
