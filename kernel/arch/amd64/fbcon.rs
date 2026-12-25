use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use kernel_core::boot::BootInfo;
use kernel_core::mem::Phys;
use silica_formats::font::{self, HEIGHT, WIDTH};

const GREY: u32 = 0x00AA_AAAA;
const WHITE: u32 = 0x00FF_FFFF;

static BASE: AtomicU64 = AtomicU64::new(0);
static WIDTH_PX: AtomicU32 = AtomicU32::new(0);
static HEIGHT_PX: AtomicU32 = AtomicU32::new(0);
static STRIDE: AtomicU32 = AtomicU32::new(0);
static COL: AtomicU32 = AtomicU32::new(0);
static ROW: AtomicU32 = AtomicU32::new(0);
static DRAWING: AtomicBool = AtomicBool::new(false);
static PANICKING: AtomicBool = AtomicBool::new(false);

#[cold]
#[inline(never)]
pub fn init(bi: &BootInfo, phys: &Phys, table: &mut kernel_core::boot::RegionTable, regions: &[kernel_core::boot::Region]) {
    let (w, h, stride) = (bi.fb_width as u64, bi.fb_height as u64, bi.fb_stride as u64);
    let Some(bytes) = stride.checked_mul(h).and_then(|b| b.checked_mul(4)) else { return };
    if bi.fb_base == 0 || !matches!(bi.fb_format, 1 | 2) || w < WIDTH as u64 || h < HEIGHT as u64 || stride < w {
        return;
    }
    if !kernel_core::boot::framebuffer_is_apart(regions, bi.fb_base, bytes) {
        return;
    }
    let va = if bi.fb_base.checked_add(bytes).is_some_and(|end| end <= bi.phys_map_len) {
        phys.ptr(bi.fb_base) as u64
    } else {
        let Some(mapped) = super::map_mmio(phys, table, bi.phys_map_len, bi.fb_base, bytes, true) else {
            return;
        };
        mapped
    };
    BASE.store(va, Ordering::Relaxed);
    WIDTH_PX.store(w as u32, Ordering::Relaxed);
    HEIGHT_PX.store(h as u32, Ordering::Relaxed);
    STRIDE.store(stride as u32, Ordering::Relaxed);
    for y in 0..h {
        fill_row(y, 0);
    }
    DRAWING.store(true, Ordering::Release);
}

pub fn present() -> bool {
    BASE.load(Ordering::Relaxed) != 0
}

pub fn release() {
    DRAWING.store(false, Ordering::Release);
}

pub fn panic() {
    if present() {
        PANICKING.store(true, Ordering::Relaxed);
        COL.store(0, Ordering::Relaxed);
        ROW.store(0, Ordering::Relaxed);
        DRAWING.store(true, Ordering::Release);
    }
}

fn pixel(x: u64, y: u64, colour: u32) {
    let at = BASE.load(Ordering::Relaxed) + (y * STRIDE.load(Ordering::Relaxed) as u64 + x) * 4;
    #[allow(unsafe_code)]
    unsafe {
        (at as *mut u32).write_volatile(colour)
    };
}

fn fill_row(y: u64, colour: u32) {
    for x in 0..WIDTH_PX.load(Ordering::Relaxed) as u64 {
        pixel(x, y, colour);
    }
}

fn clear_line(row: u32) {
    for y in 0..HEIGHT as u64 {
        fill_row(row as u64 * HEIGHT as u64 + y, 0);
    }
}

pub fn write(bytes: &[u8]) {
    if !DRAWING.load(Ordering::Acquire) {
        return;
    }
    let (cols, rows) = (WIDTH_PX.load(Ordering::Relaxed) / WIDTH as u32, HEIGHT_PX.load(Ordering::Relaxed) / HEIGHT as u32);
    let colour = if PANICKING.load(Ordering::Relaxed) { WHITE } else { GREY };
    let (mut col, mut row) = (COL.load(Ordering::Relaxed), ROW.load(Ordering::Relaxed));
    let newline = |row: &mut u32, col: &mut u32| {
        *col = 0;
        *row = (*row + 1) % rows;
        clear_line(*row);
    };
    for &b in bytes {
        match b {
            b'\n' => newline(&mut row, &mut col),
            b'\r' => col = 0,
            _ => {
                if col == cols {
                    newline(&mut row, &mut col);
                }
                let glyph = font::glyph(b as char);
                for (dy, bits) in glyph.iter().enumerate() {
                    let y = row as u64 * HEIGHT as u64 + dy as u64;
                    for dx in 0..WIDTH {
                        let on = bits & (0x80 >> dx) != 0;
                        pixel(col as u64 * WIDTH as u64 + dx as u64, y, if on { colour } else { 0 });
                    }
                }
                col += 1;
            }
        }
    }
    COL.store(col, Ordering::Relaxed);
    ROW.store(row, Ordering::Relaxed);
}
