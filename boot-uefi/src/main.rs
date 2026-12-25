#![no_std]
#![no_main]

mod efi;
mod slots;
mod trust;

#[cfg_attr(target_arch = "x86_64", path = "arch/amd64.rs")]
#[cfg_attr(target_arch = "aarch64", path = "arch/aarch64.rs")]
#[cfg_attr(target_arch = "riscv64", path = "arch/riscv64.rs")]
mod arch;

use core::ffi::c_void;
use core::ptr;
use kernel_core::boot::{BOOT_MAGIC, BOOT_VERSION, BootInfo, KERNEL_BASE, PHYS_MAP_BASE, Region, RegionKind};
use kernel_core::elf::{Elf, PF_W, PF_X};
use silica_abi::root::{ENTROPY_CPU, ENTROPY_FIRMWARE};
use silica_formats::blake2s::Blake2s;

const PAGE: u64 = 4096;
const HUGE: u64 = 2 << 20;

#[cfg(feature = "harness")]
static HARNESS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn stop() -> ! {
    #[cfg(feature = "harness")]
    if HARNESS.load(core::sync::atomic::Ordering::Relaxed) {
        arch::tell(kernel_core::ExitStatus::Failure.code());
    }
    arch::halt()
}

fn print(s: &str) {
    arch::print(s);
}

fn print_u64(mut v: u64) {
    let mut b = [0u8; 20];
    let mut i = b.len();
    loop {
        i -= 1;
        b[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    print(core::str::from_utf8(&b[i..]).unwrap_or("?"));
}

fn harness(_cmdline: &[u8]) {
    #[cfg(feature = "harness")]
    HARNESS.store(
        _cmdline.split(|b| b.is_ascii_whitespace()).any(|w| w == b"exit=semihosting" || w == b"exit=port"),
        core::sync::atomic::Ordering::Relaxed,
    );
}

fn refuse_unsupported() {
    if let Some(what) = arch::unsupported() {
        print("ERROR: loader: this processor lacks ");
        print(what);
        print(", which Silica requires\r\n");
        stop()
    }
}

fn fail(what: &str) -> ! {
    print("ERROR: loader: ");
    print(what);
    print("\r\n");
    stop()
}

struct Boot {
    bs: *const efi::BootServices,
}

impl Boot {
    fn pages(&self, ty: u32, bytes: u64, what: &str) -> u64 {
        let mut addr = 0u64;
        let n = bytes.div_ceil(PAGE) as usize;
        let st = unsafe { ((*self.bs).allocate_pages)(0, ty, n.max(1), &mut addr) };
        if st != efi::SUCCESS {
            fail(what);
        }
        unsafe { ptr::write_bytes(addr as *mut u8, 0, n.max(1) * PAGE as usize) };
        addr
    }

    fn crash_region(&self, ram: u64) -> u64 {
        let pages = (kernel_core::crash::REGION_BYTES / PAGE) as usize;
        for at in CRASH_AT {
            let Some(mut addr) = ram.checked_add(at) else { continue };
            if unsafe { ((*self.bs).allocate_pages)(2, efi::MEM_SILICA_CRASH, pages, &mut addr) } == efi::SUCCESS {
                return addr;
            }
        }
        0
    }

    fn protocol<T>(&self, handle: efi::Handle, guid: &efi::Guid) -> Option<*mut T> {
        let mut p: *mut c_void = ptr::null_mut();
        let st = unsafe { ((*self.bs).handle_protocol)(handle, guid, &mut p) };
        (st == efi::SUCCESS && !p.is_null()).then_some(p.cast())
    }

    fn locate<T>(&self, guid: &efi::Guid) -> Option<*mut T> {
        let mut p: *mut c_void = ptr::null_mut();
        let st = unsafe { ((*self.bs).locate_protocol)(guid, ptr::null_mut(), &mut p) };
        (st == efi::SUCCESS && !p.is_null()).then_some(p.cast())
    }

    fn read(&self, root: *mut efi::File, name: &str, ty: u32) -> Option<(u64, u64)> {
        let mut wide = [0u16; 64];
        for (i, b) in name.bytes().enumerate() {
            wide[i] = b as u16;
        }
        let mut f: *mut efi::File = ptr::null_mut();
        if unsafe { ((*root).open)(root, &mut f, wide.as_ptr(), 1, 0) } != efi::SUCCESS {
            return None;
        }
        let mut size = 0u64;
        unsafe {
            ((*f).set_position)(f, u64::MAX);
            ((*f).get_position)(f, &mut size);
            ((*f).set_position)(f, 0);
        }
        let buf = self.pages(ty, size, "out of memory reading a file");
        let mut got = size as usize;
        let st = unsafe { ((*f).read)(f, &mut got, buf as *mut u8) };
        unsafe { ((*f).close)(f) };
        if st != efi::SUCCESS || got as u64 != size {
            fail("short read from the boot volume");
        }
        Some((buf, size))
    }
}

struct Tables<'a> {
    boot: &'a Boot,
    root: u64,
    low: u64,
}

impl Tables<'_> {
    fn entry(&self, table: u64, index: u64) -> *mut u64 {
        (table + index * 8) as *mut u64
    }
    fn root_for(&self, virt: u64) -> u64 {
        if virt >> 63 == 1 { self.root } else { self.low }
    }
    fn next(&self, e: *mut u64) -> u64 {
        unsafe {
            if !arch::present(*e) {
                *e = arch::table(self.boot.pages(efi::MEM_SILICA_KERNEL, PAGE, "out of memory for page tables"));
            }
            arch::address(*e)
        }
    }
    fn map_huge(&self, virt: u64, phys: u64, len: u64, write: bool, exec: bool) {
        let mut off = 0;
        while off < len {
            let v = virt + off;
            let pdpt = self.next(self.entry(self.root_for(v), v >> 39 & 511));
            let pd = self.next(self.entry(pdpt, v >> 30 & 511));
            unsafe { *self.entry(pd, v >> 21 & 511) = arch::block(phys + off, write, exec) };
            off += HUGE;
        }
    }
    #[cfg(target_arch = "x86_64")]
    fn map_physical(&self, virt: u64, top: u64, fb: (u64, u64), ram: impl Fn(u64, u64) -> Option<bool>) {
        let in_fb = |a: u64| fb.1 != 0 && a >= fb.0 && a - fb.0 < fb.1;
        let touches_fb = |a: u64, len: u64| fb.1 != 0 && a < fb.0.saturating_add(fb.1) && fb.0 < a + len;
        let mut at = 0;
        while at < top {
            let v = virt + at;
            let pdpt = self.next(self.entry(self.root_for(v), v >> 39 & 511));
            let pd = self.next(self.entry(pdpt, v >> 30 & 511));
            match if at == 0 || touches_fb(at, HUGE) { None } else { ram(at, HUGE) } {
                Some(true) => unsafe { *self.entry(pd, v >> 21 & 511) = arch::block(at, true, true) },
                Some(false) => unsafe { *self.entry(pd, v >> 21 & 511) = arch::block_device(at) },
                None => {
                    let pt = self.next(self.entry(pd, v >> 21 & 511));
                    for p in (0..HUGE).step_by(PAGE as usize) {
                        if at + p == 0 {
                            continue;
                        }
                        let e = if in_fb(at + p) {
                            arch::page_framebuffer(at + p)
                        } else if ram(at + p, PAGE) == Some(true) {
                            arch::page(at + p, true, true)
                        } else {
                            arch::page_device(at + p)
                        };
                        unsafe { *self.entry(pt, (v + p) >> 12 & 511) = e };
                    }
                }
            }
            at += HUGE;
        }
    }
    fn map_page(&self, virt: u64, phys: u64, write: bool, exec: bool) {
        let pdpt = self.next(self.entry(self.root_for(virt), virt >> 39 & 511));
        let pd = self.next(self.entry(pdpt, virt >> 30 & 511));
        let pt = self.next(self.entry(pd, virt >> 21 & 511));
        unsafe { *self.entry(pt, virt >> 12 & 511) = arch::page(phys, write, exec) };
    }
}

const SECRET_ENTRY: &str = "machine.secret";
const SLOT_ENTRY: &str = silica_formats::slots::Booted::ENTRY;
const KEYS_ENTRY: &str = "boot.keys";
const SECRET_VARIABLE: [u16; 20] = {
    let name = b"SilicaMachineSecret";
    let mut w = [0u16; 20];
    let mut i = 0;
    while i < name.len() {
        w[i] = name[i] as u16;
        i += 1;
    }
    w
};

fn machine_secret(rt: *const efi::RuntimeServices, seed: &[u8; 32], trusted: bool, out: &mut [u8; 32]) {
    let want = efi::VARIABLE_NON_VOLATILE | efi::VARIABLE_BOOTSERVICE_ACCESS;
    let (mut size, mut attrs) = (out.len(), 0u32);
    let st =
        unsafe { ((*rt).get_variable)(SECRET_VARIABLE.as_ptr(), &efi::SILICA_VARIABLES, &mut attrs, &mut size, out.as_mut_ptr().cast()) };
    use kernel_core::boot::{SecretKept, SecretPlan, secret_plan};
    let kept = match st {
        efi::SUCCESS if size == out.len() && attrs == want => SecretKept::Exactly,
        efi::SUCCESS | efi::BUFFER_TOO_SMALL => SecretKept::Otherwise,
        efi::NOT_FOUND => SecretKept::Missing,
        _ => SecretKept::Unreadable,
    };
    let plan = secret_plan(kept, trusted);
    if plan == SecretPlan::Use {
        return;
    }
    let mut made = Blake2s::keyed(seed).update(b"machine secret").finish();
    out.copy_from_slice(&made);
    silica_formats::blake2s::zero(&mut made);
    if plan == SecretPlan::ThisBoot {
        print(if kept == SecretKept::Unreadable {
            "WARNING: loader: the firmware could not say what it keeps of this machine's secret: keys made from it last this boot only\r\n"
        } else {
            "WARNING: loader: no source of randomness the loader trusts: this machine's secret is not made to last; keys made from it last this boot only\r\n"
        });
        return;
    }
    let stored = unsafe {
        let _ = ((*rt).set_variable)(SECRET_VARIABLE.as_ptr(), &efi::SILICA_VARIABLES, 0, 0, ptr::null());
        ((*rt).set_variable)(SECRET_VARIABLE.as_ptr(), &efi::SILICA_VARIABLES, want, out.len(), out.as_ptr().cast())
    };
    if stored == efi::SUCCESS {
        print("loader: made this machine's secret; the firmware keeps it for its loader alone\r\n");
    } else {
        print("WARNING: loader: the firmware cannot keep this machine's secret: keys made from it last this boot only\r\n");
    }
}

fn boot_archive(
    boot: &Boot,
    read: (u64, u64),
    secret: &mut [u8; 32],
    booted: Option<[u8; silica_formats::slots::Booted::LEN]>,
) -> (u64, u64) {
    use silica_formats::ramdisk;
    let as_ramdisk = |bytes: &[u8]| {
        let at = boot.pages(efi::MEM_SILICA_RAMDISK, bytes.len() as u64, "out of memory for the boot archive");
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, bytes.len()) };
        (at, bytes.len() as u64)
    };
    if read.1 == 0 {
        return (0, 0);
    }
    let disk = unsafe { core::slice::from_raw_parts(read.0 as *const u8, read.1 as usize) };
    if ramdisk::check(disk, ramdisk::crc32c_update).is_err() {
        return as_ramdisk(disk);
    }
    let n = ramdisk::entries(disk).count() + 3;
    let scratch =
        boot.pages(efi::MEM_LOADER_DATA, (n * core::mem::size_of::<(&str, &[u8])>()) as u64, "out of memory for the boot archive");
    let list = scratch as *mut (&str, &[u8]);
    let mut k = 0;
    for (name, data) in ramdisk::entries(disk) {
        if [SECRET_ENTRY, SLOT_ENTRY, KEYS_ENTRY].contains(&name) {
            print("WARNING: loader: the boot volume's archive has its own ");
            print(name);
            print(", which is not used\r\n");
            continue;
        }
        unsafe { list.add(k).write((name, data)) };
        k += 1;
    }
    unsafe { list.add(k).write((SECRET_ENTRY, &secret[..])) };
    k += 1;
    unsafe { list.add(k).write((KEYS_ENTRY, trust::KEYS)) };
    k += 1;
    if let Some(b) = &booted {
        unsafe { list.add(k).write((SLOT_ENTRY, &b[..])) };
        k += 1;
    }
    let entries = unsafe { core::slice::from_raw_parts(list, k) };
    let made = ramdisk::archive_len(entries).map(|len| {
        let at = boot.pages(efi::MEM_SILICA_RAMDISK, len as u64, "out of memory for the boot archive");
        let out = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len) };
        ramdisk::write(entries, out, ramdisk::crc32c_update).map(|len| (at, len as u64))
    });
    silica_formats::blake2s::zero(secret);
    match made.flatten() {
        Some(a) => a,
        None => {
            print("WARNING: loader: the boot archive has no room for the machine's secret; it is handed over without it\r\n");
            as_ramdisk(disk)
        }
    }
}

fn gather_entropy(boot: &Boot) -> ([u8; 32], u64) {
    let mut h = Blake2s::new();
    h.update(b"silica boot seed 1");
    let mut sources = 0;
    let mut fw = [0u8; 32];
    if let Some(rng) = boot.locate::<efi::Rng>(&efi::RNG)
        && unsafe { ((*rng).get_rng)(rng, ptr::null(), 32, fw.as_mut_ptr()) } == efi::SUCCESS
        && fw != [0; 32]
    {
        sources |= ENTROPY_FIRMWARE;
    }
    h.update(&fw);
    silica_formats::blake2s::zero(&mut fw);
    let mut cpu = [0u8; 32];
    let mut got = 0;
    for slot in cpu.as_chunks_mut::<8>().0 {
        if let Some(v) = arch::cpu_random() {
            *slot = v.to_le_bytes();
            got += 1;
        }
    }
    let words = cpu.as_chunks::<8>().0;
    if got == words.len() && words.iter().any(|w| w != &words[0]) {
        sources |= ENTROPY_CPU;
    }
    h.update(&cpu);
    silica_formats::blake2s::zero(&mut cpu);
    let mut x = arch::counter();
    for i in 0..4096u64 {
        let t = arch::counter();
        x = x.rotate_left(7) ^ t ^ i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        if i % 64 == 63 {
            h.update(&x.to_le_bytes());
        }
    }
    h.update(&arch::counter().to_le_bytes());
    (h.finish(), sources)
}

fn unix_seconds(t: &efi::Time) -> u64 {
    if t.year < 1970 || t.month == 0 || t.month > 12 || t.day == 0 {
        return 0;
    }
    let y = t.year as i64 - (t.month <= 2) as i64;
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (t.month as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + t.day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let mut s = days * 86_400 + t.hour as i64 * 3600 + t.minute as i64 * 60 + t.second as i64;
    if t.timezone != 0x7FF {
        s -= t.timezone as i64 * 60;
    }
    s.max(0) as u64
}

fn region_kind(d: &efi::MemoryDescriptor) -> RegionKind {
    if matches!(d.ty, efi::MEM_MMIO | efi::MEM_MMIO_PORT) && d.attr & efi::MEMORY_RUNTIME != 0 {
        return RegionKind::Withheld;
    }
    kind_of(d.ty)
}

fn kind_of(ty: u32) -> RegionKind {
    match ty {
        efi::MEM_CONVENTIONAL | efi::MEM_BS_CODE | efi::MEM_BS_DATA | efi::MEM_LOADER_CODE => RegionKind::Usable,
        efi::MEM_LOADER_DATA => RegionKind::Loader,
        efi::MEM_SILICA_KERNEL => RegionKind::Kernel,
        efi::MEM_SILICA_RAMDISK => RegionKind::Ramdisk,
        efi::MEM_SILICA_CRASH => RegionKind::Kernel,
        efi::MEM_RUNTIME_CODE | efi::MEM_RUNTIME_DATA => RegionKind::Kernel,
        efi::MEM_MMIO | efi::MEM_MMIO_PORT | efi::MEM_RESERVED => RegionKind::Firmware,
        _ => RegionKind::FirmwareMemory,
    }
}

const MAX_REGIONS: usize = 1024;
const MAP_BYTES: u64 = 256 * 1024;

const CRASH_AT: [u64; 3] = [0x0300_0000, 0x0380_0000, 0x03C0_0000];

#[unsafe(no_mangle)]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "efiapi" fn efi_main(image: efi::Handle, st: *const efi::SystemTable) -> efi::Status {
    let loader_tsc = arch::counter();
    arch::console(st);
    let (bs, rt, cfg) =
        unsafe { ((*st).boot_services, (*st).runtime_services, core::slice::from_raw_parts((*st).config_table, (*st).config_count)) };
    let boot = Boot { bs };

    let map = boot.pages(efi::MEM_LOADER_DATA, MAP_BYTES, "out of memory for the firmware memory map");
    let memory_map = || {
        let (mut size, mut key, mut stride, mut version) = (MAP_BYTES as usize, 0usize, 0usize, 0u32);
        if unsafe { ((*bs).get_memory_map)(&mut size, map as *mut u8, &mut key, &mut stride, &mut version) } != efi::SUCCESS
            || size > MAP_BYTES as usize
            || stride < size_of::<efi::MemoryDescriptor>()
            || !stride.is_multiple_of(align_of::<efi::MemoryDescriptor>())
            || !size.is_multiple_of(stride)
        {
            fail("cannot read the firmware memory map");
        }
        (size, stride, key)
    };
    let (size, dsize, _) = memory_map();
    let mut ram = u64::MAX;
    for i in 0..size / dsize {
        let d = unsafe { &*((map as usize + i * dsize) as *const efi::MemoryDescriptor) };
        if !matches!(kind_of(d.ty), RegionKind::Firmware | RegionKind::FirmwareMemory) {
            ram = ram.min(d.phys);
        }
    }
    let crash = boot.crash_region(if ram == u64::MAX { 0 } else { ram & !0xF_FFFF });

    let li: *mut efi::LoadedImage = boot.protocol(image, &efi::LOADED_IMAGE).unwrap_or_else(|| fail("no loaded-image protocol"));
    let device = unsafe { (*li).device };
    let bytes =
        |f: (u64, u64)| unsafe { core::slice::from_raw_parts(if f.1 == 0 { ptr::dangling() } else { f.0 as *const u8 }, f.1 as usize) };
    let (cmdline, (kfile, klen), ramdisk, statement, booted, t_open, t_files) = match slots::find(&boot, device) {
        Some(disk) => {
            let t_open = arch::counter();
            let l = disk.boot(&boot, rt);
            refuse_unsupported();
            (l.cmdline, l.kernel, l.archive, l.statement, Some(l.booted.encode()), t_open, arch::counter())
        }
        None => {
            let fs: *mut efi::SimpleFs = boot.protocol(device, &efi::SIMPLE_FS).unwrap_or_else(|| fail("boot volume has no file system"));
            let mut root: *mut efi::File = ptr::null_mut();
            if unsafe { ((*fs).open_volume)(fs, &mut root) } != efi::SUCCESS {
                fail("cannot open the boot volume");
            }
            let t_open = arch::counter();
            let cmdline = boot.read(root, "SILICA\\CMDLINE.TXT", efi::MEM_LOADER_DATA).unwrap_or((0, 0));
            harness(bytes(cmdline));
            let kernel =
                boot.read(root, "SILICA\\KERNEL.ELF", efi::MEM_LOADER_DATA).unwrap_or_else(|| fail("SILICA\\KERNEL.ELF not found"));
            let ramdisk = boot.read(root, "SILICA\\RAMDISK.IMG", efi::MEM_LOADER_DATA).unwrap_or((0, 0));
            let signature = boot.read(root, "SILICA\\BOOT.SIG", efi::MEM_LOADER_DATA).unwrap_or((0, 0));
            let t_files = arch::counter();
            refuse_unsupported();
            let (epoch, statement) = trust::verify(bytes(signature), bytes(kernel), bytes(ramdisk), bytes(cmdline));
            trust::not_before(rt, epoch);
            (cmdline, kernel, ramdisk, statement, None, t_open, t_files)
        }
    };
    let mut tpm = trust::tpm(&boot);
    if let Some(tpm) = &mut tpm {
        trust::measure(tpm, 8, bytes(cmdline), "silica: command line");
        trust::measure(tpm, 9, statement, "silica: boot statement");
    }
    let t_trust = arch::counter();

    let (mut seed, entropy_sources) = gather_entropy(&boot);
    let mut secret = [0u8; 32];
    match &mut tpm {
        Some(tpm) => {
            if trust::machine_secret(tpm, rt, &seed, entropy_sources != 0, &mut secret) == trust::Secret::Kept {
                let _ = unsafe { ((*rt).set_variable)(SECRET_VARIABLE.as_ptr(), &efi::SILICA_VARIABLES, 0, 0, ptr::null()) };
            }
        }
        None => machine_secret(rt, &seed, entropy_sources != 0, &mut secret),
    }
    drop(tpm);
    let ramdisk = boot_archive(&boot, ramdisk, &mut secret, booted);
    silica_formats::blake2s::zero(&mut secret);
    let t_entropy = arch::counter();
    let mut time = efi::Time::default();
    let wall_secs = if unsafe { ((*rt).get_time)(&mut time, ptr::null_mut()) } == efi::SUCCESS { unix_seconds(&time) } else { 0 };
    let wall_tsc = arch::counter();

    let file = unsafe { core::slice::from_raw_parts(kfile as *const u8, klen as usize) };
    let elf = Elf::parse(file, arch::MACHINE).unwrap_or_else(|_| fail(arch::NOT_OURS));
    let (lo, hi) = elf.span().unwrap_or_else(|| fail("kernel image has no loadable segments"));
    if !elf.pie || lo != KERNEL_BASE || hi - lo > 64 << 20 {
        fail("kernel image is not position-independent at the kernel base, or is over 64 MiB");
    }
    let slots = ((2u64 << 30) - (128 << 20) - (hi - lo)) / HUGE;
    let mut rnd = Blake2s::keyed(&seed).update(b"kernel address slide").finish();
    let slide_word = u64::from_le_bytes([rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7]]);
    silica_formats::blake2s::zero(&mut rnd);
    let slide = (slide_word % slots) * HUGE;
    let entropy = Blake2s::keyed(&seed).update(b"root task").finish();
    silica_formats::blake2s::zero(&mut seed);
    let kphys = boot.pages(efi::MEM_SILICA_KERNEL, hi - lo, "out of memory for the kernel image");
    for s in elf.segments() {
        unsafe { ptr::copy_nonoverlapping(s.data.as_ptr(), (kphys + (s.vaddr - lo)) as *mut u8, s.data.len()) };
    }
    for r in elf.relative_relocs() {
        let (at, addend) = r.unwrap_or_else(|_| fail("kernel image has a relocation the loader cannot apply"));
        if at < lo || at.checked_add(8).is_none_or(|e| e > hi) {
            fail("kernel relocation outside the image");
        }
        unsafe { ((kphys + (at - lo)) as *mut u64).write_unaligned(addend.wrapping_add(slide)) };
    }
    arch::sync_code(kphys, hi - lo);

    let mut fb = (0u64, 0u32, 0u32, 0u32, 0u32);
    if let Some(gop) = boot.locate::<efi::Gop>(&efi::GOP) {
        unsafe {
            let m = (*gop).mode;
            if !m.is_null() && !(*m).info.is_null() && (*(*m).info).format <= 1 {
                let i = &*(*m).info;
                fb = ((*m).fb_base, i.width, i.height, i.stride, i.format + 1);
            }
        }
    }
    let rsdp = cfg.iter().find(|c| c.guid == efi::ACPI2).map_or(0, |c| c.table as u64);
    arch::console_from_acpi(rsdp);

    let info_page = boot.pages(efi::MEM_LOADER_DATA, PAGE, "out of memory for boot information");
    let regions = boot.pages(efi::MEM_LOADER_DATA, (MAX_REGIONS * size_of::<Region>()) as u64, "out of memory for the region table");
    let (size, dsize, _) = memory_map();
    let mut top = 4u64 << 30;
    for i in 0..size / dsize {
        let d = unsafe { &*((map as usize + i * dsize) as *const efi::MemoryDescriptor) };
        if !matches!(kind_of(d.ty), RegionKind::Firmware | RegionKind::FirmwareMemory) {
            top = top.max(d.phys + d.pages * PAGE);
        }
    }
    let top = (top + (1 << 30) - 1) & !((1 << 30) - 1);
    let root = boot.pages(efi::MEM_SILICA_KERNEL, PAGE, "out of memory for page tables");
    let low = if arch::SPLIT_ROOTS { boot.pages(efi::MEM_SILICA_KERNEL, PAGE, "out of memory for page tables") } else { root };
    let tables = Tables { boot: &boot, root, low };
    if arch::MAP_ALL {
        #[cfg(target_arch = "x86_64")]
        tables.map_physical(PHYS_MAP_BASE, top, (fb.0, fb.3 as u64 * fb.2 as u64 * 4), |at, len| {
            let mut covered = 0;
            for i in 0..size / dsize {
                let d = unsafe { &*((map as usize + i * dsize) as *const efi::MemoryDescriptor) };
                if kind_of(d.ty) == RegionKind::Firmware {
                    continue;
                }
                let (s, e) = (d.phys.max(at), d.phys.saturating_add(d.pages.saturating_mul(PAGE)).min(at + len));
                covered += e.saturating_sub(s);
            }
            match covered {
                0 => Some(false),
                c if c >= len => Some(true),
                _ => None,
            }
        });
        #[cfg(not(target_arch = "x86_64"))]
        tables.map_huge(PHYS_MAP_BASE, 0, top, true, true);
    } else {
        let count = size / dsize;
        let desc = |i: usize| unsafe { &*((map as usize + i * dsize) as *const efi::MemoryDescriptor) };
        let overlaps_firmware = |at: u64, len: u64| {
            let end = at.saturating_add(len);
            (0..count).any(|j| {
                let d = desc(j);
                if kind_of(d.ty) != RegionKind::Firmware {
                    return false;
                }
                let d_end = d.phys.saturating_add(d.pages.saturating_mul(PAGE));
                d.phys < end && d_end > at
            })
        };
        let block_all_ram = |blk: u64| {
            if blk == 0 || overlaps_firmware(blk, HUGE) {
                return false;
            }
            let end = blk + HUGE;
            let mut cur = blk;
            while cur < end {
                let mut next = cur;
                for j in 0..count {
                    let d = desc(j);
                    if kind_of(d.ty) == RegionKind::Firmware {
                        continue;
                    }
                    let d_end = d.phys.saturating_add(d.pages.saturating_mul(PAGE));
                    if d.phys <= cur && d_end > next {
                        next = d_end;
                    }
                }
                if next <= cur {
                    return false;
                }
                cur = next.min(end);
            }
            true
        };
        for i in 0..count {
            let d = desc(i);
            if kind_of(d.ty) == RegionKind::Firmware || d.pages == 0 {
                continue;
            }
            let d_start = d.phys;
            let d_end = d.phys.saturating_add(d.pages.saturating_mul(PAGE));
            let mut blk = d_start & !(HUGE - 1);
            while blk < d_end {
                let full = if d_start <= blk && d_end >= blk.saturating_add(HUGE) {
                    blk != 0 && !overlaps_firmware(blk, HUGE)
                } else {
                    block_all_ram(blk)
                };
                if full {
                    tables.map_huge(PHYS_MAP_BASE + blk, blk, HUGE, true, true);
                } else {
                    let seg_start = d_start.max(blk) & !(PAGE - 1);
                    let seg_end = d_end.min(blk.saturating_add(HUGE));
                    let mut p = seg_start;
                    while p < seg_end {
                        if p != 0 && !overlaps_firmware(p, PAGE) {
                            tables.map_page(PHYS_MAP_BASE + p, p, true, true);
                        }
                        p = p.saturating_add(PAGE);
                    }
                }
                blk = blk.saturating_add(HUGE);
            }
        }
    }
    unsafe { *tables.entry(tables.low, 0) = *tables.entry(tables.root, 256) };
    for s in elf.segments() {
        let (write, exec) = (s.flags & PF_W != 0, s.flags & PF_X != 0);
        if write && exec {
            fail("kernel image has a segment that is writable and executable");
        }
        let mut v = s.vaddr & !(PAGE - 1);
        while v < s.vaddr + s.memsz {
            tables.map_page(v + slide, kphys + (v - lo), write, exec);
            v += PAGE;
        }
    }

    let t_end = arch::counter();

    let mut tries = 0;
    let (size, dsize) = loop {
        let (size, dsize, key) = memory_map();
        if unsafe { ((*bs).exit_boot_services)(image, key) } == efi::SUCCESS {
            arch::console_after_exit();
            break (size, dsize);
        }
        tries += 1;
        if tries == 3 {
            fail("the firmware refused ExitBootServices");
        }
    };
    let t_exit = arch::counter();
    print("loader: ticks: volume ");
    print_u64(t_open.wrapping_sub(loader_tsc));
    print(", files ");
    print_u64(t_files.wrapping_sub(t_open));
    print(", trust ");
    print_u64(t_trust.wrapping_sub(t_files));
    print(", entropy ");
    print_u64(t_entropy.wrapping_sub(t_trust));
    print(", wall clock ");
    print_u64(wall_tsc.wrapping_sub(t_entropy));
    print(", layout ");
    print_u64(t_end.wrapping_sub(wall_tsc));
    print(", the firmware's exit ");
    print_u64(t_exit.wrapping_sub(t_end));
    print("\r\n");

    let count = size / dsize;
    let desc = |i: usize| unsafe { &*((map as usize + i * dsize) as *const efi::MemoryDescriptor) };
    let out = unsafe { core::slice::from_raw_parts_mut(regions as *mut Region, MAX_REGIONS) };
    let n = match kernel_core::boot::convert_map(
        count,
        |i| {
            let d = desc(i);
            (d.phys, d.pages.saturating_mul(PAGE), region_kind(d) as u32)
        },
        out,
    ) {
        Ok(n) => n,
        Err(why) => fail(why),
    };

    let info = BootInfo {
        magic: BOOT_MAGIC,
        version: BOOT_VERSION,
        reserved: 0,
        phys_map_len: top,
        kernel_phys: kphys,
        kernel_virt: lo + slide,
        kernel_len: hi - lo,
        kernel_slide: slide,
        regions,
        region_count: n as u64,
        ramdisk: ramdisk.0,
        ramdisk_len: ramdisk.1,
        cmdline: cmdline.0,
        cmdline_len: cmdline.1,
        rsdp,
        fb_base: fb.0,
        fb_width: fb.1,
        fb_height: fb.2,
        fb_stride: fb.3,
        fb_format: fb.4,
        entropy,
        entropy_sources,
        wall_secs,
        wall_tsc,
        loader_tsc,
        crash,
    };
    unsafe {
        (info_page as *mut BootInfo).write(info);
        arch::handover(tables.root, tables.low, elf.entry.wrapping_add(slide), info_page)
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    fail("internal error (panic)")
}
