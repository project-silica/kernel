use crate::hal::{Hal, Watched};
use crate::kernel::Kernel;
use crate::mem::Paddr;
use core::cell::Cell;
use silica_abi::{ObjectType, Rights};

pub(crate) struct LineWatch {
    slot: Cell<Paddr>,
    frame: Cell<Paddr>,
    offset: Cell<u64>,
    mask: Cell<u32>,
    seen: Cell<u32>,
    quiet_slot: Cell<Paddr>,
    quiet_frame: Cell<Paddr>,
    quiet_offset: Cell<u64>,
    quiet_bits: Cell<u32>,
    cpu: Cell<u16>,
    next: Cell<u8>,
}

impl LineWatch {
    pub(crate) const fn new() -> LineWatch {
        LineWatch {
            slot: Cell::new(0),
            frame: Cell::new(0),
            offset: Cell::new(0),
            mask: Cell::new(0),
            seen: Cell::new(0),
            quiet_slot: Cell::new(0),
            quiet_frame: Cell::new(0),
            quiet_offset: Cell::new(0),
            quiet_bits: Cell::new(0),
            cpu: Cell::new(0),
            next: Cell::new(0),
        }
    }
}

pub const WATCHED_PER_CPU: usize = 4;

impl<H: Hal> Kernel<H> {
    fn line_watch(&self, line: usize) -> Option<&LineWatch> {
        let w = &self.watches[line];
        (w.slot.get() != 0).then_some(w)
    }

    fn watched(&self) -> impl Iterator<Item = (usize, &LineWatch)> {
        let mut next = self.watched.get() as usize;
        core::iter::from_fn(move || {
            let line = next.checked_sub(1)?;
            let w = &self.watches[line];
            next = w.next.get() as usize;
            Some((line, w))
        })
    }

    fn names(&self, slot: Paddr, frame: Paddr, offset: u64, rights: Rights) -> bool {
        self.slot(slot).cap().is_some_and(|c| {
            c.ty == ObjectType::Frame
                && c.obj == frame
                && c.rights.has(rights)
                && c.flags & crate::cap::FLAG_DEVICE == 0
                && offset < 1u64 << c.bits
        })
    }

    fn word(&self, w: &LineWatch) -> Option<Paddr> {
        self.names(w.slot.get(), w.frame.get(), w.offset.get(), Rights::READ).then(|| w.frame.get() + w.offset.get())
    }

    fn quiet(&self, w: &LineWatch) -> Option<Paddr> {
        let s = w.quiet_slot.get();
        (s != 0 && self.names(s, w.quiet_frame.get(), w.quiet_offset.get(), Rights(Rights::READ.0 | Rights::WRITE.0)))
            .then(|| w.quiet_frame.get() + w.quiet_offset.get())
    }

    fn loud(&self, w: &LineWatch) {
        if let Some(q) = self.quiet(w) {
            self.phys.device_word_update(q, 0, w.quiet_bits.get());
        }
    }

    pub(crate) fn watch_line(&self, line: usize, cpu: usize, slot: Paddr, frame: Paddr, offset: u64, mask: u32) {
        self.unwatch_line(line);
        let w = &self.watches[line];
        w.frame.set(frame);
        w.offset.set(offset);
        w.mask.set(mask);
        w.seen.set(self.phys.device_word(frame + offset) & mask);
        w.cpu.set(cpu as u16);
        w.quiet_slot.set(0);
        w.slot.set(slot);
        w.next.set(self.watched.replace(line as u8 + 1));
    }

    pub(crate) fn unwatch_line(&self, line: usize) {
        if let Some(w) = self.line_watch(line) {
            self.release(line, w);
        }
    }

    pub(crate) fn move_watch(&self, line: usize, to: usize) {
        if let Some(w) = self.line_watch(line) {
            let old = w.cpu.get() as usize;
            if old != to {
                self.loud(w);
                w.cpu.set(to as u16);
                if old != self.hal.cpu() {
                    self.hal.kick(old, false);
                }
            }
        }
    }

    fn release(&self, line: usize, w: &LineWatch) {
        self.loud(w);
        w.quiet_slot.set(0);
        w.slot.set(0);
        let me = line as u8 + 1;
        match self.watched().find(|(_, before)| before.next.get() == me) {
            Some((_, before)) => before.next.set(w.next.get()),
            None => self.watched.set(w.next.get()),
        }
        let cpu = w.cpu.get() as usize;
        if cpu != self.hal.cpu() {
            self.hal.kick(cpu, false);
        }
    }

    pub(crate) fn quiet_line(&self, line: usize, slot: Paddr, frame: Paddr, offset: u64, bits: u32) -> bool {
        let Some(w) = self.line_watch(line) else { return false };
        self.loud(w);
        w.quiet_frame.set(frame);
        w.quiet_offset.set(offset);
        w.quiet_bits.set(bits);
        w.quiet_slot.set(slot);
        self.loud(w);
        true
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn unwatch_space(&self, start: Paddr, end: Paddr) {
        let within = |s: Paddr| start <= s && s < end;
        for (line, w) in self.watched() {
            if within(w.quiet_slot.get()) {
                self.loud(w);
                w.quiet_slot.set(0);
            }
            if within(w.slot.get()) {
                self.release(line, w);
            }
        }
    }

    #[inline(always)]
    pub(crate) fn line_news(&self, line: usize) -> bool {
        self.watched.get() == 0 || self.line_news_slow(line)
    }

    #[inline(never)]
    fn line_news_slow(&self, line: usize) -> bool {
        let Some(w) = self.line_watch(line) else { return true };
        let Some(word) = self.word(w) else { return true };
        let now = self.phys.device_word(word) & w.mask.get();
        now != w.seen.replace(now)
    }

    pub(crate) fn begin_watches(&self, out: &mut [Watched; WATCHED_PER_CPU]) -> usize {
        let me = self.hal.cpu() as u16;
        let mut n = 0;
        for (_, w) in self.watched() {
            if n == WATCHED_PER_CPU || w.cpu.get() != me {
                continue;
            }
            let Some(word) = self.word(w) else { continue };
            out[n] = Watched { at: self.phys.ptr(word).cast::<u32>().cast_const(), mask: w.mask.get(), seen: w.seen.get() };
            n += 1;
            if let Some(q) = self.quiet(w) {
                self.phys.device_word_update(q, w.quiet_bits.get(), 0);
            }
        }
        n
    }

    pub(crate) fn end_watches(&self) {
        if self.watched.get() == 0 {
            return;
        }
        let me = self.hal.cpu() as u16;
        for (_, w) in self.watched().filter(|(_, w)| w.cpu.get() == me) {
            self.loud(w);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        for (line, w) in self.watched().filter(|(_, w)| w.cpu.get() == me) {
            let Some(word) = self.word(w) else { continue };
            if self.phys.device_word(word) & w.mask.get() != w.seen.get() {
                self.irq(line);
            }
        }
    }
}
