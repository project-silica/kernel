#![allow(unsafe_code)]

use crate::{Cap, Rights};
use silica_abi::{
    IPC_BADGES, IPC_CAP_DERIVE, IPC_CAP_DUPLICATE, IPC_CAP_MINT, IPC_CAP_MOVE, IPC_CAP_RIGHTS_SHIFT, IPC_CAP_SLOT, IPC_CAPS, IPC_RECV,
    IPC_RECV_TYPES, MsgInfo,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    Lend,
    Duplicate,
    Give,
    Mint(Rights, u64),
}

#[derive(Clone, Copy, Debug)]
pub struct IpcBuffer(*mut u64);

impl IpcBuffer {
    pub unsafe fn new(addr: usize) -> IpcBuffer {
        IpcBuffer(addr as *mut u64)
    }

    fn at(&self, byte: usize) -> *mut u64 {
        debug_assert!(byte < 1 << silica_abi::IPC_BUFFER_BITS && byte.is_multiple_of(8));
        unsafe { self.0.add(byte / 8) }
    }

    pub fn word(&self, i: usize) -> u64 {
        assert!(i < MsgInfo::MAX_WORDS);
        unsafe { self.at(i * 8).read_volatile() }
    }

    pub fn set_word(&self, i: usize, v: u64) {
        assert!(i < MsgInfo::MAX_WORDS);
        unsafe { self.at(i * 8).write_volatile(v) }
    }

    pub fn copy_in(&self, offset: usize, bytes: &[u8]) {
        assert!(offset.checked_add(bytes.len()).is_some_and(|end| end <= MsgInfo::MAX_WORDS * 8));
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.0.cast::<u8>().add(offset), bytes.len()) }
    }

    pub fn copy_out(&self, offset: usize, out: &mut [u8]) {
        assert!(offset.checked_add(out.len()).is_some_and(|end| end <= MsgInfo::MAX_WORDS * 8));
        unsafe { core::ptr::copy_nonoverlapping(self.0.cast::<u8>().add(offset), out.as_mut_ptr(), out.len()) }
    }

    #[allow(clippy::mut_from_ref)]
    pub unsafe fn message_bytes(&self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.0.cast::<u8>(), MsgInfo::MAX_WORDS * 8) }
    }

    pub fn pass(&self, i: usize, cap: Cap, how: Pass) {
        assert!(i < MsgInfo::MAX_CAPS);
        let entry = match how {
            Pass::Lend => IPC_CAP_DERIVE << 60,
            Pass::Duplicate => IPC_CAP_DUPLICATE << 60,
            Pass::Give => IPC_CAP_MOVE << 60,
            Pass::Mint(rights, badge) => {
                unsafe { self.at(IPC_BADGES + i * 8).write_volatile(badge) }
                IPC_CAP_MINT << 60 | u64::from(rights.0 & 0xF) << IPC_CAP_RIGHTS_SHIFT
            }
        };
        unsafe { self.at(IPC_CAPS + i * 8).write_volatile(cap.0 & IPC_CAP_SLOT | entry) }
    }

    pub fn kept(&self, i: usize) -> bool {
        assert!(i < MsgInfo::MAX_CAPS);
        unsafe { self.at(IPC_CAPS + i * 8).read_volatile() != 0 }
    }

    pub fn accept(&self, i: usize, slot: u64) {
        assert!(i < MsgInfo::MAX_CAPS);
        unsafe { self.at(IPC_RECV + i * 8).write_volatile(slot) }
    }

    pub fn accepted(&self, i: usize) -> u64 {
        assert!(i < MsgInfo::MAX_CAPS);
        unsafe { self.at(IPC_RECV + i * 8).read_volatile() }
    }

    pub fn received_types(&self) -> u64 {
        unsafe { self.at(IPC_RECV_TYPES).read_volatile() }
    }
}
