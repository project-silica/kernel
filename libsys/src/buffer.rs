//! The IPC buffer: two pages a thread shares with the kernel for the parts
//! of a message that do not fit in registers.
#![allow(unsafe_code)]

use crate::{Cap, Rights};
use silica_abi::{
    IPC_BADGES, IPC_CAP_DERIVE, IPC_CAP_DUPLICATE, IPC_CAP_MINT, IPC_CAP_MOVE, IPC_CAP_RIGHTS_SHIFT, IPC_CAP_SLOT, IPC_CAPS, IPC_RECV,
    IPC_RECV_TYPES, MsgInfo,
};

/// How a capability is passed in a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    /// The receiver gets a capability derived from the sender's: the sender
    /// can take it back by revoking its own.
    Lend,
    /// The receiver gets an independent duplicate.
    Duplicate,
    /// The receiver gets the capability itself; the sender no longer has it
    /// ([`IpcBuffer::kept`] says whether it went).
    Give,
    /// The receiver gets a new capability beside the sender's, with only
    /// these rights and this badge (`IPC_CAP_MINT`): `cap_duplicate` and
    /// [`Pass::Give`] in one, made as the message is delivered.
    Mint(Rights, u64),
}

/// A thread's IPC buffer.
#[derive(Clone, Copy, Debug)]
pub struct IpcBuffer(*mut u64);

impl IpcBuffer {
    /// The buffer at `addr`.
    ///
    /// # Safety
    /// `addr` must be where the calling thread's IPC buffer frame (the one
    /// given to `thread_configure`, or `RootInfo::ipc_buffer`) is mapped
    /// read-write, and stay so while the value is used.
    pub unsafe fn new(addr: usize) -> IpcBuffer {
        IpcBuffer(addr as *mut u64)
    }

    fn at(&self, byte: usize) -> *mut u64 {
        debug_assert!(byte < 1 << silica_abi::IPC_BUFFER_BITS && byte.is_multiple_of(8));
        // SAFETY: inside the buffer the constructor's caller vouched for.
        unsafe { self.0.add(byte / 8) }
    }

    /// Message word `i` (words 0..3 travel in registers instead).
    pub fn word(&self, i: usize) -> u64 {
        assert!(i < MsgInfo::MAX_WORDS);
        // SAFETY: a word of the buffer; the kernel writes it only while
        // this thread is inside a system call.
        unsafe { self.at(i * 8).read_volatile() }
    }

    /// Set message word `i`.
    pub fn set_word(&self, i: usize, v: u64) {
        assert!(i < MsgInfo::MAX_WORDS);
        // SAFETY: as for `word`.
        unsafe { self.at(i * 8).write_volatile(v) }
    }

    /// Copy `bytes` into the message area starting at byte `offset`.
    pub fn copy_in(&self, offset: usize, bytes: &[u8]) {
        assert!(offset.checked_add(bytes.len()).is_some_and(|end| end <= MsgInfo::MAX_WORDS * 8));
        // SAFETY: the range was just checked to lie in the message area of
        // the buffer; `bytes` is ordinary memory elsewhere.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.0.cast::<u8>().add(offset), bytes.len()) }
    }

    /// Copy from the message area starting at byte `offset` into `out`.
    pub fn copy_out(&self, offset: usize, out: &mut [u8]) {
        assert!(offset.checked_add(out.len()).is_some_and(|end| end <= MsgInfo::MAX_WORDS * 8));
        // SAFETY: as for `copy_in`.
        unsafe { core::ptr::copy_nonoverlapping(self.0.cast::<u8>().add(offset), out.as_mut_ptr(), out.len()) }
    }

    /// The whole message area as bytes, to write a message where the kernel
    /// takes it from (bytes 0..32 are the four words the registers carry,
    /// read back with [`IpcBuffer::word`]).
    ///
    /// # Safety
    /// While the slice lives nothing else reads or writes the buffer: no
    /// other method of any copy of this `IpcBuffer`, and no system call by
    /// this thread (the kernel writes the buffer during them).
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn message_bytes(&self) -> &mut [u8] {
        // SAFETY: the message area of the buffer the constructor's caller
        // vouched for, mapped read-write; the caller of this function
        // promises it is used through this slice alone while it lives.
        unsafe { core::slice::from_raw_parts_mut(self.0.cast::<u8>(), MsgInfo::MAX_WORDS * 8) }
    }

    /// Name the capability to pass as number `i` of the next message that
    /// says it carries more than `i` capabilities.
    pub fn pass(&self, i: usize, cap: Cap, how: Pass) {
        assert!(i < MsgInfo::MAX_CAPS);
        let entry = match how {
            Pass::Lend => IPC_CAP_DERIVE << 60,
            Pass::Duplicate => IPC_CAP_DUPLICATE << 60,
            Pass::Give => IPC_CAP_MOVE << 60,
            Pass::Mint(rights, badge) => {
                // SAFETY: as for `word`.
                unsafe { self.at(IPC_BADGES + i * 8).write_volatile(badge) }
                IPC_CAP_MINT << 60 | u64::from(rights.0 & 0xF) << IPC_CAP_RIGHTS_SHIFT
            }
        };
        // SAFETY: as for `word`.
        unsafe { self.at(IPC_CAPS + i * 8).write_volatile(cap.0 & IPC_CAP_SLOT | entry) }
    }

    /// Whether capability number `i` of the last message sent, passed with
    /// [`Pass::Give`], is still the sender's: the kernel clears the entry of
    /// one it moved, and one the receiver had no slot for stays.
    pub fn kept(&self, i: usize) -> bool {
        assert!(i < MsgInfo::MAX_CAPS);
        // SAFETY: as for `word`.
        unsafe { self.at(IPC_CAPS + i * 8).read_volatile() != 0 }
    }

    /// Have capability number `i` of received messages put in the empty
    /// slot `slot` of this thread's CapSpace (0: accept none).
    pub fn accept(&self, i: usize, slot: u64) {
        assert!(i < MsgInfo::MAX_CAPS);
        // SAFETY: as for `word`.
        unsafe { self.at(IPC_RECV + i * 8).write_volatile(slot) }
    }

    /// The slot capability number `i` of a received message goes to (as
    /// [`IpcBuffer::accept`] set it; the kernel only reads it). Each thread
    /// has its buffer, so this is the thread's own record of its slots.
    pub fn accepted(&self, i: usize) -> u64 {
        assert!(i < MsgInfo::MAX_CAPS);
        // SAFETY: as for `word`.
        unsafe { self.at(IPC_RECV + i * 8).read_volatile() }
    }

    /// Kernel-written object types of the capabilities received in the last
    /// message: byte `i` (`0..4`) holds `ObjectType as u8`.
    pub fn received_types(&self) -> u64 {
        // SAFETY: as for `word`.
        unsafe { self.at(IPC_RECV_TYPES).read_volatile() }
    }
}
