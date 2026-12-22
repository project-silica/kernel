//! The ChaCha20 key stream (RFC 8439 section 2.3), eight blocks at a time.
//!
//! Written once, in the lanes of the architecture (`arch/`): each step is
//! one operation on eight words, which is one instruction with AVX2 and two
//! with NEON. Loops over arrays were left to the compiler to turn into the
//! same thing, and at the size-first settings the system is built with it did
//! not. (For the same reason the entry points are never inlined: a loop
//! inlined in a caller built for size is built for size.)

use crate::arch::Words;

/// Blocks in one step.
pub const BLOCKS: usize = 8;
/// Bytes in one step.
pub const LEN: usize = 64 * BLOCKS;

#[inline(always)]
fn quarter(s: &mut [Words; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].add(s[b]);
    s[d] = s[d].xor(s[a]).rotate::<16, 16>();
    s[c] = s[c].add(s[d]);
    s[b] = s[b].xor(s[c]).rotate::<12, 20>();
    s[a] = s[a].add(s[b]);
    s[d] = s[d].xor(s[a]).rotate::<8, 24>();
    s[c] = s[c].add(s[d]);
    s[b] = s[b].xor(s[c]).rotate::<7, 25>();
}

/// Add the key stream of the eight blocks from `state` (its word 12 is
/// their first counter, which wraps) on to `data`.
#[inline(never)]
pub fn xor(state: &[u32; 16], data: &mut [u8; LEN]) {
    let mut init = state.map(|w| Words::new([w; 8]));
    init[12] = init[12].add(Words::new([0, 1, 2, 3, 4, 5, 6, 7]));
    let mut s = init;
    for _ in 0..10 {
        quarter(&mut s, 0, 4, 8, 12);
        quarter(&mut s, 1, 5, 9, 13);
        quarter(&mut s, 2, 6, 10, 14);
        quarter(&mut s, 3, 7, 11, 15);
        quarter(&mut s, 0, 5, 10, 15);
        quarter(&mut s, 1, 6, 11, 12);
        quarter(&mut s, 2, 7, 8, 13);
        quarter(&mut s, 3, 4, 9, 14);
    }
    for (s, init) in s.iter_mut().zip(&init) {
        *s = s.add(*init);
    }
    let (rows, _) = s.as_chunks_mut::<8>();
    rows[0] = Words::transpose(rows[0]);
    rows[1] = Words::transpose(rows[1]);
    for (block, bytes) in data.as_chunks_mut::<64>().0.iter_mut().enumerate() {
        for (half, bytes) in bytes.as_chunks_mut::<32>().0.iter_mut().enumerate() {
            rows[half][block].add_to(bytes);
        }
    }
    // Both hold the key, and the state the key stream is from.
    init.fill(Words::new([0; 8]));
    s.fill(Words::new([0; 8]));
    core::hint::black_box((&mut init, &mut s));
}

/// Add `key` on to `data`, as far as the shorter goes.
#[inline(never)]
pub fn add(data: &mut [u8], key: &[u8]) {
    for (d, k) in data.iter_mut().zip(key) {
        *d ^= k;
    }
}

/// The key stream of the one block `state` names, for what is too short for
/// eight.
#[inline(never)]
pub fn block(state: &[u32; 16]) -> [u8; 64] {
    crate::arch::chacha20_block(state)
}

/// [`block`] in general registers.
#[allow(dead_code, reason = "an architecture may have a faster way")]
pub fn block_in_words(state: &[u32; 16]) -> [u8; 64] {
    #[inline(always)]
    fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(7);
    }
    let mut s = *state;
    for _ in 0..10 {
        quarter(&mut s, 0, 4, 8, 12);
        quarter(&mut s, 1, 5, 9, 13);
        quarter(&mut s, 2, 6, 10, 14);
        quarter(&mut s, 3, 7, 11, 15);
        quarter(&mut s, 0, 5, 10, 15);
        quarter(&mut s, 1, 6, 11, 12);
        quarter(&mut s, 2, 7, 8, 13);
        quarter(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for (out, (s, init)) in out.as_chunks_mut::<4>().0.iter_mut().zip(s.iter().zip(state)) {
        *out = s.wrapping_add(*init).to_le_bytes();
    }
    s.fill(0);
    core::hint::black_box(&mut s);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Eight at once are the eight one at a time, where the counter wraps
    /// too.
    #[test]
    fn eight_blocks_are_one_block_eight_times() {
        for first in [0, 1, 77, u32::MAX - 3] {
            let mut state: [u32; 16] = core::array::from_fn(|i| (i as u32 + 1).wrapping_mul(0x9E37_79B1));
            state[12] = first;
            let mut all: [u8; LEN] = core::array::from_fn(|i| (i % 64) as u8);
            xor(&state, &mut all);
            for (n, got) in all.as_chunks::<64>().0.iter().enumerate() {
                state[12] = first.wrapping_add(n as u32);
                let mut want: [u8; 64] = core::array::from_fn(|i| i as u8);
                assert_eq!(block(&state), block_in_words(&state));
                add(&mut want, &block(&state));
                assert_eq!(*got, want, "block {n} from {first}");
            }
        }
    }
}
