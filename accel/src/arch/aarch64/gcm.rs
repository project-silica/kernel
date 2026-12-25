use core::arch::aarch64::*;

type Block = uint8x16_t;
type Keys = [Block; 11];

#[inline]
#[target_feature(enable = "neon")]
fn load(bytes: &[u8; 16]) -> Block {
    unsafe { vld1q_u8(bytes.as_ptr()) }
}

#[inline]
#[target_feature(enable = "neon")]
fn store(bytes: &mut [u8; 16], block: Block) {
    unsafe { vst1q_u8(bytes.as_mut_ptr(), block) }
}

#[inline]
#[target_feature(enable = "neon")]
fn xor(a: Block, b: Block) -> Block {
    veorq_u8(a, b)
}

#[inline]
#[target_feature(enable = "neon")]
fn reverse(block: Block) -> Block {
    let halves = vrev64q_u8(block);
    vextq_u8::<8>(halves, halves)
}

#[inline]
#[target_feature(enable = "neon")]
fn counter(start: Block, n: u32) -> Block {
    vreinterpretq_u8_u32(vsetq_lane_u32::<3>(n.swap_bytes(), vreinterpretq_u32_u8(start)))
}

#[inline]
#[target_feature(enable = "aes,neon")]
fn substitute(word: u32) -> u32 {
    vgetq_lane_u32::<0>(vreinterpretq_u32_u8(vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(word)), vdupq_n_u8(0))))
}

#[inline]
#[target_feature(enable = "neon")]
fn keys(round: &[[u8; 16]; 11]) -> Keys {
    let mut keys = [vdupq_n_u8(0); 11];
    for (key, bytes) in keys.iter_mut().zip(round) {
        *key = load(bytes);
    }
    keys
}

#[inline]
#[target_feature(enable = "aes,neon")]
fn encrypt<const N: usize>(keys: &Keys, mut blocks: [Block; N]) -> [Block; N] {
    for key in &keys[..9] {
        for block in &mut blocks {
            *block = vaesmcq_u8(vaeseq_u8(*block, *key));
        }
    }
    for block in &mut blocks {
        *block = veorq_u8(vaeseq_u8(*block, keys[9]), keys[10]);
    }
    blocks
}

#[inline]
#[target_feature(enable = "aes,neon")]
fn low_product(a: Block, b: Block) -> Block {
    let half = |x| vgetq_lane_u64::<0>(vreinterpretq_u64_u8(x));
    vreinterpretq_u8_p128(vmull_p64(half(a), half(b)))
}

#[inline]
#[target_feature(enable = "aes,neon")]
fn high_product(a: Block, b: Block) -> Block {
    vreinterpretq_u8_p128(vmull_high_p64(vreinterpretq_p64_u8(a), vreinterpretq_p64_u8(b)))
}

#[inline]
#[target_feature(enable = "aes,neon")]
fn multiply(sum: &mut [Block; 3], a: Block, b: Block) {
    let crossed = vextq_u8::<8>(b, b);
    sum[0] = veorq_u8(sum[0], low_product(a, b));
    sum[1] = veorq_u8(sum[1], veorq_u8(low_product(a, crossed), high_product(a, crossed)));
    sum[2] = veorq_u8(sum[2], high_product(a, b));
}

#[inline]
#[target_feature(enable = "aes,neon")]
fn reduce([low, middle, high]: [Block; 3]) -> Block {
    let none = vdupq_n_u8(0);
    let mut low = veorq_u8(low, vextq_u8::<8>(none, middle));
    let high = veorq_u8(high, vextq_u8::<8>(middle, none));
    let by = vreinterpretq_u8_u64(vdupq_n_u64(0xc200_0000_0000_0000));
    for _ in 0..2 {
        low = veorq_u8(vextq_u8::<8>(low, low), low_product(low, by));
    }
    veorq_u8(low, high)
}

crate::gcm::algorithm!(#[target_feature(enable = "aes,neon")]);
