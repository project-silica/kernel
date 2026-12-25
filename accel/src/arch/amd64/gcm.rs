use core::arch::x86_64::*;

type Block = __m128i;
type Keys = [Block; 11];

#[inline]
#[target_feature(enable = "sse2")]
fn load(bytes: &[u8; 16]) -> Block {
    unsafe { _mm_loadu_si128(bytes.as_ptr().cast()) }
}

#[inline]
#[target_feature(enable = "sse2")]
fn store(bytes: &mut [u8; 16], block: Block) {
    unsafe { _mm_storeu_si128(bytes.as_mut_ptr().cast(), block) }
}

#[inline]
#[target_feature(enable = "sse2")]
fn xor(a: Block, b: Block) -> Block {
    _mm_xor_si128(a, b)
}

#[inline]
#[target_feature(enable = "ssse3")]
fn reverse(block: Block) -> Block {
    _mm_shuffle_epi8(block, _mm_set_epi64x(0x0001_0203_0405_0607, 0x0809_0a0b_0c0d_0e0f))
}

#[inline]
#[target_feature(enable = "sse4.1")]
fn counter(start: Block, n: u32) -> Block {
    _mm_insert_epi32::<3>(start, n.swap_bytes() as i32)
}

#[inline]
#[target_feature(enable = "aes")]
fn substitute(word: u32) -> u32 {
    _mm_cvtsi128_si32(_mm_aeskeygenassist_si128::<0>(_mm_set1_epi32(word as i32))) as u32
}

#[inline]
#[target_feature(enable = "sse2")]
fn keys(round: &[[u8; 16]; 11]) -> Keys {
    let mut keys = [_mm_setzero_si128(); 11];
    for (key, bytes) in keys.iter_mut().zip(round) {
        *key = load(bytes);
    }
    keys
}

#[inline]
#[target_feature(enable = "aes")]
fn encrypt<const N: usize>(keys: &Keys, mut blocks: [Block; N]) -> [Block; N] {
    for block in &mut blocks {
        *block = _mm_xor_si128(*block, keys[0]);
    }
    for key in &keys[1..10] {
        for block in &mut blocks {
            *block = _mm_aesenc_si128(*block, *key);
        }
    }
    for block in &mut blocks {
        *block = _mm_aesenclast_si128(*block, keys[10]);
    }
    blocks
}

#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
fn multiply(sum: &mut [Block; 3], a: Block, b: Block) {
    sum[0] = _mm_xor_si128(sum[0], _mm_clmulepi64_si128::<0x00>(a, b));
    let middle = _mm_xor_si128(_mm_clmulepi64_si128::<0x01>(a, b), _mm_clmulepi64_si128::<0x10>(a, b));
    sum[1] = _mm_xor_si128(sum[1], middle);
    sum[2] = _mm_xor_si128(sum[2], _mm_clmulepi64_si128::<0x11>(a, b));
}

#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
fn reduce([low, middle, high]: [Block; 3]) -> Block {
    let mut low = _mm_xor_si128(low, _mm_slli_si128::<8>(middle));
    let high = _mm_xor_si128(high, _mm_srli_si128::<8>(middle));
    let by = _mm_set_epi64x(0, 0xc200_0000_0000_0000_u64 as i64);
    for _ in 0..2 {
        low = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(low), _mm_clmulepi64_si128::<0x00>(low, by));
    }
    _mm_xor_si128(low, high)
}

crate::gcm::algorithm!(#[target_feature(enable = "aes,pclmulqdq,ssse3,sse4.1")]);
