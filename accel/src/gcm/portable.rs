type Block = u128;
type Planes = [u64; 8];
type Keys = [Planes; 11];

const NIBBLES: u64 = 0x1111_1111_1111_1111;
const LANES: u64 = 0x0001_0001_0001_0001;

fn load(bytes: &[u8; 16]) -> Block {
    u128::from_le_bytes(*bytes)
}

fn store(bytes: &mut [u8; 16], block: Block) {
    *bytes = block.to_le_bytes();
}

fn xor(a: Block, b: Block) -> Block {
    a ^ b
}

fn reverse(block: Block) -> Block {
    block.swap_bytes()
}

fn counter(start: Block, n: u32) -> Block {
    start | u128::from(n.swap_bytes()) << 96
}

fn transpose(mut word: u64) -> u64 {
    for (by, mask) in [(7, 0x00AA_00AA_00AA_00AA), (14, 0x0000_CCCC_0000_CCCC), (28, 0xF0F0_F0F0)] {
        let swapped = (word ^ word >> by) & mask;
        word ^= swapped ^ swapped << by;
    }
    word
}

fn columns(words: &Planes) -> Planes {
    let bytes = words.map(u64::to_le_bytes);
    core::array::from_fn(|i| u64::from_le_bytes(core::array::from_fn(|j| bytes[j][i])))
}

fn slice(blocks: &[Block; 4]) -> Planes {
    columns(&core::array::from_fn(|i| transpose((blocks[i / 2] >> (64 * (i % 2))) as u64)))
}

fn join(planes: &Planes) -> [Block; 4] {
    let words = columns(planes).map(transpose);
    core::array::from_fn(|b| u128::from(words[2 * b]) | u128::from(words[2 * b + 1]) << 64)
}

fn fold(mut wide: [u64; 15]) -> Planes {
    for i in (8..15).rev() {
        for to in [i - 8, i - 7, i - 5, i - 4] {
            wide[to] ^= wide[i];
        }
    }
    core::array::from_fn(|i| wide[i])
}

fn product(a: &Planes, b: &Planes) -> Planes {
    let mut wide = [0; 15];
    for (i, a) in a.iter().enumerate() {
        for (j, b) in b.iter().enumerate() {
            wide[i + j] ^= a & b;
        }
    }
    fold(wide)
}

fn square(a: &Planes) -> Planes {
    let mut wide = [0; 15];
    for (i, a) in a.iter().enumerate() {
        wide[2 * i] = *a;
    }
    fold(wide)
}

fn substitute_all(x: &Planes) -> Planes {
    let x2 = square(x);
    let x3 = product(&x2, x);
    let x12 = square(&square(&x3));
    let x15 = product(&x12, &x3);
    let x240 = square(&square(&square(&square(&x15))));
    let inverse = product(&product(&x240, &x12), &x2);
    core::array::from_fn(|i| {
        let constant = 0u64.wrapping_sub(0x63 >> i & 1);
        (4..8).fold(inverse[i] ^ constant, |sum, by| sum ^ inverse[(i + by) % 8])
    })
}

fn shift_rows(plane: u64) -> u64 {
    (0..4).fold(0, |all, row| {
        let bits = plane & NIBBLES << row;
        let kept = LANES * (0xFFFF >> (4 * row));
        all | bits >> (4 * row) & kept | bits << ((16 - 4 * row) % 16) & !kept
    })
}

fn mix_columns(s: &Planes) -> Planes {
    let below = s.map(|x| (x >> 1) & (7 * NIBBLES) | (x << 3) & (8 * NIBBLES));
    let sum: Planes = core::array::from_fn(|i| s[i] ^ below[i]);
    core::array::from_fn(|i| {
        let far = (sum[i] >> 2) & (3 * NIBBLES) | (sum[i] << 2) & (12 * NIBBLES);
        let doubled = if i == 0 { 0 } else { sum[i - 1] } ^ if matches!(i, 0 | 1 | 3 | 4) { sum[7] } else { 0 };
        doubled ^ below[i] ^ far
    })
}

fn substitute(word: u32) -> u32 {
    join(&substitute_all(&slice(&[u128::from(word), 0, 0, 0])))[0] as u32
}

fn keys(round: &[[u8; 16]; 11]) -> Keys {
    round.map(|key| slice(&[load(&key); 4]))
}

fn encrypt<const N: usize>(keys: &Keys, mut blocks: [Block; N]) -> [Block; N] {
    for part in blocks.chunks_mut(4) {
        let mut four = [0; 4];
        four[..part.len()].copy_from_slice(part);
        let mut state = slice(&four);
        for (i, key) in keys.iter().enumerate() {
            if i > 0 {
                state = substitute_all(&state).map(shift_rows);
            }
            if (1..10).contains(&i) {
                state = mix_columns(&state);
            }
            for (plane, key) in state.iter_mut().zip(key) {
                *plane ^= key;
            }
        }
        part.copy_from_slice(&join(&state)[..part.len()]);
    }
    blocks
}

fn low_product(a: u64, b: u64) -> u64 {
    let (a, b): ([u64; 4], [u64; 4]) = (core::array::from_fn(|i| a & NIBBLES << i), core::array::from_fn(|i| b & NIBBLES << i));
    (0..4).fold(0, |all, i| all | (0..4).fold(0, |sum, j| sum ^ a[j].wrapping_mul(b[(i + 4 - j) % 4])) & NIBBLES << i)
}

fn carryless(a: u64, b: u64) -> u128 {
    let high = low_product(a.reverse_bits(), b.reverse_bits()).reverse_bits() >> 1;
    u128::from(high) << 64 | u128::from(low_product(a, b))
}

fn multiply(sum: &mut [Block; 3], a: Block, b: Block) {
    let (a0, a1, b0, b1) = (a as u64, (a >> 64) as u64, b as u64, (b >> 64) as u64);
    let (low, high) = (carryless(a0, b0), carryless(a1, b1));
    sum[0] ^= low;
    sum[1] ^= carryless(a0 ^ a1, b0 ^ b1) ^ low ^ high;
    sum[2] ^= high;
}

fn reduce([low, middle, high]: [Block; 3]) -> Block {
    let (low, high) = (low ^ middle << 64, high ^ middle >> 64);
    let step = |x: u128| x.rotate_left(64) ^ carryless(x as u64, 0xc200_0000_0000_0000);
    step(step(low)) ^ high
}

crate::gcm::algorithm!();
