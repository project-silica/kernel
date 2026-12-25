use silica_abi::{FAULT_FETCH, FAULT_PRESENT, FAULT_WRITE, Fault};

pub const PTE_V: u64 = 1;
pub const PTE_R: u64 = 1 << 1;
pub const PTE_W: u64 = 1 << 2;
pub const PTE_X: u64 = 1 << 3;
pub const PTE_U: u64 = 1 << 4;
pub const PTE_G: u64 = 1 << 5;
pub const PTE_A: u64 = 1 << 6;
pub const PTE_D: u64 = 1 << 7;

pub const CAUSE_ILLEGAL: u64 = 2;
pub const CAUSE_ECALL: u64 = 8;
const CAUSE_BREAKPOINT: u64 = 3;
const CAUSE_FETCH_PAGE: u64 = 12;
const CAUSE_LOAD_PAGE: u64 = 13;
const CAUSE_STORE_PAGE: u64 = 15;

pub fn user_fault(cause: u64, value: u64, leaf: impl FnOnce(u64) -> u64) -> Option<(Fault, u64, u64)> {
    let need = match cause {
        CAUSE_FETCH_PAGE => PTE_X,
        CAUSE_LOAD_PAGE => PTE_R,
        CAUSE_STORE_PAGE => PTE_W,
        CAUSE_ILLEGAL => return Some((Fault::Instruction, 0, cause)),
        0 | 1 | 4..=7 => return Some((Fault::Exception, value, cause)),
        CAUSE_BREAKPOINT => return Some((Fault::Exception, 0, cause)),
        _ => return Some((Fault::Exception, 0, cause)),
    };
    let pte = leaf(value);
    let all = PTE_V | PTE_U | PTE_A | need | if need == PTE_W { PTE_D } else { 0 };
    if pte & all == all {
        return None;
    }
    let access = if pte & PTE_V != 0 { FAULT_PRESENT } else { 0 }
        | if need == PTE_W { FAULT_WRITE } else { 0 }
        | if need == PTE_X { FAULT_FETCH } else { 0 };
    Some((Fault::Page, value, access))
}

const fn bit(name: &[u8]) -> Option<(usize, u32)> {
    Some(match name {
        b"a" => (0, 0),
        b"c" => (0, 2),
        b"d" => (0, 3),
        b"f" => (0, 5),
        b"i" => (0, 8),
        b"m" => (0, 12),
        b"zacas" => (0, 26),
        b"zba" => (0, 27),
        b"zbb" => (0, 28),
        b"zbc" => (0, 29),
        b"zbkb" => (0, 30),
        b"zbkc" => (0, 31),
        b"zbkx" => (0, 32),
        b"zbs" => (0, 33),
        b"zfa" => (0, 34),
        b"zfh" => (0, 35),
        b"zfhmin" => (0, 36),
        b"zicond" => (0, 38),
        b"zihintntl" => (0, 39),
        b"zihintpause" => (0, 40),
        b"zknd" => (0, 41),
        b"zkne" => (0, 42),
        b"zknh" => (0, 43),
        b"zksed" => (0, 44),
        b"zksh" => (0, 45),
        b"zkt" => (0, 46),
        b"ztso" => (0, 47),
        b"zvbb" => (0, 48),
        b"zvbc" => (0, 49),
        b"zvfh" => (0, 50),
        b"zvfhmin" => (0, 51),
        b"zvkb" => (0, 52),
        b"zvkg" => (0, 53),
        b"zvkned" => (0, 54),
        b"zvknha" => (0, 55),
        b"zvknhb" => (0, 56),
        b"zvksed" => (0, 57),
        b"zvksh" => (0, 58),
        b"zvkt" => (0, 59),
        b"zve32x" => (0, 60),
        b"zve32f" => (0, 61),
        b"zve64x" => (0, 62),
        b"zve64f" => (0, 63),
        b"zve64d" => (1, 0),
        b"zimop" => (1, 1),
        b"zca" => (1, 2),
        b"zcb" => (1, 3),
        b"zcd" => (1, 4),
        b"zcmop" => (1, 6),
        b"zawrs" => (1, 7),
        b"zifencei" => (1, 11),
        b"zmmul" => (1, 12),
        b"zvfbfmin" => (1, 18),
        b"zvfbfwma" => (1, 19),
        b"zaamo" => (1, 21),
        b"zalrsc" => (1, 22),
        b"zabha" => (1, 23),
        _ => return None,
    })
}

const NEEDED: u64 = 1 | 1 << 2 | 1 << 3 | 1 << 5 | 1 << 8 | 1 << 12;
const V: u64 = 1 << 21;
const VECTORS: [u64; 2] = [V | 0xFFFF << 48, 1 | 1 << 18 | 1 << 19];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Isa {
    pub user: [u64; 4],
    pub sstc: bool,
    pub svpbmt: bool,
    pub ssaia: bool,
}

impl Isa {
    pub const NONE: Isa = Isa { user: [0; 4], sstc: false, svpbmt: false, ssaia: false };

    fn add(&mut self, name: &[u8]) {
        match name {
            b"g" => [b"i", b"m", b"a", b"f", b"d"].iter().for_each(|n| self.add(*n)),
            b"v" => {
                self.user[0] |= V;
                [b"zve32x", b"zve32f", b"zve64x", b"zve64f", b"zve64d"].iter().for_each(|n| self.add(*n));
            }
            b"sstc" => self.sstc = true,
            b"svpbmt" => self.svpbmt = true,
            b"ssaia" => self.ssaia = true,
            _ => {
                if let Some((word, bit)) = bit(name) {
                    self.user[word] |= 1 << bit;
                }
            }
        }
    }

    pub fn from_string(value: &[u8]) -> Isa {
        let mut isa = Isa::NONE;
        let value = value.split(|&c| c == 0).next().unwrap_or(&[]);
        let Some(rest) = value.strip_prefix(b"rv64") else { return isa };
        for (i, part) in rest.split(|&c| c == b'_').enumerate() {
            if i == 0 {
                part.iter().take_while(|c| !matches!(c, b's' | b'x' | b'z')).for_each(|c| isa.add(core::slice::from_ref(c)));
            } else {
                isa.add(part);
            }
        }
        isa
    }

    pub fn has_vectors(&self) -> bool {
        self.user[0] & V != 0
    }

    pub fn without_vectors(mut self) -> Isa {
        for (word, bits) in self.user.iter_mut().zip(VECTORS) {
            *word &= !bits;
        }
        self
    }

    pub fn runs_the_kernel(&self) -> bool {
        self.user[0] & NEEDED == NEEDED
    }

    pub fn and(self, other: Isa) -> Isa {
        Isa {
            user: core::array::from_fn(|i| self.user[i] & other.user[i]),
            sstc: self.sstc && other.sstc,
            svpbmt: self.svpbmt && other.svpbmt,
            ssaia: self.ssaia && other.ssaia,
        }
    }
}
