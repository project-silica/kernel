//! Rounding and square roots of floating point numbers, as IEEE 754 defines
//! them (`core` has these only behind an unstable feature). The answer for
//! a NaN is a quiet NaN, as the processors' own instructions give.

pub use crate::arch::{double, single};

/// Rounding in ordinary arithmetic, for an architecture whose baseline has
/// no instruction for it. A number plus `WHOLE` has no digits left for a
/// fraction, so the processor rounds it to the nearest integer, ties to
/// even. The other directions correct that by one. The sign goes back on
/// last: -0.3 rounds up to -0.
#[allow(unused_macros, unused_macro_rules, reason = "an architecture may have its own")]
macro_rules! rounding {
    ($float:ident) => {
        /// From here on every number is an integer.
        const WHOLE: $float = (1u64 << ($float::MANTISSA_DIGITS - 1)) as $float;

        #[inline]
        fn round(x: $float, correct: impl FnOnce($float) -> $float) -> $float {
            if x.abs() < WHOLE {
                correct(((x.abs() + WHOLE) - WHOLE).copysign(x)).copysign(x)
            } else if x.is_nan() {
                $float::from_bits(x.to_bits() | 1 << ($float::MANTISSA_DIGITS - 2))
            } else {
                x
            }
        }
        #[inline]
        pub fn round_ties_even(x: $float) -> $float {
            round(x, |near| near)
        }
        #[inline]
        pub fn floor(x: $float) -> $float {
            round(x, |near| if near > x { near - 1.0 } else { near })
        }
        #[inline]
        pub fn ceil(x: $float) -> $float {
            round(x, |near| if near < x { near + 1.0 } else { near })
        }
        #[inline]
        pub fn trunc(x: $float) -> $float {
            round(x, |near| if near.abs() > x.abs() { near.abs() - 1.0 } else { near })
        }
    };
}
#[allow(unused_imports, reason = "an architecture may have its own")]
pub(crate) use rounding;

#[cfg(test)]
mod tests {
    use super::{double, single};

    /// Bit for bit, but any quiet NaN is as good as another.
    macro_rules! same {
        ($float:ident, $ours:ident, $x:expr) => {{
            let x: $float = $x;
            for (name, ours, theirs) in [
                ("floor", $ours::floor(x), x.floor()),
                ("ceil", $ours::ceil(x), x.ceil()),
                ("trunc", $ours::trunc(x), x.trunc()),
                ("round_ties_even", $ours::round_ties_even(x), x.round_ties_even()),
                ("sqrt", $ours::sqrt(x), x.sqrt()),
            ] {
                if theirs.is_nan() {
                    let quiet = ours.to_bits() >> ($float::MANTISSA_DIGITS - 2) & 1 == 1;
                    assert!(ours.is_nan() && quiet, "{name}({:#x}) = {:#x}", x.to_bits(), ours.to_bits());
                } else {
                    assert_eq!(ours.to_bits(), theirs.to_bits(), "{name}({x:e})");
                }
            }
        }};
    }

    /// Every sign and exponent with fractions of each kind, and a prime
    /// stride through all the rest.
    #[test]
    fn single_agrees_with_std() {
        for high in (0..=0x1FF_u32).step_by(if cfg!(miri) { 7 } else { 1 }) {
            for low in [0, 1, 0x3F_FFFF, 0x40_0000, 0x40_0001, 0x7F_FFFF] {
                same!(f32, single, f32::from_bits(high << 23 | low));
            }
        }
        for bits in (0..=u32::MAX).step_by(if cfg!(miri) { 40_000_003 } else { 1009 }) {
            same!(f32, single, f32::from_bits(bits));
        }
    }

    #[test]
    fn double_agrees_with_std() {
        for high in (0..=0xFFF_u64).step_by(if cfg!(miri) { 31 } else { 1 }) {
            for shift in [0, 1, 26, 51] {
                for low in [0, 1, (1 << 51) - 1, 1 << 51, (1 << 51) + 1, (1 << 52) - 1] {
                    same!(f64, double, f64::from_bits(high << 52 | low >> shift));
                }
            }
        }
        // Halves and their neighbours, where the directions part.
        for n in -2000..2000 {
            let half = f64::from(n) / 2.0;
            for x in [half, half.next_up(), half.next_down()] {
                same!(f64, double, x);
            }
        }
        let mut bits = 1u64;
        for _ in 0..if cfg!(miri) { 500 } else { 2_000_000 } {
            bits = bits.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(0x1405_7B7E_F767_814F);
            same!(f64, double, f64::from_bits(bits));
        }
    }
}
