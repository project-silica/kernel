#[cfg(test)]
mod tests {
    use kernel_core::arm::*;

    const CLASS: u64 = 0x2F << 26;

    #[test]
    fn an_serror_is_the_programs_only_when_the_processor_says_it_was_contained() {
        let with = |aet: u64| CLASS | aet << 10 | 0x11;
        assert_eq!(serror(with(0b110)), SError::Corrected);
        for aet in [0b001, 0b010, 0b011] {
            assert_eq!(serror(with(aet)), SError::Contained, "AET {aet:#b}");
        }
        assert_eq!(serror(with(0b000)), SError::Uncontainable, "uncontainable");
        // No RAS extension: an implementation-defined syndrome, or one that
        // is not an asynchronous SError's, says nothing about containment.
        assert_eq!(serror(CLASS | 1 << 24 | 0b011 << 10 | 0x11), SError::Uncontainable);
        assert_eq!(serror(CLASS | 0b011 << 10), SError::Uncontainable);
        assert_eq!(serror(CLASS), SError::Uncontainable);
    }
}
