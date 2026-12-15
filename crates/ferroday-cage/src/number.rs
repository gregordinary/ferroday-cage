//! A number as a file format or an archive spells one: a run of ASCII digits
//! and nothing else.
//!
//! Rust's integer parsers also accept a leading `+`, and a `-` for a signed
//! type, which none of the formats this crate reads spells a number with: a
//! tar header's pax records, an HTTP response's framing, an index's sizes, a
//! version's numeric components, an account's id. A reader more lenient than
//! the format is one that reads the same bytes differently from the tools that
//! wrote them, and where the number is framing, deciding where the next record
//! or the body ends, two readers that disagree read two different documents.
//! So a number is read here, and not through `str::parse` directly.

use std::str::FromStr;

/// Whether `text` is a non-empty run of ASCII digits.
///
/// It allocates nothing, so [`digits`] asks it after a fork as well.
pub(crate) fn is_digits(text: impl AsRef<[u8]>) -> bool {
    let text = text.as_ref();
    !text.is_empty() && text.iter().all(u8::is_ascii_digit)
}

/// `text` as a decimal number of type `T`, where it is a non-empty run of
/// ASCII digits and nothing else; `None` otherwise, a value past `T`'s range
/// included.
///
/// For an integer type it allocates nothing, so a forked child reads the
/// descriptors it holds with it.
pub(crate) fn digits<T: FromStr>(text: impl AsRef<[u8]>) -> Option<T> {
    let text = text.as_ref();
    if !is_digits(text) {
        return None;
    }
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// `text` as a number of type `T` in `radix`, where it is a non-empty run of
/// that radix's digits, either case for a letter one, and nothing else; `None`
/// otherwise, a value past `T`'s range included.
///
/// For the hexadecimal numbers the crate reads: an HTTP chunk's size
/// (`1*HEXDIG`), the length git's protocol opens with, and the addresses and
/// prefix lengths of the kernel's network tables. [`digits`] reads a decimal
/// one.
#[cfg(any(
    feature = "debian",
    feature = "alpine",
    feature = "gentoo",
    feature = "netstack"
))]
pub(crate) fn digits_in<T: TryFrom<u128>>(text: impl AsRef<[u8]>, radix: u32) -> Option<T> {
    let text = text.as_ref();
    let digit = |byte: &u8| char::from(*byte).is_digit(radix);
    if text.is_empty() || !text.iter().all(digit) {
        return None;
    }
    let value = u128::from_str_radix(std::str::from_utf8(text).ok()?, radix).ok()?;
    T::try_from(value).ok()
}

/// Orders two runs of ASCII digits by the numbers they spell, without parsing
/// either.
///
/// Leading zeros are insignificant, so they are dropped and the longer run
/// wins; runs of equal length compare lexically, which for digits is the same
/// as numerically. A run of any length orders, where an integer parse would
/// overflow, which is what a version's numeric component needs: nothing bounds
/// its length but the mirror that wrote it.
#[cfg(feature = "gentoo")]
pub(crate) fn compare_digit_runs(a: &str, b: &str) -> std::cmp::Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_digits_and_nothing_else() {
        assert_eq!(digits::<u64>("0"), Some(0));
        assert_eq!(digits::<u64>(b"0042"), Some(42));
        assert_eq!(digits::<u32>("4294967295"), Some(u32::MAX));
        // What Rust's parser accepts and no format spells.
        for refused in ["", "+5", "-5", " 5", "5 ", "5_0", "0x5", "\u{661}"] {
            assert_eq!(digits::<i64>(refused), None, "{refused:?}");
            assert!(!is_digits(refused), "{refused:?}");
        }
        // Past the type's range.
        assert_eq!(digits::<u32>("4294967296"), None);
        assert!(is_digits("4294967296"));
    }

    #[test]
    #[cfg(any(
        feature = "debian",
        feature = "alpine",
        feature = "gentoo",
        feature = "netstack"
    ))]
    fn a_number_in_a_radix_is_that_radixs_digits() {
        assert_eq!(digits_in("1a", 16), Some(26u64));
        assert_eq!(digits_in(b"1A", 16), Some(26u32));
        assert_eq!(digits_in("10", 10), Some(10u8));
        for refused in ["", "+1a", "1a", "-1"] {
            assert_eq!(digits_in::<u64>(refused, 10), None, "{refused:?}");
        }
        assert_eq!(digits_in::<u64>("+1a", 16), None);
        // To the end of the type's range, and past it.
        assert_eq!(digits_in("ff", 16), Some(u8::MAX));
        assert_eq!(digits_in::<u8>("100", 16), None);
        assert_eq!(digits_in("f".repeat(32), 16), Some(u128::MAX));
        assert_eq!(digits_in::<u128>("f".repeat(33), 16), None);
    }

    #[test]
    #[cfg(feature = "gentoo")]
    fn digit_runs_order_by_value_at_any_length() {
        assert_eq!(compare_digit_runs("10", "9"), std::cmp::Ordering::Greater);
        assert_eq!(compare_digit_runs("007", "7"), std::cmp::Ordering::Equal);
        assert_eq!(compare_digit_runs("0", ""), std::cmp::Ordering::Equal);
        let long = "9".repeat(40);
        assert_eq!(
            compare_digit_runs(&long, &format!("1{long}")),
            std::cmp::Ordering::Less
        );
    }
}
