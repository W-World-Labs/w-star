//! Human-readable byte-size formatting.
//!
//! `format_bytes(u64) -> String` is duplicated, with real substance, across
//! legacy consumer, legacy consumer, legacy consumer,
//! legacy consumer, legacy consumer and others. The copies agree on the
//! base (1024) and on two-decimal rounding, but disagree on the *unit labels*:
//!
//! - legacy consumer / legacy consumer: IEC labels — `KiB MiB GiB TiB …`
//! - legacy consumer / legacy consumer / legacy consumer: SI-looking labels on a 1024 base —
//!   `KB MB GB TB` (technically a mislabel: those are kibibytes).
//!
//! Both flavors are provided so each consumer is a behavior-preserving drop-in.
//! The shared rounding/threshold/`bytes`-singular-vs-plural logic lives here once
//! instead of in four hand-rolled `if bytes >= GB { .. }` ladders.

/// 1024-base, IEC-labeled: `0 B`, `1023 B`, `1.50 KiB`, `1.00 MiB`, …
///
/// Sub-1024 values render as an integer count of `B`; everything else renders
/// with two decimals. Matches the loop-based impls in legacy consumer and
/// legacy consumer (the latter via `bytesize`, byte-for-byte on the common
/// range).
#[must_use]
pub fn format_bytes_iec(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    format_scaled(bytes, &UNITS)
}

/// 1024-base, SI-*labeled*: `0 bytes`, `1023 bytes`, `1.50 KB`, `1.00 MB`, …
///
/// Note the deliberate quirk reproduced from legacy consumer / legacy consumer /
/// legacy consumer: the divisor is 1024 but the label says `KB`/`MB`/`GB`. Sub-1024
/// values render as `{n} bytes` (their exact wording). Kept bug-compatible so
/// those consumers swap in without changing a single rendered string.
#[must_use]
pub fn format_bytes_si_labeled(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    const PB: f64 = TB * 1024.0;
    let b = bytes as f64;
    if b >= PB {
        format!("{:.2} PB", b / PB)
    } else if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.2} KB", b / KB)
    } else {
        format!("{bytes} bytes")
    }
}

fn format_scaled(bytes: u64, units: &[&str]) -> String {
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < units.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        // integer count of the base unit, no decimals
        format!("{bytes} {}", units[0])
    } else {
        format!("{value:.2} {}", units[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iec_boundaries() {
        assert_eq!(format_bytes_iec(0), "0 B");
        assert_eq!(format_bytes_iec(1), "1 B");
        assert_eq!(format_bytes_iec(1023), "1023 B");
        assert_eq!(format_bytes_iec(1024), "1.00 KiB");
        // the spec example: 1536 -> 1.5 KiB (two decimals => "1.50 KiB")
        assert_eq!(format_bytes_iec(1536), "1.50 KiB");
        assert_eq!(format_bytes_iec(1024 * 1024), "1.00 MiB");
        assert_eq!(format_bytes_iec(1024 * 1024 * 1024), "1.00 GiB");
        assert_eq!(format_bytes_iec(5 * 1024_u64.pow(4)), "5.00 TiB");
    }

    #[test]
    fn iec_does_not_overflow_units_table() {
        // Way past EiB caps at the last unit rather than indexing out of bounds.
        let s = format_bytes_iec(u64::MAX);
        assert!(s.ends_with(" EiB"), "got {s}");
    }

    #[test]
    fn si_labeled_boundaries() {
        assert_eq!(format_bytes_si_labeled(0), "0 bytes");
        assert_eq!(format_bytes_si_labeled(512), "512 bytes");
        assert_eq!(format_bytes_si_labeled(1023), "1023 bytes");
        assert_eq!(format_bytes_si_labeled(1024), "1.00 KB");
        assert_eq!(format_bytes_si_labeled(1536), "1.50 KB");
        assert_eq!(format_bytes_si_labeled(1024 * 1024), "1.00 MB");
        assert_eq!(format_bytes_si_labeled(3 * 1024 * 1024 * 1024), "3.00 GB");
    }

    #[test]
    fn rounding_is_two_decimals() {
        // 1024 + 512 = 1.5 KiB exactly; 1024 + 256 = 1.25 KiB.
        assert_eq!(format_bytes_iec(1024 + 256), "1.25 KiB");
        // 1100 bytes -> 1.07421875 KiB -> "1.07 KiB"
        assert_eq!(format_bytes_iec(1100), "1.07 KiB");
    }
}
