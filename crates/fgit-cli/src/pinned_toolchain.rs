#![forbid(unsafe_code)]

//! Single-source-of-truth reader for the workspace's pinned Rust toolchain
//! channel in `rust-toolchain.toml` (`frankengit-root-doctrine-x2mv.4.84`).
//!
//! Production code must never hardcode a literal `nightly-YYYY-MM-DD` date;
//! it derives the pinned channel directly from the authoritative manifest so
//! ADR-0010 toolchain advancement updates every provenance stamp atomically.

const RUST_TOOLCHAIN_TOML: &str = include_str!("../../../rust-toolchain.toml");

/// Parses a dated `nightly-YYYY-MM-DD` toolchain channel from a
/// `rust-toolchain.toml` document, refusing floating `"nightly"` or malformed
/// dates.
#[must_use]
pub fn parse_dated_nightly_channel(toml_text: &str) -> Option<&str> {
    for raw_line in toml_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let Some(rest) = line.strip_prefix("channel") else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim();
        let inner = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"'))?;
        return is_dated_nightly(inner).then_some(inner);
    }
    None
}

/// Returns `true` iff `value` has the exact dated-nightly shape
/// `nightly-YYYY-MM-DD` with a syntactically valid calendar date.
#[must_use]
pub fn is_dated_nightly(value: &str) -> bool {
    let Some(date) = value.strip_prefix("nightly-") else {
        return false;
    };
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let Some(year) = parse_u16_ascii(&bytes[0..4]) else {
        return false;
    };
    let Some(month) = parse_u8_ascii(&bytes[5..7]) else {
        return false;
    };
    let Some(day) = parse_u8_ascii(&bytes[8..10]) else {
        return false;
    };
    if !(2000..=2999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day <= max_day
}

fn parse_u16_ascii(bytes: &[u8]) -> Option<u16> {
    let mut acc = 0_u16;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u16::from(byte - b'0'))?;
    }
    Some(acc)
}

fn parse_u8_ascii(bytes: &[u8]) -> Option<u8> {
    let mut acc = 0_u8;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(byte - b'0')?;
    }
    Some(acc)
}

/// Returns the authoritative dated nightly toolchain channel pinned by the
/// repository's root `rust-toolchain.toml`.
#[must_use]
pub fn pinned_toolchain_channel() -> &'static str {
    parse_dated_nightly_channel(RUST_TOOLCHAIN_TOML).unwrap_or("unpinned-toolchain")
}

#[cfg(test)]
mod tests {
    use super::{is_dated_nightly, parse_dated_nightly_channel, pinned_toolchain_channel};

    #[test]
    fn workspace_manifest_resolves_to_valid_dated_nightly() {
        let channel = pinned_toolchain_channel();
        assert!(
            is_dated_nightly(channel),
            "workspace rust-toolchain.toml must resolve to a dated nightly, got `{channel}`"
        );
    }

    #[test]
    fn parser_accepts_dated_nightly_and_refuses_floating_or_invalid_dates() {
        let valid = "[toolchain]\nchannel = \"nightly-2026-12-12\"\nprofile = \"minimal\"\n";
        assert_eq!(
            parse_dated_nightly_channel(valid),
            Some("nightly-2026-12-12")
        );

        let leap = "[toolchain]\nchannel = \"nightly-2024-02-29\"\n";
        assert_eq!(
            parse_dated_nightly_channel(leap),
            Some("nightly-2024-02-29")
        );

        for invalid in [
            "[toolchain]\nchannel = \"nightly\"\n",
            "[toolchain]\nchannel = \"stable\"\n",
            "[toolchain]\nchannel = \"nightly-2026-02-29\"\n",
            "[toolchain]\nchannel = \"nightly-2026-13-01\"\n",
            "[toolchain]\nchannel = \"\"\n",
            "[toolchain]\nprofile = \"minimal\"\n",
        ] {
            assert_eq!(
                parse_dated_nightly_channel(invalid),
                None,
                "invalid manifest must fail closed: {invalid}"
            );
        }
    }
}
