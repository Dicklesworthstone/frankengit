use super::is_pointer_candidate;

const OID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn pointer(version: &str) -> Vec<u8> {
    format!("version {version}\noid sha256:{OID}\nsize 1\n").into_bytes()
}

fn canonical() -> Vec<u8> {
    pointer("https://git-lfs.github.com/spec/v1")
}

#[test]
fn canonical_and_unsupported_modern_versions_remain_candidates() {
    assert!(is_pointer_candidate(&canonical()));
    for version in [
        "https://git-lfs.github.com/spec/v2",
        "https://git-lfs.github.com/spec/unknown",
    ] {
        assert!(is_pointer_candidate(&pointer(version)), "{version}");
    }
}

#[test]
fn historical_client_versions_remain_candidates() {
    for version in [
        "https://hawser.github.com/spec/v1",
        "http://git-media.io/v/2",
    ] {
        assert!(is_pointer_candidate(&pointer(version)), "{version}");
    }
}

#[test]
fn leading_unicode_and_ascii_whitespace_do_not_hide_a_pointer() {
    for prefix in [" \t\r\n", "\u{a0}", "\u{2003}\u{3000}\n"] {
        let mut bytes = prefix.as_bytes().to_vec();
        bytes.extend_from_slice(&canonical());
        assert!(is_pointer_candidate(&bytes), "{prefix:?}");
    }
}

#[test]
fn extensions_before_version_do_not_hide_a_pointer() {
    for prefix in [
        format!("ext-0-transform sha256:{OID}\n"),
        format!("ext-9-_name sha256:{OID}\n\next-2-second sha256:{OID}\n"),
    ] {
        let mut bytes = prefix.into_bytes();
        bytes.extend_from_slice(&canonical());
        assert!(is_pointer_candidate(&bytes));
    }
}

#[test]
fn invalid_utf8_in_extension_name_does_not_hide_later_version() {
    for leading in ["", "\u{2003}\n"] {
        let mut bytes = leading.as_bytes().to_vec();
        bytes.extend_from_slice(b"ext-0-a\xff sha256:");
        bytes.extend_from_slice(OID.as_bytes());
        bytes.push(b'\n');
        bytes.extend_from_slice(&canonical());
        assert!(is_pointer_candidate(&bytes));
    }
}

#[test]
fn invalid_utf8_extension_value_does_not_hide_later_version() {
    let mut bytes = b"ext-0-transform \xff\n".to_vec();
    bytes.extend_from_slice(&canonical());
    assert!(is_pointer_candidate(&bytes));
}

#[test]
fn malformed_utf8_after_version_remains_a_candidate() {
    let mut bytes = canonical();
    bytes.extend_from_slice(b"\xff\xfe");
    assert!(is_pointer_candidate(&bytes));
}

#[test]
fn crlf_and_blank_lines_preserve_candidate_recognition() {
    let canonical = String::from_utf8(canonical()).unwrap();
    let bytes = format!("\r\n{}", canonical.replace('\n', "\r\n"));
    assert!(is_pointer_candidate(bytes.as_bytes()));
}

#[test]
fn ordinary_text_and_binary_content_are_not_promoted_to_pointers() {
    for bytes in [
        b"".as_slice(),
        b"ordinary content",
        b"\xff\xfe",
        b"version of a document",
        b"version https://example.invalid/spec/v1\n",
    ] {
        assert!(!is_pointer_candidate(bytes), "{bytes:?}");
    }
    for prefix in [b"Explanation:\n".as_slice(), b"\xff", b"ordinary \xff\n"] {
        let mut bytes = prefix.to_vec();
        bytes.extend_from_slice(&canonical());
        assert!(!is_pointer_candidate(&bytes), "{prefix:?}");
    }
}

#[test]
fn malformed_extension_keys_cannot_skip_ordinary_leading_text() {
    for key in [
        "ext-x-name",
        "ext-00-name",
        "ext-0-",
        "ext-0-.name",
        "ext-0--name",
    ] {
        let mut bytes = format!("{key} sha256:{OID}\n").into_bytes();
        bytes.extend_from_slice(&canonical());
        assert!(!is_pointer_candidate(&bytes), "{key}");
    }
}

#[test]
fn extension_lines_alone_do_not_establish_a_pointer() {
    for bytes in [
        format!("ext-0-transform sha256:{OID}\n").into_bytes(),
        b"ext-0-a\xff value\n".to_vec(),
        b"ext-0-name missing-version\nordinary content\n".to_vec(),
    ] {
        assert!(!is_pointer_candidate(&bytes));
    }
}
