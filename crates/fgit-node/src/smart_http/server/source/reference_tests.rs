//! Shared selector cases exercised through each actual search request parser.

use super::request::Selection;
use super::{ApiError, Status};
use fgit_types::{GitHashAlgorithm, GitOid, MAX_REF_NAME_LEN};

pub(super) fn assert_forms(
    mut parse: impl FnMut(&[u8], GitHashAlgorithm) -> Result<Selection, ApiError>,
    query: &str,
    missing: &str,
) {
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let expected = "a".repeat(format.digest_len() * 2);
        let base = format!(
            "object_format={}&expected_commit={expected}&{query}",
            format.as_str()
        );
        for reference in [
            b"refs/heads/main".as_slice(),
            b"refs/heads/raw-\xff",
            "refs/heads/non\u{a0}breaking".as_bytes(),
            "refs/heads/é".as_bytes(),
            "refs/heads/e\u{301}".as_bytes(),
        ] {
            let mut selectors = vec![format!("ref_hex={}", hex(reference))];
            if core::str::from_utf8(reference).is_ok() {
                selectors.push(format!(
                    "ref={}",
                    reference
                        .iter()
                        .map(|byte| format!("%{byte:02x}"))
                        .collect::<String>()
                ));
            }
            for selector in selectors {
                let selected = parse(format!("{base}&{selector}").as_bytes(), format).unwrap();
                assert_eq!(selected.reference.as_bytes(), reference);
                assert_eq!(
                    selected.expected_commit,
                    Some(GitOid::from_hex(format, &expected).unwrap())
                );
                assert!(selected.expected_head.is_none());
            }
        }
        for (selectors, code) in [
            ("", missing),
            ("&ref=../main", "invalid_ref"),
            ("&ref_hex=726566732f68656164732f00", "invalid_ref"),
            ("&ref_hex=", "exactly_one_ref_encoding_required"),
            ("&ref_hex=f", "exactly_one_ref_encoding_required"),
            ("&ref_hex=FF", "exactly_one_ref_encoding_required"),
            ("&ref_hex=zz", "exactly_one_ref_encoding_required"),
            (
                "&ref=refs/heads/main&ref_hex=726566732f68656164732f6d61696e",
                "exactly_one_ref_encoding_required",
            ),
            (
                "&ref=refs/heads/main&ref=refs/heads/main",
                "duplicate_field",
            ),
            ("&ref_hex=ff&ref_hex=ff", "duplicate_field"),
        ] {
            let error = parse(format!("{base}{selectors}").as_bytes(), format).unwrap_err();
            assert_eq!(error.status, Status::BadRequest);
            assert_eq!(error.code, code);
            assert!(!error.outcome_unknown);
        }

        // Bounds apply to decoded native bytes, independently of the spelling.
        let mut longest = b"refs/heads/".to_vec();
        longest.resize(MAX_REF_NAME_LEN, b'x');
        for selector in [
            format!("ref={}", core::str::from_utf8(&longest).unwrap()),
            format!("ref_hex={}", hex(&longest)),
        ] {
            assert_eq!(
                parse(format!("{base}&{selector}").as_bytes(), format)
                    .unwrap()
                    .reference
                    .as_bytes(),
                longest
            );
        }
        longest.push(b'x');
        for selector in [
            format!("ref={}", core::str::from_utf8(&longest).unwrap()),
            format!("ref_hex={}", hex(&longest)),
        ] {
            assert!(parse(format!("{base}&{selector}").as_bytes(), format).is_err());
        }
    }
}
