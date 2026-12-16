use super::*;
use crate::smart_http::server::pulls;

fn rebase_form(format: GitHashAlgorithm) -> String {
    format!(
        "{}&expected_policy_epoch=2&merge_base={}&expected_commit={}",
        form(format).replace("expected_version=0", "expected_version=4"),
        "cc".repeat(format.digest_len()),
        "dd".repeat(format.digest_len()),
    )
}

fn rebase_head(bytes: usize) -> String {
    wire("POST", "/1/land-rebase", bytes).replace(
        "Content-Type: application/x-www-form-urlencoded",
        "Content-Type: multipart/form-data; boundary=queue-rebase",
    )
}

#[test]
fn rebase_landing_binds_a_distinct_method_with_every_original_coordinate() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let body = rebase_form(format);
        let header = rebase_head(body.len());
        let request = parse(&header).unwrap();
        assert!(request.is_mutation() && request.is_landing());
        assert!(!request.is_preparation() && !request.is_refresh());
        let command = request
            .rebase_landing_command(body.as_bytes(), format, incarnation())
            .unwrap();
        assert_eq!(command.number, QueueNumber::FIRST);
        assert_eq!(command.expected_version.get(), 4);
        assert_eq!(command.expected_policy_epoch.get(), 2);
        assert_eq!(command.pull_request.get(), 7);
        assert_eq!(command.expected_pull_request_version.get(), 3);
        assert_eq!(
            command.merge.base_tip.to_string(),
            "cc".repeat(format.digest_len())
        );
        assert_eq!(
            command.merge.merge_commit.to_string(),
            "dd".repeat(format.digest_len())
        );
        assert!(
            request
                .candidate_landing_command(body.as_bytes(), format, incarnation())
                .is_err()
        );
        assert!(
            request
                .squash_landing_command(body.as_bytes(), format, incarnation())
                .is_err()
        );
        assert!(
            request
                .landing_command(body.as_bytes(), format, incarnation())
                .is_err()
        );
        for route in ["land-candidate", "land-squash", "land"] {
            let other_header = if route == "land" {
                wire("POST", "/1/land", body.len())
            } else {
                header.replace("land-rebase", route)
            };
            let other = parse(&other_header).unwrap();
            assert!(
                other
                    .rebase_landing_command(body.as_bytes(), format, incarnation())
                    .is_err()
            );
        }
        for required in [
            "expected_incarnation",
            "object_format",
            "expected_version",
            "expected_policy_epoch",
            "pull_request",
            "expected_pull_request_version",
            "source_ref",
            "target_ref",
            "expected_source_tip",
            "expected_target_tip",
            "merge_base",
            "expected_commit",
        ] {
            let missing = body
                .split('&')
                .filter(|field| !field.starts_with(&format!("{required}=")))
                .collect::<Vec<_>>()
                .join("&");
            assert!(
                request
                    .rebase_landing_command(missing.as_bytes(), format, incarnation())
                    .is_err(),
                "missing {required}"
            );
        }
        for extra in [
            "method=rebase",
            "method=squash",
            "actor=attacker",
            "principal=attacker",
            "trusted_local=true",
            "force=true",
            "checks_passed=true",
            "expected_version=4",
            "source_ref_hex=72656673",
        ] {
            assert!(
                request
                    .rebase_landing_command(
                        format!("{body}&{extra}").as_bytes(),
                        format,
                        incarnation()
                    )
                    .is_err(),
                "{extra}"
            );
        }
        for (before, after) in [
            ("expected_version=4", "expected_version=0"),
            ("expected_version=4", "expected_version=04"),
            (
                "expected_version=4",
                "expected_version=18446744073709551614",
            ),
            (
                "expected_pull_request_version=3",
                "expected_pull_request_version=0",
            ),
            (
                "expected_pull_request_version=3",
                "expected_pull_request_version=18446744073709551615",
            ),
            ("expected_policy_epoch=2", "expected_policy_epoch=0"),
            ("pull_request=7", "pull_request=0"),
            ("refs%2Fheads%2Ftopic", "refs%2Fheads%2Fmain"),
        ] {
            assert!(
                request
                    .rebase_landing_command(
                        body.replace(before, after).as_bytes(),
                        format,
                        incarnation()
                    )
                    .is_err(),
                "{after}"
            );
        }
        assert_eq!(
            request
                .rebase_landing_command(
                    body.as_bytes(),
                    format,
                    RepositoryIncarnationId::from_bytes([8; 16])
                )
                .unwrap_err()
                .code,
            "repository_incarnation_mismatch"
        );
        let other_format = if format == GitHashAlgorithm::Sha1 {
            GitHashAlgorithm::Sha256
        } else {
            GitHashAlgorithm::Sha1
        };
        assert_eq!(
            request
                .rebase_landing_command(body.as_bytes(), other_format, incarnation())
                .unwrap_err()
                .code,
            "object_format_mismatch"
        );
        let raw = body.replace(
            "source_ref=refs%2Fheads%2Ftopic",
            "source_ref_hex=726566732f68656164732fff",
        );
        assert_eq!(
            request
                .rebase_landing_command(raw.as_bytes(), format, incarnation())
                .unwrap()
                .merge
                .source_ref
                .as_bytes(),
            b"refs/heads/\xff"
        );
        assert_eq!(
            request
                .rebase_landing_command(&vec![b'x'; MAX_COMMAND_BYTES + 1], format, incarnation())
                .unwrap_err()
                .code,
            "resource_limit"
        );
    }
}

#[test]
fn rebase_landing_keeps_the_bounded_multipart_envelope() {
    assert!(parse(&rebase_head(1)).is_ok());
    assert!(parse(&rebase_head(pulls::CANDIDATE_UPLOAD_BYTES)).is_ok());
    assert!(
        parse(&rebase_head(1).replace("Content-Length: 1", "Transfer-Encoding: chunked")).is_ok()
    );
    for header in [
        rebase_head(0),
        rebase_head(pulls::CANDIDATE_UPLOAD_BYTES + 1),
        wire("POST", "/1/land-rebase", 1),
        rebase_head(1).replace("/land-rebase", "/land-rebase?force=true"),
        rebase_head(1).replace("/land-rebase", "/land-rebase/extra"),
        rebase_head(1).replace("queue-rebase", "bad boundary"),
        rebase_head(1).replace("Host: local", "Git-Protocol: version=2\r\nHost: local"),
    ] {
        assert!(parse(&header).is_err(), "{header}");
    }
}
