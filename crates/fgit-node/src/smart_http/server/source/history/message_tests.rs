use super::*;

fn form() -> String {
    "object_format=sha1&ref=refs/heads/main".into()
}

#[test]
fn message_forms_preserve_text_and_hex_bytes_with_pinned_match_offsets() {
    for (suffix, expected) in [
        ("&message_contains=fix+bug", b"fix bug".as_slice()),
        ("&message_contains_hex=0aff00", b"\n\xff\0"),
    ] {
        let parsed = Command::parse((form() + suffix).as_bytes(), GitHashAlgorithm::Sha1).unwrap();
        assert_eq!(parsed.message.as_deref(), Some(expected));
        assert!(parsed.path.is_none());
    }
    for suffix in [
        "&message_contains=",
        "&message_contains_hex=",
        "&message_contains_hex=f",
        "&message_contains_hex=FF",
        "&message_contains=fix&message_contains_hex=66",
        "&message_contains=fix&message_contains=fix",
        "&message_contains=fix&path_hex=61",
        "&message_contains=fix&scan_limit=1",
        "&first_parent=true&scan_limit=1",
        "&first_parent=true&path_hex=61&scan_limit=1",
        "&message_contains=fix&cursor=fgfp1/invalid",
        "&message_contains=fix&after=1",
        "&message_contains=fix&max_metadata_bytes=0",
        "&message_contains=fix&max_tree_entries=1",
    ] {
        assert!(
            Command::parse((form() + suffix).as_bytes(), GitHashAlgorithm::Sha1).is_err(),
            "{suffix}"
        );
    }
    for (suffix, expected) in [
        ("&message_contains=fix+bug", b"fix bug".as_slice()),
        ("&message_contains_hex=0aff00", b"\n\xff\0"),
    ] {
        let parsed = Command::parse(
            (form() + "&first_parent=true" + suffix).as_bytes(),
            GitHashAlgorithm::Sha1,
        )
        .unwrap();
        let options = parsed.first_parent_message.unwrap();
        assert_eq!(options.message_contains, expected);
        assert_eq!(options.scan_limit, 256);
    }
    for suffix in [
        "&message_contains_hex=FF",
        "&message_contains=fix&message_contains_hex=666978",
        "&message_contains=fix&after=0",
        "&message_contains=fix&max_tree_entries=1",
        "&message_contains=fix&max_cached_bytes=1",
        "&message_contains=fix&scan_limit=0",
        "&message_contains=fix&scan_limit=4097",
        "&message_contains=fix&scan_limit=1&scan_limit=1",
        "&message_contains=fix&path_hex=61",
    ] {
        let bytes = form() + "&first_parent=true" + suffix;
        assert!(
            Command::parse(bytes.as_bytes(), GitHashAlgorithm::Sha1).is_err(),
            "{suffix}"
        );
    }
    let pin = format!("&expected_head=alg:1:{}", "ab".repeat(32));
    let parsed = Command::parse(
        (form() + "&message_contains=fix&after=1" + &pin).as_bytes(),
        GitHashAlgorithm::Sha1,
    )
    .unwrap();
    assert_eq!(parsed.options.after, 1);
    assert_eq!(parsed.message, Some(b"fix".to_vec()));
    for count in [4096, 4097] {
        let bytes = (form() + "&message_contains=" + &"a".repeat(count)).into_bytes();
        assert_eq!(
            Command::parse(&bytes, GitHashAlgorithm::Sha1).is_ok(),
            count == 4096
        );
        let bytes = (form() + "&message_contains_hex=" + &"61".repeat(count)).into_bytes();
        assert_eq!(
            Command::parse(&bytes, GitHashAlgorithm::Sha1).is_ok(),
            count == 4096
        );
    }
    assert!(
        Command::parse(
            (form() + "&message_contains=" + &"é".repeat(2049)).as_bytes(),
            GitHashAlgorithm::Sha1
        )
        .is_err()
    );
}

#[test]
fn message_selection_is_echoed_as_raw_bytes_with_bounded_output() {
    let mut out = Output::new(4096);
    render_message_selection(&mut out, b"fix\n\xff", &mut || true).unwrap();
    assert!(out.body.contains("\"message_contains_hex\":\"6669780aff\""));
    assert!(
        out.body
            .contains("\"message_selection\":\"byte-exact-contains-v1\"")
    );
    assert!(
        out.body
            .contains("\"total_commits_scope\":\"matching-message\"")
    );
    assert!(out.body.contains("\"history_simplified\":false"));
    assert!(render_message_selection(&mut Output::new(10), b"a", &mut || true).is_err());
    assert!(render_message_selection(&mut Output::new(4096), b"a", &mut || false).is_err());
}
