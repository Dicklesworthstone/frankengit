use super::*;

fn sample(format: GitHashAlgorithm) -> FirstParentPathCursor {
    FirstParentPathCursor {
        source_head: RepositoryAuthorityHeadId::from_digest(
            DigestAlgorithmId::try_new(1).unwrap(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0xab; 32]).unwrap(),
        ),
        reference: RefName::try_new(b"refs/heads/\xff").unwrap(),
        tip: GitOid::from_hex(format, &"12".repeat(format.digest_len())).unwrap(),
        path: b"dir/\xfffile".to_vec(),
        after: 20,
    }
}

#[test]
fn canonical_path_tokens_preserve_both_hash_domains_and_raw_ref_and_path_bytes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let cursor = sample(format);
        let token = format!(
            "fgfpp1/alg:1:{}/726566732f68656164732fff/{}/{}/6469722fff66696c65/20",
            "ab".repeat(32),
            format.as_str(),
            "12".repeat(format.digest_len())
        );
        assert_eq!(cursor.encode(), token);
        assert_eq!(FirstParentPathCursor::decode(&token).unwrap(), cursor);
        assert!(crate::history::first_parent::FirstParentCursor::decode(&token).is_err());
        let edge = FirstParentPathCursor {
            after: 4096,
            ..cursor
        };
        assert_eq!(FirstParentPathCursor::decode(&edge.encode()).unwrap(), edge);
    }
}

#[test]
fn maximum_valid_path_and_ref_fit_the_shared_bounded_token_profile() {
    let mut cursor = sample(GitHashAlgorithm::Sha256);
    let mut name = b"refs/heads/".to_vec();
    name.resize(fgit_types::MAX_REF_NAME_LEN, b'x');
    cursor.reference = RefName::try_new(&name).unwrap();
    cursor.path = vec![b'x'; 4096];
    let token = cursor.encode();
    assert!(token.len() > 8192);
    assert!(token.len() < MAX_FIRST_PARENT_PATH_CURSOR_BYTES);
    assert_eq!(FirstParentPathCursor::decode(&token).unwrap(), cursor);
}

#[test]
fn malformed_aliases_wrong_profiles_paths_and_offsets_are_refused() {
    let cursor = sample(GitHashAlgorithm::Sha1);
    let token = cursor.encode();
    for invalid in [
        token.replacen("fgfpp1/", "fgfp1/", 1),
        token.replacen("alg:1:", "alg:01:", 1),
        token.replacen("alg:1:", "alg:65536:", 1),
        token.replacen("ab", "AB", 1),
        token.replacen("/sha1/", "/sha256/", 1),
        token.replace("/20", "/020"),
        token.replace("/20", "/+20"),
        token.replace("/20", "/0"),
        token.replace("/20", "/4097"),
        token.replace("/20", "/18446744073709551616"),
        format!("{token}/extra"),
        token.replace("6469722fff66696c65", "2e2e2f66696c65"),
        token.replace("6469722fff66696c65", "66696c6500"),
        token.replace("6469722fff66696c65", ""),
        token.replace("6469722fff66696c65", &"78".repeat(4097)),
        token.replace("726566732f68656164732fff", "726566732f2e2e2f6865616473"),
        token.replace(&"12".repeat(20), &"00".repeat(20)),
        "x".repeat(MAX_FIRST_PARENT_PATH_CURSOR_BYTES + 1),
    ] {
        assert_eq!(
            FirstParentPathCursor::decode(&invalid),
            Err(HistoryError::InvalidOptions)
        );
    }
}
