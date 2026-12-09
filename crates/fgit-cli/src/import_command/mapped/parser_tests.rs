use super::*;

fn fields(source: &str, destination: &str, old: &str) -> Vec<String> {
    [source, destination, old].map(str::to_owned).to_vec()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn exact_pins_and_native_raw_names_survive_text_and_hex_parsing() {
    for size in [40, 64] {
        let old = "a".repeat(size);
        let mut maps = Vec::new();
        push(
            &mut maps,
            &fields("refs/heads/main", "refs/remotes/origin/main", &old),
            false,
        )
        .unwrap();
        assert_eq!(maps[0].expected_old.unwrap().to_string(), old);
        assert_eq!(maps[0].source.as_bytes(), b"refs/heads/main");
        assert_eq!(maps[0].destination.as_bytes(), b"refs/remotes/origin/main");
    }
    let mut maps = Vec::new();
    push(
        &mut maps,
        &fields(
            &hex(b"refs/heads/raw-\xff"),
            &hex(b"refs/remotes/origin/raw-\xff"),
            "absent",
        ),
        true,
    )
    .unwrap();
    assert_eq!(maps[0].source.as_bytes(), b"refs/heads/raw-\xff");
    assert_eq!(
        maps[0].destination.as_bytes(),
        b"refs/remotes/origin/raw-\xff"
    );
    assert_eq!(maps[0].expected_old, None);
}

#[test]
fn head_is_a_byte_exact_source_in_both_mapping_forms() {
    for hexadecimal in [false, true] {
        let destination = "refs/remotes/ci/checkout";
        let args = if hexadecimal {
            fields("48454144", &hex(destination.as_bytes()), "absent")
        } else {
            fields("HEAD", destination, "absent")
        };
        let mut maps = Vec::new();
        push(&mut maps, &args, hexadecimal).unwrap();
        assert_eq!(maps[0].source.as_bytes(), b"HEAD");
        assert_eq!(maps[0].destination.as_bytes(), destination.as_bytes());
    }
}

#[test]
fn textual_and_hex_aliases_cannot_repeat_a_destination_but_source_fanout_can() {
    let mut maps = Vec::new();
    push(
        &mut maps,
        &fields("refs/heads/main", "refs/heads/one", "absent"),
        false,
    )
    .unwrap();
    let duplicate = fields(&hex(b"refs/heads/alias"), &hex(b"refs/heads/one"), "absent");
    assert!(push(&mut maps, &duplicate, true).is_err());
    assert_eq!(maps.len(), 1);
    push(
        &mut maps,
        &fields("refs/heads/main", "refs/heads/two", "absent"),
        false,
    )
    .unwrap();
    assert_eq!(maps.len(), 2);
}

#[test]
fn hostile_ambiguous_or_widening_inputs_refuse_before_any_mapping_is_added() {
    for args in [
        fields("FETCH_HEAD", "refs/heads/main", "absent"),
        fields("refs/heads/main", "HEAD", "absent"),
        fields("refs/heads/*", "refs/remotes/origin/main", "absent"),
        fields("refs/heads/main", "refs/notes/commits", "absent"),
        fields("refs/heads/main", "refs/heads/a/../b", "absent"),
        fields("refs/heads/main", "refs/heads/main", &"0".repeat(40)),
        fields("refs/heads/main", "refs/heads/main", &"A".repeat(40)),
        fields("refs/heads/main", "refs/heads/main", &"a".repeat(41)),
        fields("refs/heads/main", "refs/heads/main", "current"),
        fields("refs/heads/main\n", "refs/heads/main", "absent"),
        vec!["refs/heads/main".into(), "refs/heads/main".into()],
    ] {
        let mut maps = Vec::new();
        assert!(push(&mut maps, &args, false).is_err(), "{args:?}");
        assert!(maps.is_empty());
    }
    for source in ["", "a", "GG", "52454653", "726566732f68656164732f6100"] {
        assert!(
            push(
                &mut Vec::new(),
                &fields(source, &hex(b"refs/heads/main"), "absent"),
                true
            )
            .is_err()
        );
    }
}

#[test]
fn exact_mapping_count_boundary_has_an_adjacent_permitted_case() {
    let mut maps = Vec::new();
    for index in 0..4096 {
        push(
            &mut maps,
            &fields(
                "refs/heads/main",
                &format!("refs/remotes/origin/topic-{index}"),
                "absent",
            ),
            false,
        )
        .unwrap();
    }
    assert_eq!(maps.len(), 4096);
    assert!(
        push(
            &mut maps,
            &fields("refs/heads/main", "refs/heads/excess", "absent"),
            false
        )
        .is_err()
    );
    assert_eq!(maps.len(), 4096);
}
