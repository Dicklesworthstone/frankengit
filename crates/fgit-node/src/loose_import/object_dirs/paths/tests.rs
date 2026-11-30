use super::*;
use std::cell::Cell;

#[test]
fn paths_preserve_native_bytes_spaces_and_their_order() {
    let mut live = || true;
    let control = ImportControl::new(&mut live);
    let paths = parse(
        b"\n# Git comment\n../objects\n /literal space \nnon-utf8-\xff\ncarriage\r\n\"\"\n",
        Path::new("info/alternates"),
        &control,
    )
    .unwrap();
    let bytes: Vec<_> = paths
        .iter()
        .map(|path| path.as_os_str().as_bytes())
        .collect();
    assert_eq!(
        bytes,
        vec![
            b"../objects".as_slice(),
            b" /literal space ".as_slice(),
            b"non-utf8-\xff".as_slice(),
            b"carriage\r".as_slice(),
        ]
    );
}

#[test]
fn quoted_paths_use_git_byte_escapes_without_shell_expansion() {
    let mut live = || true;
    let control = ImportControl::new(&mut live);
    let paths = parse(
        br##""../donor\040objects"
"\a\b\f\n\r\t\v\\\"\377"
$HOME/objects
~/objects
"#literal"
"##,
        Path::new("info/alternates"),
        &control,
    )
    .unwrap();
    let bytes: Vec<_> = paths
        .iter()
        .map(|path| path.as_os_str().as_bytes())
        .collect();
    assert_eq!(
        bytes,
        vec![
            b"../donor objects".as_slice(),
            b"\x07\x08\x0c\n\r\t\x0b\\\"\xff".as_slice(),
            b"$HOME/objects".as_slice(),
            b"~/objects".as_slice(),
            b"#literal".as_slice(),
        ]
    );
}

#[test]
fn malformed_quotes_nuls_and_urls_refuse_with_control_path() {
    let mut live = || true;
    let control = ImportControl::new(&mut live);
    let path = Path::new("selected/objects/info/alternates");
    for bytes in [
        b"\"unterminated".as_slice(),
        b"\"trailing\" ignored".as_slice(),
        b"\"bad\\q\"".as_slice(),
        b"\"bad\\40\"".as_slice(),
        b"\"bad\\400\"".as_slice(),
        b"\"bad\\018\"".as_slice(),
        b"\"bad\\000\"".as_slice(),
        b"bad\0path".as_slice(),
        b"#comment\0".as_slice(),
        b"https://example.invalid/objects".as_slice(),
        b"\"file://objects\"".as_slice(),
    ] {
        assert!(
            matches!(parse(bytes, path, &control), Err(LooseGitImportRefusal::ObjectAlternatesInvalid { path: refused, .. }) if *refused == path),
            "input: {bytes:?}"
        );
    }
}

#[test]
fn stopped_control_wins_over_invalid_input_and_cannot_restart() {
    let live = Cell::new(false);
    let mut deadline = || live.get();
    let control = ImportControl::new(&mut deadline);
    for bytes in [b"\0".as_slice(), b"../objects".as_slice()] {
        assert!(matches!(
            parse(bytes, Path::new("alternates"), &control),
            Err(LooseGitImportRefusal::Interrupted {
                code: fgit_types::RefusalCode::CancellationInProgress,
                ..
            })
        ));
        live.set(true);
    }
}
