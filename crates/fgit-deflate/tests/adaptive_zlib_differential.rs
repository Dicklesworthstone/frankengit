#![forbid(unsafe_code)]

//! Explicit external-oracle validation. Production code has no process or I/O
//! authority; this ignored test runs only when the test owner supplies a
//! Python interpreter with zlib through FGIT_DEFLATE_ZLIB_PYTHON.

use std::io::Write;
use std::process::{Command, Stdio};

use fgit_deflate::{DeflateLimits, DeflateProfile, InflateLimits, deflate_zlib, inflate_zlib};

const ORACLE: &str = r#"
import struct
import sys
import zlib

data = memoryview(sys.stdin.buffer.read())
cursor = 0
cases = 0
while cursor < len(data):
    assert cursor + 8 <= len(data), "truncated test header"
    raw_length, encoded_length = struct.unpack_from("<II", data, cursor)
    cursor += 8
    raw = data[cursor:cursor + raw_length].tobytes()
    cursor += raw_length
    encoded = data[cursor:cursor + encoded_length].tobytes()
    cursor += encoded_length
    assert cursor <= len(data), "truncated test input"
    decoder = zlib.decompressobj()
    actual = decoder.decompress(encoded) + decoder.flush()
    assert decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
    assert actual == raw, "adaptive member mismatch in case %d" % cases
    reference = zlib.compress(raw, 6)
    sys.stdout.buffer.write(struct.pack("<I", len(reference)))
    sys.stdout.buffer.write(reference)
    cases += 1
sys.stderr.write("Python %s; zlib build %s, runtime %s; %d bidirectional cases\n" %
                 (sys.version.split()[0], zlib.ZLIB_VERSION, zlib.ZLIB_RUNTIME_VERSION, cases))
"#;

const fn random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn corpus() -> Vec<Vec<u8>> {
    let mut result = vec![Vec::new(), vec![0], vec![255], (0..=255).collect()];
    let mut state = 0x9e37_79b9_7f4a_7c15;
    for round in 0..128 {
        let length = match round {
            0..=11 => [
                1, 2, 3, 257, 258, 259, 32_767, 32_768, 32_769, 65_535, 65_536, 65_537,
            ][round],
            _ => usize::try_from(random(&mut state) % 131_073).unwrap(),
        };
        let alphabet = [1_u64, 2, 5, 17, 64, 128, 256][round % 7];
        let input = (0..length)
            .map(|_| u8::try_from(random(&mut state) % alphabet).unwrap())
            .collect::<Vec<_>>();
        result.push(input);
    }
    let window = (0..32_768)
        .map(|_| random(&mut state).to_le_bytes()[0])
        .collect::<Vec<_>>();
    result.push([window.as_slice(), window.as_slice(), window.as_slice()].concat());
    result
}

#[test]
#[ignore = "requires explicitly supplied FGIT_DEFLATE_ZLIB_PYTHON external test oracle"]
fn adaptive_members_cross_decode_with_external_zlib() {
    let python = std::env::var_os("FGIT_DEFLATE_ZLIB_PYTHON")
        .expect("set FGIT_DEFLATE_ZLIB_PYTHON to the chosen external oracle interpreter");
    let inputs = corpus();
    let mut request = Vec::new();
    for input in &inputs {
        let encoded =
            deflate_zlib(input, DeflateLimits::GIT_OBJECT, DeflateProfile::ADAPTIVE).unwrap();
        request.extend_from_slice(&u32::try_from(input.len()).unwrap().to_le_bytes());
        request.extend_from_slice(&u32::try_from(encoded.len()).unwrap().to_le_bytes());
        request.extend_from_slice(input);
        request.extend_from_slice(&encoded);
    }
    let mut child = Command::new(python)
        .arg("-c")
        .arg(ORACLE)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the explicitly supplied zlib oracle");
    child.stdin.take().unwrap().write_all(&request).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "external zlib rejected an adaptive member: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    let mut cursor = 0;
    for (case, expected) in inputs.iter().enumerate() {
        let length_bytes = output
            .stdout
            .get(cursor..cursor + 4)
            .expect("reference length");
        let length = u32::from_le_bytes(length_bytes.try_into().unwrap()) as usize;
        cursor += 4;
        let reference = output
            .stdout
            .get(cursor..cursor + length)
            .expect("reference member");
        cursor += length;
        assert_eq!(
            inflate_zlib(reference, InflateLimits::GIT_OBJECT).unwrap(),
            *expected,
            "external member {case}",
        );
    }
    assert_eq!(
        cursor,
        output.stdout.len(),
        "no unexamined reference output"
    );
}
