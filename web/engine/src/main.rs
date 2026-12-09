//! The website's engine: FrankenGit's own crates compiled to a WASI command.
//! One JSON request on stdin, one JSON response on stdout. Every figure on
//! frankengit.com that says "engine" ran one of these ops in the reader's tab.
//!
//! Each chapter of the site keeps its ops in its own module, named
//! `<module>.<op>`. Binary data travels as lowercase hex.

#![forbid(unsafe_code)]

mod json;

mod agents;
mod authority;
mod graph;
mod objects;
mod pack;
mod proof;
mod txn;
mod wire;

use std::io::Read as _;

use json::{Json, Out};

/// The crates compiled into this engine, in dependency order. `info` reports them,
/// and the page lists them under "what is running in this tab".
const CRATES: &[&str] = &[
    "fgit-types",
    "fgit-crypto",
    "fgit-codec",
    "fgit-resource",
    "fgit-deflate",
    "fgit-git-object",
    "fgit-pack",
    "fgit-wire",
    "fgit-reference",
    "fgit-txn",
    "fgit-authority",
    "fgit-verified-read",
    "fgit-graph",
    "fgit-diff",
    "fgit-treefs",
    "fgit-agent",
];

fn main() {
    let mut input = String::new();
    let _ = std::io::stdin().read_to_string(&mut input);
    let mut out = Out::new();
    out.obj();
    match json::parse(&input) {
        Err(e) => {
            out.b("ok", false)
                .s("error", &format!("request is not JSON: {e}"));
        }
        Ok(req) => {
            let op = req.str("op").unwrap_or("").to_string();
            out.s("op", &op);
            let result = dispatch(&op, &req, &mut out);
            match result {
                Ok(()) => {
                    out.b("ok", true);
                }
                Err(e) => {
                    // An op can fail midway through its output: discard the partial reply,
                    // so the page always receives well-formed JSON with just the error.
                    out = Out::new();
                    out.obj().s("op", &op).b("ok", false).s("error", &e);
                }
            }
        }
    }
    out.end_obj();
    println!("{}", out.buf);
}

fn dispatch(op: &str, req: &Json, out: &mut Out) -> Result<(), String> {
    match op {
        "info" => {
            out.arr_at("crates");
            for name in CRATES {
                out.item_s(name);
            }
            out.end_arr();
            Ok(())
        }
        other => {
            let (module, name) = other
                .split_once('.')
                .ok_or_else(|| format!("unknown op `{other}`"))?;
            match module {
                "objects" => objects::op(name, req, out),
                "pack" => pack::op(name, req, out),
                "wire" => wire::op(name, req, out),
                "txn" => txn::op(name, req, out),
                "authority" => authority::op(name, req, out),
                "proof" => proof::op(name, req, out),
                "graph" => graph::op(name, req, out),
                "agents" => agents::op(name, req, out),
                _ => Err(format!("unknown op `{other}`")),
            }
        }
    }
}

/* ---------- Shared helpers ---------- */

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 15)] as char);
    }
    s
}

pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return Err("hex has an odd number of digits".into());
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("`{}` is not a hex digit", c as char)),
    };
    text.as_bytes()
        .chunks(2)
        .map(|pair| Ok(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

/// A required hex field of the request, decoded.
pub fn bytes_field(req: &Json, key: &str) -> Result<Vec<u8>, String> {
    unhex(req.str(key).ok_or_else(|| format!("missing `{key}`"))?)
}

/// A required string field of the request.
pub fn str_field<'a>(req: &'a Json, key: &str) -> Result<&'a str, String> {
    req.str(key).ok_or_else(|| format!("missing `{key}`"))
}

/// Text for the page: valid UTF-8 as is, anything else replaced.
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The Debug name of a typed error, without its fields: `ChecksumMismatch { .. }` -> `ChecksumMismatch`.
pub fn variant<E: std::fmt::Debug>(error: &E) -> String {
    // A tuple variant wrapping another enum reads as a path: `Inflate(Adler32Mismatch { .. })`
    // becomes "Inflate › Adler32Mismatch". Struct fields and literal payloads end the path.
    let full = format!("{error:?}");
    let mut rest = full.as_str();
    let mut names = Vec::new();
    while names.len() < 4 {
        let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_')).unwrap_or(rest.len());
        let name = &rest[..end];
        if !name.starts_with(|c: char| c.is_ascii_uppercase()) {
            break;
        }
        names.push(name);
        match rest[end..].strip_prefix('(') {
            Some(inner) => rest = inner,
            None => break,
        }
    }
    if names.is_empty() { full } else { names.join(" › ") }
}
