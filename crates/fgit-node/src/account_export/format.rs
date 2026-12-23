//! Canonical JSON encoding/parsing, private custody I/O, and offline manifest
//! verification for account exports (`frankengit-epic-zy8q.41`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use fgit_crypto::{DigestHasher, Sha256Hasher, sha256_digest};
use fgit_types::{
    GitHashAlgorithm, PrincipalId, RepositoryAuthorityHeadId, RepositoryId,
    RepositoryIncarnationId, TenantId,
};

use super::{
    ACCOUNT_EXPORT_MANIFEST_SCHEMA, AccountExportManifest, AccountExportRefusal,
    AccountExportVerifyRefusal, ExportPartKind, ExportPartManifest, ExportRepositoryManifest,
    ExportedFileEntry,
};

/// Maximum account export manifest size accepted during offline verification (16 MiB).
pub const MAX_ACCOUNT_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 64;
const HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Format a 32-byte digest as 64 lowercase hexadecimal characters.
#[must_use]
pub fn hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Format a 16-byte ID as 32 lowercase hexadecimal characters.
#[must_use]
pub fn hex_16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Parse a 64-character lowercase hexadecimal SHA-256 digest.
pub fn parse_hex_32(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("digest must be 64 lowercase hexadecimal characters".to_owned());
    }
    let mut out = [0_u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid hexadecimal digest".to_owned())?;
    }
    Ok(out)
}

/// Encode a `RepositoryAuthorityHeadId` as the canonical snapshot token
/// `alg:<code_point>:<hex>` matching `smart_http::server`.
#[must_use]
pub fn format_snapshot_token(head: RepositoryAuthorityHeadId) -> String {
    let id = head.as_internal_object_id();
    let mut digest = String::with_capacity(id.digest().as_bytes().len() * 2);
    for byte in id.digest().as_bytes() {
        let _ = write!(digest, "{byte:02x}");
    }
    format!("alg:{}:{digest}", id.algorithm().code_point())
}

/// Quote a Rust UTF-8 string according to ECMA-262 §25.5.2.2 `QuoteJSONString`,
/// matching Node.js / V8 `JSON.stringify` byte-for-byte.
#[must_use]
pub fn json_quote_ecma262(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Canonicalize a valid JSON document into compact ECMA-262 `JSON.stringify`
/// form plus one trailing newline (`\n`), preserving exact object key insertion
/// order, removing insignificant whitespace, and normalizing string escapes so
/// Node oracle archive inspectors accept every page byte-for-byte.
pub fn canonicalize_json_ecma262(raw: &str) -> Result<Vec<u8>, String> {
    let mut norm = EcmaCanonicalizer {
        text: raw,
        bytes: raw.as_bytes(),
        pos: 0,
        out: String::with_capacity(raw.len() + 1),
    };
    norm.skip_ws();
    norm.copy_value(0)?;
    norm.skip_ws();
    if norm.pos != norm.bytes.len() {
        return Err("trailing bytes after JSON value".to_owned());
    }
    norm.out.push('\n');
    Ok(norm.out.into_bytes())
}

struct EcmaCanonicalizer<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    out: String,
}

impl EcmaCanonicalizer<'_> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn copy_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth limit exceeded".to_owned());
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err("unexpected end of JSON input".to_owned());
        };
        match b {
            b'{' => self.copy_object(depth + 1),
            b'[' => self.copy_array(depth + 1),
            b'"' => {
                let decoded = self.read_string()?;
                self.out.push_str(&json_quote_ecma262(&decoded));
                Ok(())
            }
            b't' => self.copy_literal(b"true", "true"),
            b'f' => self.copy_literal(b"false", "false"),
            b'n' => self.copy_literal(b"null", "null"),
            b'-' | b'0'..=b'9' => self.copy_integer(),
            _ => Err(format!("unexpected JSON byte at offset {}", self.pos)),
        }
    }

    fn copy_literal(&mut self, expected: &[u8], text: &str) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            self.out.push_str(text);
            Ok(())
        } else {
            Err("malformed JSON literal".to_owned())
        }
    }

    fn copy_integer(&mut self) -> Result<(), String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(&b'0') => {
                self.pos += 1;
                if self
                    .bytes
                    .get(self.pos)
                    .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'))
                {
                    return Err("non-integer or leading-zero JSON number".to_owned());
                }
            }
            Some(b'1'..=b'9') => {
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
                if self
                    .bytes
                    .get(self.pos)
                    .is_some_and(|b| matches!(b, b'.' | b'e' | b'E'))
                {
                    return Err("floating-point JSON numbers are not supported".to_owned());
                }
            }
            _ => return Err("malformed JSON integer".to_owned()),
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 integer".to_owned())?;
        self.out.push_str(slice);
        Ok(())
    }

    fn copy_array(&mut self, depth: usize) -> Result<(), String> {
        self.pos += 1; // '['
        self.out.push('[');
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.out.push(']');
            return Ok(());
        }
        let mut first = true;
        loop {
            if !first {
                self.out.push(',');
            }
            first = false;
            self.copy_value(depth)?;
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    self.out.push(']');
                    return Ok(());
                }
                _ => return Err("expected ',' or ']' in JSON array".to_owned()),
            }
        }
    }

    fn copy_object(&mut self, depth: usize) -> Result<(), String> {
        self.pos += 1; // '{'
        self.out.push('{');
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.out.push('}');
            return Ok(());
        }
        let mut seen_keys = BTreeSet::new();
        let mut first = true;
        loop {
            self.skip_ws();
            let key = self.read_string()?;
            if !seen_keys.insert(key.clone()) {
                return Err(format!("duplicate JSON object key {key:?}"));
            }
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("expected ':' after JSON object key".to_owned());
            }
            self.pos += 1;
            if !first {
                self.out.push(',');
            }
            first = false;
            self.out.push_str(&json_quote_ecma262(&key));
            self.out.push(':');
            self.copy_value(depth)?;
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    self.out.push('}');
                    return Ok(());
                }
                _ => return Err("expected ',' or '}' in JSON object".to_owned()),
            }
        }
    }

    fn read_string(&mut self) -> Result<String, String> {
        parse_json_string(self.text, self.bytes, &mut self.pos)
    }
}

fn parse_json_string(text: &str, bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    if bytes.get(*pos) != Some(&b'"') {
        return Err("expected JSON string".to_owned());
    }
    *pos += 1;
    let mut out = String::new();
    while let Some(&b) = bytes.get(*pos) {
        match b {
            b'"' => {
                *pos += 1;
                return Ok(out);
            }
            b'\\' => {
                *pos += 1;
                let Some(&esc) = bytes.get(*pos) else {
                    return Err("unterminated JSON escape".to_owned());
                };
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = read_hex4(bytes, pos)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !bytes[*pos..].starts_with(b"\\u") {
                                return Err("unpaired UTF-16 high surrogate in JSON".to_owned());
                            }
                            *pos += 2;
                            let low = read_hex4(bytes, pos)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid UTF-16 low surrogate in JSON".to_owned());
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid Unicode scalar in JSON".to_owned())?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| "invalid Unicode scalar in JSON".to_owned())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("unknown JSON escape sequence".to_owned()),
                }
            }
            c if c < 0x20 => {
                return Err("unescaped control character in JSON string".to_owned());
            }
            c if c < 0x80 => {
                out.push(c as char);
                *pos += 1;
            }
            _ => {
                let ch = text[*pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| "unterminated UTF-8 JSON string".to_owned())?;
                out.push(ch);
                *pos += ch.len_utf8();
            }
        }
    }
    Err("unterminated JSON string".to_owned())
}

fn read_hex4(bytes: &[u8], pos: &mut usize) -> Result<u16, String> {
    let slice = bytes
        .get(*pos..pos.saturating_add(4))
        .ok_or_else(|| "truncated \\uXXXX escape".to_owned())?;
    *pos += 4;
    let s = std::str::from_utf8(slice).map_err(|_| "invalid \\uXXXX escape".to_owned())?;
    u16::from_str_radix(s, 16).map_err(|_| "invalid hex in \\uXXXX escape".to_owned())
}

/// Strict zero-float JSON value used for manifest and archive verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Uint(u64),
    Str(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl JsonValue {
    pub(crate) const fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(arr) => Some(arr),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) const fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(n) => Some(*n),
            _ => None,
        }
    }

    pub(crate) const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

pub(crate) fn parse_json(bytes: &[u8]) -> Result<JsonValue, String> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| "JSON document is not valid UTF-8".to_owned())?;
    let mut parser = StrictJsonParser {
        text,
        bytes: text.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing bytes after JSON document".to_owned());
    }
    Ok(val)
}

struct StrictJsonParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl StrictJsonParser<'_> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth limit exceeded".to_owned());
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err("unexpected end of JSON input".to_owned());
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => parse_json_string(self.text, self.bytes, &mut self.pos).map(JsonValue::Str),
            b't' => self.consume_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.consume_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.consume_literal(b"null", JsonValue::Null),
            b'0'..=b'9' => self.parse_uint().map(JsonValue::Uint),
            _ => Err(format!("unexpected JSON byte at offset {}", self.pos)),
        }
    }

    fn consume_literal(&mut self, expected: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err("malformed JSON literal".to_owned())
        }
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'0') {
            self.pos += 1;
            if self
                .bytes
                .get(self.pos)
                .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'))
            {
                return Err("invalid or non-integer JSON number".to_owned());
            }
            return Ok(0);
        }
        while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
            self.pos += 1;
        }
        if self
            .bytes
            .get(self.pos)
            .is_some_and(|b| matches!(b, b'.' | b'e' | b'E'))
        {
            return Err("floating-point JSON numbers are not accepted".to_owned());
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid JSON integer".to_owned())?;
        s.parse::<u64>()
            .map_err(|_| "JSON integer out of u64 range".to_owned())
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".to_owned()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = parse_json_string(self.text, self.bytes, &mut self.pos)?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("expected ':' after JSON object key".to_owned());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key, val).is_some() {
                return Err("duplicate key in JSON object".to_owned());
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".to_owned()),
            }
        }
    }
}

/// Sanitize a repository route into a valid URL route segment sequence accepted
/// by `IssueClient`, `DiscussionClient`, and `pulls-core.mjs::rootFor`.
#[must_use]
pub fn sanitize_export_route(raw_route: &str, repository_id: RepositoryId) -> String {
    let trimmed = raw_route.trim().trim_matches('/');
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 256
        && trimmed.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        });
    if valid {
        format!("/{trimmed}")
    } else {
        format!("/repo-{repository_id}")
    }
}

/// Build an archive `href` (`<prefix><route><suffix>`) validated against the
/// same HTTPS/loopback and path rules enforced by the Node archive oracles.
pub fn build_archive_href(
    url_prefix: &str,
    route: &str,
    suffix: &str,
) -> Result<String, AccountExportRefusal> {
    let prefix = url_prefix.trim_end_matches('/');
    let valid_scheme = prefix.starts_with("https://")
        || prefix.starts_with("http://127.0.0.1")
        || prefix.starts_with("http://localhost")
        || prefix.starts_with("http://[::1]");
    if !valid_scheme
        || prefix.len() > 2048
        || prefix.contains('?')
        || prefix.contains('#')
        || prefix.contains('@')
        || prefix.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(AccountExportRefusal::InvalidRequest(format!(
            "source URL prefix must be an https:// or loopback http:// origin without query/fragment/credentials: {url_prefix:?}"
        )));
    }
    if !route.starts_with('/') {
        return Err(AccountExportRefusal::InvalidRequest(
            "sanitized route must start with '/'".to_owned(),
        ));
    }
    Ok(format!("{prefix}{route}{suffix}"))
}

/// Format a 1-based archive page filename (`page-000001.json`, ...).
#[must_use]
pub fn archive_page_filename(index_zero_based: usize) -> String {
    format!("page-{:06}.json", index_zero_based.saturating_add(1))
}

/// Create a brand-new private (`0700`) export root directory, refusing if it
/// already exists or if its parent is missing or a symlink.
pub fn create_private_dir_new(path: &Path) -> Result<(), AccountExportRefusal> {
    if path.as_os_str().is_empty() {
        return Err(AccountExportRefusal::UnsafePath(
            "export directory path must be nonempty",
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::symlink_metadata(parent).map_err(|e| AccountExportRefusal::Io {
        operation: "stat_export_parent",
        detail: e.to_string(),
    })?;
    if !parent_meta.file_type().is_dir() || parent_meta.file_type().is_symlink() {
        return Err(AccountExportRefusal::UnsafePath(
            "export parent must be an existing non-symlink directory",
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(AccountExportRefusal::DestinationExists),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(AccountExportRefusal::Io {
                operation: "stat_export_dir",
                detail: err.to_string(),
            });
        }
    }
    create_dir_0700(path)?;
    sync_dir(parent)?;
    Ok(())
}

/// Create a private (`0700`) subdirectory inside an already-created export tree.
pub fn create_private_subdir(path: &Path) -> Result<(), AccountExportRefusal> {
    create_dir_0700(path)?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

fn create_dir_0700(path: &Path) -> Result<(), AccountExportRefusal> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .map_err(|err| {
                if err.kind() == io::ErrorKind::AlreadyExists {
                    AccountExportRefusal::DestinationExists
                } else {
                    AccountExportRefusal::Io {
                        operation: "create_private_dir",
                        detail: err.to_string(),
                    }
                }
            })?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|err| {
            AccountExportRefusal::Io {
                operation: "chmod_private_dir",
                detail: err.to_string(),
            }
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path).map_err(|err| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                AccountExportRefusal::DestinationExists
            } else {
                AccountExportRefusal::Io {
                    operation: "create_private_dir",
                    detail: err.to_string(),
                }
            }
        })
    }
}

pub(crate) fn sync_dir(path: &Path) -> Result<(), AccountExportRefusal> {
    crate::durable_fs::sync_dir_strict(path, "sync_account_export_dir", "account_export").map_err(
        |err| AccountExportRefusal::Io {
            operation: "sync_account_export_dir",
            detail: err.to_string(),
        },
    )
}

/// Create and persist a new private (`0600`) regular file, returning its
/// `(sha256, byte_length)`. Refuses to overwrite existing files or follow symlinks.
pub fn write_new_private_file(
    path: &Path,
    bytes: &[u8],
) -> Result<([u8; 32], u64), AccountExportRefusal> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|err| AccountExportRefusal::Io {
        operation: "create_export_file",
        detail: err.to_string(),
    })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|err| AccountExportRefusal::Io {
            operation: "write_export_file",
            detail: err.to_string(),
        })?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|err| {
            AccountExportRefusal::Io {
                operation: "chmod_export_file",
                detail: err.to_string(),
            }
        })?;
    }
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    let digest = sha256_digest(bytes);
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    Ok((digest, len))
}

/// Stream-hash an existing regular non-symlink file in 64 KiB chunks.
pub fn hash_existing_regular_file(
    path: &Path,
    require_private_mode: bool,
) -> Result<([u8; 32], u64), AccountExportVerifyRefusal> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            AccountExportVerifyRefusal::MissingFile(path.display().to_string())
        } else {
            AccountExportVerifyRefusal::Io {
                operation: "stat_file",
                detail: err.to_string(),
            }
        }
    })?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(AccountExportVerifyRefusal::UnsafeCustody(format!(
            "expected regular non-symlink file at {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    if require_private_mode {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(AccountExportVerifyRefusal::UnsafeCustody(format!(
                "export file {} has group/world permissions {:o}",
                path.display(),
                meta.mode() & 0o777
            )));
        }
        if meta.nlink() != 1 {
            return Err(AccountExportVerifyRefusal::UnsafeCustody(format!(
                "export file {} must have link count 1 (observed {})",
                path.display(),
                meta.nlink()
            )));
        }
    }
    let mut file = File::open(path).map_err(|err| AccountExportVerifyRefusal::Io {
        operation: "open_file",
        detail: err.to_string(),
    })?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0_u8; HASH_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| AccountExportVerifyRefusal::Io {
                operation: "read_file",
                detail: err.to_string(),
            })?;
        if n == 0 {
            break;
        }
        DigestHasher::update(&mut hasher, &buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((DigestHasher::finish(hasher), total))
}

/// Validate a relative POSIX path recorded in `manifest.json` (no leading `/`,
/// no `.` or `..`, no backslashes, non-empty).
pub fn validate_manifest_rel_path(rel: &str) -> Result<(), String> {
    if rel.is_empty() || rel.len() > 1024 || rel.starts_with('/') || rel.contains('\\') {
        return Err(format!("invalid relative manifest path {rel:?}"));
    }
    let p = Path::new(rel);
    let mut count = 0usize;
    for comp in p.components() {
        match comp {
            Component::Normal(s) => {
                if s.is_empty() {
                    return Err(format!("empty segment in manifest path {rel:?}"));
                }
                count += 1;
            }
            _ => return Err(format!("non-normal component in manifest path {rel:?}")),
        }
    }
    if count == 0 {
        return Err(format!("empty manifest path {rel:?}"));
    }
    Ok(())
}

/// Render an [`AccountExportManifest`] as canonical ECMA-262 JSON plus one
/// trailing newline (`\n`).
#[must_use]
pub fn render_account_manifest_json(manifest: &AccountExportManifest) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        concat!(
            "{{\"schema\":{},\"tenant_id\":{},\"account_number\":{},",
            "\"account_principal\":{},\"identity_repository_id\":{},",
            "\"identity_snapshot\":{},\"identity_snapshot_token\":{},",
            "\"total_files\":{},\"total_bytes\":{},\"repositories\":["
        ),
        json_quote_ecma262(&manifest.schema),
        json_quote_ecma262(&manifest.tenant_id.to_string()),
        manifest.account_number,
        json_quote_ecma262(&manifest.account_principal.to_string()),
        json_quote_ecma262(&manifest.identity_repository_id.to_string()),
        json_quote_ecma262(&manifest.identity_snapshot),
        json_quote_ecma262(&manifest.identity_snapshot_token),
        manifest.total_files,
        manifest.total_bytes,
    );
    for (repo_idx, repo) in manifest.repositories.iter().enumerate() {
        if repo_idx != 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            concat!(
                "{{\"repository_id\":{},\"repository_incarnation\":{},",
                "\"object_format\":{},\"route\":{},\"parts\":{{"
            ),
            json_quote_ecma262(&repo.repository_id.to_string()),
            json_quote_ecma262(&repo.repository_incarnation.to_string()),
            json_quote_ecma262(repo.object_format.as_str()),
            json_quote_ecma262(&repo.route),
        );
        let ordered_parts = [
            ("git", &repo.git),
            ("issues", &repo.issues),
            ("pulls", &repo.pulls),
            ("discussions", &repo.discussions),
            ("releases_attachments", &repo.releases_attachments),
        ];
        for (p_idx, (key, part)) in ordered_parts.iter().enumerate() {
            if p_idx != 0 {
                out.push(',');
            }
            let _ = write!(out, "{}:", json_quote_ecma262(key));
            render_part_json(&mut out, part);
        }
        out.push_str("}}");
    }
    out.push_str("]}\n");
    out
}

fn render_part_json(out: &mut String, part: &ExportPartManifest) {
    let root_file = part
        .root_file
        .as_deref()
        .map_or_else(|| "null".to_owned(), json_quote_ecma262);
    let root_sha = part
        .root_sha256
        .map_or_else(|| "null".to_owned(), |d| json_quote_ecma262(&hex_32(&d)));
    let _ = write!(
        out,
        concat!(
            "{{\"part\":{},\"schema\":{},\"snapshot\":{},\"snapshot_token\":{},",
            "\"records\":{},\"bytes_out\":{},\"root_file\":{},\"root_sha256\":{},\"files\":["
        ),
        json_quote_ecma262(part.part.as_str()),
        json_quote_ecma262(&part.schema),
        json_quote_ecma262(&part.snapshot),
        json_quote_ecma262(&part.snapshot_token),
        part.records,
        part.bytes_out,
        root_file,
        root_sha,
    );
    for (idx, file) in part.files.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"path\":{},\"byte_length\":{},\"sha256\":{}}}",
            json_quote_ecma262(&file.path),
            file.byte_length,
            json_quote_ecma262(&hex_32(&file.sha256)),
        );
    }
    out.push_str("]}");
}

/// Strictly parse and validate a `frankengit.account-export-manifest.v1` JSON document.
pub fn parse_account_manifest_json(
    bytes: &[u8],
) -> Result<AccountExportManifest, AccountExportVerifyRefusal> {
    if bytes.len() > MAX_ACCOUNT_MANIFEST_BYTES {
        return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
            "manifest exceeds {MAX_ACCOUNT_MANIFEST_BYTES} byte limit"
        )));
    }
    let root = parse_json(bytes).map_err(AccountExportVerifyRefusal::InvalidManifest)?;
    let obj = root
        .as_object()
        .ok_or_else(|| AccountExportVerifyRefusal::InvalidManifest("root must be object".into()))?;
    let schema = req_str(obj, "schema")?;
    if schema != ACCOUNT_EXPORT_MANIFEST_SCHEMA {
        return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
            "unsupported manifest schema {schema:?}"
        )));
    }
    let tenant_id = TenantId::from_hex(req_str(obj, "tenant_id")?)
        .map_err(|_| AccountExportVerifyRefusal::InvalidManifest("invalid tenant_id".into()))?;
    let account_number = req_u64(obj, "account_number")?;
    if account_number == 0 {
        return Err(AccountExportVerifyRefusal::InvalidManifest(
            "account_number must be >= 1".into(),
        ));
    }
    let account_principal =
        PrincipalId::from_hex(req_str(obj, "account_principal")?).map_err(|_| {
            AccountExportVerifyRefusal::InvalidManifest("invalid account_principal".into())
        })?;
    let identity_repository_id = RepositoryId::from_hex(req_str(obj, "identity_repository_id")?)
        .map_err(|_| {
            AccountExportVerifyRefusal::InvalidManifest("invalid identity_repository_id".into())
        })?;
    let identity_snapshot = req_str(obj, "identity_snapshot")?.to_owned();
    let identity_snapshot_token = req_str(obj, "identity_snapshot_token")?.to_owned();
    let total_files = req_u64(obj, "total_files")?;
    let total_bytes = req_u64(obj, "total_bytes")?;
    let repos_arr = obj
        .get("repositories")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("missing repositories array".into())
        })?;

    let mut repositories = Vec::with_capacity(repos_arr.len());
    let mut seen_repos = BTreeSet::new();
    let mut counted_files: u64 = 0;
    let mut counted_bytes: u64 = 0;
    for entry in repos_arr {
        let r_obj = entry.as_object().ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("repository entry must be object".into())
        })?;
        let repository_id =
            RepositoryId::from_hex(req_str(r_obj, "repository_id")?).map_err(|_| {
                AccountExportVerifyRefusal::InvalidManifest("invalid repository_id".into())
            })?;
        if !seen_repos.insert(repository_id) {
            return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                "duplicate repository_id {repository_id} in manifest"
            )));
        }
        let repository_incarnation = RepositoryIncarnationId::from_hex(req_str(
            r_obj,
            "repository_incarnation",
        )?)
        .map_err(|_| {
            AccountExportVerifyRefusal::InvalidManifest("invalid repository_incarnation".into())
        })?;
        let object_format = match req_str(r_obj, "object_format")? {
            "sha1" => GitHashAlgorithm::Sha1,
            "sha256" => GitHashAlgorithm::Sha256,
            other => {
                return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                    "invalid object_format {other:?}"
                )));
            }
        };
        let route = req_str(r_obj, "route")?.to_owned();
        let parts_obj = r_obj
            .get("parts")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| {
                AccountExportVerifyRefusal::InvalidManifest("repository missing parts".into())
            })?;
        let git = parse_part(parts_obj, "git", ExportPartKind::Git)?;
        let issues = parse_part(parts_obj, "issues", ExportPartKind::Issues)?;
        let pulls = parse_part(parts_obj, "pulls", ExportPartKind::Pulls)?;
        let discussions = parse_part(parts_obj, "discussions", ExportPartKind::Discussions)?;
        let releases_attachments = parse_part(
            parts_obj,
            "releases_attachments",
            ExportPartKind::ReleasesAttachments,
        )?;
        for part in [&git, &issues, &pulls, &discussions, &releases_attachments] {
            counted_files = counted_files.saturating_add(part.files.len() as u64);
            counted_bytes = counted_bytes.saturating_add(part.bytes_out);
        }
        repositories.push(ExportRepositoryManifest {
            repository_id,
            repository_incarnation,
            object_format,
            route,
            git,
            issues,
            pulls,
            discussions,
            releases_attachments,
        });
    }
    if counted_files != total_files || counted_bytes != total_bytes {
        return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
            "manifest totals mismatch: declared ({total_files} files, {total_bytes} bytes) vs summed ({counted_files} files, {counted_bytes} bytes)"
        )));
    }
    Ok(AccountExportManifest {
        schema: schema.to_owned(),
        tenant_id,
        account_number,
        account_principal,
        identity_repository_id,
        identity_snapshot,
        identity_snapshot_token,
        total_files,
        total_bytes,
        repositories,
    })
}

fn parse_part(
    parts_obj: &BTreeMap<String, JsonValue>,
    key: &str,
    expected_kind: ExportPartKind,
) -> Result<ExportPartManifest, AccountExportVerifyRefusal> {
    let val = parts_obj.get(key).ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest(format!("missing part {key:?}"))
    })?;
    let obj = val.as_object().ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest(format!("part {key:?} must be object"))
    })?;
    let part_name = req_str(obj, "part")?;
    if part_name != expected_kind.as_str() {
        return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
            "part mismatch for {key:?}: got {part_name:?}"
        )));
    }
    let schema = req_str(obj, "schema")?.to_owned();
    let snapshot = req_str(obj, "snapshot")?.to_owned();
    let snapshot_token = req_str(obj, "snapshot_token")?.to_owned();
    let records = req_u64(obj, "records")?;
    let bytes_out = req_u64(obj, "bytes_out")?;
    let root_file = match obj.get("root_file") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::Str(s)) => {
            validate_manifest_rel_path(s).map_err(AccountExportVerifyRefusal::InvalidManifest)?;
            Some(s.clone())
        }
        _ => {
            return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                "invalid root_file in part {key:?}"
            )));
        }
    };
    let root_sha256 = match obj.get("root_sha256") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::Str(s)) => {
            Some(parse_hex_32(s).map_err(AccountExportVerifyRefusal::InvalidManifest)?)
        }
        _ => {
            return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                "invalid root_sha256 in part {key:?}"
            )));
        }
    };
    if root_file.is_some() != root_sha256.is_some() {
        return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
            "root_file and root_sha256 must both be present or both null in part {key:?}"
        )));
    }
    let files_arr = obj
        .get("files")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest(format!("missing files array in {key:?}"))
        })?;
    let mut files = Vec::with_capacity(files_arr.len());
    let mut sum_bytes: u64 = 0;
    let mut seen_paths = BTreeSet::new();
    for item in files_arr {
        let f_obj = item.as_object().ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("file entry must be object".into())
        })?;
        let path = req_str(f_obj, "path")?.to_owned();
        validate_manifest_rel_path(&path).map_err(AccountExportVerifyRefusal::InvalidManifest)?;
        if !seen_paths.insert(path.clone()) {
            return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                "duplicate file path {path:?} in part {key:?}"
            )));
        }
        let byte_length = req_u64(f_obj, "byte_length")?;
        let sha256 = parse_hex_32(req_str(f_obj, "sha256")?)
            .map_err(AccountExportVerifyRefusal::InvalidManifest)?;
        sum_bytes = sum_bytes.saturating_add(byte_length);
        files.push(ExportedFileEntry {
            path,
            byte_length,
            sha256,
        });
    }
    if sum_bytes != bytes_out {
        return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
            "part {key:?} bytes_out {bytes_out} != sum of file lengths {sum_bytes}"
        )));
    }
    if let (Some(rf), Some(rs)) = (&root_file, root_sha256) {
        let matched = files.iter().find(|f| f.path == *rf);
        match matched {
            Some(entry) if entry.sha256 == rs => {}
            _ => {
                return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                    "part {key:?} root_file/root_sha256 not bound in files list"
                )));
            }
        }
    }
    Ok(ExportPartManifest {
        part: expected_kind,
        schema,
        snapshot,
        snapshot_token,
        records,
        bytes_out,
        root_file,
        root_sha256,
        files,
    })
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, AccountExportVerifyRefusal> {
    obj.get(key).and_then(JsonValue::as_str).ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest(format!("missing string {key:?}"))
    })
}

fn req_u64(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<u64, AccountExportVerifyRefusal> {
    obj.get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| AccountExportVerifyRefusal::InvalidManifest(format!("missing u64 {key:?}")))
}

/// Offline integrity check of an exported directory against `manifest.json`.
///
/// Verifies:
/// 1. Export root directory custody (`0700`, non-symlink).
/// 2. `manifest.json` exists, is private (`0600`, nlink=1), valid canonical JSON,
///    and matches `expected_manifest_sha256` if supplied.
/// 3. Every single regular file present anywhere under `export_dir` is listed
///    in `manifest.json` (plus `manifest.json` itself) — no missing files, no
///    unexpected extra files, no symlinks!
/// 4. Every listed file's exact byte length and streaming SHA-256 digest matches
///    `manifest.json`.
pub fn verify_manifest_files_offline(
    export_dir: &Path,
    expected_manifest_sha256: Option<[u8; 32]>,
) -> Result<(AccountExportManifest, [u8; 32]), AccountExportVerifyRefusal> {
    let dir_meta = fs::symlink_metadata(export_dir).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            AccountExportVerifyRefusal::MissingFile(export_dir.display().to_string())
        } else {
            AccountExportVerifyRefusal::Io {
                operation: "stat_export_dir",
                detail: err.to_string(),
            }
        }
    })?;
    if !dir_meta.file_type().is_dir() || dir_meta.file_type().is_symlink() {
        return Err(AccountExportVerifyRefusal::UnsafeCustody(format!(
            "export root {} must be a non-symlink directory",
            export_dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if dir_meta.mode() & 0o077 != 0 {
            return Err(AccountExportVerifyRefusal::UnsafeCustody(format!(
                "export root {} has unsafe permissions {:o}",
                export_dir.display(),
                dir_meta.mode() & 0o777
            )));
        }
    }

    let manifest_path = export_dir.join("manifest.json");
    let (manifest_sha, manifest_len) = hash_existing_regular_file(&manifest_path, true)?;
    if manifest_len > MAX_ACCOUNT_MANIFEST_BYTES as u64 {
        return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
            "manifest.json exceeds {MAX_ACCOUNT_MANIFEST_BYTES} byte limit"
        )));
    }
    if let Some(expected) = expected_manifest_sha256
        && manifest_sha != expected
    {
        return Err(AccountExportVerifyRefusal::ManifestPinMismatch {
            expected,
            observed: manifest_sha,
        });
    }
    let manifest_bytes =
        fs::read(&manifest_path).map_err(|err| AccountExportVerifyRefusal::Io {
            operation: "read_manifest",
            detail: err.to_string(),
        })?;
    let manifest = parse_account_manifest_json(&manifest_bytes)?;
    let canonical = render_account_manifest_json(&manifest);
    if canonical.as_bytes() != manifest_bytes.as_slice() {
        return Err(AccountExportVerifyRefusal::InvalidManifest(
            "manifest.json is not canonical JSON".to_owned(),
        ));
    }

    let mut expected_files: BTreeMap<String, ExportedFileEntry> = BTreeMap::new();
    for repo in &manifest.repositories {
        for part in [
            &repo.git,
            &repo.issues,
            &repo.pulls,
            &repo.discussions,
            &repo.releases_attachments,
        ] {
            for entry in &part.files {
                if expected_files
                    .insert(entry.path.clone(), entry.clone())
                    .is_some()
                {
                    return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                        "duplicate file path {} across manifest parts",
                        entry.path
                    )));
                }
            }
        }
    }

    let mut observed_files = BTreeSet::new();
    collect_files_recursive(export_dir, export_dir, &mut observed_files)?;
    if !observed_files.remove("manifest.json") {
        return Err(AccountExportVerifyRefusal::MissingFile(
            "manifest.json".to_owned(),
        ));
    }

    for observed in &observed_files {
        if !expected_files.contains_key(observed) {
            return Err(AccountExportVerifyRefusal::UnexpectedFile(observed.clone()));
        }
    }

    for (rel, expected) in &expected_files {
        if !observed_files.contains(rel) {
            return Err(AccountExportVerifyRefusal::MissingFile(rel.clone()));
        }
        let full = export_dir.join(rel);
        let (actual_sha, actual_len) = hash_existing_regular_file(&full, true)?;
        if actual_len != expected.byte_length {
            return Err(AccountExportVerifyRefusal::FileLengthMismatch {
                path: rel.clone(),
                expected: expected.byte_length,
                observed: actual_len,
            });
        }
        if actual_sha != expected.sha256 {
            return Err(AccountExportVerifyRefusal::FileDigestMismatch {
                path: rel.clone(),
                expected: expected.sha256,
                observed: actual_sha,
            });
        }
    }

    Ok((manifest, manifest_sha))
}

fn collect_files_recursive(
    root: &Path,
    dir: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), AccountExportVerifyRefusal> {
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| AccountExportVerifyRefusal::Io {
        operation: "read_export_dir",
        detail: err.to_string(),
    })? {
        let entry = entry.map_err(|err| AccountExportVerifyRefusal::Io {
            operation: "read_export_dir_entry",
            detail: err.to_string(),
        })?;
        entries.push(entry.path());
    }
    entries.sort();
    for path in entries {
        let meta = fs::symlink_metadata(&path).map_err(|err| AccountExportVerifyRefusal::Io {
            operation: "stat_export_entry",
            detail: err.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            return Err(AccountExportVerifyRefusal::UnsafeCustody(format!(
                "symlink forbidden inside export tree: {}",
                path.display()
            )));
        }
        if meta.file_type().is_dir() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.mode() & 0o077 != 0 {
                    return Err(AccountExportVerifyRefusal::UnsafeCustody(format!(
                        "directory {} has unsafe permissions {:o}",
                        path.display(),
                        meta.mode() & 0o777
                    )));
                }
            }
            collect_files_recursive(root, &path, out)?;
        } else if meta.file_type().is_file() {
            let rel = path.strip_prefix(root).map_err(|_| {
                AccountExportVerifyRefusal::UnsafeCustody("entry escaped export root".to_owned())
            })?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| {
                    AccountExportVerifyRefusal::UnsafeCustody("non-UTF-8 path in export".to_owned())
                })?
                .replace('\\', "/");
            out.insert(rel_str);
        } else {
            return Err(AccountExportVerifyRefusal::UnsafeCustody(format!(
                "non-regular file entry inside export tree: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod durability_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn account_export_sync_dir_refuses_injected_failure_and_succeeds_on_retry() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fg-acct-export-dirsync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            let err = sync_dir(&dir)
                .expect_err("injected folder sync failure must refuse account export dir sync");
            assert!(matches!(err, AccountExportRefusal::Io { .. }));
        }
        sync_dir(&dir).expect("permitted twin must succeed");
        let _ = fs::remove_dir_all(&dir);
    }
}
