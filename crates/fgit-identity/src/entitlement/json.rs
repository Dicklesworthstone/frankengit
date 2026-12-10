//! Bounded pure-Rust JSON, canonical RFC 4648 Base64, and lowercase hex
//! helpers for `frankengit-entitlement-v1` envelopes.
//!
//! No external JSON or Base64 crate is added; every parser enforces strict
//! structural bounds, rejects duplicate object keys, and rejects trailing data.

use std::collections::BTreeMap;

const MAX_JSON_DEPTH: usize = 8;
const MAX_OBJECT_ENTRIES: usize = 32;
const MAX_ARRAY_ITEMS: usize = 8;

/// A bounded JSON value parsed from an entitlement envelope or payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum JsonValue {
    Object(BTreeMap<String, Self>),
    Array(Vec<Self>),
    String(String),
    Unsigned(u64),
    Bool(bool),
    Null,
}

impl JsonValue {
    pub(super) fn into_object(self) -> Result<BTreeMap<String, Self>, &'static str> {
        match self {
            Self::Object(map) => Ok(map),
            _ => Err("expected JSON object"),
        }
    }

    pub(super) fn into_array(self) -> Result<Vec<Self>, &'static str> {
        match self {
            Self::Array(items) => Ok(items),
            _ => Err("expected JSON array"),
        }
    }

    pub(super) fn into_string(self) -> Result<String, &'static str> {
        match self {
            Self::String(text) => Ok(text),
            _ => Err("expected JSON string"),
        }
    }

    pub(super) fn into_u64(self) -> Result<u64, &'static str> {
        match self {
            Self::Unsigned(value) => Ok(value),
            _ => Err("expected unsigned JSON integer"),
        }
    }
}

/// Parses one complete UTF-8 JSON value within `max_bytes`, rejecting duplicate
/// object keys, unescaped control characters, non-canonical numbers, and
/// trailing non-whitespace bytes.
pub(super) fn parse_strict_json(bytes: &[u8], max_bytes: usize) -> Result<JsonValue, &'static str> {
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err("JSON input empty or exceeds byte limit");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "JSON input is not valid UTF-8")?;
    let mut parser = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing bytes after JSON document");
    }
    Ok(value)
}

/// Removes `key` from `map` or fails if absent.
pub(super) fn take_required(
    map: &mut BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<JsonValue, &'static str> {
    map.remove(key).ok_or("missing required JSON field")
}

/// Refuses any unconsumed keys so unknown fields fail closed.
pub(super) fn reject_unknown_keys(map: &BTreeMap<String, JsonValue>) -> Result<(), &'static str> {
    if map.is_empty() {
        Ok(())
    } else {
        Err("unexpected JSON field")
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        while let Some(&byte) = self.bytes.get(self.pos) {
            if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting exceeds limit");
        }
        self.skip_ws();
        match self.peek().ok_or("unexpected end of JSON")? {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b'0'..=b'9' => self.parse_unsigned().map(JsonValue::Unsigned),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            _ => Err("unexpected JSON token"),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, &'static str> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err("invalid JSON literal")
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, &'static str> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            if map.len() >= MAX_OBJECT_ENTRIES {
                return Err("JSON object exceeds entry limit");
            }
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected string key in JSON object");
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after JSON object key");
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key, value).is_some() {
                return Err("duplicate JSON object key");
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err("expected ',' or '}' in JSON object"),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, &'static str> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            if items.len() >= MAX_ARRAY_ITEMS {
                return Err("JSON array exceeds item limit");
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array"),
            }
        }
    }

    fn parse_unsigned(&mut self) -> Result<u64, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("leading zeros are not valid JSON integers");
            }
        } else {
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("fractional or exponent numbers are not accepted");
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in integer")?;
        slice.parse::<u64>().map_err(|_| "integer out of range")
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let byte = self.bytes[self.pos];
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or("unterminated JSON escape")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("unpaired UTF-16 high surrogate");
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid UTF-16 low surrogate");
                                }
                                let scalar = 0x1_0000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(scalar).ok_or("invalid Unicode scalar")?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("unpaired UTF-16 low surrogate");
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or("invalid Unicode scalar")?;
                                out.push(ch);
                            }
                        }
                        _ => return Err("unknown JSON escape sequence"),
                    }
                }
                0x00..=0x1F => return Err("unescaped control character in JSON string"),
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 in JSON string")?;
                    let ch = rest.chars().next().ok_or("unexpected end of JSON string")?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string")
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("short \\u escape")?;
        self.pos += 4;
        let mut value = 0_u16;
        for &byte in slice {
            let nibble = match byte {
                b'0'..=b'9' => u16::from(byte - b'0'),
                b'a'..=b'f' => u16::from(byte - b'a' + 10),
                b'A'..=b'F' => u16::from(byte - b'A' + 10),
                _ => return Err("invalid hex digit in \\u escape"),
            };
            value = (value << 4) | nibble;
        }
        Ok(value)
    }
}

/// Encodes one UTF-8 string as a quoted RFC 8259 JSON string literal.
#[must_use]
pub fn json_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Decodes strict canonical RFC 4648 standard Base64 (with `=` padding and zero
/// unused trailing pad bits) within `max_decoded_bytes`.
pub(super) fn decode_base64_strict(
    input: &str,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let raw = input.as_bytes();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if !raw.len().is_multiple_of(4) {
        return Err("Base64 input length must be a multiple of 4");
    }
    let padding = if raw.ends_with(b"==") {
        2
    } else {
        usize::from(raw.ends_with(b"="))
    };
    let decoded_len = (raw.len() / 4) * 3 - padding;
    if decoded_len > max_decoded_bytes {
        return Err("Base64 decoded length exceeds limit");
    }
    let mut out = Vec::new();
    out.try_reserve_exact(decoded_len)
        .map_err(|_| "Base64 allocation refused")?;
    let chunks = raw.as_chunks::<4>().0;
    for (index, chunk) in chunks.iter().enumerate() {
        let last = index + 1 == chunks.len();
        let a = decode_b64_digit(chunk[0])?;
        let b = decode_b64_digit(chunk[1])?;
        if chunk[2] == b'=' {
            if !last || chunk[3] != b'=' {
                return Err("misplaced Base64 padding");
            }
            if b & 0x0f != 0 {
                return Err("non-canonical Base64 padding bits");
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !last {
                return Err("misplaced Base64 padding");
            }
            let c = decode_b64_digit(chunk[2])?;
            if c & 0x03 != 0 {
                return Err("non-canonical Base64 padding bits");
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = decode_b64_digit(chunk[2])?;
            let d = decode_b64_digit(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

const fn decode_b64_digit(byte: u8) -> Result<u8, &'static str> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err("invalid Base64 character"),
    }
}

/// Encodes bytes as canonical RFC 4648 standard Base64 with `=` padding.
#[cfg(any(test, feature = "test-root"))]
pub(super) fn encode_base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, rem) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
        out.push(char::from(TABLE[(n & 0x3f) as usize]));
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            out.push_str("==");
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Decodes a fixed-width lowercase hexadecimal byte array.
pub(super) fn decode_lower_hex_fixed<const N: usize>(text: &str) -> Result<[u8; N], &'static str> {
    if text.len() != N * 2 {
        return Err("hex string has unexpected length");
    }
    let mut out = [0_u8; N];
    let pairs = text.as_bytes().as_chunks::<2>().0;
    for (slot, pair) in out.iter_mut().zip(pairs.iter()) {
        let hi = decode_lower_hex_nibble(pair[0])?;
        let lo = decode_lower_hex_nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_lower_hex_nibble(byte: u8) -> Result<u8, &'static str> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err("expected lowercase hexadecimal digit"),
    }
}

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}
