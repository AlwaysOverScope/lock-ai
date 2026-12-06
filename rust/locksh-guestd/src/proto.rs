//! Length-prefixed JSON wire protocol, zero-dependency Base64 codec, and minimal JSON parser/serializer.
//!
//! Framing format:
//! - 4-byte big-endian unsigned integer (`u32`) payload length
//! - UTF-8 JSON payload (1..=`MAX_FRAME_LEN` bytes, capped at 4 MiB)

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};

/// Maximum permitted wire frame payload size: 4 MiB.
pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

pub const DEFAULT_COLS: u16 = 120;
pub const DEFAULT_ROWS: u16 = 36;

/// Protocol parsing/validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoError(pub String);

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProtoError {}

impl From<ProtoError> for io::Error {
    fn from(err: ProtoError) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, err.0)
    }
}

// ---------------------------------------------------------------------------
// Wire framing (4-byte big-endian length + payload)
// ---------------------------------------------------------------------------

/// Writes a single length-prefixed frame, rejecting empty or oversized (`> 4 MiB`) payloads.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot write empty protocol frame",
        ));
    }
    if payload.len() > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "frame size {} exceeds maximum allowed {} bytes",
                payload.len(),
                MAX_FRAME_LEN
            ),
        ));
    }
    let header = (payload.len() as u32).to_be_bytes();
    writer.write_all(&header)?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Reads a single length-prefixed frame, rejecting zero-length or oversized (`> 4 MiB`) payloads.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "received empty protocol frame (length 0)",
        ));
    }
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "frame size {} exceeds maximum allowed {} bytes",
                len, MAX_FRAME_LEN
            ),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// Reads the next frame or returns `Ok(None)` if the stream closed cleanly at a frame boundary.
pub fn try_read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        match reader.read(&mut header[read..]) {
            Ok(0) => {
                if read == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated frame length header",
                ));
            }
            Ok(n) => read += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "received empty protocol frame (length 0)",
        ));
    }
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "frame size {} exceeds maximum allowed {} bytes",
                len, MAX_FRAME_LEN
            ),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(Some(buf))
}

// ---------------------------------------------------------------------------
// Zero-dependency RFC 4648 Base64 codec
// ---------------------------------------------------------------------------

const B64_ENCODE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes raw bytes into standard RFC 4648 Base64 with `=` padding.
pub fn base64_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(B64_ENCODE[((n >> 18) & 0x3F) as usize]);
        out.push(B64_ENCODE[((n >> 12) & 0x3F) as usize]);
        out.push(B64_ENCODE[((n >> 6) & 0x3F) as usize]);
        out.push(B64_ENCODE[(n & 0x3F) as usize]);
    }
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(B64_ENCODE[((n >> 18) & 0x3F) as usize]);
            out.push(B64_ENCODE[((n >> 12) & 0x3F) as usize]);
            out.push(b'=');
            out.push(b'=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(B64_ENCODE[((n >> 18) & 0x3F) as usize]);
            out.push(B64_ENCODE[((n >> 12) & 0x3F) as usize]);
            out.push(B64_ENCODE[((n >> 6) & 0x3F) as usize]);
            out.push(b'=');
        }
        _ => {}
    }
    // SAFETY: `out` only contains ASCII bytes from `B64_ENCODE` and `b'='`.
    unsafe { String::from_utf8_unchecked(out) }
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes standard RFC 4648 Base64 into raw bytes.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, ProtoError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(ProtoError(format!(
            "invalid base64 length {}: must be a multiple of 4",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = b64_val(chunk[0])
            .ok_or_else(|| ProtoError(format!("invalid base64 character {:?}", chunk[0] as char)))?;
        let b = b64_val(chunk[1])
            .ok_or_else(|| ProtoError(format!("invalid base64 character {:?}", chunk[1] as char)))?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(ProtoError("invalid base64 padding".to_string()));
            }
            let n = ((a as u32) << 18) | ((b as u32) << 12);
            out.push((n >> 16) as u8);
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(ProtoError("invalid base64 padding".to_string()));
            }
            let c = b64_val(chunk[2]).ok_or_else(|| {
                ProtoError(format!("invalid base64 character {:?}", chunk[2] as char))
            })?;
            let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6);
            out.push((n >> 16) as u8);
            out.push(((n >> 8) & 0xFF) as u8);
        } else {
            let c = b64_val(chunk[2]).ok_or_else(|| {
                ProtoError(format!("invalid base64 character {:?}", chunk[2] as char))
            })?;
            let d = b64_val(chunk[3]).ok_or_else(|| {
                ProtoError(format!("invalid base64 character {:?}", chunk[3] as char))
            })?;
            let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
            out.push((n >> 16) as u8);
            out.push(((n >> 8) & 0xFF) as u8);
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Zero-dependency JSON serializer & recursive-descent parser
// ---------------------------------------------------------------------------

const MAX_JSON_DEPTH: usize = 64;

/// Appends a JSON-escaped string (including surrounding quotes) to `out`.
pub fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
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
}

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_root(mut self) -> Result<JsonValue, ProtoError> {
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(ProtoError(format!(
                "trailing characters at byte offset {}",
                self.pos
            )));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<JsonValue, ProtoError> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| ProtoError("unexpected end of JSON input".to_string()))?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(ProtoError(format!(
                "unexpected JSON token '{}' at offset {}",
                other as char, self.pos
            ))),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: JsonValue) -> Result<JsonValue, ProtoError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(ProtoError(format!(
                "invalid JSON literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, ProtoError> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(ProtoError("JSON nesting depth exceeded".to_string()));
        }
        self.depth += 1;
        self.pos += 1; // consume '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(ProtoError(format!(
                    "expected object string key at offset {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(ProtoError(format!(
                    "expected ':' after key '{}' at offset {}",
                    key, self.pos
                )));
            }
            let value = self.parse_value()?;
            map.insert(key, value);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => {
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(ProtoError(format!(
                        "expected ',' or '}}' in object at offset {}",
                        self.pos
                    )))
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, ProtoError> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(ProtoError("JSON nesting depth exceeded".to_string()));
        }
        self.depth += 1;
        self.pos += 1; // consume '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => {
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(ProtoError(format!(
                        "expected ',' or ']' in array at offset {}",
                        self.pos
                    )))
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, ProtoError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(ProtoError("truncated \\uXXXX escape in JSON string".to_string()));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| ProtoError("invalid UTF-8 in \\uXXXX escape".to_string()))?;
        self.pos += 4;
        u16::from_str_radix(hex, 16)
            .map_err(|_| ProtoError(format!("invalid hex escape \\u{}", hex)))
    }

    fn parse_string(&mut self) -> Result<String, ProtoError> {
        self.pos += 1; // consume '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .next_byte()
                    .ok_or_else(|| ProtoError("unterminated escape in JSON string".to_string()))?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate: must be followed by \uXXXX low surrogate.
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err(ProtoError(
                                    "unpaired UTF-16 high surrogate in JSON string".to_string(),
                                ));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(ProtoError(
                                    "invalid UTF-16 low surrogate in JSON string".to_string(),
                                ));
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| ProtoError("invalid unicode scalar".to_string()))?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(ProtoError(
                                "unexpected UTF-16 low surrogate in JSON string".to_string(),
                            ));
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| ProtoError("invalid unicode scalar".to_string()))?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(ProtoError(format!(
                            "invalid JSON escape sequence '\\{}'",
                            other as char
                        )))
                    }
                }
            } else if b < 0x20 {
                return Err(ProtoError(format!(
                    "unescaped control byte 0x{:02x} in JSON string",
                    b
                )));
            } else {
                // Copy contiguous unescaped span in O(N) time and validate UTF-8 once per span.
                // Multi-byte UTF-8 bytes are all >= 0x80, so scanning until ASCII '"' / '\\' / <0x20
                // always lands on a UTF-8 codepoint boundary.
                let span_start = self.pos;
                while self.pos < self.bytes.len() {
                    let cur = self.bytes[self.pos];
                    if cur == b'"' || cur == b'\\' || cur < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let span = std::str::from_utf8(&self.bytes[span_start..self.pos])
                    .map_err(|_| ProtoError("invalid UTF-8 in JSON string".to_string()))?;
                out.push_str(span);
            }
        }
        Err(ProtoError("unterminated JSON string".to_string()))
    }

    fn parse_number(&mut self) -> Result<JsonValue, ProtoError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(ProtoError(format!(
                    "invalid JSON number at offset {}",
                    start
                )))
            }
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ProtoError(format!(
                    "invalid fractional JSON number at offset {}",
                    start
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ProtoError(format!(
                    "invalid exponent in JSON number at offset {}",
                    start
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| ProtoError("invalid UTF-8 in number".to_string()))?;
        if is_float {
            let f: f64 = s
                .parse()
                .map_err(|_| ProtoError(format!("invalid float '{}'", s)))?;
            Ok(JsonValue::Float(f))
        } else {
            let i: i64 = s
                .parse()
                .map_err(|_| ProtoError(format!("integer out of range '{}'", s)))?;
            Ok(JsonValue::Int(i))
        }
    }
}

/// Parses a JSON string into a `JsonValue`.
pub fn parse_json(input: &str) -> Result<JsonValue, ProtoError> {
    JsonParser::new(input).parse_root()
}

// ---------------------------------------------------------------------------
// Wire message types
// ---------------------------------------------------------------------------

/// Initial exec request sent by the host upon opening a guest session stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    pub cmd: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub cols: u16,
    pub rows: u16,
    pub use_shim: bool,
    pub use_landlock: bool,
    pub read_only_workspace: bool,
    pub max_fsize_mb: Option<u64>,
    pub max_procs: Option<u64>,
    pub max_cpu_sec: Option<u64>,
}

impl Default for ExecRequest {
    fn default() -> Self {
        Self {
            cmd: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            cols: DEFAULT_COLS,
            rows: DEFAULT_ROWS,
            use_shim: true,
            use_landlock: false,
            read_only_workspace: false,
            max_fsize_mb: None,
            max_procs: None,
            max_cpu_sec: None,
        }
    }
}

impl ExecRequest {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(128);
        out.push_str("{\"cmd\":[");
        for (i, arg) in self.cmd.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_string(&mut out, arg);
        }
        out.push(']');
        if let Some(ref cwd) = self.cwd {
            out.push_str(",\"cwd\":");
            push_json_string(&mut out, cwd);
        }
        out.push_str(",\"env\":{");
        for (i, (k, v)) in self.env.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_string(&mut out, k);
            out.push(':');
            push_json_string(&mut out, v);
        }
        out.push('}');
        use std::fmt::Write as _;
        let _ = write!(
            out,
            ",\"cols\":{},\"rows\":{},\"use_shim\":{},\"use_landlock\":{},\"read_only_workspace\":{}",
            self.cols, self.rows, self.use_shim, self.use_landlock, self.read_only_workspace
        );
        if let Some(mb) = self.max_fsize_mb.filter(|&v| v > 0) {
            let _ = write!(out, ",\"max_fsize_mb\":{}", mb);
        }
        if let Some(procs) = self.max_procs.filter(|&v| v > 0) {
            let _ = write!(out, ",\"max_procs\":{}", procs);
        }
        if let Some(sec) = self.max_cpu_sec.filter(|&v| v > 0) {
            let _ = write!(out, ",\"max_cpu_sec\":{}", sec);
        }
        out.push('}');
        out
    }

    pub fn from_json(input: &str) -> Result<Self, ProtoError> {
        let root = parse_json(input)?;
        let obj = root
            .as_object()
            .ok_or_else(|| ProtoError("ExecRequest must be a JSON object".to_string()))?;

        let cmd_arr = obj
            .get("cmd")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| ProtoError("ExecRequest missing 'cmd' string array".to_string()))?;
        if cmd_arr.is_empty() {
            return Err(ProtoError("ExecRequest 'cmd' array cannot be empty".to_string()));
        }
        let mut cmd = Vec::with_capacity(cmd_arr.len());
        for item in cmd_arr {
            let s = item
                .as_str()
                .ok_or_else(|| ProtoError("ExecRequest 'cmd' elements must be strings".to_string()))?;
            cmd.push(s.to_string());
        }
        if cmd[0].is_empty() {
            return Err(ProtoError(
                "ExecRequest 'cmd[0]' cannot be empty".to_string(),
            ));
        }

        let cwd = match obj.get("cwd") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Str(s)) if s.is_empty() => None,
            Some(JsonValue::Str(s)) => Some(s.clone()),
            _ => return Err(ProtoError("ExecRequest 'cwd' must be a string".to_string())),
        };

        let mut env = BTreeMap::new();
        if let Some(env_val) = obj.get("env") {
            if !matches!(env_val, JsonValue::Null) {
                let env_obj = env_val
                    .as_object()
                    .ok_or_else(|| ProtoError("ExecRequest 'env' must be an object".to_string()))?;
                for (k, v) in env_obj {
                    let vs = v.as_str().ok_or_else(|| {
                        ProtoError(format!("ExecRequest env['{}'] must be a string", k))
                    })?;
                    env.insert(k.clone(), vs.to_string());
                }
            }
        }

        let cols = parse_optional_u16(obj, "cols", DEFAULT_COLS)?;
        let rows = parse_optional_u16(obj, "rows", DEFAULT_ROWS)?;

        let use_shim = match obj.get("use_shim") {
            None => true,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| ProtoError("ExecRequest 'use_shim' must be a bool".to_string()))?,
        };
        let use_landlock = match obj.get("use_landlock") {
            None => false,
            Some(v) => v.as_bool().ok_or_else(|| {
                ProtoError("ExecRequest 'use_landlock' must be a bool".to_string())
            })?,
        };
        let read_only_workspace = match obj.get("read_only_workspace") {
            None | Some(JsonValue::Null) => false,
            Some(v) => v.as_bool().ok_or_else(|| {
                ProtoError("ExecRequest 'read_only_workspace' must be a bool".to_string())
            })?,
        };

        let max_fsize_mb = parse_optional_positive_u64(obj, "max_fsize_mb")?;
        let max_procs = parse_optional_positive_u64(obj, "max_procs")?;
        let max_cpu_sec = parse_optional_positive_u64(obj, "max_cpu_sec")?;

        Ok(Self {
            cmd,
            cwd,
            env,
            cols,
            rows,
            use_shim,
            use_landlock,
            read_only_workspace,
            max_fsize_mb,
            max_procs,
            max_cpu_sec,
        })
    }
}

fn parse_optional_positive_u64(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
) -> Result<Option<u64>, ProtoError> {
    match obj.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_i64()
                .ok_or_else(|| ProtoError(format!("'{}' must be an integer", field)))?;
            if n < 0 {
                return Err(ProtoError(format!("'{}' value {} out of range", field, n)));
            }
            if n == 0 {
                Ok(None)
            } else {
                Ok(Some(n as u64))
            }
        }
    }
}

fn parse_optional_u16(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
    default: u16,
) -> Result<u16, ProtoError> {
    match obj.get(field) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(v) => {
            let n = v
                .as_i64()
                .ok_or_else(|| ProtoError(format!("'{}' must be an integer", field)))?;
            if n < 0 || n > u16::MAX as i64 {
                return Err(ProtoError(format!("'{}' value {} out of range", field, n)));
            }
            if n == 0 {
                Ok(default)
            } else {
                Ok(n as u16)
            }
        }
    }
}

/// Stream frames sent from host -> guest after the initial `ExecRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostFrame {
    Stdin { data: Vec<u8> },
    Resize { cols: u16, rows: u16 },
    Signal { sig: i32 },
}

impl HostFrame {
    pub fn to_json(&self) -> String {
        match self {
            HostFrame::Stdin { data } => {
                let b64 = base64_encode(data);
                format!("{{\"type\":\"stdin\",\"data_b64\":\"{}\"}}", b64)
            }
            HostFrame::Resize { cols, rows } => {
                format!("{{\"type\":\"resize\",\"cols\":{},\"rows\":{}}}", cols, rows)
            }
            HostFrame::Signal { sig } => {
                format!("{{\"type\":\"signal\",\"sig\":{}}}", sig)
            }
        }
    }

    pub fn from_json(input: &str) -> Result<Self, ProtoError> {
        let root = parse_json(input)?;
        let obj = root
            .as_object()
            .ok_or_else(|| ProtoError("HostFrame must be a JSON object".to_string()))?;
        let kind = obj
            .get("type")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| ProtoError("HostFrame missing string 'type'".to_string()))?;
        match kind {
            "stdin" => {
                let b64 = obj
                    .get("data_b64")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| ProtoError("stdin frame missing 'data_b64'".to_string()))?;
                let data = base64_decode(b64)?;
                Ok(HostFrame::Stdin { data })
            }
            "resize" => {
                let cols = obj
                    .get("cols")
                    .and_then(JsonValue::as_i64)
                    .ok_or_else(|| ProtoError("resize frame missing integer 'cols'".to_string()))?;
                let rows = obj
                    .get("rows")
                    .and_then(JsonValue::as_i64)
                    .ok_or_else(|| ProtoError("resize frame missing integer 'rows'".to_string()))?;
                let cols = u16::try_from(cols)
                    .map_err(|_| ProtoError(format!("invalid resize cols: {}", cols)))?;
                let rows = u16::try_from(rows)
                    .map_err(|_| ProtoError(format!("invalid resize rows: {}", rows)))?;
                Ok(HostFrame::Resize { cols, rows })
            }
            "signal" => {
                let sig = obj
                    .get("sig")
                    .and_then(JsonValue::as_i64)
                    .ok_or_else(|| ProtoError("signal frame missing integer 'sig'".to_string()))?;
                let sig = i32::try_from(sig)
                    .map_err(|_| ProtoError(format!("invalid signal number: {}", sig)))?;
                Ok(HostFrame::Signal { sig })
            }
            other => Err(ProtoError(format!("unknown host frame type '{}'", other))),
        }
    }
}

/// Stream frames sent from guest -> host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestFrame {
    Stdout { data: Vec<u8> },
    Exit { code: i32 },
    Error { message: String },
}

impl GuestFrame {
    pub fn to_json(&self) -> String {
        match self {
            GuestFrame::Stdout { data } => {
                let b64 = base64_encode(data);
                format!("{{\"type\":\"stdout\",\"data_b64\":\"{}\"}}", b64)
            }
            GuestFrame::Exit { code } => {
                format!("{{\"type\":\"exit\",\"code\":{}}}", code)
            }
            GuestFrame::Error { message } => {
                let mut out = String::from("{\"type\":\"error\",\"message\":");
                push_json_string(&mut out, message);
                out.push('}');
                out
            }
        }
    }

    pub fn from_json(input: &str) -> Result<Self, ProtoError> {
        let root = parse_json(input)?;
        let obj = root
            .as_object()
            .ok_or_else(|| ProtoError("GuestFrame must be a JSON object".to_string()))?;
        let kind = obj
            .get("type")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| ProtoError("GuestFrame missing string 'type'".to_string()))?;
        match kind {
            "stdout" => {
                let b64 = obj
                    .get("data_b64")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| ProtoError("stdout frame missing 'data_b64'".to_string()))?;
                let data = base64_decode(b64)?;
                Ok(GuestFrame::Stdout { data })
            }
            "exit" => {
                let code = obj
                    .get("code")
                    .and_then(JsonValue::as_i64)
                    .ok_or_else(|| ProtoError("exit frame missing integer 'code'".to_string()))?;
                let code = i32::try_from(code)
                    .map_err(|_| ProtoError(format!("invalid exit code: {}", code)))?;
                Ok(GuestFrame::Exit { code })
            }
            "error" => {
                let message = obj
                    .get("message")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| ProtoError("error frame missing 'message'".to_string()))?;
                Ok(GuestFrame::Error {
                    message: message.to_string(),
                })
            }
            other => Err(ProtoError(format!("unknown guest frame type '{}'", other))),
        }
    }
}

// ---------------------------------------------------------------------------
// Typed frame helpers
// ---------------------------------------------------------------------------

pub fn write_exec_request<W: Write>(writer: &mut W, req: &ExecRequest) -> io::Result<()> {
    write_frame(writer, req.to_json().as_bytes())
}

pub fn read_exec_request<R: Read>(reader: &mut R) -> io::Result<ExecRequest> {
    let raw = read_frame(reader)?;
    let s = std::str::from_utf8(&raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    ExecRequest::from_json(s).map_err(Into::into)
}

pub fn write_host_frame<W: Write>(writer: &mut W, frame: &HostFrame) -> io::Result<()> {
    write_frame(writer, frame.to_json().as_bytes())
}

pub fn try_read_host_frame<R: Read>(reader: &mut R) -> io::Result<Option<HostFrame>> {
    let Some(raw) = try_read_frame(reader)? else {
        return Ok(None);
    };
    let s = std::str::from_utf8(&raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    HostFrame::from_json(s).map(Some).map_err(Into::into)
}

pub fn write_guest_frame<W: Write>(writer: &mut W, frame: &GuestFrame) -> io::Result<()> {
    write_frame(writer, frame.to_json().as_bytes())
}

pub fn try_read_guest_frame<R: Read>(reader: &mut R) -> io::Result<Option<GuestFrame>> {
    let Some(raw) = try_read_frame(reader)? else {
        return Ok(None);
    };
    let s = std::str::from_utf8(&raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    GuestFrame::from_json(s).map(Some).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_base64_roundtrip_vectors() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (plain, expected) in cases {
            assert_eq!(base64_encode(plain), *expected);
            assert_eq!(base64_decode(expected).unwrap(), *plain);
        }

        // Full 0..=255 binary round-trip
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        let encoded = base64_encode(&all_bytes);
        let decoded = base64_decode(&encoded).unwrap();
        assert_eq!(decoded, all_bytes);
    }

    #[test]
    fn test_base64_invalid_rejected() {
        assert!(base64_decode("abc").is_err()); // bad length
        assert!(base64_decode("ab!d").is_err()); // bad char
        assert!(base64_decode("=aaa").is_err()); // bad padding position
        assert!(base64_decode("aa=a").is_err()); // invalid single mid-padding
        assert!(base64_decode("Zg==Zg==").is_err()); // non-final padding
    }

    #[test]
    fn test_json_string_escapes_and_surrogates() {
        let raw = r#"{"msg":"line1\nline2\t\"quoted\"\\slash\/\u0041\uD83D\uDE00"}"#;
        let parsed = parse_json(raw).unwrap();
        let msg = parsed.as_object().unwrap().get("msg").unwrap().as_str().unwrap();
        assert_eq!(msg, "line1\nline2\t\"quoted\"\\slash/A😀");

        let mut encoded = String::new();
        push_json_string(&mut encoded, "a\"b\\c\n\r\t\x01");
        assert_eq!(encoded, r#""a\"b\\c\n\r\t\u0001""#);
    }

    #[test]
    fn test_exec_request_roundtrip_and_defaults() {
        let mut env = BTreeMap::new();
        env.insert("FOO".to_string(), "bar\"baz".to_string());
        env.insert("TERM".to_string(), "xterm-256color".to_string());

        let req = ExecRequest {
            cmd: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
            cwd: Some("/workspace".into()),
            env,
            cols: 100,
            rows: 40,
            use_shim: true,
            use_landlock: true,
            read_only_workspace: true,
            max_fsize_mb: Some(512),
            max_procs: Some(128),
            max_cpu_sec: Some(600),
        };
        let json = req.to_json();
        let decoded = ExecRequest::from_json(&json).unwrap();
        assert_eq!(decoded, req);

        // Minimal request uses defaults
        let minimal = ExecRequest::from_json(r#"{"cmd":["/bin/sh"]}"#).unwrap();
        assert_eq!(minimal.cmd, vec!["/bin/sh"]);
        assert_eq!(minimal.cwd, None);
        assert!(minimal.env.is_empty());
        assert_eq!(minimal.cols, DEFAULT_COLS);
        assert_eq!(minimal.rows, DEFAULT_ROWS);
        assert!(minimal.use_shim);
        assert!(!minimal.use_landlock);
        assert!(!minimal.read_only_workspace);
        assert_eq!(minimal.max_fsize_mb, None);
        assert_eq!(minimal.max_procs, None);
        assert_eq!(minimal.max_cpu_sec, None);

        // Empty cmd rejected
        assert!(ExecRequest::from_json(r#"{"cmd":[]}"#).is_err());
    }

    #[test]
    fn test_host_and_guest_frames_roundtrip() {
        let host_frames = vec![
            HostFrame::Stdin {
                data: b"echo GUESTD_OK\n".to_vec(),
            },
            HostFrame::Resize {
                cols: 132,
                rows: 43,
            },
            HostFrame::Signal { sig: 15 },
        ];
        for f in host_frames {
            let s = f.to_json();
            assert_eq!(HostFrame::from_json(&s).unwrap(), f);
        }

        let guest_frames = vec![
            GuestFrame::Stdout {
                data: vec![0x1b, b'[', b'3', b'2', b'm', b'o', b'k'],
            },
            GuestFrame::Exit { code: 7 },
            GuestFrame::Error {
                message: "spawn failed: \"ENOENT\"".to_string(),
            },
        ];
        for f in guest_frames {
            let s = f.to_json();
            assert_eq!(GuestFrame::from_json(&s).unwrap(), f);
        }
    }

    #[test]
    fn test_framing_roundtrip_and_oversized_rejection() {
        let mut wire = Vec::new();
        write_frame(&mut wire, b"{\"type\":\"exit\",\"code\":0}").unwrap();
        let len_prefix = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
        assert_eq!(len_prefix, wire.len() - 4);

        let mut cursor = Cursor::new(wire);
        let payload = read_frame(&mut cursor).unwrap();
        assert_eq!(payload, b"{\"type\":\"exit\",\"code\":0}");
        assert_eq!(try_read_frame(&mut cursor).unwrap(), None);

        // Oversized read (> 4 MiB) rejected immediately without allocating > 4 MiB
        let too_big = ((MAX_FRAME_LEN + 1) as u32).to_be_bytes();
        let mut bad_reader = Cursor::new(too_big);
        let err = read_frame(&mut bad_reader).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds maximum"));

        let mut bad_reader2 = Cursor::new(too_big);
        let err2 = try_read_frame(&mut bad_reader2).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);

        // Zero-length frame rejected
        let zero = 0u32.to_be_bytes();
        let mut zero_reader = Cursor::new(zero);
        assert_eq!(
            read_frame(&mut zero_reader).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Oversized write (> 4 MiB) rejected
        let huge = vec![b'a'; MAX_FRAME_LEN + 1];
        let mut sink = Vec::new();
        let werr = write_frame(&mut sink, &huge).unwrap_err();
        assert_eq!(werr.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_parse_large_json_string_linear_time() {
        // 512 KiB string containing ASCII, multi-byte UTF-8, and escapes must parse quickly in O(N).
        let chunk = "hello-world-αβγ-🚀-\\n-";
        let repeated = chunk.repeat(20_000);
        let json = format!("\"{}\"", repeated);
        let start = std::time::Instant::now();
        let parsed = parse_json(&json).expect("large JSON string must parse");
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "large JSON string parse took too long ({:?}), possible O(N^2) regression",
            elapsed
        );
        let s = parsed.as_str().expect("expected string value");
        assert!(s.starts_with("hello-world-αβγ-🚀-\n-"));
        assert_eq!(s.matches("🚀").count(), 20_000);
    }
}
