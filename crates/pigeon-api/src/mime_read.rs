//! Minimal read-side MIME extraction over stored message documents.
//!
//! Every stored body is a complete RFC822 document: the inbound SMTP path
//! seals the received bytes with our trace header on top, and the API send
//! path seals [`crate::mime::build`] output. Clients should read a message,
//! not the wire, so this module walks the document and extracts the first
//! `text/plain` and the first `text/html` part, decoding the
//! Content-Transfer-Encoding (base64, quoted-printable) and honoring a
//! charset when it is trivially decodable (UTF-8, ISO-8859-1).
//!
//! Deliberately minimal, like the SMTP-side parser: no `mail-parser`
//! dependency, no re-encoding. [`extract_parts`] shapes the body a reader sees;
//! [`extract_attachments`] decodes the parts a reader can download, numbered in
//! the order the sender wrote them. Those parts are stored for received mail —
//! at ingest for every new copy, and by [`crate::attachments`] for messages that
//! arrived before extraction existed — under the size policy that module owns.
//! Nothing is lost either way, because the stored document stays sealed
//! verbatim.

/// First `text/plain` and first `text/html` part of an RFC822 document.
///
/// Returns `(None, None)` when the document holds no readable text part
/// (PGP/MIME armor, binary bodies): [`split_parts`] decides whether the
/// document is a single-part attachment-only MIME message (empty body) or
/// keeps the verbatim fallback.
pub fn extract_parts(document: &[u8]) -> (Option<String>, Option<String>) {
    let mut found = Found::default();
    walk(split_entity(document), 0, &mut found);
    (found.text, found.html)
}

/// One attachment part extracted from an RFC822 document.
///
/// `ordinal` is the part's position in the document's attachment sequence,
/// numbered from 0 in depth-first order. It is the value the storage layer
/// seals the blob under (`aad::attachment`), so the parser assigns it and
/// nothing re-derives it from insertion order: a part the size policy later
/// drops still consumes its number and its siblings keep theirs (Gitea #150).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedAttachment {
    /// Position in this document's attachment sequence, starting at 0.
    pub ordinal: usize,
    /// Decoded `Content-Disposition: filename` or `Content-Type: name`, with
    /// RFC 2047 encoded-words decoded and any path component removed.
    pub filename: String,
    /// The part's media type, lowercased and without parameters.
    pub content_type: String,
    /// Decoded part body: Content-Transfer-Encoding applied, the structural
    /// CRLF in front of the boundary removed, every other byte preserved.
    pub bytes: Vec<u8>,
}

/// Attachment parts of an RFC822 document, in deterministic depth-first order.
///
/// The walk mirrors [`extract_parts`]: `multipart/*` containers are descended
/// into, while `message/rfc822` contributes the embedded message as one
/// attachment (its own parts live inside the file the reader downloads, so
/// they are not listed again). A `text/plain` or `text/html` part is only an
/// attachment when `Content-Disposition` says `attachment`; every other leaf
/// part is one, inline images with a `Content-ID` included.
///
/// PGP/MIME stays out of the list: `multipart/encrypted` is not descended into
/// (its parts are a version marker and the armor), and
/// `application/pgp-signature` / `application/pgp-encrypted` parts are skipped
/// unless the sender explicitly marked them as attachments.
///
/// Binary contract: the CRLF that belongs to the boundary delimiter is removed
/// before transfer decoding, and no payload byte is trimmed after it. Bytes
/// served from these parts are the bytes the sender attached.
///
/// The size policy belongs to the caller: [`crate::attachments::scan_document`]
/// keeps what fits under the caps and counts what it drops, and the ordinals
/// assigned here are the ones a kept part keeps — a dropped part still consumes
/// its number, so nothing is renumbered after the fact.
pub fn extract_attachments(document: &[u8]) -> Vec<ExtractedAttachment> {
    let mut parts = Vec::new();
    collect_attachments(split_entity(document), 0, &mut parts);
    for (ordinal, part) in parts.iter_mut().enumerate() {
        part.ordinal = ordinal;
    }
    parts
}

/// Split a decrypted stored document into the `body_text` / `body_html` pair.
///
/// Every stored body is a complete RFC822 document — the inbound SMTP path
/// seals the received bytes with our trace header on top, and the send path
/// seals [`crate::mime::build`] output. Clients read a message, not the wire:
/// [`extract_parts`] walks the document and extracts the text/html parts.
/// The JSON part pair (`{"text": …, "html": …}`) is kept as the first
/// branch for historical payloads.
///
/// A "single-part attachment mail" has no readable body: it yields
/// `(None, None)` instead of exposing the headers and encoded payload. The
/// rule is deliberately narrow and applies only when ALL of these hold:
///
/// 1. the document is MIME (a header block carrying `Content-Type` or
///    `MIME-Version`);
/// 2. the document is single-part: its top-level `Content-Type` is neither
///    `multipart/*` nor `message/rfc822` (no nesting, no boundary, no inner
///    parts);
/// 3. its `Content-Type` is neither `text/plain` nor `text/html` (those are
///    body types the reader shows);
/// 4. its `Content-Disposition` is explicitly `attachment`;
/// 5. its decoded body is non-blank.
///
/// Because there is exactly one part in the document and it is an attachment
/// the reader lists and can download, there is no other content that could be
/// lost. No count comparison and no media-type enumeration is involved.
///
/// The gate is deliberately narrow: multipart attachment-only mail keeps the
/// verbatim fallback, which is the baseline behaviour and not a regression.
/// Every other document also keeps the baseline verbatim fallback byte-for-
/// byte — a non-MIME document, PGP/MIME, a malformed parse, a `message/rfc822`
/// wrapper, or a document with no readable body.
///
/// One reader for every transport: the HTTP `?sealed=false` view and the MCP
/// `get_message` tool both call this, so an agent and the webmail can never
/// disagree about the same stored document.
pub fn split_parts(plaintext: &[u8]) -> (Option<String>, Option<String>) {
    #[derive(serde::Deserialize)]
    struct Parts {
        #[serde(default)]
        text: Option<String>,
        #[serde(default)]
        html: Option<String>,
    }
    match serde_json::from_slice::<Parts>(plaintext) {
        Ok(parts) => (parts.text, parts.html),
        Err(_) => {
            let entity = split_entity(plaintext);
            if entity.headers.is_empty() {
                // No header block: not a MIME message (PGP armor, bare binary,
                // legacy plain body). Keep the bytes verbatim instead of
                // parsing them as a text/plain part.
                return (Some(String::from_utf8_lossy(plaintext).into_owned()), None);
            }
            let is_mime = header_value(&entity.headers, "Content-Type").is_some()
                || header_value(&entity.headers, "MIME-Version").is_some();
            if is_mime && is_single_part_attachment(&entity) {
                return (None, None);
            }
            let mut found = Found::default();
            walk(entity, 0, &mut found);
            if found.text.is_some() || found.html.is_some() {
                return (found.text, found.html);
            }
            // Everything else — non-MIME, multipart mail, PGP/MIME armor, a
            // malformed or truncated parse, or a document with no attachments
            // — keeps the verbatim fallback rather than silently losing bytes.
            (Some(String::from_utf8_lossy(plaintext).into_owned()), None)
        }
    }
}

/// Whether `entity` is a single-part attachment mail: the top-level part is
/// not `multipart/*` or `message/rfc822`, not `text/plain` or `text/html`,
/// carries an explicit `Content-Disposition: attachment`, and has a non-blank
/// decoded body.
///
/// The blank check streams the Content-Transfer-Encoding and returns at the
/// first non-whitespace decoded byte, so a multi-megabyte attachment costs a
/// handful of decoded bytes instead of a full decode and `String` allocation.
fn is_single_part_attachment(entity: &Entity<'_>) -> bool {
    let content_type = header_value(&entity.headers, "Content-Type")
        .map(str::to_string)
        .unwrap_or_else(|| "text/plain".to_string());
    let (ctype, params) = parse_content_type(&content_type);
    if ctype.starts_with("multipart/")
        || ctype == "message/rfc822"
        || ctype == "text/plain"
        || ctype == "text/html"
    {
        return false;
    }
    let disposition = header_value(&entity.headers, "Content-Disposition")
        .map(|value| parse_content_type(value).0)
        .unwrap_or_else(|| "inline".to_string());
    if disposition != "attachment" {
        return false;
    }
    let cte = header_value(&entity.headers, "Content-Transfer-Encoding");
    let charset = param(&params, "charset");
    let blank = match charset {
        None => decoded_body_is_blank(entity.body, cte),
        Some(charset) => decoded_body_is_blank_with_charset(entity.body, cte, Some(charset)),
    };
    !blank
}

/// Hard cap on multipart/message nesting. Real mail nests a handful of levels;
/// past the cap nothing is claimed as content and the caller's verbatim
/// fallback keeps the bytes visible instead of risking unbounded recursion.
const MAX_MIME_DEPTH: usize = 32;

#[derive(Default)]
struct Found {
    text: Option<String>,
    html: Option<String>,
}

/// A parsed entity: unfolded headers plus the raw body slice.
struct Entity<'a> {
    headers: Vec<(String, String)>,
    body: &'a [u8],
}

/// Split a document into unfolded headers and body. A document without a
/// header block is a bare body with no headers at all.
fn split_entity(document: &[u8]) -> Entity<'_> {
    let Some((headers_raw, body)) = header_split(document) else {
        return Entity {
            headers: Vec::new(),
            body: document,
        };
    };
    let headers = parse_headers(headers_raw);
    if headers.is_empty() {
        // A block with no `name:` field was never a header block (e.g. a bare
        // content line before a blank line): the whole document is the body.
        return Entity {
            headers: Vec::new(),
            body: document,
        };
    }
    Entity { headers, body }
}

/// Locate the blank line that ends the header block, tolerating mixed CRLF/LF
/// in every combination (r1 finding 2: a block ending LF closed by CRLF).
fn header_split(document: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut i = 0;
    while i < document.len() {
        match document[i] {
            b'\r' if document.get(i + 1) == Some(&b'\n') => {
                // A CR LF followed by any lone CR or LF starts the body: that
                // byte belongs to the sender's blank line, whatever ending it
                // used. The body therefore begins after the full blank line.
                match document.get(i + 2) {
                    Some(b'\r') => {
                        if document.get(i + 3) == Some(&b'\n') {
                            return Some((&document[..i], &document[i + 4..]));
                        }
                        return Some((&document[..i], &document[i + 3..]));
                    }
                    Some(b'\n') => return Some((&document[..i], &document[i + 3..])),
                    _ => {
                        i += 2;
                        continue;
                    }
                }
            }
            b'\n' if document.get(i + 1) == Some(&b'\n') => {
                return Some((&document[..i], &document[i + 2..]));
            }
            b'\n' if document.get(i + 1) == Some(&b'\r') && document.get(i + 2) == Some(&b'\n') => {
                return Some((&document[..i], &document[i + 3..]));
            }
            _ => i += 1,
        }
    }
    None
}

/// Unfold and split the header block into `(name, value)` pairs.
fn parse_headers(raw: &[u8]) -> Vec<(String, String)> {
    let block = String::from_utf8_lossy(raw);
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in block.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // Folded continuation: RFC 5322 replaces the fold with one space.
            if let Some((_, value)) = headers.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    headers
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// The `type/subtype` of a Content-Type (or the kind of a Content-Disposition)
/// value, lowercased, plus its parameters (keys lowercased, quotes stripped,
/// quoted-pair backslashes resolved).
///
/// Parameters are scanned instead of split on every `;`: a quoted filename may
/// contain one (`filename="report; final.pdf"`), and cutting it there would
/// store half a name.
fn parse_content_type(value: &str) -> (String, Vec<(String, String)>) {
    let mut segments: Vec<&str> = Vec::new();
    let mut start = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for (index, byte) in value.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b';' if !quoted => {
                segments.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    segments.push(&value[start..]);

    let mut segments = segments.into_iter();
    let ctype = segments
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let mut params = Vec::new();
    for segment in segments {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        if let Some((key, param)) = segment.split_once('=') {
            params.push((key.trim().to_ascii_lowercase(), unquote(param.trim())));
        }
    }
    (ctype, params)
}

/// Strip the surrounding quotes of a parameter value and resolve `\"` / `\\`
/// quoted pairs. Any other backslash is kept: senders write Windows paths as
/// `filename="C:\\temp\\a.pdf"` without the quoted-pair doubling, and eating
/// their separators would turn one name into another. A value that is not fully
/// quoted is returned as written.
fn unquote(raw: &str) -> String {
    let Some(inner) = raw
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
    else {
        return raw.to_string();
    };
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            if ch != '\\' && ch != '"' {
                out.push('\\');
            }
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            out.push(ch);
        }
    }
    if escaped {
        out.push('\\');
    }
    out
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Decode Content-Transfer-Encoding: base64, quoted-printable, or identity.
fn decode_cte(body: &[u8], cte: Option<&str>) -> Vec<u8> {
    match cte.map(|value| value.trim().to_ascii_lowercase()) {
        Some(ref value) if value == "base64" => decode_base64(body),
        Some(ref value) if value == "quoted-printable" => decode_quoted_printable(body),
        _ => body.to_vec(),
    }
}

/// Tolerant base64: whitespace and line wraps are not part of the alphabet.
fn decode_base64(body: &[u8]) -> Vec<u8> {
    decode_base64_strict(body).unwrap_or_else(|| body.to_vec())
}

/// The decoding half of [`decode_base64`], with `None` for input outside the
/// alphabet so callers that must not fall back (RFC 2047 encoded-words) can
/// leave the original text visible instead.
fn decode_base64_strict(input: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine;
    let compact: Vec<u8> = input
        .iter()
        .copied()
        .filter(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .ok()
}

fn decode_quoted_printable(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        if body[i] == b'=' {
            // Soft line break: an encoded line never ends with `=`.
            if body.get(i + 1) == Some(&b'\r') && body.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
            if body.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if let (Some(high), Some(low)) = (body.get(i + 1), body.get(i + 2)) {
                if let (Some(high), Some(low)) = (hex_value(*high), hex_value(*low)) {
                    out.push(high * 16 + low);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(body[i]);
        i += 1;
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Whether the decoded body is blank, deciding from a stream of decoded bytes
/// and stopping at the first non-whitespace decoded byte instead of
/// materialising the whole payload.
///
/// This is the charset-agnostic form (UTF-8 whitespace rules). The attachment
/// gate uses [`decoded_body_is_blank_with_charset`] so its verdict stays
/// identical to the previous full-decode path for every charset.
fn decoded_body_is_blank(body: &[u8], cte: Option<&str>) -> bool {
    decoded_body_is_blank_with_charset(body, cte, None)
}

/// Whether the decoded body is blank under `charset`, streaming the
/// Content-Transfer-Encoding and returning as soon as one non-whitespace
/// decoded byte appears.
///
/// The byte classification mirrors `charset_to_string(...).trim().is_empty()`
/// without allocating a `String` or decoding the rest of the body. Unknown
/// Content-Transfer-Encoding tokens fall back to the existing full decode so
/// the verdict never changes.
fn decoded_body_is_blank_with_charset(
    body: &[u8],
    cte: Option<&str>,
    charset: Option<&str>,
) -> bool {
    let mode = WhitespaceMode::for_charset(charset);
    let mut checker = BlankChecker::new(mode);
    let normalized = cte.map(|value| value.trim().to_ascii_lowercase());
    match normalized.as_deref() {
        Some("base64") => {
            if !stream_base64(body, &mut checker) {
                // Invalid canonical base64: `decode_base64` falls back to the
                // raw body bytes, so classify those instead.
                checker = BlankChecker::new(mode);
                stream_identity(body, &mut checker);
            }
        }
        Some("quoted-printable") => stream_quoted_printable(body, &mut checker),
        Some("7bit" | "8bit" | "binary") | None => stream_identity(body, &mut checker),
        Some(_) => {
            // Unknown CTE token: fall back to the existing full decode so the
            // verdict stays identical.
            let decoded = decode_cte(body, cte);
            stream_identity(&decoded, &mut checker);
        }
    }
    checker.finish()
}

#[derive(Clone, Copy)]
enum WhitespaceMode {
    Utf8,
    Latin1,
    Windows1252,
}

impl WhitespaceMode {
    fn for_charset(charset: Option<&str>) -> Self {
        match charset.map(|value| value.trim().to_ascii_lowercase()) {
            Some(ref value) if value == "iso-8859-1" || value == "latin1" || value == "latin-1" => {
                Self::Latin1
            }
            Some(ref value) if value == "windows-1252" => Self::Windows1252,
            _ => Self::Utf8,
        }
    }
}

/// Streaming whitespace classifier matching the old `charset_to_string` +
/// `str::trim()` verdict without allocating the decoded body.
struct BlankChecker {
    mode: WhitespaceMode,
    non_blank: bool,
    utf8: [u8; 3],
    utf8_len: usize,
    utf8_expected: usize,
}

impl BlankChecker {
    fn new(mode: WhitespaceMode) -> Self {
        Self {
            mode,
            non_blank: false,
            utf8: [0; 3],
            utf8_len: 0,
            utf8_expected: 0,
        }
    }

    /// Feed one decoded byte. Returns `false` once a non-whitespace byte (or
    /// invalid UTF-8 sequence) is seen, so the caller can stop decoding.
    fn feed(&mut self, byte: u8) -> bool {
        if self.non_blank {
            return false;
        }
        match self.mode {
            WhitespaceMode::Latin1 => {
                if matches!(byte, 0x09..=0x0D | 0x20 | 0x85 | 0xA0) {
                    true
                } else {
                    self.non_blank = true;
                    false
                }
            }
            WhitespaceMode::Windows1252 => {
                if matches!(byte, 0x09..=0x0D | 0x20 | 0xA0) {
                    true
                } else {
                    self.non_blank = true;
                    false
                }
            }
            WhitespaceMode::Utf8 => self.feed_utf8(byte),
        }
    }

    fn feed_utf8(&mut self, byte: u8) -> bool {
        if self.utf8_len > 0 {
            if !(0x80..=0xBF).contains(&byte) {
                self.non_blank = true;
                return false;
            }
            self.utf8[self.utf8_len] = byte;
            self.utf8_len += 1;
            if self.utf8_len == self.utf8_expected {
                let whitespace = std::str::from_utf8(&self.utf8[..self.utf8_len])
                    .ok()
                    .and_then(|text| text.chars().next())
                    .is_some_and(char::is_whitespace);
                self.utf8_len = 0;
                self.utf8_expected = 0;
                if !whitespace {
                    self.non_blank = true;
                    return false;
                }
            }
            return true;
        }
        match byte {
            0x09..=0x0D | 0x20 => true,
            0xC2..=0xDF => {
                self.utf8[0] = byte;
                self.utf8_len = 1;
                self.utf8_expected = 2;
                true
            }
            0xE0..=0xEF => {
                self.utf8[0] = byte;
                self.utf8_len = 1;
                self.utf8_expected = 3;
                true
            }
            _ => {
                // ASCII non-whitespace, invalid lead byte, or a 4-byte lead
                // byte (no Unicode whitespace needs four bytes): non-blank.
                self.non_blank = true;
                false
            }
        }
    }

    fn finish(&self) -> bool {
        !self.non_blank && self.utf8_len == 0
    }
}

enum Base64Scan {
    Continue,
    NonBlank,
    Invalid,
}

/// Stream canonical base64 into `checker`. Returns `false` when the input is
/// not valid canonical base64 and the caller must classify the raw body bytes.
fn stream_base64(body: &[u8], checker: &mut BlankChecker) -> bool {
    let mut quad = [0u8; 4];
    let mut quad_len = 0usize;
    let mut padding_started = false;
    let mut ended = false;

    for &byte in body {
        let is_alphabet = byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=');
        if !is_alphabet {
            continue;
        }
        if ended {
            return false;
        }
        if byte == b'=' {
            if !(2..4).contains(&quad_len) {
                return false;
            }
            quad[quad_len] = b'=';
            quad_len += 1;
            padding_started = true;
            if quad_len == 4 {
                match decode_base64_quad(&quad, checker) {
                    Base64Scan::Continue => {
                        ended = true;
                        quad_len = 0;
                        padding_started = false;
                    }
                    Base64Scan::NonBlank => return true,
                    Base64Scan::Invalid => return false,
                }
            }
            continue;
        }
        if padding_started {
            return false;
        }
        quad[quad_len] = byte;
        quad_len += 1;
        if quad_len == 4 {
            match decode_base64_quad(&quad, checker) {
                Base64Scan::Continue => quad_len = 0,
                Base64Scan::NonBlank => return true,
                Base64Scan::Invalid => return false,
            }
        }
    }

    if quad_len != 0 {
        // Incomplete final quad (including unpadded base64), which the
        // canonical STANDARD engine rejects.
        return false;
    }
    true
}

fn decode_base64_quad(quad: &[u8; 4], checker: &mut BlankChecker) -> Base64Scan {
    let padded = quad.iter().filter(|&&byte| byte == b'=').count();
    let data_len = 4 - padded;
    if data_len < 2 || padded > 2 {
        return Base64Scan::Invalid;
    }
    let mut values = [0u8; 4];
    for (index, &byte) in quad[..data_len].iter().enumerate() {
        match base64_value(byte) {
            Some(value) => values[index] = value,
            None => return Base64Scan::Invalid,
        }
    }
    match data_len {
        4 => {
            let bytes = [
                (values[0] << 2) | (values[1] >> 4),
                ((values[1] & 0x0F) << 4) | (values[2] >> 2),
                ((values[2] & 0x03) << 6) | values[3],
            ];
            feed_bytes(&bytes, checker)
        }
        3 => {
            if values[2] & 0x03 != 0 {
                return Base64Scan::Invalid;
            }
            let bytes = [
                (values[0] << 2) | (values[1] >> 4),
                ((values[1] & 0x0F) << 4) | (values[2] >> 2),
            ];
            feed_bytes(&bytes, checker)
        }
        2 => {
            if values[1] & 0x0F != 0 {
                return Base64Scan::Invalid;
            }
            let bytes = [(values[0] << 2) | (values[1] >> 4)];
            feed_bytes(&bytes, checker)
        }
        _ => Base64Scan::Invalid,
    }
}

fn feed_bytes(bytes: &[u8], checker: &mut BlankChecker) -> Base64Scan {
    for &byte in bytes {
        if !checker.feed(byte) {
            return Base64Scan::NonBlank;
        }
    }
    Base64Scan::Continue
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn stream_quoted_printable(body: &[u8], checker: &mut BlankChecker) {
    let mut i = 0;
    while i < body.len() {
        if body[i] == b'=' {
            if body.get(i + 1) == Some(&b'\r') && body.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
            if body.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if let (Some(high), Some(low)) = (body.get(i + 1), body.get(i + 2)) {
                if let (Some(high), Some(low)) = (hex_value(*high), hex_value(*low)) {
                    if !checker.feed(high * 16 + low) {
                        return;
                    }
                    i += 3;
                    continue;
                }
            }
        }
        if !checker.feed(body[i]) {
            return;
        }
        i += 1;
    }
}

fn stream_identity(body: &[u8], checker: &mut BlankChecker) {
    for &byte in body {
        if !checker.feed(byte) {
            return;
        }
    }
}

/// Decode bytes with the part's charset when it is trivially decodable;
/// anything else falls back to lossy UTF-8 rather than crashing a read.
/// Exactly one trailing wire line break is removed (r1 finding 8): the
/// part's own trailing blank lines are content and must survive.
fn charset_to_string(bytes: &[u8], charset: Option<&str>) -> String {
    let decoded = match charset.map(|value| value.trim().to_ascii_lowercase()) {
        Some(ref value) if value == "iso-8859-1" || value == "latin1" || value == "latin-1" => {
            bytes.iter().map(|byte| *byte as char).collect()
        }
        Some(ref value) if value == "windows-1252" => {
            bytes.iter().map(|byte| CP1252[*byte as usize]).collect()
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    };
    trim_one_line_break(&decoded)
}

/// Remove exactly one trailing CRLF, LF or CR.
fn trim_one_line_break(value: &str) -> String {
    // Exactly one break: CRLF counts as one, so a lone-CR suffix must not
    // cascade into a second removal (r2 finding 1: "keep\r\r" keeps one CR).
    if let Some(rest) = value.strip_suffix("\r\n") {
        rest.to_string()
    } else if let Some(rest) = value.strip_suffix('\n') {
        rest.to_string()
    } else if let Some(rest) = value.strip_suffix('\r') {
        rest.to_string()
    } else {
        value.to_string()
    }
}

/// windows-1252 maps 0x80-0x9F through the vendor table (€ “ ” œ …), not to
/// C1 controls (r1 finding 7). 0x81, 0x8D, 0x8F, 0x90, 0x9D are undefined and
/// stay controls.
const CP1252: [char; 256] = build_cp1252();

const fn build_cp1252() -> [char; 256] {
    let mut table = ['\0'; 256];
    let mut byte = 0usize;
    while byte < 256 {
        table[byte] = byte as u8 as char;
        byte += 1;
    }
    table[0x80] = '\u{20AC}';
    table[0x82] = '\u{201A}';
    table[0x83] = '\u{0192}';
    table[0x84] = '\u{201E}';
    table[0x85] = '\u{2026}';
    table[0x86] = '\u{2020}';
    table[0x87] = '\u{2021}';
    table[0x88] = '\u{02C6}';
    table[0x89] = '\u{2030}';
    table[0x8A] = '\u{0160}';
    table[0x8B] = '\u{2039}';
    table[0x8C] = '\u{0152}';
    table[0x8E] = '\u{017D}';
    table[0x91] = '\u{2018}';
    table[0x92] = '\u{2019}';
    table[0x93] = '\u{201C}';
    table[0x94] = '\u{201D}';
    table[0x95] = '\u{2022}';
    table[0x96] = '\u{2013}';
    table[0x97] = '\u{2014}';
    table[0x98] = '\u{02DC}';
    table[0x99] = '\u{2122}';
    table[0x9A] = '\u{0161}';
    table[0x9B] = '\u{203A}';
    table[0x9C] = '\u{0153}';
    table[0x9E] = '\u{017E}';
    table[0x9F] = '\u{0178}';
    table
}

/// Walk one entity, collecting the first text and the first html part.
fn walk(entity: Entity<'_>, depth: usize, found: &mut Found) {
    if depth > MAX_MIME_DEPTH {
        return;
    }
    let content_type = header_value(&entity.headers, "Content-Type")
        .map(str::to_string)
        .unwrap_or_else(|| "text/plain".to_string());
    let (ctype, params) = parse_content_type(&content_type);

    if ctype.starts_with("multipart/") {
        if let Some(boundary) = param(&params, "boundary") {
            for part in split_multipart(entity.body, boundary) {
                walk(split_entity(part), depth + 1, found);
            }
            return;
        }
        // A multipart without a boundary is unreadable wire; fall through to
        // the text branches so the caller's verbatim fallback keeps it.
    }
    if ctype == "message/rfc822" {
        walk(split_entity(entity.body), depth + 1, found);
        return;
    }
    if ctype == "text/plain" && found.text.is_none() {
        let charset = param(&params, "charset");
        let text = charset_to_string(
            &decode_cte(
                entity.body,
                header_value(&entity.headers, "Content-Transfer-Encoding"),
            ),
            charset,
        );
        // An empty part (marketing mail ships empty text alternatives) is not
        // a finding: a later part may carry the real content.
        if !text.trim().is_empty() {
            found.text = Some(text);
        }
        return;
    }
    if ctype == "text/html" && found.html.is_none() {
        let charset = param(&params, "charset");
        let html = charset_to_string(
            &decode_cte(
                entity.body,
                header_value(&entity.headers, "Content-Transfer-Encoding"),
            ),
            charset,
        );
        if !html.trim().is_empty() {
            found.html = Some(html);
        }
    }
}

/// Longest stored filename, in characters. Long enough for any real name and
/// short enough that a header value stays a header value.
const MAX_FILENAME_CHARS: usize = 255;

/// Walk one entity collecting attachment parts depth-first.
fn collect_attachments(entity: Entity<'_>, depth: usize, out: &mut Vec<ExtractedAttachment>) {
    if depth > MAX_MIME_DEPTH {
        return;
    }
    let content_type = header_value(&entity.headers, "Content-Type")
        .map(str::to_string)
        .unwrap_or_else(|| "text/plain".to_string());
    let (ctype, params) = parse_content_type(&content_type);
    let (disposition, disposition_params) =
        match header_value(&entity.headers, "Content-Disposition") {
            Some(value) => parse_content_type(value),
            None => ("inline".to_string(), Vec::new()),
        };

    if ctype.starts_with("multipart/") {
        // RFC 3156: a multipart/encrypted body is a version marker and the PGP
        // armor. Descending would invent an `encrypted.asc` attachment on
        // every PGP/MIME message.
        if ctype == "multipart/encrypted" {
            return;
        }
        if let Some(boundary) = param(&params, "boundary") {
            for part in split_multipart(entity.body, boundary) {
                collect_attachments(split_entity(part), depth + 1, out);
            }
        }
        return;
    }

    // A forwarded message is the attachment; its own parts are inside the file
    // the reader downloads, not separately listed siblings.
    if ctype != "message/rfc822" {
        let explicit_attachment = disposition == "attachment";
        let body_text = matches!(ctype.as_str(), "text/plain" | "text/html");
        if body_text && !explicit_attachment {
            return;
        }
        // PGP/MIME control parts are transport, not files the sender attached.
        let pgp_control = matches!(
            ctype.as_str(),
            "application/pgp-signature" | "application/pgp-encrypted"
        );
        if pgp_control && !explicit_attachment {
            return;
        }
    }

    let ordinal = out.len();
    out.push(ExtractedAttachment {
        ordinal,
        filename: attachment_filename(&disposition_params, &params, &ctype, ordinal),
        content_type: ctype,
        bytes: attachment_bytes(&entity),
    });
}

/// The part body with its Content-Transfer-Encoding applied and the structural
/// CRLF before the boundary removed.
fn attachment_bytes(entity: &Entity<'_>) -> Vec<u8> {
    let body = strip_boundary_break(entity.body);
    decode_cte(
        body,
        header_value(&entity.headers, "Content-Transfer-Encoding"),
    )
}

/// The CRLF in front of a boundary delimiter belongs to the delimiter
/// (RFC 2046 §5.1.1), not to the part body. Remove exactly that one break: the
/// body's own trailing blank lines are payload and survive.
fn strip_boundary_break(body: &[u8]) -> &[u8] {
    if let Some(rest) = body.strip_suffix(b"\r\n") {
        rest
    } else if let Some(rest) = body.strip_suffix(b"\n") {
        rest
    } else if let Some(rest) = body.strip_suffix(b"\r") {
        rest
    } else {
        body
    }
}

/// `Content-Disposition: filename` first, then `Content-Type: name`, decoded
/// from RFC 2047 and reduced to one safe path component. A part with no name at
/// all gets a deterministic one.
fn attachment_filename(
    disposition_params: &[(String, String)],
    type_params: &[(String, String)],
    ctype: &str,
    ordinal: usize,
) -> String {
    let named = param(disposition_params, "filename").or_else(|| param(type_params, "name"));
    let decoded = named.map(decode_encoded_words).unwrap_or_default();
    let sanitized = sanitize_filename(&decoded);
    if sanitized.is_empty() {
        fallback_filename(ctype, ordinal)
    } else {
        sanitized
    }
}

/// Keep a filename usable as a single path component: no directory separators,
/// no control characters, no `.`/`..`, bounded length. The value reaches a
/// `Content-Disposition` header and a client's download path, so the sender
/// does not get to choose either.
fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(&['/', '\\'][..]).next().unwrap_or(raw);
    let cleaned: String = base.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return String::new();
    }
    trimmed.chars().take(MAX_FILENAME_CHARS).collect()
}

/// Deterministic name for a part without a filename: the subtype is the
/// extension when it is a plain token, and the ordinal keeps two unnamed parts
/// of the same type from colliding in a download.
fn fallback_filename(ctype: &str, ordinal: usize) -> String {
    let subtype = ctype
        .split_once('/')
        .map(|(_, subtype)| subtype)
        .unwrap_or_default();
    let extension = match subtype {
        "rfc822" => "eml",
        "" | "octet-stream" => "bin",
        other if other.chars().all(|ch| ch.is_ascii_alphanumeric()) => other,
        _ => "bin",
    };
    format!("part-{ordinal}.{extension}")
}

/// Decode RFC 2047 encoded-words (`=?charset?B|Q?payload?=`) in a parameter
/// value such as a filename.
///
/// Only UTF-8, US-ASCII, ISO-8859-1 and windows-1252 payloads decode; an
/// unknown charset or a malformed word passes through verbatim instead of being
/// fabricated. Whitespace between adjacent encoded-words is dropped
/// (RFC 2047 §6.2), which is what makes a long encoded filename split across
/// words read correctly.
fn decode_encoded_words(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    let mut previous_was_encoded = false;
    while let Some(start) = rest.find("=?") {
        let (prose, tail) = rest.split_at(start);
        if !prose.is_empty() && !(previous_was_encoded && prose.chars().all(char::is_whitespace)) {
            out.push_str(prose);
        }
        previous_was_encoded = false;
        let Some((decoded, consumed)) = decode_encoded_word(tail) else {
            out.push_str("=?");
            rest = &tail[2..];
            continue;
        };
        match decoded {
            Some(text) => {
                out.push_str(&text);
                previous_was_encoded = true;
            }
            None => out.push_str(&tail[..consumed]),
        }
        rest = &tail[consumed..];
    }
    out.push_str(rest);
    out
}

/// Decode one `=?charset?B|Q?payload?=` word beginning at `text`. Returns
/// `Some((Some(decoded), consumed))` on success, `Some((None, consumed))` for a
/// well-formed word whose charset is unsupported, and `None` when `text` is not
/// an encoded-word.
fn decode_encoded_word(text: &str) -> Option<(Option<String>, usize)> {
    let rest = text.strip_prefix("=?")?;
    let charset_end = rest.find('?')?;
    let charset = &rest[..charset_end];
    if charset.is_empty() || charset.len() > 50 || charset.contains(' ') {
        return None;
    }
    let after_charset = &rest[charset_end + 1..];
    let encoding = after_charset.chars().next()?.to_ascii_lowercase();
    if !matches!(encoding, 'b' | 'q') {
        return None;
    }
    let after_marker = after_charset.get(1..)?.strip_prefix('?')?;
    let payload_end = after_marker.find("?=")?;
    let payload = &after_marker[..payload_end];
    let consumed = 2 + charset_end + 1 + 1 + 1 + payload_end + 2;

    let bytes = match encoding {
        'b' => decode_base64_strict(payload.as_bytes())?,
        'q' => decode_q_encoded(payload)?,
        _ => unreachable!(),
    };
    let decoded = match charset.to_ascii_lowercase().as_str() {
        "utf-8" | "utf8" | "us-ascii" | "ascii" => String::from_utf8(bytes).ok()?,
        "iso-8859-1" | "latin1" | "latin-1" | "windows-1252" => {
            bytes.iter().map(|byte| *byte as char).collect()
        }
        _ => return Some((None, consumed)),
    };
    Some((Some(decoded), consumed))
}

/// Q-encoding: `_` is a space and `=XX` is one byte; everything else is
/// literal. The hex helper is shared with quoted-printable decoding.
fn decode_q_encoded(payload: &str) -> Option<Vec<u8>> {
    let bytes = payload.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'_' => {
                out.push(b' ');
                index += 1;
            }
            b'=' => {
                let high = hex_value(*bytes.get(index + 1)?)?;
                let low = hex_value(*bytes.get(index + 2)?)?;
                out.push(high * 16 + low);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    Some(out)
}

/// Split a multipart body into its parts as byte ranges: from the line after
/// each `--boundary` delimiter to the last content line before the next one.
/// RFC 2046 allows trailing linear whitespace on the boundary delimiter and
/// close-delimiter lines, and an epilogue may follow the close delimiter.
/// Streaming: one forward scan holding only the current part's range — no
/// per-line offset vector, so memory stays O(part) on any body size
/// (r1 finding 3).
fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delimiter = format!("--{boundary}");
    let closing = format!("{delimiter}--");

    let mut parts = Vec::new();
    let mut current: Option<(usize, usize)> = None;
    let mut cursor = 0usize;
    while cursor < body.len() {
        let start = cursor;
        let mut end = start;
        while end < body.len() && body[end] != b'\n' {
            end += 1;
        }
        cursor = if end < body.len() {
            end + 1
        } else {
            body.len()
        };
        let line = trim_line(&body[start..end]);
        let delimiter_line = trim_trailing_space_tab(line);
        if delimiter_line == closing.as_bytes() {
            if let Some((part_start, part_end)) = current.take() {
                parts.push(&body[part_start..part_end]);
            }
            break;
        }
        if delimiter_line == delimiter.as_bytes() {
            if let Some((part_start, part_end)) = current.take() {
                parts.push(&body[part_start..part_end]);
            }
            // The part begins after its delimiter line, and the slice keeps
            // the line terminators: an empty-bodied part must still parse as
            // "headers + empty body", not as a bare body.
            current = Some((cursor, cursor));
            continue;
        }
        if let Some((_, part_end)) = current.as_mut() {
            // Full line end including the terminator: part slices keep their
            // line breaks (an empty-bodied part must still parse as headers +
            // empty body), and the boundary's own CRLF is backed off on close.
            *part_end = cursor;
        }
    }
    if let Some((part_start, part_end)) = current {
        parts.push(&body[part_start..part_end]);
    }
    parts.retain(|part| !part.is_empty());
    parts
}

/// RFC 2046 boundary delimiters may carry trailing linear whitespace.
fn trim_trailing_space_tab(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while end > 0 && (line[end - 1] == b' ' || line[end - 1] == b'\t') {
        end -= 1;
    }
    &line[..end]
}

/// Strip a trailing CRLF/LF (and a lone CR) from one raw line.
fn trim_line(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while end > 0 && (line[end - 1] == b'\n' || line[end - 1] == b'\r') {
        end -= 1;
    }
    &line[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multipart_alternative_yields_both_decoded_parts() {
        let document = b"Received: from mail.example.org by mx.test\r\n\
            Content-Type: multipart/alternative; boundary=\"alt-1\"\r\n\
            \r\n\
            --alt-1\r\n\
            Content-Type: text/plain; charset=utf-8\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            SG9sYSBkZSBsYSBwcnVlYmE=\r\n\
            --alt-1\r\n\
            Content-Type: text/html; charset=utf-8\r\n\
            Content-Transfer-Encoding: quoted-printable\r\n\
            \r\n\
            <p>Hola=2C qu=C3=A9 tal</p>\r\n\
            --alt-1--\r\n";
        let (text, html) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("Hola de la prueba"));
        assert_eq!(html.as_deref(), Some("<p>Hola, qué tal</p>"));
    }

    #[test]
    fn folded_content_type_is_unfolded_before_parsing() {
        let document = b"Content-Type: multipart/mixed;\r\n \
            boundary=\"mix\"\r\n\
            \r\n\
            --mix\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            body\r\n\
            --mix--\r\n";
        let (text, _) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("body"));
    }

    #[test]
    fn mixed_documents_take_first_text_and_html_and_skip_attachments() {
        let document = b"Content-Type: multipart/mixed; boundary=\"mix\"\r\n\
            \r\n\
            --mix\r\n\
            Content-Type: text/plain; charset=utf-8\r\n\
            \r\n\
            first\r\n\
            --mix\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <p>html</p>\r\n\
            --mix\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            ignored-second\r\n\
            --mix\r\n\
            Content-Type: application/pdf\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            JVBERi0=\r\n\
            --mix--\r\n";
        let (text, html) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("first"));
        assert_eq!(html.as_deref(), Some("<p>html</p>"));
    }

    #[test]
    fn quoted_printable_soft_breaks_vanish() {
        let document = b"Content-Type: text/plain\r\n\
            Content-Transfer-Encoding: quoted-printable\r\n\
            \r\n\
            line one=\r\n\
            line two=0Aend\r\n";
        let (text, _) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("line oneline two\nend"));
    }

    #[test]
    fn iso_8859_1_charset_decodes_byte_per_byte() {
        let document = b"Content-Type: text/plain; charset=iso-8859-1\r\n\
            \r\n\
            espa\xF1ol\r\n";
        let (text, _) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("español"));
    }

    #[test]
    fn html_only_documents_leave_text_absent() {
        let document = b"Content-Type: text/html; charset=utf-8\r\n\
            \r\n\
            <p>only</p>\r\n";
        let (text, html) = extract_parts(document);
        assert!(text.is_none());
        assert_eq!(html.as_deref(), Some("<p>only</p>"));
    }

    #[test]
    fn documents_without_a_header_block_are_bare_text() {
        let (text, html) = extract_parts(b"plain body");
        assert_eq!(text.as_deref(), Some("plain body"));
        assert!(html.is_none());
    }

    #[test]
    fn empty_text_alternative_does_not_shadow_real_parts() {
        // Marketing mail ships an empty text/plain alternative; its delimiter
        // slice must not masquerade as the text part and shadow the real ones.
        let document = b"Content-Type: multipart/alternative; boundary=\"b\"\r\n\
            \r\n\
            --b\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            --b\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <p>x</p>\r\n\
            --b--\r\n";
        let (text, html) = extract_parts(document);
        assert!(text.is_none(), "got {text:?}");
        assert_eq!(html.as_deref(), Some("<p>x</p>"));
    }

    #[test]
    fn delimiter_trailing_whitespace_still_closes_the_part() {
        let document = b"Content-Type: multipart/mixed; boundary=\"b\"\r\n\
            \r\n\
            --b  \r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            body\r\n\
            --b--  \r\n\
            epilogue\r\n";
        let (text, _) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("body"));
    }

    #[test]
    fn headerless_part_content_survives_the_blank_line_before_the_next_delimiter() {
        // A part with no header block (bare content line + blank line before
        // the next delimiter) must stay a bare body, not dissolve into an
        // empty header block.
        let document = b"Content-Type: multipart/mixed; boundary=\"b\"\r\n\
            \r\n\
            --b\r\n\
            hello\r\n\
            \r\n\
            --b\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <p>x</p>\r\n\
            --b--\r\n";
        let (text, html) = extract_parts(document);
        // The content survives (the r2 regression lost it entirely). The
        // trailing line break is the structural blank line before the next
        // delimiter, minus the single wire break trim: a part's trailing
        // blank lines are content under the one-break trim rule.
        assert_eq!(text.as_deref(), Some("hello\r\n"));
        assert_eq!(html.as_deref(), Some("<p>x</p>"));
    }

    #[test]
    fn header_block_ending_lf_crlf_still_splits() {
        // Real senders mix line endings: a header block that ends with LF and
        // is closed by a CRLF blank line must still split (r1 finding 2).
        let document = b"Content-Type: text/plain\n\r\nbody\r\n";
        let (text, _) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("body"));
    }

    #[test]
    fn deeply_nested_multiparts_stop_at_the_depth_cap() {
        // 64 nested multiparts exceed the walk cap: no overflow, no crash,
        // and nothing superficial is claimed as content (r1 finding 9).
        let mut document =
            String::from("Content-Type: multipart/mixed; boundary=\"b0\"\r\n\r\n--b0\r\n");
        for level in 1..64 {
            document.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"b{level}\"\r\n\r\n--b{level}\r\n"
            ));
        }
        document.push_str("Content-Type: text/plain\r\n\r\ncore\r\n");
        for level in (0..64).rev() {
            document.push_str(&format!("--b{level}--\r\n"));
        }
        let (text, html) = extract_parts(document.as_bytes());
        assert!(text.is_none(), "deep core must not surface: {text:?}");
        assert!(html.is_none());
    }

    #[test]
    fn nested_multipart_inner_text_is_found() {
        // Within the cap, nesting resolves to the inner text part.
        let mut document =
            String::from("Content-Type: multipart/mixed; boundary=\"o0\"\r\n\r\n--o0\r\n");
        for level in 1..10 {
            document.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"o{level}\"\r\n\r\n--o{level}\r\n"
            ));
        }
        document.push_str("Content-Type: text/plain\r\n\r\ncore\r\n");
        for level in (0..10).rev() {
            document.push_str(&format!("--o{level}--\r\n"));
        }
        let (text, _) = extract_parts(document.as_bytes());
        assert_eq!(text.as_deref(), Some("core"));
    }

    #[test]
    fn message_rfc822_wrapper_yields_inner_parts() {
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: message/rfc822\r\n\
            \r\n\
            Content-Type: text/plain; charset=utf-8\r\n\
            \r\n\
            forwarded words\r\n\
            --m\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <p>wrapped</p>\r\n\
            --m--\r\n";
        let (text, html) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("forwarded words"));
        assert_eq!(html.as_deref(), Some("<p>wrapped</p>"));
    }

    #[test]
    fn missing_close_delimiter_keeps_the_last_part() {
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            dangling part\r\n";
        let (text, _) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("dangling part"));
    }

    #[test]
    fn corrupt_base64_falls_back_to_raw_bytes() {
        let document = b"Content-Type: text/plain\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            !!!not base64!!!\r\n";
        let (text, _) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("!!!not base64!!!"));
    }

    #[test]
    fn windows_1252_specials_decode_via_the_table() {
        // 0x80 = €, 0x93/0x94 = “ ”, 0x92 = ’ — the C1 range must map through
        // the cp1252 table, not surface as controls (r1 finding 7).
        let document = b"Content-Type: text/plain; charset=windows-1252\r\n\
            \r\n\
            premio \x80 100, \x93citado\x94 y o\x92clock\r\n";
        let (text, _) = extract_parts(document);
        assert_eq!(
            text.as_deref(),
            Some("premio \u{20ac} 100, \u{201c}citado\u{201d} y o\u{2019}clock")
        );
    }

    #[test]
    fn trailing_blank_lines_of_a_part_survive() {
        // Only the final wire line break is trimmed: the part's own trailing
        // blank lines are content (r1 finding 8).
        let document = b"Content-Type: text/plain\r\n\
            \r\n\
            keep\r\n\
            \r\n\
            \r\n\
            \r\n";
        let (text, _) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("keep\r\n\r\n\r\n"));
    }

    #[test]
    fn trailing_bare_carriage_returns_lose_exactly_one_break() {
        // Lone-CR wire artifacts: exactly one trailing break is removed, so
        // "keep\r\r" must keep its second CR (r2 finding 1).
        let document = b"Content-Type: text/plain\r\n\
            \r\n\
            keep\r\r";
        let (text, _) = extract_parts(document);
        assert_eq!(text.as_deref(), Some("keep\r"));
    }

    #[test]
    fn pgp_armor_yields_no_readable_parts() {
        let document = b"Content-Type: multipart/encrypted; boundary=\"pgp\"\r\n\
            \r\n\
            --pgp\r\n\
            Content-Type: application/pgp-encrypted\r\n\
            \r\n\
            Version: 1\r\n\
            --pgp\r\n\
            Content-Type: application/octet-stream\r\n\
            \r\n\
            -----BEGIN PGP MESSAGE-----\r\n\
            hQEMA\r\n\
            --pgp--\r\n";
        let (text, html) = extract_parts(document);
        assert!(text.is_none());
        assert!(html.is_none());
    }

    // ------------------------------------------------------- attachments

    #[test]
    fn mixed_html_body_and_base64_pdf_yield_one_attachment() {
        let document = b"Content-Type: multipart/mixed; boundary=\"mix\"\r\n\
            \r\n\
            --mix\r\n\
            Content-Type: text/html; charset=utf-8\r\n\
            \r\n\
            <p>invoice</p>\r\n\
            --mix\r\n\
            Content-Type: application/pdf; name=\"invoice.pdf\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\
            \r\n\
            JVBERi0xLjQK\r\n\
            --mix--\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(attachments.len(), 1);
        let pdf = &attachments[0];
        assert_eq!(pdf.ordinal, 0);
        assert_eq!(pdf.filename, "invoice.pdf");
        assert_eq!(pdf.content_type, "application/pdf");
        assert_eq!(pdf.bytes, b"%PDF-1.4\n".to_vec());
    }

    #[test]
    fn attachments_are_numbered_depth_first_and_duplicate_names_both_survive() {
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            body\r\n\
            --m\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Transfer-Encoding: base64\r\n\
            Content-Disposition: attachment; filename=\"dup.bin\"\r\n\
            \r\n\
            AAEC\r\n\
            --m\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <p>body</p>\r\n\
            --m\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Transfer-Encoding: base64\r\n\
            Content-Disposition: attachment; filename=\"dup.bin\"\r\n\
            \r\n\
            AwQF\r\n\
            --m\r\n\
            Content-Type: image/png; name=\"pixel.png\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            iVBORw==\r\n\
            --m--\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(
            attachments
                .iter()
                .map(|part| (part.ordinal, part.filename.as_str()))
                .collect::<Vec<_>>(),
            vec![(0, "dup.bin"), (1, "dup.bin"), (2, "pixel.png")],
            "body parts between attachments do not consume an ordinal"
        );
        assert_eq!(attachments[0].bytes, vec![0, 1, 2]);
        assert_eq!(attachments[1].bytes, vec![3, 4, 5]);
        assert_eq!(attachments[2].bytes, b"\x89PNG".to_vec());
    }

    #[test]
    fn filename_comes_from_content_disposition_then_content_type_name() {
        // The quoted disposition filename carries a semicolon: a parameter
        // parser that splits naively on `;` would truncate it.
        let document = b"Content-Type: multipart/mixed; boundary=\"n\"\r\n\
            \r\n\
            --n\r\n\
            Content-Type: application/pdf; name=\"from-type.pdf\"\r\n\
            \r\n\
            one\r\n\
            --n\r\n\
            Content-Type: application/pdf; name=\"ignored.pdf\"\r\n\
            Content-Disposition: attachment; filename=\"disposition; wins.pdf\"\r\n\
            \r\n\
            two\r\n\
            --n--\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(attachments.len(), 2);
        assert_eq!(attachments[0].filename, "from-type.pdf");
        assert_eq!(attachments[1].filename, "disposition; wins.pdf");
    }

    #[test]
    fn rfc2047_encoded_filenames_are_decoded() {
        let document = b"Content-Type: multipart/mixed; boundary=\"e\"\r\n\
            \r\n\
            --e\r\n\
            Content-Type: application/pdf\r\n\
            Content-Disposition: attachment; filename=\"=?UTF-8?B?cmVwb3J0IGFudWFsLnBkZg==?=\"\r\n\
            \r\n\
            one\r\n\
            --e\r\n\
            Content-Type: application/pdf\r\n\
            Content-Disposition: attachment; filename=\"=?ISO-8859-1?Q?informe_t=E9cnico.pdf?=\"\r\n\
            \r\n\
            two\r\n\
            --e\r\n\
            Content-Type: application/pdf\r\n\
            Content-Disposition: attachment; filename=\"=?utf-8?Q?caf=C3=A9?= =?utf-8?Q?_2024.pdf?=\"\r\n\
            \r\n\
            three\r\n\
            --e--\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(
            attachments
                .iter()
                .map(|part| part.filename.as_str())
                .collect::<Vec<_>>(),
            vec![
                "report anual.pdf",
                "informe t\u{e9}cnico.pdf",
                "caf\u{e9} 2024.pdf"
            ]
        );
    }

    #[test]
    fn binary_payloads_survive_byte_for_byte() {
        // Base64 of every byte value 0x00..=0xFF, plus an 8bit part whose body
        // carries NUL, 0xFF and a latin-1 byte directly. Neither may be trimmed,
        // re-encoded or line-normalized: the structural CRLF before the
        // boundary is the only byte the extractor removes.
        let all_bytes = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t/g4eLj5OXm5+jp6uvs7e7v8PHy8/T19vf4+fr7/P3+/w==";
        let mut document = Vec::new();
        document.extend_from_slice(
            b"Content-Type: multipart/mixed; boundary=\"bin\"\r\n\r\n\
              --bin\r\n\
              Content-Type: application/octet-stream\r\n\
              Content-Transfer-Encoding: base64\r\n\
              Content-Disposition: attachment; filename=\"all.bin\"\r\n\r\n",
        );
        document.extend_from_slice(all_bytes.as_bytes());
        document.extend_from_slice(b"\r\n--bin\r\n");
        document.extend_from_slice(
            b"Content-Type: application/octet-stream; name=\"raw.bin\"\r\n\
              Content-Transfer-Encoding: 8bit\r\n\r\n",
        );
        document.extend_from_slice(&[0x00, 0x01, 0xFF, 0x80, b'l', b'a', b't', b'i', b'n', 0xE9]);
        document.extend_from_slice(b"\r\n--bin--\r\n");

        let attachments = extract_attachments(&document);
        assert_eq!(attachments.len(), 2);
        let expected: Vec<u8> = (0..=255).collect();
        assert_eq!(attachments[0].bytes, expected);
        assert_eq!(
            attachments[1].bytes,
            vec![0x00, 0x01, 0xFF, 0x80, b'l', b'a', b't', b'i', b'n', 0xE9]
        );
    }

    #[test]
    fn quoted_printable_attachment_decodes_without_losing_bytes() {
        let document = b"Content-Type: multipart/mixed; boundary=\"qp\"\r\n\
            \r\n\
            --qp\r\n\
            Content-Type: text/csv; name=\"datos.csv\"\r\n\
            Content-Transfer-Encoding: quoted-printable\r\n\
            Content-Disposition: attachment; filename=\"datos.csv\"\r\n\
            \r\n\
            nombre;valor\r\n\
            caf=C3=A9;1\r\n\
            linea dos=3D2\r\n\
            --qp--\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(attachments.len(), 1);
        assert_eq!(attachments[0].content_type, "text/csv");
        assert_eq!(
            attachments[0].bytes,
            b"nombre;valor\r\ncaf\xC3\xA9;1\r\nlinea dos=2".to_vec()
        );
    }

    #[test]
    fn nested_multiparts_yield_their_attachments_in_depth_first_order() {
        let document = b"Content-Type: multipart/mixed; boundary=\"out\"\r\n\
            \r\n\
            --out\r\n\
            Content-Type: multipart/related; boundary=\"rel\"\r\n\
            \r\n\
            --rel\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <p><img src=\"cid:logo\"></p>\r\n\
            --rel\r\n\
            Content-Type: image/png; name=\"logo.png\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            Content-Disposition: inline; filename=\"logo.png\"\r\n\
            \r\n\
            iVBORw==\r\n\
            --rel--\r\n\
            --out\r\n\
            Content-Type: multipart/mixed; boundary=\"in\"\r\n\
            \r\n\
            --in\r\n\
            Content-Type: application/zip; name=\"docs.zip\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            Content-Disposition: attachment; filename=\"docs.zip\"\r\n\
            \r\n\
            UEsDBA==\r\n\
            --in--\r\n\
            --out--\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(
            attachments
                .iter()
                .map(|part| {
                    (
                        part.ordinal,
                        part.filename.as_str(),
                        part.content_type.as_str(),
                    )
                })
                .collect::<Vec<_>>(),
            vec![
                (0, "logo.png", "image/png"),
                (1, "docs.zip", "application/zip")
            ]
        );
        assert_eq!(attachments[0].bytes, b"\x89PNG".to_vec());
        assert_eq!(attachments[1].bytes, b"PK\x03\x04".to_vec());
    }

    #[test]
    fn missing_boundary_or_plain_documents_yield_no_attachments() {
        let no_boundary = b"Content-Type: multipart/mixed\r\n\
            \r\n\
            --x\r\n\
            Content-Type: application/pdf\r\n\
            \r\n\
            JVBERi0=\r\n\
            --x--\r\n";
        assert!(extract_attachments(no_boundary).is_empty());

        let no_delimiters = b"Content-Type: multipart/mixed; boundary=\"never\"\r\n\
            \r\n\
            Content-Type: application/pdf\r\n\
            \r\n\
            JVBERi0=\r\n";
        assert!(extract_attachments(no_delimiters).is_empty());

        assert!(extract_attachments(b"Subject: plain\r\n\r\nhello").is_empty());
        assert!(extract_attachments(b"").is_empty());
    }

    #[test]
    fn truncated_multipart_still_keeps_the_dangling_part() {
        let document = b"Content-Type: multipart/mixed; boundary=\"t\"\r\n\
            \r\n\
            --t\r\n\
            Content-Type: application/pdf; name=\"dangling.pdf\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            JVBERi0=\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(attachments.len(), 1);
        assert_eq!(attachments[0].filename, "dangling.pdf");
        assert_eq!(attachments[0].bytes, b"%PDF-".to_vec());
    }

    #[test]
    fn explicit_text_attachment_and_inline_cid_image_are_attachments() {
        let document = b"Content-Type: multipart/mixed; boundary=\"c\"\r\n\
            \r\n\
            --c\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            body\r\n\
            --c\r\n\
            Content-Type: text/plain; name=\"notas.txt\"\r\n\
            Content-Disposition: attachment; filename=\"notas.txt\"\r\n\
            \r\n\
            adjunto\r\n\
            --c\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <p>body</p>\r\n\
            --c\r\n\
            Content-Type: image/png; name=\"pixel.png\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            Content-Disposition: inline\r\n\
            Content-ID: <pixel@example.net>\r\n\
            \r\n\
            iVBORw==\r\n\
            --c--\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(
            attachments
                .iter()
                .map(|part| (part.filename.as_str(), part.content_type.as_str()))
                .collect::<Vec<_>>(),
            vec![("notas.txt", "text/plain"), ("pixel.png", "image/png")],
            "body text is not an attachment; an explicit text attachment is"
        );
        assert_eq!(attachments[0].bytes, b"adjunto".to_vec());
        assert_eq!(attachments[1].bytes, b"\x89PNG".to_vec());
    }

    #[test]
    fn message_rfc822_part_is_one_attachment_with_the_embedded_message() {
        let document = b"Content-Type: multipart/mixed; boundary=\"f\"\r\n\
            \r\n\
            --f\r\n\
            Content-Type: message/rfc822\r\n\
            Content-Disposition: attachment; filename=\"reenviado.eml\"\r\n\
            \r\n\
            Subject: inner\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            forwarded words\r\n\
            --f\r\n\
            Content-Type: application/pdf; name=\"dt.pdf\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            JVBERi0=\r\n\
            --f--\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(attachments.len(), 2);
        assert_eq!(attachments[0].ordinal, 0);
        assert_eq!(attachments[0].filename, "reenviado.eml");
        assert_eq!(attachments[0].content_type, "message/rfc822");
        assert_eq!(
            attachments[0].bytes,
            b"Subject: inner\r\nContent-Type: text/plain\r\n\r\nforwarded words".to_vec(),
            "the embedded message is the attachment, not a container to split"
        );
        assert_eq!(attachments[1].filename, "dt.pdf");
    }

    #[test]
    fn multipart_encrypted_yields_no_bogus_attachments() {
        let document = b"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"pgp\"\r\n\
            \r\n\
            --pgp\r\n\
            Content-Type: application/pgp-encrypted\r\n\
            \r\n\
            Version: 1\r\n\
            --pgp\r\n\
            Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
            Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\
            \r\n\
            -----BEGIN PGP MESSAGE-----\r\n\
            hQEMA\r\n\
            -----END PGP MESSAGE-----\r\n\
            --pgp--\r\n";
        assert!(
            extract_attachments(document).is_empty(),
            "PGP/MIME armor is not a user attachment"
        );
    }

    #[test]
    fn multipart_signed_signature_part_is_not_an_attachment() {
        let document = b"Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"s\"\r\n\
            \r\n\
            --s\r\n\
            Content-Type: application/pdf; name=\"real.pdf\"\r\n\
            Content-Disposition: attachment; filename=\"real.pdf\"\r\n\
            \r\n\
            pdf\r\n\
            --s\r\n\
            Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n\
            \r\n\
            -----BEGIN PGP SIGNATURE-----\r\n\
            sig\r\n\
            -----END PGP SIGNATURE-----\r\n\
            --s--\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(attachments.len(), 1);
        assert_eq!(attachments[0].filename, "real.pdf");
    }

    #[test]
    fn parts_without_a_name_get_a_deterministic_fallback_filename() {
        let document = b"Content-Type: multipart/mixed; boundary=\"u\"\r\n\
            \r\n\
            --u\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            AAEC\r\n\
            --u\r\n\
            Content-Type: image/png\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            iVBORw==\r\n\
            --u--\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(
            attachments
                .iter()
                .map(|part| part.filename.as_str())
                .collect::<Vec<_>>(),
            vec!["part-0.bin", "part-1.png"]
        );
    }

    #[test]
    fn filename_path_components_are_stripped() {
        let document = b"Content-Type: multipart/mixed; boundary=\"p\"\r\n\
            \r\n\
            --p\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"../../etc/passwd\"\r\n\
            \r\n\
            one\r\n\
            --p\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"..\\..\\evil.exe\"\r\n\
            \r\n\
            two\r\n\
            --p--\r\n";
        let attachments = extract_attachments(document);
        assert_eq!(
            attachments
                .iter()
                .map(|part| part.filename.as_str())
                .collect::<Vec<_>>(),
            vec!["passwd", "evil.exe"]
        );
    }

    #[test]
    fn split_parts_single_part_attachment_mail_has_no_body() {
        // Gitea #196 primary case: a single-part attachment-only message (a
        // Google DMARC report zip) is one part, and it is an explicit
        // attachment the reader lists and can download. No other content can
        // be lost.
        let document = b"Received: from mail.example.org by mx.test\r\n\
            DKIM-Signature: v=1; a=rsa-sha256; d=google.com; b=abc\r\n\
            Content-Type: application/zip; name=\"google.com!example.com!123.zip\"\r\n\
            Content-Disposition: attachment; filename=\"google.com!example.com!123.zip\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            UEsDBAoAAAAAAA==\r\n";
        let (text, html) = split_parts(document);
        assert!(text.is_none(), "got {text:?}");
        assert!(html.is_none(), "got {html:?}");
    }

    #[test]
    fn split_parts_single_part_attachment_without_disposition_keeps_verbatim() {
        // Rule 4: without an explicit Content-Disposition: attachment the part
        // is not an attachment the reader lists; keep the wire verbatim.
        let document = b"Content-Type: application/zip; name=\"report.zip\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            UEsDBAoAAAAAAA==\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(text.as_deref(), Some(expected));
        assert!(html.is_none());
    }

    #[test]
    fn split_parts_single_part_text_plain_attachment_still_shows_text() {
        // Rule 3: text/plain is a body type the reader shows even when the
        // sender marked it as an attachment.
        let document = b"Content-Type: text/plain; charset=utf-8\r\n\
            Content-Disposition: attachment; filename=\"notes.txt\"\r\n\
            \r\n\
            readable text\r\n";
        let (text, html) = split_parts(document);
        assert_eq!(text.as_deref(), Some("readable text"));
        assert!(html.is_none());
    }

    #[test]
    fn split_parts_multipart_attachment_only_keeps_verbatim() {
        // Rule 2: the gate is deliberately narrow. Multipart attachment-only
        // mail keeps the baseline verbatim fallback; that is not a regression.
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: application/zip; name=\"report.zip\"\r\n\
            Content-Disposition: attachment; filename=\"report.zip\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            UEsDBAoAAAAAAA==\r\n\
            --m--\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(text.as_deref(), Some(expected));
        assert!(html.is_none());

        // Even when the sender puts an attachment disposition on the multipart
        // container itself, rule 2 keeps the document verbatim: only a
        // single-part document is eligible.
        let container_attachment = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            Content-Disposition: attachment; filename=\"report.zip\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: application/zip; name=\"report.zip\"\r\n\
            Content-Disposition: attachment; filename=\"report.zip\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            UEsDBAoAAAAAAA==\r\n\
            --m--\r\n";
        let (text, html) = split_parts(container_attachment);
        let expected = std::str::from_utf8(container_attachment).expect("UTF-8 wire");
        assert_eq!(text.as_deref(), Some(expected));
        assert!(html.is_none());
    }

    #[test]
    fn split_parts_keeps_verbatim_when_a_non_body_text_part_has_content() {
        // Rule 2: a multipart document keeps the verbatim fallback, so a
        // text/calendar part the body walk does not render as text/plain or
        // text/html stays reachable.
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: text/calendar; charset=utf-8\r\n\
            \r\n\
            BEGIN:VCALENDAR\r\n\
            END:VCALENDAR\r\n\
            --m\r\n\
            Content-Type: application/zip; name=\"report.zip\"\r\n\
            Content-Disposition: attachment; filename=\"report.zip\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            UEsDBAoAAAAAAA==\r\n\
            --m--\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "a non-body text part must keep the verbatim fallback"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
    }

    #[test]
    fn split_parts_keeps_verbatim_when_an_inline_non_text_part_has_content() {
        // Rule 2: a multipart document keeps the verbatim fallback, so an
        // inline application/xhtml+xml body part is never hidden behind the
        // attachment list.
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: application/xhtml+xml; charset=utf-8\r\n\
            \r\n\
            <html><body>report</body></html>\r\n\
            --m\r\n\
            Content-Type: application/zip; name=\"report.zip\"\r\n\
            Content-Disposition: attachment; filename=\"report.zip\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            UEsDBAoAAAAAAA==\r\n\
            --m--\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "an inline non-text body part must keep the verbatim fallback"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
    }

    #[test]
    fn split_parts_keeps_verbatim_for_inline_json_body_with_pdf_attachment() {
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: application/json; charset=utf-8\r\n\
            \r\n\
            {\"report\":\"ok\"}\r\n\
            --m\r\n\
            Content-Type: application/pdf; name=\"report.pdf\"\r\n\
            Content-Disposition: attachment; filename=\"report.pdf\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            JVBERi0=\r\n\
            --m--\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "an inline JSON body part must keep the verbatim fallback"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
    }

    #[test]
    fn split_parts_explicit_text_attachment_only_has_no_body() {
        // Single-part text/csv explicitly marked as an attachment: rule 3
        // excludes only text/plain and text/html, so the reader lists it and
        // has no body.
        let document = b"Content-Type: text/csv; name=\"report.csv\"\r\n\
            Content-Disposition: attachment; filename=\"report.csv\"\r\n\
            \r\n\
            name,value\r\n\
            a,1\r\n";
        let (text, html) = split_parts(document);
        assert!(
            text.is_none(),
            "an explicit attachment is not body text: {text:?}"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
        let attachments = extract_attachments(document);
        assert_eq!(
            attachments.len(),
            1,
            "the csv must stay listed: {attachments:?}"
        );
        assert_eq!(attachments[0].filename, "report.csv");
        assert_eq!(attachments[0].content_type, "text/csv");
    }

    #[test]
    fn split_parts_inline_image_only_keeps_verbatim() {
        // Rule 4: an inline image has no explicit attachment disposition, so
        // it keeps the verbatim fallback instead of an empty body.
        let document = b"Content-Type: image/png; name=\"pixel.png\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            iVBORw==\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "an inline-only image has no explicit attachment to show"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
    }

    #[test]
    fn split_parts_single_part_blank_attachment_keeps_verbatim() {
        // Rule 5: a blank explicit attachment has no content to show, so the
        // verbatim fallback stays.
        let document = b"Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"empty.bin\"\r\n\
            \r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "a blank explicit attachment has no content to show"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
    }

    #[test]
    fn split_parts_blank_explicit_attachment_does_not_hide_inline_xhtml() {
        // Rule 2: a multipart document keeps the verbatim fallback, so a
        // blank explicit attachment can never hide an inline xhtml part.
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"empty.bin\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: application/xhtml+xml; charset=utf-8\r\n\
            \r\n\
            <html><body>report</body></html>\r\n\
            --m--\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "a blank explicit attachment must not hide inline xhtml content"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
        let attachments = extract_attachments(document);
        assert!(
            attachments
                .iter()
                .any(|part| part.filename == "empty.bin" && part.bytes.is_empty()),
            "the blank attachment stays listed: {attachments:?}"
        );
    }

    #[test]
    fn split_parts_blank_explicit_attachment_does_not_hide_inline_calendar() {
        // Rule 2: a multipart document keeps the verbatim fallback, so a
        // blank explicit attachment can never hide an inline calendar part.
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"empty.bin\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: text/calendar; charset=utf-8\r\n\
            \r\n\
            BEGIN:VCALENDAR\r\n\
            END:VCALENDAR\r\n\
            --m--\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "a blank explicit attachment must not hide inline calendar content"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
    }

    #[test]
    fn split_parts_lone_blank_explicit_attachment_keeps_verbatim() {
        // Rules 2 and 5: a multipart with only a blank attachment keeps the
        // verbatim fallback even though the blank attachment is listed.
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"empty.bin\"\r\n\
            \r\n\
            --m--\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "a lone blank attachment has no content to show"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
        let attachments = extract_attachments(document);
        assert_eq!(
            attachments.len(),
            1,
            "the blank attachment stays listed: {attachments:?}"
        );
    }

    #[test]
    fn split_parts_explicit_message_rfc822_with_inline_xhtml_keeps_verbatim() {
        // Rule 2: a multipart carrying an explicit message/rfc822 attachment
        // and an inline xhtml part keeps the verbatim fallback.
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: message/rfc822\r\n\
            Content-Disposition: attachment; filename=\"forwarded.eml\"\r\n\
            \r\n\
            Subject: inner\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            --m\r\n\
            Content-Type: application/xhtml+xml; charset=utf-8\r\n\
            \r\n\
            <html><body>report</body></html>\r\n\
            --m--\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(text.as_deref(), Some(expected));
        assert!(html.is_none());
    }

    #[test]
    fn split_parts_malformed_multipart_keeps_verbatim() {
        // Rule 2: a multipart document keeps the verbatim fallback, including
        // a malformed nested multipart with an explicit attachment.
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: application/zip; name=\"report.zip\"\r\n\
            Content-Disposition: attachment; filename=\"report.zip\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            UEsDBAoAAAAAAA==\r\n\
            --m\r\n\
            Content-Type: multipart/mixed\r\n\
            \r\n\
            --x\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            hidden body\r\n\
            --x--\r\n\
            --m--\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "a malformed multipart must stay verbatim even when counts match"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
    }

    #[test]
    fn split_parts_depth_capped_keeps_verbatim() {
        // Rule 2: a multipart document keeps the verbatim fallback, including
        // one nested past the depth cap beside an explicit attachment.
        let mut document = String::from(
            "Content-Type: multipart/mixed; boundary=\"b0\"\r\n\r\n\
             --b0\r\n\
             Content-Type: application/zip; name=\"report.zip\"\r\n\
             Content-Disposition: attachment; filename=\"report.zip\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n\
             UEsDBAoAAAAAAA==\r\n\
             --b0\r\n\
             Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n\
             --b1\r\n",
        );
        for level in 2..64 {
            document.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"b{level}\"\r\n\r\n--b{level}\r\n"
            ));
        }
        document.push_str("Content-Type: text/plain\r\n\r\ncore\r\n");
        for level in (1..64).rev() {
            document.push_str(&format!("--b{level}--\r\n"));
        }
        document.push_str("--b0--\r\n");
        let (text, html) = split_parts(document.as_bytes());
        assert_eq!(
            text.as_deref(),
            Some(document.as_str()),
            "a depth-capped parse must stay verbatim even when counts match"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
    }

    #[test]
    fn split_parts_pgp_mime_keeps_verbatim() {
        // Rule 2: multipart/encrypted keeps the verbatim fallback beside an
        // explicit attachment.
        let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
            \r\n\
            --m\r\n\
            Content-Type: application/zip; name=\"report.zip\"\r\n\
            Content-Disposition: attachment; filename=\"report.zip\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            UEsDBAoAAAAAAA==\r\n\
            --m\r\n\
            Content-Type: multipart/encrypted; boundary=\"pgp\"\r\n\
            \r\n\
            --pgp\r\n\
            Content-Type: application/pgp-encrypted\r\n\
            \r\n\
            --pgp--\r\n\
            --m--\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "PGP/MIME must stay verbatim even when counts match"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
    }

    // ------------------------------------------- streaming blank predicate

    fn old_full_decode_verdict(body: &[u8], cte: Option<&str>) -> bool {
        old_full_decode_verdict_with_charset(body, cte, None)
    }

    fn old_full_decode_verdict_with_charset(
        body: &[u8],
        cte: Option<&str>,
        charset: Option<&str>,
    ) -> bool {
        let decoded = decode_cte(body, cte);
        charset_to_string(&decoded, charset).trim().is_empty()
    }

    #[test]
    fn decoded_body_is_blank_classifies_empty_and_identity_whitespace() {
        assert!(decoded_body_is_blank(b"", None));
        assert!(decoded_body_is_blank(b"", Some("base64")));
        assert!(decoded_body_is_blank(b"", Some("quoted-printable")));
        assert!(decoded_body_is_blank(b"", Some("7bit")));
        assert!(decoded_body_is_blank(b" \t\r\n", None));
        assert!(decoded_body_is_blank(b" \t\r\n", Some("7bit")));
        assert!(decoded_body_is_blank(b" \t\r\n", Some("8bit")));
        assert!(decoded_body_is_blank(b" \t\r\n", Some("binary")));
        assert!(!decoded_body_is_blank(b"body", None));
        assert!(!decoded_body_is_blank(b"body", Some("7bit")));
    }

    #[test]
    fn decoded_body_is_blank_classifies_base64_spaces_and_padding() {
        // "ICAg" is three spaces; "IA==" and "ICA=" are one and two spaces
        // with canonical padding; the line-wrapped form exercises skipping.
        assert!(decoded_body_is_blank(b"ICAg", Some("base64")));
        assert!(decoded_body_is_blank(b"IA==", Some("base64")));
        assert!(decoded_body_is_blank(b"ICA=", Some("base64")));
        assert!(decoded_body_is_blank(b"IC\r\nAg", Some("base64")));
        assert!(decoded_body_is_blank(b" \r\n\t", Some("base64")));
        assert!(decoded_body_is_blank(b"!!!!", Some("base64")));
    }

    #[test]
    fn decoded_body_is_blank_classifies_base64_zip_magic_as_non_blank() {
        // PK\x03\x04 is the start of a zip attachment.
        assert!(!decoded_body_is_blank(b"UEsDBAoAAAAAAA==", Some("base64")));
        assert!(!decoded_body_is_blank(b"UEsDBA==", Some("base64")));
        assert!(!decoded_body_is_blank(
            b"SG9sYSBkZSBsYSBwcnVlYmE=",
            Some("base64")
        ));
    }

    #[test]
    fn decoded_body_is_blank_classifies_quoted_printable() {
        assert!(decoded_body_is_blank(b"   \r\n", Some("quoted-printable")));
        assert!(decoded_body_is_blank(
            b"  =\r\n  ",
            Some("quoted-printable")
        ));
        assert!(decoded_body_is_blank(
            b"=20=09=0D=0A",
            Some("quoted-printable")
        ));
        assert!(!decoded_body_is_blank(
            b"caf=C3=A9",
            Some("quoted-printable")
        ));
        assert!(!decoded_body_is_blank(b"a", Some("quoted-printable")));
    }

    #[test]
    fn decoded_body_is_blank_unknown_cte_matches_full_decode_path() {
        for (body, cte) in [
            (&b" \t\r\n"[..], Some("x-unknown")),
            (&b"content"[..], Some("x-unknown")),
            (&b"   "[..], Some("x-unknown")),
            (&b"===="[..], Some("x-unknown")),
            (&b""[..], Some("x-unknown")),
        ] {
            assert_eq!(
                decoded_body_is_blank(body, cte),
                old_full_decode_verdict(body, cte),
                "unknown CTE must match full decode for {body:?}"
            );
        }
    }

    #[test]
    fn decoded_body_is_blank_padding_only_matches_old_verdict() {
        // The empty input is the only padding-only input that decodes to
        // nothing. "====" is invalid canonical base64, so the old full decode
        // falls back to the raw body bytes, which are non-blank; the streaming
        // predicate must keep that exact verdict.
        assert!(decoded_body_is_blank(b"", Some("base64")));
        assert_eq!(
            decoded_body_is_blank(b"====", Some("base64")),
            old_full_decode_verdict(b"====", Some("base64"))
        );
        assert!(!decoded_body_is_blank(b"====", Some("base64")));
    }

    #[test]
    fn decoded_body_is_blank_matches_full_decode_over_fixture_corpus() {
        let corpus: &[(&[u8], Option<&str>)] = &[
            // Empty and identity payloads.
            (b"", None),
            (b"", Some("7bit")),
            (b" ", Some("7bit")),
            (b" \t\r\n", Some("8bit")),
            (b" \t\r\n", Some("binary")),
            (b"\x0B\x0C", None),
            (b"\r\n", None),
            (b"\rX", None),
            (b"X\r", None),
            (b"\x00", None),
            (b"\x7F", None),
            (b"\x1F", None),
            (b"\xC2\xA0", None),
            (b"\xC2\x85", None),
            (b"\xE2\x80\x80", None),
            (b"\xE3\x80\x80", None),
            (b"\xFF", None),
            (b"\xC2", None),
            (b"\xE0\x80\xA0", None),
            (b"\x85", None),
            (b"\xA0", None),
            (b"body", None),
            (b"plain body", None),
            // Base64 fixtures and edge cases.
            (b"", Some("base64")),
            (b"ICAg", Some("base64")),
            (b"IA==", Some("base64")),
            (b"ICA=", Some("base64")),
            (b"IC\r\nAg", Some("base64")),
            (b" \r\n\t", Some("base64")),
            (b"!!!!", Some("base64")),
            (b"UEsDBAoAAAAAAA==", Some("base64")),
            (b"UEsDBA==", Some("base64")),
            (b"SG9sYSBkZSBsYSBwcnVlYmE=", Some("base64")),
            (b"JVBERi0=", Some("base64")),
            (b"JVBERi0xLjQK", Some("base64")),
            (b"AAEC", Some("base64")),
            (b"AwQF", Some("base64")),
            (b"iVBORw==", Some("base64")),
            (b"AA==", Some("base64")),
            (b"Cw==", Some("base64")),
            (b"DA==", Some("base64")),
            (b"Hw==", Some("base64")),
            (b"wqA=", Some("base64")),
            (b"4oCA", Some("base64")),
            (b"44CA", Some("base64")),
            (b"/w==", Some("base64")),
            (b"!!!not base64!!!", Some("base64")),
            (b"====", Some("base64")),
            (b"==", Some("base64")),
            (b"A", Some("base64")),
            (b"AA", Some("base64")),
            (b"AAA", Some("base64")),
            (b"IB==", Some("base64")),
            (b"IAA=", Some("base64")),
            (b"AAAA", Some("base64")),
            (b"AAAAAA==", Some("base64")),
            (b"AAAA====", Some("base64")),
            (b"AAA=AAAA", Some("base64")),
            (b"IA==AAAA", Some("base64")),
            (b"IA==\r\n", Some("base64")),
            (b" BASE64 ", Some("base64")),
            // Quoted-printable fixtures and edge cases.
            (b"", Some("quoted-printable")),
            (b"   \r\n", Some("quoted-printable")),
            (b"  =\r\n  ", Some("quoted-printable")),
            (b"=20=09=0D=0A", Some("quoted-printable")),
            (b"=0B=0C", Some("quoted-printable")),
            (b"=\r\n", Some("quoted-printable")),
            (b"=\n", Some("quoted-printable")),
            (b"=20", Some("quoted-printable")),
            (b"=09", Some("quoted-printable")),
            (b"=0D=0A", Some("quoted-printable")),
            (b"=C2=A0", Some("quoted-printable")),
            (b"=E2=80=80", Some("quoted-printable")),
            (b"=00", Some("quoted-printable")),
            (b"=FF", Some("quoted-printable")),
            (b"=ZZ", Some("quoted-printable")),
            (b"= ", Some("quoted-printable")),
            (b"=", Some("quoted-printable")),
            (b"=2", Some("quoted-printable")),
            (b"caf=C3=A9", Some("quoted-printable")),
            (b"line one=\r\nline two=0Aend", Some("quoted-printable")),
            (b"<p>Hola=2C qu=C3=A9 tal</p>", Some("quoted-printable")),
            (
                b"nombre;valor\r\ncaf=C3=A9;1\r\nlinea dos=3D2",
                Some("quoted-printable"),
            ),
            (b" Quoted-Printable ", Some("quoted-printable")),
            // Unknown CTE tokens fall back to the full decode path.
            (b"", Some("x-unknown")),
            (b" \t\r\n", Some("x-unknown")),
            (b"body", Some("x-unknown")),
            (b"ICAg", Some("x-unknown")),
            (b"====", Some("x-unknown")),
            (b"", Some("")),
            (b"body", Some("")),
            (b" ", Some("7BIT")),
        ];
        for (body, cte) in corpus {
            assert_eq!(
                decoded_body_is_blank(body, *cte),
                old_full_decode_verdict(body, *cte),
                "body={body:?} cte={cte:?}"
            );
        }
    }

    #[test]
    fn decoded_body_is_blank_matches_full_decode_for_every_charset() {
        let charsets = [
            None,
            Some("utf-8"),
            Some("iso-8859-1"),
            Some("latin1"),
            Some("windows-1252"),
        ];
        let bodies: &[&[u8]] = &[
            b"",
            b" \t\r\n",
            b"\x85",
            b"\xA0",
            b"\xC2\xA0",
            b"\xC2\x85",
            b"\xE2\x80\x80",
            b"\xE3\x80\x80",
            b"\xFF",
            b"\x00",
            b"\x0B",
            b"\x0C",
            b" \xA0 ",
            b" \x85 ",
            b"body",
        ];
        let ctes = [
            None,
            Some("base64"),
            Some("quoted-printable"),
            Some("8bit"),
            Some("x-unknown"),
        ];
        for charset in charsets {
            for body in bodies {
                for cte in ctes {
                    assert_eq!(
                        decoded_body_is_blank_with_charset(body, cte, charset),
                        old_full_decode_verdict_with_charset(body, cte, charset),
                        "body={body:?} cte={cte:?} charset={charset:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn split_parts_single_part_whitespace_base64_attachment_keeps_verbatim() {
        let document = b"Content-Type: application/zip; name=\"blank.zip\"\r\n\
            Content-Disposition: attachment; filename=\"blank.zip\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            IA==\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "a whitespace-only base64 attachment has no content to show"
        );
        assert!(html.is_none(), "no html part exists: {html:?}");
    }
}
