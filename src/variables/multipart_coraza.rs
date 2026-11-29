//! The `multipart/form-data` request body processor of a ruleset compiled
//! with `CompileOptions::coraza_multipart`.
//!
//! The default processor (`super::multipart`) follows libmodsecurity v3.
//! Coraza reads a body with Go's `mime/multipart` and fills the collections
//! differently, and a ruleset written for it expects that reading: `FILES`
//! and `FILES_NAMES` hold their values under the empty key, `FILES_SIZES` is
//! keyed by filename, `FILES_COMBINED_SIZE` counts form fields as well, part
//! header names are in canonical capitalization, parameters are read as
//! tokens and quoted strings with RFC 2231 extended and continued values
//! resolved, a part without a name is kept under the empty name, and
//! quoted-printable content is decoded.
//!
//! Names, part headers and part contents are read from the original bytes.
//! Syntax an origin may read differently is recorded as a strictness flag
//! rather than silently accepted.
use super::collection::HashMapCollection;
use std::collections::{HashMap, HashSet};

/// What the processor extracted from one body.
#[derive(Default)]
pub(super) struct Multipart {
    /// Form fields: part name to content.
    pub fields: HashMapCollection,
    /// File parts: every reading of the client's filename, under the empty
    /// name.
    pub files: HashMapCollection,
    /// File parts: the part name, under the empty name.
    pub file_names: HashMapCollection,
    /// File parts: each reading of the filename to the content length.
    pub file_sizes: HashMapCollection,
    /// Every part: part name to each header line.
    pub headers: HashMapCollection,
    /// Every part: part name to part name.
    pub names: HashMapCollection,
    /// Every part with a filename: part name to every reading of it.
    pub filenames: HashMapCollection,
    /// Content bytes of all file parts and form fields, without framing.
    pub combined_size: u64,
    /// The body is malformed, truncated or open to more than one reading.
    pub strict: bool,
    /// A part repeated a header, or a header repeated a parameter.
    pub duplicate: bool,
    /// An extended parameter value was quoted.
    pub invalid_quoting: bool,
    /// Why processing stopped before the end of the body.
    pub error: Option<String>,
    /// The Content-Type named a usable boundary.
    pub has_boundary: bool,
}

#[derive(Clone)]
struct Parameter {
    key: Vec<u8>,
    value: Vec<u8>,
    quoted: bool,
    raw_quoted: Option<Vec<u8>>,
}
#[derive(Default)]
struct Parameters {
    media: Vec<u8>,
    values: Vec<Parameter>,
    lookup: HashMap<Vec<u8>, usize>,
    malformed: bool,
    duplicate: bool,
}
impl Parameters {
    fn get(&self, key: &[u8]) -> Option<&Parameter> {
        self.lookup.get(key).map(|&index| &self.values[index])
    }

    /// The value of a parameter after RFC 2231 resolution: an extended
    /// `key*` wins over continuations `key*0`, `key*1*`…, which win over the
    /// plain `key`.
    fn standard_value(&self, key: &[u8]) -> Option<Vec<u8>> {
        let plain = self.get(key).map(|parameter| parameter.value.clone());
        let mut encoded = key.to_vec();
        encoded.push(b'*');
        if let Some(parameter) = self.get(&encoded) {
            return extended_value(&parameter.value).or(plain);
        }
        let mut output = Vec::new();
        let mut present = false;
        for index in 0..self.values.len() {
            let mut piece = encoded.clone();
            piece.extend_from_slice(index.to_string().as_bytes());
            if let Some(parameter) = self.get(&piece) {
                output.extend_from_slice(&parameter.value);
            } else {
                piece.push(b'*');
                let Some(parameter) = self.get(&piece) else {
                    break;
                };
                let decoded = if index == 0 {
                    extended_value(&parameter.value)
                } else {
                    let (value, invalid) = percent_decode(&parameter.value);
                    (!invalid).then_some(value)
                };
                // Later continuation pieces are kept even when this encoded
                // piece is invalid; omitting them could hide a dangerous name.
                if let Some(decoded) = decoded {
                    output.extend_from_slice(&decoded);
                }
            }
            present = true;
        }
        if present {
            Some(output)
        } else {
            plain
        }
    }
}

fn extended_value(value: &[u8]) -> Option<Vec<u8>> {
    let mut parts = value.splitn(3, |&byte| byte == b'\'');
    let charset = parts.next()?;
    let _language = parts.next()?;
    let value = parts.next()?;
    if !charset.eq_ignore_ascii_case(b"utf-8") && !charset.eq_ignore_ascii_case(b"us-ascii") {
        return None;
    }
    let (value, invalid) = percent_decode(value);
    (!invalid).then_some(value)
}

/// The reading of a quoted parameter that unquotes every quoted pair,
/// including the backslashes [`parameters`] preserves for Windows paths.
fn raw_parameter_value(parameter: &Parameter) -> Vec<u8> {
    let Some(raw) = &parameter.raw_quoted else {
        return parameter.value.clone();
    };
    let mut value = Vec::with_capacity(raw.len());
    let mut position = 0;
    while position < raw.len() {
        if raw[position] == b'\\' && position + 1 < raw.len() {
            position += 1;
        }
        value.push(raw[position]);
        position += 1;
    }
    value
}

fn trim(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &value[start..end]
}
fn token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}
fn special(byte: u8) -> bool {
    b"()<>@,;:\\\"/[]?=".contains(&byte)
}

fn parameters(raw: &[u8]) -> Parameters {
    let mut parsed = Parameters::default();
    let end = raw
        .iter()
        .position(|&byte| byte == b';')
        .unwrap_or(raw.len());
    parsed.media = trim(&raw[..end]).to_ascii_lowercase();
    let valid_media = parsed
        .media
        .split(|&byte| byte == b'/')
        .all(|piece| !piece.is_empty() && piece.iter().all(|&byte| token(byte)));
    if !valid_media || parsed.media.iter().filter(|&&byte| byte == b'/').count() > 1 {
        parsed.malformed = true;
    }
    let mut position = end;
    while position < raw.len() {
        if raw[position] != b';' {
            parsed.malformed = true;
            break;
        }
        position += 1;
        while raw.get(position).is_some_and(u8::is_ascii_whitespace) {
            position += 1;
        }
        if position == raw.len() {
            break;
        }
        let start = position;
        while raw.get(position).is_some_and(|&byte| token(byte)) {
            position += 1;
        }
        if start == position {
            parsed.malformed = true;
            break;
        }
        let key = raw[start..position].to_ascii_lowercase();
        while raw.get(position).is_some_and(u8::is_ascii_whitespace) {
            position += 1;
        }
        if raw.get(position) != Some(&b'=') {
            parsed.malformed = true;
            break;
        }
        position += 1;
        while raw.get(position).is_some_and(u8::is_ascii_whitespace) {
            position += 1;
        }
        let quoted = raw.get(position) == Some(&b'"');
        let quoted_start = position + 1;
        let mut value = Vec::new();
        if quoted {
            position += 1;
            let mut closed = false;
            while let Some(&byte) = raw.get(position) {
                position += 1;
                if byte == b'"' {
                    closed = true;
                    break;
                }
                if matches!(byte, b'\r' | b'\n') {
                    break;
                }
                if byte == b'\\' && raw.get(position).is_some_and(|&byte| special(byte)) {
                    value.push(raw[position]);
                    position += 1;
                } else {
                    value.push(byte);
                }
            }
            if !closed {
                parsed.malformed = true;
                break;
            }
        } else {
            let start = position;
            while raw.get(position).is_some_and(|&byte| token(byte)) {
                position += 1;
            }
            if start == position {
                parsed.malformed = true;
                break;
            }
            value.extend_from_slice(&raw[start..position]);
        }
        if let Some(&index) = parsed.lookup.get(&key) {
            parsed.duplicate = true;
            if parsed.values[index].value != value {
                parsed.malformed = true;
            }
        } else {
            parsed.lookup.insert(key.clone(), parsed.values.len());
        }
        let raw_quoted = quoted.then(|| raw[quoted_start..position - 1].to_vec());
        parsed.values.push(Parameter {
            key,
            value,
            quoted,
            raw_quoted,
        });
        while raw.get(position).is_some_and(u8::is_ascii_whitespace) {
            position += 1;
        }
        if position < raw.len() && raw[position] != b';' {
            parsed.malformed = true;
            break;
        }
    }
    parsed
}

#[derive(Clone, Copy)]
struct Boundary {
    position: usize,
    after: usize,
    closing: bool,
    crlf: bool,
    terminated: bool,
}
fn boundary_at(body: &[u8], delimiter: &[u8], position: usize) -> Option<Boundary> {
    if position > 0 && body[position - 1] != b'\n' {
        return None;
    }
    let mut after = position + delimiter.len();
    let closing = body.get(after..)?.starts_with(b"--");
    if closing {
        after += 2;
    }
    while matches!(body.get(after), Some(b' ' | b'\t')) {
        after += 1;
    }
    let crlf = body.get(after..)?.starts_with(b"\r\n");
    let terminated = crlf || body.get(after) == Some(&b'\n');
    if crlf {
        after += 2;
    } else if body.get(after) == Some(&b'\n') {
        after += 1;
    } else if !closing || after != body.len() {
        return None;
    }
    Some(Boundary {
        position,
        after,
        closing,
        crlf,
        terminated,
    })
}
fn next_boundary(
    body: &[u8],
    delimiter: &[u8],
    finder: &memchr::memmem::Finder<'_>,
    start: usize,
    style: Option<bool>,
) -> Option<Boundary> {
    let mut from = start;
    while from < body.len() {
        let position = from + finder.find(&body[from..])?;
        if let Some(boundary) = boundary_at(body, delimiter, position) {
            let matching_prefix = style
                .is_none_or(|crlf| !crlf || position == 0 || body[..position].ends_with(b"\r\n"));
            // LF framing is adopted only from the first opening delimiter.
            let matching_suffix = match style {
                None => !boundary.closing || boundary.crlf || !boundary.terminated,
                Some(crlf) => boundary.crlf == crlf || (boundary.closing && !boundary.terminated),
            };
            if matching_prefix && matching_suffix {
                return Some(boundary);
            }
        }
        from = position + delimiter.len();
    }
    None
}

#[derive(Debug)]
enum HeaderError {
    Eof,
    Malformed(&'static str),
}
fn line(body: &[u8], position: usize) -> (&[u8], usize, bool) {
    if let Some(end) = memchr::memchr(b'\n', &body[position..]) {
        let end = position + end;
        let value = body[position..end]
            .strip_suffix(b"\r")
            .unwrap_or(&body[position..end]);
        (value, end + 1, true)
    } else {
        (&body[position..], body.len(), false)
    }
}
fn canonical_name(name: &[u8]) -> Result<Vec<u8>, HeaderError> {
    if name.is_empty() || name.iter().any(|&byte| !token(byte) && byte != b' ') {
        return Err(HeaderError::Malformed("invalid multipart header name"));
    }
    let mut name = name.to_vec();
    if !name.contains(&b' ') {
        let mut upper = true;
        for byte in &mut name {
            *byte = if upper {
                byte.to_ascii_uppercase()
            } else {
                byte.to_ascii_lowercase()
            };
            upper = *byte == b'-';
        }
    }
    Ok(name)
}
/// One part header, with a folded value joined onto a single line.
struct Header {
    /// The name in canonical `Content-Type` capitalization.
    name: Vec<u8>,
    value: Vec<u8>,
}
fn read_headers(body: &[u8], mut position: usize) -> Result<(Vec<Header>, usize), HeaderError> {
    let mut headers: Vec<Header> = Vec::new();
    let start = position;
    loop {
        if position == body.len() {
            return Err(HeaderError::Eof);
        }
        let (raw, after, terminated) = line(body, position);
        position = after;
        if raw.is_empty() {
            if !terminated {
                return Err(HeaderError::Eof);
            }
            return Ok((headers, position));
        }
        // Validate before trimming and unfolding, which must not erase invalid
        // control bytes at the beginning/end of a value or continuation line.
        if raw
            .iter()
            .any(|&byte| (byte < 32 && byte != b'\t') || byte == 127)
        {
            return Err(HeaderError::Malformed("invalid multipart header value"));
        }
        if raw.starts_with(b" ") || raw.starts_with(b"\t") {
            let Some(header) = headers.last_mut() else {
                return Err(HeaderError::Malformed(
                    "multipart header starts with whitespace",
                ));
            };
            header.value.push(b' ');
            header.value.extend_from_slice(trim(raw));
        } else {
            let Some(colon) = raw.iter().position(|&byte| byte == b':') else {
                return Err(HeaderError::Malformed(
                    "multipart header is missing a colon",
                ));
            };
            let name = canonical_name(&raw[..colon])?;
            headers.push(Header {
                name,
                value: trim(&raw[colon + 1..]).to_vec(),
            });
        }
        if headers.len() > 10000 || position - start > 10 * 1024 * 1024 {
            return Err(HeaderError::Malformed(
                "multipart headers exceed processing limits",
            ));
        }
        if !terminated {
            return Err(HeaderError::Eof);
        }
    }
}
fn percent_decode(value: &[u8]) -> (Vec<u8>, bool) {
    let mut output = Vec::with_capacity(value.len());
    let mut invalid = false;
    let mut position = 0;
    while position < value.len() {
        if value[position] == b'%' {
            if let Some(pair) = value.get(position + 1..position + 3) {
                if let (Some(hi), Some(lo)) = (hex(pair[0]), hex(pair[1])) {
                    output.push(hi * 16 + lo);
                    position += 3;
                    continue;
                }
            }
            invalid = true;
        }
        output.push(value[position]);
        position += 1;
    }
    (output, invalid)
}
fn hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

/// Decode quoted-printable content with the permissive rules of Go's
/// `quotedprintable.Reader`.
fn quoted_printable(content: &[u8]) -> Result<Vec<u8>, String> {
    let mut output = Vec::with_capacity(content.len());
    for raw in content.split_inclusive(|&byte| byte == b'\n') {
        let has_lf = raw.ends_with(b"\n");
        let has_crlf = raw.ends_with(b"\r\n");
        // Go's decoder reads one line with a 4096-byte bufio.Reader.
        if raw.len() > 4096 || (raw.len() == 4096 && !has_lf) {
            return Err("quoted-printable line exceeds the 4096 bytes Go reads at once".into());
        }
        let end = raw
            .iter()
            .rposition(|byte| !matches!(byte, b'\n' | b'\r' | b' ' | b'\t'))
            .map_or(0, |position| position + 1);
        let mut line = &raw[..end];
        let soft = line.ends_with(b"=");
        if soft {
            line = &line[..line.len() - 1];
            let after = &raw[end..];
            let suffix = after
                .iter()
                .position(|byte| !matches!(byte, b' ' | b'\t'))
                .map_or(&b""[..], |position| &after[position..]);
            let valid_suffix = suffix.starts_with(b"\n")
                || suffix.starts_with(b"\r\n")
                || (suffix.is_empty() && !line.is_empty());
            if !valid_suffix {
                return Err("invalid bytes after quoted-printable soft break".into());
            }
        }
        let mut position = 0;
        while position < line.len() {
            let byte = line[position];
            if byte == b'=' {
                if let Some(pair) = line.get(position + 1..position + 3) {
                    if let (Some(hi), Some(lo)) = (hex(pair[0]), hex(pair[1])) {
                        output.push(hi * 16 + lo);
                        position += 3;
                        continue;
                    }
                }
                // Malformed hex inside a line is a literal '=' in Go.
                if !line
                    .get(position + 1)
                    .is_some_and(|byte| !matches!(byte, b'\r' | b'\n'))
                {
                    return Err("truncated quoted-printable escape".into());
                }
            } else if (byte < 32 && !matches!(byte, b'\t' | b'\r' | b'\n')) || byte == 127 {
                return Err("invalid unescaped quoted-printable control byte".into());
            }
            output.push(byte);
            position += 1;
        }
        if !soft && has_lf {
            if has_crlf {
                output.push(b'\r');
            }
            output.push(b'\n');
        }
    }
    Ok(output)
}

fn process_part(parsed: &mut Multipart, mut headers: Vec<Header>, content: &[u8]) {
    // Go's mime/multipart, which Coraza reads parts with, decodes
    // quoted-printable content and removes the header that announced it.
    // Other encodings stay opaque.
    let transfer_decoded = headers
        .iter()
        .find(|header| header.name == b"Content-Transfer-Encoding")
        .is_some_and(|header| header.value.eq_ignore_ascii_case(b"quoted-printable"));
    if transfer_decoded {
        headers.retain(|header| header.name != b"Content-Transfer-Encoding");
    }
    let mut seen = HashSet::new();
    if headers.iter().any(|header| !seen.insert(&header.name)) {
        parsed.duplicate = true;
        parsed.strict = true;
    }
    // The first Content-Disposition decides; a repeated one is flagged above.
    let parameters = headers
        .iter()
        .find(|header| header.name == b"Content-Disposition")
        .filter(|header| !header.value.is_empty())
        .map(|header| parameters(&header.value));
    let valid = parameters
        .as_ref()
        .filter(|parameters| !parameters.malformed);
    if let Some(parameters) = &parameters {
        if parameters.malformed {
            parsed.strict = true;
            parsed.duplicate |= parameters.duplicate;
        }
    }
    // A part without a usable name is kept under the empty name: dropping it
    // would hide its content from every rule.
    let name = valid
        .filter(|parameters| parameters.media == b"form-data")
        .and_then(|parameters| parameters.standard_value(b"name"))
        .unwrap_or_default();
    for header in headers {
        // The name in canonical capitalization, as Go's reader gives it.
        let line = [header.name.as_slice(), b": ", &header.value].concat();
        parsed.headers.add_bytes(&name, line);
    }
    parsed.names.add_bytes(&name, &name);
    let mut filename = valid
        .and_then(|parameters| parameters.standard_value(b"filename"))
        .unwrap_or_default();
    // A second reading of the filename, where the header allows one.
    let mut alternative = Vec::new();
    if let Some(parameters) = valid {
        let continuation = parameters.values.iter().any(|parameter| {
            parameter
                .key
                .strip_prefix(b"filename*")
                .is_some_and(|suffix| {
                    let suffix = suffix.strip_suffix(b"*").unwrap_or(suffix);
                    !suffix.is_empty() && suffix.iter().all(u8::is_ascii_digit)
                })
        });
        if continuation {
            parsed.strict = true;
            if let Some(plain) = parameters.get(b"filename") {
                let raw = raw_parameter_value(plain);
                if !filename.is_empty() && filename != raw {
                    alternative = filename;
                }
                filename = raw;
            }
        }
        if let Some(extended) = parameters.get(b"filename*") {
            if extended.quoted {
                parsed.invalid_quoting = true;
                parsed.strict = true;
            }
            let raw = raw_parameter_value(extended);
            let mut split = raw.splitn(3, |&byte| byte == b'\'');
            if let (Some(_charset), Some(_language), Some(value)) =
                (split.next(), split.next(), split.next())
            {
                let (decoded, invalid_escape) = percent_decode(value);
                if invalid_escape {
                    parsed.strict = true;
                }
                alternative = parameters
                    .get(b"filename")
                    .map(raw_parameter_value)
                    .filter(|plain| !plain.is_empty() && plain != &decoded)
                    .unwrap_or_default();
                filename = decoded;
            } else {
                parsed.strict = true;
            }
        }
    }
    if filename.is_empty() {
        filename = std::mem::take(&mut alternative);
    }
    let readings: Vec<Vec<u8>> = [filename, alternative]
        .into_iter()
        .filter(|reading| !reading.is_empty())
        .collect();
    for reading in &readings {
        parsed.filenames.add_bytes(&name, reading);
    }
    let decoded = if transfer_decoded {
        match quoted_printable(content) {
            Ok(value) => Some(value),
            Err(error) => {
                parsed.strict = true;
                parsed.error = Some(error);
                return;
            }
        }
    } else {
        None
    };
    let content = decoded.as_deref().unwrap_or(content);
    let size = content.len();
    // Coraza counts the content of form fields as well.
    parsed.combined_size += size as u64;
    if readings.is_empty() {
        parsed.fields.add_bytes(name, content);
    } else {
        parsed.file_names.add_bytes(b"", name);
        for reading in readings {
            parsed.file_sizes.set_bytes(&reading, size.to_string());
            parsed.files.add_bytes(b"", reading);
        }
    }
}

/// Process `body` with the boundary the `content_type` header value names.
pub(super) fn parse(body: &[u8], content_type: &[u8]) -> Multipart {
    let mut parsed = Multipart::default();
    let params = parameters(content_type);
    let boundary = params
        .standard_value(b"boundary")
        .filter(|value| !value.is_empty());
    let Some(boundary) =
        boundary.filter(|_| !params.malformed && params.media.starts_with(b"multipart/"))
    else {
        parsed.strict = true;
        parsed.error = Some("multipart Content-Type has no valid boundary".into());
        return parsed;
    };
    parsed.has_boundary = true;
    let mut delimiter = b"--".to_vec();
    delimiter.extend_from_slice(&boundary);
    let finder = memchr::memmem::Finder::new(&delimiter);
    let Some(mut boundary) = next_boundary(body, &delimiter, &finder, 0, None) else {
        parsed.strict = true;
        parsed.error = Some("multipart body has no opening boundary".into());
        return parsed;
    };
    let style = boundary.crlf;
    while !boundary.closing {
        let (headers, start) = match read_headers(body, boundary.after) {
            Ok(value) => value,
            Err(error) => {
                parsed.strict = true;
                parsed.error = Some(match error {
                    HeaderError::Eof => "multipart headers ended unexpectedly".into(),
                    HeaderError::Malformed(error) => error.into(),
                });
                break;
            }
        };
        match next_boundary(body, &delimiter, &finder, start, Some(style)) {
            Some(next) => {
                let framing = if style { 2 } else { 1 };
                let end = next.position.saturating_sub(framing).max(start);
                process_part(&mut parsed, headers, &body[start..end]);
                if parsed.error.is_some() {
                    break;
                }
                boundary = next;
            }
            None => {
                // The closing delimiter never came. What arrived is still
                // inspected, and the truncation is flagged.
                process_part(&mut parsed, headers, &body[start..]);
                parsed.strict = true;
                break;
            }
        }
    }
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::variables::ByteCollection;

    /// The values under `key`, as the bytes received.
    fn values(collection: &HashMapCollection, key: &[u8]) -> Vec<Vec<u8>> {
        collection
            .get_bytes(key)
            .unwrap_or_default()
            .into_iter()
            .map(|value| value.into_owned())
            .collect()
    }

    const CONTENT_TYPE: &[u8] = b"multipart/form-data; boundary=B";

    /// A body of one part with this Content-Disposition value and content.
    fn body(disposition: &[u8], content: &[u8]) -> Vec<u8> {
        let mut body = b"--B\r\nContent-Disposition: ".to_vec();
        body.extend_from_slice(disposition);
        body.extend_from_slice(b"\r\n\r\n");
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n--B--\r\n");
        body
    }

    fn part(disposition: &[u8], content: &[u8]) -> Multipart {
        let parsed = parse(&body(disposition, content), CONTENT_TYPE);
        assert_eq!(parsed.error, None);
        parsed
    }

    #[test]
    fn quoted_semicolons_stay_in_field_and_file_names() {
        let parsed = part(br#"form-data; name="fi;le"; filename="a;b.txt""#, b"abc");
        assert_eq!(values(&parsed.files, b""), [b"a;b.txt".as_slice()]);
        assert_eq!(values(&parsed.file_names, b""), [b"fi;le".as_slice()]);
        assert_eq!(values(&parsed.file_sizes, b"a;b.txt"), [b"3".as_slice()]);
        assert!(!parsed.strict);
    }

    #[test]
    fn quoted_pairs_decode_quotes_and_keep_windows_paths() {
        let parsed = part(br#"form-data; name="f"; filename="a\"b.txt""#, b"abc");
        assert_eq!(values(&parsed.files, b""), [b"a\"b.txt".as_slice()]);
        let parsed = part(
            br#"form-data; name="f"; filename="C:\dir\file.txt""#,
            b"abc",
        );
        assert_eq!(values(&parsed.files, b""), [br"C:\dir\file.txt".as_slice()]);
    }

    #[test]
    fn names_and_contents_keep_bytes_that_are_not_utf8() {
        let parsed = part(b"form-data; name=\"f\xff\"", b"\xff\x00abc");
        assert_eq!(
            values(&parsed.fields, b"f\xff"),
            [b"\xff\x00abc".as_slice()]
        );
    }

    #[test]
    fn a_boundary_inside_a_line_does_not_end_the_part() {
        let content = b"abc--Bxyz\r\nabc\r\n--Bxmore";
        let parsed = part(br#"form-data; name="f""#, content);
        assert_eq!(values(&parsed.fields, b"f"), [content.as_slice()]);
    }

    #[test]
    fn an_empty_filename_is_a_field_and_a_missing_name_is_kept() {
        let parsed = part(br#"form-data; name="f"; filename="""#, b"abc");
        assert_eq!(values(&parsed.fields, b"f"), [b"abc".as_slice()]);
        // The content of a form field counts.
        assert_eq!(parsed.combined_size, 3);
        let parsed = part(b"form-data", b"abc");
        assert_eq!(values(&parsed.fields, b""), [b"abc".as_slice()]);
    }

    #[test]
    fn an_extended_filename_is_listed_before_the_plain_one() {
        let parsed = part(
            br#"form-data; name="f"; filename="safe.txt"; filename*=iso-8859-1'en'evil%3B%FF.txt"#,
            b"abc",
        );
        let readings = [b"evil;\xff.txt".as_slice(), b"safe.txt".as_slice()];
        assert_eq!(values(&parsed.files, b""), readings);
        assert_eq!(values(&parsed.filenames, b"f"), readings);
        assert_eq!(values(&parsed.file_names, b""), [b"f".as_slice()]);
        for reading in readings {
            assert_eq!(values(&parsed.file_sizes, reading), [b"3".as_slice()]);
        }
        assert_eq!(parsed.combined_size, 3);
    }

    #[test]
    fn a_quoted_extended_filename_is_read_and_flagged() {
        let parsed = part(
            br#"form-data; name="f"; filename*="utf-8''evil%3B.txt""#,
            b"abc",
        );
        assert_eq!(values(&parsed.files, b""), [b"evil;.txt".as_slice()]);
        assert!(parsed.invalid_quoting && parsed.strict);
    }

    #[test]
    fn filename_continuations_are_reassembled_and_flagged() {
        let parsed = part(
            br#"form-data; name="f"; filename="plain.txt"; filename*0*=utf-8''evil%3B; filename*1*=.txt"#,
            b"abc",
        );
        assert_eq!(
            values(&parsed.files, b""),
            [b"plain.txt".as_slice(), b"evil;.txt".as_slice()]
        );
        assert!(parsed.strict);
    }

    #[test]
    fn extended_and_continued_part_names_are_resolved() {
        for disposition in [
            br#"form-data; name="plain"; name*=utf-8''evil%3Bfield"#.as_slice(),
            br#"form-data; name*0="evil;"; name*1="field""#.as_slice(),
        ] {
            let parsed = part(disposition, b"abc");
            assert_eq!(
                values(&parsed.names, b"evil;field"),
                [b"evil;field".as_slice()]
            );
        }
        // A charset that cannot be decoded leaves the plain parameter.
        let parsed = part(
            br#"form-data; name="plain"; name*=iso-8859-1''evil%3Bfield"#,
            b"abc",
        );
        assert!(parsed.names.get_bytes(b"plain").is_some());
    }

    #[test]
    fn part_headers_are_unfolded_and_named_in_canonical_capitalization() {
        let parsed = parse(
            b"--B\r\ncontent-disposition: form-data;\r\n\tname=\"f\"\r\nX-A:  b\r\n\r\nabc\r\n--B--\r\n",
            CONTENT_TYPE,
        );
        assert_eq!(
            values(&parsed.headers, b"f"),
            [
                b"Content-Disposition: form-data; name=\"f\"".as_slice(),
                b"X-A: b".as_slice()
            ]
        );
        assert!(!parsed.strict);
    }

    #[test]
    fn quoted_printable_content_is_decoded_and_loses_its_header() {
        let body = b"--B\r\nContent-Disposition: form-data; name=\"f\"\r\ncontent-transfer-encoding: quoted-printable\r\n\r\natt=61ck\r\n--B--\r\n";
        let parsed = parse(body, CONTENT_TYPE);
        assert_eq!(values(&parsed.fields, b"f"), [b"attack".as_slice()]);
        assert_eq!(
            values(&parsed.headers, b"f"),
            [b"Content-Disposition: form-data; name=\"f\"".as_slice()]
        );
        assert_eq!(parsed.combined_size, 6);
    }

    #[test]
    fn a_repeated_header_keeps_the_first_and_is_flagged() {
        let parsed = parse(
            b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\ncontent-disposition: form-data; name=\"f\"; filename=\"b\"\r\n\r\nabc\r\n--B--\r\n",
            CONTENT_TYPE,
        );
        assert_eq!(values(&parsed.files, b""), [b"a".as_slice()]);
        assert!(parsed.duplicate && parsed.strict);
    }

    #[test]
    fn a_truncated_body_is_inspected_and_flagged() {
        let parsed = parse(
            b"--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nattack",
            CONTENT_TYPE,
        );
        assert_eq!(values(&parsed.fields, b"f"), [b"attack".as_slice()]);
        assert!(parsed.strict);
        assert_eq!(parsed.error, None);
    }

    #[test]
    fn malformed_headers_stop_processing_with_an_error() {
        let mut bodies = vec![
            b"--B\r\n Content-Disposition: form-data; name=\"f\"\r\n\r\nabc\r\n--B--\r\n".to_vec(),
        ];
        // A control byte must not disappear when a folded line is trimmed.
        for control in [0, 1, 11, 12, 13, 31, 127] {
            let mut body =
                b"--B\r\nContent-Disposition: form-data; name=\"f\"\r\nX-Test: abc\r\n ".to_vec();
            body.push(control);
            body.extend_from_slice(b"\r\n\r\nattack\r\n--B--\r\n");
            bodies.push(body);
        }
        for body in bodies {
            let parsed = parse(&body, CONTENT_TYPE);
            assert!(parsed.error.is_some() && parsed.strict, "{body:?}");
        }
    }

    #[test]
    fn lf_framing_needs_an_opening_delimiter() {
        for (body, invalid) in [
            (b"--B--\n".as_slice(), true),
            (b"--B--\r\n".as_slice(), false),
            (b"--B--".as_slice(), false),
            (
                b"--B\nContent-Disposition: form-data; name=a\n\nx\n--B--\n".as_slice(),
                false,
            ),
        ] {
            let parsed = parse(body, CONTENT_TYPE);
            assert_eq!(parsed.error.is_some(), invalid, "{body:?}");
            assert_eq!(parsed.strict, invalid, "{body:?}");
        }
    }

    #[test]
    fn the_boundary_parameter_may_be_quoted_binary_or_extended() {
        let parsed = parse(
            b"--B\xff\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nattack\r\n--B\xff--\r\n",
            b"multipart/form-data; boundary=\"B\xff\"",
        );
        assert_eq!(values(&parsed.fields, b"f"), [b"attack".as_slice()]);
        let parsed = parse(
            &body(br#"form-data; name="f""#, b"attack"),
            b"multipart/form-data; boundary*=utf-8''B",
        );
        assert_eq!(values(&parsed.fields, b"f"), [b"attack".as_slice()]);
        assert!(!parsed.strict);
        let parsed = parse(b"irrelevant", b"multipart/form-data");
        assert!(!parsed.has_boundary && parsed.strict && parsed.error.is_some());
    }
}
