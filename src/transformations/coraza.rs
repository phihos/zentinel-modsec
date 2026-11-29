//! The transformations Coraza answers differently from ModSecurity.
//!
//! Each works on the bytes of a value: its text method reads the bytes the
//! text stands for and gives the result as text again, in which a byte that
//! is not UTF-8 is its stand-in character (crate::bytes).

use super::{unicode_bestfit, Transformation};
use std::borrow::Cow;
use std::sync::Arc;

/// What a transformation does to bytes. Only the value itself is returned
/// borrowed.
type Apply = for<'a> fn(&'a [u8]) -> Cow<'a, [u8]>;

/// A transformation given by what it does to bytes.
struct Bytewise {
    name: &'static str,
    apply: Apply,
}

impl Transformation for Bytewise {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        match (self.apply)(&crate::bytes::request_bytes(input)) {
            Cow::Borrowed(_) => Cow::Borrowed(input),
            Cow::Owned(bytes) => Cow::Owned(crate::bytes::text_from_vec(bytes)),
        }
    }

    fn name(&self) -> &'static str {
        self.name
    }
}

/// `output`, or `input` itself when the transformation changed nothing.
fn unless_unchanged(input: &[u8], output: Vec<u8>) -> Cow<'_, [u8]> {
    if output == input {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(output)
    }
}

/// The transformation Coraza has under `name`, if it differs from the one
/// [`create_transformation`](super::create_transformation) gives.
pub(super) fn create(name: &str) -> Option<Arc<dyn Transformation>> {
    let (name, apply): (_, Apply) = match name.to_ascii_lowercase().as_str() {
        "urldecodeuni" => ("urlDecodeUni", url_decode_uni),
        "base64decode" => ("base64Decode", |input| {
            unless_unchanged(input, base64_decode(input, false))
        }),
        "base64decodeext" => ("base64DecodeExt", |input| {
            unless_unchanged(input, base64_decode(input, true))
        }),
        "cssdecode" => ("cssDecode", css_decode),
        "jsdecode" => ("jsDecode", js_decode),
        "md5" => ("md5", |input| {
            use md5::Digest;
            Cow::Owned(md5::Md5::digest(input).to_vec())
        }),
        "sha1" => ("sha1", |input| {
            use sha1::Digest;
            Cow::Owned(sha1::Sha1::digest(input).to_vec())
        }),
        "sha256" => ("sha256", |input| {
            use sha2::Digest;
            Cow::Owned(sha2::Sha256::digest(input).to_vec())
        }),
        "compresswhitespace" => ("compressWhitespace", compress_whitespace),
        "normalizepath" | "normalisepath" => {
            ("normalizePath", |input| normalize_path(input, false))
        }
        "normalizepathwin" | "normalisepathwin" => {
            ("normalizePathWin", |input| normalize_path(input, true))
        }
        _ => return None,
    };
    Some(Arc::new(Bytewise { name, apply }))
}

/// The number the hexadecimal digits write, if all of them are digits.
fn hex(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0u32, |value, &digit| {
        let digit = char::from(digit).to_digit(16)?;
        value.checked_mul(16)?.checked_add(digit)
    })
}

fn is_space(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == 0x0b
}

/// The byte a code point without a best-fit mapping decodes to: its low
/// byte, or the ASCII character of a fullwidth form.
fn low_byte(code: u32) -> u8 {
    if (0xff01..=0xff5e).contains(&code) {
        (code - 0xfee0) as u8
    } else {
        code as u8
    }
}

/// `urlDecodeUni`: a `%uHHHH` escape is one byte, the ASCII character the
/// code point is mapped to best (code page 20127) or else its low byte.
fn url_decode_uni(input: &[u8]) -> Cow<'_, [u8]> {
    let Some(first) = memchr::memchr2(b'%', b'+', input) else {
        return Cow::Borrowed(input);
    };
    let mut out = Vec::with_capacity(input.len());
    out.extend_from_slice(&input[..first]);
    let mut i = first;
    while i < input.len() {
        if input[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if input[i] == b'%' {
            if i + 5 < input.len() && matches!(input[i + 1], b'u' | b'U') {
                if let Some(code) = hex(&input[i + 2..i + 6]) {
                    out.push(unicode_bestfit::ascii(code).unwrap_or_else(|| low_byte(code)));
                    i += 6;
                    continue;
                }
            }
            if i + 2 < input.len() {
                if let Some(code) = hex(&input[i + 1..i + 3]) {
                    out.push(code as u8);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(input[i]);
        i += 1;
    }
    unless_unchanged(input, out)
}

/// `base64Decode` and, `forgiving`, `base64DecodeExt`: what decodes up to
/// the first padding character is kept, digits that do not fill a group
/// included. A byte that is no digit ends the value, or is skipped by the
/// forgiving decoder, which also reads the URL-safe alphabet.
fn base64_decode(input: &[u8], forgiving: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut count = 0;
    let mut bits = 0u32;
    for &byte in input {
        if byte == b'=' {
            break;
        }
        if matches!(byte, b'\r' | b'\n') {
            continue;
        }
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'-' if forgiving => 62,
            b'_' if forgiving => 63,
            _ if forgiving => continue,
            _ => break,
        };
        bits = (bits << 6) | u32::from(digit);
        count += 1;
        if count == 4 {
            out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
            bits = 0;
            count = 0;
        }
    }
    match count {
        2 => out.push((bits >> 4) as u8),
        3 => out.extend_from_slice(&[(bits >> 10) as u8, (bits >> 2) as u8]),
        _ => {}
    }
    out
}

/// `cssDecode`: an escape of up to six hexadecimal digits is its character
/// in UTF-8, U+FFFD for 0 and for a number that is no character, and the
/// ASCII character for a fullwidth form.
fn css_decode(input: &[u8]) -> Cow<'_, [u8]> {
    if !input.contains(&b'\\') {
        return Cow::Borrowed(input);
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'\\' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let Some(&next) = input.get(i + 1) else {
            break;
        };
        let end = i
            + 1
            + input[i + 1..]
                .iter()
                .take(6)
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
        if end > i + 1 {
            let code = hex(&input[i + 1..end]).expect("up to six hexadecimal digits");
            let code = if (0xff01..=0xff5e).contains(&code) {
                code - 0xfee0
            } else {
                code
            };
            let character = char::from_u32(code)
                .filter(|&c| c != '\0')
                .unwrap_or('\u{fffd}');
            out.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
            i = end + usize::from(input.get(end).is_some_and(|&b| is_space(b)));
            continue;
        }
        if next != b'\n' {
            out.push(next);
        }
        i += 2;
    }
    unless_unchanged(input, out)
}

/// `jsDecode`: `\uHHHH` and `\u{H...}` are one byte, the low byte of the
/// code point or the ASCII character of a fullwidth form.
fn js_decode(input: &[u8]) -> Cow<'_, [u8]> {
    if !input.contains(&b'\\') {
        return Cow::Borrowed(input);
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'\\' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let Some(&next) = input.get(i + 1) else {
            out.push(b'\\');
            break;
        };
        if next == b'u' && input.get(i + 2) == Some(&b'{') {
            if let Some(close) = input[i + 3..].iter().position(|&b| b == b'}') {
                let end = i + 3 + close;
                if let Some(code) = hex(&input[i + 3..end]).filter(|_| (1..=6).contains(&close)) {
                    out.push(low_byte(code));
                    i = end + 1;
                    continue;
                }
            }
        }
        if next == b'x' && i + 3 < input.len() {
            if let Some(code) = hex(&input[i + 2..i + 4]) {
                out.push(code as u8);
                i += 4;
                continue;
            }
        }
        if next == b'u' && i + 5 < input.len() {
            if let Some(code) = hex(&input[i + 2..i + 6]) {
                out.push(low_byte(code));
                i += 6;
                continue;
            }
        }
        if matches!(next, b'0'..=b'7') {
            let max = if next > b'3' { 2 } else { 3 };
            let digits = input[i + 1..]
                .iter()
                .take(max)
                .take_while(|b| matches!(b, b'0'..=b'7'))
                .count();
            out.push(
                input[i + 1..i + 1 + digits]
                    .iter()
                    .fold(0u32, |value, digit| value * 8 + u32::from(digit - b'0'))
                    as u8,
            );
            i += 1 + digits;
            continue;
        }
        out.push(match next {
            b'a' => 0x07,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            other => other,
        });
        i += 2;
    }
    unless_unchanged(input, out)
}

/// `compressWhitespace`: the whitespace of Latin-1, which is the ASCII
/// whitespace, U+0085 and U+00A0, and no other Unicode space. A byte 0xA0
/// that is not part of a character is a no-break space as well.
fn compress_whitespace(input: &[u8]) -> Cow<'_, [u8]> {
    let mut output = Vec::new();
    let mut copied = 0;
    let mut previous_space_end = None;
    let mut space_at = |start: usize, width: usize| {
        let adjacent = previous_space_end == Some(start);
        previous_space_end = Some(start + width);
        if adjacent || input[start] != b' ' {
            output.extend_from_slice(&input[copied..start]);
            if !adjacent {
                output.push(b' ');
            }
            copied = start + width;
        }
    };

    let mut offset = 0;
    for chunk in input.utf8_chunks() {
        for (index, ch) in chunk.valid().char_indices() {
            if matches!(ch, ' ' | '\t'..='\r' | '\u{85}' | '\u{a0}') {
                space_at(offset + index, ch.len_utf8());
            }
        }
        offset += chunk.valid().len();
        for &byte in chunk.invalid() {
            if byte == 0xa0 {
                space_at(offset, 1);
            }
            offset += 1;
        }
    }

    if copied == 0 {
        return Cow::Borrowed(input);
    }
    output.extend_from_slice(&input[copied..]);
    Cow::Owned(output)
}

/// `normalizePath` and, `windows`, `normalizePathWin`: the path as Go's
/// `filepath.Clean` leaves it, empty where that is the current directory,
/// and with a separator at its end if the value had one, so `/` is `//`.
fn normalize_path(input: &[u8], windows: bool) -> Cow<'_, [u8]> {
    let separator = |byte: &u8| *byte == b'/' || (windows && *byte == b'\\');
    let needs_cleaning = input == b"/"
        || (windows && input.contains(&b'\\'))
        || input.windows(2).any(|pair| pair == b"//")
        || input
            .split(|b| *b == b'/')
            .any(|part| matches!(part, b"." | b".."));
    if !needs_cleaning {
        return Cow::Borrowed(input);
    }

    let absolute = separator(&input[0]);
    let mut components: Vec<&[u8]> = Vec::new();
    for part in input.split(separator) {
        match part {
            b"" | b"." => {}
            b".." if components.last().is_some_and(|last| *last != b"..") => {
                components.pop();
            }
            b".." if absolute => {}
            _ => components.push(part),
        }
    }
    let mut result = Vec::with_capacity(input.len());
    if absolute {
        result.push(b'/');
    }
    for (i, part) in components.iter().enumerate() {
        if i > 0 {
            result.push(b'/');
        }
        result.extend_from_slice(part);
    }
    if !result.is_empty() && input.last().is_some_and(separator) {
        result.push(b'/');
    }
    unless_unchanged(input, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(name: &str, input: &[u8]) -> Vec<u8> {
        let transformation = create(name).expect("a transformation that differs");
        assert!(transformation.name().eq_ignore_ascii_case(name));
        transformation.transform_bytes(input).unwrap().into_owned()
    }

    #[test]
    fn only_the_transformations_that_differ_are_created() {
        for name in ["urlDecode", "hexDecode", "lowercase", "urlEncode", "none"] {
            assert!(create(name).is_none(), "{name}");
        }
        assert_eq!(
            create("normalisePathWin").unwrap().name(),
            "normalizePathWin"
        );
        assert_eq!(create("BASE64DECODEEXT").unwrap().name(), "base64DecodeExt");
    }

    #[test]
    fn url_decode_uni_maps_an_escaped_code_point_to_one_byte() {
        for (input, decoded) in [
            (&b"%u2018%u201C%u00A0"[..], &b"'\" "[..]),
            (b"%uFF1Cscript%UFF1e", b"<script>"),
            (b"%u4e00%u0000%uFF5F", b"\0\0_"),
            (b"%uZZZZ%u12", b"%uZZZZ%u12"),
            (b"%FF%00+%2B%4", b"\xff\0 +%4"),
            ("\u{2018}".as_bytes(), "\u{2018}".as_bytes()),
        ] {
            assert_eq!(bytes("urlDecodeUni", input), decoded);
        }
        let t = create("urlDecodeUni").unwrap();
        assert_eq!(t.transform("%u00e9%41"), "eA");
        assert_eq!(t.transform("%ff"), "\u{f7ff}");
        assert!(matches!(t.transform("plain"), Cow::Borrowed(_)));
        assert!(matches!(
            t.transform_bytes(b"100%").unwrap(),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn base64_decoders_keep_what_decodes() {
        for (input, decoded) in [
            (&b"YWJj??ZGVm"[..], &b"abc"[..]),
            (b"YQ", b"a"),
            (b"YWI", b"ab"),
            (b"YWJj\r\nZGVm", b"abcdef"),
            (b"YQ==YWJj", b"a"),
            (b"_wCA", b""),
            (b"/wCA", b"\xff\0\x80"),
        ] {
            assert_eq!(bytes("base64Decode", input), decoded);
        }
        for (input, decoded) in [
            (&b"YWJj??ZGVm"[..], &b"abcdef"[..]),
            (b"/w.\xffCA", b"\xff\0\x80"),
            (b"_wCA", b"\xff\0\x80"),
            (b"YQ==YWJj", b"a"),
        ] {
            assert_eq!(bytes("base64DecodeExt", input), decoded);
        }
    }

    #[test]
    fn css_escapes_are_utf8_characters() {
        for (input, decoded) in [
            (&br"\ff"[..], &b"\xc3\xbf"[..]),
            (br"\0", b"\xef\xbf\xbd"),
            (br"\110000\d800", b"\xef\xbf\xbd\xef\xbf\xbd"),
            (br"\1f37a", b"\xf0\x9f\x8d\xba"),
            (br"\ff1c", b"<"),
            (br"\q", b"q"),
            (b"a\\\n", b"a"),
            (b"a\\", b"a"),
            (b"\\41\x0bb\\42  c", b"AbB c"),
            (b"\xff\\ff", b"\xff\xc3\xbf"),
        ] {
            assert_eq!(bytes("cssDecode", input), decoded);
        }
    }

    #[test]
    fn js_escapes_of_code_points_are_one_byte() {
        for (input, decoded) in [
            (&br"\u{ff1c}"[..], &b"<"[..]),
            (br"\u{110000}", b"\0"),
            (br"\u{}\u{1234567}", b"u{}u{1234567}"),
            (br"\uff1c\u4e00\u00e9", b"<\0\xe9"),
            (br"\q", b"q"),
            (br"\777\101\18", b"?7A\x018"),
            (br"\xff\x4", b"\xffx4"),
            (br"\a\b\f\n\r\t\v", b"\x07\x08\x0c\n\r\t\x0b"),
            (b"a\\", b"a\\"),
        ] {
            assert_eq!(bytes("jsDecode", input), decoded);
        }
    }

    #[test]
    fn digests_are_their_bytes() {
        assert_eq!(
            bytes("md5", b"hello"),
            hex::decode("5d41402abc4b2a76b9719d911017c592").unwrap()
        );
        assert_eq!(
            bytes("sha1", b"hello"),
            hex::decode("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d").unwrap()
        );
        assert_eq!(bytes("sha256", b"\xff").len(), 32);
    }

    #[test]
    fn compress_whitespace_preserves_unicode_boundaries_and_latin1_separators() {
        let transform = create("compressWhitespace").unwrap();
        let text = "Å\u{85}\u{a0}你\u{2003}à";
        assert_eq!(transform.transform(text), "Å 你\u{2003}à");
        assert_eq!(
            transform.transform_bytes(text.as_bytes()).unwrap().as_ref(),
            "Å 你\u{2003}à".as_bytes(),
        );
        for (input, expected) in [
            (
                &b"a\xff\xc2\x85\xa0\t\xc2\xa0\xffb"[..],
                &b"a\xff \xffb"[..],
            ),
            (&b"\x85\xe0\xa0"[..], &b"\x85\xe0 "[..]),
            (b"a \t\n b  c", b"a b c"),
        ] {
            assert_eq!(transform.transform_bytes(input).unwrap().as_ref(), expected);
        }
        for input in ["two words", "Åà你\u{2003}書"] {
            assert!(matches!(transform.transform(input), Cow::Borrowed(_)));
            assert!(matches!(
                transform.transform_bytes(input.as_bytes()).unwrap(),
                Cow::Borrowed(_)
            ));
        }
    }

    #[test]
    fn path_cleaning_preserves_relative_parents_and_trailing_separators() {
        for (input, expected) in [
            ("/a/b/../c", "/a/c"),
            ("/a//b/./c", "/a/b/c"),
            ("../blue", "../blue"),
            ("../../a/../blue/", "../../blue/"),
            ("/../blue", "/blue"),
            ("a/../", ""),
            ("/", "//"),
        ] {
            for name in ["normalizePath", "normalizePathWin"] {
                let transform = create(name).unwrap();
                assert_eq!(transform.transform(input), expected);
                assert_eq!(bytes(name, input.as_bytes()), expected.as_bytes());
            }
        }
        assert_eq!(bytes("normalizePath", br"a\b\c"), br"a\b\c");
        assert_eq!(bytes("normalizePathWin", b"..\\a\\..\\b\xff"), b"../b\xff");
        for (input, expected) in [
            ("/.git/config", "/.git/config"),
            (r"C:\temp\..\Windows\win.ini", "C:/Windows/win.ini"),
            (r"a\b/c", "a/b/c"),
        ] {
            assert_eq!(
                create("normalizePathWin").unwrap().transform(input),
                expected
            );
        }
    }
}
