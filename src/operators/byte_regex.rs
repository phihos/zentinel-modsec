//! `@rx` as Coraza's RE2 matches.

use super::pattern::{byte_escapes, RegexOptions};
use super::requirements::MatchRequirements;
use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};
use once_cell::sync::OnceCell;
use regex_automata::meta::Regex;
use regex_syntax::hir::{Hir, HirKind, Look};
use std::borrow::Cow;

/// `@rx` matching as Coraza does, where [`RxOperator`](super::RxOperator)
/// matches as PCRE without UTF does. Both run over the bytes of a value.
///
/// - A pattern whose byte escapes (`\xHH`, `\x{HH}`), decoded, are not UTF-8
///   names bytes: `[\x80-\xff]` finds a byte of a UTF-8 character. Such a
///   pattern is compiled without Unicode, as `RxOperator` compiles every
///   pattern, but without the `s` and `m` flags.
/// - Any other pattern names characters: `.` and a class match a whole
///   character of a value, `\w`, `\d` and `\s` follow Unicode, case folding
///   too, and `\xe9` is the character U+00E9.
/// - `\b` and `\B` are the ASCII word boundaries, whatever the pattern says
///   about Unicode: a letter that is not ASCII is no word character next to
///   them.
/// - A match is a run of bytes and may start or end within a character.
///
/// As for `RxOperator` the syntax is validated at load and the automaton
/// built at the first value that reaches it.
pub struct ByteRxOperator {
    pattern: String,
    /// The pattern with its word boundaries rewritten. The regex is built
    /// from the tree: printed as a pattern it would lose the group of a
    /// repeated repetition (`(?:\d+)?` would read `\d+?`).
    hir: Hir,
    compiled: OnceCell<Option<Regex>>,
    requirements: MatchRequirements,
}

/// Whether the byte escapes of a pattern (`\xHH`, `\x{HH}`), decoded, leave
/// it something other than UTF-8. Such a pattern names bytes, like the
/// `\xac\xed\x00\x05` that opens a serialized Java object, and not the
/// code points of the same numbers.
fn names_raw_bytes(pattern: &str) -> bool {
    let input = pattern.as_bytes();
    let mut decoded = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'\\' && i + 3 < input.len() && input[i + 1] == b'x' {
            let digits = if input[i + 2] == b'{' {
                input[i + 3..]
                    .iter()
                    .position(|&b| b == b'}')
                    .map(|n| (i + 3..i + 3 + n, i + 4 + n))
            } else {
                Some((i + 2..i + 4, i + 4))
            };
            let byte = digits.and_then(|(digits, next)| {
                let hex = std::str::from_utf8(&input[digits]).ok()?;
                Some((u8::from_str_radix(hex, 16).ok()?, next))
            });
            if let Some((byte, next)) = byte {
                decoded.push(byte);
                i = next;
                continue;
            }
        }
        // Any other escape, an escaped backslash among them, is copied whole.
        let width = if input[i] == b'\\' { 2 } else { 1 };
        let end = (i + width).min(input.len());
        decoded.extend_from_slice(&input[i..end]);
        i = end;
    }
    std::str::from_utf8(&decoded).is_err()
}

/// Replace the Unicode word boundary assertions of `hir` by the ASCII ones.
/// Literals, classes, case folding and capture groups are left as parsed.
fn ascii_word_boundaries(hir: Hir) -> Hir {
    let looks = hir.properties().look_set();
    if !looks.contains(Look::WordUnicode) && !looks.contains(Look::WordUnicodeNegate) {
        return hir;
    }
    match hir.into_kind() {
        HirKind::Look(Look::WordUnicode) => Hir::look(Look::WordAscii),
        HirKind::Look(Look::WordUnicodeNegate) => Hir::look(Look::WordAsciiNegate),
        HirKind::Look(look) => Hir::look(look),
        HirKind::Repetition(mut repetition) => {
            repetition.sub = Box::new(ascii_word_boundaries(*repetition.sub));
            Hir::repetition(repetition)
        }
        HirKind::Capture(mut capture) => {
            capture.sub = Box::new(ascii_word_boundaries(*capture.sub));
            Hir::capture(capture)
        }
        HirKind::Concat(parts) => {
            Hir::concat(parts.into_iter().map(ascii_word_boundaries).collect())
        }
        HirKind::Alternation(parts) => {
            Hir::alternation(parts.into_iter().map(ascii_word_boundaries).collect())
        }
        HirKind::Empty => Hir::empty(),
        HirKind::Literal(literal) => Hir::literal(literal.0),
        HirKind::Class(class) => Hir::class(class),
    }
}

impl ByteRxOperator {
    /// Create the operator, validating the syntax of the pattern.
    pub fn new(pattern: &str) -> Result<Self> {
        Self::with_options(pattern, RegexOptions::default())
    }

    /// Validate `pattern` and prepare it with the flags of `options`.
    pub(crate) fn with_options(pattern: &str, options: RegexOptions) -> Result<Self> {
        let invalid = |message: String| Error::RegexCompile {
            pattern: pattern.to_string(),
            source: regex::Error::Syntax(message),
        };
        if pattern.is_empty() {
            return Err(invalid("empty pattern".to_string()));
        }
        let raw = names_raw_bytes(pattern);
        let source = if raw {
            byte_escapes(pattern)
        } else {
            Cow::Borrowed(pattern)
        };
        let hir = regex_syntax::ParserBuilder::new()
            .utf8(false)
            .unicode(!raw)
            .dot_matches_new_line(!raw)
            .multi_line(options.multi_line && !raw)
            .build()
            .parse(&source)
            .map_err(|e| invalid(e.to_string()))?;
        let hir = ascii_word_boundaries(hir);
        Ok(Self {
            pattern: pattern.to_string(),
            requirements: MatchRequirements::of(&hir),
            hir,
            compiled: OnceCell::new(),
        })
    }

    /// The compiled pattern, built at its first use. `None` when it cannot
    /// be built, which is reported once.
    fn regex(&self) -> Option<&Regex> {
        self.compiled
            .get_or_init(|| {
                // The limits `regex::bytes::Regex` builds a pattern with.
                let config = Regex::config()
                    .utf8_empty(false)
                    .nfa_size_limit(Some(10 * (1 << 20)))
                    .hybrid_cache_capacity(2 * (1 << 20));
                Regex::builder()
                    .configure(config)
                    .build_from_hir(&self.hir)
                    .inspect_err(|error| {
                        tracing::error!(
                            pattern = %self.pattern,
                            error = %error,
                            "regex could not be compiled at first use; this rule can never match"
                        );
                    })
                    .ok()
            })
            .as_ref()
    }
}

impl Operator for ByteRxOperator {
    fn minimum_match_widths(&self) -> Option<(usize, usize, usize)> {
        Some(self.requirements.widths())
    }

    fn execute(&self, value: &str) -> OperatorResult {
        // The request's bytes: a byte that was not UTF-8 as itself
        let haystack = crate::bytes::request_bytes(value);
        let haystack = &*haystack;
        if self.requirements.rule_out(haystack) {
            return OperatorResult::no_match();
        }
        let Some(regex) = self.regex() else {
            return OperatorResult::no_match();
        };
        let mut captures = regex.create_captures();
        regex.captures(haystack, &mut captures);
        if !captures.is_match() {
            return OperatorResult::no_match();
        }
        // Matched bytes back as text: a part of a character, or a byte that
        // is not UTF-8, as its stand-in (crate::bytes)
        let group = |index| {
            captures
                .get_group(index)
                .map(|span| crate::bytes::text(&haystack[span.range()]))
        };
        OperatorResult {
            matched: true,
            matched_value: group(0),
            // A group that took no part is empty.
            captures: (1..captures.group_len())
                .map(|index| group(index).unwrap_or_default())
                .collect(),
        }
    }

    fn execute_for_rule(&self, value: &str, negated: bool) -> OperatorResult {
        if !negated {
            return self.execute(value);
        }
        let haystack = crate::bytes::request_bytes(value);
        let haystack = &*haystack;
        OperatorResult {
            matched: !self.requirements.rule_out(haystack)
                && self.regex().is_some_and(|regex| regex.is_match(haystack)),
            ..OperatorResult::default()
        }
    }

    fn name(&self) -> &'static str {
        "rx"
    }

    fn supports_capture(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rx(pattern: &str) -> ByteRxOperator {
        ByteRxOperator::new(pattern).unwrap()
    }

    #[test]
    fn word_boundaries_are_ascii_and_classes_stay_unicode() {
        // `é` is a word character to `\w` and none to `\b`.
        for (pattern, value, matched) in [
            (r"\bcaf\b", "café", true),
            (r"\bcafé\b", "café", false),
            (r"é\B", "é", true),
            (r"^\w+$", "café", true),
            (r"(?i)\bÉ", "xé", true),
            (r"(?i)É\b", "éx", true),
            (r"a(?:\b|x)(\b)+b", "ab", false),
            (r"(?-u:\b)é", "é", false),
        ] {
            assert_eq!(rx(pattern).execute(value).matched, matched, "{pattern}");
        }
        // The default operator reads the same boundaries, but its classes
        // and its case folding are ASCII.
        let default = |pattern| super::super::RxOperator::new(pattern).unwrap();
        assert!(default(r"\bcaf\b").execute("café").matched);
        assert!(!default(r"^\w+$").execute("café").matched);
        assert!(!default(r"(?i)\bÉ").execute("xé").matched);
    }

    #[test]
    fn a_pattern_that_names_characters_matches_whole_characters() {
        assert!(rx("^.$").execute("é").matched);
        assert!(rx("^[^a]$").execute("\u{2019}").matched);
        let default = super::super::RxOperator::new("^.$").unwrap();
        assert!(!default.execute("é").matched);
    }

    /// `(?:\d+)?` is a repetition of a repetition, which has no group of
    /// its own in the syntax tree (CRS 920200).
    #[test]
    fn a_repeated_repetition_keeps_its_meaning() {
        for (pattern, value, matched) in [
            (r"^bytes=(?:\d+)?-", "bytes=-10", true),
            (r"^(?:a+)?$", "", true),
            (r"^(?:a*)+$", "aa", true),
            (r"^(?:a+?)?b", "aab", true),
            (r"^(?:a{2}){2}$", "aaa", false),
            (r"\b(?:\d+)?-\b", "x 1-1", true),
        ] {
            assert_eq!(rx(pattern).execute(value).matched, matched, "{pattern}");
        }
        let lazy = rx(r"x(?:a+)?").execute("xaa");
        assert_eq!(lazy.matched_value.as_deref(), Some("xaa"));
    }

    #[test]
    fn groups_and_flags_survive_the_rewrite() {
        let op = rx(r"(?i)\b(?P<key>[a-z]+)=(\d+)?(;)\b|(z)");
        let result = op.execute("é KEY=;x");
        assert_eq!(result.matched_value.as_deref(), Some("KEY=;"));
        assert_eq!(result.captures, ["KEY", "", ";", ""]);
        let uncaptured = op.execute_rule_bytes(b"\xffkey=1;x", false).unwrap();
        assert_eq!(uncaptured.matched_value.as_deref(), Some(&b"key=1;"[..]));
        assert!(op.execute_for_rule("key=1;x", true).matched);
        assert!(!op.execute_for_rule("key", true).matched);
    }

    #[test]
    fn a_pattern_that_names_bytes_matches_them_in_text() {
        let op = rx(r"[\x80-\xff]");
        let result = op.execute_bytes("é".as_bytes()).unwrap();
        assert_eq!(result.matched_value.as_deref(), Some(&b"\xc3"[..]));
        assert!(!op.execute("e").matched);
        // One that names characters keeps matching whole characters.
        let op = rx("[à-ÿ]");
        let result = op.execute_bytes("é".as_bytes()).unwrap();
        assert_eq!(result.matched_value.as_deref(), Some("é".as_bytes()));
        assert!(!op.execute_bytes(b"\xff").unwrap().matched);
        let op = rx(r"^\xac\xed\x{00}(.)$");
        assert_eq!(
            op.execute_bytes(b"\xac\xed\0\xff").unwrap().captures,
            [b"\xff"]
        );
    }

    #[test]
    fn option_flags_apply_unless_the_pattern_names_bytes() {
        let flags = RegexOptions {
            multi_line: true,
            ..RegexOptions::default()
        };
        let text = ByteRxOperator::with_options("^a.b$", flags).unwrap();
        assert!(text.execute("x\na\nb").matched);
        // `.` matches a line feed either way, `^` after one only on request.
        assert!(rx("^a.b$").execute("a\nb").matched);
        assert!(!rx("^a.b$").execute("x\na\nb").matched);
        // A pattern that names bytes has neither flag.
        let bytes = ByteRxOperator::with_options(r"^a.b\xff?$", flags).unwrap();
        assert!(!bytes.execute("a\nb").matched);
        assert!(bytes.execute_bytes(b"a\xfeb\xff").unwrap().matched);
    }

    #[test]
    fn syntax_errors_are_load_errors_and_requirements_never_hide_a_match() {
        for pattern in ["", "(", r"\p{Missing}", r"\x{FF}("] {
            assert!(ByteRxOperator::new(pattern).is_err());
        }
        for pattern in [
            r"^foo[0-9]+$",
            r"(xx|[:])+a",
            r"(?i:K+|[éx])",
            r"(?-u:[\x80-\xff]|a-)",
            r"\b",
            r"[^a-zA-Z0-9_./:-]",
            r"(?-u:\x{FF}{2})",
            r"(?i:k)\p{Greek}",
            r"^$",
        ] {
            let op = rx(pattern);
            let regex = op.regex().unwrap();
            for first in 0..=255u8 {
                for second in [0, b'a', b'0', b'x', b'-', b'_', b':', 0xff] {
                    let value = [first, second];
                    assert_eq!(
                        op.execute_bytes(&value).unwrap().matched,
                        regex.is_match(&value),
                        "{pattern} on {value:?}"
                    );
                }
            }
        }
    }
}
