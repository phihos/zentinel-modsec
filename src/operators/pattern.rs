//! Pattern matching operators (@rx, @pm).
//!
//! Optimized with lazy regex compilation for fast rule parsing.

use super::requirements::MatchRequirements;
use super::traits::{ByteOperatorResult, Operator, OperatorResult};
use crate::error::{Error, Result};
use aho_corasick::AhoCorasick;
use once_cell::sync::OnceCell;
use regex::bytes::{Regex, RegexBuilder};

/// Regex operator (@rx) with lazy compilation.
///
/// Matched as ModSecurity matches: PCRE without its UTF flag and with DOTALL
/// (`Regex::Regex` in libmodsecurity v3). The pattern runs over the value's
/// bytes, so `\xe2\x80\x99` in a CRS pattern is the three bytes of `’`
/// rather than U+00E2 and two control characters; `\w`, `\d`, `\s`, `\b` and
/// `(?i)` are ASCII; and `.` is any byte, a newline included. A byte the
/// decoders kept because it was not UTF-8 is matched as that byte
/// (crate::bytes). A pattern that only Unicode mode can express (`\p{L}`, a
/// class of non-ASCII characters) is compiled in Unicode mode, still over the
/// value's bytes and with DOTALL.
///
/// The pattern's *syntax* is validated when the rule is loaded, but the
/// automaton is only built on first use — CRS defines hundreds of regex rules
/// and most requests exercise few of them.
///
/// The distinction matters: an invalid pattern must be a load error. If it
/// were discovered at match time there would be nothing useful to do about it,
/// and the rule would silently never match — a dead rule that looks alive.
pub struct RxOperator {
    pattern_str: String,
    /// `None` once compilation has been attempted and failed, so a pattern
    /// that passes syntax validation but cannot be built (an oversized
    /// program, say) is reported once rather than retried per request.
    compiled: OnceCell<Option<Regex>>,
    /// Whether the pattern needs Unicode mode (see [`parse`]).
    unicode: bool,
    /// Whether `^` and `$` also match at the line feeds within a value
    /// (`m`), unless the pattern says otherwise.
    multi_line: bool,
    /// What the pattern says every match needs, checked before the regex
    /// runs. A value it rules out never reaches the regex, so a pattern that
    /// cannot be built is reported at the first value that does.
    requirements: MatchRequirements,
}

/// What a ruleset selects for its `@rx` patterns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RegexOptions {
    /// `^` and `$` also match at the line feeds within a value (`m`),
    /// unless the pattern says otherwise.
    pub multi_line: bool,
    /// Match as Coraza's RE2 does
    /// ([`ByteRxOperator`](super::ByteRxOperator)).
    pub bytes: bool,
}

impl RxOperator {
    /// Create a new regex operator, validating the pattern's syntax.
    ///
    /// Parsing with `regex-syntax` catches every syntax error the full
    /// compiler would, without building the automaton, so loading stays fast
    /// while a malformed pattern fails loudly at load instead of turning into
    /// a rule that can never match.
    #[inline]
    pub fn new(pattern: &str) -> Result<Self> {
        Self::with_multi_line(pattern, false)
    }

    /// As [`new`](Self::new), compiled with MULTILINE as well when
    /// `multi_line` is set. A pattern can still switch it off (`(?-m)`).
    pub(crate) fn with_multi_line(pattern: &str, multi_line: bool) -> Result<Self> {
        if pattern.is_empty() {
            return Err(Error::RegexCompile {
                pattern: pattern.to_string(),
                source: regex::Error::Syntax("empty pattern".to_string()),
            });
        }

        let (hir, unicode) = parse(pattern, multi_line).map_err(|e| Error::RegexCompile {
            pattern: pattern.to_string(),
            source: regex::Error::Syntax(e),
        })?;

        Ok(Self {
            pattern_str: pattern.to_string(),
            compiled: OnceCell::new(),
            unicode,
            multi_line,
            requirements: MatchRequirements::of(&hir),
        })
    }

    /// Get or compile the regex pattern.
    ///
    /// Returns `None` if compilation failed. Syntax was already validated in
    /// [`RxOperator::new`], so reaching this is rare — a program too large to
    /// build, for instance. It is reported once, because a rule that cannot
    /// match must not do so silently.
    #[inline]
    fn get_regex(&self) -> Option<&Regex> {
        match self.compiled.get() {
            Some(compiled) => compiled.as_ref(),
            None => self.compile_regex(),
        }
    }

    /// Compile the pattern at its first use.
    #[cold]
    #[inline(never)]
    fn compile_regex(&self) -> Option<&Regex> {
        self.compiled
            .get_or_init(
                || match compile(&self.pattern_str, self.unicode, self.multi_line) {
                    Ok(regex) => Some(regex),
                    Err(e) => {
                        tracing::error!(
                            pattern = %self.pattern_str,
                            error = %e,
                            "regex could not be compiled at first use; this rule can never match"
                        );
                        None
                    }
                },
            )
            .as_ref()
    }
}

/// The pattern parsed as PCRE reads it for ModSecurity (bytes, DOTALL), and
/// `false`; or, for a pattern only Unicode mode can express, parsed in that
/// mode, and `true`. The error is Unicode mode's, as text, when neither
/// parses.
fn parse(
    pattern: &str,
    multi_line: bool,
) -> std::result::Result<(regex_syntax::hir::Hir, bool), String> {
    let parser = |unicode: bool| {
        regex_syntax::ParserBuilder::new()
            .unicode(unicode)
            .utf8(false)
            .dot_matches_new_line(true)
            .multi_line(multi_line)
            .build()
    };
    match parser(false).parse(&byte_escapes(pattern)) {
        Ok(hir) => Ok((hir, false)),
        Err(_) => parser(true)
            .parse(pattern)
            .map(|hir| (hir, true))
            .map_err(|e| e.to_string()),
    }
}

/// The pattern compiled in the mode [`parse`] chose.
fn compile(
    pattern: &str,
    unicode: bool,
    multi_line: bool,
) -> std::result::Result<Regex, regex::Error> {
    let pattern = if unicode {
        std::borrow::Cow::Borrowed(pattern)
    } else {
        byte_escapes(pattern)
    };
    RegexBuilder::new(&pattern)
        .unicode(unicode)
        .dot_matches_new_line(true)
        .multi_line(multi_line)
        .build()
}

/// Escape each `{` that does not open a counted repetition, which RE2 reads
/// as a literal brace and this crate's regex grammar rejects. Escapes,
/// Unicode classes and hex code points among them, are left as they are.
pub(crate) fn literal_braces(pattern: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    if !pattern.contains('{') {
        return Cow::Borrowed(pattern);
    }
    let mut output = String::new();
    let mut start = 0;
    let mut chars = pattern.char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        match ch {
            '\\' => {
                if let Some((_, 'p' | 'P' | 'x')) = chars.next() {
                    chars.next_if(|&(_, next)| next == '{');
                }
            }
            '{' if !starts_counted_repeat(&pattern[offset + 1..]) => {
                output.push_str(&pattern[start..offset]);
                output.push('\\');
                start = offset;
            }
            _ => {}
        }
    }
    if output.is_empty() {
        return Cow::Borrowed(pattern);
    }
    output.push_str(&pattern[start..]);
    Cow::Owned(output)
}

/// Whether the text after a `{` completes `{n}`, `{n,}` or `{n,m}`.
fn starts_counted_repeat(after_brace: &str) -> bool {
    fn after_number(s: &str) -> Option<&str> {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        (n != 0 && !(n > 1 && s.starts_with('0'))).then_some(&s[n..])
    }
    let Some(rest) = after_number(after_brace) else {
        return false;
    };
    if rest.starts_with('}') || rest.starts_with(",}") {
        return true;
    }
    rest.strip_prefix(',')
        .and_then(after_number)
        .is_some_and(|tail| tail.starts_with('}'))
}

/// The pattern with each `\x{HH}` of at most a byte's value written `\xHH`.
///
/// Without UTF, PCRE reads `\x{e2}` as the byte 0xE2, as it reads `\xe2`
/// (CRS 942430 and its siblings spell the UTF-8 of `’` as
/// `\x{e2}\x80[\x98\x99]`). The `regex` crate reads the braced form as the
/// code point U+00E2 even with Unicode mode off, which is two bytes of UTF-8.
pub(super) fn byte_escapes(pattern: &str) -> std::borrow::Cow<'_, str> {
    if !pattern.contains("\\x{") {
        return std::borrow::Cow::Borrowed(pattern);
    }
    let b = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' || i + 1 >= b.len() {
            let c = pattern[i..].chars().next().expect("on a char boundary");
            out.push(c);
            i += c.len_utf8();
            continue;
        }
        if b[i + 1] == b'x' && b.get(i + 2) == Some(&b'{') {
            if let Some(close) = b[i + 3..].iter().position(|&c| c == b'}') {
                let digits = &pattern[i + 3..i + 3 + close];
                if let Ok(byte) = u8::from_str_radix(digits, 16) {
                    if !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_hexdigit()) {
                        out.push_str(&format!("\\x{byte:02x}"));
                        i += 4 + close;
                        continue;
                    }
                }
            }
        }
        // Any other escape: both characters as they are, so an escaped
        // backslash does not start one
        out.push('\\');
        let c = pattern[i + 1..].chars().next().expect("on a char boundary");
        out.push(c);
        i += 1 + c.len_utf8();
    }
    std::borrow::Cow::Owned(out)
}

impl Operator for RxOperator {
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

        let Some(regex) = self.get_regex() else {
            return OperatorResult::no_match();
        };

        if regex.captures_len() == 1 {
            // The matched bytes back as text, as below
            return regex
                .find(haystack)
                .map_or_else(OperatorResult::no_match, |hit| {
                    OperatorResult::matched(crate::bytes::text(hit.as_bytes()))
                });
        }

        // Most values do not match. `is_match` answers that without building
        // capture slots, which `captures` allocates before it searches.
        if !regex.is_match(haystack) {
            return OperatorResult::no_match();
        }

        if let Some(captures) = regex.captures(haystack) {
            // Matched bytes back as text: a part of a character, or a byte
            // that is not UTF-8, as its stand-in (crate::bytes)
            let text = |m: regex::bytes::Match<'_>| crate::bytes::text(m.as_bytes());
            let matched_value = captures.get(0).map(text);
            let capture_groups: Vec<String> = captures
                .iter()
                .skip(1) // Skip the full match
                // A group that did not take part stays in its slot (empty), so
                // TX:2 is always the second group.
                .map(|c| c.map(text).unwrap_or_default())
                .collect();

            OperatorResult {
                matched: true,
                captures: capture_groups,
                matched_value,
            }
        } else {
            OperatorResult::no_match()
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
                && self
                    .get_regex()
                    .is_some_and(|regex| regex.is_match(haystack)),
            ..OperatorResult::default()
        }
    }

    fn execute_rule_bytes(&self, value: &[u8], capture: bool) -> Result<ByteOperatorResult> {
        Ok(self.execute_bytes(value)?.for_rule(capture))
    }

    fn name(&self) -> &'static str {
        "rx"
    }

    fn supports_capture(&self) -> bool {
        true
    }
}

/// Phrase match operator (@pm).
pub struct PmOperator {
    automaton: AhoCorasick,
    patterns: Vec<String>,
    /// Report the matched text of the value instead of the phrase.
    reports_input: bool,
}

impl PmOperator {
    /// Create a new phrase match operator from space-separated patterns.
    pub fn new(patterns_str: &str) -> Result<Self> {
        Self::listed(patterns_str.split_whitespace(), false)
    }

    /// As [`new`](Self::new), for an operator that reports the text of the
    /// value it matched, as one made [`from_dataset`](Self::from_dataset)
    /// does.
    pub(crate) fn reporting_input<'a>(patterns: impl Iterator<Item = &'a str>) -> Result<Self> {
        Self::listed(patterns, true)
    }

    fn listed<'a>(patterns: impl Iterator<Item = &'a str>, reports_input: bool) -> Result<Self> {
        let patterns: Vec<String> = patterns.map(str::to_owned).collect();

        if patterns.is_empty() {
            return Err(Error::PatternSet {
                message: "empty pattern list".to_string(),
            });
        }

        Self::build(patterns, reports_input)
    }

    /// Create a phrase match operator from dataset records. Each record is
    /// one phrase, spaces included, and a match reports the text found in
    /// the value, followed by up to nine further matches as captures.
    pub(super) fn from_dataset(records: &[String]) -> Result<Self> {
        Self::build(records.to_vec(), true)
    }

    fn build(patterns: Vec<String>, reports_input: bool) -> Result<Self> {
        // Where the matched text is reported, it is the longest phrase
        // starting at the leftmost position.
        let kind = if reports_input {
            aho_corasick::MatchKind::LeftmostLongest
        } else {
            aho_corasick::MatchKind::Standard
        };
        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(kind)
            .build(&patterns)
            .map_err(|e| Error::PatternSet {
                message: e.to_string(),
            })?;

        Ok(Self {
            automaton,
            patterns,
            reports_input,
        })
    }

    /// Create a phrase match operator from a file.
    pub fn from_file(path: &str) -> Result<Self> {
        Self::build(Self::phrases_in(path)?, false)
    }

    /// As [`from_file`](Self::from_file), for an operator that reports the
    /// text of the value it matched.
    pub(crate) fn from_file_reporting_input(path: &str) -> Result<Self> {
        Self::build(Self::phrases_in(path)?, true)
    }

    /// The phrases of a file: its lines, trimmed, without the empty ones
    /// and the comments.
    fn phrases_in(path: &str) -> Result<Vec<String>> {
        // Try the path as-is first, then common CRS locations
        let possible_paths = [
            path.to_string(),
            format!("test-rules/crs/rules/{}", path),
            format!("rules/{}", path),
        ];

        let mut content = None;
        let mut last_error = None;

        for p in &possible_paths {
            match std::fs::read_to_string(p) {
                Ok(c) => {
                    content = Some(c);
                    break;
                }
                Err(e) => {
                    last_error = Some(e);
                }
            }
        }

        let content = content.ok_or_else(|| Error::RuleFileLoad {
            path: path.into(),
            source: last_error.unwrap(),
        })?;

        // A file without a phrase is a list that matches nothing.
        Ok(content
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|s| s.to_string())
            .collect())
    }
}

impl PmOperator {
    /// The result of a dataset match: the text `first` found in the value,
    /// and up to nine further matches as captures. Kept out of `execute`,
    /// which every phrase rule runs.
    #[inline(never)]
    fn input_matches(&self, value: &str, first: aho_corasick::Match) -> OperatorResult {
        // Later matches may begin inside an earlier one.
        let mut captures = Vec::new();
        let mut start = first.start() + 1;
        while captures.len() < 9 {
            let rest = aho_corasick::Input::new(value).span(start..value.len());
            let Some(next) = self.automaton.find(rest) else {
                break;
            };
            captures.push(matched_text(value, next.range()));
            start = next.start() + 1;
        }
        OperatorResult::matched_with_captures(matched_text(value, first.range()), captures)
    }
}

/// The bytes of `value` in `range` as text. A match found from a byte offset
/// inside a character may not start on a character boundary: the bytes of
/// the part of a character are kept as themselves (crate::bytes).
fn matched_text(value: &str, range: std::ops::Range<usize>) -> String {
    crate::bytes::text(&value.as_bytes()[range])
}

impl Operator for PmOperator {
    fn minimum_match_widths(&self) -> Option<(usize, usize, usize)> {
        // Matching folds ASCII case. It preserves length and membership in
        // both alphabets, including for phrases read from a file.
        let mut token = usize::MAX;
        let mut dotted = usize::MAX;
        let mut alphanumeric = usize::MAX;
        for phrase in &self.patterns {
            if phrase.bytes().all(super::is_token) {
                token = token.min(phrase.len());
                if phrase.bytes().all(super::is_dotted) {
                    dotted = dotted.min(phrase.len());
                }
                if phrase.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    alphanumeric = alphanumeric.min(phrase.len());
                }
            }
        }
        Some((token, dotted, alphanumeric))
    }

    fn execute(&self, value: &str) -> OperatorResult {
        let Some(mat) = self.automaton.find(value) else {
            return OperatorResult::no_match();
        };
        if self.reports_input {
            return self.input_matches(value, mat);
        }
        let matched = &self.patterns[mat.pattern().as_usize()];
        OperatorResult::matched(matched.clone())
    }

    fn execute_rule_bytes(&self, value: &[u8], capture: bool) -> Result<ByteOperatorResult> {
        Ok(self.execute_bytes(value)?.for_rule(capture))
    }

    fn name(&self) -> &'static str {
        "pm"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rx_simple() {
        let op = RxOperator::new("^admin").unwrap();
        assert!(op.execute("admin").matched);
        assert!(!op.execute("user").matched);
    }

    #[test]
    fn test_rx_captures() {
        let op = RxOperator::new(r"user=(\w+)").unwrap();
        let result = op.execute("user=john");
        assert!(result.matched);
        assert_eq!(result.captures, vec!["john"]);
    }

    #[test]
    fn phrase_file_widths_use_only_entries_in_each_alphabet() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "x y\nab.cd\nlongword\nÉ\n").unwrap();
        let op = PmOperator::from_file(file.path().to_str().unwrap()).unwrap();
        assert_eq!(op.minimum_match_widths(), Some((5, 5, 8)));
        assert!(op.execute("AB.CD").matched);
        assert!(op.execute("x y").matched);
        assert!(op.execute("É").matched);
    }

    #[test]
    fn a_phrase_file_without_phrases_matches_nothing() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "# no phrase yet\n\n").unwrap();
        let op = PmOperator::from_file(file.path().to_str().unwrap()).unwrap();
        assert!(!op.execute("").matched);
        assert!(!op.execute("# no phrase yet").matched);
        assert!(!op.execute_bytes(b"\xff").unwrap().matched);
        assert_eq!(
            op.minimum_match_widths(),
            Some((usize::MAX, usize::MAX, usize::MAX))
        );
    }

    #[test]
    fn phrase_widths_respect_case_folding_and_binary_phrases() {
        let op = PmOperator::new(&crate::bytes::text(b"/a Hello \xff!")).unwrap();
        assert_eq!(op.minimum_match_widths(), Some((2, 5, 5)));
        for (value, expected) in [
            (b"a".as_slice(), None),
            (b"halo", None),
            (b"/A", Some(b"/a".as_slice())),
            (b"hELLo", Some(b"Hello".as_slice())),
            (b"\xff!", Some(b"\xff!".as_slice())),
        ] {
            assert_eq!(
                op.execute_bytes(value).unwrap().matched_value.as_deref(),
                expected
            );
        }
    }

    #[test]
    fn dataset_phrases_report_the_bytes_found_and_up_to_nine_more() {
        let op = PmOperator::from_dataset(&["b".into(), "abc".into()]).unwrap();
        let result = op.execute_bytes(b"\xfeaBcbbBbbbbbbb\x80").unwrap();
        assert_eq!(result.matched_value.as_deref(), Some(b"aBc".as_slice()));
        assert_eq!(result.captures.len(), 9);
        assert_eq!(result.captures[0], b"B");
        assert_eq!(result.captures[3], b"B");
        assert_eq!(result.captures[8], b"b");
        let uncaptured = op.execute_rule_bytes(b"\xfeaBcb", false).unwrap();
        assert_eq!(uncaptured.matched_value.as_deref(), Some(b"aBc".as_slice()));
        assert!(uncaptured.captures.is_empty());
        let text = op.execute("aBcb");
        assert_eq!(text.matched_value.as_deref(), Some("aBc"));
        assert_eq!(text.captures, ["B", "b"]);
    }

    #[test]
    fn only_a_brace_that_opens_no_counted_repetition_is_escaped() {
        for (pattern, literal) in [
            ("^G[E]T{ok}$", r"^G[E]T\{ok}$"),
            ("c{01}", r"c\{01}"),
            ("cat{z", r"cat\{z"),
            (r"\x{41}{field}", r"\x{41}\{field}"),
            (r"\p{Greek}{2}\P{L}{,3}", r"\p{Greek}{2}\P{L}\{,3}"),
            ("c{2,3}d{2,}e{4}", "c{2,3}d{2,}e{4}"),
            (r"a\{b", r"a\{b"),
            ("plain", "plain"),
        ] {
            assert_eq!(literal_braces(pattern), literal, "{pattern}");
        }
    }

    #[test]
    fn multi_line_reaches_the_regex_and_its_requirements() {
        for pattern in ["^a.b$", r"^a.b\xff?$", r"^a.b\p{Greek}?$"] {
            let plain = RxOperator::new(pattern).unwrap();
            let flagged = RxOperator::with_multi_line(pattern, true).unwrap();
            // DOTALL either way
            assert!(plain.execute_bytes(b"a\nb").unwrap().matched);
            for value in [&b"x\na\nb"[..], b"\xfe\na\nb\n"] {
                assert!(!plain.execute_bytes(value).unwrap().matched);
                assert!(flagged.execute_bytes(value).unwrap().matched);
            }
        }
        let off = RxOperator::with_multi_line("(?-m)^b$", true).unwrap();
        assert!(!off.execute("a\nb").matched);
    }

    #[test]
    fn test_pm_simple() {
        let op = PmOperator::new("admin root user").unwrap();
        assert!(op.execute("the admin user").matched);
        assert!(!op.execute("guest").matched);
    }

    #[test]
    fn test_pm_case_insensitive() {
        let op = PmOperator::new("ADMIN").unwrap();
        assert!(op.execute("admin").matched);
        assert!(op.execute("Admin").matched);
    }

    fn rx(pattern: &str, value: &str) -> bool {
        RxOperator::new(pattern).unwrap().execute(value).matched
    }

    /// PCRE without UTF and with DOTALL, as ModSecurity compiles `@rx`.
    #[test]
    fn patterns_match_bytes_as_pcre_does() {
        // CRS 942430's alternatives spell the UTF-8 of ´ and ’
        let p = r"(?:\x{c2}\x{b4}|\x{e2}\x80[\x98\x99])";
        assert!(rx(p, "it\u{2019}s"));
        assert!(rx(p, "\u{b4}"));
        assert!(
            !rx(p, "\u{e2}\u{80}\u{99}"),
            "a braced escape is a byte, not U+00E2"
        );
        assert!(rx(r"^\xe2\x80\x99$", "\u{2019}"));
        assert!(rx("a.b", "a\nb"), "DOTALL");
        assert!(!rx(r"^\w+$", "caf\u{e9}"), "\\w is ASCII");
        assert!(!rx("(?i)^k$", "\u{212a}"), "case folding is ASCII");
        assert!(rx("(?i)^select$", "SeLeCt"));
        assert!(rx("^.{3}$", "\u{2019}"), ". is one byte");
        // A byte the decoders kept as a stand-in is matched as itself
        assert!(rx(r"\xc0\xaf", &crate::bytes::text(b"..\xc0\xaf..")));
        // Patterns only Unicode mode can write still work
        assert!(rx(r"\p{Greek}", "\u{3b1}"));
        assert!(rx("[\u{e9}]", "caf\u{e9}"));
    }

    #[test]
    fn braced_byte_escapes_are_rewritten_outside_escaped_backslashes() {
        assert_eq!(byte_escapes(r"\x{e2}\x{9}"), r"\xe2\x09");
        assert_eq!(byte_escapes(r"\\x{e2}"), r"\\x{e2}");
        assert_eq!(byte_escapes(r"\x{2019}"), r"\x{2019}");
        assert_eq!(byte_escapes("caf\u{e9}\\x{41}"), "caf\u{e9}\\x41");
    }

    #[test]
    fn captures_come_back_as_text() {
        let r = RxOperator::new(r"(\xe2\x80\x99)(x)?")
            .unwrap()
            .execute("a\u{2019}");
        assert_eq!(r.captures, ["\u{2019}", ""]);
        assert_eq!(r.matched_value.as_deref(), Some("\u{2019}"));
    }

    #[test]
    fn a_pattern_without_groups_and_a_negated_rule_match_the_same_bytes() {
        let value = crate::bytes::text(b"a\xff\nb");
        let matched = Some(crate::bytes::text(b"\xff\n"));
        let op = RxOperator::new(r"\xff.").unwrap();
        let r = op.execute(&value);
        assert!(r.captures.is_empty());
        assert_eq!(r.matched_value, matched);
        assert_eq!(op.execute_for_rule(&value, false).matched_value, matched);
        let r = op.execute_for_rule(&value, true);
        assert!(r.matched && r.matched_value.is_none() && r.captures.is_empty());
        assert!(!op.execute_for_rule("a\u{ff}b", true).matched);
    }
}
