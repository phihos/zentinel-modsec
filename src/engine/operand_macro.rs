//! `%{...}` macros in operator arguments and `setvar` operands.
//!
//! What a macro may name is decided here and nowhere else: the transaction
//! expands with [`expand`], and the ruleset asks [`unresolvable`] at load time
//! which macros that expansion cannot give the value libmodsecurity would.

use once_cell::sync::Lazy;
use regex::Regex;
use std::borrow::Cow;

static PATTERN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"%\{([^}]+)\}").expect("static macro regex is valid"));

/// A macro the engine can resolve against a transaction.
pub(super) enum OperandMacro<'a> {
    /// `%{MATCHED_VAR}`.
    MatchedVar,
    /// `%{MATCHED_VAR_NAME}`.
    MatchedVarName,
    /// `%{tx.<name>}`.
    Tx(&'a str),
    /// A bare `%{<name>}`: the variable of that name, as libmodsecurity reads
    /// it (`%{REQUEST_METHOD}`), or else `tx.<name>`. A numeric operator with
    /// a bare name that is no variable is left unable to match at load
    /// ([`unresolvable`]): libmodsecurity would read a variable there, never
    /// `tx.<name>`.
    Bare(&'a str),
    /// `%{request_headers.<name>}` (CRS 943110: `!@endsWith
    /// %{request_headers.host}`).
    RequestHeader(&'a str),
    /// `%{<collection>.<key>}` of any other collection the engine resolves: that
    /// member, as libmodsecurity expands any variable (CRS 920650:
    /// `%{ARGS._method}`).
    Member(&'a str, &'a str),
}

impl<'a> OperandMacro<'a> {
    /// Classify the text between `%{` and `}`, or `None` if it names a
    /// collection the engine does not resolve.
    fn parse(inner: &'a str) -> Option<Self> {
        if inner.eq_ignore_ascii_case("matched_var") {
            return Some(Self::MatchedVar);
        }
        if inner.eq_ignore_ascii_case("matched_var_name") {
            return Some(Self::MatchedVarName);
        }
        let Some((collection, name)) = inner.split_once('.') else {
            return Some(Self::Bare(inner));
        };
        if collection.eq_ignore_ascii_case("tx") {
            Some(Self::Tx(name))
        } else if collection.eq_ignore_ascii_case("request_headers") {
            Some(Self::RequestHeader(name))
        } else {
            resolved(collection).then_some(Self::Member(collection, name))
        }
    }
}

/// A single TX macro occupying the whole operand.
pub(super) fn tx_key(text: &str) -> Option<&str> {
    let inner = text.strip_prefix("%{")?.strip_suffix('}')?;
    if inner.contains('}') {
        return None;
    }
    match OperandMacro::parse(inner)? {
        OperandMacro::Tx(key) => Some(key),
        _ => None,
    }
}

/// Whether `name` is a variable the engine resolves.
fn resolved(name: &str) -> bool {
    crate::parser::VariableName::from_str(&name.to_ascii_uppercase())
        .is_some_and(|v| v.is_implemented())
}

/// Where the first `%{` of `text` starts.
///
/// Every match expands its message, its data and its `setvar`s, most of
/// them short and with one macro or none: a search for the `%` costs less
/// there than setting up a substring search does.
pub(super) fn macro_start(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(found) = memchr::memchr(b'%', &bytes[from..]) {
        let at = from + found;
        if bytes.get(at + 1) == Some(&b'{') {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// Replace every macro in `arg` with what `resolve` returns for it. A macro
/// the engine does not resolve becomes an empty string.
///
/// `resolve` returns `None` for a member its collection does not hold. That
/// macro becomes an empty string as well, or with `keep_absent`, as Coraza
/// expands it, the text between its braces.
pub(super) fn expand<'a>(
    arg: &'a str,
    keep_absent: bool,
    resolve: impl Fn(OperandMacro<'_>) -> Option<Cow<'a, str>>,
) -> Cow<'a, str> {
    let mut rest = arg;
    let mut copied = 0;
    let mut expanded = String::new();
    while let Some(start) = macro_start(rest) {
        let body = &rest[start + 2..];
        let Some(end) = body.find('}') else { break };
        if end == 0 {
            rest = &body[1..];
            continue;
        }
        let from = arg.len() - rest.len() + start;
        rest = &body[end + 1..];
        let inner = &body[..end];
        let value = match OperandMacro::parse(inner).map(&resolve) {
            Some(Some(value)) => value,
            Some(None) if keep_absent => Cow::Borrowed(inner),
            _ => Cow::default(),
        };
        if from == 0 && rest.is_empty() {
            return value;
        }
        if copied == 0 {
            expanded.reserve(arg.len());
        }
        expanded.push_str(&arg[copied..from]);
        expanded.push_str(&value);
        copied = arg.len() - rest.len();
    }
    if copied == 0 {
        return Cow::Borrowed(arg);
    }
    expanded.push_str(&arg[copied..]);
    Cow::Owned(expanded)
}

/// Whether every macro in `text` is a `%{tx.<name>}`, so that [`expand`]
/// reads nothing but TX for it.
pub(super) fn reads_only_tx(text: &str) -> bool {
    PATTERN.captures_iter(text).all(|caps| {
        let (_, [inner]) = caps.extract();
        matches!(OperandMacro::parse(inner), Some(OperandMacro::Tx(_)))
    })
}

/// The macros in `arg` whose value in libmodsecurity [`expand`] cannot
/// produce, as written: one on a collection it leaves empty
/// (`%{env.MAX_LEN}`), or a bare name that is no variable it resolves.
pub(super) fn unresolvable(arg: &str) -> impl Iterator<Item = &str> {
    PATTERN.captures_iter(arg).filter_map(|caps| {
        let (written, [inner]) = caps.extract();
        match OperandMacro::parse(inner) {
            None => Some(written),
            Some(OperandMacro::Bare(name)) => (!resolved(name)).then_some(written),
            Some(_) => None,
        }
    })
}

/// The macros in `text` that name a collection the engine does not resolve,
/// by the text between their braces. [`expand`] replaces each with an empty
/// string.
pub(super) fn unresolved(text: &str) -> impl Iterator<Item = &str> {
    PATTERN.captures_iter(text).filter_map(|caps| {
        let (_, [inner]) = caps.extract();
        OperandMacro::parse(inner).is_none().then_some(inner)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_macro_starts_where_its_percent_sign_and_brace_are_found() {
        for text in [
            "",
            "%",
            "{",
            "%{",
            "x%{tx.a}",
            "100% of %{tx.a} and %{tx.b}",
            "%%{tx.a}",
            "%}{%",
            "a long text without any macro in it at all, as most messages are",
            "caf\u{e9} %\u{e9}{ %{x}",
        ] {
            assert_eq!(macro_start(text), text.find("%{"), "{text:?}");
        }
    }
    use regex::Captures;

    fn resolve(operand: OperandMacro) -> String {
        match operand {
            OperandMacro::MatchedVar => "<mv>".to_string(),
            OperandMacro::MatchedVarName => "<mvn>".to_string(),
            OperandMacro::Tx(name) => format!("<tx:{name}>"),
            OperandMacro::Bare(name) => format!("<bare:{name}>"),
            OperandMacro::RequestHeader(name) => format!("<h:{name}>"),
            OperandMacro::Member(collection, name) => format!("<{collection}:{name}>"),
        }
    }

    #[test]
    fn whole_macros_can_borrow_and_interpolated_macros_keep_literal_text() {
        fn resolve(_: OperandMacro<'_>) -> Option<Cow<'static, str>> {
            Some(Cow::Borrowed("book"))
        }
        assert!(matches!(
            expand("%{tx.item}", false, resolve),
            Cow::Borrowed("book")
        ));
        assert_eq!(
            expand("%{}-%{tx.item}-%{tx.item}", false, resolve),
            "%{}-book-book"
        );
        assert_eq!(
            expand("%{}-%{unfinished", false, resolve),
            "%{}-%{unfinished"
        );
    }

    #[test]
    fn an_absent_member_expands_to_nothing_or_to_its_own_text() {
        fn absent(_: OperandMacro<'_>) -> Option<Cow<'static, str>> {
            None
        }
        assert_eq!(expand("a%{tx.item}b", false, absent), "ab");
        assert_eq!(expand("a%{Tx.Item}b", true, absent), "aTx.Itemb");
        // A macro the engine does not resolve is not a member that is absent.
        assert_eq!(expand("a%{env.x}b", true, absent), "ab");
    }

    /// `expand` replaces exactly what `PATTERN` matches.
    #[test]
    fn expand_replaces_what_the_macro_pattern_matches() {
        for arg in [
            "",
            "plain",
            "%{tx.a}",
            "%{REMOTE_PORT}",
            "x%{tx.a}y%{MATCHED_VAR}z",
            "%{request_headers.host}%{matched_var_name}",
            "%{env.x} and %{tx.b}",
            "%{}",
            "%{}%{tx.a}",
            "%{}}%{tx.a}",
            "%{%{tx.a}",
            "%{tx.a",
            "%{tx.a}%{",
            "%%{tx.a}}",
            "100%",
            "%{a\nb}",
            "%{tx.é}é%{}",
        ] {
            let reference = PATTERN.replace_all(arg, |caps: &Captures| {
                OperandMacro::parse(&caps[1])
                    .map(resolve)
                    .unwrap_or_default()
            });
            assert_eq!(
                expand(arg, false, |operand| Some(resolve(operand).into())),
                reference,
                "argument {arg:?}"
            );
        }
    }
}
