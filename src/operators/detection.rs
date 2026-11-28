//! Detection operators (@detectSQLi, @detectXSS).
//!
//! These use our pure Rust libinjection implementation.

use super::traits::{Operator, OperatorResult};
use crate::libinjection;

/// SQL injection detection operator (@detectSQLi).
pub struct DetectSqliOperator;

impl Operator for DetectSqliOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let result = libinjection::sqli::detect_sqli(value);
        if result.is_injection {
            OperatorResult::matched(result.fingerprint.unwrap_or_default())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "detectSQLi"
    }
}

/// libinjection has no XSS fingerprint; ModSecurity reports the whole input as
/// the match (`detect_xss.cc` stores it as TX.0).
fn xss_result(detected: bool, value: &str) -> OperatorResult {
    if detected {
        OperatorResult::matched(value.to_string())
    } else {
        OperatorResult::no_match()
    }
}

/// XSS detection operator (@detectXSS).
pub struct DetectXssOperator;

impl Operator for DetectXssOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        xss_result(libinjection::is_xss(value), value)
    }

    fn name(&self) -> &'static str {
        "detectXSS"
    }
}

/// `@detectXSS` reading namespace attributes as Coraza does: only an
/// attribute named exactly `xmlns` or `xlink` is a vector.
pub struct DetectXssWholeNamespaceNamesOperator;

impl Operator for DetectXssWholeNamespaceNamesOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        xss_result(
            libinjection::is_xss_with_whole_namespace_names(value),
            value,
        )
    }

    fn name(&self) -> &'static str {
        "detectXSS"
    }
}

/// `@detectXSS` reporting no text for a match, as Coraza does, where
/// ModSecurity reports the value. With `WHOLE_NAMESPACE_NAMES` it reads
/// namespace attributes as [`DetectXssWholeNamespaceNamesOperator`] does.
pub struct DetectXssUnreportedOperator<const WHOLE_NAMESPACE_NAMES: bool>;

impl<const WHOLE_NAMESPACE_NAMES: bool> Operator
    for DetectXssUnreportedOperator<WHOLE_NAMESPACE_NAMES>
{
    fn execute(&self, value: &str) -> OperatorResult {
        let detected = if WHOLE_NAMESPACE_NAMES {
            libinjection::is_xss_with_whole_namespace_names(value)
        } else {
            libinjection::is_xss(value)
        };
        xss_result(detected, "")
    }

    fn name(&self) -> &'static str {
        "detectXSS"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unreported_variants_decide_as_the_reporting_ones_and_report_nothing() {
        for value in [
            "<script>alert(1)</script>",
            "<a xmlns:meta=x>",
            "<a xmlns=x>",
            "plain text",
        ] {
            let reported = DetectXssOperator.execute(value);
            let unreported = DetectXssUnreportedOperator::<false>.execute(value);
            assert_eq!(unreported.matched, reported.matched, "{value}");
            assert_eq!(
                reported.matched_value.as_deref(),
                reported.matched.then_some(value)
            );
            assert_eq!(
                unreported.matched_value.as_deref(),
                reported.matched.then_some("")
            );
            let whole = DetectXssWholeNamespaceNamesOperator.execute(value);
            let unreported = DetectXssUnreportedOperator::<true>;
            assert_eq!(unreported.execute(value).matched, whole.matched, "{value}");
            let bytes = unreported.execute_bytes(value.as_bytes()).unwrap();
            assert_eq!(bytes.matched, whole.matched, "{value}");
            assert_eq!(
                bytes.matched_value.as_deref(),
                whole.matched.then_some(&b""[..])
            );
        }
        let binary = DetectXssUnreportedOperator::<false>
            .execute_bytes(b"\xff\0<script>alert(1)</script>")
            .unwrap();
        assert!(binary.matched);
        assert_eq!(binary.matched_value.as_deref(), Some(&b""[..]));
    }
}
