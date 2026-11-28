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
