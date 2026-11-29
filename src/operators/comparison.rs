//! Comparison operators (@contains, @eq, @gt, etc.).

use super::traits::{Operator, OperatorResult};
use crate::parser::OperatorName;

/// Contains operator (@contains).
pub struct ContainsOperator {
    needle: String,
}

impl ContainsOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(needle: &str) -> Self {
        Self {
            needle: needle.to_string(),
        }
    }
}

impl Operator for ContainsOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if value.contains(&self.needle) {
            OperatorResult::matched(self.needle.clone())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "contains"
    }
}

/// ContainsWord operator (@containsWord): the argument where no ASCII
/// letter adjoins it, compared case-sensitively, as ModSecurity v3 finds a
/// word (`operators/contains_word.cc`).
pub(super) struct ContainsWordOperator {
    finder: memchr::memmem::Finder<'static>,
    word: String,
}

impl ContainsWordOperator {
    /// Create the operator from its argument.
    pub(super) fn new(word: &str) -> Self {
        Self {
            finder: memchr::memmem::Finder::new(word.as_bytes()).into_owned(),
            word: word.to_owned(),
        }
    }
}

impl Operator for ContainsWordOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if self.word.is_empty() {
            return OperatorResult::matched(String::new());
        }
        // A byte that is not UTF-8 is a stand-in character in both the word
        // and the value, and no part of one is an ASCII letter.
        let value = value.as_bytes();
        let mut start = 0;
        while let Some(offset) = self.finder.find(&value[start..]) {
            let pos = start + offset;
            let end = pos + self.word.len();
            if (pos == 0 || !value[pos - 1].is_ascii_alphabetic())
                && (end == value.len() || !value[end].is_ascii_alphabetic())
            {
                return OperatorResult::matched(self.word.clone());
            }
            // The next acceptable occurrence may overlap this rejected one.
            start = pos + 1;
        }
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "containsWord"
    }
}

/// BeginsWith operator (@beginsWith).
pub struct BeginsWithOperator {
    prefix: String,
}

impl BeginsWithOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(prefix: &str) -> Self {
        Self {
            prefix: prefix.to_string(),
        }
    }
}

impl Operator for BeginsWithOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if value.starts_with(&self.prefix) {
            OperatorResult::matched(self.prefix.clone())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "beginsWith"
    }
}

/// EndsWith operator (@endsWith).
pub struct EndsWithOperator {
    suffix: String,
}

impl EndsWithOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(suffix: &str) -> Self {
        Self {
            suffix: suffix.to_string(),
        }
    }
}

impl Operator for EndsWithOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if value.ends_with(&self.suffix) {
            OperatorResult::matched(self.suffix.clone())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "endsWith"
    }
}

/// String equals operator (@streq).
pub struct StreqOperator {
    expected: String,
}

impl StreqOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(expected: &str) -> Self {
        Self {
            expected: expected.to_string(),
        }
    }
}

impl Operator for StreqOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if value == self.expected {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "streq"
    }
}

/// The integer a numeric operator reads from an operand.
///
/// libmodsecurity converts both the input and the operator argument with
/// `atoll` (`operators/gt.cc`, `lt.cc`, `ge.cc`, `le.cc`) or with `stoi`,
/// taking 0 if it throws (`operators/eq.cc`): leading whitespace is skipped,
/// a sign belongs to the number, and conversion stops at the first byte that
/// is not a digit. So an empty or non-numeric operand is 0 and `7abc` is 7,
/// and the comparison always takes place.
///
/// A value outside the 64-bit range saturates, as glibc's `atoll` does. (For
/// `@eq` this is wider than `stoi`, which is 32-bit and gives 0 beyond that.)
fn leading_integer(operand: &str) -> i64 {
    let bytes = operand.as_bytes();
    // C's `isspace`: space, and `\t` `\n` `\v` `\f` `\r`.
    let mut rest = &bytes[bytes
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t'..=b'\r'))
        .count()..];
    let negative = rest.first() == Some(&b'-');
    if negative || rest.first() == Some(&b'+') {
        rest = &rest[1..];
    }
    // Accumulated on the negative side, which holds one more value.
    let mut value: i64 = 0;
    for digit in rest.iter().take_while(|b| b.is_ascii_digit()) {
        value = value
            .saturating_mul(10)
            .saturating_sub(i64::from(digit - b'0'));
    }
    if negative {
        value
    } else {
        value.checked_neg().unwrap_or(i64::MAX)
    }
}

/// The integer Coraza's numeric operators read from an operand: Go's
/// `strconv.Atoi` with its error ignored. All of the operand has to be an
/// integer, with an optional sign: anything else is 0, leading or trailing
/// whitespace included. A value outside the signed 64-bit range is the end
/// of the range it left, and `ParseUint` notices that before it reaches a
/// byte that is no digit.
///
/// The conversion reads bytes: input that is not UTF-8 is not an integer.
fn whole_integer(bytes: &[u8]) -> i64 {
    let (negative, digits) = match bytes.first() {
        Some(b'-') => (true, &bytes[1..]),
        Some(b'+') => (false, &bytes[1..]),
        _ => (false, bytes),
    };
    let mut value = 0u64;
    for &byte in digits {
        if !byte.is_ascii_digit() {
            return 0;
        }
        let Some(next) = value
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(byte - b'0')))
        else {
            return if negative { i64::MIN } else { i64::MAX };
        };
        value = next;
    }
    if negative {
        0i64.checked_sub_unsigned(value).unwrap_or(i64::MIN)
    } else {
        i64::try_from(value).unwrap_or(i64::MAX)
    }
}

/// A numeric operator (`@eq`, `@gt`, `@ge`, `@lt`, `@le`) that converts its
/// argument and each value as Coraza does (`whole_integer`): `7abc` is 0,
/// where ModSecurity reads 7.
pub struct WholeIntegerOperator {
    target: i64,
    compare: fn(&i64, &i64) -> bool,
    name: &'static str,
}

impl WholeIntegerOperator {
    /// Create the operator `name` from its argument. `None` for an operator
    /// that does not compare numbers.
    pub fn new(name: OperatorName, argument: &[u8]) -> Option<Self> {
        let (name, compare): (_, fn(&i64, &i64) -> bool) = match name {
            OperatorName::Eq => ("eq", i64::eq),
            OperatorName::Gt => ("gt", i64::gt),
            OperatorName::Ge => ("ge", i64::ge),
            OperatorName::Lt => ("lt", i64::lt),
            OperatorName::Le => ("le", i64::le),
            _ => return None,
        };
        Some(Self {
            target: whole_integer(argument),
            compare,
            name,
        })
    }
}

impl Operator for WholeIntegerOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if (self.compare)(&whole_integer(value.as_bytes()), &self.target) {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        self.name
    }
}

/// Numeric equals operator (@eq).
pub struct EqOperator {
    target: i64,
}

impl EqOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(value: &str) -> Self {
        Self {
            target: leading_integer(value),
        }
    }
}

impl Operator for EqOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if leading_integer(value) == self.target {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "eq"
    }
}

/// Greater than operator (@gt).
pub struct GtOperator {
    target: i64,
}

impl GtOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(value: &str) -> Self {
        Self {
            target: leading_integer(value),
        }
    }
}

impl Operator for GtOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if leading_integer(value) > self.target {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "gt"
    }
}

/// Less than operator (@lt).
pub struct LtOperator {
    target: i64,
}

impl LtOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(value: &str) -> Self {
        Self {
            target: leading_integer(value),
        }
    }
}

impl Operator for LtOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if leading_integer(value) < self.target {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "lt"
    }
}

/// Greater than or equal operator (@ge).
pub struct GeOperator {
    target: i64,
}

impl GeOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(value: &str) -> Self {
        Self {
            target: leading_integer(value),
        }
    }
}

impl Operator for GeOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if leading_integer(value) >= self.target {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "ge"
    }
}

/// Less than or equal operator (@le).
pub struct LeOperator {
    target: i64,
}

impl LeOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(value: &str) -> Self {
        Self {
            target: leading_integer(value),
        }
    }
}

impl Operator for LeOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if leading_integer(value) <= self.target {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "le"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_contains() {
        let op = ContainsOperator::new("admin");
        assert!(op.execute("/admin/users").matched);
        assert!(!op.execute("/users").matched);
    }

    #[test]
    fn test_begins_with() {
        let op = BeginsWithOperator::new("/admin");
        assert!(op.execute("/admin/users").matched);
        assert!(!op.execute("/users/admin").matched);
    }

    #[test]
    fn test_ends_with() {
        let op = EndsWithOperator::new(".php");
        assert!(op.execute("index.php").matched);
        assert!(!op.execute("index.html").matched);
    }

    #[test]
    fn test_streq() {
        let op = StreqOperator::new("admin");
        assert!(op.execute("admin").matched);
        assert!(!op.execute("Admin").matched);
    }

    #[test]
    fn test_numeric_operators() {
        let eq = EqOperator::new("10");
        assert!(eq.execute("10").matched);
        assert!(!eq.execute("11").matched);

        let gt = GtOperator::new("10");
        assert!(gt.execute("11").matched);
        assert!(!gt.execute("10").matched);

        let lt = LtOperator::new("10");
        assert!(lt.execute("9").matched);
        assert!(!lt.execute("10").matched);
    }
}
