//! Country-specific national identifier checks (@validateNid).

use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};
use regex::Regex;

/// National identifier operator (@validateNid). Its argument is a country
/// code and a regular expression that finds the candidates to validate.
pub struct ValidateNidOperator {
    candidates: Regex,
    valid: fn(&[u8]) -> bool,
}

impl ValidateNidOperator {
    /// Create from `<country> <regex>`. The countries are `cl` and `us`.
    pub fn new(argument: &str) -> Result<Self> {
        let (country, pattern) = argument.split_once(' ').ok_or_else(|| Error::Config {
            message: "@validateNid expects a country code and a regular expression".into(),
        })?;
        let valid = match country {
            "cl" => chile,
            "us" => united_states,
            _ => {
                return Err(Error::Config {
                    message: format!("unsupported @validateNid country {country}"),
                })
            }
        };
        let candidates = Regex::new(pattern).map_err(|source| Error::RegexCompile {
            pattern: pattern.to_owned(),
            source,
        })?;
        Ok(Self { candidates, valid })
    }
}

impl Operator for ValidateNidOperator {
    /// The first ten candidates are validated. The captures are indexed by
    /// candidate position, and a rejected candidate leaves its slot empty.
    fn execute(&self, value: &str) -> OperatorResult {
        let mut result = OperatorResult::no_match();
        for (slot, found) in self.candidates.find_iter(value).take(10).enumerate() {
            let candidate = found.as_str();
            if !(self.valid)(candidate.as_bytes()) {
                continue;
            }
            if !result.matched {
                result = OperatorResult::matched(candidate.to_owned());
            }
            result.captures.resize_with(slot + 1, String::new);
            result.captures[slot] = candidate.to_owned();
        }
        result
    }

    fn name(&self) -> &'static str {
        "validateNid"
    }
}

fn chile(input: &[u8]) -> bool {
    if input.len() < 8 {
        return false;
    }
    let mut digits = input
        .iter()
        .copied()
        .map(|b| b.to_ascii_lowercase())
        .filter(|b| b.is_ascii_digit() || *b == b'k');
    let Some(check_digit) = digits.next_back() else {
        return false;
    };
    let mut number = 0i64;
    for byte in digits {
        if byte == b'k' {
            number = 0;
            break;
        }
        number = number
            .saturating_mul(10)
            .saturating_add(i64::from(byte - b'0'));
    }
    let mut sum = 0;
    let mut weight = 2;
    while number > 0 {
        sum += number % 10 * weight;
        number /= 10;
        weight = if weight == 7 { 2 } else { weight + 1 };
    }
    let expected = match sum % 11 {
        0 => b'0',
        1 => b'k',
        remainder => b'0' + (11 - remainder) as u8,
    };
    check_digit == expected
}

fn united_states(input: &[u8]) -> bool {
    let mut digits = input.iter().copied().filter(u8::is_ascii_digit);
    let mut first = [0; 9];
    for slot in &mut first {
        let Some(digit) = digits.next() else {
            return false;
        };
        *slot = digit;
    }
    let area = &first[..3];
    if area == b"000"
        || area == b"666"
        || area >= b"740"
        || &first[3..5] == b"00"
        || &first[5..] == b"0000"
    {
        return false;
    }

    let mut previous = first[0];
    let mut all_equal = true;
    let mut sequential = true;
    for digit in first[1..].iter().copied().chain(digits) {
        all_equal &= digit == previous;
        sequential &= digit == previous + 1;
        previous = digit;
    }
    !all_equal && !sequential
}
