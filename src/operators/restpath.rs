//! `@restpath`: a route template whose placeholders become path arguments.

use super::{Operator, OperatorResult};
use crate::{Error, Result};
use regex::bytes::Regex;

/// `@restpath /orders/{section}/{item}` matches a path the template is
/// found in, as Coraza's operator does, and gives the segment each
/// placeholder stands for to `ARGS_PATH` under the placeholder's name.
///
/// The template is a regular expression apart from its placeholders, and
/// a placeholder is one path segment: anything but `/` and `?`.
pub struct RestPathOperator {
    regex: Regex,
    /// The capture group of each placeholder with the placeholder's name.
    parameters: Vec<(usize, String)>,
}

impl RestPathOperator {
    /// Compile a route template.
    pub fn new(template: &str) -> Result<Self> {
        // Each placeholder is a group of a name the template does not use:
        // a placeholder may repeat or be a number, which the name of a
        // group cannot.
        let mut prefix = "__restpath".to_owned();
        while template.contains(&prefix) {
            prefix.push('_');
        }
        let mut pattern = String::new();
        let mut names = Vec::new();
        let mut rest = template;
        while let Some((before, suffix)) = rest.split_once('{') {
            let Some((name, after)) = suffix.split_once('}') else {
                break;
            };
            pattern.push_str(before);
            if name.is_empty() {
                pattern.push_str(r"\{\}");
            } else if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                pattern.push_str(&format!("(?P<{prefix}{}>(?-u:[^?/]+))", names.len()));
                names.push(name);
            } else {
                return Err(Error::Config {
                    message: format!("invalid @restpath parameter {name:?}"),
                });
            }
            rest = after;
        }
        pattern.push_str(rest);
        let regex =
            Regex::new(&pattern).map_err(|source| Error::RegexCompile { pattern, source })?;
        // A group the template names itself is a parameter as well.
        let parameters = regex
            .capture_names()
            .enumerate()
            .filter_map(|(group, name)| {
                let name = name?;
                let placeholder = name
                    .strip_prefix(&prefix)
                    .and_then(|index| index.parse::<usize>().ok())
                    .map_or(name, |index| names[index]);
                Some((group, placeholder.to_owned()))
            })
            .collect();
        Ok(Self { regex, parameters })
    }
}

impl Operator for RestPathOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        OperatorResult {
            matched: self.regex.is_match(&crate::bytes::request_bytes(value)),
            ..Default::default()
        }
    }

    fn route_parameters(&self, value: &[u8], write: &mut dyn FnMut(&str, &[u8])) -> bool {
        let Some(captures) = self.regex.captures(value) else {
            return false;
        };
        for (group, name) in &self.parameters {
            write(name, captures.get(*group).map_or(&[][..], |m| m.as_bytes()));
        }
        true
    }

    fn name(&self) -> &'static str {
        "restpath"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parameters(template: &str, path: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
        let operator = RestPathOperator::new(template).unwrap();
        let mut found = Vec::new();
        let matched = operator.route_parameters(path, &mut |name, value| {
            found.push((name.to_owned(), value.to_vec()));
        });
        assert_eq!(operator.execute_bytes(path).unwrap().matched, matched);
        assert_eq!(operator.execute(&crate::bytes::text(path)).matched, matched);
        matched.then_some(found)
    }

    #[test]
    fn a_placeholder_is_one_segment_under_its_name() {
        assert_eq!(
            parameters("/orders/{Section}/{1}", b"/x/orders/tea/\xff?tail"),
            Some(vec![
                ("Section".to_owned(), b"tea".to_vec()),
                ("1".to_owned(), b"\xff".to_vec()),
            ])
        );
        assert_eq!(parameters("/orders/{id}", b"/orders/"), None);
        assert_eq!(parameters("/a{}", b"/a{}"), Some(vec![]));
        assert_eq!(
            parameters("/(?P<kind>a|b)/(c)/{1}/{1}", b"/b/c/d/e"),
            Some(vec![
                ("kind".to_owned(), b"b".to_vec()),
                ("1".to_owned(), b"d".to_vec()),
                ("1".to_owned(), b"e".to_vec()),
            ])
        );
    }

    #[test]
    fn a_template_that_is_not_one_is_refused() {
        assert!(RestPathOperator::new("/{a/{b}").is_err());
        assert!(RestPathOperator::new("/[{b}").is_err());
    }
}
