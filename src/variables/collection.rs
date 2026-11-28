//! Collection trait and implementations.

use super::KeyRegex;
use indexmap::IndexMap;
use std::borrow::Cow;

/// A collection of key-value pairs.
pub trait Collection: Send + Sync {
    /// Get all key-value pairs.
    fn all(&self) -> Vec<(&str, &str)>;

    /// Get values by key.
    fn get(&self, key: &str) -> Option<Vec<&str>>;

    /// Get values matching a regex pattern.
    fn get_regex(&self, pattern: &KeyRegex) -> Vec<(&str, &str)>;

    /// Count items.
    fn count(&self) -> usize;

    /// Count items with specific key.
    fn count_key(&self, key: &str) -> usize;
}

/// A key and a value of a collection as the bytes a request carried.
pub type BytePair<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>);

/// The key a value is found under, the name it arrived under and the value,
/// as the bytes a request carried.
pub type NamedBytes<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>, Cow<'a, [u8]>);

/// Byte access to a collection.
///
/// A request can carry bytes that are not UTF-8. A collection keeps each of
/// them in its text as a stand-in character (U+F780..=U+F7FF), which is what
/// the text accessors of [`Collection`] show; these read the stand-ins back
/// and return what the request carried. Keys and values that are UTF-8 are
/// borrowed.
pub trait ByteCollection: Collection {
    /// Every key and value, in insertion order.
    fn all_bytes(&self) -> Vec<BytePair<'_>> {
        self.all()
            .into_iter()
            .map(|(key, value)| {
                (
                    crate::bytes::request_bytes(key),
                    crate::bytes::request_bytes(value),
                )
            })
            .collect()
    }

    /// The key each value is found under, the name it arrived under, and
    /// the value, in insertion order. The two differ only in a collection
    /// that folds its keys ([`HashMapCollection::named`]).
    fn all_bytes_with_names(&self) -> Vec<NamedBytes<'_>> {
        self.all_bytes()
            .into_iter()
            .map(|(key, value)| (key.clone(), key, value))
            .collect()
    }

    /// The values under these key bytes.
    fn get_bytes(&self, key: &[u8]) -> Option<Vec<Cow<'_, [u8]>>> {
        let values = self.get(&crate::bytes::text_cow(key))?;
        Some(
            values
                .into_iter()
                .map(crate::bytes::request_bytes)
                .collect(),
        )
    }
}

/// A mutable collection (TX, SESSION, etc.).
pub trait MutableCollection: Collection {
    /// Set a value.
    fn set(&mut self, key: String, value: String);

    /// Delete a key.
    fn delete(&mut self, key: &str);

    /// Increment a numeric value.
    fn increment(&mut self, key: &str, amount: i64);

    /// Decrement a numeric value.
    fn decrement(&mut self, key: &str, amount: i64);
}

/// A keyed collection that iterates in insertion order.
///
/// Order is part of the result, not an implementation detail: a rule over a
/// collection reports the first variable that matched, which becomes
/// `MATCHED_VAR`, the captures and the audit log's matched data. A
/// `std::collections::HashMap` iterates in an order seeded per map, so the
/// same rules and the same request gave different answers from run to run
/// (zentinelproxy/zentinel-modsec#53). Insertion order is the order the
/// request carried its headers and arguments in, and the order `setvar`
/// created TX variables in.
///
/// The name is kept for API compatibility.
#[derive(Debug, Clone, Default)]
pub struct HashMapCollection {
    data: IndexMap<String, MemberValues>,
    /// Whether keys are folded and a value keeps the name it arrived under
    /// ([`named`](Self::named)).
    named: bool,
}

/// Most keys have one value. Allocate a list when another value arrives.
#[derive(Clone)]
enum MemberValues {
    One(String),
    Many(Vec<String>),
    /// Values of which at least one arrived under a name that is not the
    /// key, in a collection that folds its keys.
    Named(Box<NamedValues>),
}

/// The values of one key, each with the name it arrived under.
#[derive(Clone)]
struct NamedValues {
    values: Vec<String>,
    names: Vec<ReceivedName>,
}

/// The name a value arrived under, with the key it is found by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReceivedName {
    key: String,
    name: String,
}

impl ReceivedName {
    fn new(key: &str, name: String) -> Self {
        Self {
            key: key.to_owned(),
            name,
        }
    }
}

/// How one value of a collection that folds its keys is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberName<'a> {
    /// It arrived under its key.
    Key(&'a str),
    /// It arrived under another name.
    Received(&'a ReceivedName),
}

impl<'a> MemberName<'a> {
    /// The key the value is found by.
    pub(crate) fn key(self) -> &'a str {
        match self {
            Self::Key(key) => key,
            Self::Received(received) => &received.key,
        }
    }

    /// The name the value arrived under.
    pub(crate) fn name(self) -> &'a str {
        match self {
            Self::Key(key) => key,
            Self::Received(received) => &received.name,
        }
    }
}

impl MemberValues {
    fn as_slice(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
            Self::Named(named) => &named.values,
        }
    }

    /// The name each value arrived under, where any differs from the key.
    fn names(&self) -> Option<&[ReceivedName]> {
        match self {
            Self::Named(named) => Some(&named.names),
            _ => None,
        }
    }

    /// Add a value that arrived under the key itself.
    fn push(&mut self, value: String) {
        match self {
            Self::One(first) => *self = Self::Many(vec![std::mem::take(first), value]),
            Self::Many(values) => values.push(value),
            Self::Named(named) => {
                // Every name knows the key, and there is at least one.
                let key = named.names.first().map(|name| name.key.clone());
                let key = key.unwrap_or_default();
                named.names.push(ReceivedName::new(&key, key.clone()));
                named.values.push(value);
            }
        }
    }

    /// Add a value that arrived under `name`, which is not `key`.
    fn push_named(&mut self, key: &str, name: String, value: String) {
        let mut named = match std::mem::replace(self, Self::Many(Vec::new())) {
            Self::One(first) => NamedValues::keyed(key, vec![first]),
            Self::Many(values) => NamedValues::keyed(key, values),
            Self::Named(named) => *named,
        };
        named.names.push(ReceivedName::new(key, name));
        named.values.push(value);
        *self = Self::Named(Box::new(named));
    }

    /// One value that arrived under `name`.
    fn one(key: &str, name: String, value: String) -> Self {
        if key == name {
            Self::One(value)
        } else {
            Self::Named(Box::new(NamedValues {
                values: vec![value],
                names: vec![ReceivedName::new(key, name)],
            }))
        }
    }
}

impl NamedValues {
    /// Values that all arrived under their key.
    fn keyed(key: &str, values: Vec<String>) -> Self {
        Self {
            names: vec![ReceivedName::new(key, key.to_owned()); values.len()],
            values,
        }
    }
}

/// The key a folding collection stores a name under: the name in lower
/// case, letter by letter. Borrowed when the name is already its own key.
pub(crate) fn folded_key(name: &str) -> Cow<'_, str> {
    if name.is_ascii() {
        return if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
    }
    let folded: String = name
        .chars()
        .map(|letter| letter.to_lowercase().next().unwrap_or(letter))
        .collect();
    if folded == name {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(folded)
    }
}

/// Each value of `key` with the name it arrived under.
fn named_values<'a>(
    key: &'a str,
    values: &'a MemberValues,
) -> impl Iterator<Item = (MemberName<'a>, &'a str)> {
    let names = values.names();
    values
        .as_slice()
        .iter()
        .enumerate()
        .map(move |(index, value)| {
            let name = names.map_or(MemberName::Key(key), |names| {
                MemberName::Received(&names[index])
            });
            (name, value.as_str())
        })
}

/// The `(key, value)` pairs of the keys an iterator yields, each key with
/// its values in turn.
///
/// Rule evaluation walks whole collections through this for every rule
/// that names one. `Iterator::flat_map` does the same, but leaves it to the
/// optimizer whether its `next` becomes part of the loop or a call per
/// pair; here that does not depend on the code around it.
struct Pairs<'a, K> {
    keys: K,
    key: &'a str,
    values: std::slice::Iter<'a, String>,
}

impl<'a, K: Iterator<Item = (&'a String, &'a MemberValues)>> Pairs<'a, K> {
    fn new(keys: K) -> Self {
        Self {
            keys,
            key: "",
            values: [].iter(),
        }
    }
}

impl<'a, K: Iterator<Item = (&'a String, &'a MemberValues)>> Iterator for Pairs<'a, K> {
    type Item = (&'a str, &'a str);

    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(value) = self.values.next() {
                return Some((self.key, value.as_str()));
            }
            let (key, values) = self.keys.next()?;
            self.key = key.as_str();
            self.values = values.as_slice().iter();
        }
    }
}

impl std::fmt::Debug for MemberValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl HashMapCollection {
    /// Create a new empty collection.
    pub fn new() -> Self {
        Self::default()
    }

    /// A collection that finds a member whatever case its name is written
    /// in, and keeps the name each value arrived under.
    ///
    /// A name is stored under its key, the name in lower case, and every
    /// lookup folds the key it is given. [`Collection::all`] and
    /// [`ByteCollection::all_bytes`] list each value under the name it
    /// arrived with; [`ByteCollection::all_bytes_with_names`] gives the key
    /// as well.
    pub fn named() -> Self {
        Self {
            named: true,
            ..Self::default()
        }
    }

    /// Whether this collection folds its keys ([`named`](Self::named)).
    pub fn is_named(&self) -> bool {
        self.named
    }

    /// The key `name` is stored under.
    fn key_of<'k>(&self, name: &'k str) -> Cow<'k, str> {
        if self.named {
            folded_key(name)
        } else {
            Cow::Borrowed(name)
        }
    }

    /// Add a value to a key.
    pub fn add(&mut self, key: String, value: String) {
        if self.named {
            return self.add_folded(key, value);
        }
        self.add_keyed(key, value);
    }

    /// Add a value under the key its name folds to.
    #[cold]
    #[inline(never)]
    fn add_folded(&mut self, name: String, value: String) {
        match folded_key(&name) {
            Cow::Owned(key) => self.add_named(key, name, value),
            Cow::Borrowed(_) => self.add_keyed(name, value),
        }
    }

    /// Add a value that arrived under its key.
    #[inline]
    fn add_keyed(&mut self, key: String, value: String) {
        match self.data.entry(key) {
            indexmap::map::Entry::Vacant(entry) => {
                entry.insert(MemberValues::One(value));
            }
            indexmap::map::Entry::Occupied(mut entry) => entry.get_mut().push(value),
        }
    }

    /// Replace the values of the key `name` folds to with one value.
    #[cold]
    #[inline(never)]
    fn set_folded(&mut self, name: String, value: String) {
        let key = folded_key(&name).into_owned();
        let values = MemberValues::one(&key, name, value);
        self.data.insert(key, values);
    }

    /// Add a value under `key` that arrived under `name`.
    fn add_named(&mut self, key: String, name: String, value: String) {
        match self.data.entry(key) {
            indexmap::map::Entry::Vacant(entry) => {
                let values = MemberValues::one(entry.key(), name, value);
                entry.insert(values);
            }
            indexmap::map::Entry::Occupied(entry) => {
                let position = entry.index();
                if let Some((key, values)) = self.data.get_index_mut(position) {
                    if *key == name {
                        values.push(value);
                    } else {
                        values.push_named(key, name, value);
                    }
                }
            }
        }
    }

    /// Replace the first value `name` holds, and the name it arrived
    /// under, leaving any other value of the key as it is, or add the value
    /// to a key that holds none.
    pub(crate) fn replace_first_or_add(&mut self, name: &str, value: &str) {
        let key = self.key_of(name);
        let Some(position) = self.data.get_index_of(&*key) else {
            return self.add(name.to_owned(), value.to_owned());
        };
        let Some((key, values)) = self.data.get_index_mut(position) else {
            return;
        };
        if key != name && values.names().is_none() {
            let all = values.as_slice().to_vec();
            *values = MemberValues::Named(Box::new(NamedValues::keyed(key, all)));
        }
        match values {
            MemberValues::One(first) => *first = value.to_owned(),
            MemberValues::Many(all) => all[0] = value.to_owned(),
            MemberValues::Named(named) => {
                named.names[0] = ReceivedName::new(key, name.to_owned());
                named.values[0] = value.to_owned();
            }
        }
    }

    /// Add a value under `key` that arrived under `name`, all given as
    /// bytes: a header is found by its name in lower case and reported as
    /// it was received.
    pub fn add_named_bytes(
        &mut self,
        key: impl AsRef<[u8]>,
        name: impl AsRef<[u8]>,
        value: impl AsRef<[u8]>,
    ) {
        self.add_named(
            crate::bytes::text(key.as_ref()),
            crate::bytes::text(name.as_ref()),
            crate::bytes::text(value.as_ref()),
        );
    }

    /// Add a value to a key, both given as bytes. Bytes that are not UTF-8
    /// are kept ([`ByteCollection`] reads them back).
    pub fn add_bytes(&mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        self.add(
            crate::bytes::text(key.as_ref()),
            crate::bytes::text(value.as_ref()),
        );
    }

    /// Replace the values of a key with one value, both given as bytes.
    pub fn set_bytes(&mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        self.set(
            crate::bytes::text(key.as_ref()),
            crate::bytes::text(value.as_ref()),
        );
    }

    /// Delete a key given as bytes.
    pub fn delete_bytes(&mut self, key: &[u8]) {
        self.delete(&crate::bytes::text_cow(key));
    }

    /// Clear all data.
    pub fn clear(&mut self) {
        self.data.clear();
    }

    /// Every `(key, value)` pair in insertion order, read in place.
    ///
    /// What [`Collection::all`] returns, without collecting it. A collection
    /// that folds its keys ([`named`](Self::named)) gives each value under
    /// its key here, where `all` gives the name it arrived under.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        Pairs::new(self.data.iter())
    }

    /// The values stored under `key`, in the order they were added. Empty
    /// when the key is absent, where [`Collection::get`] returns `None`.
    pub fn values(&self, key: &str) -> &[String] {
        if self.named {
            return self.keyed_values(&folded_key(key));
        }
        self.keyed_values(key)
    }

    /// The values stored under `key` as it is stored: for a collection
    /// that does not fold its keys, or a key that is folded already.
    #[inline]
    pub(crate) fn keyed_values(&self, key: &str) -> &[String] {
        self.data.get(key).map_or(&[], MemberValues::as_slice)
    }

    /// The values stored under the key these bytes spell, as
    /// [`HashMapCollection::values`] returns them: as text, a byte that is
    /// not UTF-8 as its stand-in. [`ByteCollection::get_bytes`] returns them
    /// as bytes.
    pub fn values_bytes(&self, key: &[u8]) -> &[String] {
        self.values(&crate::bytes::text_cow(key))
    }

    /// The key and values at `position` in insertion order.
    pub(crate) fn entry_at(&self, position: usize) -> Option<(&str, &[String])> {
        self.data
            .get_index(position)
            .map(|(key, values)| (key.as_str(), values.as_slice()))
    }

    /// Where `key` sits in insertion order, with its values.
    pub(crate) fn find(&self, key: &str) -> Option<(usize, &[String])> {
        self.data
            .get_full(key)
            .map(|(position, _, values)| (position, values.as_slice()))
    }

    /// Every key with its values, in insertion order.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.data
            .iter()
            .map(|(key, values)| (key.as_str(), values.as_slice()))
    }

    /// Every value with its key and the name it arrived under, in
    /// insertion order.
    pub(crate) fn named_entries(&self) -> impl Iterator<Item = (MemberName<'_>, &str)> {
        self.data
            .iter()
            .flat_map(|(key, values)| named_values(key, values))
    }

    /// As [`named_entries`](Self::named_entries), for the keys `pattern`
    /// finds.
    pub(crate) fn named_entries_regex<'a, 'r>(
        &'a self,
        pattern: &'r KeyRegex,
    ) -> impl Iterator<Item = (MemberName<'a>, &'a str)> + 'r
    where
        'a: 'r,
    {
        self.data
            .iter()
            .filter(move |(key, _)| pattern.is_match(key))
            .flat_map(|(key, values)| named_values(key, values))
    }

    /// The values under `key`, which is folded already, each with the name
    /// it arrived under.
    pub(crate) fn named_values<'a>(
        &'a self,
        key: &str,
    ) -> impl Iterator<Item = (MemberName<'a>, &'a str)> {
        self.data
            .get_key_value(key)
            .into_iter()
            .flat_map(|(key, values)| named_values(key, values))
    }

    /// How many keys are stored.
    pub(crate) fn keys(&self) -> usize {
        self.data.len()
    }

    /// The `(key, value)` pairs whose key matches `pattern`, in insertion
    /// order, read in place.
    ///
    /// What [`Collection::get_regex`] returns, without collecting it.
    pub fn iter_regex<'a, 'r>(
        &'a self,
        pattern: &'r KeyRegex,
    ) -> impl Iterator<Item = (&'a str, &'a str)> + 'r
    where
        'a: 'r,
    {
        Pairs::new(self.data.iter().filter(move |(k, _)| pattern.is_match(k)))
    }

    /// The first value of a key as a number, or 0 when it is missing or not
    /// numeric.
    fn numeric(&self, key: &str) -> i64 {
        self.values(key)
            .first()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }
}

impl Collection for HashMapCollection {
    fn all(&self) -> Vec<(&str, &str)> {
        if self.named {
            return self
                .named_entries()
                .map(|(name, value)| (name.name(), value))
                .collect();
        }
        self.iter().collect()
    }

    fn get(&self, key: &str) -> Option<Vec<&str>> {
        self.data
            .get(&*self.key_of(key))
            .map(|vs| vs.as_slice().iter().map(|s| s.as_str()).collect())
    }

    fn get_regex(&self, pattern: &KeyRegex) -> Vec<(&str, &str)> {
        if self.named {
            return self
                .named_entries_regex(pattern)
                .map(|(name, value)| (name.name(), value))
                .collect();
        }
        self.iter_regex(pattern).collect()
    }

    fn count(&self) -> usize {
        self.data.values().map(|v| v.as_slice().len()).sum()
    }

    fn count_key(&self, key: &str) -> usize {
        self.data
            .get(&*self.key_of(key))
            .map(|v| v.as_slice().len())
            .unwrap_or(0)
    }
}

impl ByteCollection for HashMapCollection {
    fn all_bytes_with_names(&self) -> Vec<NamedBytes<'_>> {
        use crate::bytes::request_bytes;
        self.named_entries()
            .map(|(name, value)| {
                (
                    request_bytes(name.key()),
                    request_bytes(name.name()),
                    request_bytes(value),
                )
            })
            .collect()
    }
}

impl MutableCollection for HashMapCollection {
    fn set(&mut self, key: String, value: String) {
        if self.named {
            return self.set_folded(key, value);
        }
        self.data.insert(key, MemberValues::One(value));
    }

    fn delete(&mut self, key: &str) {
        // `shift_remove`, not `swap_remove`: the latter moves the last key
        // into the gap and so reorders what is left.
        self.data.shift_remove(&*self.key_of(key));
    }

    fn increment(&mut self, key: &str, amount: i64) {
        // Saturating, so that an operand a request supplies (`=+%{tx.1}`) can
        // neither overflow nor carry a score round to the other end of the
        // range, where a threshold comparison would stop matching.
        let sum = self.numeric(key).saturating_add(amount);
        self.set(key.to_string(), sum.to_string());
    }

    fn decrement(&mut self, key: &str, amount: i64) {
        // Subtracted directly rather than added negated: `i64::MIN` has no
        // negation.
        let difference = self.numeric(key).saturating_sub(amount);
        self.set(key.to_string(), difference.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> HashMapCollection {
        let mut c = HashMapCollection::new();
        c.add("b".to_string(), "1".to_string());
        c.add("a".to_string(), "2".to_string());
        c.add("b".to_string(), "3".to_string());
        c.add("ab".to_string(), "".to_string());
        c
    }

    #[test]
    fn repeated_keys_keep_their_order_when_appended_replaced_and_cloned() {
        let mut c = sample();
        c.set("b".into(), "new".into());
        c.add("b".into(), "again".into());
        let original = c.clone();
        c.delete("b");
        c.add("b".into(), "last".into());
        assert_eq!(
            original.all(),
            [("b", "new"), ("b", "again"), ("a", "2"), ("ab", "")]
        );
        assert_eq!(c.all(), [("a", "2"), ("ab", ""), ("b", "last")]);
    }

    #[test]
    fn iter_reads_what_all_collects_in_insertion_order() {
        let c = sample();
        let pairs: Vec<_> = c.iter().collect();
        assert_eq!(pairs, [("b", "1"), ("b", "3"), ("a", "2"), ("ab", "")]);
        assert_eq!(pairs, c.all());
        assert_eq!(HashMapCollection::new().iter().count(), 0);
    }

    #[test]
    fn values_reads_what_get_collects() {
        let c = sample();
        assert_eq!(c.values("b"), ["1", "3"]);
        assert_eq!(c.get("b"), Some(vec!["1", "3"]));
        assert_eq!(c.values("ab"), [""]);
        // Keys are case-sensitive, and a missing key has no values.
        assert!(c.values("B").is_empty());
        assert_eq!(c.get("B"), None);
    }

    #[test]
    fn bytes_that_are_not_utf8_are_kept_and_read_back() {
        let mut c = HashMapCollection::new();
        c.add_bytes(&b"k\xff"[..], &b"v\xfe"[..]);
        c.add("k\\xff".to_string(), "text".to_string());
        assert_eq!(c.get_bytes(b"k\xff").unwrap(), [&b"v\xfe"[..]]);
        assert_eq!(c.values_bytes(b"k\xff"), ["v\u{f7fe}"]);
        assert_eq!(c.get("k\\xff"), Some(vec!["text"]));
        let all = c.all_bytes();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0], (b"k\xff"[..].into(), b"v\xfe"[..].into()));
        assert_eq!(all[1], (b"k\\xff"[..].into(), b"text"[..].into()));
        assert!(matches!(all[1], (Cow::Borrowed(_), Cow::Borrowed(_))));
        // The text accessors show each such byte as its stand-in.
        assert_eq!(c.all()[0], ("k\u{f7ff}", "v\u{f7fe}"));
        c.set_bytes(&b"k\xff"[..], "new");
        c.delete_bytes(b"k\\xff");
        let all = c.all_bytes();
        assert_eq!(all, [(b"k\xff"[..].into(), b"new"[..].into())]);
        assert!(c.get_bytes(b"missing").is_none());
    }

    #[test]
    fn iter_regex_reads_what_get_regex_collects() {
        let c = sample();
        let pattern = KeyRegex::new("^a");
        let pairs: Vec<_> = c.iter_regex(&pattern).collect();
        assert_eq!(pairs, [("a", "2"), ("ab", "")]);
        assert_eq!(pairs, c.get_regex(&pattern));
        let none = KeyRegex::new("^z");
        assert_eq!(c.iter_regex(&none).count(), 0);
    }
}
