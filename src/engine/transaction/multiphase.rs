//! Match history for chains a multiphase ruleset evaluates in more than one
//! phase, so that a chain matches once on the same values.

use std::collections::{HashMap, HashSet};

/// What a link matched on: the collection of the variable and its
/// transformed value. Coraza compares these and ignores the member key. A
/// rule without targets matches on nothing.
pub(super) type Field = Option<(Box<str>, String)>;
// A completed chain represents all combinations of its links.
type Link = HashSet<Field>;
type Chain = Vec<Link>;

#[derive(Default)]
pub(super) struct ChainHistory {
    completed: HashMap<String, Vec<Chain>>,
    pending: Chain,
}

impl ChainHistory {
    /// Whether the link at `depth` of the chain `id` may match on `field`:
    /// not when it is the last link and the chain has already completed with
    /// these values. `first` is set for the first value of the link.
    pub(super) fn accept(
        &mut self,
        id: &str,
        depth: usize,
        first: bool,
        last: bool,
        field: Field,
    ) -> bool {
        if first {
            self.pending.truncate(depth);
            self.pending.push(Link::new());
        }
        if last && field.is_some() {
            // Two Cartesian products overlap exactly when every pair of
            // corresponding levels overlaps. Test that without expanding
            // the products, which can grow exponentially with chain length.
            if self.completed.get(id).is_some_and(|histories| {
                histories.iter().any(|old| {
                    old.len() == depth + 1
                        && old[depth].contains(&field)
                        && old[..depth]
                            .iter()
                            .zip(&self.pending)
                            .all(|(left, right)| !left.is_disjoint(right))
                })
            }) {
                return false;
            }
        }
        self.pending[depth].insert(field);
        true
    }

    // Called once, from each copy of the interpreter (`VariablelessMatches`).
    #[inline(always)]
    pub(super) fn complete(&mut self, id: &str) {
        let chain = std::mem::take(&mut self.pending);
        if let Some(histories) = self.completed.get_mut(id) {
            histories.push(chain);
        } else {
            self.completed.insert(id.to_owned(), vec![chain]);
        }
    }
}
