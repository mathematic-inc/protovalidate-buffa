//! Implementation details shared with generated validators.

use std::{
    borrow::{Borrow, Cow},
    cell::{Cell, OnceCell, RefCell},
    collections::{HashMap, hash_map::RandomState},
    hash::{BuildHasher, Hash},
    marker::PhantomData,
    rc::Rc,
};

use hashbrown::{HashTable, hash_table::Entry};

use crate::{Subscript, ValidationError, Violation};

/// The most violations that a [`ValidationError`] of a generated validator lists.
pub const MAX_VIOLATIONS: usize = 100;

/// The most bytes of a `string` map key that a violation path holds.
const MAX_PATH_KEY_BYTES: usize = 1024;

/// A map view with more entries than this gets an index of its keys. A smaller one is scanned.
const MAX_SCANNED_ENTRIES: usize = 32;

/// The path subscript of a `string` map key: the key, cut at a character boundary so that it
/// has at most 1024 bytes.
#[must_use]
pub fn string_key_subscript(key: &str) -> Subscript {
    let mut end = key.len().min(MAX_PATH_KEY_BYTES);
    while !key.is_char_boundary(end) {
        end -= 1;
    }
    Subscript::StringKey(Cow::Owned(key[..end].to_owned()))
}

/// Turns the violations that a generated validator found into its result.
///
/// A violation with the rule ID `__cel_runtime_error__` marks a rule that could
/// not run. The first marker becomes the runtime error, wherever it stands in
/// the list. Otherwise, the first [`MAX_VIOLATIONS`] violations stay.
///
/// # Errors
///
/// Returns a [`ValidationError`] when `violations` is not empty.
pub fn validation_result(mut violations: Vec<Violation>) -> Result<(), ValidationError> {
    if let Some(index) = violations
        .iter()
        .position(|v| v.rule_id == "__cel_runtime_error__")
    {
        return Err(ValidationError {
            runtime_error: Some(violations.swap_remove(index).message.into_owned()),
            ..Default::default()
        });
    }
    if violations.is_empty() {
        return Ok(());
    }
    violations.truncate(MAX_VIOLATIONS);
    Err(ValidationError {
        violations,
        ..Default::default()
    })
}

/// The last entry of each key of one map view.
#[derive(Debug)]
struct KeyIndex {
    hasher: RandomState,
    /// The position of the last entry of each key.
    last: HashTable<u32>,
    /// By position, whether a later entry has the same key.
    replaced: Vec<bool>,
}

// The functions of the index are not inlined, so that the reads of a small map stay small.
impl KeyIndex {
    #[inline(never)]
    fn new<K: Eq + Hash, V>(entries: &[(K, V)]) -> Self {
        let hasher = RandomState::new();
        let mut last = HashTable::with_capacity(entries.len());
        let mut replaced = vec![false; entries.len()];
        for (position, (key, _)) in (0_u32..).zip(entries) {
            let slot = last.entry(
                hasher.hash_one(key),
                |&other| entries[other as usize].0 == *key,
                |&other| hasher.hash_one(&entries[other as usize].0),
            );
            match slot {
                Entry::Occupied(mut slot) => {
                    replaced[*slot.get() as usize] = true;
                    *slot.get_mut() = position;
                }
                Entry::Vacant(slot) => {
                    slot.insert(position);
                }
            }
        }
        Self {
            hasher,
            last,
            replaced,
        }
    }

    /// The last entry of `key` in `entries`, which are the entries that made the index.
    #[inline(never)]
    fn entry<'entries, K, V, Q>(
        &self,
        entries: &'entries [(K, V)],
        key: &Q,
    ) -> Option<&'entries (K, V)>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.last
            .find(self.hasher.hash_one(key), |&position| {
                entries[position as usize].0.borrow() == key
            })
            .map(|&position| &entries[position as usize])
    }
}

/// The indexes of the map views that one `validate` call reads, at most one for each map.
#[derive(Debug, Default)]
pub struct MapIndexes<'view> {
    by_address: RefCell<HashMap<usize, Rc<KeyIndex>>>,
    /// Each map view outlives this value, so no two of them have the same address.
    views: PhantomData<Cell<&'view ()>>,
}

impl<'view> MapIndexes<'view> {
    /// The index of `view`, made at the first call for it.
    #[inline(never)]
    fn of<K: Eq + Hash, V>(&self, view: &'view buffa::MapView<'_, K, V>) -> Rc<KeyIndex> {
        Rc::clone(
            self.by_address
                .borrow_mut()
                .entry(std::ptr::from_ref(view).addr())
                .or_insert_with(|| Rc::new(KeyIndex::new(view.iter().as_slice()))),
        )
    }
}

/// A last-write-wins adapter over a protobuf map view.
///
/// Buffa's [`buffa::MapView`] retains duplicate wire entries. Validation must
/// instead observe protobuf map semantics, where only the last value for each
/// key exists. The adapter borrows the keys and the values. For a map of more
/// than 32 entries, it makes an index of the keys.
#[derive(Debug)]
pub struct CanonicalMap<'view, 'buffer, K, V> {
    view: &'view buffa::MapView<'buffer, K, V>,
    index: OnceCell<Rc<KeyIndex>>,
}

impl<'view, 'buffer, K, V> CanonicalMap<'view, 'buffer, K, V>
where
    K: PartialEq,
{
    /// Borrow a Buffa map view with canonical protobuf map semantics.
    ///
    /// [`Self::len`], [`Self::keys`] and [`Self::iter`] make the index. Before
    /// that, [`Self::get`] and [`Self::contains_key`] scan the entries.
    #[must_use]
    pub const fn from_view(view: &'view buffa::MapView<'buffer, K, V>) -> Self {
        Self {
            view,
            index: OnceCell::new(),
        }
    }

    /// Borrow a map view with the index that `indexes` holds for it.
    #[must_use]
    pub fn indexed(view: &'view buffa::MapView<'buffer, K, V>, indexes: &MapIndexes<'view>) -> Self
    where
        K: Eq + Hash,
    {
        let index = OnceCell::new();
        if view.len() > MAX_SCANNED_ENTRIES {
            index.get_or_init(|| indexes.of(view));
        }
        Self { view, index }
    }

    fn entries(&self) -> &'view [(K, V)] {
        self.view.iter().as_slice()
    }

    /// The index of a map that is too large to scan.
    fn index(&self) -> Option<&Rc<KeyIndex>>
    where
        K: Eq + Hash,
    {
        (self.view.len() > MAX_SCANNED_ENTRIES).then(|| {
            self.index
                .get_or_init(|| Rc::new(KeyIndex::new(self.entries())))
        })
    }

    /// Return the number of distinct keys.
    #[must_use]
    pub fn len(&self) -> usize
    where
        K: Eq + Hash,
    {
        self.index()
            .map_or_else(|| self.view.len_unique(), |index| index.last.len())
    }

    /// Return whether the canonical map contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.view.is_empty()
    }

    /// Return the last value associated with `key`.
    #[must_use]
    pub fn get<Q>(&self, key: &Q) -> Option<&'view V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.index.get().map_or_else(
            || self.view.get(key),
            |index| index.entry(self.entries(), key).map(|(_, value)| value),
        )
    }

    /// Return whether `key` is present.
    #[must_use]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.get(key).is_some()
    }

    /// Iterate over distinct keys at their last wire position.
    pub fn keys(&self) -> impl Iterator<Item = &'view K> + use<'view, 'buffer, K, V>
    where
        K: Eq + Hash,
    {
        self.iter().map(|(key, _)| key)
    }

    /// Iterate over distinct key/value pairs at their last wire position.
    pub fn iter(&self) -> impl Iterator<Item = &'view (K, V)> + use<'view, 'buffer, K, V>
    where
        K: Eq + Hash,
    {
        let entries = self.entries();
        let index = self.index().map(Rc::clone);
        entries
            .iter()
            .enumerate()
            .filter_map(move |(position, entry)| {
                let replaced = index.as_ref().map_or_else(
                    || {
                        entries[position + 1..]
                            .iter()
                            .any(|(later, _)| *later == entry.0)
                    },
                    |index| index.replaced[position],
                );
                (!replaced).then_some(entry)
            })
    }
}

/// The default payload of a tuple variant, such as an unselected oneof
/// alternative's value.
#[must_use]
pub fn variant_default<T: Default, R>(_variant: fn(T) -> R) -> T {
    T::default()
}

/// Borrows a value through any references to it. Method lookup on `&&T`
/// stops at `T`, the first `Default` type, since references aren't.
pub trait Referent: Default {
    /// Borrow the value itself.
    fn referent(&self) -> &Self {
        self
    }
}

impl<T: Default> Referent for T {}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        hash::{Hash, Hasher},
    };

    use super::{CanonicalMap, MapIndexes};

    /// A map key that counts how often it is compared.
    struct Key<'count>(u32, &'count Cell<usize>);

    impl PartialEq for Key<'_> {
        fn eq(&self, other: &Self) -> bool {
            self.1.set(self.1.get() + 1);
            self.0 == other.0
        }
    }

    impl Eq for Key<'_> {}

    impl Hash for Key<'_> {
        fn hash<H: Hasher>(&self, state: &mut H) {
            self.0.hash(state);
        }
    }

    #[test]
    fn all_reads_of_a_large_map_view_use_one_index() {
        let comparisons = Cell::new(0);
        let key = |number| Key(number, &comparisons);
        // Each key has two entries, and the second one counts.
        let view = buffa::MapView::new(
            (0..80)
                .map(|position| (key(position % 40), position / 40))
                .collect(),
        );
        let indexes = MapIndexes::default();

        for number in 0..40 {
            assert_eq!(
                CanonicalMap::indexed(&view, &indexes).get(&key(number)),
                Some(&1)
            );
        }
        let map = CanonicalMap::indexed(&view, &indexes);
        assert_eq!(map.len(), 40);
        assert!(
            map.iter()
                .map(|(key, value)| (key.0, *value))
                .eq((0..40).map(|number| (number, 1)))
        );

        // A scan for each read compares far more often.
        assert!(comparisons.get() < 2 * view.len(), "{}", comparisons.get());
    }
}
