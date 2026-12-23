//! Implementation details shared with generated validators.

use std::{borrow::Borrow, collections::HashSet, hash::Hash};

use crate::{ValidationError, Violation};

/// The most violations that a [`ValidationError`] of a generated validator lists.
pub const MAX_VIOLATIONS: usize = 100;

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

/// A last-write-wins adapter over a protobuf map view.
///
/// Buffa's [`buffa::MapView`] retains duplicate wire entries. Validation must
/// instead observe protobuf map semantics, where only the last value for each
/// key exists. The adapter borrows the keys and the values. It allocates only
/// in [`Self::len`], for the set that counts the keys of a larger map.
#[derive(Debug)]
pub struct CanonicalMap<'view, 'buffer, K, V> {
    view: &'view buffa::MapView<'buffer, K, V>,
}

impl<'view, 'buffer, K, V> CanonicalMap<'view, 'buffer, K, V>
where
    K: PartialEq,
{
    /// Borrow a Buffa map view with canonical protobuf map semantics.
    #[must_use]
    pub const fn from_view(view: &'view buffa::MapView<'buffer, K, V>) -> Self {
        Self { view }
    }

    /// Return the number of distinct keys.
    #[must_use]
    pub fn len(&self) -> usize
    where
        K: Eq + Hash,
    {
        if self.view.len() <= 32 {
            self.view.len_unique()
        } else {
            self.view.keys().collect::<HashSet<_>>().len()
        }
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
        Q: PartialEq + ?Sized,
    {
        self.view.get(key)
    }

    /// Return whether `key` is present.
    #[must_use]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: PartialEq + ?Sized,
    {
        self.view.contains_key(key)
    }

    /// Iterate over distinct keys at their last wire position.
    pub fn keys(&self) -> impl Iterator<Item = &'view K> + use<'view, 'buffer, K, V> {
        self.view.iter_unique().map(|(key, _)| key)
    }

    /// Iterate over distinct key/value pairs at their last wire position.
    pub fn iter(&self) -> impl Iterator<Item = &'view (K, V)> + use<'view, 'buffer, K, V> {
        self.view.iter_unique()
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
