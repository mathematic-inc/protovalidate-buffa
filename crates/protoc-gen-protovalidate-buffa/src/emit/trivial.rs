//! Find the messages whose `validate()` can only return `Ok(())`.
//!
//! Such a message needs no scaffolding, and a validator that holds it needs no
//! call to it. The check errs toward "has something to check": a message that
//! this module misses keeps its full `validate()`.

use std::collections::{HashMap, HashSet};

use crate::scan::{FieldKind, FieldValidator, MessageValidators, OneofValidator, StandardRules};

use super::value::validated_message;

/// The names of the messages in `messages` that have nothing to check.
///
/// A message has nothing to check when it has no rules and each message it
/// holds has nothing to check. A held message that is not in `messages` is
/// unknown, so it counts as one that has something to check.
///
/// The result is the largest such set, so a recursive message with no rules
/// has nothing to check, and so has each message of a cycle without rules.
pub(super) fn trivial_messages(messages: &[MessageValidators]) -> HashSet<&str> {
    let known: HashSet<&str> = messages.iter().map(|m| m.proto_name.as_str()).collect();
    let mut holders: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut checked: HashSet<&str> = HashSet::new();
    let mut pending: Vec<&str> = Vec::new();
    for message in messages {
        let name = message.proto_name.as_str();
        let mut unknown_held = false;
        for held in held_messages(message) {
            holders.entry(held).or_default().push(name);
            unknown_held |= !known.contains(held);
        }
        if (unknown_held || has_rules(message)) && checked.insert(name) {
            pending.push(name);
        }
    }
    while let Some(name) = pending.pop() {
        for &holder in holders.get(name).into_iter().flatten() {
            if checked.insert(holder) {
                pending.push(holder);
            }
        }
    }
    known.difference(&checked).copied().collect()
}

/// The messages that `message` calls `validate()` on: those that a field, a
/// repeated item, a map value or a oneof variant holds. These are the values that
/// `field::emit` and `oneof::emit` pass to `value::emit` as a message.
fn held_messages(message: &MessageValidators) -> impl Iterator<Item = &str> {
    message
        .field_rules
        .iter()
        .chain(message.oneof_rules.iter().flat_map(|oneof| &oneof.fields))
        .filter_map(|field| {
            validated_message(match &field.field_type {
                FieldKind::Repeated(item) => item,
                FieldKind::Map { value, .. } => value,
                kind => kind,
            })
        })
}

/// Whether the message has any rule at all, including rule options that
/// emit nothing, such as an empty `string: {}`.
fn has_rules(message: &MessageValidators) -> bool {
    let MessageValidators {
        proto_name: _,
        package: _,
        source_file: _,
        message_cel,
        message_oneofs,
        field_rules,
        oneof_rules,
        compile_error,
    } = message;
    compile_error.is_some()
        || !message_cel.is_empty()
        || !message_oneofs.is_empty()
        || field_rules.iter().any(field_has_rules)
        || oneof_rules.iter().any(oneof_has_rules)
}

fn oneof_has_rules(oneof: &OneofValidator) -> bool {
    let OneofValidator {
        name: _,
        rust_name: _,
        required,
        parent_msg_name: _,
        fields,
    } = oneof;
    *required || fields.iter().any(field_has_rules)
}

fn field_has_rules(field: &FieldValidator) -> bool {
    let FieldValidator {
        field_number: _,
        field_name: _,
        rust_name: _,
        field_type: _,
        required,
        ignore,
        standard,
        cel,
        oneof_index: _,
        oneof_name: _,
        is_legacy_required: _,
        is_group: _,
    } = field;
    *required
        || *ignore != crate::scan::Ignore::Unspecified
        || !cel.is_empty()
        || standard_has_rules(standard)
}

const fn standard_has_rules(standard: &StandardRules) -> bool {
    let StandardRules {
        string,
        bytes,
        int32,
        int64,
        uint32,
        uint64,
        float,
        double,
        enum_rules,
        repeated,
        map,
        bool_rules,
        any_rules,
        duration,
        timestamp,
        field_mask,
        predefined,
    } = standard;
    string.is_some()
        || bytes.is_some()
        || int32.is_some()
        || int64.is_some()
        || uint32.is_some()
        || uint64.is_some()
        || float.is_some()
        || double.is_some()
        || enum_rules.is_some()
        || repeated.is_some()
        || map.is_some()
        || bool_rules.is_some()
        || any_rules.is_some()
        || duration.is_some()
        || timestamp.is_some()
        || field_mask.is_some()
        || !predefined.is_empty()
}
