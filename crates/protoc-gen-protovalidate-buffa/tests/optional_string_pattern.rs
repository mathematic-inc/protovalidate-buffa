//! Regression test for `optional string` (explicit presence) and oneof string
//! members carrying a `string.pattern` rule.
//!
//! `emit_string_value` is shared between owned messages and borrowed views.
//! The `pattern` check passes `v` to `Regex::is_match`, which takes `&str`.
//! These tests pin that the emitted check borrows via `AsRef`, so both
//! representations compile without cloning. See
//! `emit_string_value` in `src/emit/scalar.rs` for why this matters.

mod support;

use protoc_gen_protovalidate_buffa::{
    emit::Options,
    scan::{FieldKind, FieldValidator, OneofValidator, StringStandard},
};
use support::{field, message, render};

fn string_field_with_pattern(field_type: FieldKind) -> FieldValidator {
    let mut field = field("name", 1, field_type);
    field.standard.string = Some(StringStandard {
        pattern: Some("^a".to_string()),
        ..Default::default()
    });
    field
}

/// The emitted `pattern` check must borrow the value through `AsRef`.
fn assert_pattern_borrows(src: &str) {
    let compact = src
        .split_whitespace()
        .collect::<String>()
        .replace(",>", ">");
    assert!(
        compact.contains("is_match(::core::convert::AsRef::<str>::as_ref("),
        "pattern check must borrow the value through `AsRef`; generated source was:\n{src}"
    );
}

/// An `optional string` field borrows its inner value.
#[test]
fn optional_string_pattern_borrows_value() {
    let f = string_field_with_pattern(FieldKind::Optional(Box::new(FieldKind::String)));
    let src = render(&[message("M", vec![f])], &Options::default());
    assert_pattern_borrows(&src);
}

/// A oneof string member uses the same representation-neutral borrow.
#[test]
fn oneof_string_pattern_borrows_value() {
    let mut member = string_field_with_pattern(FieldKind::String);
    member.oneof_name = Some("kind".to_string());
    member.oneof_index = Some(0);

    let oneof = OneofValidator {
        name: "kind".to_string(),
        rust_name: "kind".to_string(),
        required: false,
        parent_msg_name: "M".to_string(),
        fields: vec![member],
    };
    let mut msg = message("M", Vec::new());
    msg.oneof_rules = vec![oneof];
    let src = render(&[msg], &Options::default());
    assert_pattern_borrows(&src);
}
