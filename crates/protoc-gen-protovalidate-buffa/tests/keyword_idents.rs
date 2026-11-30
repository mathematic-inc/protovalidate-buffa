//! Regression tests for fields / oneofs whose proto name is a Rust keyword.
//!
//! buffa names the generated struct field for a proto field `type` as the raw
//! identifier `r#type` (and `self`/`super`/`Self`/`crate`, which cannot be raw
//! identifiers, as `self_`/`super_`/`Self_`/`crate_`). The validator codegen
//! must emit accessors that match, otherwise `prettyplease`/`syn` cannot parse
//! the output and `proc_macro2::Ident::new` panics at generation time.
//!
//! See `buffa_codegen::idents::make_field_ident` for the source-of-truth
//! escaping these tests pin down.

mod support;

use protoc_gen_protovalidate_buffa::{
    emit::Options,
    scan::{CelRule, FieldKind, OneofValidator},
};
use support::{field, message, render};

/// A plain (raw-able) keyword field name must become `self.r#type`.
#[test]
fn required_field_named_type_uses_raw_ident() {
    let mut f = field("type", 1, FieldKind::String);
    f.required = true;
    let src = render(&[message("M", vec![f])], &Options::default());
    assert!(
        src.contains("self.r#type"),
        "expected `self.r#type` accessor, generated source was:\n{src}"
    );
}

/// `self` cannot be a raw identifier, so buffa suffixes it: the accessor must
/// be `self.self_`. Today this panics in `Ident::new_raw`.
#[test]
fn required_field_named_self_uses_suffixed_ident() {
    let mut f = field("self", 1, FieldKind::String);
    f.required = true;
    let src = render(&[message("M", vec![f])], &Options::default());
    assert!(
        src.contains("self.self_"),
        "expected `self.self_` accessor, generated source was:\n{src}"
    );
}

/// A field-level CEL rule on a keyword-named field. Today the field accessor is
/// built with `format_ident!("{}", "type")`, which panics.
#[test]
fn field_cel_on_keyword_named_field_does_not_panic() {
    let mut f = field("type", 1, FieldKind::String);
    f.cel = vec![CelRule {
        id: "type_rule".to_string(),
        message: "must be non-empty".to_string(),
        expression: "this != ''".to_string(),
        is_cel_expression: false,
    }];
    // Must not panic during render.
    let _ = render(&[message("M", vec![f])], &Options::default());
}

/// A required oneof whose proto name is a keyword. Today the accessor is built
/// with `parse_str::<syn::Ident>("type")`, which returns `Err` and fails codegen.
#[test]
fn required_oneof_named_type_uses_raw_ident() {
    let mut msg = message("M", Vec::new());
    msg.oneof_rules = vec![OneofValidator {
        name: "type".to_string(),
        rust_name: "type".to_string(),
        required: true,
        parent_msg_name: "M".to_string(),
        fields: Vec::new(),
    }];
    let src = render(&[msg], &Options::default());
    assert!(
        src.contains("self.r#type"),
        "expected `self.r#type` oneof accessor, generated source was:\n{src}"
    );
}
