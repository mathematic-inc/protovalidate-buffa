//! Regression tests for names that are Rust keywords: fields and oneofs, and the
//! packages and parent messages that make module paths.
//!
//! buffa names the generated struct field for a proto field `type` as the raw
//! identifier `r#type` (and `self`/`super`/`Self`/`crate`, which cannot be raw
//! identifiers, as `self_`/`super_`/`Self_`/`crate_`). The validator codegen
//! must emit accessors that match, otherwise `prettyplease`/`syn` cannot parse
//! the output and `proc_macro2::Ident::new` panics at generation time. buffa
//! names the modules of a package segment and of a parent message the same way:
//! `google.type` is `google::r#type`, and `Type.Inner` is `r#type::Inner`.
//!
//! See `buffa_codegen::idents::make_field_ident` for the source-of-truth
//! escaping these tests pin down.

mod support;

use protoc_gen_protovalidate_buffa::{
    emit::Options,
    scan::{CelRule, EnumStandard, FieldKind, FieldValidator, OneofValidator},
};
use rstest::rstest;
use support::{field, message, render, ruled_string};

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

/// The packaging `mod.rs` declares and imports the package segment `self` as buffa declares it.
#[test]
fn packaging_escapes_keyword_package_segment_that_cannot_be_raw() {
    let mut msg = message("M", vec![ruled_string("name", 1)]);
    msg.package = "google.self".to_owned();
    msg.proto_name = "google.self.M".to_owned();
    msg.source_file = "google/self/m.proto".to_owned();
    let src = render(&[msg], &Options::default());
    assert!(
        src.contains("pub mod self_ {"),
        "expected `pub mod self_ {{`, generated source was:\n{src}"
    );
    assert!(
        src.contains("pub(crate) use crate::proto::google::self_::*;"),
        "expected an import of `crate::proto::google::self_::*`, generated source was:\n{src}"
    );
}

/// A keyword segment of `proto_module` needs no `r#`. A raw segment and a path keyword such
/// as `super` stay as written.
#[rstest]
#[case::keyword("crate::type::proto", "crate::r#type::proto")]
#[case::raw_keyword("crate::r#type::proto", "crate::r#type::proto")]
#[case::path_keyword("super::proto", "super::proto")]
fn packaging_escapes_keyword_proto_module_segments(
    #[case] proto_module: &str,
    #[case] expected: &str,
) {
    let options = Options {
        proto_module: proto_module.to_owned(),
        ..Options::default()
    };
    let src = render(&[message("M", vec![ruled_string("name", 1)])], &options);
    let import = format!("pub(crate) use {expected}::test::v1::*;");
    assert!(
        src.contains(&import),
        "expected `{import}`, generated source was:\n{src}"
    );
}

/// Only `defined_only` names the enum type: `const`, `in` and `not_in` compare numbers.
fn defined_only_enum_field(full_name: &str) -> FieldValidator {
    let mut f = field(
        "kind",
        1,
        FieldKind::Enum {
            full_name: full_name.to_owned(),
        },
    );
    f.standard.enum_rules = Some(EnumStandard {
        r#const: None,
        defined_only: Some(true),
        in_set: Vec::new(),
        not_in: Vec::new(),
    });
    f
}

/// The path of an enum rule's type walks through the package segment `self` as buffa declares it.
#[test]
fn enum_rule_path_escapes_keyword_module_that_cannot_be_raw() {
    let msg = message("M", vec![defined_only_enum_field("google.self.DayOfWeek")]);
    let src = render(&[msg], &Options::default());
    let call = "<google::self_::DayOfWeek as ::buffa::Enumeration>";
    assert!(
        src.contains(call),
        "expected `{call}`, generated source was:\n{src}"
    );
}
