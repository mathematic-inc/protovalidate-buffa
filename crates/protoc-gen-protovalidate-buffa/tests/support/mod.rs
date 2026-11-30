//! Validators to render, and a reader for the rendered `impl Validate` blocks.
#![allow(dead_code, reason = "each test crate uses some of the helpers")]

use protoc_gen_protovalidate_buffa::{
    emit::{self, Options},
    scan::{
        FieldKind, FieldValidator, Ignore, MessageValidators, OneofValidator, StandardRules,
        StringStandard,
    },
};

/// Where a message holds another message.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Position {
    Direct,
    Repeated,
    MapValue,
    OneofVariant,
}

/// The type that carries an `impl Validate`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Shape {
    Owned,
    View,
}

pub(crate) fn message_kind(full_name: &str) -> FieldKind {
    FieldKind::Message {
        full_name: full_name.to_owned(),
    }
}

pub(crate) fn field(name: &str, number: i32, field_type: FieldKind) -> FieldValidator {
    FieldValidator {
        field_number: number,
        field_name: name.to_owned(),
        rust_name: name.to_owned(),
        field_type,
        required: false,
        ignore: Ignore::Unspecified,
        standard: StandardRules::default(),
        cel: Vec::new(),
        oneof_index: None,
        oneof_name: None,
        is_legacy_required: false,
        is_group: false,
    }
}

/// A string field with a `min_len` rule, the smallest rule that a message can carry.
pub(crate) fn ruled_string(name: &str, number: i32) -> FieldValidator {
    let mut field = field(name, number, FieldKind::String);
    field.standard.string = Some(StringStandard {
        min_len: Some(1),
        ..Default::default()
    });
    field
}

/// A message in package `test.v1`, named `test.v1.<name>`.
pub(crate) fn message(name: &str, field_rules: Vec<FieldValidator>) -> MessageValidators {
    MessageValidators {
        proto_name: format!("test.v1.{name}"),
        package: "test.v1".to_owned(),
        source_file: "test/v1/test.proto".to_owned(),
        message_cel: Vec::new(),
        message_oneofs: Vec::new(),
        field_rules,
        oneof_rules: Vec::new(),
        compile_error: None,
    }
}

/// A message with no rule that holds the message `held` at `position`. The full
/// name of `held` is `test.v1.<held>`, unless `held` has a dot.
pub(crate) fn holder_without_rule(name: &str, position: Position, held: &str) -> MessageValidators {
    let held_name = if held.contains('.') {
        held.to_owned()
    } else {
        format!("test.v1.{held}")
    };
    let held = || message_kind(&held_name);
    let mut message = message(name, Vec::new());
    match position {
        Position::Direct => message.field_rules.push(field("held", 10, held())),
        Position::Repeated => {
            let repeated = FieldKind::Repeated(Box::new(held()));
            message.field_rules.push(field("held", 10, repeated));
        }
        Position::MapValue => {
            let map = FieldKind::Map {
                key: Box::new(FieldKind::String),
                value: Box::new(held()),
            };
            message.field_rules.push(field("held", 10, map));
        }
        Position::OneofVariant => {
            // The emitter reads a variant from its oneof, not from the field list.
            let mut variant = field("held", 10, held());
            variant.oneof_index = Some(0);
            variant.oneof_name = Some("choice".to_owned());
            message.oneof_rules.push(OneofValidator {
                name: "choice".to_owned(),
                rust_name: "choice".to_owned(),
                required: false,
                parent_msg_name: name.to_owned(),
                fields: vec![variant],
            });
        }
    }
    message
}

/// A message with a string rule on an integer field, which the plugin cannot compile.
pub(crate) fn message_with_compile_error(name: &str) -> MessageValidators {
    let mut message = message(name, vec![field("name", 1, FieldKind::String)]);
    message.compile_error = Some("string rules on int32 field".to_owned());
    message
}

/// A message like `holder_without_rule`, with a rule of its own besides.
pub(crate) fn holder_with_rule(name: &str, position: Position, held: &str) -> MessageValidators {
    let mut message = holder_without_rule(name, position, held);
    message.field_rules.push(ruled_string("name", 1));
    message
}

/// Every rendered file, joined.
pub(crate) fn render(messages: &[MessageValidators], options: &Options) -> String {
    emit::render_with_options(messages, options)
        .expect("render must succeed")
        .into_iter()
        .filter_map(|file| file.content)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The text of the `impl Validate` block of message `name`, if the source has one.
pub(crate) fn validate_impl<'a>(source: &'a str, name: &str, shape: Shape) -> Option<&'a str> {
    let target = match shape {
        Shape::Owned => name.to_owned(),
        Shape::View => format!("__buffa::view::{name}View<'_>"),
    };
    let start = source.find(&format!("Validate for {target} {{"))?;
    let length = source[start..].find("\n}")?;
    Some(&source[start..start + length])
}

/// A `validate()` with nothing in it but `Ok(())`.
pub(crate) fn is_empty_validate(block: &str) -> bool {
    block.contains("::core::result::Result::Ok(())") && !block.contains("violations")
}

/// A `validate()` with the full scaffolding.
pub(crate) fn is_full_validate(block: &str) -> bool {
    block.contains("let mut violations")
}

/// The number of calls to the `validate()` of another message.
pub(crate) fn calls_in(block: &str) -> usize {
    block.matches(".validate()").count()
}
