//! Discussion #137: a message with nothing to check gets an empty `validate()`,
//! and the validators that hold it do not call it.

mod support;

use protoc_gen_protovalidate_buffa::{
    emit::Options,
    scan::{
        CelRule, FieldKind, FieldValidator, Ignore, MapStandard, MessageOneofSpec,
        MessageValidators, OneofValidator, PredefinedCel, RepeatedStandard, StringStandard,
    },
};
use rstest::{fixture, rstest};
use support::{
    Position, Representation, calls_in, field, holder_with_rule, holder_without_rule,
    is_empty_validate, is_full_validate, message, message_kind, render, ruled_string,
    validate_impl,
};

/// A message with a field of each kind and no rule.
#[fixture]
fn plain() -> MessageValidators {
    message(
        "Plain",
        vec![
            field("name", 1, FieldKind::String),
            field("count", 2, FieldKind::Optional(Box::new(FieldKind::Int32))),
            field("label", 3, FieldKind::Wrapper(Box::new(FieldKind::String))),
            field(
                "kind",
                4,
                FieldKind::Enum {
                    full_name: "test.v1.Kind".to_owned(),
                },
            ),
            field("blobs", 5, FieldKind::Repeated(Box::new(FieldKind::Bytes))),
            field(
                "totals",
                6,
                FieldKind::Map {
                    key: Box::new(FieldKind::String),
                    value: Box::new(FieldKind::Int64),
                },
            ),
            field("created", 7, message_kind("google.protobuf.Timestamp")),
            field(
                "payloads",
                8,
                FieldKind::Repeated(Box::new(message_kind("google.protobuf.Any"))),
            ),
        ],
    )
}

fn without_fast_path() -> Options {
    Options {
        fast_path: false,
        ..Options::default()
    }
}

#[rstest]
fn a_message_with_no_rules_gets_an_empty_validate(
    plain: MessageValidators,
    #[values(Representation::Owned, Representation::View)] representation: Representation,
) {
    let source = render(&[plain], &Options::default());
    let block = validate_impl(&source, "Plain", representation).expect("impl is emitted");
    assert!(is_empty_validate(block), "{block}");
}

#[rstest]
fn a_validator_does_not_call_a_message_with_nothing_to_check(
    plain: MessageValidators,
    #[values(
        Position::Direct,
        Position::Repeated,
        Position::MapValue,
        Position::OneofVariant
    )]
    position: Position,
    #[values(Representation::Owned, Representation::View)] representation: Representation,
) {
    let parent = || holder_with_rule("Parent", position, "Plain");

    let source = render(&[parent(), plain], &Options::default());
    let block = validate_impl(&source, "Parent", representation).expect("impl is emitted");
    assert!(is_full_validate(block), "{block}");
    assert_eq!(calls_in(block), 0, "{block}");
    assert!(!block.to_lowercase().contains("held"), "{block}");

    let plain = message("Plain", Vec::new());
    let source = render(&[parent(), plain], &without_fast_path());
    let block = validate_impl(&source, "Parent", representation).expect("impl is emitted");
    assert_eq!(calls_in(block), 1, "{block}");
}

#[rstest]
fn a_required_field_keeps_its_check_and_loses_the_call(
    plain: MessageValidators,
    #[values(Representation::Owned, Representation::View)] representation: Representation,
) {
    let parent = || {
        let mut parent = holder_without_rule("Parent", Position::Direct, "Plain");
        parent.field_rules[0].required = true;
        parent
    };

    let source = render(&[parent(), plain], &Options::default());
    let block = validate_impl(&source, "Parent", representation).expect("impl is emitted");
    assert!(block.contains("\"required\""), "{block}");
    assert_eq!(calls_in(block), 0, "{block}");
    // Only the `required` check reads the presence of the field.
    assert_eq!(block.matches("is_set()").count(), 1, "{block}");

    let plain = message("Plain", Vec::new());
    let source = render(&[parent(), plain], &without_fast_path());
    let block = validate_impl(&source, "Parent", representation).expect("impl is emitted");
    assert_eq!(calls_in(block), 1, "{block}");
}

#[rstest]
fn a_rule_two_levels_down_keeps_every_parent_full(
    #[values(
        Position::Direct,
        Position::Repeated,
        Position::MapValue,
        Position::OneofVariant
    )]
    position: Position,
    #[values(Representation::Owned, Representation::View)] representation: Representation,
) {
    let messages = [
        holder_without_rule("Top", position, "Middle"),
        holder_without_rule("Middle", position, "Leaf"),
        message("Leaf", vec![ruled_string("name", 1)]),
    ];
    let source = render(&messages, &Options::default());
    for (name, calls) in [("Top", 1), ("Middle", 1), ("Leaf", 0)] {
        let block = validate_impl(&source, name, representation).expect("impl is emitted");
        assert!(is_full_validate(block), "{name}: {block}");
        assert_eq!(calls_in(block), calls, "{name}: {block}");
    }
}

#[rstest]
fn a_recursive_message_with_no_rules_has_nothing_to_check(
    #[values(
        Position::Direct,
        Position::Repeated,
        Position::MapValue,
        Position::OneofVariant
    )]
    position: Position,
    #[values(Representation::Owned, Representation::View)] representation: Representation,
) {
    let source = render(
        &[holder_without_rule("Tree", position, "Tree")],
        &Options::default(),
    );
    let block = validate_impl(&source, "Tree", representation).expect("impl is emitted");
    assert!(is_empty_validate(block), "{block}");
}

#[rstest]
fn a_recursive_message_with_a_rule_keeps_its_scaffolding(
    #[values(
        Position::Direct,
        Position::Repeated,
        Position::MapValue,
        Position::OneofVariant
    )]
    position: Position,
    #[values(Representation::Owned, Representation::View)] representation: Representation,
) {
    let source = render(
        &[holder_with_rule("Tree", position, "Tree")],
        &Options::default(),
    );
    let block = validate_impl(&source, "Tree", representation).expect("impl is emitted");
    assert!(is_full_validate(block), "{block}");
    assert_eq!(calls_in(block), 1, "{block}");
}

#[rstest]
fn messages_that_hold_each_other_have_nothing_to_check_without_a_rule(
    #[values(Representation::Owned, Representation::View)] representation: Representation,
) {
    let messages = [
        holder_without_rule("Ping", Position::Direct, "Pong"),
        holder_without_rule("Pong", Position::Repeated, "Ping"),
    ];
    let source = render(&messages, &Options::default());
    for name in ["Ping", "Pong"] {
        let block = validate_impl(&source, name, representation).expect("impl is emitted");
        assert!(is_empty_validate(block), "{name}: {block}");
    }
}

#[rstest]
fn messages_that_hold_each_other_keep_their_scaffolding_with_a_rule_in_one(
    #[values(Representation::Owned, Representation::View)] representation: Representation,
) {
    let messages = [
        holder_without_rule("Ping", Position::Direct, "Pong"),
        holder_with_rule("Pong", Position::Repeated, "Ping"),
    ];
    let source = render(&messages, &Options::default());
    for name in ["Ping", "Pong"] {
        let block = validate_impl(&source, name, representation).expect("impl is emitted");
        assert!(is_full_validate(block), "{name}: {block}");
        assert_eq!(calls_in(block), 1, "{name}: {block}");
    }
}

#[rstest]
fn a_held_message_outside_the_input_keeps_its_call(
    #[values(
        Position::Direct,
        Position::Repeated,
        Position::MapValue,
        Position::OneofVariant
    )]
    position: Position,
    #[values(Representation::Owned, Representation::View)] representation: Representation,
) {
    let messages = [
        holder_without_rule("Parent", position, "other.v1.External"),
        holder_without_rule("Grandparent", position, "Parent"),
    ];
    let source = render(&messages, &Options::default());
    for name in ["Parent", "Grandparent"] {
        let block = validate_impl(&source, name, representation).expect("impl is emitted");
        assert!(is_full_validate(block), "{name}: {block}");
        assert_eq!(calls_in(block), 1, "{name}: {block}");
    }
}

#[rstest]
fn a_message_in_another_file_and_package_has_nothing_to_check(
    #[values(false, true)] file_per_package: bool,
    #[values(Representation::Owned, Representation::View)] representation: Representation,
) {
    let mut held = message("Plain", Vec::new());
    held.proto_name = "other.v1.Plain".to_owned();
    held.package = "other.v1".to_owned();
    held.source_file = "other/v1/plain.proto".to_owned();
    let parent = holder_with_rule("Parent", Position::Direct, "other.v1.Plain");
    let options = Options {
        file_per_package,
        ..Options::default()
    };
    let source = render(&[parent, held], &options);
    let block = validate_impl(&source, "Parent", representation).expect("impl is emitted");
    assert!(is_full_validate(block), "{block}");
    assert_eq!(calls_in(block), 0, "{block}");
}

#[rstest]
fn fast_path_off_emits_the_full_scaffolding_for_a_message_with_nothing_to_check(
    plain: MessageValidators,
    #[values(Representation::Owned, Representation::View)] representation: Representation,
) {
    let source = render(&[plain], &without_fast_path());
    let block = validate_impl(&source, "Plain", representation).expect("impl is emitted");
    assert!(is_full_validate(block), "{block}");
    assert!(block.contains("__cel_runtime_error__"), "{block}");
}

fn string_field_with(configure: impl FnOnce(&mut FieldValidator)) -> MessageValidators {
    let mut name = field("name", 1, FieldKind::String);
    configure(&mut name);
    message("Ruled", vec![name])
}

fn cel_rule() -> CelRule {
    CelRule {
        id: "rule".to_owned(),
        message: "message".to_owned(),
        expression: "this != ''".to_owned(),
        is_cel_expression: false,
    }
}

fn required_field() -> MessageValidators {
    string_field_with(|field| field.required = true)
}

fn field_cel() -> MessageValidators {
    string_field_with(|field| field.cel = vec![cel_rule()])
}

fn string_rule() -> MessageValidators {
    message("Ruled", vec![ruled_string("name", 1)])
}

fn empty_string_rule() -> MessageValidators {
    string_field_with(|field| field.standard.string = Some(StringStandard::default()))
}

fn repeated_rule() -> MessageValidators {
    let mut items = field("items", 1, FieldKind::Repeated(Box::new(FieldKind::String)));
    items.standard.repeated = Some(RepeatedStandard {
        min_items: Some(1),
        max_items: None,
        unique: None,
        items: None,
    });
    message("Ruled", vec![items])
}

fn map_rule() -> MessageValidators {
    let mut pairs = field(
        "pairs",
        1,
        FieldKind::Map {
            key: Box::new(FieldKind::String),
            value: Box::new(FieldKind::String),
        },
    );
    pairs.standard.map = Some(MapStandard {
        min_pairs: Some(1),
        max_pairs: None,
        keys: None,
        values: None,
    });
    message("Ruled", vec![pairs])
}

fn ignore_option() -> MessageValidators {
    string_field_with(|field| field.ignore = Ignore::Always)
}

fn predefined_rule() -> MessageValidators {
    let mut count = field("count", 1, FieldKind::Int32);
    count.standard.predefined = vec![PredefinedCel {
        id: "rule".to_owned(),
        message: "message".to_owned(),
        expression: "this > 0".to_owned(),
        rule_const: None,
        ext_number: 1000,
        ext_name: "test.v1.rule".to_owned(),
        ext_field_type: "Int32".to_owned(),
        family_override: None,
    }];
    message("Ruled", vec![count])
}

fn message_cel() -> MessageValidators {
    let mut ruled = message("Ruled", vec![field("name", 1, FieldKind::String)]);
    ruled.message_cel = vec![cel_rule()];
    ruled
}

fn message_oneof() -> MessageValidators {
    let mut ruled = message(
        "Ruled",
        vec![
            field("first", 1, FieldKind::String),
            field("second", 2, FieldKind::String),
        ],
    );
    ruled.message_oneofs = vec![MessageOneofSpec {
        fields: vec!["first".to_owned(), "second".to_owned()],
        required: false,
    }];
    ruled
}

fn oneof_with(required: bool, rule: bool) -> MessageValidators {
    let variant = || {
        let mut variant = if rule {
            ruled_string("variant", 1)
        } else {
            field("variant", 1, FieldKind::String)
        };
        variant.oneof_index = Some(0);
        variant.oneof_name = Some("choice".to_owned());
        variant
    };
    let mut ruled = message("Ruled", vec![variant()]);
    ruled.oneof_rules = vec![OneofValidator {
        name: "choice".to_owned(),
        rust_name: "choice".to_owned(),
        required,
        parent_msg_name: "Ruled".to_owned(),
        fields: vec![variant()],
    }];
    ruled
}

fn compile_error() -> MessageValidators {
    let mut broken = message("Ruled", vec![field("name", 1, FieldKind::String)]);
    broken.compile_error = Some("string rules on int32 field".to_owned());
    broken
}

#[rstest]
#[case::required(required_field())]
#[case::field_cel(field_cel())]
#[case::string_rule(string_rule())]
#[case::empty_string_rule(empty_string_rule())]
#[case::repeated_rule(repeated_rule())]
#[case::map_rule(map_rule())]
#[case::ignore_option(ignore_option())]
#[case::predefined_rule(predefined_rule())]
#[case::message_cel(message_cel())]
#[case::message_oneof(message_oneof())]
#[case::oneof_required(oneof_with(true, false))]
#[case::oneof_variant_rule(oneof_with(false, true))]
#[case::compile_error(compile_error())]
fn a_message_with_any_rule_keeps_its_validate(#[case] ruled: MessageValidators) {
    let source = render(&[ruled], &Options::default());
    for representation in [Representation::Owned, Representation::View] {
        let block = validate_impl(&source, "Ruled", representation).expect("impl is emitted");
        assert!(!is_empty_validate(block), "{block}");
    }
}

#[test]
fn a_message_with_a_oneof_and_no_rule_has_nothing_to_check() {
    let source = render(&[oneof_with(false, false)], &Options::default());
    for representation in [Representation::Owned, Representation::View] {
        let block = validate_impl(&source, "Ruled", representation).expect("impl is emitted");
        assert!(is_empty_validate(block), "{block}");
    }
}
