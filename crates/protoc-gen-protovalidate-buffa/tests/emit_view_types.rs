//! The plugin emits owned and view validators for a nested message.

mod support;

use protoc_gen_protovalidate_buffa::{
    emit::Options,
    scan::{CelRule, FieldKind, MapStandard},
};
use rstest::rstest;
use support::{Shape, field, message, render, ruled_string, validate_impl};

/// buffa names the module of each parent message in snake case.
#[rstest]
#[case::upper_camel_parent("Outer.Nested", "outer::Nested")]
#[case::lower_camel_parent("outerMsg.Nested", "outer_msg::Nested")]
fn nested_message_emits_owned_and_view_validators(#[case] name: &str, #[case] path: &str) {
    let source = render(
        &[message(name, vec![ruled_string("name", 1)])],
        &Options::default(),
    );

    assert!(
        source.contains(&format!("Validate for {path} {{")),
        "{source}"
    );
    assert!(
        source.contains(&format!("Validate for __buffa::view::{path}View<'_> {{")),
        "{source}"
    );
    assert_eq!(source.matches("let mut violations").count(), 2);
    assert!(!source.contains("to_owned_message"));
}

#[rstest]
fn all_reads_of_a_map_view_use_the_indexes_of_the_call() {
    let text = || Box::new(FieldKind::String);
    let mut entries = field(
        "entries",
        1,
        FieldKind::Map {
            key: text(),
            value: text(),
        },
    );
    entries.standard.map = Some(MapStandard {
        min_pairs: None,
        max_pairs: Some(8),
        keys: None,
        values: None,
    });
    let needed = field("needed", 2, FieldKind::Repeated(text()));
    let mut request = message("Request", vec![entries, needed]);
    request.message_cel.push(CelRule {
        id: "needed".to_owned(),
        message: String::new(),
        expression: "this.needed.all(key, key in this.entries)".to_owned(),
        is_cel_expression: false,
    });

    let source = render(&[request], &Options::default());
    let view = validate_impl(&source, "Request", Shape::View).expect("a view validator");

    assert_eq!(view.matches("MapIndexes::default()").count(), 1, "{view}");
    assert_eq!(view.matches("CanonicalMap::indexed(").count(), 2, "{view}");
}
