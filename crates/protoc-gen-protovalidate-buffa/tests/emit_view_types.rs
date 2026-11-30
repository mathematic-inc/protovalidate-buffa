//! The plugin emits owned and view validators for a nested message.

mod support;

use protoc_gen_protovalidate_buffa::emit::Options;
use rstest::rstest;
use support::{message, render, ruled_string};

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
