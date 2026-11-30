//! The plugin emits owned and view validators for a nested message.

mod support;

use protoc_gen_protovalidate_buffa::emit::Options;
use support::{message, render, ruled_string};

#[test]
fn nested_message_emits_owned_and_view_validators() {
    let source = render(
        &[message("Outer.Nested", vec![ruled_string("name", 1)])],
        &Options::default(),
    );

    assert!(source.contains("Validate for outer::Nested"));
    assert!(source.contains("Validate for __buffa::view::outer::NestedView<'_>"));
    assert_eq!(source.matches("let mut violations").count(), 2);
    assert!(!source.contains("to_owned_message"));
}
