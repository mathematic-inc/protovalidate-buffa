//! Discussion #137: `owned` and `views` choose which `impl Validate` the plugin emits.

mod support;

use protoc_gen_protovalidate_buffa::{
    emit::{self, Options},
    scan::{FieldKind, MessageValidators},
};
use rstest::rstest;
use support::{
    Shape, field, message, message_with_compile_error, render, ruled_string, validate_impl,
};

#[derive(Clone, Copy, Debug)]
enum MessageCase {
    WithRule,
    NothingToCheck,
    CompileError,
}

fn messages(case: MessageCase) -> Vec<MessageValidators> {
    vec![match case {
        MessageCase::WithRule => message("M", vec![ruled_string("name", 1)]),
        MessageCase::NothingToCheck => message("M", vec![field("name", 1, FieldKind::String)]),
        MessageCase::CompileError => message_with_compile_error("M"),
    }]
}

fn emitted_impls(source: &str) -> [bool; 2] {
    [Shape::Owned, Shape::View].map(|shape| validate_impl(source, "M", shape).is_some())
}

#[rstest]
fn owned_false_emits_only_view_impls(
    #[values(
        MessageCase::WithRule,
        MessageCase::NothingToCheck,
        MessageCase::CompileError
    )]
    case: MessageCase,
) {
    let options = Options {
        owned: false,
        ..Options::default()
    };
    let source = render(&messages(case), &options);
    assert_eq!(emitted_impls(&source), [false, true], "{source}");
}

#[rstest]
fn views_false_emits_only_owned_impls(
    #[values(
        MessageCase::WithRule,
        MessageCase::NothingToCheck,
        MessageCase::CompileError
    )]
    case: MessageCase,
) {
    let options = Options {
        views: false,
        ..Options::default()
    };
    let source = render(&messages(case), &options);
    assert_eq!(emitted_impls(&source), [true, false], "{source}");
}

#[test]
fn owned_and_views_both_false_is_an_error() {
    let options = Options {
        owned: false,
        views: false,
        ..Options::default()
    };
    for messages in [Vec::new(), messages(MessageCase::WithRule)] {
        let error =
            emit::render_with_options(&messages, &options).expect_err("no validator would remain");
        assert!(
            error.to_string().contains("cannot both be false"),
            "{error}"
        );
    }
}
