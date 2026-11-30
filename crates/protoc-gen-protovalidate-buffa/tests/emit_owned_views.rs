//! Discussion #137: `owned` and `views` choose which `impl Validate` the plugin emits.

mod support;

use protoc_gen_protovalidate_buffa::{
    emit::{self, Options},
    scan::{FieldKind, MapStandard, MessageValidators},
};
use rstest::rstest;
use support::{Representation, field, message, render, ruled_string, validate_impl};

#[derive(Clone, Copy, Debug)]
enum Kind {
    WithRule,
    NothingToCheck,
    CompileError,
}

fn messages(kind: Kind) -> Vec<MessageValidators> {
    let mut validators = match kind {
        Kind::WithRule => message("M", vec![ruled_string("name", 1)]),
        Kind::NothingToCheck => message("M", vec![field("name", 1, FieldKind::String)]),
        Kind::CompileError => message("M", Vec::new()),
    };
    if matches!(kind, Kind::CompileError) {
        validators.compile_error = Some("string rules on int32 field".to_owned());
    }
    vec![validators]
}

fn impls(source: &str) -> [bool; 2] {
    [Representation::Owned, Representation::View]
        .map(|representation| validate_impl(source, "M", representation).is_some())
}

#[rstest]
fn the_defaults_emit_both_impls(
    #[values(Kind::WithRule, Kind::NothingToCheck, Kind::CompileError)] kind: Kind,
) {
    let source = render(&messages(kind), &Options::default());
    assert_eq!(impls(&source), [true, true], "{source}");
}

#[rstest]
fn owned_false_emits_only_view_impls(
    #[values(Kind::WithRule, Kind::NothingToCheck, Kind::CompileError)] kind: Kind,
) {
    let options = Options {
        owned: false,
        ..Options::default()
    };
    let source = render(&messages(kind), &options);
    assert_eq!(impls(&source), [false, true], "{source}");
}

#[rstest]
fn views_false_emits_only_owned_impls(
    #[values(Kind::WithRule, Kind::NothingToCheck, Kind::CompileError)] kind: Kind,
) {
    let options = Options {
        views: false,
        ..Options::default()
    };
    let source = render(&messages(kind), &options);
    assert_eq!(impls(&source), [true, false], "{source}");
}

#[test]
fn owned_and_views_both_false_is_an_error() {
    let options = Options {
        owned: false,
        views: false,
        ..Options::default()
    };
    for messages in [Vec::new(), messages(Kind::WithRule)] {
        let error =
            emit::render_with_options(&messages, &options).expect_err("no validator would remain");
        assert!(
            error.to_string().contains("cannot both be false"),
            "{error}"
        );
    }
}

#[rstest]
#[case::both_impls(true, true, true)]
#[case::view_impls_only(false, true, true)]
#[case::owned_impls_only(true, false, false)]
fn only_a_view_impl_binds_a_canonical_map(
    #[case] owned: bool,
    #[case] views: bool,
    #[case] binds: bool,
) {
    let mut pairs = field(
        "pairs",
        3,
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
    let options = Options {
        owned,
        views,
        ..Options::default()
    };
    let source = render(&[message("M", vec![pairs])], &options);
    assert_eq!(source.contains("CanonicalMap"), binds, "{source}");
}
