//! Discussion #137: the `owned` and `views` plugin options.

use protoc_gen_protovalidate_buffa::emit::Options;
use rstest::rstest;

#[rstest]
#[case::owned_false("owned=false", false, true)]
#[case::owned_true("owned=true", true, true)]
#[case::owned_bare("owned", true, true)]
#[case::views_false("views=false", true, false)]
#[case::views_true("views=true", true, true)]
#[case::views_bare("views", true, true)]
#[case::empty("", true, true)]
#[case::spaces_and_unknown_keys(" owned = false , unknown=1 , ", false, true)]
#[case::the_last_value_wins("owned=false,owned=true", true, true)]
#[case::a_later_value_can_clear_a_conflict("owned=false,views=false,views=true", false, true)]
fn a_flag_sets_its_option(#[case] parameter: &str, #[case] owned: bool, #[case] views: bool) {
    let options = Options::parse(parameter).expect("valid parameter");
    assert_eq!((options.owned, options.views), (owned, views));
}

#[rstest]
#[case::owned_empty("owned=", "owned must be true or false, got \"\"")]
#[case::owned_word("owned=no", "owned must be true or false, got \"no\"")]
#[case::views_digit("views=0", "views must be true or false, got \"0\"")]
#[case::views_case("views=FALSE", "views must be true or false, got \"FALSE\"")]
fn a_value_other_than_true_or_false_is_an_error(#[case] parameter: &str, #[case] message: &str) {
    let error = Options::parse(parameter).expect_err("invalid value");
    assert_eq!(error.to_string(), message);
}

#[rstest]
#[case::owned_first("owned=false,views=false")]
#[case::views_first("views=false,owned=false")]
fn owned_and_views_both_false_is_an_error(#[case] parameter: &str) {
    let error = Options::parse(parameter).expect_err("no validator would remain");
    assert!(
        error.to_string().contains("cannot both be false"),
        "{error}"
    );
}

#[test]
fn the_existing_keys_still_parse() {
    let options = Options::parse("proto_module=crate::messages, packaging=false,file_per_package")
        .expect("valid parameter");
    assert_eq!(options.proto_module, "crate::messages");
    assert!(!options.packaging);
    assert!(options.file_per_package);
    // A `proto_module` with no value keeps the default.
    assert_eq!(
        Options::parse("proto_module")
            .expect("valid parameter")
            .proto_module,
        Options::default().proto_module
    );
    assert_eq!(
        Options::parse("packaging=no")
            .expect_err("invalid value")
            .to_string(),
        "packaging must be true or false, got \"no\""
    );
}
