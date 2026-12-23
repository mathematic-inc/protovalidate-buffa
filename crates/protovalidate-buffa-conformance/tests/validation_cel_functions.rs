//! CEL functions of protovalidate that the generated validators compile, in owned messages and
//! views.

use buffa::{HasMessageView, Message};
use protovalidate_buffa::Validate;
use rstest::rstest;

#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    dead_code,
    elided_lifetimes_in_paths,
    missing_debug_implementations,
    missing_docs,
    non_camel_case_types,
    unreachable_pub,
    unused_imports,
    rustdoc::broken_intra_doc_links,
    rustdoc::invalid_html_tags,
    reason = "buffa-build generated code"
)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/_include.rs"));
}

use generated::validation::cel_functions::{
    BytesContent, Entry, FirstPatternMatches, GlobalMatches, InfiniteDouble, IpPrefixes,
    UniqueEntries, UniqueScalars,
};

/// The rule ids that `$message` fails, in owned and view form. The two forms must agree.
macro_rules! failed_rules {
    ($type:ty, $message:expr) => {{
        let message: $type = $message;
        let bytes = message.encode_to_vec();
        let view = <$type>::decode_view(&bytes)?;
        let [owned, viewed] = [message.validate(), view.validate()].map(|result| {
            result.err().map_or_else(Vec::new, |error| {
                assert!(error.compile_error.is_none(), "{error:?}");
                assert!(error.runtime_error.is_none(), "{error:?}");
                error
                    .violations
                    .into_iter()
                    .map(|violation| violation.rule_id.into_owned())
                    .collect::<Vec<_>>()
            })
        });
        assert_eq!(owned, viewed);
        owned
    }};
}

fn entries(names: &[&str]) -> UniqueEntries {
    UniqueEntries {
        entries: names
            .iter()
            .map(|name| Entry {
                name: (*name).to_owned(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

// https://github.com/mathematic-inc/protovalidate-buffa/discussions/142
#[rstest]
#[case::empty(&[], &[])]
#[case::one(&["branch"], &[])]
#[case::different(&["branch", "reason"], &[])]
#[case::same(&["branch", "branch"], &["example.entry_names_unique"])]
#[case::same_after_others(&["a", "b", "a"], &["example.entry_names_unique"])]
fn entry_names_must_be_unique(
    #[case] names: &[&str],
    #[case] expected: &[&str],
) -> Result<(), buffa::DecodeError> {
    assert_eq!(failed_rules!(UniqueEntries, entries(names)), expected);
    Ok(())
}

#[test]
fn empty_lists_are_unique() -> Result<(), buffa::DecodeError> {
    assert_eq!(
        failed_rules!(UniqueScalars, UniqueScalars::default()),
        Vec::<String>::new()
    );
    Ok(())
}

#[test]
fn lists_of_different_values_are_unique() -> Result<(), buffa::DecodeError> {
    let message = UniqueScalars {
        flags: vec![true, false],
        amounts: vec![-1, 0, 1],
        counts: vec![0, 1, 2],
        ratios: vec![0.0, 1.5, f64::INFINITY],
        names: vec!["a".into(), "A".into(), String::new()],
        blobs: vec![vec![], vec![0], vec![0, 0]],
        tags: vec!["x".into(), "y".into()],
        ..Default::default()
    };
    assert_eq!(failed_rules!(UniqueScalars, message), Vec::<String>::new());
    Ok(())
}

#[test]
fn lists_with_a_repeated_value_report_each_failed_rule() -> Result<(), buffa::DecodeError> {
    let message = UniqueScalars {
        flags: vec![true, false, true],
        amounts: vec![-1, 1, -1],
        counts: vec![7, 7],
        ratios: vec![1.5, 1.5],
        names: vec!["a".into(), "a".into()],
        blobs: vec![vec![1], vec![1]],
        tags: vec!["x".into(), "x".into()],
        ..Default::default()
    };
    assert_eq!(
        failed_rules!(UniqueScalars, message),
        [
            "unique.field_level",
            "unique.bool_list",
            "unique.int_list",
            "unique.uint_list",
            "unique.double_list",
            "unique.string_list",
            "unique.bytes_list",
        ]
    );
    Ok(())
}

#[rstest]
#[case::nan_is_not_equal_to_itself(vec![f64::NAN, f64::NAN], true)]
#[case::signed_zeros_are_equal(vec![0.0, -0.0], false)]
#[case::infinity_is_equal_to_itself(vec![f64::INFINITY, f64::INFINITY], false)]
#[case::opposite_infinities_differ(vec![f64::INFINITY, f64::NEG_INFINITY], true)]
fn doubles_follow_cel_equality(
    #[case] ratios: Vec<f64>,
    #[case] unique: bool,
) -> Result<(), buffa::DecodeError> {
    let message = UniqueScalars {
        ratios,
        ..Default::default()
    };
    let expected: &[&str] = if unique { &[] } else { &["unique.double_list"] };
    assert_eq!(failed_rules!(UniqueScalars, message), expected);
    Ok(())
}

#[rstest]
#[case::finite(1.5, 0, &[])]
#[case::nan(f64::NAN, 0, &[])]
#[case::positive(f64::INFINITY, 0, &["inf.any", "inf.zero", "inf.positive", "inf.dynamic"])]
#[case::negative(f64::NEG_INFINITY, 0, &["inf.any", "inf.zero", "inf.negative", "inf.dynamic"])]
#[case::positive_with_positive_sign(f64::INFINITY, 1, &["inf.any", "inf.zero", "inf.positive", "inf.dynamic"])]
#[case::positive_with_negative_sign(f64::INFINITY, -1, &["inf.any", "inf.zero", "inf.positive"])]
#[case::negative_with_negative_sign(f64::NEG_INFINITY, -1, &["inf.any", "inf.zero", "inf.negative", "inf.dynamic"])]
#[case::negative_with_positive_sign(f64::NEG_INFINITY, 5, &["inf.any", "inf.zero", "inf.negative"])]
fn infinity_matches_the_sign(
    #[case] value: f64,
    #[case] sign: i64,
    #[case] expected: &[&str],
) -> Result<(), buffa::DecodeError> {
    let message = InfiniteDouble {
        value,
        sign,
        ..Default::default()
    };
    assert_eq!(failed_rules!(InfiniteDouble, message), expected);
    Ok(())
}

fn prefixes(strict: &str, loose: &str, dynamic: &str, is_strict: bool) -> IpPrefixes {
    IpPrefixes {
        strict: strict.to_owned(),
        loose: loose.to_owned(),
        dynamic: dynamic.to_owned(),
        is_strict,
        ..Default::default()
    }
}

#[rstest]
#[case::empty(prefixes("", "", "", false), &[])]
#[case::network(prefixes("10.0.0.0/24", "10.0.0.0/24", "", false), &[])]
#[case::host_bits(prefixes("10.0.0.1/24", "10.0.0.1/24", "", false), &["ip_prefix.strict"])]
#[case::host_bits_v6(prefixes("2001:db8::1/32", "2001:db8::1/32", "", false), &["ip_prefix.strict"])]
#[case::no_length(prefixes("10.0.0.0", "10.0.0.0", "", false), &["ip_prefix.strict", "ip_prefix.loose"])]
#[case::not_an_address(prefixes("nope", "nope", "", false), &["ip_prefix.strict", "ip_prefix.loose"])]
#[case::strict_field_network(prefixes("", "", "10.0.0.0/24", true), &[])]
#[case::strict_field_host_bits(prefixes("", "", "10.0.0.1/24", true), &["ip_prefix.dynamic"])]
#[case::loose_field_host_bits(prefixes("", "", "10.0.0.1/24", false), &[])]
fn ip_prefix_checks_the_host_bits_only_when_strict(
    #[case] message: IpPrefixes,
    #[case] expected: &[&str],
) -> Result<(), buffa::DecodeError> {
    assert_eq!(failed_rules!(IpPrefixes, message), expected);
    Ok(())
}

#[rstest]
#[case::empty(b"", b"x", &[])]
#[case::exact(b"ab", b"b", &[])]
#[case::middle(b"xaby", b"", &["bytes.starts_with", "bytes.ends_with"])]
#[case::prefix_only(b"abxy", b"y", &["bytes.ends_with"])]
#[case::suffix_only(b"xyab", b"x", &["bytes.starts_with"])]
#[case::absent(b"xyz", b"q", &["bytes.contains", "bytes.starts_with", "bytes.ends_with", "bytes.field_argument"])]
#[case::null_bytes(b"\0ab\0", b"\0", &["bytes.starts_with", "bytes.ends_with"])]
fn bytes_search_matches_slices(
    #[case] data: &[u8],
    #[case] needle: &[u8],
    #[case] expected: &[&str],
) -> Result<(), buffa::DecodeError> {
    let message = BytesContent {
        data: data.to_vec(),
        needle: needle.to_vec(),
        ..Default::default()
    };
    assert_eq!(failed_rules!(BytesContent, message), expected);
    Ok(())
}

#[rstest]
#[case::empty("", "", &[])]
#[case::lowercase("abc", "^[a-c]+$", &[])]
#[case::not_matching_literal("ABC", "^[A-C]+$", &["matches.literal"])]
#[case::not_matching_dynamic("abc", "^[x-z]+$", &["matches.dynamic"])]
fn global_matches_takes_the_string_first(
    #[case] value: &str,
    #[case] pattern: &str,
    #[case] expected: &[&str],
) -> Result<(), buffa::DecodeError> {
    let message = GlobalMatches {
        value: value.to_owned(),
        pattern: pattern.to_owned(),
        ..Default::default()
    };
    assert_eq!(failed_rules!(GlobalMatches, message), expected);
    Ok(())
}

#[test]
fn a_missing_pattern_is_a_runtime_error_for_each_item() -> Result<(), buffa::DecodeError> {
    let message = FirstPatternMatches {
        values: vec!["a".to_owned(), "b".to_owned()],
        ..Default::default()
    };
    let bytes = message.encode_to_vec();
    let view = FirstPatternMatches::decode_view(&bytes)?;
    for result in [message.validate(), view.validate()] {
        assert!(result.is_err_and(|error| error.runtime_error.is_some()));
    }
    Ok(())
}
