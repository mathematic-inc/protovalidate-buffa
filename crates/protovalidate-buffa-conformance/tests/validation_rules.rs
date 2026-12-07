//! Standard, CEL and predefined rules on generated messages and their views.

use buffa::{HasMessageView, Message};
use protovalidate_buffa::{Validate, ValidationError};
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

use generated::{
    acme::v1::{
        IgnoredLocale, IgnoredUnsupportedRule, PredefinedPaths, PresenceRules, RequiredValue,
        ZeroValueRules, zero_value_rules::State,
    },
    validation::{
        regex_patterns::AsciiClasses,
        string_presence::{__buffa::oneof::oneof_strings::Choice, OneofStrings, OptionalStrings},
    },
};

fn assert_rules(result: Result<(), ValidationError>, expected: &[&str]) {
    let actual = result.map_err(|error| {
        assert!(error.compile_error.is_none(), "{error:?}");
        assert!(error.runtime_error.is_none(), "{error:?}");
        error
            .violations
            .into_iter()
            .map(|violation| violation.rule_id.into_owned())
            .collect::<Vec<_>>()
    });
    let expected = if expected.is_empty() {
        Ok(())
    } else {
        Err(expected.iter().map(|rule| (*rule).to_string()).collect())
    };
    assert_eq!(actual, expected);
}

fn assert_owned_and_view<M>(owned: &M, expected: &[&str]) -> Result<(), buffa::DecodeError>
where
    M: HasMessageView + Validate,
    for<'a> M::View<'a>: Validate,
{
    assert_rules(owned.validate(), expected);
    let bytes = owned.encode_to_vec();
    let view = M::decode_view(&bytes)?;
    assert_rules(view.validate(), expected);
    Ok(())
}

// https://github.com/mathematic-inc/protovalidate-buffa/discussions/83
#[test]
fn optional_strings_enforce_formats_and_exact_lengths() -> Result<(), buffa::DecodeError> {
    assert_owned_and_view(&OptionalStrings::default(), &[])?;
    let valid = OptionalStrings {
        uuid: Some("550e8400-e29b-41d4-a716-446655440000".to_string()),
        email: Some("user@example.com".to_string()),
        characters: Some("éé".to_string()),
        bytes: Some("éé".to_string()),
        hostname: Some("example.com".to_string()),
        header: Some("X-Request-Id".to_string()),
        pattern: Some("abc".to_string()),
        constant: Some("a".to_string()),
        ..Default::default()
    };
    assert_owned_and_view(&valid, &[])?;
    let invalid = OptionalStrings {
        uuid: Some("x".to_string()),
        email: Some("x".to_string()),
        characters: Some("é".to_string()),
        bytes: Some("abcdé".to_string()),
        hostname: Some("bad host".to_string()),
        header: Some("bad header".to_string()),
        pattern: Some("b".to_string()),
        constant: Some("b".to_string()),
        ..Default::default()
    };
    assert_owned_and_view(
        &invalid,
        &[
            "string.uuid",
            "string.email",
            "string.len",
            "string.len_bytes",
            "string.hostname",
            "string.well_known_regex.header_name",
            "string.pattern",
            "string.const",
        ],
    )?;
    assert_owned_and_view(
        &OptionalStrings {
            uuid: Some(String::new()),
            ..Default::default()
        },
        &["string.uuid_empty"],
    )
}

// https://github.com/mathematic-inc/protovalidate-buffa/discussions/83
#[test]
fn selected_oneof_strings_enforce_formats_and_exact_lengths() -> Result<(), buffa::DecodeError> {
    assert_owned_and_view(&OneofStrings::default(), &[])?;
    for choice in [
        Choice::Uuid("550e8400-e29b-41d4-a716-446655440000".to_string()),
        Choice::Email("user@example.com".to_string()),
        Choice::Characters("éé".to_string()),
        Choice::Bytes("éé".to_string()),
        Choice::Hostname("example.com".to_string()),
        Choice::Header("X-Request-Id".to_string()),
        Choice::Pattern("abc".to_string()),
        Choice::Constant("a".to_string()),
    ] {
        assert_owned_and_view(
            &OneofStrings {
                choice: Some(choice),
                ..Default::default()
            },
            &[],
        )?;
    }
    for (choice, rule) in [
        (Choice::Uuid("x".to_string()), "string.uuid"),
        (Choice::Uuid(String::new()), "string.uuid_empty"),
        (Choice::Email("x".to_string()), "string.email"),
        (Choice::Characters("é".to_string()), "string.len"),
        (Choice::Bytes("abcdé".to_string()), "string.len_bytes"),
        (Choice::Hostname("bad host".to_string()), "string.hostname"),
        (
            Choice::Header("bad header".to_string()),
            "string.well_known_regex.header_name",
        ),
        (Choice::Pattern("b".to_string()), "string.pattern"),
        (Choice::Constant("b".to_string()), "string.const"),
    ] {
        assert_owned_and_view(
            &OneofStrings {
                choice: Some(choice),
                ..Default::default()
            },
            &[rule],
        )?;
    }
    Ok(())
}

// https://github.com/mathematic-inc/protovalidate-buffa/discussions/84
#[test]
fn zero_value_ignore_covers_standard_cel_and_predefined_rules() -> Result<(), buffa::DecodeError> {
    for locale in ["", "en"] {
        assert_owned_and_view(
            &IgnoredLocale {
                locale: locale.to_string(),
                ..Default::default()
            },
            &[],
        )?;
    }
    assert_owned_and_view(
        &IgnoredLocale {
            locale: "_".to_string(),
            ..Default::default()
        },
        &["string.min_len", "locale.cel", "string.language_tag"],
    )
}

// https://github.com/mathematic-inc/protovalidate-buffa/discussions/84
#[test]
fn zero_value_ignore_covers_every_implicit_presence_kind() -> Result<(), buffa::DecodeError> {
    assert_owned_and_view(&ZeroValueRules::default(), &[])?;
    let nonzero = ZeroValueRules {
        text: "x".to_string(),
        data: vec![1],
        signed32: 1,
        signed64: 1,
        unsigned32: 1,
        unsigned64: 1,
        float32: 1.0,
        float64: 1.0,
        flag: true,
        state: State::STATE_SET.into(),
        items: vec!["x".to_string()],
        entries: std::iter::once(("key".to_string(), "value".to_string())).collect(),
        ..Default::default()
    };
    assert_owned_and_view(
        &nonzero,
        &[
            "text.cel",
            "data.cel",
            "signed32.cel",
            "signed64.cel",
            "unsigned32.cel",
            "unsigned64.cel",
            "float32.cel",
            "float64.cel",
            "flag.cel",
            "state.cel",
            "items.cel",
            "entries.cel",
        ],
    )
}

// https://github.com/mathematic-inc/protovalidate-buffa/discussions/84
#[test]
fn explicit_presence_still_validates_selected_zero_values() -> Result<(), buffa::DecodeError> {
    assert_owned_and_view(&PresenceRules::default(), &[])?;
    assert_owned_and_view(
        &PresenceRules {
            text: Some(String::new()),
            wrapper: generated::google::protobuf::StringValue::default().into(),
            child: generated::acme::v1::presence_rules::Child::default().into(),
            ..Default::default()
        },
        &[
            "optional.cel",
            "string.language_tag",
            "wrapper.cel",
            "string.language_tag",
            "message.cel",
        ],
    )?;
    assert_owned_and_view(
        &RequiredValue::default(),
        &["required.cel", "string.language_tag"],
    )
}

// https://github.com/mathematic-inc/protovalidate-buffa/discussions/84
#[test]
fn ignored_zero_values_skip_unsupported_cel() -> Result<(), buffa::DecodeError> {
    assert_owned_and_view(&IgnoredUnsupportedRule::default(), &[])?;
    let owned = IgnoredUnsupportedRule {
        text: "set".to_string(),
        ..Default::default()
    };
    let bytes = owned.encode_to_vec();
    let view = IgnoredUnsupportedRule::decode_view(&bytes)?;
    for result in [owned.validate(), view.validate()] {
        assert!(result.is_err_and(|error| error.runtime_error.is_some()));
    }
    Ok(())
}

// https://github.com/mathematic-inc/protovalidate-buffa/discussions/85
#[test]
fn predefined_rule_paths_preserve_package_and_enclosing_messages() -> Result<(), buffa::DecodeError>
{
    let owned = PredefinedPaths {
        direct: "_".to_string(),
        nested: "_".to_string(),
        items: vec!["en".to_string(), "_".to_string()],
        global: "_".to_string(),
        ..Default::default()
    };
    let bytes = owned.encode_to_vec();
    let view = PredefinedPaths::decode_view(&bytes)?;
    for result in [owned.validate(), view.validate()] {
        let paths = result.map_err(|error| {
            assert!(error.compile_error.is_none(), "{error:?}");
            assert!(error.runtime_error.is_none(), "{error:?}");
            error
                .violations
                .into_iter()
                .map(|violation| (violation.field.to_string(), violation.rule.to_string()))
                .collect::<Vec<_>>()
        });
        assert_eq!(
            paths,
            Err([
                ("direct", "string.[acme.v1.language_tag]"),
                ("nested", "string.[acme.v1.Outer.Inner.language_tag]"),
                ("items[1]", "repeated.items.string.[acme.v1.language_tag]"),
                ("global", "string.[global_language_tag]"),
            ]
            .into_iter()
            .map(|(field, rule)| (field.to_string(), rule.to_string()))
            .collect())
        );
    }
    Ok(())
}

// RE2 reads `\d`, `\w`, `\s` and `\b` as ASCII. A Unicode reading lets a value pass here
// that fails in every other protovalidate implementation, and the other way round.
#[rstest]
#[case::digit_accepts_ascii(|m: &mut AsciiClasses| m.digit = Some("123".into()), &[])]
#[case::digit_rejects_arabic_indic(|m: &mut AsciiClasses| m.digit = Some("٣".into()), &["string.pattern"])]
#[case::non_digit_accepts_arabic_indic(|m: &mut AsciiClasses| m.non_digit = Some("٣".into()), &[])]
#[case::non_digit_rejects_ascii(|m: &mut AsciiClasses| m.non_digit = Some("5".into()), &["string.pattern"])]
#[case::word_accepts_ascii(|m: &mut AsciiClasses| m.word = Some("ab_1".into()), &[])]
#[case::word_rejects_accented_letter(|m: &mut AsciiClasses| m.word = Some("é".into()), &["string.pattern"])]
#[case::non_word_accepts_accented_letter(|m: &mut AsciiClasses| m.non_word = Some("é".into()), &[])]
#[case::non_word_rejects_ascii(|m: &mut AsciiClasses| m.non_word = Some("a".into()), &["string.pattern"])]
#[case::space_accepts_form_feed(|m: &mut AsciiClasses| m.space = Some("\u{0c}".into()), &[])]
#[case::space_rejects_no_break_space(|m: &mut AsciiClasses| m.space = Some("\u{a0}".into()), &["string.pattern"])]
#[case::space_rejects_vertical_tab(|m: &mut AsciiClasses| m.space = Some("\u{0b}".into()), &["string.pattern"])]
#[case::non_space_accepts_no_break_space(|m: &mut AsciiClasses| m.non_space = Some("\u{a0}".into()), &[])]
#[case::non_space_rejects_space(|m: &mut AsciiClasses| m.non_space = Some(" ".into()), &["string.pattern"])]
#[case::class_accepts_ascii(|m: &mut AsciiClasses| m.in_class = Some("1_2".into()), &[])]
#[case::class_rejects_arabic_indic(|m: &mut AsciiClasses| m.in_class = Some("٣".into()), &["string.pattern"])]
#[case::negated_class_accepts_vertical_tab(|m: &mut AsciiClasses| m.negated_class = Some("\u{0b}".into()), &[])]
#[case::negated_class_rejects_space(|m: &mut AsciiClasses| m.negated_class = Some(" ".into()), &["string.pattern"])]
#[case::boundary_accepts_after_accented_letter(|m: &mut AsciiClasses| m.boundary = Some("éfoo".into()), &[])]
#[case::boundary_rejects_after_ascii_letter(|m: &mut AsciiClasses| m.boundary = Some("afoo".into()), &["string.pattern"])]
#[case::non_boundary_accepts_after_ascii_letter(|m: &mut AsciiClasses| m.non_boundary = Some("afoo".into()), &[])]
#[case::non_boundary_rejects_after_accented_letter(|m: &mut AsciiClasses| m.non_boundary = Some("éfoo".into()), &["string.pattern"])]
#[case::bytes_accept_ascii(|m: &mut AsciiClasses| m.bytes_digit = Some(b"123".to_vec()), &[])]
#[case::bytes_reject_arabic_indic(|m: &mut AsciiClasses| m.bytes_digit = Some("٣".as_bytes().to_vec()), &["bytes.pattern"])]
#[case::cel_accepts_ascii(|m: &mut AsciiClasses| m.cel_digit = Some("123".into()), &[])]
#[case::cel_rejects_arabic_indic(|m: &mut AsciiClasses| m.cel_digit = Some("٣".into()), &["cel_digit"])]
fn perl_classes_and_word_boundaries_are_ascii(
    #[case] set: fn(&mut AsciiClasses),
    #[case] expected: &[&str],
) -> Result<(), buffa::DecodeError> {
    let mut message = AsciiClasses::default();
    set(&mut message);
    assert_owned_and_view(&message, expected)
}
