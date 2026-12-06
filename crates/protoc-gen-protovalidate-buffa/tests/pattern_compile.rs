//! The generator compiles each `pattern` rule when it renders the validators. A pattern that does
//! not compile fails the render. The emitted code has the Perl classes as ASCII, as in RE2.

mod support;

use std::{
    io::Write as _,
    process::{Command, Stdio},
};

use buffa::{ExtensionSet as _, Message as _};
use buffa_codegen::generated::{
    compiler::{CodeGeneratorRequest, CodeGeneratorResponse},
    descriptor::{
        DescriptorProto, FieldDescriptorProto, FieldOptions, FileDescriptorProto,
        field_descriptor_proto::{Label, Type},
    },
};
use protoc_gen_protovalidate_buffa::{
    emit,
    scan::{BytesStandard, FieldKind, FieldValidator, StringStandard},
};
use protovalidate_buffa_protos::buf::validate::{
    __buffa::ext::FIELD, FieldRules, RepeatedRules, StringRules, field_rules,
};
use rstest::rstest;
use support::{field, message};

fn string_pattern(pattern: &str) -> FieldValidator {
    let mut field = field("name", 1, FieldKind::String);
    field.standard.string = Some(StringStandard {
        pattern: Some(pattern.to_owned()),
        ..Default::default()
    });
    field
}

fn bytes_pattern(pattern: &str) -> FieldValidator {
    let mut field = field("data", 1, FieldKind::Bytes);
    field.standard.bytes = Some(BytesStandard {
        pattern: Some(pattern.to_owned()),
        ..Default::default()
    });
    field
}

fn render_source(field: FieldValidator) -> String {
    emit::render(&[message("M", vec![field])])
        .expect("render must succeed")
        .into_iter()
        .filter_map(|file| file.content)
        .collect::<Vec<_>>()
        .join("\n")
}

fn render_error(field: FieldValidator) -> String {
    let error = emit::render(&[message("M", vec![field])])
        .expect_err("a pattern that does not compile must fail the render");
    format!("{error:#}")
}

fn compact(source: &str) -> String {
    source.split_whitespace().collect()
}

#[rstest]
#[case::string(string_pattern("("), "name")]
#[case::bytes(bytes_pattern("("), "data")]
fn pattern_that_does_not_compile_fails_the_render(
    #[case] field: FieldValidator,
    #[case] name: &str,
) {
    let error = render_error(field);
    assert!(error.contains(&format!("field {name:?}")), "{error}");
    assert!(error.contains("pattern `(`"), "{error}");
    assert!(error.contains("unclosed group"), "{error}");
}

#[rstest]
#[case::string(string_pattern(r"^\d+$"))]
#[case::bytes(bytes_pattern(r"^\d+$"))]
fn compiled_pattern_is_ascii_and_message_keeps_the_written_pattern(#[case] field: FieldValidator) {
    let source = compact(&render_source(field));
    assert!(source.contains(r#"Regex::new("^[0-9]+$")"#), "{source}");
    assert!(source.contains(r#"/{}/","^\\d+$""#), "{source}");
}

fn string_rules(pattern: &str) -> FieldRules {
    FieldRules {
        r#type: Some(field_rules::Type::String(Box::new(StringRules {
            pattern: Some(pattern.into()),
            ..Default::default()
        }))),
        ..Default::default()
    }
}

/// The error that protoc prints for a request with one `string` field that has `rules`. The
/// field is repeated when `label` is `LABEL_REPEATED`.
fn plugin_error(rules: FieldRules, label: Label) -> String {
    let mut options = FieldOptions::default();
    options.set_extension(&FIELD, rules);
    let request = CodeGeneratorRequest {
        file_to_generate: vec!["bad.proto".into()],
        proto_file: vec![FileDescriptorProto {
            name: Some("bad.proto".into()),
            package: Some("demo.v1".into()),
            syntax: Some("proto3".into()),
            message_type: vec![DescriptorProto {
                name: Some("Bad".into()),
                field: vec![FieldDescriptorProto {
                    name: Some("name".into()),
                    number: Some(1),
                    label: Some(label),
                    r#type: Some(Type::TYPE_STRING),
                    options: options.into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_protoc-gen-protovalidate-buffa"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start plugin");
    child
        .stdin
        .take()
        .expect("plugin stdin")
        .write_all(&request.encode_to_vec())
        .expect("write request");
    let output = child.wait_with_output().expect("read plugin output");
    assert!(output.status.success());
    CodeGeneratorResponse::decode_from_slice(&output.stdout)
        .expect("decode response")
        .error
        .expect("a pattern that does not compile must fail generation")
}

#[rstest]
#[case::field(string_rules("("), Label::LABEL_OPTIONAL)]
#[case::items(
    FieldRules {
        r#type: Some(field_rules::Type::Repeated(Box::new(RepeatedRules {
            items: string_rules("(").into(),
            ..Default::default()
        }))),
        ..Default::default()
    },
    Label::LABEL_REPEATED
)]
fn plugin_error_names_the_message_the_field_the_pattern_and_the_reason(
    #[case] rules: FieldRules,
    #[case] label: Label,
) {
    let error = plugin_error(rules, label);
    assert!(error.contains("demo.v1.Bad"), "{error}");
    assert!(error.contains(r#"field "name""#), "{error}");
    assert!(error.contains("pattern `(`"), "{error}");
    assert!(error.contains("unclosed group"), "{error}");
}
