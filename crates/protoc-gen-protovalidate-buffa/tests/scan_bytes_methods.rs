//! `startsWith` and `endsWith` take a bytes argument on a bytes field, as in the protovalidate
//! library. A string argument, a field that is not bytes and `matches` are compile errors.

use buffa::ExtensionSet as _;
use buffa_codegen::generated::{
    compiler::CodeGeneratorRequest,
    descriptor::{
        DescriptorProto, FieldDescriptorProto, FileDescriptorProto, MessageOptions,
        field_descriptor_proto::{Label, Type},
    },
};
use protoc_gen_protovalidate_buffa::scan::gather;
use protovalidate_buffa_protos::buf::validate::{__buffa::ext::MESSAGE, MessageRules, Rule};
use rstest::rstest;

fn field(name: &str, number: i32, r#type: Type) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.to_owned()),
        number: Some(number),
        label: Some(Label::LABEL_OPTIONAL),
        r#type: Some(r#type),
        ..Default::default()
    }
}

/// The compile error of a message with the rule `expression`, if the scan finds one.
fn compile_error(expression: &str) -> Option<String> {
    let mut options = MessageOptions::default();
    options.set_extension(
        &MESSAGE,
        MessageRules {
            cel: vec![Rule {
                id: Some("rule".to_owned()),
                expression: Some(expression.to_owned()),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    let request = CodeGeneratorRequest {
        file_to_generate: vec!["bytes.proto".into()],
        proto_file: vec![FileDescriptorProto {
            name: Some("bytes.proto".into()),
            package: Some("demo.v1".into()),
            syntax: Some("proto3".into()),
            message_type: vec![DescriptorProto {
                name: Some("Content".into()),
                field: vec![
                    field("data", 1, Type::TYPE_BYTES),
                    field("needle", 2, Type::TYPE_BYTES),
                    field("text", 3, Type::TYPE_STRING),
                    field("count", 4, Type::TYPE_INT32),
                ],
                options: options.into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    gather(&request).expect("scan").remove(0).compile_error
}

#[rstest]
#[case::single_quoted_literal("this.data.startsWith(b'ab')")]
#[case::double_quoted_literal(r#"this.data.endsWith(b"ab")"#)]
#[case::raw_literal("this.data.startsWith(br'a\\b')")]
#[case::bytes_function("this.data.startsWith(bytes('ab'))")]
#[case::bytes_field("this.data.startsWith(this.needle)")]
#[case::spaces("this.data.endsWith( this.needle )")]
fn bytes_argument_is_accepted(#[case] expression: &str) {
    assert_eq!(compile_error(expression), None);
}

#[rstest]
#[case::string_literal("this.data.startsWith('ab')", "bytes")]
#[case::raw_string_literal("this.data.endsWith(r'ab')", "bytes")]
#[case::string_field("this.data.endsWith(this.text)", "bytes")]
#[case::matches("this.data.matches('a')", "bytes")]
#[case::int_field("this.count.startsWith('a')", "int32")]
#[case::int_field_with_bytes_argument("this.count.startsWith(b'a')", "int32")]
fn other_arguments_are_a_compile_error(#[case] expression: &str, #[case] family: &str) {
    assert_eq!(
        compile_error(expression),
        Some(format!(
            "expression incorrectly treats an {family} field as a string"
        ))
    );
}
