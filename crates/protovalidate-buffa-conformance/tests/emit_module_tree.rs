//! Regression for cross-package enums in the generator's own module tree.
//!
//! Sloper's default validator root failed with E0603 for RequestOutcome in
//! another package: a private leaf import hid the type from sibling packages.
//! Mount both generated roots directly, with no handwritten package wrappers,
//! and exercise the same fixtures under default and custom proto_module paths.
//!
//! A second regression covers module names that are Rust keywords: the package
//! segment `type` and the parent message `Match` are the modules `r#type` and
//! `r#match`.

#![allow(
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
    reason = "generated Buffa and validator modules — compile and behavior fixtures, not style targets"
)]

include!(concat!(env!("OUT_DIR"), "/module_tree_mounts.rs"));

macro_rules! module_tree_tests {
    ($name:ident, $messages:path, $consumer:ident) => {
        mod $name {
            use buffa::{Message as _, MessageView as _};
            use protovalidate_buffa::{Validate, ValidationError};
            use $messages as messages;

            fn assert_enum_failure(result: Result<(), ValidationError>, field: &str) {
                let error = result.expect_err("unknown cross-package enum must fail validation");
                assert_eq!(error.violations.len(), 1);
                assert_eq!(error.violations[0].rule_id, "enum.defined_only");
                assert_eq!(
                    error.violations[0].field.elements[0].field_name.as_deref(),
                    Some(field)
                );
            }

            #[test]
            fn cross_package_enums_validate_owned_and_views() {
                use messages::module_tree::$consumer::v1::{__buffa::view::ErrorView, Error};

                // Both top-level and nested enums resolve from the sibling package.
                for bytes in [vec![], vec![0x08, 1, 0x10, 1]] {
                    let owned = Error::decode_from_slice(&bytes).expect("decode consumer error");
                    let view = ErrorView::decode_view(&bytes).expect("decode consumer error view");
                    assert!(owned.validate().is_ok());
                    assert!(view.validate().is_ok());
                }
                for (bytes, field) in [(vec![0x08, 99], "outcome"), (vec![0x10, 99], "detail")] {
                    let owned = Error::decode_from_slice(&bytes).expect("decode consumer error");
                    let view = ErrorView::decode_view(&bytes).expect("decode consumer error view");
                    assert_enum_failure(owned.validate(), field);
                    assert_enum_failure(view.validate(), field);
                }
            }
        }
    };
}

module_tree_tests!(default_runtime, crate::proto, runtime);
module_tree_tests!(default_desktop, crate::proto, desktop);
module_tree_tests!(custom_runtime, crate::custom::messages, runtime);
module_tree_tests!(custom_desktop, crate::custom::messages, desktop);
module_tree_tests!(grouped_runtime, crate::grouped::proto, runtime);
module_tree_tests!(grouped_desktop, crate::grouped::proto, desktop);

mod default_keyword {
    use buffa::{Message as _, MessageView as _};
    use protovalidate_buffa::Validate;
    use rstest::rstest;

    use crate::proto::module_tree::keyword::r#type::v1::{
        __buffa::view::r#match::InnerView, r#match::Inner,
    };

    /// The enum is in the same keyword package, under the keyword parent.
    #[rstest]
    #[case::unset(vec![], true)]
    #[case::defined(vec![0x08, 1], true)]
    #[case::undefined(vec![0x08, 99], false)]
    fn keyword_modules_validate_owned_and_views(#[case] bytes: Vec<u8>, #[case] valid: bool) {
        let owned = Inner::decode_from_slice(&bytes).expect("decode inner");
        let view = InnerView::decode_view(&bytes).expect("decode inner view");
        assert_eq!(owned.validate().is_ok(), valid);
        assert_eq!(view.validate().is_ok(), valid);
    }
}
