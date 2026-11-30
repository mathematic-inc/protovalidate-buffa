//! Discussion #137: compile the validators that each set of emit options produces. The
//! fixtures hold messages with nothing to check, with a rule one and two levels down, and
//! with a cycle, at every position where a message holds another: a field, a repeated field,
//! a map value and a oneof variant. The validators skip each call to a message with nothing
//! to check, so these results show that the skip does not hide a rule.

mod support;

use buffa::{Message as _, MessageView as _};
use protovalidate_buffa::{Validate as _, ValidationError};
use rstest::rstest;
use support::bytes_field;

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
    reason = "generated Buffa and validator modules are compile and behavior fixtures"
)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/emit_option_mounts.rs"));
}

#[derive(Clone, Copy, Debug)]
enum Position {
    Direct,
    Repeated,
    MapValue,
    OneofVariant,
}

impl Position {
    /// The name of the field that holds a message at this position.
    const fn field(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Repeated => "list",
            Self::MapValue => "by_name",
            Self::OneofVariant => "variant",
        }
    }
}

/// A message whose field at `position` holds the message that `payload` encodes.
fn holding(position: Position, payload: &[u8]) -> Vec<u8> {
    match position {
        Position::Direct => bytes_field(1, payload),
        Position::Repeated => bytes_field(2, payload),
        Position::MapValue => bytes_field(
            3,
            &[bytes_field(1, b"key"), bytes_field(2, payload)].concat(),
        ),
        Position::OneofVariant => bytes_field(4, payload),
    }
}

/// A `Ruled` message, with a name or without one.
fn ruled(has_name: bool) -> Vec<u8> {
    if has_name {
        bytes_field(1, b"name")
    } else {
        Vec::new()
    }
}

fn assert_valid(result: Result<(), ValidationError>) {
    result.unwrap_or_else(|error| panic!("{error:?}"));
}

/// One violation of `string.min_len`, on `name` below the field `first`.
fn assert_name_violation(result: Result<(), ValidationError>, first: &str) {
    let error = result.expect_err("a violation");
    assert!(error.compile_error.is_none(), "{error:?}");
    assert!(error.runtime_error.is_none(), "{error:?}");
    assert_eq!(error.violations.len(), 1, "{error:?}");
    let violation = &error.violations[0];
    assert_eq!(violation.rule_id, "string.min_len");
    let names: Vec<_> = violation
        .field
        .elements
        .iter()
        .map(|element| element.field_name.as_deref())
        .collect();
    assert_eq!(names.first(), Some(&Some(first)), "{names:?}");
    assert_eq!(names.last(), Some(&Some("name")), "{names:?}");
}

macro_rules! owned {
    ($message:ident, $view:ident, $bytes:expr) => {
        generated::defaults::proto::emit_options::$message::decode_from_slice($bytes)
            .expect("decode owned message")
            .validate()
    };
}

macro_rules! view {
    ($message:ident, $view:ident, $bytes:expr) => {
        generated::defaults::proto::emit_options::__buffa::view::$view::decode_view($bytes)
            .expect("decode view")
            .validate()
    };
}

/// The same checks for the default validators, on owned messages (`owned!`) or on views
/// (`view!`).
macro_rules! behavior_tests {
    ($tests:ident, $shape:ident) => {
        mod $tests {
            use super::*;

            #[rstest]
            fn a_rule_one_level_down_is_checked_at_every_position(
                #[values(
                    Position::Direct,
                    Position::Repeated,
                    Position::MapValue,
                    Position::OneofVariant
                )]
                position: Position,
            ) {
                let valid = holding(position, &ruled(true));
                assert_valid($shape!(Middle, MiddleView, &valid));
                let invalid = holding(position, &ruled(false));
                assert_name_violation($shape!(Middle, MiddleView, &invalid), position.field());
            }

            #[rstest]
            fn a_rule_two_levels_down_is_checked_at_every_position(
                #[values(
                    Position::Direct,
                    Position::Repeated,
                    Position::MapValue,
                    Position::OneofVariant
                )]
                position: Position,
            ) {
                let valid = holding(position, &holding(position, &ruled(true)));
                assert_valid($shape!(Outer, OuterView, &valid));
                let invalid = holding(position, &holding(position, &ruled(false)));
                assert_name_violation($shape!(Outer, OuterView, &invalid), position.field());
            }

            #[test]
            fn a_rule_in_a_recursive_message_is_checked_through_the_cycle() {
                let ruled_tree =
                    |child: &[u8]| [bytes_field(1, b"root"), bytes_field(2, child)].concat();
                assert_valid($shape!(
                    RuledTree,
                    RuledTreeView,
                    &ruled_tree(&bytes_field(1, b"child"))
                ));
                assert_name_violation($shape!(RuledTree, RuledTreeView, &ruled_tree(&[])), "child");
            }

            #[test]
            fn a_compile_error_reaches_the_message_that_holds_it() {
                let error = $shape!(Broken, BrokenView, &[]).expect_err("broken rule");
                assert!(error.compile_error.is_some(), "{error:?}");
                let held = bytes_field(1, &[]);
                let error =
                    $shape!(BrokenHolder, BrokenHolderView, &held).expect_err("held broken rule");
                assert!(error.compile_error.is_some(), "{error:?}");
                assert_valid($shape!(BrokenHolder, BrokenHolderView, &[]));
            }
        }
    };
}

behavior_tests!(owned_messages, owned);
behavior_tests!(views, view);

mod handler {
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    use buffa::{MessageView as _, bytes::Bytes};

    use super::{
        bytes_field,
        generated::views_only::proto::emit_options::{__buffa::view::MixedView, Mixed},
    };

    struct Service;

    #[protovalidate_buffa::connect_impl]
    impl Service {
        #[allow(
            clippy::result_large_err,
            reason = "the error type of Connect handlers"
        )]
        async fn owned_view(
            &self,
            request: buffa::OwnedView<MixedView<'static>>,
        ) -> Result<buffa::OwnedView<MixedView<'static>>, connectrpc::ConnectError> {
            std::future::ready(()).await;
            Ok(request)
        }

        #[allow(
            clippy::result_large_err,
            reason = "the error type of Connect handlers"
        )]
        async fn service_request<'a>(
            &self,
            request: connectrpc::ServiceRequest<'a, Mixed>,
        ) -> Result<connectrpc::ServiceRequest<'a, Mixed>, connectrpc::ConnectError> {
            std::future::ready(()).await;
            Ok(request)
        }
    }

    /// The error of a handler that rejects its request before the handler body runs.
    fn rejection<T, F: Future<Output = Result<T, connectrpc::ConnectError>>>(
        future: F,
    ) -> connectrpc::ConnectError {
        let mut future = std::pin::pin!(future);
        let Poll::Ready(Err(error)) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("validation must reject the request");
        };
        error
    }

    /// `#[connect_impl]` needs only the view impls, so a crate can set `owned=false`.
    #[test]
    fn connect_impl_compiles_with_view_impls_only() {
        let body = Bytes::from(bytes_field(5, b""));

        let request =
            buffa::OwnedView::<MixedView<'static>>::decode(body.clone()).expect("decode request");
        let error = rejection(Service.owned_view(request));
        assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);

        let view = MixedView::decode_view(&body).expect("decode view");
        let request = connectrpc::ServiceRequest::<Mixed>::from_parts(&view, &body);
        let error = rejection(Service.service_request(request));
        assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);
    }
}
