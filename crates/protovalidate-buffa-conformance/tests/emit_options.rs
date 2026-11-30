//! Discussion #137: compile the validators that each set of emit options produces, and
//! check that no option changes a result. The fixtures hold messages with nothing to check,
//! with a rule one and two levels down, and with a cycle, at every position where a message
//! holds another: a field, a repeated field, a map value and a oneof variant. The default
//! validators skip each call to a message with nothing to check, so these results show that
//! the skip does not hide a rule.

use buffa::{Message as _, MessageView as _};
use protovalidate_buffa::{Validate as _, ValidationError};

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

const POSITIONS: [Position; 4] = [
    Position::Direct,
    Position::Repeated,
    Position::MapValue,
    Position::OneofVariant,
];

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

/// These fixtures only use one-byte tags and payload lengths.
fn bytes_field(number: u8, value: &[u8]) -> Vec<u8> {
    assert!(number < 16);
    let length = u8::try_from(value.len()).expect("payload is short");
    assert!(length < 128);
    let mut bytes = vec![(number << 3) | 2, length];
    bytes.extend_from_slice(value);
    bytes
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

fn assert_valid(result: Result<(), ValidationError>, context: &str) {
    result.unwrap_or_else(|error| panic!("{context}: {error:?}"));
}

/// One violation of `string.min_len`, on `name` below the field `first`.
fn assert_name_violation(result: Result<(), ValidationError>, first: &str, context: &str) {
    let error = result.expect_err(context);
    assert!(error.compile_error.is_none(), "{context}: {error:?}");
    assert!(error.runtime_error.is_none(), "{context}: {error:?}");
    assert_eq!(error.violations.len(), 1, "{context}: {error:?}");
    let violation = &error.violations[0];
    assert_eq!(violation.rule_id, "string.min_len", "{context}");
    let names: Vec<_> = violation
        .field
        .elements
        .iter()
        .map(|element| element.field_name.as_deref())
        .collect();
    assert_eq!(names.first(), Some(&Some(first)), "{context}: {names:?}");
    assert_eq!(names.last(), Some(&Some("name")), "{context}: {names:?}");
}

macro_rules! owned {
    ($variant:ident, $message:ident, $view:ident, $bytes:expr) => {
        generated::$variant::proto::emit_options::$message::decode_from_slice($bytes)
            .expect("decode owned message")
            .validate()
    };
}

macro_rules! view {
    ($variant:ident, $message:ident, $view:ident, $bytes:expr) => {
        generated::$variant::proto::emit_options::__buffa::view::$view::decode_view($bytes)
            .expect("decode view")
            .validate()
    };
}

/// The same checks for the validators of `$variant`, on owned messages (`owned!`) or
/// on views (`view!`).
macro_rules! behaviour_tests {
    ($tests:ident, $variant:ident, $shape:ident) => {
        mod $tests {
            use super::*;

            #[test]
            fn messages_with_nothing_to_check_accept_every_input() {
                for position in POSITIONS {
                    let bytes = holding(position, &bytes_field(1, b"anything"));
                    assert_valid(
                        $shape!($variant, PlainHolder, PlainHolderView, &bytes),
                        &format!("{position:?}"),
                    );
                }
                assert_valid($shape!($variant, Plain, PlainView, &[]), "empty");
            }

            #[test]
            fn a_message_with_a_rule_checks_it_beside_the_messages_it_holds() {
                for position in POSITIONS {
                    let context = format!("{position:?}");
                    let held = holding(position, &bytes_field(1, b"anything"));
                    let valid = [bytes_field(5, b"name"), held.clone()].concat();
                    assert_valid($shape!($variant, Mixed, MixedView, &valid), &context);
                    assert_name_violation(
                        $shape!($variant, Mixed, MixedView, &held),
                        "name",
                        &context,
                    );
                }
            }

            #[test]
            fn a_rule_one_level_down_is_checked_at_every_position() {
                for position in POSITIONS {
                    let context = format!("{position:?}");
                    let valid = holding(position, &ruled(true));
                    assert_valid($shape!($variant, Middle, MiddleView, &valid), &context);
                    let invalid = holding(position, &ruled(false));
                    assert_name_violation(
                        $shape!($variant, Middle, MiddleView, &invalid),
                        position.field(),
                        &context,
                    );
                }
            }

            #[test]
            fn a_rule_two_levels_down_is_checked_at_every_position() {
                for position in POSITIONS {
                    let context = format!("{position:?}");
                    let valid = holding(position, &holding(position, &ruled(true)));
                    assert_valid($shape!($variant, Outer, OuterView, &valid), &context);
                    let invalid = holding(position, &holding(position, &ruled(false)));
                    assert_name_violation(
                        $shape!($variant, Outer, OuterView, &invalid),
                        position.field(),
                        &context,
                    );
                }
            }

            #[test]
            fn recursive_messages_are_checked_through_the_cycle() {
                let tree = bytes_field(1, &bytes_field(1, &bytes_field(2, &[])));
                assert_valid($shape!($variant, Tree, TreeView, &tree), "tree");

                let ruled_tree =
                    |child: &[u8]| [bytes_field(1, b"root"), bytes_field(2, child)].concat();
                let valid = ruled_tree(&bytes_field(1, b"child"));
                assert_valid(
                    $shape!($variant, RuledTree, RuledTreeView, &valid),
                    "ruled tree",
                );
                let invalid = ruled_tree(&[]);
                assert_name_violation(
                    $shape!($variant, RuledTree, RuledTreeView, &invalid),
                    "child",
                    "ruled tree",
                );
            }

            #[test]
            fn a_compile_error_reaches_the_message_that_holds_it() {
                let error = $shape!($variant, Broken, BrokenView, &[]).expect_err("broken rule");
                assert!(error.compile_error.is_some(), "{error:?}");
                let held = bytes_field(1, &[]);
                let error = $shape!($variant, BrokenHolder, BrokenHolderView, &held)
                    .expect_err("held broken rule");
                assert!(error.compile_error.is_some(), "{error:?}");
                assert_valid(
                    $shape!($variant, BrokenHolder, BrokenHolderView, &[]),
                    "unset",
                );
            }
        }
    };
}

behaviour_tests!(defaults_owned, defaults, owned);
behaviour_tests!(defaults_views, defaults, view);
behaviour_tests!(owned_only, owned_only, owned);
behaviour_tests!(views_only, views_only, view);

mod handler {
    use std::{
        future::Future,
        sync::atomic::{AtomicBool, Ordering},
        task::{Context, Poll, Waker},
    };

    use buffa::bytes::Bytes;

    use super::{bytes_field, generated};

    type MixedView = generated::views_only::proto::emit_options::__buffa::view::MixedView<'static>;

    #[derive(Default)]
    struct Service {
        called: AtomicBool,
    }

    #[protovalidate_buffa::connect_impl]
    impl Service {
        #[allow(
            clippy::result_large_err,
            reason = "the error type of Connect handlers"
        )]
        async fn handle(
            &self,
            request: buffa::OwnedView<MixedView>,
        ) -> Result<(), connectrpc::ConnectError> {
            std::future::ready(()).await;
            self.called.store(true, Ordering::Relaxed);
            drop(request);
            Ok(())
        }
    }

    fn complete<F: Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("the handler does not suspend"),
        }
    }

    /// `#[connect_impl]` needs only the view impls, so a crate can emit `owned=false`.
    #[test]
    fn connect_impl_validates_views_when_no_owned_impl_exists() {
        for (bytes, accepted) in [
            (bytes_field(5, b"name"), true),
            (bytes_field(5, b""), false),
        ] {
            let request = buffa::OwnedView::<MixedView>::decode(Bytes::from(bytes))
                .expect("decode request view");
            let service = Service::default();
            let result = complete(service.handle(request));
            assert_eq!(result.is_ok(), accepted, "{result:?}");
            assert_eq!(service.called.load(Ordering::Relaxed), accepted);
        }
    }
}
