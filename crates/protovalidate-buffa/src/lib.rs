//! Runtime companion for `protoc-gen-protovalidate-buffa`.
//!
//! Provides the [`Validate`] trait, the [`ValidationError`] /
//! [`Violation`] / [`FieldPath`] types returned from generated
//! `validate()` methods, the [`cel`] module of thin helpers that
//! compile-time-expanded CEL rules call into (scalar widening,
//! Duration/Timestamp converters, `now`), and the [`rules`] module
//! of pure-Rust helpers used by generated code (UUID / ULID / IP /
//! URI / hostname checks and friends, mostly thin wrappers over
//! `uuid`, `ulid`, `ipnet`, and `fluent-uri`).
//!
//! There is **no CEL interpreter at runtime**: the paired
//! `protoc-gen-protovalidate-buffa` plugin transpiles every CEL rule
//! to native Rust at codegen time. Generated `validate()` methods are
//! direct field-access checks without per-call dynamic CEL `Value`
//! materialization. Rules that need scratch state, such as repeated-value
//! uniqueness, allocate it directly.
//!
//! [`ValidationError`] carries three orthogonal signals:
//!
//! - `violations`: list of per-field rule failures (the common case).
//! - `compile_error`: non-empty when the codegen plugin detected a
//!   schema-level mismatch (rule type / field type, duplicate / unknown
//!   fields in `message.oneof`, CEL referencing a non-existent field).
//! - `runtime_error`: non-empty when a rule's precondition could not be
//!   evaluated (e.g. `bytes.pattern` on non-UTF-8 input, or a CEL rule
//!   that compiled-time analysis flagged as always-runtime-error such as
//!   `dyn(this).<unknown_field>`).
//!
//! The full upstream `protovalidate-conformance` suite (2872 cases,
//! covering proto2, proto3, and editions 2023) passes against code
//! emitted by the paired plugin.

#![cfg_attr(docsrs, feature(doc_cfg))]

#[doc(hidden)]
pub mod __private;
pub mod cel;
mod error;
#[cfg(feature = "protos")]
mod error_proto;
pub mod rules;

#[cfg(feature = "connect")]
mod connect;
// Re-export `regex` so generated patterns (`::protovalidate_buffa::regex::Regex`)
// resolve without each downstream crate having to add a direct `regex` dep.
// `buffa` is re-exported for convenience but generated code uses the
// `::buffa::` path directly; downstream crates already depend on buffa for
// their message types.
pub use buffa;
#[cfg(feature = "connect")]
pub use connect::{DecodeViolationsError, decode_violations};
pub use error::{FieldPath, FieldPathElement, FieldType, Subscript, ValidationError, Violation};
/// `#[connect_impl]` — attribute macro applied to a Connect service `impl`
/// block that validates the borrowed request view at the top of every handler
/// method, without converting it to an owned message. Requires `Validate` on
/// the generated view type.
/// Guarantees protovalidate runs for every RPC without relying on per-handler
/// discipline.
///
/// Only exported when the `connect` feature is enabled (the default), since
/// the emitted code calls [`ValidationError::into_connect_error`].
#[cfg(feature = "connect")]
pub use protovalidate_buffa_macros::connect_impl;
/// Canonical generated `buf.validate` messages, including `Violations`.
///
/// Requires the `protos` feature (also enabled by `connect`). These are the
/// types from `protovalidate-buffa-protos`; callers need no duplicate codegen.
#[cfg(feature = "protos")]
#[doc(no_inline)]
pub use protovalidate_buffa_protos::buf::validate as proto;
pub use regex;

/// A message type that has protovalidate rules.
pub trait Validate {
    /// Runs the rules attached to this message (and any nested messages),
    /// collecting violations rather than short-circuiting on the first.
    ///
    /// A list or a map over its largest size gets one violation for its size and
    /// no check of its items. [`ValidationError`] tells how many violations the
    /// result can list.
    ///
    /// # Errors
    ///
    /// Returns a [`ValidationError`] containing one or more [`Violation`]s
    /// when any rule fails, or compilation/evaluation diagnostics when a rule
    /// cannot run. For RPC requests, `ValidationError::into_connect_error`
    /// (the `connect` feature) maps violations to `invalid_argument` and
    /// validator defects to `internal`.
    fn validate(&self) -> Result<(), ValidationError>;
}

/// Builds a [`FieldPath`] from field names.
///
/// Generated validators use this to report the path of a field or a rule.
#[macro_export]
macro_rules! field_path {
    ( $( $part:expr ),* $(,)? ) => {{
        let mut elements = ::std::vec::Vec::new();
        $(
            elements.push($crate::FieldPathElement {
                field_number: None,
                field_name: Some(::std::borrow::Cow::Borrowed($part)),
                field_type: None,
                key_type: None,
                value_type: None,
                subscript: None,
            });
        )*
        $crate::FieldPath { elements }
    }};
}
