//! Orchestrate the emit phase: group scanned validators by source `.proto`
//! file or package, with optional module packaging.

use std::collections::HashSet;

use anyhow::Result;
use buffa_codegen::generated::compiler::code_generator_response::File;
use proc_macro2::TokenStream;
use quote::quote;

use crate::scan::MessageValidators;

/// Plugin options parsed from `opt:` in `buf.gen.yaml`.
///
/// # Examples
///
/// ```
/// use protoc_gen_protovalidate_buffa::emit::{self, Options};
///
/// let options = Options {
///     packaging: false,
///     file_per_package: true,
///     ..Options::default()
/// };
/// let files = emit::render_with_options(&[], &options)?;
/// assert!(files.is_empty());
/// # Ok::<(), anyhow::Error>(())
/// ```
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent `opt:` key of the plugin"
)]
pub struct Options {
    /// Rust module path under which the protobuf message types live —
    /// the `mod.rs` packaging file emits `pub(crate) use <proto_module>::<pkg>::*;`
    /// inside each leaf package so local and cross-package type names resolve.
    /// Ignored when [`Self::packaging`] is `false`.
    pub proto_module: String,
    /// Emit the `mod.rs` and `<package>.mod.rs` module files (default: `true`).
    /// Set to `false` to emit only validators with a `.validate.rs` suffix,
    /// for inclusion in the same module as the message types.
    pub packaging: bool,
    /// Merge validators by declared protobuf package (default: `false`).
    /// When `false`, emit one validator file per source proto. When `true`,
    /// use the package name as the filename stem, or `__buffa` for the unnamed
    /// package, matching Buffa. Independent of [`Self::packaging`].
    pub file_per_package: bool,
    /// Emit `impl Validate` for each owned message (default: `true`).
    /// `#[connect_impl]` validates views only, so a server that validates through
    /// it can set this to `false`. [`Self::owned`] and [`Self::views`] cannot both
    /// be `false`.
    pub owned: bool,
    /// Emit `impl Validate` for each view type (default: `true`).
    /// `#[connect_impl]` needs it for each request message and each message that
    /// a request holds. [`Self::owned`] and [`Self::views`] cannot both be `false`.
    pub views: bool,
    /// Give a message with nothing to check an empty `validate()` (default: `true`).
    /// A message has nothing to check when it has no rules and holds only
    /// messages with nothing to check. A validator that holds such a message does
    /// not call it. A held message that is not in the messages given to
    /// [`render_with_options`] keeps its call. When `false`, every message gets the
    /// same full `validate()`.
    pub fast_path: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            proto_module: "crate::proto".to_string(),
            packaging: true,
            file_per_package: false,
            owned: true,
            views: true,
            fast_path: true,
        }
    }
}

impl Options {
    /// Parse the `opt:` list of `buf.gen.yaml`: comma-separated `key=value` pairs
    /// and bare flags. A bare flag means `true`. Unknown keys are ignored, so
    /// callers can pass options that a later version adds.
    ///
    /// # Examples
    ///
    /// ```
    /// use protoc_gen_protovalidate_buffa::emit::Options;
    ///
    /// let options = Options::parse("packaging=false,owned=false")?;
    /// assert!(!options.packaging && !options.owned);
    /// assert!(options.views && options.fast_path);
    /// assert!(Options::parse("owned=false,views=false").is_err());
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if a flag is not `true` or `false`, or if
    /// [`Self::owned`] and [`Self::views`] are both `false`.
    pub fn parse(parameter: &str) -> Result<Self> {
        let mut opts = Self::default();
        for part in parameter.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (key, value) = part.split_once('=').unwrap_or((part, "true"));
            match key.trim() {
                "proto_module" if part.contains('=') => {
                    opts.proto_module = value.trim().to_string();
                }
                key @ ("packaging" | "file_per_package" | "owned" | "views" | "fast_path") => {
                    let flag = match key {
                        "packaging" => &mut opts.packaging,
                        "file_per_package" => &mut opts.file_per_package,
                        "owned" => &mut opts.owned,
                        "views" => &mut opts.views,
                        _ => &mut opts.fast_path,
                    };
                    *flag = match value.trim() {
                        "true" => true,
                        "false" => false,
                        value => anyhow::bail!("{key} must be true or false, got {value:?}"),
                    };
                }
                _ => {}
            }
        }
        opts.check()?;
        Ok(opts)
    }

    fn check(&self) -> Result<()> {
        anyhow::ensure!(
            self.owned || self.views,
            "owned and views cannot both be false: the plugin would emit no validators"
        );
        Ok(())
    }

    /// The representations that get an `impl Validate`, owned first.
    fn shapes(&self) -> Vec<Shape> {
        [
            self.owned.then_some(Shape::Owned),
            self.views.then_some(Shape::View),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

pub mod cel;
pub mod cel_compile;
pub mod field;
pub mod oneof;
mod repeated;
mod rule_site;
mod scalar;
mod trivial;
mod value;
mod wkt;

/// What the emitters of one `validate()` body know about the messages of the run.
pub(crate) struct MessageIndex<'a> {
    /// CEL schemas, as the validators of one shape read them.
    pub(crate) schemas: &'a cel::SchemaIndex,
    /// The messages whose `validate()` can only return `Ok(())`. Callers do not call them.
    pub(crate) trivial: &'a HashSet<&'a str>,
}

/// Generated message representation targeted by a validation body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shape {
    Owned,
    View,
}

impl Shape {
    /// Expression exposing protobuf's canonical map semantics for this shape.
    pub(crate) fn map_access(
        self,
        accessor: &proc_macro2::Ident,
        field_number: i32,
    ) -> TokenStream {
        match self {
            Self::Owned => quote! { (&self.#accessor) },
            Self::View => {
                let binding = canonical_map_ident(field_number);
                quote! { (&#binding) }
            }
        }
    }
}

fn canonical_map_ident(field_number: i32) -> proc_macro2::Ident {
    quote::format_ident!("__pv_map_{field_number}")
}

fn needs_canonical_map(field: &crate::scan::FieldValidator, trivial: &HashSet<&str>) -> bool {
    use crate::scan::{FieldKind, Ignore};

    if matches!(field.ignore, Ignore::Always) {
        return false;
    }
    let FieldKind::Map { value, .. } = &field.field_type else {
        return false;
    };
    field.standard.map.is_some()
        || !field.cel.is_empty()
        || !field.standard.predefined.is_empty()
        || value::validated_message(value).is_some_and(|message| !trivial.contains(message))
}

fn canonical_map_bindings(
    msg: &MessageValidators,
    shape: Shape,
    trivial: &HashSet<&str>,
) -> Vec<TokenStream> {
    if shape == Shape::Owned {
        return Vec::new();
    }
    msg.field_rules
        .iter()
        .filter(|field| needs_canonical_map(field, trivial))
        .map(|field| {
            let accessor = field_ident(&field.rust_name);
            let binding = canonical_map_ident(field.field_number);
            quote! {
                let #binding =
                    ::protovalidate_buffa::__private::CanonicalMap::from_view(&self.#accessor);
            }
        })
        .collect()
}

/// Build the Rust identifier that accesses a proto field (or oneof) on a
/// buffa-generated struct.
///
/// Delegates to the same function buffa uses to name its struct fields
/// (`buffa_codegen::idents::make_field_ident`), so accessors emitted here line
/// up with the generated message types on keyword names (e.g. `type` →
/// `r#type`, `self` → `self_`). Re-deriving idents with
/// `format_ident!`/`Ident::new`/`parse_str` instead would panic or mismatch.
pub(crate) fn field_ident(name: &str) -> proc_macro2::Ident {
    buffa_codegen::idents::make_field_ident(name)
}

/// Render one output `.rs` file per source `.proto` file.
///
/// Output path: `"example/v1/foo.proto"` → `"example.v1.foo.rs"`.
///
/// # Errors
///
/// Returns an error if any message's Rust path cannot be parsed, if a field
/// emitter fails (e.g. unsupported enum nesting), or if `prettyplease`
/// cannot format the generated `TokenStream`.
pub fn render(messages: &[MessageValidators]) -> Result<Vec<File>> {
    render_with_options(messages, &Options::default())
}

/// Same as [`render`] but threads parsed plugin options through.
///
/// By default, also emits a `mod.rs` packaging file that mirrors the proto-package
/// hierarchy as nested `pub mod` declarations, and per-package
/// `<pkg>.mod.rs` files that flat-`include!()` each per-source output.
/// Removes the need for an external "generate mod tree" script in
/// projects that consume this plugin.
///
/// [`Options::file_per_package`] independently groups validators by declared
/// protobuf package instead of source file. With [`Options::packaging`] set
/// to `false`, emits no module files, adds `.validate` before the `.rs` suffix,
/// and ignores `proto_module`. Set `packaging=false,file_per_package=true` for one
/// `<package>.validate.rs` per package beside the corresponding Buffa types.
///
/// # Errors
///
/// Returns an error if [`Options::owned`] and [`Options::views`] are both
/// `false`. See also [`render`].
pub fn render_with_options(messages: &[MessageValidators], opts: &Options) -> Result<Vec<File>> {
    use std::collections::BTreeMap;

    opts.check()?;
    let run = Run {
        schemas: cel::build_schema_index(messages),
        trivial: if opts.fast_path {
            trivial::trivial_messages(messages)
        } else {
            HashSet::new()
        },
        shapes: opts.shapes(),
    };
    let mut groups: BTreeMap<&str, Vec<&MessageValidators>> = BTreeMap::new();
    for m in messages {
        let key = if opts.file_per_package {
            &m.package
        } else {
            &m.source_file
        };
        groups.entry(key).or_default().push(m);
    }

    let mut files = Vec::new();
    // Map proto package (e.g. "example.v1alpha1") → list of emitted
    // filenames, so the packaging file can `include!()` each per-package
    // file under the right `pub mod` nesting.
    let mut by_package: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, msgs) in groups {
        let body = render_file(&msgs, &run)?;
        let stem = if opts.file_per_package {
            let filename = buffa_codegen::package_to_filename(key);
            filename
                .strip_suffix(".rs")
                .unwrap_or(&filename)
                .to_string()
        } else {
            key.trim_end_matches(".proto").replace('/', ".")
        };
        let path = if opts.packaging {
            format!("{stem}.rs")
        } else {
            format!("{stem}.validate.rs")
        };
        let body_str = body.to_string();
        let parsed = syn::parse2(body).map_err(|e| {
            anyhow::anyhow!("syn parse failed for {key}: {e}\n--- BEGIN TOKENS ---\n{body_str}\n--- END TOKENS ---")
        })?;
        // The package is everything before the trailing file stem in the
        // dotted form ("example.v1alpha1.style" → package "example.v1alpha1").
        let package = if opts.file_per_package {
            key.to_string()
        } else {
            match stem.rsplit_once('.') {
                Some((p, _)) => p.to_string(),
                None => stem.clone(),
            }
        };
        by_package.entry(package).or_default().push(path.clone());
        files.push(File {
            name: Some(path),
            content: Some(prettyplease::unparse(&parsed)),
            insertion_point: None,
            generated_code_info: None.into(),
            ..Default::default()
        });
    }

    if !opts.packaging {
        return Ok(files);
    }

    // For each leaf package, emit a `<pkg>.mod.rs` that flat-includes
    // every per-source file in that package. Mirrors the convention used
    // by `buffa-codegen` and the Connect plugin so this output drops into
    // the same `pub mod <pkg> { include!("<pkg>.mod.rs"); }` shape.
    for (package, file_names) in &by_package {
        let includes: Vec<TokenStream> = file_names
            .iter()
            .map(|f| {
                let lit = proc_macro2::Literal::string(f);
                quote! { include!(#lit); }
            })
            .collect();
        let body = quote! {
            #( #includes )*
        };
        let label = buffa_codegen::package_to_mod_filename(package);
        let formatted = format_token_stream(
            &body,
            "// @generated by protoc-gen-protovalidate-buffa. DO NOT EDIT.\n",
            &label,
        )?;
        files.push(File {
            name: Some(label),
            content: Some(formatted),
            insertion_point: None,
            generated_code_info: None.into(),
            ..Default::default()
        });
    }

    let mod_rs = render_mod_rs(&by_package, opts)?;
    files.push(File {
        name: Some("mod.rs".to_string()),
        content: Some(mod_rs),
        insertion_point: None,
        generated_code_info: None.into(),
        ..Default::default()
    });
    Ok(files)
}

/// Parse `tokens` as a `syn::File` and run `prettyplease` over it,
/// prepending the given header comment. Used for both per-package
/// `.mod.rs` files and the top-level packaging `mod.rs` so they share
/// the same formatting as the per-source outputs.
fn format_token_stream(tokens: &TokenStream, header: &str, label: &str) -> Result<String> {
    let body_str = tokens.to_string();
    let parsed: syn::File = syn::parse2(tokens.clone()).map_err(|e| {
        anyhow::anyhow!(
            "syn parse failed for {label}: {e}\n--- BEGIN TOKENS ---\n{body_str}\n--- END TOKENS ---"
        )
    })?;
    Ok(format!("{}{}", header, prettyplease::unparse(&parsed)))
}

/// Build a trie of proto-package segments, with a flag at each leaf
/// saying "this package has its own `<pkg>.mod.rs` to include".
#[derive(Default)]
struct PackageNode {
    children: std::collections::BTreeMap<String, Self>,
    package: Option<String>,
}

/// Emit the top-level packaging `mod.rs` — nested `pub mod <segment>`
/// blocks mirroring each proto package, with each leaf `include!()`-ing
/// the per-package `<pkg>.mod.rs` (which in turn `include!()`s each
/// per-source file). Inside the leaf module the proto-message crate's
/// matching package is imported with crate visibility so the generated
/// `impl Validate for <Type>` blocks resolve `<Type>` by its short name and
/// sibling packages can reference its enums through this module tree.
///
/// Shape matches the `buffa-codegen` / Connect plugin convention:
///
/// ```text
/// mod.rs
///   pub mod example {
///       pub mod v1alpha1 {
///           pub(crate) use crate::proto::example::v1alpha1::*;
///           include!("example.v1alpha1.mod.rs");
///       }
///   }
/// ```
fn render_mod_rs(
    by_package: &std::collections::BTreeMap<String, Vec<String>>,
    opts: &Options,
) -> Result<String> {
    let mut root = PackageNode::default();
    for package in by_package.keys() {
        let mut cur = &mut root;
        for seg in package.split('.').filter(|seg| !seg.is_empty()) {
            cur = cur.children.entry(seg.to_string()).or_default();
        }
        cur.package = Some(package.clone());
    }

    let proto_module: syn::Path = syn::parse_str(&opts.proto_module)
        .map_err(|e| anyhow::anyhow!("invalid proto_module path {:?}: {e}", opts.proto_module))?;
    let body_inner = render_package_node(&root, &[], &proto_module);
    let body = quote! {
        #![allow(
            non_camel_case_types,
            dead_code,
            unused_imports,
            clippy::derivable_impls,
            clippy::match_single_binding,
            clippy::uninlined_format_args,
            clippy::doc_lazy_continuation,
            clippy::module_inception
        )]
        #body_inner
    };
    format_token_stream(
        &body,
        "// @generated by protoc-gen-protovalidate-buffa. DO NOT EDIT.\n\
         //\n\
         // Packaging mod tree for the per-package validator files emitted alongside.\n\
         // Each leaf module imports the matching proto-message package with crate\n\
         // visibility so local impl targets and cross-package enum references resolve.\n\n",
        "mod.rs",
    )
}

fn render_package_node(
    node: &PackageNode,
    path_so_far: &[&str],
    proto_module: &syn::Path,
) -> TokenStream {
    let leaf = node.package.as_ref().map_or_else(TokenStream::new, |pkg| {
        let segs: Vec<syn::Ident> = path_so_far
            .iter()
            .map(|s| quote::format_ident!("{}", s))
            .collect();
        let pkg_mod = buffa_codegen::package_to_mod_filename(pkg);
        let pkg_lit = proc_macro2::Literal::string(&pkg_mod);
        let import = if segs.is_empty() {
            quote! { pub(crate) use #proto_module ::*; }
        } else {
            quote! { pub(crate) use #proto_module :: #( #segs )::* ::*; }
        };
        quote! {
            #import
            include!(#pkg_lit);
        }
    });
    let children: Vec<TokenStream> = node
        .children
        .iter()
        .map(|(seg, child)| {
            let ident = quote::format_ident!("{}", seg);
            let mut next = path_so_far.to_vec();
            next.push(seg);
            let inner = render_package_node(child, &next, proto_module);
            quote! {
                pub mod #ident {
                    use super::*;
                    #inner
                }
            }
        })
        .collect();
    quote! {
        #leaf
        #( #children )*
    }
}

/// What holds for every message of one render.
struct Run<'a> {
    /// CEL schemas of every message, before the choice of shape.
    schemas: cel::SchemaIndex,
    /// The messages whose `validate()` can only return `Ok(())`.
    trivial: HashSet<&'a str>,
    /// The representations that get an `impl Validate`.
    shapes: Vec<Shape>,
}

fn render_file(msgs: &[&MessageValidators], run: &Run<'_>) -> Result<TokenStream> {
    let impls: Vec<TokenStream> = msgs
        .iter()
        .map(|m| render_message(m, run))
        .collect::<Result<_>>()?;
    Ok(quote! {
        use super::*;
        #( #impls )*
    })
}

/// Outer attribute set applied to every emitted `impl` / `static`, except the
/// `impl` of a message with nothing to check, which has no rule code. The code
/// is machine-generated and gets included via `include!()`, which means
/// inner attributes aren't allowed — instead every top-level item carries
/// an outer allow. Suppresses: unused `mut` on `violations` vectors for
/// messages whose rules produce violations only conditionally, unused
/// `value`/`key` map iteration locals when only one half is referenced,
/// parenthesised literal groups emitted by `prettyplease`, and a handful
/// of codegen-side diagnostics that have no user-facing reader.
pub(crate) fn gen_allows() -> TokenStream {
    quote! {
        #[allow(
            clippy::all,
            unused_mut,
            unused_variables,
            unused_parens,
            dead_code,
            unreachable_patterns,
            reason = "protovalidate-buffa generated validators — codegen emits uniform scaffolding regardless of which rules apply"
        )]
    }
}

fn render_message(msg: &MessageValidators, run: &Run<'_>) -> Result<TokenStream> {
    // Use only the message name relative to the package — the generated file
    // is included inside the package module, so `use super::*;` brings the
    // type into scope and just the local name is sufficient.
    //
    // For `proto_name = "test.v1.ScalarsMessage"` with `package = "test.v1"`,
    // the local suffix is `ScalarsMessage`. For nested messages like
    // `"test.v1.Outer.Inner"` the local suffix is `Outer.Inner`; buffa
    // renders parent segments in snake_case, giving `outer::Inner` — see
    // the PascalCase → snake_case transform below.
    let local_name = strip_package_prefix(&msg.proto_name, &msg.package);
    // For nested messages `Outer.Inner.Leaf`, buffa emits
    // `outer::inner::Leaf` — parent PascalCase segments lowered to snake_case.
    let segs: Vec<&str> = local_name.split('.').collect();
    let rust_segs: Vec<String> = segs
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let is_last = i + 1 == segs.len();
            let starts_upper = s.chars().next().is_some_and(char::is_uppercase);
            if !is_last && starts_upper {
                snake_from_pascal(s)
            } else {
                (*s).to_string()
            }
        })
        .collect();
    let rust_path_str = rust_segs.join("::");
    let rust_path = syn::parse_str::<syn::Type>(&rust_path_str)?;
    let view_path =
        syn::parse_str::<syn::Type>(&format!("__buffa::view::{rust_path_str}View<'_>"))?;

    let targets = run.shapes.iter().map(|shape| match shape {
        Shape::Owned => (*shape, &rust_path),
        Shape::View => (*shape, &view_path),
    });

    let allows = gen_allows();
    if let Some(reason) = &msg.compile_error {
        let impls = targets.map(|(_, rust_path)| {
            quote! {
                #allows
                impl ::protovalidate_buffa::Validate for #rust_path {
                    fn validate(
                        &self,
                    ) -> ::core::result::Result<(), ::protovalidate_buffa::ValidationError> {
                        Err(::protovalidate_buffa::ValidationError {
                            compile_error: ::core::option::Option::Some(
                                ::std::string::String::from(#reason),
                            ),
                            ..::core::default::Default::default()
                        })
                    }
                }
            }
        });
        return Ok(quote! {
            #( #impls )*
        });
    }
    if run.trivial.contains(msg.proto_name.as_str()) {
        // No `#allows`: the body has no code that a lint can flag.
        let impls = targets.map(|(_, rust_path)| {
            quote! {
                impl ::protovalidate_buffa::Validate for #rust_path {
                    fn validate(
                        &self,
                    ) -> ::core::result::Result<(), ::protovalidate_buffa::ValidationError> {
                        ::core::result::Result::Ok(())
                    }
                }
            }
        });
        return Ok(quote! {
            #( #impls )*
        });
    }

    // Fields listed in a `(buf.validate.message).oneof` get implicit
    // IGNORE_IF_ZERO_VALUE semantics: their rule checks only fire when the
    // field is set (non-default). Wrap those blocks in a zero-value guard.
    let implicit_ignore: HashSet<&str> = msg
        .message_oneofs
        .iter()
        .flat_map(|o| o.fields.iter().map(String::as_str))
        .collect();
    let render_field_blocks = |shape, index: &MessageIndex<'_>| {
        msg.field_rules
            .iter()
            .map(|f| {
                let inner = field::emit(f, index, shape)?;
                if !inner.is_empty()
                    && implicit_ignore.contains(f.field_name.as_str())
                    && !matches!(f.ignore, crate::scan::Ignore::Always)
                {
                    let accessor = field_ident(&f.rust_name);
                    let guard = match &f.field_type {
                        crate::scan::FieldKind::Message { .. }
                        | crate::scan::FieldKind::Wrapper(_) => {
                            Some(quote! { self.#accessor.is_set() })
                        }
                        crate::scan::FieldKind::Optional(_) => {
                            Some(quote! { self.#accessor.is_some() })
                        }
                        _ => field::nonzero_guard(&f.field_type, &accessor),
                    };
                    if let Some(g) = guard {
                        Ok(quote! { if #g { #inner } })
                    } else {
                        Ok(inner)
                    }
                } else {
                    Ok(inner)
                }
            })
            .collect::<Result<Vec<TokenStream>>>()
    };
    let render_impl = |rust_path: &syn::Type,
                       map_bindings: &[TokenStream],
                       field_blocks: &[TokenStream],
                       oneof_blocks: &[TokenStream],
                       message_oneof_blocks: &[TokenStream],
                       cel_calls: &[TokenStream]| {
        quote! {
            #allows
            impl ::protovalidate_buffa::Validate for #rust_path {
                fn validate(
                    &self,
                ) -> ::core::result::Result<(), ::protovalidate_buffa::ValidationError> {
                    #( #map_bindings )*
                    let mut violations: ::std::vec::Vec<::protovalidate_buffa::Violation> =
                        ::std::vec::Vec::new();
                    #( #field_blocks )*
                    #( #oneof_blocks )*
                    #( #message_oneof_blocks )*
                    #( #cel_calls )*
                    // Lift any `__cel_runtime_error__` marker violation to the
                    // typed `runtime_error` field so callers can pattern-match
                    // instead of sniffing `rule_id` strings.
                    if let Some(index) = violations
                        .iter()
                        .position(|v| v.rule_id == "__cel_runtime_error__")
                    {
                        let v = violations.swap_remove(index);
                        return ::core::result::Result::Err(
                            ::protovalidate_buffa::ValidationError {
                                runtime_error: ::core::option::Option::Some(v.message.into_owned()),
                                ..::core::default::Default::default()
                            },
                        );
                    }
                    if violations.is_empty() {
                        Ok(())
                    } else {
                        Err(::protovalidate_buffa::ValidationError {
                            violations,
                            ..::core::default::Default::default()
                        })
                    }
                }
            }
        }
    };
    let mut statics = None;
    let mut impls = Vec::new();
    for (shape, rust_path) in targets {
        let schemas = cel::schemas_for(&run.schemas, &msg.package, shape);
        let index = MessageIndex {
            schemas: &schemas,
            trivial: &run.trivial,
        };
        let field_blocks = render_field_blocks(shape, &index)?;
        let oneof_blocks: Vec<TokenStream> = msg
            .oneof_rules
            .iter()
            .map(|v| oneof::emit_for_shape(v, shape, &index))
            .collect::<Result<_>>()?;
        // `(buf.validate.message).oneof` — fields where at most one may be set.
        let message_oneof_blocks: Vec<TokenStream> = msg
            .message_oneofs
            .iter()
            .map(|spec| emit_message_oneof(msg, spec, shape))
            .collect();
        let (shape_statics, cel_calls) = cel::emit_message_level(msg, &schemas);
        // Statics do not depend on the shape. The first shape with an impl provides them.
        statics.get_or_insert(shape_statics);
        let map_bindings = canonical_map_bindings(msg, shape, &run.trivial);
        impls.push(render_impl(
            rust_path,
            &map_bindings,
            &field_blocks,
            &oneof_blocks,
            &message_oneof_blocks,
            &cel_calls,
        ));
    }

    // Wrap each static + impl in the same outer allow set.
    let statics_with_allows: Vec<TokenStream> = statics
        .unwrap_or_default()
        .into_iter()
        .map(|s| quote! { #allows #s })
        .collect();
    Ok(quote! {
        #( #statics_with_allows )*
        #( #impls )*
    })
}

/// Emit a `(buf.validate.message).oneof` rule. Counts how many listed fields
/// are considered "set"; emits `message.oneof` violation if zero (only when
/// required) or more than one.
fn emit_message_oneof(
    msg: &crate::scan::MessageValidators,
    spec: &crate::scan::MessageOneofSpec,
    shape: Shape,
) -> TokenStream {
    use crate::scan::FieldKind;
    let checks: Vec<TokenStream> = spec
        .fields
        .iter()
        .filter_map(|name| {
            let fv = msg.field_rules.iter().find(|f| &f.field_name == name)?;
            let ident = field_ident(&fv.rust_name);
            // Explicit-presence fields count when present, even with a default
            // value. Fields without presence count when non-default.
            let expr = if let Some(oneof_name) = &fv.oneof_name {
                let oneof = msg
                    .oneof_rules
                    .iter()
                    .find(|oneof| &oneof.name == oneof_name)?;
                let accessor = field_ident(&oneof.rust_name);
                let variant = oneof::variant_path(
                    None,
                    &oneof.parent_msg_name,
                    &oneof::to_pascal_case(oneof_name),
                    &oneof::to_pascal_case(&fv.field_name),
                    shape == Shape::View,
                );
                quote! { matches!(&self.#accessor, Some(#variant(_))) }
            } else {
                match &fv.field_type {
                    FieldKind::Message { .. } | FieldKind::Wrapper(_) => {
                        quote! { self.#ident.is_set() }
                    }
                    FieldKind::Repeated(_) | FieldKind::Map { .. } => {
                        quote! { !self.#ident.is_empty() }
                    }
                    FieldKind::Optional(_) => quote! { self.#ident.is_some() },
                    FieldKind::String | FieldKind::Bytes => quote! { !self.#ident.is_empty() },
                    FieldKind::Bool => quote! { self.#ident },
                    FieldKind::Int32 | FieldKind::Sint32 | FieldKind::Sfixed32 => {
                        quote! { self.#ident != 0i32 }
                    }
                    FieldKind::Int64 | FieldKind::Sint64 | FieldKind::Sfixed64 => {
                        quote! { self.#ident != 0i64 }
                    }
                    FieldKind::Uint32 | FieldKind::Fixed32 => quote! { self.#ident != 0u32 },
                    FieldKind::Uint64 | FieldKind::Fixed64 => quote! { self.#ident != 0u64 },
                    FieldKind::Float => quote! { self.#ident != 0f32 },
                    FieldKind::Double => quote! { self.#ident != 0f64 },
                    FieldKind::Enum { .. } => quote! { (self.#ident as i32) != 0i32 },
                }
            };
            Some(quote! { if #expr { __count += 1; } })
        })
        .collect();
    let required = spec.required;
    quote! {
        {
            let mut __count: usize = 0;
            #( #checks )*
            if __count > 1 {
                violations.push(::protovalidate_buffa::Violation {
                    field: ::protovalidate_buffa::FieldPath::default(),
                    rule: ::protovalidate_buffa::FieldPath::default(),
                    rule_id: ::std::borrow::Cow::Borrowed("message.oneof"),
                    message: ::std::borrow::Cow::Borrowed(""),
                    for_key: false,
                });
            } else if __count == 0 && #required {
                violations.push(::protovalidate_buffa::Violation {
                    field: ::protovalidate_buffa::FieldPath::default(),
                    rule: ::protovalidate_buffa::FieldPath::default(),
                    rule_id: ::std::borrow::Cow::Borrowed("message.oneof"),
                    message: ::std::borrow::Cow::Borrowed(""),
                    for_key: false,
                });
            }
        }
    }
}

fn snake_from_pascal(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len() + 2);
    for (i, &c) in chars.iter().enumerate() {
        if c.is_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            if prev.is_lowercase() || (prev.is_uppercase() && next_is_lower) {
                out.push('_');
            }
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// Strip the package prefix from a fully-qualified proto name.
///
/// `"test.v1.ScalarsMessage"` with package `"test.v1"` → `"ScalarsMessage"`.
/// `"example.v1.Outer.Inner"` with package `"example.v1"` → `"Outer.Inner"`.
/// If `package` is empty or the name does not start with `<package>.`, return
/// the original name unchanged.
fn strip_package_prefix<'a>(proto_name: &'a str, package: &str) -> &'a str {
    if package.is_empty() {
        return proto_name;
    }
    let prefix = format!("{package}.");
    proto_name
        .strip_prefix(prefix.as_str())
        .unwrap_or(proto_name)
}
