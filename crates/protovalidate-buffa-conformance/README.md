# protovalidate-buffa-conformance

Private (`publish = false`) dispatch binary that plugs into the upstream
[`protovalidate-conformance`] harness.

The harness forks this binary once per test batch, sends a
`TestConformanceRequest` proto on standard input, and reads a
`TestConformanceResponse` back on standard output. This crate is not part of the
published release surface. It is a CI and pre-release coverage tool.

## Running

```bash
# Install the upstream harness (Go binary).
go install github.com/bufbuild/protovalidate/tools/protovalidate-conformance@latest

# Build the dispatch binary.
cargo build --release -p protovalidate-buffa-conformance

# Run the suite.
protovalidate-conformance target/release/protovalidate-buffa-conformance
# -> PASS (failed: 0, skipped: 0, passed: 2872, total: 2872)
```

Useful harness flags:

| Flag | Effect |
|---|---|
| `--verbose` | Prints one PASS / FAIL line per case. |
| `--suite <pattern>` | Narrow to a single suite (e.g. `library/is_uri`, `standard_rules/map`). |
| `--expected_failures <file>` | Accept known-failure cases listed in `<file>`; useful while iterating on a diff. |

To run the suite on validators that the plugin emits with other options, set
`PROTOVALIDATE_EMIT_OPTIONS` to the `opt:` list when you build:

```bash
PROTOVALIDATE_EMIT_OPTIONS=fast_path=false cargo build --release -p protovalidate-buffa-conformance
```

`owned=false` breaks the dispatch binary, which validates owned messages. And
`views=false` breaks the tests that validate views. The `emit_options` test builds
and runs both options on its own fixture.

## What `build.rs` does

1. Resolves `protoc` and its bundled well-known-types include directory.
2. Enumerates the cases proto set. The list in `enabled_case_files()` mirrors every
   `.proto` under `proto/buf/validate/conformance/cases/` that the codegen handles
   (proto2, proto3, and editions 2023).
3. Runs `protoc` once to produce a serialized `FileDescriptorSet`, feeding the
   harness protos plus `buf.validate.*` extension definitions alongside our cases.
4. Hands that `CodeGeneratorRequest` to
   `protoc_gen_protovalidate_buffa::{scan, emit}` in-process, with the options of
   `PROTOVALIDATE_EMIT_OPTIONS`, and writes each emitted `impl Validate` file into
   `$OUT_DIR`.
5. Runs `buffa-build` over the same descriptor set to produce message types for
   the harness and cases.
6. Stitches the two outputs together in `_include.rs` so generated validators sit
   in the same module as the messages they validate.
7. Writes `dispatch.rs`, a big `match` on `type_url` that decodes and validates,
   keyed off every message the harness cares about.

## Binary flow

`src/main.rs::main` decodes `TestConformanceRequest`, walks `request.cases`, and
dispatches each case via `registry::dispatch`:

```text
Validate::validate                             │ TestResult variant
───────────────────────────────────────────────┼──────────────────────
Ok(())                                         │ Success(true)
Err { compile_error: Some(reason), .. }        │ CompilationError(reason)
Err { runtime_error: Some(reason), .. }        │ RuntimeError(reason)
Err { violations, .. }                         │ ValidationError(Violations)
unknown `type_url`                             │ UnexpectedError("unsupported")
```

Bare `google.protobuf.*` inputs (no user validator) short-circuit to `Success(true)`.

`to_harness_violations` converts our `Violation` and `FieldPath` types back to the
harness's own `pb_validate::Violations` for the wire response.

## Extending

- To enable a new cases `.proto`, add it to `enabled_case_files()` in `build.rs`,
  rebuild, run the harness, and fix anything that fails.
- To inspect emitted validators for debugging, look under
  `target/release/build/protovalidate-buffa-conformance-*/out/` for the
  `pv_buf.validate.conformance.cases.*.rs` files.

[`protovalidate-conformance`]: https://github.com/bufbuild/protovalidate/tree/main/tools/protovalidate-conformance
