# Changelog

## [0.13.2](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.13.1...protoc-gen-protovalidate-buffa-v0.13.2) (2026-12-23)


### Bug Fixes

* **codegen:** Index large map views, bound path keys and reuse patterns ([#163](https://github.com/mathematic-inc/protovalidate-buffa/issues/163)) ([fb6e41f](https://github.com/mathematic-inc/protovalidate-buffa/commit/fb6e41fab8015fe42613199349f47a29a5d98ba9))

## [0.13.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.13.0...protoc-gen-protovalidate-buffa-v0.13.1) (2026-12-23)


### Bug Fixes

* **codegen:** Bound the violations of a message ([#159](https://github.com/mathematic-inc/protovalidate-buffa/issues/159)) ([e634709](https://github.com/mathematic-inc/protovalidate-buffa/commit/e634709cbddcea79f2a269e37d8ed050296a61f9))

## [0.13.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.12.1...protoc-gen-protovalidate-buffa-v0.13.0) (2026-12-07)


### ⚠ BREAKING CHANGES

* **codegen:** a `pattern` that does not compile now fails generation instead of panicking at run time. A value with non-ASCII digits, spaces or word characters can now fail a pattern that read them as Unicode before. The generated code needs `regex` 1.10 or later.

### Bug Fixes

* **cel:** Compile list.unique(), isInf(sign), bytes search and global matches ([#144](https://github.com/mathematic-inc/protovalidate-buffa/issues/144)) ([fcc657e](https://github.com/mathematic-inc/protovalidate-buffa/commit/fcc657e10e1d1cff9af0d9d554da850fb22bf47a))
* **codegen:** Compile patterns in the generator and read Perl classes as ASCII ([#143](https://github.com/mathematic-inc/protovalidate-buffa/issues/143)) ([4aff7e7](https://github.com/mathematic-inc/protovalidate-buffa/commit/4aff7e72e85abda6535a3cd4be8012db512fdef6))

## [0.12.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.12.0...protoc-gen-protovalidate-buffa-v0.12.1) (2026-11-30)


### Bug Fixes

* **codegen:** Escape Rust keywords in module paths ([#140](https://github.com/mathematic-inc/protovalidate-buffa/issues/140)) ([6e974b6](https://github.com/mathematic-inc/protovalidate-buffa/commit/6e974b6d8bcdb2fbe2f91869bfa6ea3f997d4277))

## [0.12.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.11.0...protoc-gen-protovalidate-buffa-v0.12.0) (2026-11-30)


### ⚠ BREAKING CHANGES

* **codegen:** `emit::Options` has the fields `owned` and `views`. Build it with `..Default::default()`. `emit::repeated` is private.

### Features

* **codegen:** Emit less for messages with no rules, and add owned and views options ([#138](https://github.com/mathematic-inc/protovalidate-buffa/issues/138)) ([801ce41](https://github.com/mathematic-inc/protovalidate-buffa/commit/801ce41be73e578eb851b51f7bac3ed301c8894f))

## [0.11.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.10.9...protoc-gen-protovalidate-buffa-v0.11.0) (2026-11-17)


### ⚠ BREAKING CHANGES

- Generate CEL temporal operations against runtime-owned types. Upgrade the runtime and regenerate validators together. Invalid timestamp literals now report CEL runtime errors instead of panicking, including leap-second strings. ([#122](https://github.com/mathematic-inc/protovalidate-buffa/pull/122))

### Features

* **cel:** Replace Chrono with time ([#122](https://github.com/mathematic-inc/protovalidate-buffa/issues/122)) ([002d6b9](https://github.com/mathematic-inc/protovalidate-buffa/commit/002d6b9c29e7d002e67eb29134997892d5062bae))

## [0.10.9](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.10.8...protoc-gen-protovalidate-buffa-v0.10.9) (2026-11-09)


### Bug Fixes

* **cel:** Read map fields and oneof values in message rules ([#119](https://github.com/mathematic-inc/protovalidate-buffa/issues/119)) ([7934cac](https://github.com/mathematic-inc/protovalidate-buffa/commit/7934cac20f0e6fafc17e9c306b8876640adc3a35))

## [0.10.8](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.10.7...protoc-gen-protovalidate-buffa-v0.10.8) (2026-11-07)


### Bug Fixes

* **deps:** Update dependencies across the stack ([#117](https://github.com/mathematic-inc/protovalidate-buffa/issues/117)) ([5079853](https://github.com/mathematic-inc/protovalidate-buffa/commit/507985310c1cd4f6db88b8b8cf549406c20b1030))


### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-protos bumped from 0.7.1 to 0.7.2

## [0.10.7](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.10.6...protoc-gen-protovalidate-buffa-v0.10.7) (2026-11-01)


### Bug Fixes

* **codegen:** Share rule emission across field positions ([#115](https://github.com/mathematic-inc/protovalidate-buffa/issues/115)) ([72dfdce](https://github.com/mathematic-inc/protovalidate-buffa/commit/72dfdce584f323ba1f474f632574d5518aca0400))

## [0.10.6](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.10.5...protoc-gen-protovalidate-buffa-v0.10.6) (2026-10-31)


### Bug Fixes

* **codegen:** Validate finite fields and scalar filters ([#112](https://github.com/mathematic-inc/protovalidate-buffa/issues/112)) ([f9f8444](https://github.com/mathematic-inc/protovalidate-buffa/commit/f9f8444b14ef069cdfa9e890bb6e7545ecf786af))

## [0.10.5](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.10.4...protoc-gen-protovalidate-buffa-v0.10.5) (2026-10-16)


### Bug Fixes

* **codegen:** Validate explicit-presence enum fields ([#104](https://github.com/mathematic-inc/protovalidate-buffa/issues/104)) ([5ae2aaa](https://github.com/mathematic-inc/protovalidate-buffa/commit/5ae2aaa9eedbdae5d043c1e75049315f65057533))

## [0.10.4](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.10.3...protoc-gen-protovalidate-buffa-v0.10.4) (2026-10-14)


### Bug Fixes

* **cel:** Transpile timestamp and duration arithmetic ([36273cb](https://github.com/mathematic-inc/protovalidate-buffa/commit/36273cbf41c5b17d4d1646300e20f38a7083c00b))

## [0.10.3](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.10.2...protoc-gen-protovalidate-buffa-v0.10.3) (2026-10-09)


### Bug Fixes

* **cel:** Read FieldMask paths in validation rules ([daef273](https://github.com/mathematic-inc/protovalidate-buffa/commit/daef27308ecbc5323ec5154010ecf9f1c4bdfa56))

## [0.10.2](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.10.1...protoc-gen-protovalidate-buffa-v0.10.2) (2026-10-06)


### Bug Fixes

* **codegen:** Enforce field rules and preserve extension paths ([ea43bea](https://github.com/mathematic-inc/protovalidate-buffa/commit/ea43bea332317eb77722f6103b1d65851a0bbb3d))

## [0.10.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.10.0...protoc-gen-protovalidate-buffa-v0.10.1) (2026-09-26)


### Bug Fixes

* **codegen:** Reference regex through the runtime re-export ([#77](https://github.com/mathematic-inc/protovalidate-buffa/issues/77)) ([8e77fe1](https://github.com/mathematic-inc/protovalidate-buffa/commit/8e77fe1590055b1f028105aa2d1ed6167541844f)), closes [#75](https://github.com/mathematic-inc/protovalidate-buffa/issues/75)
* **codegen:** Resolve oneofs declared in nested messages ([#76](https://github.com/mathematic-inc/protovalidate-buffa/issues/76)) ([6c5274e](https://github.com/mathematic-inc/protovalidate-buffa/commit/6c5274ee7104d3a996dad69a065a1d52e240462f)), closes [#75](https://github.com/mathematic-inc/protovalidate-buffa/issues/75)

## [0.10.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.9.1...protoc-gen-protovalidate-buffa-v0.10.0) (2026-09-09)


### ⚠ BREAKING CHANGES

* **codegen:** add independent packaging and file grouping options ([#59](https://github.com/mathematic-inc/protovalidate-buffa/issues/59))

### Features

* **codegen:** Add independent packaging and file grouping options ([#59](https://github.com/mathematic-inc/protovalidate-buffa/issues/59)) ([f2fed30](https://github.com/mathematic-inc/protovalidate-buffa/commit/f2fed3042e8641eff377c8cded75f5c2e331c06f))

## [0.9.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.9.0...protoc-gen-protovalidate-buffa-v0.9.1) (2026-09-07)


### Bug Fixes

* **release:** Publish native binaries for all supported platforms ([#54](https://github.com/mathematic-inc/protovalidate-buffa/issues/54)) ([034f589](https://github.com/mathematic-inc/protovalidate-buffa/commit/034f589a78ca9e31ae8826215ab31485eb5c671d))

## [0.9.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.8.0...protoc-gen-protovalidate-buffa-v0.9.0) (2026-09-07)


### ⚠ BREAKING CHANGES

* **codegen:** generator library users constructing `FieldValidator` or `OneofValidator` literals must provide `rust_name`. `scan::gather` fills it in.

### Features

* **codegen:** Support idiomatic field names ([#55](https://github.com/mathematic-inc/protovalidate-buffa/pull/55)) ([237e8f9](https://github.com/mathematic-inc/protovalidate-buffa/commit/237e8f9d4ac451a91aa5c920508381a4e82e2645)), implements [Discussion #53](https://github.com/mathematic-inc/protovalidate-buffa/discussions/53)

## [0.8.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.7.3...protoc-gen-protovalidate-buffa-v0.8.0) (2026-09-07)


### ⚠ BREAKING CHANGES

* update buffa to 0.9.1 and connectrpc to 0.9.0 ([#29](https://github.com/mathematic-inc/protovalidate-buffa/issues/29))
* update dependencies to latest ([#23](https://github.com/mathematic-inc/protovalidate-buffa/issues/23))
* consolidate keyword, connectrpc, and buffa fixes ([#17](https://github.com/mathematic-inc/protovalidate-buffa/issues/17))
* update buffa to 0.6 and connectrpc to 0.6.
* compile-time expansion of CEL rules; drop runtime interpreter ([#10](https://github.com/mathematic-inc/protovalidate-buffa/issues/10))
* requires Rust 1.95+ and edition 2024; depends on buffa 0.5 (was 0.4) and connectrpc 0.4 (was 0.3).

### Features

* Align validation errors and enum rules with Protovalidate ([#50](https://github.com/mathematic-inc/protovalidate-buffa/issues/50)) ([85e1b71](https://github.com/mathematic-inc/protovalidate-buffa/commit/85e1b71996d2f7029750f9bfd6cce9d2b98c4742))
* Compile-time expansion of CEL rules; drop runtime interpreter ([#10](https://github.com/mathematic-inc/protovalidate-buffa/issues/10)) ([9151180](https://github.com/mathematic-inc/protovalidate-buffa/commit/91511800894cf440eb0bacbcd1fab4f1ed307520))
* Complete protovalidate coverage ([59d6395](https://github.com/mathematic-inc/protovalidate-buffa/commit/59d6395b9eddabb08ad0ac29f46dd129a6c101e9))
* Initial commit ([b68e578](https://github.com/mathematic-inc/protovalidate-buffa/commit/b68e57853813188c2525ecfcc774a704422be301))
* Validate buffa view types ([#34](https://github.com/mathematic-inc/protovalidate-buffa/issues/34)) ([bccef64](https://github.com/mathematic-inc/protovalidate-buffa/commit/bccef64f99e22586a4f9a89b6eb87b5ce914784f))


### Bug Fixes

* Borrow value in optional string pattern check ([#21](https://github.com/mathematic-inc/protovalidate-buffa/issues/21)) ([8567cec](https://github.com/mathematic-inc/protovalidate-buffa/commit/8567cec7ec89a008fd36354ab7262bae193b7878))
* Bump buffa to 0.5.2, update edition to 2024, all deps to latest ([#4](https://github.com/mathematic-inc/protovalidate-buffa/issues/4)) ([56592ff](https://github.com/mathematic-inc/protovalidate-buffa/commit/56592ffda3afa51a8fec30d4cfb28344e2150b5e))
* **cel:** Preserve oneof presence semantics ([#49](https://github.com/mathematic-inc/protovalidate-buffa/issues/49)) ([7d4d493](https://github.com/mathematic-inc/protovalidate-buffa/commit/7d4d493550fb2827f62aef09e77e246e68a988e0))
* **cel:** Preserve timestamp and duration values across bindings ([#45](https://github.com/mathematic-inc/protovalidate-buffa/issues/45)) ([94037da](https://github.com/mathematic-inc/protovalidate-buffa/commit/94037dafc3016f0c21eb13f68240d57011991614))
* **cel:** Read protobuf defaults for unset message fields ([#47](https://github.com/mathematic-inc/protovalidate-buffa/issues/47)) ([32742d4](https://github.com/mathematic-inc/protovalidate-buffa/commit/32742d49bda94fde507bc27fe8bed2d7fa578b1d))
* Consolidate keyword, connectrpc, and buffa fixes ([#17](https://github.com/mathematic-inc/protovalidate-buffa/issues/17)) ([4e9f4d8](https://github.com/mathematic-inc/protovalidate-buffa/commit/4e9f4d8c65323043ce3866c3dce575e2441043e3))
* **generator:** Use generic package examples ([#40](https://github.com/mathematic-inc/protovalidate-buffa/issues/40)) ([32f5ae1](https://github.com/mathematic-inc/protovalidate-buffa/commit/32f5ae16d7da9ccbce7b210e3e12389683599b25))
* Match buffa's `*Oneof` enum naming ([cccfb04](https://github.com/mathematic-inc/protovalidate-buffa/commit/cccfb0466b5c7aa494d0c9c44fcf08d34f817146))
* Publish protovalidate-buffa-protos v0.1.1 with buffa 0.4 ([1891db1](https://github.com/mathematic-inc/protovalidate-buffa/commit/1891db1e1b523709c647455da876e75becd4597e))


### Build System

* Update buffa to 0.9.1 and connectrpc to 0.9.0 ([#29](https://github.com/mathematic-inc/protovalidate-buffa/issues/29)) ([f973190](https://github.com/mathematic-inc/protovalidate-buffa/commit/f97319002367b9fe42c77422434b796f664c2123))
* Update dependencies to latest ([c1d707d](https://github.com/mathematic-inc/protovalidate-buffa/commit/c1d707d30e92a32ddce4eb13738f6ab0442a7deb))
* Update dependencies to latest ([#23](https://github.com/mathematic-inc/protovalidate-buffa/issues/23)) ([acfe8a1](https://github.com/mathematic-inc/protovalidate-buffa/commit/acfe8a1b6285b1fdce95db178563e27919df2ac6))


### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-protos bumped from 0.7.0 to 0.7.1

## [0.7.3](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.7.2...protoc-gen-protovalidate-buffa-v0.7.3) (2026-09-06)


### Bug Fixes

* **cel:** Preserve oneof presence semantics in `has()` expressions for owned messages and borrowed views, including nested and repeated messages.
* **cel:** Resolve repeated and recursive message schemas lazily so collection expressions can access their elements.
* **oneof:** Count selected default values correctly in message-level oneof rules and avoid direct field guards for oneof members.

## [0.7.2](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.7.1...protoc-gen-protovalidate-buffa-v0.7.2) (2026-09-04)


### Bug Fixes

* **cel:** Preserve timestamp and duration values across bindings ([#45](https://github.com/mathematic-inc/protovalidate-buffa/issues/45)) ([94037da](https://github.com/mathematic-inc/protovalidate-buffa/commit/94037dafc3016f0c21eb13f68240d57011991614))
* **cel:** Read protobuf defaults for unset message fields ([#47](https://github.com/mathematic-inc/protovalidate-buffa/issues/47)) ([32742d4](https://github.com/mathematic-inc/protovalidate-buffa/commit/32742d49bda94fde507bc27fe8bed2d7fa578b1d))

## [0.7.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.7.0...protoc-gen-protovalidate-buffa-v0.7.1) (2026-08-27)


### Bug Fixes

* **generator:** Use generic package examples ([#40](https://github.com/mathematic-inc/protovalidate-buffa/issues/40)) ([32f5ae1](https://github.com/mathematic-inc/protovalidate-buffa/commit/32f5ae16d7da9ccbce7b210e3e12389683599b25))

## [0.7.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.6.0...protoc-gen-protovalidate-buffa-v0.7.0) (2026-08-27)

### ⚠ BREAKING CHANGES

* update buffa to 0.9.1 and connectrpc to 0.9.0 ([#29](https://github.com/mathematic-inc/protovalidate-buffa/issues/29))

### Features

* Validate buffa view types ([#34](https://github.com/mathematic-inc/protovalidate-buffa/issues/34)) ([bccef64](https://github.com/mathematic-inc/protovalidate-buffa/commit/bccef64f99e22586a4f9a89b6eb87b5ce914784f))

### Build System

* Update buffa to 0.9.1 and connectrpc to 0.9.0 ([#29](https://github.com/mathematic-inc/protovalidate-buffa/issues/29)) ([f973190](https://github.com/mathematic-inc/protovalidate-buffa/commit/f97319002367b9fe42c77422434b796f664c2123))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-protos bumped from 0.6.0 to 0.7.0

## [0.6.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.5.1...protoc-gen-protovalidate-buffa-v0.6.0) (2026-07-25)

### ⚠ BREAKING CHANGES

* update dependencies to latest ([#23](https://github.com/mathematic-inc/protovalidate-buffa/issues/23))

### Build System

* Update dependencies to latest ([#23](https://github.com/mathematic-inc/protovalidate-buffa/issues/23)) ([7728378](https://github.com/mathematic-inc/protovalidate-buffa/commit/772837810c129a3acb9166973c40e7696866cdc9))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-protos bumped from 0.5.0 to 0.6.0

## [0.5.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.5.0...protoc-gen-protovalidate-buffa-v0.5.1) (2026-07-14)

### Bug Fixes

* Borrow value in optional string pattern check ([#21](https://github.com/mathematic-inc/protovalidate-buffa/issues/21)) ([5e58b3d](https://github.com/mathematic-inc/protovalidate-buffa/commit/5e58b3d51da60cee6a7f93d65028cf4428cc1e91))

## [0.5.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.4.0...protoc-gen-protovalidate-buffa-v0.5.0) (2026-06-28)

### ⚠ BREAKING CHANGES

* consolidate keyword, connectrpc, and buffa fixes ([#17](https://github.com/mathematic-inc/protovalidate-buffa/issues/17))

### Bug Fixes

* Consolidate keyword, connectrpc, and buffa fixes ([#17](https://github.com/mathematic-inc/protovalidate-buffa/issues/17)) ([61b2485](https://github.com/mathematic-inc/protovalidate-buffa/commit/61b2485d09a99d272e354b04111e1568479b531d))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-protos bumped from 0.4.0 to 0.5.0

## [0.4.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.3.0...protoc-gen-protovalidate-buffa-v0.4.0) (2026-05-25)

### ⚠ BREAKING CHANGES

* update buffa to 0.6 and connectrpc to 0.6.

### Build System

* Update dependencies to latest ([8a186b1](https://github.com/mathematic-inc/protovalidate-buffa/commit/8a186b11faaecd52f0edae2bb6148b4771fd19f2))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-protos bumped from 0.3.0 to 0.4.0

## [0.3.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.2.1...protoc-gen-protovalidate-buffa-v0.3.0) (2026-05-18)

### ⚠ BREAKING CHANGES

* compile-time expansion of CEL rules; drop runtime interpreter ([#10](https://github.com/mathematic-inc/protovalidate-buffa/issues/10))

### Features

* Compile-time expansion of CEL rules; drop runtime interpreter
  ([#10](https://github.com/mathematic-inc/protovalidate-buffa/issues/10))
  ([ba01ffe](https://github.com/mathematic-inc/protovalidate-buffa/commit/ba01ffe75b6da086253c8366d266fbbd12c55e30))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-protos bumped from 0.2.0 to 0.3.0

## [0.2.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.2.0...protoc-gen-protovalidate-buffa-v0.2.1) (2026-05-16)

### Features

* Complete protovalidate coverage ([bbe9772](https://github.com/mathematic-inc/protovalidate-buffa/commit/bbe977247acd9afdc6c23c6e8c3be4bcdb12e114))

## [0.2.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.1.2...protoc-gen-protovalidate-buffa-v0.2.0) (2026-05-09)

### ⚠ BREAKING CHANGES

* requires Rust 1.95+ and edition 2024; depends on buffa 0.5 (was 0.4) and
  connectrpc 0.4 (was 0.3).

### Bug Fixes

* Bump buffa to 0.5.2, update edition to 2024, all dependencies to latest
  ([#4](https://github.com/mathematic-inc/protovalidate-buffa/issues/4))
  ([743de86](https://github.com/mathematic-inc/protovalidate-buffa/commit/743de8677046d84deb2383bf453f1e62fbc195db))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-protos bumped from 0.1.2 to 0.2.0

## [0.1.2](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.1.1...protoc-gen-protovalidate-buffa-v0.1.2) (2026-04-28)

### Bug Fixes

* Publish protovalidate-buffa-protos v0.1.1 with buffa 0.4 ([a31aff0](https://github.com/mathematic-inc/protovalidate-buffa/commit/a31aff0a91d65acb4c61fb9631ec0874df65e68f))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-protos bumped from 0.1.1 to 0.1.2

## [0.1.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/protoc-gen-protovalidate-buffa-v0.1.0...protoc-gen-protovalidate-buffa-v0.1.1) (2026-04-28)

### Bug Fixes

* Match buffa's `*Oneof` enum naming ([59b307f](https://github.com/mathematic-inc/protovalidate-buffa/commit/59b307f88b68f10dae6ab7157cc7b28cbda2808d))

## 0.1.0 (2026-04-21)

### Features

* Initial commit ([07b7a65](https://github.com/mathematic-inc/protovalidate-buffa/commit/07b7a65222855cc1f1ce0a6d24a119586d7d7e27))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-protos bumped from 0.0.0 to 0.1.0
