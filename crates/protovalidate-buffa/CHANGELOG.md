# Changelog

## [0.9.3](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.9.2...v0.9.3) (2026-12-23)


### Bug Fixes

* **codegen:** Index large map views, bound path keys and reuse patterns ([#163](https://github.com/mathematic-inc/protovalidate-buffa/issues/163)) ([fb6e41f](https://github.com/mathematic-inc/protovalidate-buffa/commit/fb6e41fab8015fe42613199349f47a29a5d98ba9))

## [0.9.2](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.9.1...v0.9.2) (2026-12-23)


### Bug Fixes

* **codegen:** Bound the violations of a message ([#159](https://github.com/mathematic-inc/protovalidate-buffa/issues/159)) ([e634709](https://github.com/mathematic-inc/protovalidate-buffa/commit/e634709cbddcea79f2a269e37d8ed050296a61f9))

## [0.9.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.9.0...v0.9.1) (2026-12-14)


### Performance Improvements

* **cel:** Look up time zone names with tzdb::normalize_name ([#151](https://github.com/mathematic-inc/protovalidate-buffa/issues/151)) ([039e984](https://github.com/mathematic-inc/protovalidate-buffa/commit/039e984f6a6d81c27d24536be08d1716576a9dd8))

## [0.9.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.8.0...v0.9.0) (2026-12-07)


### ⚠ BREAKING CHANGES

* **codegen:** a `pattern` that does not compile now fails generation instead of panicking at run time. A value with non-ASCII digits, spaces or word characters can now fail a pattern that read them as Unicode before. The generated code needs `regex` 1.10 or later.

### Bug Fixes

* **codegen:** Compile patterns in the generator and read Perl classes as ASCII ([#143](https://github.com/mathematic-inc/protovalidate-buffa/issues/143)) ([4aff7e7](https://github.com/mathematic-inc/protovalidate-buffa/commit/4aff7e72e85abda6535a3cd4be8012db512fdef6))

## [0.8.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.7.4...v0.8.0) (2026-11-17)


### ⚠ BREAKING CHANGES

- Replace Chrono with `time` and optional `tzdb`. Remove the `chrono` and `chrono_tz` re-exports; CEL helpers now use runtime-owned `Duration` and `Timestamp` types. Upgrade the generator and regenerate validators. Reject leap-second strings as CEL runtime errors; leap-second nanos fall back to the Unix epoch. ([#122](https://github.com/mathematic-inc/protovalidate-buffa/pull/122))

### Features

* **cel:** Replace Chrono with time ([#122](https://github.com/mathematic-inc/protovalidate-buffa/issues/122)) ([002d6b9](https://github.com/mathematic-inc/protovalidate-buffa/commit/002d6b9c29e7d002e67eb29134997892d5062bae))

## [0.7.4](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.7.3...v0.7.4) (2026-11-09)


### Bug Fixes

* **cel:** Read map fields and oneof values in message rules ([#119](https://github.com/mathematic-inc/protovalidate-buffa/issues/119)) ([7934cac](https://github.com/mathematic-inc/protovalidate-buffa/commit/7934cac20f0e6fafc17e9c306b8876640adc3a35))

## [0.7.3](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.7.2...v0.7.3) (2026-11-07)


### Bug Fixes

* **deps:** Update dependencies across the stack ([#117](https://github.com/mathematic-inc/protovalidate-buffa/issues/117)) ([5079853](https://github.com/mathematic-inc/protovalidate-buffa/commit/507985310c1cd4f6db88b8b8cf549406c20b1030))


### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-macros bumped from 0.4.1 to 0.4.2
    * protovalidate-buffa-protos bumped from 0.7.1 to 0.7.2

## [0.7.2](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.7.1...v0.7.2) (2026-09-07)


### Features

* Align validation errors and enum rules with Protovalidate ([#50](https://github.com/mathematic-inc/protovalidate-buffa/issues/50)) ([85e1b71](https://github.com/mathematic-inc/protovalidate-buffa/commit/85e1b71996d2f7029750f9bfd6cce9d2b98c4742))


### Performance Improvements

* **macros:** Validate Connect request views directly ([#51](https://github.com/mathematic-inc/protovalidate-buffa/issues/51)) ([edde752](https://github.com/mathematic-inc/protovalidate-buffa/commit/edde75221096077c7bd6ed2bea30dc8d1d3aae69))


### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-macros bumped from 0.4.0 to 0.4.1
    * protovalidate-buffa-protos bumped from 0.7.0 to 0.7.1

## [0.7.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.7.0...v0.7.1) (2026-09-04)


### Bug Fixes

* **cel:** Preserve timestamp and duration values across bindings ([#45](https://github.com/mathematic-inc/protovalidate-buffa/issues/45)) ([94037da](https://github.com/mathematic-inc/protovalidate-buffa/commit/94037dafc3016f0c21eb13f68240d57011991614))

## [0.7.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.6.0...v0.7.0) (2026-08-27)

### ⚠ BREAKING CHANGES

* update buffa to 0.9.1 and connectrpc to 0.9.0 ([#29](https://github.com/mathematic-inc/protovalidate-buffa/issues/29))

### Features

* Validate buffa view types ([#34](https://github.com/mathematic-inc/protovalidate-buffa/issues/34)) ([bccef64](https://github.com/mathematic-inc/protovalidate-buffa/commit/bccef64f99e22586a4f9a89b6eb87b5ce914784f))

### Build System

* Update buffa to 0.9.1 and connectrpc to 0.9.0 ([#29](https://github.com/mathematic-inc/protovalidate-buffa/issues/29)) ([f973190](https://github.com/mathematic-inc/protovalidate-buffa/commit/f97319002367b9fe42c77422434b796f664c2123))

## [0.6.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.5.1...v0.6.0) (2026-07-25)

### ⚠ BREAKING CHANGES

* update dependencies to latest ([#23](https://github.com/mathematic-inc/protovalidate-buffa/issues/23))

### Build System

* Update dependencies to latest ([#23](https://github.com/mathematic-inc/protovalidate-buffa/issues/23)) ([7728378](https://github.com/mathematic-inc/protovalidate-buffa/commit/772837810c129a3acb9166973c40e7696866cdc9))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-macros bumped from 0.3.1 to 0.4.0

## [0.5.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.5.0...v0.5.1) (2026-06-28)

### Bug Fixes

* Validate Connect ServiceRequest handlers ([05dd4ad](https://github.com/mathematic-inc/protovalidate-buffa/commit/05dd4ad13ba62fb2ef93afe335f1865b7a8d1751))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-macros bumped from 0.3.0 to 0.3.1

## [0.5.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.4.0...v0.5.0) (2026-06-28)

### ⚠ BREAKING CHANGES

* consolidate keyword, connectrpc, and buffa fixes ([#17](https://github.com/mathematic-inc/protovalidate-buffa/issues/17))

### Bug Fixes

* Consolidate keyword, connectrpc, and buffa fixes ([#17](https://github.com/mathematic-inc/protovalidate-buffa/issues/17)) ([61b2485](https://github.com/mathematic-inc/protovalidate-buffa/commit/61b2485d09a99d272e354b04111e1568479b531d))

## [0.4.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.3.0...v0.4.0) (2026-05-25)

### ⚠ BREAKING CHANGES

* update buffa to 0.6 and connectrpc to 0.6.

### Build System

* Update dependencies to latest ([8a186b1](https://github.com/mathematic-inc/protovalidate-buffa/commit/8a186b11faaecd52f0edae2bb6148b4771fd19f2))

## [0.3.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.2.2...v0.3.0) (2026-05-18)

### ⚠ BREAKING CHANGES

* compile-time expansion of CEL rules; drop runtime interpreter ([#10](https://github.com/mathematic-inc/protovalidate-buffa/issues/10))

### Features

* Compile-time expansion of CEL rules; drop runtime interpreter
  ([#10](https://github.com/mathematic-inc/protovalidate-buffa/issues/10))
  ([ba01ffe](https://github.com/mathematic-inc/protovalidate-buffa/commit/ba01ffe75b6da086253c8366d266fbbd12c55e30))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-macros bumped from 0.2.0 to 0.3.0

## [0.2.2](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.2.1...v0.2.2) (2026-05-16)

### Features

* Complete protovalidate coverage ([bbe9772](https://github.com/mathematic-inc/protovalidate-buffa/commit/bbe977247acd9afdc6c23c6e8c3be4bcdb12e114))

## [0.2.1](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.2.0...v0.2.1) (2026-05-14)

### Bug Fixes

* Impl AsCelValue for FieldMask, Timestamp, Duration WKTs ([#6](https://github.com/mathematic-inc/protovalidate-buffa/issues/6)) ([c454d46](https://github.com/mathematic-inc/protovalidate-buffa/commit/c454d4679098417a05398ea432fad686ca07318f))

## [0.2.0](https://github.com/mathematic-inc/protovalidate-buffa/compare/v0.1.0...v0.2.0) (2026-05-09)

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
    * protovalidate-buffa-macros bumped from 0.1.0 to 0.2.0

## 0.1.0 (2026-04-21)

### Features

* Initial commit ([07b7a65](https://github.com/mathematic-inc/protovalidate-buffa/commit/07b7a65222855cc1f1ce0a6d24a119586d7d7e27))

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * protovalidate-buffa-macros bumped from 0.0.0 to 0.1.0
