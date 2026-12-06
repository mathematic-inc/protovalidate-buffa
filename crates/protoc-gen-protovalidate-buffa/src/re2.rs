//! Write an RE2 pattern for the Rust `regex` crate.
//!
//! RE2 reads `\d`, `\s`, `\w`, `\b` and their negations as ASCII, and `regex` reads them as
//! Unicode. A value that passes here can fail in another protovalidate implementation.
//! [`translate`] writes each of these as the ASCII form of RE2. It also writes the word
//! assertions that only `regex` knows (`\<`, `\>` and `\b{start}`) as RE2 reads them. It does not
//! change any other part of the pattern.

use std::{convert::Infallible, ops::Range};

use anyhow::Result;
use regex::Regex;
use regex_syntax::{
    ast::{
        AssertionKind, Ast, ClassPerl, ClassPerlKind, ClassSetItem, Span, Visitor, parse::Parser,
        visit,
    },
    hir::translate::Translator,
};

/// The pattern in the syntax of `regex`, with the RE2 meaning of its Perl classes and word
/// boundaries.
///
/// # Errors
///
/// Returns the error of `regex` when `pattern` does not parse or does not compile. An error
/// about the syntax names `pattern` as it is written.
pub(crate) fn translate(pattern: &str) -> Result<String> {
    let ast = Parser::new().parse(pattern)?;
    Translator::new().translate(pattern, &ast)?;
    let Ok(mut edits) = visit(&ast, Edits(Vec::new()));
    edits.sort_by_key(|(span, _)| span.start);
    let mut translated = pattern.to_owned();
    for (span, replacement) in edits.into_iter().rev() {
        translated.replace_range(span, replacement);
    }
    Regex::new(&translated)?;
    Ok(translated)
}

/// The places where `regex` and RE2 read a pattern in different ways.
struct Edits(Vec<(Range<usize>, &'static str)>);

impl Edits {
    fn push(&mut self, span: &Span, replacement: &'static str) {
        self.0
            .push((span.start.offset..span.end.offset, replacement));
    }

    fn push_class(&mut self, class: &ClassPerl) {
        // A nested class is valid at the top of a pattern and in a bracketed class.
        // `(?-u:\D)` is not valid: `regex` refuses a pattern that can match invalid UTF-8.
        // RE2 has no vertical tab in `\s`, but `(?-u:\s)` has one.
        let replacement = match (&class.kind, class.negated) {
            (ClassPerlKind::Digit, false) => "[0-9]",
            (ClassPerlKind::Digit, true) => "[^0-9]",
            (ClassPerlKind::Word, false) => "[0-9A-Za-z_]",
            (ClassPerlKind::Word, true) => "[^0-9A-Za-z_]",
            (ClassPerlKind::Space, false) => r"[\t\n\f\r\x20]",
            (ClassPerlKind::Space, true) => r"[^\t\n\f\r\x20]",
        };
        self.push(&class.span, replacement);
    }
}

impl Visitor for Edits {
    type Output = Vec<(Range<usize>, &'static str)>;
    type Err = Infallible;

    fn finish(self) -> Result<Self::Output, Self::Err> {
        Ok(self.0)
    }

    fn visit_pre(&mut self, ast: &Ast) -> Result<(), Self::Err> {
        match ast {
            Ast::ClassPerl(class) => self.push_class(class),
            Ast::Assertion(assertion) => {
                // RE2 has no `\<`, `\>` or `\b{...}`: it reads `\<` as `<`, and `\b{start}` as
                // `\b` followed by the text `{start}`.
                let replacement = match assertion.kind {
                    AssertionKind::WordBoundary => r"(?-u:\b)",
                    AssertionKind::NotWordBoundary => r"(?-u:\B)",
                    AssertionKind::WordBoundaryStartAngle => "<",
                    AssertionKind::WordBoundaryEndAngle => ">",
                    AssertionKind::WordBoundaryStart => r"(?-u:\b)\{start\}",
                    AssertionKind::WordBoundaryEnd => r"(?-u:\b)\{end\}",
                    AssertionKind::WordBoundaryStartHalf => r"(?-u:\b)\{start-half\}",
                    AssertionKind::WordBoundaryEndHalf => r"(?-u:\b)\{end-half\}",
                    _ => return Ok(()),
                };
                self.push(&assertion.span, replacement);
            }
            _ => {}
        }
        Ok(())
    }

    fn visit_class_set_item_pre(&mut self, item: &ClassSetItem) -> Result<(), Self::Err> {
        if let ClassSetItem::Perl(class) = item {
            self.push_class(class);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::translate;

    #[rstest]
    #[case::digit(r"^\d+$", "^[0-9]+$")]
    #[case::not_digit(r"\D", "[^0-9]")]
    #[case::word(r"^\w+$", "^[0-9A-Za-z_]+$")]
    #[case::not_word(r"\W", "[^0-9A-Za-z_]")]
    #[case::space(r"\s", r"[\t\n\f\r\x20]")]
    #[case::not_space(r"\S", r"[^\t\n\f\r\x20]")]
    #[case::word_boundary(r"\bfoo\b", r"(?-u:\b)foo(?-u:\b)")]
    #[case::not_word_boundary(r"\Bfoo", r"(?-u:\B)foo")]
    #[case::inside_class(r"^[\d_]+$", "^[[0-9]_]+$")]
    #[case::negated_class(r"[^\s.]", r"[^[\t\n\f\r\x20].]")]
    #[case::negated_perl_class_in_class(r"[\W]", "[[^0-9A-Za-z_]]")]
    #[case::after_repetition(r"a{2}\d*\s+", r"a{2}[0-9]*[\t\n\f\r\x20]+")]
    #[case::in_group_and_alternation(r"(\d|\w)", "([0-9]|[0-9A-Za-z_])")]
    #[case::after_multibyte_literal("é😀\\d\\s", r"é😀[0-9][\t\n\f\r\x20]")]
    #[case::word_start_angle(r"\<a\>", "<a>")]
    #[case::word_boundary_start(r"\b{start}a", r"(?-u:\b)\{start\}a")]
    #[case::word_boundary_end(r"\b{end}", r"(?-u:\b)\{end\}")]
    #[case::word_boundary_start_half(r"\b{start-half}", r"(?-u:\b)\{start-half\}")]
    #[case::word_boundary_end_half(r"\b{end-half}", r"(?-u:\b)\{end-half\}")]
    fn perl_classes_and_word_assertions_are_read_as_in_re2(
        #[case] pattern: &str,
        #[case] expected: &str,
    ) {
        assert_eq!(translate(pattern).unwrap(), expected);
    }

    #[rstest]
    #[case::escaped_backslash_before_letter(r"\\d")]
    #[case::unicode_property(r"\p{Greek}\pN")]
    #[case::ascii_class(r"[[:alpha:]]")]
    #[case::dot_and_anchors(r"^.\z")]
    #[case::comment_in_verbose_mode("(?x) a # \\d\n b")]
    fn rest_of_the_pattern_is_not_changed(#[case] pattern: &str) {
        assert_eq!(translate(pattern).unwrap(), pattern);
    }

    #[test]
    fn space_in_verbose_mode_is_not_ignored() {
        let translated = translate(r"(?x)^\s$").unwrap();
        assert!(regex::Regex::new(&translated).unwrap().is_match(" "));
    }

    #[rstest]
    #[case::unclosed_group("(", "unclosed group")]
    #[case::too_big("((a{100}){100}){100}", "exceeds size limit")]
    fn pattern_that_does_not_compile_is_an_error(#[case] pattern: &str, #[case] reason: &str) {
        let error = format!("{:#}", translate(pattern).unwrap_err());
        assert!(error.contains(reason), "{error}");
    }

    #[test]
    fn error_shows_the_pattern_as_written() {
        let error = format!("{:#}", translate(r"^\d+\p{Greeek}$").unwrap_err());
        assert!(error.contains(r"^\d+\p{Greeek}$"), "{error}");
        assert!(!error.contains("[0-9]"), "{error}");
    }
}
