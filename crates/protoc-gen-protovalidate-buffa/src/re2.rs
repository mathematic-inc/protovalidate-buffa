//! Compile an RE2 pattern with the Rust `regex` crate.
//!
//! RE2 reads `\d`, `\s`, `\w`, `\b` and their negations as ASCII, and `regex` reads them as
//! Unicode. A value would pass here and fail in every other protovalidate implementation. So
//! [`compile`] writes each of them as the ASCII set of RE2. It writes no other part of the
//! pattern again.

use std::{convert::Infallible, ops::Range};

use anyhow::Result;
use regex::Regex;
use regex_syntax::ast::{
    AssertionKind, Ast, ClassPerl, ClassPerlKind, ClassSetItem, Span, Visitor, parse::Parser, visit,
};

/// The pattern in the syntax of `regex`, with the same meaning as `pattern` in RE2.
///
/// # Errors
///
/// Returns the error of `regex` when `pattern` does not parse or does not compile.
pub(crate) fn compile(pattern: &str) -> Result<String> {
    let ast = Parser::new().parse(pattern)?;
    let Ok(mut edits) = visit(&ast, Edits(Vec::new()));
    edits.sort_by_key(|(span, _)| span.start);
    let mut compiled = pattern.to_owned();
    for (span, replacement) in edits.into_iter().rev() {
        compiled.replace_range(span, replacement);
    }
    Regex::new(&compiled)?;
    Ok(compiled)
}

/// The places where `regex` and RE2 read a pattern in different ways.
struct Edits(Vec<(Range<usize>, &'static str)>);

impl Edits {
    fn push(&mut self, span: &Span, replacement: &'static str) {
        self.0
            .push((span.start.offset..span.end.offset, replacement));
    }

    fn push_class(&mut self, class: &ClassPerl) {
        // A nested class is the one form that is valid at the top of a pattern and in a bracketed
        // class. `(?-u:\D)` is no choice: `regex` refuses a pattern that can match invalid UTF-8.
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
            Ast::Assertion(assertion) => match assertion.kind {
                AssertionKind::WordBoundary => self.push(&assertion.span, r"(?-u:\b)"),
                AssertionKind::NotWordBoundary => self.push(&assertion.span, r"(?-u:\B)"),
                _ => {}
            },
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

    use super::compile;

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
    fn perl_classes_and_word_boundaries_become_ascii(
        #[case] pattern: &str,
        #[case] expected: &str,
    ) {
        assert_eq!(compile(pattern).unwrap(), expected);
    }

    #[rstest]
    #[case::escaped_backslash_before_letter(r"\\d")]
    #[case::literal_d_in_class(r"[d]")]
    #[case::unicode_property(r"\p{Greek}\pN")]
    #[case::ascii_class(r"[[:alpha:]]")]
    #[case::case_folding(r"(?i)^k$")]
    #[case::hex_escape(r"\x{1F600}\x41")]
    #[case::dot_and_anchors(r"^.\z")]
    #[case::comment_in_verbose_mode("(?x) a # \\d\n b")]
    fn rest_of_the_pattern_is_not_written_again(#[case] pattern: &str) {
        assert_eq!(compile(pattern).unwrap(), pattern);
    }

    #[test]
    fn space_in_verbose_mode_is_not_ignored() {
        let compiled = compile(r"(?x)^\s$").unwrap();
        assert!(regex::Regex::new(&compiled).unwrap().is_match(" "));
    }

    #[rstest]
    #[case::unclosed_group("(", "unclosed group")]
    #[case::missing_repetition_operand("*a", "repetition operator missing expression")]
    #[case::unclosed_class("[a-", "unclosed character class")]
    #[case::reversed_repetition("a{2,1}", "invalid repetition count range")]
    #[case::too_big("((a{100}){100}){100}", "exceeds size limit")]
    fn pattern_that_does_not_compile_is_an_error(#[case] pattern: &str, #[case] reason: &str) {
        let error = format!("{:#}", compile(pattern).unwrap_err());
        assert!(error.contains(reason), "{error}");
    }
}
