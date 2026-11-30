//! A marker of unfinished work in a `//` comment names what tracks the work:
//! an issue number (`TODO(#123)`) or a URL (`FIXME(https://...)`).

use std::fmt;

const MARKERS: [&str; 2] = ["TODO", "FIXME"];

/// A marker that names no issue and no URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Violation {
    /// The line the marker is on, counted from 1.
    pub(crate) line: usize,
    pub(crate) marker: &'static str,
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { line, marker } = self;
        write!(
            formatter,
            "{line}: a {marker} names an issue number or a URL in parentheses, as `{marker}(#123)`"
        )
    }
}

/// Returns the markers in the `//` comments of `source` that name no issue
/// and no URL.
///
/// A comment starts at the first `//` of a line, so a `//` inside a string
/// literal starts one as well.
pub(crate) fn violations(source: &str) -> Vec<Violation> {
    let mut violations = Vec::new();
    for (line, text) in (1..).zip(source.lines()) {
        let Some((_, comment)) = text.split_once("//") else {
            continue;
        };
        for marker in MARKERS {
            for (start, _) in comment.match_indices(marker) {
                let Some((before, rest)) = comment.split_at_checked(start) else {
                    continue;
                };
                let after = rest.strip_prefix(marker).unwrap_or_default();
                let is_word = !before.chars().next_back().is_some_and(is_identifier)
                    && !after.chars().next().is_some_and(is_identifier);
                if is_word && !names_reference(after) {
                    violations.push(Violation { line, marker });
                }
            }
        }
    }
    violations
}

fn is_identifier(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// Whether `after_marker` starts with an issue number or a URL in parentheses.
fn names_reference(after_marker: &str) -> bool {
    let Some((reference, _)) = after_marker
        .strip_prefix('(')
        .and_then(|rest| rest.split_once(')'))
    else {
        return false;
    };
    let is_issue = reference.strip_prefix('#').is_some_and(|number| {
        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
    });
    let is_url = ["https://", "http://"].iter().any(|scheme| {
        reference
            .strip_prefix(scheme)
            .is_some_and(|rest| !rest.is_empty() && !rest.contains(char::is_whitespace))
    });
    is_issue || is_url
}

#[cfg(test)]
mod tests {
    use super::*;

    // Not the markers spelled out in the literals: the check reads this file
    // too, and a `//` inside a string literal starts a comment for it.
    const TODO_MARKER: &str = "TODO";
    const FIXME_MARKER: &str = "FIXME";

    #[test]
    fn a_marker_naming_an_issue_or_a_url_passes() {
        let source = "\
fn decode() {} // TODO(#3): handle padding
/// FIXME(https://github.com/Kato-emb/rtsparrow/issues/3)
// FIXME(http://example.com/issue)";
        assert_eq!(violations(source), vec![]);
    }

    #[test]
    fn a_marker_without_a_reference_fails() {
        let source = format!(
            "\
// {TODO_MARKER} handle padding
fn decode() {{}} // {FIXME_MARKER}: off by one
//! {TODO_MARKER}"
        );
        assert_eq!(
            violations(&source),
            vec![
                Violation {
                    line: 1,
                    marker: "TODO"
                },
                Violation {
                    line: 2,
                    marker: "FIXME"
                },
                Violation {
                    line: 3,
                    marker: "TODO"
                },
            ]
        );
    }

    #[test]
    fn a_marker_naming_a_person_or_a_malformed_reference_fails() {
        let source = format!(
            "\
// {TODO_MARKER}(name): handle padding
// {TODO_MARKER}(#): handle padding
// {TODO_MARKER}(#3a): handle padding
// {TODO_MARKER}(https://): handle padding
// {TODO_MARKER}(#3
// {TODO_MARKER} (#3)"
        );
        assert_eq!(
            violations(&source),
            (1..=6)
                .map(|line| Violation {
                    line,
                    marker: "TODO"
                })
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn every_marker_of_a_line_is_checked() {
        let source = format!("// {TODO_MARKER}(#3) and {FIXME_MARKER}");
        assert_eq!(
            violations(&source),
            vec![Violation {
                line: 1,
                marker: "FIXME"
            }]
        );
    }

    #[test]
    fn a_marker_outside_a_comment_or_within_a_word_passes() {
        let source = format!(
            "\
let {TODO_MARKER} = 1;
/* {TODO_MARKER} */
// {TODO_MARKER}S, NO{TODO_MARKER}, {TODO_MARKER}_LIST, todo!()"
        );
        assert_eq!(violations(&source), vec![]);
    }
}
