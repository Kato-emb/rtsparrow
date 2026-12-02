//! A marker of unfinished work in a `//` comment names what tracks the work:
//! an issue number (`TODO(#123)`) or a URL
//! (`FIXME(https://github.com/Kato-emb/rtsparrow/issues/123)`).

use std::fmt;

use crate::source::is_identifier;

const MARKERS: [&str; 2] = ["TODO", "FIXME"];

/// A marker that names no issue and no URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Violation {
    /// The line the marker is on, counted from 1.
    line: usize,
    marker: &'static str,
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
/// literal starts one as well. The reference in parentheses after a marker is
/// not searched for markers.
pub(crate) fn violations(source: &str) -> Vec<Violation> {
    let mut violations = Vec::new();
    for (line, text) in (1..).zip(source.lines()) {
        let Some((_, mut rest)) = text.split_once("//") else {
            continue;
        };
        let mut preceding = None;
        while let Some((start, marker)) = MARKERS
            .iter()
            .filter_map(|&marker| rest.find(marker).map(|start| (start, marker)))
            .min()
        {
            let Some((before, from_marker)) = rest.split_at_checked(start) else {
                break;
            };
            let after = from_marker.strip_prefix(marker).unwrap_or_default();
            let is_word = !before
                .chars()
                .next_back()
                .or(preceding)
                .is_some_and(is_identifier)
                && !after.chars().next().is_some_and(is_identifier);
            match strip_reference(after) {
                Some(remaining) if is_word => {
                    rest = remaining;
                    preceding = Some(')');
                }
                Some(_) | None => {
                    if is_word {
                        violations.push(Violation { line, marker });
                    }
                    rest = after;
                    preceding = marker.chars().next_back();
                }
            }
        }
    }
    violations
}

/// Returns what follows the issue number or the URL in parentheses that
/// `after_marker` starts with, or `None` when it starts with neither.
fn strip_reference(after_marker: &str) -> Option<&str> {
    let (reference, remaining) = after_marker.strip_prefix('(')?.split_once(')')?;
    let is_issue = reference.strip_prefix('#').is_some_and(|number| {
        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
    });
    (is_issue || is_url(reference)).then_some(remaining)
}

/// Whether `reference` is an `http` or `https` URL with a host: labels of
/// letters, digits and hyphens separated by dots, and an optional port.
fn is_url(reference: &str) -> bool {
    let Some(rest) = reference
        .strip_prefix("https://")
        .or_else(|| reference.strip_prefix("http://"))
    else {
        return false;
    };
    if rest.contains(char::is_whitespace) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = authority.split_once(':').unwrap_or((authority, "1"));
    let is_host = host.split('.').all(|label| {
        !label.is_empty()
            && label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
    });
    let is_port = !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit());
    is_host && is_port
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
// FIXME(http://example.com/issue)
// TODO(https://example.test:8080/a-b?c=d#e)
// TODO(http://localhost)";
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
    fn a_marker_next_to_a_symbol_outside_ascii_fails() {
        let source = format!(
            "\
// {TODO_MARKER}：later
// 「{FIXME_MARKER}」"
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
// {TODO_MARKER}(https:///): handle padding
// {TODO_MARKER}(https://.example.test/): handle padding
// {TODO_MARKER}(https://example.test:/): handle padding
// {TODO_MARKER}(https://exa_mple.test/): handle padding
// {TODO_MARKER}(ftp://example.test/): handle padding
// {TODO_MARKER}(#3
// {TODO_MARKER} (#3)"
        );
        assert_eq!(
            violations(&source),
            (1..=11)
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
    fn a_marker_within_the_reference_of_another_is_part_of_the_reference() {
        let source = format!(
            "\
// TODO(https://example.test/TODO)
// FIXME(https://example.test/TODO) {FIXME_MARKER}"
        );
        assert_eq!(
            violations(&source),
            vec![Violation {
                line: 2,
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
