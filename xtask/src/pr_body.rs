//! The description of a pull request has a `## Summary` and a
//! `## Verification` section, each with something in it besides comments.

use std::fmt;

const REQUIRED_HEADINGS: [&str; 2] = ["## Summary", "## Verification"];

/// A required section that is missing or empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Violation {
    Missing(&'static str),
    /// Nothing but whitespace and HTML comments follows the heading.
    Empty(&'static str),
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(heading) => write!(
                formatter,
                "the pull request description has no `{heading}` section"
            ),
            Self::Empty(heading) => write!(
                formatter,
                "the `{heading}` section of the pull request description is empty"
            ),
        }
    }
}

/// Returns the required sections that `description` lacks or leaves empty.
///
/// The description is read line by line, as Markdown renders it:
///
/// - A fenced code block opens at a line that starts with three or more
///   `` ` `` or `~`, and closes at a line of the same character, at least as
///   many, and nothing else. Its lines are content, never headings or comments.
/// - An HTML comment runs from `<!--` to `-->`, across lines, and to the end
///   of the description when it is not closed. It is neither content nor a
///   heading.
/// - A heading is a line that starts outside both with `# ` or `## `; a
///   required one is the whole line `## Summary` or `## Verification`, with
///   any whitespace around it. Its section runs to the next heading, so a `###`
///   subsection belongs to it.
///
/// When a heading appears more than once, one section with content is enough.
pub(crate) fn violations(description: &str) -> Vec<Violation> {
    let mut sections: Vec<(String, String)> = Vec::new();
    let mut fence: Option<Fence> = None;
    let mut in_comment = false;
    for line in description.lines() {
        let content = if let Some(open) = fence {
            if open.is_closed_by(line) {
                fence = None;
            }
            line.to_owned()
        } else if !in_comment && Fence::opened_by(line).is_some() {
            fence = Fence::opened_by(line);
            line.to_owned()
        } else {
            let starts_in_comment = in_comment;
            let visible = strip_comments(line, &mut in_comment);
            let trimmed = line.trim();
            if !starts_in_comment && (trimmed.starts_with("# ") || trimmed.starts_with("## ")) {
                sections.push((trimmed.to_owned(), String::new()));
                continue;
            }
            visible
        };
        if let Some((_, section)) = sections.last_mut() {
            section.push_str(&content);
            section.push('\n');
        }
    }

    REQUIRED_HEADINGS
        .into_iter()
        .filter_map(|heading| {
            let mut contents = sections
                .iter()
                .filter(|(found, _)| found == heading)
                .map(|(_, content)| content)
                .peekable();
            if contents.peek().is_none() {
                Some(Violation::Missing(heading))
            } else if contents.all(|content| content.trim().is_empty()) {
                Some(Violation::Empty(heading))
            } else {
                None
            }
        })
        .collect()
}

/// The fence of an open fenced code block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Fence {
    character: char,
    length: usize,
}

impl Fence {
    /// The fence that `line` opens a block with, if it opens one.
    fn opened_by(line: &str) -> Option<Self> {
        let trimmed = line.trim_start();
        let character = trimmed
            .chars()
            .next()
            .filter(|&first| first == '`' || first == '~')?;
        let length = trimmed
            .chars()
            .take_while(|&next| next == character)
            .count();
        let info = trimmed.trim_start_matches(character);
        let is_inline_code = character == '`' && info.contains('`');
        (length >= 3 && !is_inline_code).then_some(Self { character, length })
    }

    fn is_closed_by(self, line: &str) -> bool {
        let trimmed = line.trim();
        let length = trimmed
            .chars()
            .take_while(|&next| next == self.character)
            .count();
        length >= self.length && trimmed.trim_start_matches(self.character).is_empty()
    }
}

/// Returns `line` without its HTML comments, given whether it starts inside
/// one, and records whether it ends inside one.
fn strip_comments(line: &str, in_comment: &mut bool) -> String {
    let mut visible = String::new();
    let mut rest = line;
    loop {
        if *in_comment {
            let Some((_, after)) = rest.split_once("-->") else {
                return visible;
            };
            *in_comment = false;
            rest = after;
        } else {
            let Some((before, after)) = rest.split_once("<!--") else {
                visible.push_str(rest);
                return visible;
            };
            visible.push_str(before);
            *in_comment = true;
            rest = after;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEMPLATE: &str = include_str!("../../.github/pull_request_template.md");

    #[test]
    fn a_description_with_both_sections_filled_passes() {
        let description = "\
## Summary

Adds the sender report.

## Verification

`cargo test` passes.
";
        assert_eq!(violations(description), vec![]);
    }

    #[test]
    fn a_description_without_a_verification_section_fails() {
        let description = "\
## Summary

Adds the sender report.
";
        assert_eq!(
            violations(description),
            vec![Violation::Missing("## Verification")]
        );
    }

    #[test]
    fn the_template_left_as_it_is_fails_on_both_sections() {
        assert_eq!(
            violations(TEMPLATE),
            vec![
                Violation::Empty("## Summary"),
                Violation::Empty("## Verification"),
            ]
        );
    }

    #[test]
    fn a_section_of_comments_and_whitespace_alone_is_empty() {
        let description = "\
## Summary

<!-- What the change does. -->
  <!-- A second
       comment. -->

## Verification
<!-- not closed
";
        assert_eq!(
            violations(description),
            vec![
                Violation::Empty("## Summary"),
                Violation::Empty("## Verification"),
            ]
        );
    }

    #[test]
    fn a_subsection_or_a_comment_beside_text_is_content() {
        let description = "\
## Summary
### Details
## Verification
<!-- ran: --> `cargo test`
";
        assert_eq!(violations(description), vec![]);
    }

    #[test]
    fn a_heading_inside_a_fenced_block_is_not_a_heading() {
        let description = "\
## Summary

```markdown
## Verification
```
";
        assert_eq!(
            violations(description),
            vec![Violation::Missing("## Verification")]
        );
    }

    #[test]
    fn a_heading_inside_a_comment_is_not_a_heading() {
        let description = "\
## Summary
Adds the sender report.
<!--
## Verification
Ran it.
-->
";
        assert_eq!(
            violations(description),
            vec![Violation::Missing("## Verification")]
        );
    }

    #[test]
    fn a_line_that_starts_inside_a_comment_is_not_a_heading() {
        let description = "\
## Summary
Adds the sender report.
<!-- a comment
--> ## Verification
Ran cargo test.
";
        assert_eq!(
            violations(description),
            vec![Violation::Missing("## Verification")]
        );
    }

    #[test]
    fn a_heading_followed_by_a_comment_is_not_the_whole_line_heading() {
        let description = "\
## Summary
Adds the sender report.
## Verification <!-- the commands run -->
Ran cargo test.
";
        assert_eq!(
            violations(description),
            vec![Violation::Missing("## Verification")]
        );
    }

    #[test]
    fn a_comment_marker_inside_a_fenced_block_opens_no_comment() {
        let description = "\
## Summary
```html
<!--
```
## Verification
Ran it.
";
        assert_eq!(violations(description), vec![]);
    }

    #[test]
    fn a_tilde_fence_hides_a_heading_as_a_backtick_fence_does() {
        let description = "\
## Summary
~~~
## Verification
~~~
";
        assert_eq!(
            violations(description),
            vec![Violation::Missing("## Verification")]
        );
    }

    #[test]
    fn a_fence_closes_only_at_a_run_of_its_character_at_least_as_long() {
        let description = "\
## Summary
````
```
~~~~
```` rust
## Verification
````
";
        assert_eq!(
            violations(description),
            vec![Violation::Missing("## Verification")]
        );
    }

    #[test]
    fn inline_code_of_backticks_opens_no_fence() {
        let description = "\
## Summary
```code``` in prose
## Verification
Ran it.
";
        assert_eq!(violations(description), vec![]);
    }

    #[test]
    fn a_heading_differing_in_case_or_level_is_another_heading() {
        let description = "\
## summary
Adds the sender report.
### Verification
`cargo test` passes.
";
        assert_eq!(
            violations(description),
            vec![
                Violation::Missing("## Summary"),
                Violation::Missing("## Verification"),
            ]
        );
    }

    #[test]
    fn whitespace_around_a_heading_and_carriage_returns_are_ignored() {
        let description = "  ## Summary  \r\nAdds it.\r\n\t## Verification\r\nRan it.\r\n";
        assert_eq!(violations(description), vec![]);
    }

    #[test]
    fn one_filled_section_of_a_repeated_heading_is_enough() {
        let description = "\
## Summary
## Summary
Adds the sender report.
## Verification
Ran it.
";
        assert_eq!(violations(description), vec![]);
    }
}
