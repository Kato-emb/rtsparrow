//! The description of a pull request has a `## Summary` and a
//! `## Verification` section, each with something in it besides comments.

use std::fmt;

const REQUIRED_HEADINGS: [&str; 2] = ["## Summary", "## Verification"];

/// A required section that is missing or empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
/// A heading is a line that reads `## Summary` or `## Verification`, case
/// included, with any whitespace around it, outside a block fenced by
/// ```` ``` ````. A section runs to the next line, outside a fenced block,
/// that starts with `# ` or `## `. When a heading appears more than once, one
/// section with content is enough.
pub(crate) fn violations(description: &str) -> Vec<Violation> {
    let mut sections: Vec<(&str, String)> = Vec::new();
    let mut in_fence = false;
    for line in description.lines() {
        let trimmed = line.trim();
        let is_fence = trimmed.starts_with("```");
        if !in_fence && (trimmed.starts_with("# ") || trimmed.starts_with("## ")) {
            sections.push((trimmed, String::new()));
        } else if let Some((_, content)) = sections.last_mut() {
            content.push_str(line);
            content.push('\n');
        }
        in_fence ^= is_fence;
    }

    REQUIRED_HEADINGS
        .into_iter()
        .filter_map(|heading| {
            let mut contents = sections
                .iter()
                .filter(|&&(found, _)| found == heading)
                .map(|(_, content)| content)
                .peekable();
            if contents.peek().is_none() {
                Some(Violation::Missing(heading))
            } else if contents.all(|content| is_blank(content)) {
                Some(Violation::Empty(heading))
            } else {
                None
            }
        })
        .collect()
}

/// Whether `content` holds nothing but whitespace and HTML comments. A comment
/// that is not closed runs to the end, as it does when the description is
/// rendered.
fn is_blank(content: &str) -> bool {
    let mut rest = content;
    loop {
        let Some((before, comment)) = rest.split_once("<!--") else {
            return rest.trim().is_empty();
        };
        if !before.trim().is_empty() {
            return false;
        }
        let Some((_, after)) = comment.split_once("-->") else {
            return true;
        };
        rest = after;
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
