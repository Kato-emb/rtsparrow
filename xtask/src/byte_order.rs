//! Integer fields are converted from and to network byte order in one place
//! per crate, `src/codec.rs`: the source of a library crate names no byte
//! order conversion anywhere else.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::source::is_identifier;

/// The functions of the standard library that convert an integer from or to
/// big-endian, or swap its octets.
const CONVERSIONS: [&str; 5] = [
    "from_be_bytes",
    "to_be_bytes",
    "from_be",
    "to_be",
    "swap_bytes",
];

/// A byte order conversion named outside `src/codec.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Violation {
    /// The line the name is on, counted from 1.
    line: usize,
    conversion: &'static str,
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { line, conversion } = self;
        write!(
            formatter,
            "{line}: `{conversion}` converts byte order outside src/codec.rs, which reads and writes the integer fields"
        )
    }
}

/// Returns each name of a byte order conversion in `source`, as a whole
/// identifier, in comments and string literals as well as in code.
///
/// A name is whole when neither the character before it nor the one after it
/// can continue an identifier, as `source::is_identifier` tells.
pub(crate) fn violations(source: &str) -> Vec<Violation> {
    let mut violations = Vec::new();
    for (line, text) in (1..).zip(source.lines()) {
        for word in text.split(|character: char| !is_identifier(character)) {
            if let Some(&conversion) = CONVERSIONS.iter().find(|&&conversion| conversion == word) {
                violations.push(Violation { line, conversion });
            }
        }
    }
    violations
}

/// Whether `file`, a path from the workspace root, is checked: a `.rs` file
/// under the `src/` of a crate in `crates/`, other than its `src/codec.rs`.
pub(crate) fn is_checked(file: &Path) -> bool {
    let mut components = file.components().map(|component| component.as_os_str());
    let in_source = components.next().is_some_and(|name| name == "crates")
        && components.next().is_some()
        && components.next().is_some_and(|name| name == "src");
    let in_source_directory: PathBuf = components.collect();
    in_source
        && in_source_directory != Path::new("codec.rs")
        && in_source_directory
            .extension()
            .is_some_and(|extension| extension == "rs")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_conversion_named_as_an_identifier_fails() {
        let source = "\
let sequence_number = u16::from_be_bytes(octets);
octets.copy_from_slice(&ssrc.to_be_bytes());
let value = u32::from_be(raw).to_be();
/// Reads with `from_be_bytes`.
let text = \"swap_bytes\";
// 「to_be」と書く：from_be_bytes";
        let expected = [
            (1, "from_be_bytes"),
            (2, "to_be_bytes"),
            (3, "from_be"),
            (3, "to_be"),
            (4, "from_be_bytes"),
            (5, "swap_bytes"),
            (6, "to_be"),
            (6, "from_be_bytes"),
        ]
        .map(|(line, conversion)| Violation { line, conversion });
        assert_eq!(violations(source), expected);
    }

    #[test]
    fn only_the_codec_rs_at_the_root_of_a_crate_source_is_left_out() {
        let checked = [
            "crates/rtsparrow-rtp/src/packet.rs",
            "crates/rtsparrow-rtp/src/lib.rs",
            "crates/rtsparrow-rtp/src/packet/codec.rs",
            "crates/rtsparrow-rtcp/src/codec/reader.rs",
        ];
        let left_out = [
            "crates/rtsparrow-rtp/src/codec.rs",
            "crates/rtsparrow-rtcp/src/codec.rs",
            "crates/rtsparrow-rtp/benches/decode.rs",
            "crates/rtsparrow-rtp/tests/decode.rs",
            "xtask/src/main.rs",
            "fuzz/fuzz_targets/decode.rs",
            "crates/rtsparrow-rtp/src/README.md",
        ];
        for file in checked {
            assert!(is_checked(Path::new(file)), "{file}");
        }
        for file in left_out {
            assert!(!is_checked(Path::new(file)), "{file}");
        }
    }

    #[test]
    fn an_identifier_that_only_contains_a_conversion_passes() {
        let source = "\
let items_to_be_read = 1;
let from_bezier = from_be_bytes_count;
// octets to be sent
let to_be\u{301} = 1;";
        assert_eq!(violations(source), vec![]);
    }
}
