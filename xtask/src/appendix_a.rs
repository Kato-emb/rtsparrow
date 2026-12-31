//! The command that runs the C code of RFC 3550, Appendix A.

use std::{env, fs, path::Path, process};

use crate::{Result, at, check};

const HARNESS: &str = include_str!("appendix_a/harness.c");

/// A piece of C code in the text of RFC 3550.
struct Fragment {
    file: &'static str,
    /// The numbers of the first line and the last one, from 1.
    lines: (usize, usize),
    /// What these two lines contain, so that another edition of the text is noticed.
    first: &'static str,
    last: &'static str,
    /// The comment that stands for what an implementation does about a mistake, how
    /// often it is there, and the statement that takes its place.
    hook: Option<(&'static str, usize, &'static str)>,
}

const FRAGMENTS: [Fragment; 14] = [
    Fragment {
        file: "definitions.h",
        lines: (4175, 4341),
        first: "u_int8;",
        last: "} source;",
        hook: None,
    },
    Fragment {
        file: "a1.h",
        lines: (4447, 4521),
        first: "void init_seq(",
        last: "}",
        hook: None,
    },
    Fragment {
        file: "a2.h",
        lines: (4583, 4601),
        first: "RTCP_VALID_MASK",
        last: "}",
        hook: Some(("/* something wrong with packet format */", 2, "return 0;")),
    },
    Fragment {
        file: "a3-expected.h",
        lines: (4619, 4620),
        first: "extended_max =",
        last: "s->base_seq + 1;",
        hook: None,
    },
    Fragment {
        file: "a3-lost.h",
        lines: (4625, 4625),
        first: "lost =",
        last: "- s->received;",
        hook: None,
    },
    Fragment {
        file: "a3-fraction.h",
        lines: (4637, 4643),
        first: "expected_interval =",
        last: "/ expected_interval;",
        hook: None,
    },
    Fragment {
        file: "a4.h",
        lines: (4661, 4695),
        first: "rtp_write_sdes(",
        last: "}",
        hook: None,
    },
    Fragment {
        file: "a5.h",
        lines: (4719, 4747),
        first: "rtp_read_sdes(",
        last: "}",
        hook: Some(("/* invalid packet format */", 1, "invalid_packet_format();")),
    },
    Fragment {
        file: "a7.h",
        lines: (4941, 5031),
        first: "double rtcp_interval(",
        last: "}",
        hook: None,
    },
    Fragment {
        file: "a7-expire.h",
        lines: (5033, 5122),
        first: "void OnExpire(",
        last: "}",
        hook: None,
    },
    Fragment {
        file: "a7-receive.h",
        lines: (5124, 5193),
        first: "void OnReceive(",
        last: "}",
        hook: None,
    },
    Fragment {
        file: "a8-difference.h",
        lines: (5229, 5232),
        first: "int transit =",
        last: "d = -d;",
        hook: None,
    },
    Fragment {
        file: "a8-jitter.h",
        lines: (5244, 5244),
        first: "s->jitter += d -",
        last: ">> 4);",
        hook: None,
    },
    Fragment {
        file: "a8-report.h",
        lines: (5248, 5248),
        first: "rr->jitter =",
        last: "s->jitter >> 4;",
        hook: None,
    },
];

/// Compiles the code of Appendix A, and writes its results to the fixtures.
pub(crate) fn run(rfc: &Path, fixtures: &Path) -> Result<()> {
    let text = at(rfc, fs::read_to_string(rfc))?;
    // Outside the repository: these files have the text of the RFC.
    let directory = env::temp_dir().join(format!("xtask-appendix-a-{}", process::id()));
    at(&directory, fs::create_dir(&directory))?;
    let result = compile_and_run(&text, &directory, fixtures);
    at(&directory, fs::remove_dir_all(&directory))?;
    result
}

fn compile_and_run(text: &str, directory: &Path, fixtures: &Path) -> Result<()> {
    for fragment in &FRAGMENTS {
        let file = directory.join(fragment.file);
        at(&file, fs::write(&file, extract(text, fragment)?))?;
    }
    let source = directory.join("harness.c");
    at(&source, fs::write(&source, HARNESS))?;

    let harness = directory.join("harness");
    let gcc = Path::new("gcc");
    let status = process::Command::new(gcc)
        // The code reads the same octets through pointers of several types.
        .args(["-std=gnu11", "-O0", "-fno-strict-aliasing", "-o"])
        .args([&harness, &source])
        .status();
    check(gcc, at(gcc, status)?)?;
    let status = process::Command::new(&harness).arg(fixtures).status();
    check(&harness, at(&harness, status)?)
}

fn extract(text: &str, fragment: &Fragment) -> Result<String> {
    let (first, last) = fragment.lines;
    let lines: Vec<&str> = text
        .lines()
        .take(last)
        .skip(first.saturating_sub(1))
        .collect();
    let found = |line: Option<&&str>, expected| line.is_some_and(|line| line.contains(expected));
    if !found(lines.first(), fragment.first) || !found(lines.last(), fragment.last) {
        return Err(format!("lines {first} to {last} are not those of {}", fragment.file).into());
    }
    let code: Vec<&str> = lines
        .into_iter()
        // The code is indented, and the header and the footer of a page are not.
        .filter(|line| line.starts_with(' '))
        .collect();
    let code = code.join("\n");
    let Some((comment, count, statement)) = fragment.hook else {
        return Ok(code);
    };
    if code.matches(comment).count() != count {
        return Err(format!("{} does not have {count} times: {comment}", fragment.file).into());
    }
    Ok(code.replace(comment, statement))
}
