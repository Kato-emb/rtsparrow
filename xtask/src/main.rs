//! Repository checks, run the same way locally and in CI.
//!
//! ```text
//! cargo xtask check                # every check
//! cargo xtask check dependencies
//! cargo xtask check byte-order
//! cargo xtask check todo
//! cargo xtask check pr-body        # the description in PR_BODY
//! ```
//!
//! `check pr-body` is left out of `check`: it needs the description of a pull
//! request, which only exists in the context of one.
//!
//! Each violation is printed to standard error, and the process exits with a
//! non-zero status when there is any.

mod byte_order;
mod dependencies;
mod pr_body;
mod todo;

use std::env;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{self, ExitCode};

const USAGE: &str = "usage: cargo xtask check [dependencies | todo | byte-order | pr-body]";

/// The environment variable that holds the description of a pull request.
const PR_BODY: &str = "PR_BODY";

/// A check this tool runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Check {
    Dependencies,
    Todo,
    ByteOrder,
    PrBody,
}

/// Why a check could not run to the end.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Error {
    /// Running `cargo metadata` failed; what it or the system reported.
    Cargo(String),
    Metadata(dependencies::Error),
    /// Reading a file or a directory failed; what the system reported.
    Read(PathBuf, String),
    /// An environment variable is not set, or is not Unicode.
    Environment(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cargo(message) => write!(formatter, "cargo metadata failed: {message}"),
            Self::Metadata(error) => write!(formatter, "cargo metadata output: {error}"),
            Self::Read(path, error) => write!(formatter, "{}: {error}", path.display()),
            Self::Environment(name) => {
                write!(
                    formatter,
                    "environment variable {name} is not set or is not Unicode"
                )
            }
        }
    }
}

impl std::error::Error for Error {}

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let checks: &[Check] = match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["check"] => &[Check::Dependencies, Check::Todo, Check::ByteOrder],
        ["check", "dependencies"] => &[Check::Dependencies],
        ["check", "todo"] => &[Check::Todo],
        ["check", "byte-order"] => &[Check::ByteOrder],
        ["check", "pr-body"] => &[Check::PrBody],
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap_or(manifest_dir);
    let mut violations = Vec::new();
    for check in checks {
        let found = match check {
            Check::Dependencies => run_dependencies(workspace_root),
            Check::Todo => run_todo(workspace_root),
            Check::ByteOrder => run_byte_order(workspace_root),
            Check::PrBody => env::var(PR_BODY)
                .map_err(|_| Error::Environment(PR_BODY))
                .map(|description| {
                    pr_body::violations(&description)
                        .iter()
                        .map(ToString::to_string)
                        .collect()
                }),
        };
        match found {
            Ok(found) => violations.extend(found),
            Err(error) => {
                eprintln!("error: {error}");
                return ExitCode::FAILURE;
            }
        }
    }

    for violation in &violations {
        eprintln!("{violation}");
    }
    if violations.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_dependencies(workspace_root: &Path) -> Result<Vec<String>, Error> {
    // Not `cargo` from PATH: under `cargo xtask` the toolchain that runs this
    // tool is the one named by CARGO, which a rustup or mise shim may not pick.
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = process::Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(workspace_root)
        .output()
        .map_err(|error| Error::Cargo(error.to_string()))?;
    if !output.status.success() {
        return Err(Error::Cargo(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    let violations = dependencies::violations(&output.stdout, &dependencies::EXCEPTIONS)
        .map_err(Error::Metadata)?;
    Ok(violations.iter().map(ToString::to_string).collect())
}

fn run_todo(workspace_root: &Path) -> Result<Vec<String>, Error> {
    run_source_check(workspace_root, |_| true, todo::violations)
}

fn run_byte_order(workspace_root: &Path) -> Result<Vec<String>, Error> {
    run_source_check(
        workspace_root,
        byte_order::is_checked,
        byte_order::violations,
    )
}

/// Runs `violations` on each `.rs` file of the workspace whose path from the
/// workspace root `is_checked` keeps, and prefixes each violation with that
/// path.
fn run_source_check<Violation: fmt::Display>(
    workspace_root: &Path,
    is_checked: fn(&Path) -> bool,
    violations: fn(&str) -> Vec<Violation>,
) -> Result<Vec<String>, Error> {
    let mut files = Vec::new();
    collect_rust_files(workspace_root, &mut files)?;
    let mut found = Vec::new();
    for file in files {
        let relative = file.strip_prefix(workspace_root).unwrap_or(&file);
        if !is_checked(relative) {
            continue;
        }
        let source = std::fs::read_to_string(&file)
            .map_err(|error| Error::Read(file.clone(), error.to_string()))?;
        found.extend(
            violations(&source)
                .iter()
                .map(|violation| format!("{}:{violation}", relative.display())),
        );
    }
    Ok(found)
}

/// Collects the `.rs` files under `directory`, in path order, leaving out
/// `target/` and `.git/` and not following symbolic links.
fn collect_rust_files(directory: &Path, files: &mut Vec<PathBuf>) -> Result<(), Error> {
    let read_error =
        |error: std::io::Error| Error::Read(directory.to_path_buf(), error.to_string());
    let mut entries = std::fs::read_dir(directory)
        .map_err(read_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(read_error)?;
    entries.sort_by_key(std::fs::DirEntry::path);
    for entry in entries {
        let path = entry.path();
        let file_type = entry.file_type().map_err(read_error)?;
        if file_type.is_dir() {
            if entry.file_name() != "target" && entry.file_name() != ".git" {
                collect_rust_files(&path, files)?;
            }
        } else if file_type.is_file() && path.extension().is_some_and(|extension| extension == "rs")
        {
            files.push(path);
        }
    }
    Ok(())
}
