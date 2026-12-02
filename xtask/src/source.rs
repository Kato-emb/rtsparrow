//! The Rust source files of the workspace, which the checks that read source
//! text run over.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::Error;

/// The file that Cargo writes into each build directory it creates, which
/// marks the directory as one to skip.
const BUILD_DIRECTORY_TAG: &str = "CACHEDIR.TAG";

/// Runs `violations` on each `.rs` file of the workspace whose path from the
/// workspace root `is_checked` keeps, and prefixes each violation with that
/// path.
pub(crate) fn run<Violation: fmt::Display>(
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

/// Whether `character` is part of an identifier: an ASCII letter or digit,
/// `_`, or any character outside ASCII.
///
/// A name next to a character outside ASCII is part of a longer identifier,
/// whether that character is a letter, a combining mark or a symbol.
pub(crate) fn is_identifier(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_' || !character.is_ascii()
}

/// Collects the `.rs` files under `directory`, in path order, leaving out
/// `.git/` and every directory that holds a `CACHEDIR.TAG`, and not following
/// symbolic links.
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
            if entry.file_name() != ".git" && !path.join(BUILD_DIRECTORY_TAG).is_file() {
                collect_rust_files(&path, files)?;
            }
        } else if file_type.is_file() && path.extension().is_some_and(|extension| extension == "rs")
        {
            files.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_identifier_is_ascii_letters_digits_underscores_and_any_other_character() {
        for character in ['a', 'Z', '0', '_', 'é', '\u{301}', '日', '「', '：'] {
            assert!(is_identifier(character), "{character:?}");
        }
        for character in [' ', '.', '(', ')', ':', '`', '"', '/', '-'] {
            assert!(!is_identifier(character), "{character:?}");
        }
    }

    #[test]
    fn rust_files_are_collected_outside_git_and_build_directories_only() {
        let root = std::env::temp_dir().join(format!("xtask-source-{}", std::process::id()));
        let files = [
            "src/lib.rs",
            "src/target/generated.rs",
            "target/CACHEDIR.TAG",
            "target/debug/build.rs",
            "fuzz/target/CACHEDIR.TAG",
            "fuzz/target/out.rs",
            ".git/hooks/hook.rs",
            "src/README.md",
        ];
        for file in files {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        }
        let mut collected = Vec::new();
        let result = collect_rust_files(&root, &mut collected);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(result, Ok(()));
        assert_eq!(
            collected,
            [
                root.join("src/lib.rs"),
                root.join("src/target/generated.rs")
            ]
        );
    }
}
