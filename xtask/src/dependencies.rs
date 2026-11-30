//! The dependency policy of the workspace.
//!
//! 1. A library crate of the workspace has normal dependencies on workspace
//!    crates only. Dev-dependencies and build-dependencies are not checked.
//! 2. The protocol crates do not depend on one another directly, by any kind
//!    of dependency.

use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::Value;

/// The crates of which none may depend on another.
const PROTOCOL_CRATES: [&str; 3] = ["rtsparrow-rtp", "rtsparrow-rtsp", "rtsparrow-sdp"];

/// Exceptions to rule 1. An entry is added in a pull request that states why.
pub(crate) const EXCEPTIONS: Exceptions = Exceptions {
    exempt_crates: &[],
    allowed_dependencies: &[],
};

/// Exceptions to the rule that a library crate depends on workspace crates
/// only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Exceptions {
    /// Crates the rule does not apply to, such as one that is never published.
    exempt_crates: &'static [&'static str],
    /// For a crate, the external crates it may depend on.
    allowed_dependencies: &'static [(&'static str, &'static [&'static str])],
}

impl Exceptions {
    fn allows(&self, crate_name: &str, dependency: &str) -> bool {
        self.exempt_crates.contains(&crate_name)
            || self
                .allowed_dependencies
                .iter()
                .any(|&(name, allowed)| name == crate_name && allowed.contains(&dependency))
    }
}

/// A dependency that breaks the policy.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Violation {
    /// A library crate has a normal dependency outside the workspace.
    External {
        crate_name: String,
        dependency: String,
    },
    /// A protocol crate depends on another.
    BetweenProtocolCrates {
        crate_name: String,
        dependency: String,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::External {
                crate_name,
                dependency,
            } => write!(
                formatter,
                "{crate_name} depends on {dependency}: a library crate has normal dependencies on workspace crates only"
            ),
            Self::BetweenProtocolCrates {
                crate_name,
                dependency,
            } => write!(
                formatter,
                "{crate_name} depends on {dependency}: {} do not depend on one another",
                PROTOCOL_CRATES.join(", ")
            ),
        }
    }
}

/// Output of `cargo metadata` this check cannot read.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Error {
    /// The output is not JSON; the message of the JSON parser, with the line
    /// and column.
    Json(String),
    /// A field is missing or has another type than expected.
    Field(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(message) => write!(formatter, "invalid JSON: {message}"),
            Self::Field(field) => write!(formatter, "field `{field}` is missing or malformed"),
        }
    }
}

impl std::error::Error for Error {}

/// A workspace member, as `cargo metadata --no-deps` describes it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Package {
    name: String,
    /// The directory that holds the manifest.
    directory: PathBuf,
    is_library: bool,
    dependencies: Vec<Dependency>,
}

/// A dependency declared in a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Dependency {
    name: String,
    kind: DependencyKind,
    /// The directory of a path dependency.
    path: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DependencyKind {
    Normal,
    Development,
    Build,
}

/// Returns the dependencies that break the policy, given the output of
/// `cargo metadata --format-version 1 --no-deps`.
pub(crate) fn violations(
    metadata: &[u8],
    exceptions: &Exceptions,
) -> Result<Vec<Violation>, Error> {
    let metadata: Value =
        serde_json::from_slice(metadata).map_err(|error| Error::Json(error.to_string()))?;
    let packages = packages(&metadata)?;
    let mut violations = Vec::new();
    for package in &packages {
        for dependency in &package.dependencies {
            let is_member = packages.iter().any(|member| {
                member.name == dependency.name
                    && dependency.path.as_deref() == Some(member.directory.as_path())
            });
            if package.is_library
                && dependency.kind == DependencyKind::Normal
                && !is_member
                && !exceptions.allows(&package.name, &dependency.name)
            {
                violations.push(Violation::External {
                    crate_name: package.name.clone(),
                    dependency: dependency.name.clone(),
                });
            }
            if PROTOCOL_CRATES.contains(&package.name.as_str())
                && PROTOCOL_CRATES.contains(&dependency.name.as_str())
            {
                violations.push(Violation::BetweenProtocolCrates {
                    crate_name: package.name.clone(),
                    dependency: dependency.name.clone(),
                });
            }
        }
    }
    Ok(violations)
}

/// Reads the workspace members: with `--no-deps`, `packages` holds exactly
/// those.
fn packages(metadata: &Value) -> Result<Vec<Package>, Error> {
    array(metadata, "packages")?
        .iter()
        .map(|package| {
            let mut is_library = false;
            for target in array(package, "targets")? {
                for kind in array(target, "kind")? {
                    is_library |= kind.as_str() == Some("lib");
                }
            }
            let dependencies = array(package, "dependencies")?
                .iter()
                .map(|dependency| {
                    let kind = match dependency.get("kind") {
                        Some(Value::Null) => DependencyKind::Normal,
                        Some(Value::String(kind)) if kind == "dev" => DependencyKind::Development,
                        Some(Value::String(kind)) if kind == "build" => DependencyKind::Build,
                        Some(_) | None => return Err(Error::Field("kind")),
                    };
                    Ok(Dependency {
                        name: string(dependency, "name")?,
                        kind,
                        path: dependency
                            .get("path")
                            .and_then(Value::as_str)
                            .map(PathBuf::from),
                    })
                })
                .collect::<Result<_, _>>()?;
            let manifest_path = string(package, "manifest_path")?;
            Ok(Package {
                name: string(package, "name")?,
                directory: Path::new(&manifest_path)
                    .parent()
                    .ok_or(Error::Field("manifest_path"))?
                    .to_path_buf(),
                is_library,
                dependencies,
            })
        })
        .collect()
}

fn array<'value>(value: &'value Value, field: &'static str) -> Result<&'value Vec<Value>, Error> {
    value
        .get(field)
        .and_then(Value::as_array)
        .ok_or(Error::Field(field))
}

fn string(value: &Value, field: &'static str) -> Result<String, Error> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(Error::Field(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    // `cargo metadata --format-version 1 --no-deps` of the workspace described
    // in tests/fixtures/README.md, with the directories it was taken in
    // replaced.
    const METADATA: &[u8] = include_bytes!("../tests/fixtures/metadata.json");

    const NO_EXCEPTIONS: Exceptions = Exceptions {
        exempt_crates: &[],
        allowed_dependencies: &[],
    };

    fn external(crate_name: &str, dependency: &str) -> Violation {
        Violation::External {
            crate_name: crate_name.to_owned(),
            dependency: dependency.to_owned(),
        }
    }

    fn between(crate_name: &str, dependency: &str) -> Violation {
        Violation::BetweenProtocolCrates {
            crate_name: crate_name.to_owned(),
            dependency: dependency.to_owned(),
        }
    }

    #[test]
    fn library_crates_depend_on_workspace_crates_only_and_protocol_crates_on_none_of_each_other() {
        assert_eq!(
            violations(METADATA, &NO_EXCEPTIONS).unwrap(),
            vec![
                external("rtsparrow-rtp", "libc"),
                external("rtsparrow-rtp", "tool"),
                external("rtsparrow-rtp", "memchr"),
                external("rtsparrow-rtsp", "rtsparrow"),
                between("rtsparrow-rtsp", "rtsparrow-sdp"),
                between("rtsparrow-sdp", "rtsparrow-rtp"),
            ]
        );
    }

    #[test]
    fn an_exempt_crate_may_depend_on_any_external_crate() {
        let exceptions = Exceptions {
            exempt_crates: &["rtsparrow-rtp"],
            allowed_dependencies: &[],
        };
        assert_eq!(
            violations(METADATA, &exceptions).unwrap(),
            vec![
                external("rtsparrow-rtsp", "rtsparrow"),
                between("rtsparrow-rtsp", "rtsparrow-sdp"),
                between("rtsparrow-sdp", "rtsparrow-rtp"),
            ]
        );
    }

    #[test]
    fn an_allowed_dependency_is_allowed_to_its_crate_only() {
        let exceptions = Exceptions {
            exempt_crates: &[],
            allowed_dependencies: &[("rtsparrow-rtp", &["libc"]), ("rtsparrow", &["memchr"])],
        };
        assert_eq!(
            violations(METADATA, &exceptions).unwrap(),
            vec![
                external("rtsparrow-rtp", "tool"),
                external("rtsparrow-rtp", "memchr"),
                external("rtsparrow-rtsp", "rtsparrow"),
                between("rtsparrow-rtsp", "rtsparrow-sdp"),
                between("rtsparrow-sdp", "rtsparrow-rtp"),
            ]
        );
    }

    #[test]
    fn exceptions_do_not_lift_the_rule_between_protocol_crates() {
        let exceptions = Exceptions {
            exempt_crates: &["rtsparrow-rtsp", "rtsparrow-sdp"],
            allowed_dependencies: &[("rtsparrow-sdp", &["rtsparrow-rtp"])],
        };
        assert_eq!(
            violations(METADATA, &exceptions).unwrap(),
            vec![
                external("rtsparrow-rtp", "libc"),
                external("rtsparrow-rtp", "tool"),
                external("rtsparrow-rtp", "memchr"),
                between("rtsparrow-rtsp", "rtsparrow-sdp"),
                between("rtsparrow-sdp", "rtsparrow-rtp"),
            ]
        );
    }
}
