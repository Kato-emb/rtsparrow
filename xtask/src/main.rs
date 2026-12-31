//! Makes and reads the octets of the test fixtures. See `xtask/README.md`.

mod appendix_a;
mod encoder;
mod rtptools;

use std::{
    env,
    error::Error,
    io,
    path::Path,
    process::{ExitCode, ExitStatus},
};

use rtptools::Protocol;

const USAGE: &str = "\
usage: cargo xtask extract <dump file> <output directory>
       cargo xtask send --rtptools <directory> <description> <output file>
       cargo xtask read --rtptools <directory> <rtp|rtcp> <file>
       cargo xtask encode <output directory>
       cargo xtask appendix-a <text of RFC 3550> <fixtures directory>";

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["extract", dump, output] => rtptools::extract(dump.as_ref(), output.as_ref()),
        ["send", "--rtptools", directory, description, output] => {
            rtptools::send(directory.as_ref(), description.as_ref(), output.as_ref())
        }
        ["read", "--rtptools", directory, "rtp", file] => {
            rtptools::read(directory.as_ref(), Protocol::Rtp, file.as_ref())
        }
        ["read", "--rtptools", directory, "rtcp", file] => {
            rtptools::read(directory.as_ref(), Protocol::Rtcp, file.as_ref())
        }
        ["encode", output] => encoder::encode(output.as_ref()),
        ["appendix-a", rfc, fixtures] => appendix_a::run(rfc.as_ref(), fixtures.as_ref()),
        _ => Err(USAGE.into()),
    }
}

/// Names the path in an error, which `io::Error` does not.
fn at<T>(path: &Path, result: io::Result<T>) -> Result<T> {
    result.map_err(|error| format!("{}: {error}", path.display()).into())
}

fn check(program: &Path, status: ExitStatus) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(format!("{}: {status}", program.display()).into())
    }
}
