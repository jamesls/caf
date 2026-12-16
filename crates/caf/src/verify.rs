//! The `caf verify` command: verify a store and analyze corruption.
//!
//! The header lines and the Error Analysis report go to standard output.
//! Diagnostic lines go to standard error, and the exit status is 0 for a clean
//! store and 1 for any failure. `--chunk-size` rejects values below one,
//! while `--jobs` defaults to a CPU-aware budget and rejects values below one.

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use caf_store::{DEFAULT_ANALYSIS_CHUNK_SIZE, Verifier, default_jobs};

use crate::progress::{Basis, ProgressBar};
use crate::style::Style;
use crate::util::{StoreRoot, commas};
use crate::{EXIT_FAILURE, render};

/// Long help for `caf verify`.
const LONG_ABOUT: &str = "\
Verify content addressable files and analyze corruption.

This command verifies all CAF files in the specified directory and
provides detailed corruption analysis if any files are corrupted.

The --chunk-size option controls the granularity of corruption
detection. Chunks are aligned to absolute file offsets:

    - 512 bytes: Fine-grained analysis, slower but more precise
    - 4096 bytes: Standard 4KB block analysis (default)
    - 65536 bytes: Fast scanning for large files

The --jobs option is a global verification-worker budget. Files are
validated concurrently, and spare workers read and analyze segments of
large files while their version-specific file identity is computed.

When corruption is detected, the verifier will:

    - Identify exact corrupted byte ranges
    - Analyze corruption patterns (zero-filled, sparse, random, etc.)
    - Provide visual corruption maps

Read errors do not stop verification. A file that cannot be read, a
directory that cannot be listed, or store metadata that cannot be read
is reported on an UNREADABLE line, and every other file is still
verified. When a read fails partway through a file with a valid header,
the Error Analysis report shows the byte ranges that still cannot be
read alongside any corrupted ones. Checks that depend on what could not
be read are skipped rather than guessed; for example, no file is reported
as an orphan when a store directory could not be listed.";

/// Arguments of `caf verify`.
#[derive(Debug, clap::Args)]
#[command(long_about = LONG_ABOUT)]
pub struct Args {
    /// The directory to verify. Defaults to current directory.
    #[arg(long, value_name = "DIRECTORY")]
    directory: Option<PathBuf>,

    /// Chunk size in bytes for corruption analysis. Smaller values
    /// provide more granular corruption detection but take longer.
    /// Common values: 512 (fine-grained), 4096 (4KB blocks), 65536
    /// (64KB chunks).
    #[arg(
        long,
        value_name = "INTEGER",
        default_value_t = DEFAULT_ANALYSIS_CHUNK_SIZE,
        value_parser = parse_positive
    )]
    chunk_size: NonZeroUsize,

    /// Global verification-worker budget. Different files run in
    /// parallel, and large files use spare workers for segment reads and
    /// corruption analysis. Defaults to a CPU-aware worker budget; results
    /// are identical at any count.
    #[arg(
        long,
        value_name = "INTEGER",
        default_value_t = default_jobs(),
        value_parser = parse_positive
    )]
    jobs: NonZeroUsize,
}

/// Parses a worker or chunk count, rejecting values below one as usage
/// errors.
fn parse_positive(value: &str) -> Result<NonZeroUsize> {
    value
        .parse::<NonZeroUsize>()
        .with_context(|| format!("{value:?} is not an integer of at least 1"))
}

/// Runs `caf verify`.
pub fn run(args: &Args) -> ExitCode {
    let out = Style::for_stdout();
    let err = Style::for_stderr();
    let progress = ProgressBar::new("Verify", Basis::Bytes);

    let failed = match verify(args, out, err, &progress) {
        Ok(failed) => failed,
        Err(error) => {
            progress.clear();
            // A store-level failure (not a store, pathological nesting)
            // fails verification; the not-a-store message is the error's
            // Display. Read failures inside a store are diagnostics.
            eprintln!("{} {error:#}", err.red_bold("ERROR:"));
            true
        }
    };

    if failed {
        println!("{} Verification failed.", out.red("✗"));
        ExitCode::from(EXIT_FAILURE)
    } else {
        println!("{} All files successfully verified.", out.green("✓"));
        ExitCode::SUCCESS
    }
}

/// Verifies the store `args` names, rendering the report, and returns
/// whether verification failed.
fn verify(args: &Args, out: Style, err: Style, progress: &Arc<ProgressBar>) -> Result<bool> {
    let directory = StoreRoot::from(args.directory.as_deref()).resolve()?;

    println!(
        "Verifying file contents in: {}",
        out.bold(directory.display())
    );
    println!(
        "{}",
        out.dim(format!(
            "Analysis chunk size: {} bytes",
            commas(args.chunk_size.get() as u64)
        ))
    );

    let mut verifier = Verifier::new(&directory)
        .analysis_chunk_size(args.chunk_size)
        .jobs(args.jobs);
    if progress.enabled() {
        let progress = Arc::clone(progress);
        verifier = verifier.progress(move |snapshot| progress.update(snapshot));
    }
    let report = verifier.verify()?;
    progress.finish(report.success());
    render::diagnostics(report.diagnostics(), err);
    render::error_analysis(&report, out);
    Ok(!report.success())
}
