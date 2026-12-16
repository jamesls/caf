//! Subprocess tests for the `caf` binary.
//!
//! Assertions cover exit status, sizes, and key output fields rather than
//! byte-for-byte terminal snapshots. Output is always captured (not a
//! terminal), so it must contain no ANSI escape sequences.

use std::ffi::OsStr;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Output;

use assert_cmd::Command;
use caf_format::{
    ContentReader, ContentSeed, Digest, FileId, Format, HEADER_SIZE, Header, hash_to_path,
    v3_file_id_from_bytes,
};
use caf_store::default_jobs;

/// Exit status of `output`, panicking only on signal termination.
fn code(output: &Output) -> i32 {
    output
        .status
        .code()
        .expect("process exited without a signal")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Runs `caf` with `args` from an unrelated working directory.
fn caf<I, S>(args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::cargo_bin("caf").expect("caf binary builds");
    command.args(args).output().expect("caf runs")
}

/// Runs `caf` with `args` from `dir` (for current-directory defaults).
fn caf_in<I, S>(dir: &Path, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::cargo_bin("caf").expect("caf binary builds");
    command
        .current_dir(dir)
        .args(args)
        .output()
        .expect("caf runs")
}

/// Runs `caf <before…> <path> [after…]`, passing `path` as it is: a
/// path argument never goes through `str`, so tests can use any path
/// the operating system accepts.
fn caf_with_path(before: &[&str], path: &Path, after: &[&str]) -> Output {
    let mut args: Vec<&OsStr> = before.iter().map(OsStr::new).collect();
    args.push(path.as_os_str());
    args.extend(after.iter().map(OsStr::new));
    caf(args)
}

/// Runs `caf gen --directory <store> [args…]`.
fn generate(store: &Path, args: &[&str]) -> Output {
    caf_with_path(&["gen", "--directory"], store, args)
}

/// Runs `caf verify --directory <store> [args…]`.
fn verify(store: &Path, args: &[&str]) -> Output {
    caf_with_path(&["verify", "--directory"], store, args)
}

/// Every data file in the store (skipping `.metadata`), sorted.
fn data_files(root: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, files: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("store directory is readable") {
            let entry = entry.expect("directory entry is readable");
            let path = entry.path();
            if path.is_dir() {
                if entry.file_name() != ".metadata" {
                    walk(&path, files);
                }
            } else {
                files.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(root, &mut files);
    files.sort();
    files
}

fn sizes_of(files: &[PathBuf]) -> Vec<u64> {
    files
        .iter()
        .map(|path| fs::metadata(path).expect("data file exists").len())
        .collect()
}

fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir().expect("temporary directory is creatable")
}

/// A generated store plus its (sorted) data files.
fn store_with(args: &[&str]) -> (tempfile::TempDir, Vec<PathBuf>) {
    let dir = tempdir();
    let output = generate(dir.path(), args);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let files = data_files(dir.path());
    (dir, files)
}

/// Builds one canonical CAF file for a CLI verification fixture.
fn chain_file_bytes(
    format: Format,
    parent: Digest,
    seed: ContentSeed,
    file_length: u64,
) -> Vec<u8> {
    let header = match format {
        Format::V2 => Header::new(parent, seed, file_length),
        Format::V3 => Header::new_v3(FileId::from_bytes(parent.into_inner()), seed, file_length),
    }
    .expect("fixture length is valid");
    let mut bytes = header.encode().to_vec();
    let content_length =
        usize::try_from(file_length).expect("fixture fits in memory") - HEADER_SIZE;
    let mut content = vec![0_u8; content_length];
    ContentReader::new_with_format(seed, format)
        .read_exact(&mut content)
        .expect("the content stream is infinite");
    bytes.extend_from_slice(&content);
    bytes
}

/// Places a fixture at its format-specific identity path.
fn place_file(root: &Path, format: Format, bytes: &[u8]) -> Digest {
    let digest = match format {
        Format::V2 => Digest::compute(bytes),
        Format::V3 => Digest::from_bytes(v3_file_id_from_bytes(bytes).into_inner()),
    };
    let path = hash_to_path(root, digest);
    fs::create_dir_all(path.parent().expect("hash paths have parents"))
        .expect("create shard directories");
    fs::write(path, bytes).expect("write fixture");
    digest
}

/// Writes one chain-tip marker and the matching aggregate.
fn write_tip_metadata(root: &Path, tip: Digest) {
    let marker = tip.to_hex();
    let roots = root.join(".metadata").join("roots");
    fs::create_dir_all(&roots).expect("create metadata directories");
    fs::File::create(roots.join(&marker)).expect("create chain-tip marker");
    fs::write(
        root.join(".metadata").join("all"),
        Digest::compute(marker.as_bytes()).to_hex(),
    )
    .expect("write marker aggregate");
}

// --- version, help, and usage errors ----------------------------------

#[test]
fn version_reporting() {
    let output = caf(["--version"]);
    assert_eq!(code(&output), 0);
    assert!(
        stdout(&output).starts_with("caf, version "),
        "{}",
        stdout(&output)
    );
}

#[test]
fn help_lists_the_frozen_commands() {
    let output = caf(["--help"]);
    assert_eq!(code(&output), 0);
    let help = stdout(&output);
    for command in ["gen", "verify", "dev"] {
        assert!(help.contains(command), "missing {command}: {help}");
    }
}

#[test]
fn generation_help_lists_both_formats_and_v3_default() {
    let output = caf(["gen", "--help"]);
    assert_eq!(code(&output), 0);
    let help = stdout(&output);
    for value in ["--format", "v2", "v3", "default: v3"] {
        assert!(help.contains(value), "missing {value:?}: {help}");
    }
}

#[test]
fn generation_seed_help_and_empty_seed_usage_error() {
    let help = stdout(&caf(["gen", "--help"]));
    assert!(help.contains("--seed <TEXT>"));
    assert!(help.contains("fresh directory"));
    assert!(help.contains("caf gen --seed blahblah"));
    let dir = tempdir();
    let output = generate(dir.path(), &["--seed", "", "--max-files", "1"]);
    assert_eq!(code(&output), 2);
    assert!(stderr(&output).contains("generation seed must not be empty"));
    assert_eq!(
        fs::read_dir(dir.path()).expect("read empty store").count(),
        0
    );
}

#[cfg(unix)]
#[test]
fn generation_seed_rejects_invalid_utf8() {
    use std::os::unix::ffi::OsStrExt as _;

    let output = caf([
        OsStr::new("gen"),
        OsStr::new("--seed"),
        OsStr::from_bytes(b"\xff"),
    ]);
    assert_eq!(code(&output), 2);
}

#[test]
fn generation_seed_rejects_v2_before_creating_the_directory() {
    for args in [
        ["--seed", "example", "--format", "v2", "--max-files", "1"],
        ["--format", "v2", "--seed", "example", "--max-files", "0"],
    ] {
        let dir = tempdir();
        let root = dir.path().join("must-not-exist");
        let output = generate(&root, &args);
        assert_eq!(code(&output), 2);
        assert!(stderr(&output).contains("--seed requires --format v3"));
        assert!(!root.exists());
    }
}

#[test]
fn seeded_runs_preserve_exact_text_and_unseeded_runs_remain_random() {
    let mut contents = Vec::new();
    for seed in [
        Some("Seed"),
        Some("seed"),
        Some("seed "),
        Some(" "),
        Some("é"),
        Some("e\u{301}"),
        None,
        None,
    ] {
        let mut args = vec!["--max-files", "1", "--file-size", "60"];
        if let Some(seed) = seed {
            args.extend(["--seed", seed]);
        }
        let (_dir, files) = store_with(&args);
        let bytes = fs::read(&files[0]).expect("generated file");
        assert!(!contents.contains(&bytes));
        contents.push(bytes);
    }
}

#[test]
fn generation_and_verification_show_the_cpu_aware_jobs_default() {
    let expected = format!("default: {}", default_jobs());
    for command in ["gen", "verify"] {
        let output = caf([command, "--help"]);
        assert_eq!(code(&output), 0);
        let help = stdout(&output);
        assert!(help.contains(&expected), "missing {expected:?}: {help}");
    }
}

#[test]
fn generation_format_defaults_to_v3_and_accepts_both_versions() {
    for (arguments, expected, descriptor) in [
        (&[][..], Format::V3, *b"CAF\x03\x01\x01\x14\x00"),
        (&["--format", "v2"][..], Format::V2, [0_u8; 8]),
        (
            &["--format", "v3"][..],
            Format::V3,
            *b"CAF\x03\x01\x01\x14\x00",
        ),
    ] {
        let mut args = vec!["--max-files", "1"];
        args.extend_from_slice(arguments);
        let (_dir, files) = store_with(&args);
        let bytes = fs::read(&files[0]).expect("generated file is readable");
        assert_eq!(
            Header::parse(&bytes).expect("valid header").format(),
            expected
        );
        assert_eq!(bytes[52..60], descriptor);
    }
}

#[test]
fn unknown_generation_format_is_a_usage_error() {
    let dir = tempdir();
    assert_eq!(
        code(&generate(
            dir.path(),
            &["--format", "v4", "--max-files", "1"]
        )),
        2,
    );
}

#[test]
fn bare_invocation_is_a_usage_error() {
    // `caf` with no arguments prints help and exits 2.
    let output = caf::<[&str; 0], _>([]);
    assert_eq!(code(&output), 2);
}

#[test]
fn unknown_command_is_usage_error() {
    assert_eq!(code(&caf(["not-a-command"])), 2);
}

#[test]
fn invalid_file_size_spec_is_usage_error() {
    let dir = tempdir();
    assert_eq!(code(&generate(dir.path(), &["--file-size", "bogus"])), 2);
}

#[test]
fn invalid_range_spec_is_usage_error() {
    let dir = tempdir();
    assert_eq!(
        code(&generate(dir.path(), &["--file-size", "1mb-2mb-3mb"])),
        2
    );
}

#[test]
fn shorthand_missing_type_is_usage_error() {
    let dir = tempdir();
    assert_eq!(
        code(&generate(dir.path(), &["--file-size", "Median=1,Sigma=1"])),
        2
    );
}

#[test]
fn shorthand_unknown_type_is_usage_error() {
    let dir = tempdir();
    assert_eq!(
        code(&generate(dir.path(), &["--file-size", "Type=zipf,Mean=1"])),
        2
    );
}

#[test]
fn shorthand_unknown_parameter_is_usage_error() {
    // Parameter names are validated at parse time (exit 2) instead of
    // crashing during generation.
    let dir = tempdir();
    let spec = "Type=lognormal,Median=1kb,Sigma=0,Max=2kb,Foo=2";
    assert_eq!(code(&generate(dir.path(), &["--file-size", spec])), 2);
}

#[test]
fn removed_distribution_types_name_their_replacement() {
    let dir = tempdir();
    let output = generate(dir.path(), &["--file-size", "Type=gamma,Alpha=2,Beta=2MB"]);
    assert_eq!(code(&output), 2);
    assert!(
        stderr(&output).contains(
            "Type gamma was removed; use Type=pareto,Min=<bytes>,Max=<bytes>,Alpha=<shape>"
        ),
        "{}",
        stderr(&output)
    );

    let output = generate(
        dir.path(),
        &["--file-size", "Type=normal,Mean=20MB,StdDev=1MB"],
    );
    assert_eq!(code(&output), 2);
    assert!(
        stderr(&output).contains("missing parameter Max for Type=normal"),
        "{}",
        stderr(&output)
    );

    let output = generate(
        dir.path(),
        &["--file-size", "Type=lognormal,Mean=16,StdDev=1"],
    );
    assert_eq!(code(&output), 2);
    assert!(
        stderr(&output).contains("Median=8.5MB matches the old Mean=16"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn distribution_without_max_is_usage_error() {
    let dir = tempdir();
    let output = generate(
        dir.path(),
        &["--file-size", "Type=pareto,Min=4KB,Alpha=1.2"],
    );
    assert_eq!(code(&output), 2);
    assert!(
        stderr(&output).contains("missing parameter Max for Type=pareto"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn unsupported_band_is_a_run_failure() {
    // The band is valid grammar, so it is not a usage error; it fails
    // on the first file (exit 1) with the canonical spec in the message.
    let dir = tempdir();
    let output = generate(
        dir.path(),
        &[
            "--file-size",
            "Type=lognormal,Median=20MB,Sigma=0.05,Max=10MB",
        ],
    );
    assert_eq!(code(&output), 1);
    assert!(
        stderr(&output).contains(
            "insufficient probability mass within 60..=10485760 bytes for \
             Type=lognormal,Median=20971520,Sigma=0.05,Min=60,Max=10485760"
        ),
        "{}",
        stderr(&output)
    );
    assert_eq!(data_files(dir.path()), [] as [std::path::PathBuf; 0]);
}

#[test]
fn low_mass_bands_fail_before_writing_files() {
    for input in [
        "Type=lognormal,Median=3KB,Sigma=1,Max=100",
        "Type=pareto,Min=60,Max=61,Alpha=0.001",
    ] {
        let dir = tempdir();
        let output = generate(dir.path(), &["--max-files", "100", "--file-size", input]);
        assert_eq!(code(&output), 1, "{}", stderr(&output));
        assert!(stderr(&output).contains("insufficient probability mass"));
        assert_eq!(data_files(dir.path()), [] as [std::path::PathBuf; 0]);
    }
}

#[test]
fn invalid_max_disk_usage_is_usage_error() {
    let dir = tempdir();
    assert_eq!(code(&generate(dir.path(), &["--max-disk-usage", "1xy"])), 2);
}

#[test]
fn empty_range_is_usage_error() {
    let dir = tempdir();
    assert_eq!(code(&generate(dir.path(), &["--file-size", "2kb-1kb"])), 2);
}

// --- gen defaults and size grammar ------------------------------------

#[test]
fn gen_default_is_100_files_of_4096_bytes() {
    let (_dir, files) = store_with(&[]);
    let sizes = sizes_of(&files);
    assert_eq!(sizes.len(), 100);
    assert!(sizes.iter().all(|&size| size == 4096), "{sizes:?}");
}

#[test]
fn captured_generation_success_remains_silent() {
    let dir = tempdir();
    let output = generate(dir.path(), &["--max-files", "1"]);
    assert_eq!(code(&output), 0);
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
    assert!(stderr(&output).is_empty(), "{}", stderr(&output));
}

#[test]
fn file_size_suffix_grammar() {
    for (spec, expected) in [
        ("8192", 8192),
        ("2kb", 2 * 1024),
        ("2KB", 2 * 1024),
        ("2Kb", 2 * 1024),
        ("1mb", 1024 * 1024),
        ("1MB", 1024 * 1024),
        ("1.5KB", 1536),
        ("0.5mb", 512 * 1024),
    ] {
        let (_dir, files) = store_with(&["--max-files", "1", "--file-size", spec]);
        assert_eq!(sizes_of(&files), vec![expected], "{spec}");
    }
}

#[test]
fn max_disk_usage_large_suffixes_parse() {
    // Exercises gb/tb parsing without generating huge files: one small
    // file never reaches the budget.
    for suffix in ["1gb", "1tb", "1GB", "1TB", "1.5GB", "0.1tb"] {
        let (_dir, files) = store_with(&[
            "--max-files",
            "1",
            "--file-size",
            "60",
            "--max-disk-usage",
            suffix,
        ]);
        assert_eq!(files.len(), 1, "{suffix}");
    }
}

#[test]
fn file_size_range_is_inclusive() {
    // A degenerate range pins both endpoints: 60-60 always yields 60.
    let (_dir, files) = store_with(&["--max-files", "3", "--file-size", "60-60"]);
    assert_eq!(sizes_of(&files), vec![60, 60, 60]);
}

#[test]
fn file_size_range_samples_stay_inside_the_bounds() {
    let (_dir, files) = store_with(&["--max-files", "5", "--file-size", "4048-8096"]);
    let sizes = sizes_of(&files);
    assert_eq!(sizes.len(), 5);
    assert!(
        sizes.iter().all(|size| (4048..=8096).contains(size)),
        "{sizes:?}"
    );
}

#[test]
fn file_size_below_header_is_clamped_to_60() {
    let (_dir, files) = store_with(&["--max-files", "1", "--file-size", "0"]);
    assert_eq!(sizes_of(&files), vec![60]);
}

// --- distribution grammar ---------------------------------------------

#[test]
fn repeated_file_sizes_mix_independent_populations() {
    for specs in [
        vec!["128KB", "256KB"],
        vec![
            "Weight=9,Size=128KB",
            "Type=normal,Mean=256KB,StdDev=16KB,Min=200KB,Max=300KB",
        ],
        vec![
            "Size=128KB,Weight=2",
            "Weight=3,Size=200KB-220KB",
            "Weight=1,Type=normal,Mean=280KB,StdDev=4KB,Min=260KB,Max=300KB",
        ],
    ] {
        let mut args = vec!["--max-files", "100", "--seed", "mixture"];
        for spec in &specs {
            args.extend(["--file-size", spec]);
        }
        let (dir, files) = store_with(&args);
        let sizes = sizes_of(&files);
        assert_eq!(sizes.len(), 100);
        assert!(sizes.contains(&131_072));
        assert!(sizes.iter().any(|size| *size > 131_072));
        assert!(
            sizes
                .iter()
                .all(|size| *size == 131_072 || (200 * 1024..=300 * 1024).contains(size))
        );
        if specs.len() == 3 {
            assert!(
                sizes
                    .iter()
                    .any(|size| (200 * 1024..=220 * 1024).contains(size))
            );
            assert!(
                sizes
                    .iter()
                    .any(|size| (260 * 1024..=300 * 1024).contains(size))
            );
        }
        let output = verify(dir.path(), &[]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
    }
}

#[test]
fn invalid_mixture_components_fail_before_writing() {
    for spec in [
        "Weight=0,Size=128KB",
        "Weight=-1,Size=128KB",
        "Weight=NaN,Size=128KB",
        "Weight=inf,Size=128KB",
        "Weight=1MB,Size=128KB",
        "Weight=1",
        "Weight=1,Size=128KB,Type=normal",
        "Size=128KB,Foo=1",
    ] {
        let dir = tempdir();
        let output = generate(dir.path(), &["--file-size", "128KB", "--file-size", spec]);
        assert_eq!(code(&output), 2, "{spec}: {}", stderr(&output));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
    let dir = tempdir();
    let output = generate(
        dir.path(),
        &[
            "--seed",
            "mixture",
            "--file-size",
            "128KB",
            "--file-size",
            "Weight=1e-100,Type=normal,Mean=128MB,StdDev=1KB,Max=1MB",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("insufficient probability mass"));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn lognormal_distribution_grammar_is_byte_space() {
    // Median is a byte size, so Sigma=0 makes every sample exactly the
    // median: 1024 bytes, not e^1024 or ln(1024).
    let (_dir, files) = store_with(&[
        "--max-files",
        "2",
        "--file-size",
        "Type=lognormal,Median=1kb,Sigma=0,Max=2kb",
    ]);
    assert_eq!(sizes_of(&files), vec![1024, 1024]);
}

#[test]
fn lognormal_distribution_grammar_stays_inside_the_band() {
    let (_dir, files) = store_with(&[
        "--max-files",
        "5",
        "--file-size",
        "Type=lognormal,Median=2kb,Sigma=1.5,Min=1kb,Max=4kb",
    ]);
    let sizes = sizes_of(&files);
    assert_eq!(sizes.len(), 5);
    assert!(
        sizes.iter().all(|size| (1024..=4096).contains(size)),
        "{sizes:?}"
    );
}

#[test]
fn pareto_distribution_grammar_stays_inside_the_band() {
    let (_dir, files) = store_with(&[
        "--max-files",
        "5",
        "--file-size",
        "Type=pareto,Min=60,Max=4kb,Alpha=1.2",
    ]);
    let sizes = sizes_of(&files);
    assert_eq!(sizes.len(), 5);
    assert!(
        sizes.iter().all(|size| (60..=4096).contains(size)),
        "{sizes:?}"
    );
}

#[test]
fn pareto_distribution_defaults_min_to_header_size() {
    let (dir, files) = store_with(&[
        "--max-files",
        "100",
        "--file-size",
        "Type=pareto,Max=4KB,Alpha=1.2",
    ]);
    assert_eq!(files.len(), 100);
    assert!(
        sizes_of(&files)
            .iter()
            .all(|size| (60..=4096).contains(size))
    );
    let output = verify(dir.path(), &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

// --- stopping conditions ----------------------------------------------

#[test]
fn max_disk_usage_checked_before_each_file() {
    // The budget is checked before each file, so the final
    // file may overshoot it: 4096, 8192, 12288 -> stop.
    let (_dir, files) = store_with(&["--max-disk-usage", "10000", "--file-size", "4096"]);
    let sizes = sizes_of(&files);
    assert_eq!(sizes.len(), 3);
    assert_eq!(sizes.iter().sum::<u64>(), 12288);
}

#[test]
fn max_disk_usage_alone_is_the_only_stop() {
    let (_dir, files) = store_with(&["--max-disk-usage", "16384"]);
    assert_eq!(sizes_of(&files).iter().sum::<u64>(), 16384);
}

#[test]
fn max_disk_usage_mb_suffix() {
    let (_dir, files) = store_with(&["--max-disk-usage", "1MB"]);
    assert_eq!(sizes_of(&files).iter().sum::<u64>(), 1024 * 1024);
}

#[test]
fn max_files_wins_when_it_comes_first() {
    let (_dir, files) = store_with(&["--max-disk-usage", "16384", "--max-files", "2"]);
    assert_eq!(files.len(), 2);
}

#[test]
fn gen_zero_files_writes_zero_chain_tip() {
    // The all-zero digest becomes a chain tip and the
    // empty store verifies cleanly.
    let dir = tempdir();
    let output = generate(dir.path(), &["--max-files", "0"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(data_files(dir.path()), Vec::<PathBuf>::new());

    let roots: Vec<_> = fs::read_dir(dir.path().join(".metadata").join("roots"))
        .expect("roots directory exists")
        .map(|entry| entry.expect("entry is readable").file_name())
        .collect();
    assert_eq!(roots, vec![std::ffi::OsString::from("0".repeat(40))]);
    assert_eq!(code(&verify(dir.path(), &[])), 0);
}

#[test]
fn negative_max_files_behaves_like_zero() {
    // Negative counts generate no files.
    let dir = tempdir();
    let output = generate(dir.path(), &["--max-files", "-5"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(data_files(dir.path()), Vec::<PathBuf>::new());
}

#[test]
fn gen_creates_missing_directory() {
    let dir = tempdir();
    let target = dir.path().join("nested").join("store");
    let output = generate(&target, &["--max-files", "1"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(data_files(&target).len(), 1);
}

// --- verify -----------------------------------------------------------

#[test]
fn verify_success_with_cwd_default() {
    let (dir, files) = store_with(&[]);
    assert_eq!(files.len(), 100);
    // Without --directory, the current directory is the store.
    let output = caf_in(dir.path(), ["verify"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("successfully verified"));
}

#[test]
fn verify_failure_after_deleting_a_file() {
    let (dir, files) = store_with(&[]);
    fs::remove_file(&files[42]).expect("data file is removable");
    let output = caf_in(dir.path(), ["verify"]);
    assert_eq!(code(&output), 1);
    assert!(stdout(&output).contains("Verification failed"));
}

#[test]
fn verify_rejects_a_deleted_chain() {
    for format in ["v2", "v3"] {
        let (dir, files) = store_with(&["--format", format, "--max-files", "1"]);
        fs::remove_file(&files[0]).expect("delete the chain's only file");

        for jobs in ["1", "8"] {
            let output = verify(dir.path(), &["--jobs", jobs]);
            assert_eq!(code(&output), 1, "{format}: {}", stdout(&output));
            assert!(stderr(&output).contains("CORRUPTION: Chain tip not found:"));
            assert!(stderr(&output).contains(&files[0].display().to_string()));
            assert!(stdout(&output).contains("Verification failed"));
            assert!(!stdout(&output).contains("All files successfully verified"));
        }
    }
}

#[test]
fn verify_non_store_directory_fails() {
    let dir = tempdir();
    let output = verify(dir.path(), &[]);
    assert_eq!(code(&output), 1);
    assert!(
        stderr(&output).contains("not a valid CAF store"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn verify_reports_analysis_chunk_size() {
    let (dir, _files) = store_with(&["--max-files", "1"]);
    let output = verify(dir.path(), &["--chunk-size", "512"]);
    assert_eq!(code(&output), 0);
    assert!(stdout(&output).contains("512 bytes"), "{}", stdout(&output));
}

#[test]
fn verify_chunk_sizes_are_reported_with_separators() {
    let (dir, _files) = store_with(&["--max-files", "1", "--file-size", "2048"]);
    for (chunk_size, reported) in [("256", "256"), ("1024", "1,024"), ("2048", "2,048")] {
        let output = verify(dir.path(), &["--chunk-size", chunk_size]);
        assert_eq!(code(&output), 0);
        assert!(
            stdout(&output).contains(&format!("{reported} bytes")),
            "{chunk_size}: {}",
            stdout(&output)
        );
    }
}

#[test]
fn verify_detects_content_corruption() {
    use std::io::{Seek as _, SeekFrom, Write as _};

    let (dir, files) = store_with(&["--max-files", "1", "--file-size", "2048"]);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&files[0])
        .expect("data file is writable");
    file.seek(SeekFrom::Start(200)).expect("seek succeeds");
    file.write_all(&[0xFF; 1000]).expect("write succeeds");
    drop(file);

    let output = verify(dir.path(), &[]);
    assert_eq!(code(&output), 1);
    assert!(
        stderr(&output).contains("CORRUPTION"),
        "{}",
        stderr(&output)
    );
    let report = stdout(&output);
    for field in [
        "Error Analysis",
        "CONTENT CORRUPTED",
        "Expected v3 file ID",
        "Actual v3 file ID",
        "Content Seed:",
        "Corruption Analysis",
        "Region 1:",
        "Pattern:",
        "Visualization:",
    ] {
        assert!(report.contains(field), "missing {field:?}: {report}");
    }
    // Captured output is not a terminal: no ANSI escapes anywhere.
    assert!(!report.contains('\u{1b}'), "{report}");
    assert!(!stderr(&output).contains('\u{1b}'), "{}", stderr(&output));
}

#[test]
fn verify_reports_noncanonical_v3_content_without_calling_its_id_invalid() {
    let dir = tempdir();
    let header = Header::new_v3(
        FileId::ZERO,
        ContentSeed::from_bytes(*b"cli-noncanonical"),
        512,
    )
    .expect("fixture length is valid");
    let mut bytes = header.encode().to_vec();
    bytes.resize(512, 0);
    let digest = place_file(dir.path(), Format::V3, &bytes);
    write_tip_metadata(dir.path(), digest);

    let output = verify(dir.path(), &[]);
    assert_eq!(code(&output), 1);
    let diagnostics = stderr(&output);
    assert!(
        diagnostics.contains("Noncanonical CAF v3 content in file"),
        "{diagnostics}"
    );
    assert!(!diagnostics.contains("Invalid file ID"), "{diagnostics}");
}

#[test]
fn verify_reports_cross_version_parent_links_clearly() {
    let dir = tempdir();
    let parent_bytes = chain_file_bytes(
        Format::V2,
        Digest::ZERO,
        ContentSeed::from_bytes(*b"cli-v2-parent!!!"),
        512,
    );
    let parent = place_file(dir.path(), Format::V2, &parent_bytes);
    let child_bytes = chain_file_bytes(
        Format::V3,
        parent,
        ContentSeed::from_bytes(*b"cli-v3-child!!!!"),
        512,
    );
    let child = place_file(dir.path(), Format::V3, &child_bytes);
    write_tip_metadata(dir.path(), child);

    let output = verify(dir.path(), &[]);
    assert_eq!(code(&output), 1);
    let diagnostics = stderr(&output);
    assert!(
        diagnostics.contains("Chain format mismatch in"),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("v3 child references v2 parent"),
        "{diagnostics}"
    );
}

#[test]
fn verify_classifies_a_wrong_path_copy_as_path_mismatch() {
    let (dir, files) = store_with(&["--max-files", "2", "--file-size", "1024"]);
    // Copy a valid file to a wrong-but-well-formed store path: content
    // stays valid, so the report class is PATH MISMATCH, and nothing
    // references the copy, so it is also an orphan.
    let source = &files[0];
    let mut basename = source
        .file_name()
        .and_then(|name| name.to_str())
        .expect("data files have hex basenames")
        .to_owned();
    basename.replace_range(0..1, if basename.starts_with('0') { "1" } else { "0" });
    let copy = source.with_file_name(basename);
    fs::copy(source, &copy).expect("data file is copyable");

    let output = verify(dir.path(), &[]);
    assert_eq!(code(&output), 1);
    let report = stdout(&output);
    assert!(
        report.contains("PATH MISMATCH") && report.contains("(content valid)"),
        "{report}"
    );
    assert!(
        report.contains("The file content is valid but stored at an incorrect path."),
        "{report}"
    );
    assert!(stderr(&output).contains("ORPHAN:"), "{}", stderr(&output));
}

#[test]
fn verify_reports_truncation_and_size_mismatch() {
    let (dir, files) = store_with(&["--max-files", "1", "--file-size", "4096"]);
    let content = fs::read(&files[0]).expect("data file is readable");
    fs::write(&files[0], &content[..1024]).expect("data file is writable");

    let output = verify(dir.path(), &[]);
    assert_eq!(code(&output), 1);
    assert!(
        stderr(&output).contains("File size mismatch"),
        "{}",
        stderr(&output)
    );
    let report = stdout(&output);
    assert!(report.contains("truncated"), "{report}");
    assert!(
        report.contains("Missing 3,072 bytes at end of file"),
        "{report}"
    );
}

#[test]
fn verify_reports_a_missing_root_marker_as_orphan_and_bad_roots() {
    let (dir, _files) = store_with(&["--max-files", "1", "--file-size", "1024"]);
    let roots = dir.path().join(".metadata").join("roots");
    for entry in fs::read_dir(&roots).expect("roots directory exists") {
        fs::remove_file(entry.expect("entry is readable").path()).expect("marker is removable");
    }

    let output = verify(dir.path(), &[]);
    assert_eq!(code(&output), 1);
    let diagnostics = stderr(&output);
    assert!(diagnostics.contains("ORPHAN:"), "{diagnostics}");
    assert!(
        diagnostics.contains("Root hash is not valid"),
        "{diagnostics}"
    );
}

/// Overwrites `len` bytes of `path` at `offset` with `0xFF`.
fn corrupt(path: &Path, offset: u64, len: usize) {
    use std::io::{Seek as _, SeekFrom, Write as _};

    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("data file is writable");
    file.seek(SeekFrom::Start(offset)).expect("seek succeeds");
    file.write_all(&vec![0xFF; len]).expect("write succeeds");
}

#[test]
fn verify_reports_a_missing_aggregate_and_still_checks_every_file() {
    let (dir, files) = store_with(&["--max-files", "2", "--file-size", "2048"]);
    let all = dir.path().join(".metadata").join("all");
    fs::remove_file(&all).expect("the aggregate is removable");
    // The CLI prints the platform's own text for the missing file.
    let missing = fs::read(&all).expect_err("the aggregate is gone");
    corrupt(&files[0], 200, 100);

    let output = verify(dir.path(), &[]);
    assert_eq!(code(&output), 1);
    let diagnostics = stderr(&output);
    assert!(
        diagnostics.contains("CORRUPTION: Invalid file ID"),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains(&format!(
            "UNREADABLE: Cannot read store metadata {}: {missing}",
            all.display()
        )),
        "{diagnostics}"
    );
    assert!(!diagnostics.contains("ERROR:"), "{diagnostics}");
    let report = stdout(&output);
    assert!(report.contains("CONTENT CORRUPTED"), "{report}");
    assert!(report.contains("Verification failed"), "{report}");
}

/// The case that motivated fault-tolerant verification: one file the
/// verifier cannot open no longer hides every other finding.
#[cfg(unix)]
#[test]
fn verify_reports_an_unreadable_file_alongside_corruption() {
    use std::os::unix::fs::PermissionsExt as _;

    let (dir, files) = store_with(&["--max-files", "6", "--file-size", "2048"]);
    corrupt(&files[0], 200, 100);
    let unreadable = &files[3];
    fs::set_permissions(unreadable, fs::Permissions::from_mode(0o000)).expect("drop permissions");
    if fs::read(unreadable).is_ok() {
        eprintln!("skipping: running with CAP_DAC_OVERRIDE (root)");
        return;
    }

    let serial = verify(dir.path(), &["--jobs", "1"]);
    let parallel = verify(dir.path(), &["--jobs", "8"]);
    fs::set_permissions(unreadable, fs::Permissions::from_mode(0o644))
        .expect("restore permissions");
    for output in [&serial, &parallel] {
        assert_eq!(code(output), 1);
        let diagnostics = stderr(output);
        assert!(
            diagnostics.contains("CORRUPTION: Invalid file ID"),
            "{diagnostics}"
        );
        assert!(
            diagnostics.contains(&format!(
                "UNREADABLE: Cannot read file {}: Permission denied",
                unreadable.display()
            )),
            "{diagnostics}"
        );
        assert!(!diagnostics.contains("ERROR:"), "{diagnostics}");
        let report = stdout(output);
        assert!(
            report.contains("Error Analysis") && report.contains("CONTENT CORRUPTED"),
            "{report}"
        );
        assert!(report.contains("Verification failed"), "{report}");
    }
    assert_eq!(stdout(&serial), stdout(&parallel));
    assert_eq!(stderr(&serial), stderr(&parallel));
}

#[cfg(unix)]
#[test]
fn verify_reports_an_unlistable_directory_without_false_findings() {
    use std::os::unix::fs::PermissionsExt as _;

    let (dir, files) = store_with(&["--max-files", "3", "--file-size", "1024"]);
    let shard = files[1].parent().expect("data files live in shards");
    fs::set_permissions(shard, fs::Permissions::from_mode(0o000)).expect("drop permissions");
    if fs::read_dir(shard).is_ok() {
        fs::set_permissions(shard, fs::Permissions::from_mode(0o755)).expect("restore");
        eprintln!("skipping: running with CAP_DAC_OVERRIDE (root)");
        return;
    }

    let output = verify(dir.path(), &[]);
    fs::set_permissions(shard, fs::Permissions::from_mode(0o755)).expect("restore permissions");
    assert_eq!(code(&output), 1);
    let diagnostics = stderr(&output);
    assert!(
        diagnostics.contains(&format!(
            "UNREADABLE: Cannot list directory {}: Permission denied",
            shard.display()
        )),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("(files below it were not checked)"),
        "{diagnostics}"
    );
    // The hidden file could be anyone's parent, child, or chain tip.
    for absent in ["ORPHAN:", "Parent hash not found", "Chain tip not found"] {
        assert!(!diagnostics.contains(absent), "{diagnostics}");
    }
    assert!(stdout(&output).contains("Verification failed"));
}

#[test]
fn verify_jobs_matches_serial_output_exactly() {
    use std::io::{Seek as _, SeekFrom, Write as _};

    // Parallel verification produces the same report as a serial run.
    let (dir, files) = store_with(&["--max-files", "8", "--file-size", "1024"]);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&files[3])
        .expect("data file is writable");
    file.seek(SeekFrom::Start(100)).expect("seek succeeds");
    file.write_all(&[0xAB; 64]).expect("write succeeds");
    drop(file);

    let serial = verify(dir.path(), &[]);
    let parallel = verify(dir.path(), &["--jobs", "4"]);
    assert_eq!(code(&serial), 1);
    assert_eq!(code(&parallel), 1);
    assert_eq!(stdout(&serial), stdout(&parallel));
    assert_eq!(stderr(&serial), stderr(&parallel));
}

#[test]
fn verify_jobs_below_one_is_usage_error() {
    // `--jobs` rejects values below one as usage errors.
    let dir = tempdir();
    assert_eq!(code(&verify(dir.path(), &["--jobs", "0"])), 2);
    assert_eq!(code(&verify(dir.path(), &["--jobs", "-1"])), 2);
}

#[test]
fn gen_jobs_produces_a_verifiable_store() {
    // 64MB is 64 one-megabyte blocks, well past the two-blocks-per-worker
    // threshold, so `--jobs 8` really takes the parallel path. What it
    // writes still has to be a valid chain.
    let dir = tempdir();
    let args = &["--max-files", "1", "--file-size", "64MB", "--jobs", "8"];
    let output = generate(dir.path(), args);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(data_files(dir.path()).len(), 1);
    assert_eq!(
        fs::metadata(&data_files(dir.path())[0])
            .expect("the data file exists")
            .len(),
        64 * 1024 * 1024,
    );
    assert_eq!(code(&verify(dir.path(), &[])), 0);
}

#[test]
fn gen_jobs_below_one_is_usage_error() {
    // `--jobs` rejects values below one as usage errors.
    let dir = tempdir();
    assert_eq!(code(&generate(dir.path(), &["--jobs", "0"])), 2);
    assert_eq!(code(&generate(dir.path(), &["--jobs", "-1"])), 2);
}

#[test]
fn verify_chunk_size_below_one_is_usage_error() {
    // `--chunk-size` rejects values below one.
    let dir = tempdir();
    assert_eq!(code(&verify(dir.path(), &["--chunk-size", "0"])), 2);
    assert_eq!(code(&verify(dir.path(), &["--chunk-size", "-1"])), 2);
}

// --- dev show ---------------------------------------------------------

#[test]
fn dev_show_missing_file_is_usage_error() {
    assert_eq!(code(&caf(["dev", "show", "/nonexistent"])), 2);
}

#[test]
fn dev_show_directory_is_usage_error() {
    let dir = tempdir();
    assert_eq!(code(&caf_with_path(&["dev", "show"], dir.path(), &[])), 2);
}

#[test]
fn dev_show_prints_header_info() {
    let (_dir, files) = store_with(&["--max-files", "1", "--file-size", "1024"]);
    let output = caf_with_path(&["dev", "show"], &files[0], &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    let report = stdout(&output);
    for field in [
        "CAF header",
        "Parent Hash",
        "Content Seed",
        "File Length",
        "Header Checksum",
        "Format Descriptor",
        "File-ID scheme",
        "Basic validation:",
    ] {
        assert!(report.contains(field), "missing {field:?}: {report}");
    }
    assert!(!report.contains("File ID ("), "{report}");
    // The descriptor's scheme bytes are algorithm IDs, not versions, so
    // the report names them and states the format version outright.
    assert!(report.contains("Format version: 3"), "{report}");
    assert!(
        report.contains("Marker (52:56): 43414603 (CAF v3)"),
        "{report}"
    );
    assert!(
        report.contains("File-ID scheme (56): 1 (CAF-Merkle-BLAKE3-160)"),
        "{report}"
    );
    assert!(
        report.contains("Content scheme (57): 1 (indexed SHAKE-128)"),
        "{report}"
    );
    assert!(
        report.contains("Block size log2 (58): 20 (1,048,576 bytes)"),
        "{report}"
    );
    assert!(report.contains("Flags (59): 0 (none set)"), "{report}");
}

#[test]
fn dev_show_small_file_is_an_error() {
    let dir = tempdir();
    let path = dir.path().join("tiny.bin");
    fs::write(&path, b"tiny").expect("test file is writable");
    let output = caf_with_path(&["dev", "show"], &path, &[]);
    assert_eq!(code(&output), 1);
    assert!(
        stderr(&output).contains("too small to be a CAF file"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn dev_show_without_flag_exits_zero_even_for_invalid_headers() {
    use std::io::{Seek as _, SeekFrom, Write as _};

    // Without --verify-checksum, dev show is
    // diagnostics only and always exits 0.
    let (_dir, files) = store_with(&["--max-files", "1", "--file-size", "1024"]);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&files[0])
        .expect("data file is writable");
    file.seek(SeekFrom::Start(5)).expect("seek succeeds");
    file.write_all(&[0xFF]).expect("write succeeds");
    drop(file);

    let output = caf_with_path(&["dev", "show"], &files[0], &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("Valid: no"), "{}", stdout(&output));
}

#[test]
fn dev_show_verify_checksum_succeeds_for_clean_file() {
    let (_dir, files) = store_with(&["--max-files", "1", "--file-size", "1024"]);
    let output = caf_with_path(&["dev", "show"], &files[0], &["--verify-checksum"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = stdout(&output);
    assert!(
        report.contains("File ID (CAF-Merkle-BLAKE3-160):"),
        "{report}"
    );
    assert!(report.contains("Matches: yes"), "{report}");
}

#[test]
fn dev_show_preserves_v2_header_and_checksum_diagnostics() {
    let (_dir, files) = store_with(&["--format", "v2", "--max-files", "1", "--file-size", "1024"]);
    let output = caf_with_path(&["dev", "show"], &files[0], &["--verify-checksum"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = stdout(&output);
    assert!(
        report.contains("Reserved (52:60): 0000000000000000"),
        "{report}"
    );
    assert!(report.contains("Format version: 2"), "{report}");
    assert!(report.contains("File checksum (BLAKE2b-160):"), "{report}");
    assert!(report.contains("Matches: yes"), "{report}");
}

#[test]
fn dev_show_does_not_guess_an_identity_for_an_unknown_descriptor() {
    let (_dir, files) = store_with(&["--max-files", "1", "--file-size", "1024"]);
    let mut bytes = fs::read(&files[0]).expect("generated file is readable");
    bytes[52] ^= 1;
    fs::write(&files[0], bytes).expect("damage the v3 marker");

    let output = caf_with_path(&["dev", "show"], &files[0], &["--verify-checksum"]);
    assert_eq!(code(&output), 1);
    let report = stdout(&output);
    for field in [
        "CAF header",
        "Header format valid: no",
        "File identity:",
        "Actual: <unavailable: unknown header format>",
        "Matches: no",
    ] {
        assert!(report.contains(field), "missing {field:?}: {report}");
    }
    assert!(!report.contains("BLAKE2b-160"), "{report}");
    assert!(!report.contains("CAF-Merkle-BLAKE3-160"), "{report}");
}

#[test]
fn dev_show_verify_checksum_fails_for_corrupted_file() {
    use std::io::{Seek as _, SeekFrom, Write as _};

    let (_dir, files) = store_with(&["--max-files", "1", "--file-size", "1024"]);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&files[0])
        .expect("data file is writable");
    file.seek(SeekFrom::Start(100)).expect("seek succeeds");
    file.write_all(&[0xFF]).expect("write succeeds");
    drop(file);

    let output = caf_with_path(&["dev", "show"], &files[0], &["--verify-checksum"]);
    assert_eq!(code(&output), 1);
    assert!(
        stdout(&output).contains("Matches: no"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn dev_show_verify_checksum_fails_outside_caf_layout() {
    // A file outside the store layout has no expected hash; with
    // --verify-checksum that is a failure (exit 1).
    let (_dir, files) = store_with(&["--max-files", "1", "--file-size", "1024"]);
    let dir = tempdir();
    let outside = dir.path().join("copy.bin");
    fs::copy(&files[0], &outside).expect("data file is copyable");

    let output = caf_with_path(&["dev", "show"], &outside, &["--verify-checksum"]);
    assert_eq!(code(&output), 1);
    assert!(
        stdout(&output).contains("<unavailable: not in CAF layout>"),
        "{}",
        stdout(&output)
    );
}

// --- dev corrupt-file -------------------------------------------------

#[test]
fn dev_corrupt_file_missing_file_is_usage_error() {
    assert_eq!(code(&caf(["dev", "corrupt-file", "/nonexistent"])), 2);
}

#[test]
fn dev_corrupt_file_start_beyond_eof_is_usage_error() {
    let (_dir, files) = store_with(&["--max-files", "1"]);
    let output = caf_with_path(&["dev", "corrupt-file"], &files[0], &["--start", "99999"]);
    assert_eq!(code(&output), 2);
    assert!(
        stderr(&output).contains("beyond file size"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn dev_corrupt_file_zero_preset_breaks_verification() {
    let (dir, files) = store_with(&["--max-files", "1"]);
    let output = caf_with_path(
        &["dev", "corrupt-file"],
        &files[0],
        &["--preset", "zero", "--start", "100", "--length", "100"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let echoed = stdout(&output);
    assert!(echoed.contains("Preset: zero"), "{echoed}");
    assert!(
        echoed.contains("Range: bytes 100 to 199 (100 bytes)"),
        "{echoed}"
    );
    assert!(echoed.contains("Corruption complete."), "{echoed}");
    assert_eq!(code(&verify(dir.path(), &[])), 1);
}

#[test]
fn dev_corrupt_file_random_seed_is_reproducible() {
    let (_dir, files) = store_with(&["--max-files", "1"]);
    let path = files[0].clone();
    let original = fs::read(&path).expect("data file is readable");

    let corrupt_and_read = || {
        fs::write(&path, &original).expect("data file is restorable");
        let output = caf_with_path(
            &["dev", "corrupt-file"],
            &path,
            &[
                "--preset", "random", "--seed", "42", "--start", "100", "--length", "64",
            ],
        );
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        assert!(stdout(&output).contains("Using random seed: 42"));
        fs::read(&path).expect("data file is readable")
    };

    let first = corrupt_and_read();
    let second = corrupt_and_read();
    assert_eq!(first, second);
    assert_ne!(first, original);
    // Only the requested range changed.
    assert_eq!(first[..100], original[..100]);
    assert_eq!(first[164..], original[164..]);
}

#[test]
fn dev_corrupt_file_truncates_range_with_a_warning() {
    let (_dir, files) = store_with(&["--max-files", "1", "--file-size", "1024"]);
    let output = caf_with_path(
        &["dev", "corrupt-file"],
        &files[0],
        &["--start", "1000", "--length", "500"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let echoed = stdout(&output);
    assert!(
        echoed.contains(
            "Warning: Corruption range extends beyond file size. Truncating to 24 bytes."
        ),
        "{echoed}"
    );
    assert!(
        echoed.contains("Filled 24 bytes with random data"),
        "{echoed}"
    );
    assert_eq!(
        fs::metadata(&files[0]).expect("data file exists").len(),
        1024,
        "corruption must never change the file size"
    );
}

#[test]
fn dev_corrupt_file_invalid_preset_is_usage_error() {
    let (_dir, files) = store_with(&["--max-files", "1"]);
    let output = caf_with_path(&["dev", "corrupt-file"], &files[0], &["--preset", "nope"]);
    assert_eq!(code(&output), 2);
}

// --- help examples ----------------------------------------------------

#[test]
fn help_examples_run_successfully() {
    // Every example in the gen long help must run; sizes are the
    // documented specs with --max-files 1 to bound the work.
    for spec in [
        "4KB",
        "4048KB-10MB",
        "Type=lognormal,Median=1MB,Sigma=1,Max=1GB",
        "Type=lognormal,Median=20MB,Sigma=0.05,Max=30MB",
        "Type=pareto,Min=4KB,Max=1GB,Alpha=1.2",
        "Type=normal,Mean=128MB,StdDev=16MB,Max=256MB",
    ] {
        let dir = tempdir();
        let output = generate(dir.path(), &["--max-files", "1", "--file-size", spec]);
        assert_eq!(code(&output), 0, "{spec}: {}", stderr(&output));
        assert_eq!(data_files(dir.path()).len(), 1, "{spec}");
        assert_eq!(code(&verify(dir.path(), &[])), 0, "{spec}");
    }
}

#[test]
fn subcommand_help_is_available() {
    for args in [["gen", "--help"], ["verify", "--help"], ["dev", "--help"]] {
        let output = caf(args);
        assert_eq!(code(&output), 0, "{args:?}");
    }
    let output = caf(["dev", "show", "--help"]);
    assert_eq!(code(&output), 0);
    let output = caf(["dev", "corrupt-file", "--help"]);
    assert_eq!(code(&output), 0);
}
