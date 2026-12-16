//! Store-level integration tests for verification.
//!
//! The tests assert on structured results rather than terminal output.
//! Cases cover short reads, permission failures, truncation, extra bytes,
//! bad paths, missing parents, missing roots, orphaned files, serial and
//! parallel equivalence, and the iterative-walk nesting bound.

use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use caf_format::{
    BLOCK_SIZE, ContentReader, ContentSeed, Digest, FileId, Format, HEADER_SIZE, Hasher, Header,
    hash_to_path, hash_to_relpath, v3_file_id_from_bytes,
};
use caf_store::{
    CorruptionClass, CorruptionPattern, Diagnostic, GenerationReport, Generator, MockCtrl,
    Severity, SizeChooser, VerificationReport, Verifier,
};

fn generate(root: &Path, files: u64, size: u64) -> GenerationReport {
    Generator::builder(root)
        .max_files(files)
        .file_sizes(SizeChooser::fixed(size))
        .build()
        .generate()
        .expect("generation succeeds")
}

fn verify(root: &Path) -> VerificationReport {
    Verifier::new(root).verify().expect("verification runs")
}

fn verify_chunked(root: &Path, chunk_size: usize) -> VerificationReport {
    Verifier::new(root)
        .analysis_chunk_size(positive(chunk_size))
        .verify()
        .expect("verification runs")
}

/// The tests only use positive worker and chunk counts.
fn positive(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).expect("the tests use positive settings")
}

/// What one level of the walk leaves out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Skip<'a> {
    /// Skip this directory: the store root's own `.metadata`.
    Path(&'a Path),
    /// Skip nothing, which is every level below the root.
    Nothing,
}

/// Data files in the store, sorted byte-wise like the verifier's walk.
fn data_files(root: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, skip: Skip, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("store directories are readable") {
            let path = entry.expect("directory entries are readable").path();
            if skip == Skip::Path(path.as_path()) {
                continue;
            }
            if path.is_dir() {
                walk(&path, Skip::Nothing, out);
            } else {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, Skip::Path(root.join(".metadata").as_path()), &mut out);
    out.sort_unstable_by(|a, b| {
        a.as_os_str()
            .as_encoded_bytes()
            .cmp(b.as_os_str().as_encoded_bytes())
    });
    out
}

fn overwrite(path: &Path, offset: u64, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .expect("data files are writable");
    file.seek(SeekFrom::Start(offset)).expect("seek succeeds");
    file.write_all(bytes).expect("write succeeds");
}

fn truncate(path: &Path, new_len: u64) {
    OpenOptions::new()
        .write(true)
        .open(path)
        .expect("data files are writable")
        .set_len(new_len)
        .expect("truncate succeeds");
}

/// Reads the parent digest from a data file's header.
fn parent_of(root: &Path, digest: Digest) -> Digest {
    let bytes = fs::read(hash_to_path(root, digest)).expect("chain files exist");
    Header::parse(&bytes)
        .expect("chain headers are valid")
        .parent()
}

/// Writes `.metadata/roots` markers and a matching `.metadata/all`.
fn write_roots_metadata(root: &Path, markers: &[&str]) {
    let roots_dir = root.join(".metadata").join("roots");
    fs::create_dir_all(&roots_dir).expect("create the roots directory");
    let mut names: Vec<&str> = markers.to_vec();
    names.sort_unstable();
    let mut hasher = Hasher::new();
    for name in &names {
        fs::File::create(roots_dir.join(name)).expect("create a marker");
        hasher.update(name.as_bytes());
    }
    fs::write(
        root.join(".metadata").join("all"),
        hasher.finalize().to_hex(),
    )
    .expect("write the aggregate");
}

/// Builds the bytes of a self-consistent chain file (valid header
/// naming `parent` and deterministic content) of `file_length` bytes.
fn chain_file_bytes(parent: Digest, seed: ContentSeed, file_length: u64) -> Vec<u8> {
    chain_file_bytes_with_format(Format::V2, parent, seed, file_length)
}

fn chain_file_bytes_with_format(
    format: Format,
    parent: Digest,
    seed: ContentSeed,
    file_length: u64,
) -> Vec<u8> {
    let header = match format {
        Format::V2 => Header::new(parent, seed, file_length),
        Format::V3 => Header::new_v3(FileId::from_bytes(parent.into_inner()), seed, file_length),
    }
    .expect("length is legal");
    let mut bytes = header.encode().to_vec();
    let content_length = usize::try_from(file_length).expect("test sizes are small") - HEADER_SIZE;
    let mut content = vec![0_u8; content_length];
    ContentReader::new_with_format(seed, format)
        .read_exact(&mut content)
        .expect("the content stream is infinite");
    bytes.extend_from_slice(&content);
    bytes
}

/// Builds the bytes of a self-consistent root file (zero parent).
fn clean_file_bytes(seed: ContentSeed, file_length: u64) -> Vec<u8> {
    chain_file_bytes(Digest::ZERO, seed, file_length)
}

/// Writes `bytes` at their whole-file digest's path and returns the
/// digest.
fn place_file(root: &Path, bytes: &[u8]) -> Digest {
    place_file_with_format(root, Format::V2, bytes)
}

fn place_file_with_format(root: &Path, format: Format, bytes: &[u8]) -> Digest {
    let digest = match format {
        Format::V2 => Digest::compute(bytes),
        Format::V3 => Digest::from_bytes(v3_file_id_from_bytes(bytes).into_inner()),
    };
    let path = hash_to_path(root, digest);
    fs::create_dir_all(path.parent().expect("hash paths have parents"))
        .expect("create shard directories");
    fs::write(&path, bytes).expect("write the file");
    digest
}

fn file_id(bytes: &[u8]) -> Digest {
    match Header::parse(bytes)
        .expect("the file has a valid header")
        .format()
    {
        Format::V2 => Digest::compute(bytes),
        Format::V3 => Digest::from_bytes(v3_file_id_from_bytes(bytes).into_inner()),
    }
}

// --- Python test equivalents (tests/test_verifier.py) ---

#[test]
fn clean_store_verifies() {
    // test_verify_files_succeeds_for_clean_files
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 3, 1024);
    let report = verify(store.path());
    assert!(report.success());
    assert_eq!(report.files_checked(), 3);
    assert!(report.diagnostics().is_empty());
}

#[test]
fn independent_v2_and_v3_chains_share_one_store() {
    let store = tempfile::tempdir().expect("create temp store");
    Generator::builder(store.path())
        .format(Format::V2)
        .max_files(2)
        .file_sizes(SizeChooser::fixed(512))
        .build()
        .generate()
        .expect("v2 generation succeeds");
    Generator::builder(store.path())
        .format(Format::V3)
        .max_files(2)
        .file_sizes(SizeChooser::fixed(512))
        .build()
        .generate()
        .expect("v3 generation succeeds");

    let formats: std::collections::HashSet<Format> = data_files(store.path())
        .iter()
        .map(|path| {
            Header::parse(fs::read(path).expect("data file is readable"))
                .expect("header is valid")
                .format()
        })
        .collect();
    assert_eq!(formats, [Format::V2, Format::V3].into_iter().collect());
    assert!(verify(store.path()).success());
}

#[test]
fn cross_version_parent_links_are_chain_format_errors() {
    for (parent_format, child_format) in [(Format::V2, Format::V3), (Format::V3, Format::V2)] {
        let store = tempfile::tempdir().expect("create temp store");
        let parent_bytes = chain_file_bytes_with_format(
            parent_format,
            Digest::ZERO,
            ContentSeed::from_bytes(*b"parent-format-01"),
            512,
        );
        let parent = place_file_with_format(store.path(), parent_format, &parent_bytes);
        let child_bytes = chain_file_bytes_with_format(
            child_format,
            parent,
            ContentSeed::from_bytes(*b"child--format-02"),
            512,
        );
        let child = place_file_with_format(store.path(), child_format, &child_bytes);
        write_roots_metadata(store.path(), &[&child.to_hex()]);

        let report = verify(store.path());
        let [diagnostic] = report.diagnostics() else {
            panic!(
                "exactly one chain-format diagnostic: {:?}",
                report.diagnostics()
            );
        };
        assert!(matches!(
            diagnostic,
            Diagnostic::ChainFormatMismatch {
                path,
                parent: linked_parent,
                child_format: actual_child,
                parent_format: actual_parent,
                ..
            } if path == &hash_to_path(store.path(), child)
                && *linked_parent == parent
                && *actual_child == child_format
                && *actual_parent == parent_format
        ));
    }
}

#[test]
fn chain_format_resolves_the_parent_at_its_canonical_path() {
    let store = tempfile::tempdir().expect("create temp store");
    let parent_bytes = chain_file_bytes_with_format(
        Format::V3,
        Digest::ZERO,
        ContentSeed::from_bytes(*b"canonical-parent"),
        512,
    );
    let parent = place_file_with_format(store.path(), Format::V3, &parent_bytes);
    let child_bytes = chain_file_bytes_with_format(
        Format::V3,
        parent,
        ContentSeed::from_bytes(*b"canonical-child!"),
        512,
    );
    let child = place_file_with_format(store.path(), Format::V3, &child_bytes);
    write_roots_metadata(store.path(), &[&child.to_hex()]);

    // A valid v2 file under an extra directory whose last four
    // components still decode to the parent's digest. It sorts after
    // every canonical shard ('z' > any hex character), so a
    // digest-keyed format lookup would take its v2 format for the
    // parent and invent a chain-format mismatch.
    let decoy_bytes = clean_file_bytes(ContentSeed::from_bytes(*b"v2-format-decoy!"), 512);
    let decoy_path = store.path().join("zz-extra").join(hash_to_relpath(parent));
    fs::create_dir_all(decoy_path.parent().expect("decoy paths have parents"))
        .expect("create the decoy directories");
    fs::write(&decoy_path, &decoy_bytes).expect("write the decoy");

    let report = verify(store.path());
    // The decoy is corrupt at the identity its path claims, but the v3
    // chain itself is homogeneous: no chain-format finding.
    let [Diagnostic::DigestMismatch { report: corruption }] = report.diagnostics() else {
        panic!("only the decoy is diagnosed: {:?}", report.diagnostics());
    };
    assert_eq!(corruption.path(), decoy_path);
}

#[test]
fn chain_format_findings_keep_sorted_path_order() {
    let store = tempfile::tempdir().expect("create temp store");
    let parent_bytes = chain_file_bytes_with_format(
        Format::V2,
        Digest::ZERO,
        ContentSeed::from_bytes(*b"ordering-parent!"),
        512,
    );
    let parent = place_file_with_format(store.path(), Format::V2, &parent_bytes);
    let child_bytes = chain_file_bytes_with_format(
        Format::V3,
        parent,
        ContentSeed::from_bytes(*b"ordering-child!!"),
        512,
    );
    let child = place_file_with_format(store.path(), Format::V3, &child_bytes);
    write_roots_metadata(store.path(), &[&child.to_hex()]);

    // A layout violation on a path that sorts after every canonical
    // one. Its finding must not overtake the child's chain-format
    // finding on an earlier path.
    let junk_path = store.path().join("zz-junk");
    fs::write(&junk_path, b"not a data file").expect("write the stray file");

    let report = verify(store.path());
    let [
        Diagnostic::ChainFormatMismatch { path: mismatch, .. },
        Diagnostic::InvalidPathLayout { path: layout },
        Diagnostic::OrphanedFile { path: orphan },
    ] = report.diagnostics()
    else {
        panic!(
            "per-file findings stay in path order: {:?}",
            report.diagnostics()
        );
    };
    assert_eq!(mismatch, &hash_to_path(store.path(), child));
    assert_eq!(layout, &junk_path);
    assert_eq!(orphan, &junk_path);
}

#[test]
fn v3_rejects_noncanonical_content_at_its_correct_id_path() {
    let store = tempfile::tempdir().expect("create temp store");
    let header = Header::new_v3(
        FileId::ZERO,
        ContentSeed::from_bytes(*b"strict-content!!"),
        512,
    )
    .expect("length is valid");
    let mut bytes = header.encode().to_vec();
    bytes.resize(512, 0);
    let digest = place_file_with_format(store.path(), Format::V3, &bytes);
    write_roots_metadata(store.path(), &[&digest.to_hex()]);

    let report = verify(store.path());
    let [Diagnostic::DigestMismatch { report: corruption }] = report.diagnostics() else {
        panic!(
            "strict content mismatch is reported: {:?}",
            report.diagnostics()
        );
    };
    assert_eq!(corruption.format(), Format::V3);
    assert_eq!(corruption.expected_digest(), digest);
    assert_eq!(corruption.actual_digest(), Some(digest));
    assert_eq!(corruption.class(), CorruptionClass::Content);
    assert!(corruption.total_corrupted_bytes() > 0);
}

#[test]
fn explicit_v2_content_corruption_uses_the_legacy_digest_path() {
    let store = tempfile::tempdir().expect("create temp store");
    Generator::builder(store.path())
        .format(Format::V2)
        .max_files(1)
        .file_sizes(SizeChooser::fixed(1024))
        .build()
        .generate()
        .expect("v2 generation succeeds");
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    overwrite(file, 100, b"v2 corruption");

    let report = verify(store.path());
    let [Diagnostic::DigestMismatch { report: corruption }] = report.diagnostics() else {
        panic!("one v2 digest mismatch: {:?}", report.diagnostics());
    };
    assert_eq!(corruption.format(), Format::V2);
    assert_ne!(
        corruption.actual_digest(),
        Some(corruption.expected_digest())
    );
    assert_eq!(corruption.class(), CorruptionClass::Content);
}

#[test]
fn detects_invalid_checksum() {
    // test_verify_files_detects_invalid_checksum
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 1024);
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    overwrite(file, 100, &b"corrupt_data".repeat(20));

    let report = verify(store.path());
    assert!(!report.success());
    let [corruption] = &*report.corruption_reports().collect::<Vec<_>>() else {
        panic!("exactly one corruption report: {:?}", report.diagnostics());
    };
    assert_eq!(corruption.path(), file);
    assert_eq!(corruption.class(), CorruptionClass::Content);
}

#[test]
fn detects_corrupted_root_metadata() {
    // test_verify_files_detects_corrupted_root_metadata ("Root hash is
    // not valid")
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 100);
    fs::write(store.path().join(".metadata").join("all"), b"bad").expect("overwrite the aggregate");

    let report = verify(store.path());
    assert!(!report.success());
    let [diagnostic] = report.diagnostics() else {
        panic!("exactly one diagnostic: {:?}", report.diagnostics());
    };
    assert!(
        matches!(
            diagnostic,
            Diagnostic::RootsMismatch { stored, .. } if stored == b"bad"
        ),
        "{diagnostic:?}"
    );
    assert_eq!(diagnostic.severity(), Severity::Corruption);
}

#[test]
fn detects_invalid_file_content() {
    // test_verify_files_detects_invalid_file_content: a zeroed header
    // fails its checksum ("Header corrupted" in Python).
    let store = tempfile::tempdir().expect("create temp store");
    let dir = store.path().join("aa").join("bb").join("cc");
    fs::create_dir_all(&dir).expect("create shard directories");
    let file = dir.join("0".repeat(34));
    fs::write(&file, [&[0_u8; 60][..], b"invalid data"].concat()).expect("write the file");
    write_roots_metadata(store.path(), &["dummy"]);

    let report = verify(store.path());
    assert!(!report.success());
    assert!(
        report.diagnostics().iter().any(|diagnostic| matches!(
            diagnostic,
            Diagnostic::InvalidHeader { path, source }
                if path == &file && source.is_checksum_mismatch()
        )),
        "{:?}",
        report.diagnostics()
    );
}

#[test]
fn four_level_layout_is_reported_and_orphaned() {
    // A file in a four-level layout is invalid and is also reported as
    // an orphan.
    let store = tempfile::tempdir().expect("create temp store");
    let seed = ContentSeed::from_bytes(*b"four-level-seed!");
    let bytes = clean_file_bytes(seed, 1024);
    let hex = Digest::compute(&bytes).to_hex();
    let dir = store
        .path()
        .join(&hex[0..2])
        .join(&hex[2..4])
        .join(&hex[4..6])
        .join(&hex[6..8]);
    fs::create_dir_all(&dir).expect("create shard directories");
    let file = dir.join(&hex[8..]);
    fs::write(&file, &bytes).expect("write the file");
    write_roots_metadata(store.path(), &[&hex]);

    let report = verify(store.path());
    assert!(!report.success());
    assert_eq!(report.files_checked(), 1);
    let [layout, orphan, missing_tip] = report.diagnostics() else {
        panic!("exactly three diagnostics: {:?}", report.diagnostics());
    };
    assert!(matches!(layout, Diagnostic::InvalidPathLayout { path } if path == &file));
    assert_eq!(layout.severity(), Severity::Error);
    assert!(matches!(orphan, Diagnostic::OrphanedFile { path } if path == &file));
    assert_eq!(orphan.severity(), Severity::Orphan);
    assert!(
        matches!(missing_tip, Diagnostic::MissingChainTip { tip, tip_path, .. }
        if tip.to_hex() == hex && tip_path == &hash_to_path(store.path(), *tip))
    );
}

#[test]
fn detects_zeroed_content() {
    // test_verify_files_detects_zeroed_content ("CONTENT CORRUPTED")
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 2, 2048);
    let files = data_files(store.path());
    overwrite(&files[0], 100, &[0_u8; 500]);

    let report = verify(store.path());
    assert!(!report.success());
    let [corruption] = &*report.corruption_reports().collect::<Vec<_>>() else {
        panic!("exactly one corruption report: {:?}", report.diagnostics());
    };
    assert_eq!(corruption.class(), CorruptionClass::Content);
    assert!(corruption.total_corrupted_bytes() > 0);
}

#[test]
fn truncated_file_reports_a_truncated_region() {
    // test_verify_files_reports_truncated_file_as_corruption
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 4096);
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    truncate(file, 4096 - 512);

    let report = verify_chunked(store.path(), 256);
    assert!(!report.success());
    let [size_mismatch, digest_mismatch] = report.diagnostics() else {
        panic!("exactly two diagnostics: {:?}", report.diagnostics());
    };
    assert!(matches!(
        size_mismatch,
        Diagnostic::SizeMismatch {
            expected: 4096,
            actual: 3584,
            ..
        }
    ));
    let Diagnostic::DigestMismatch { report: corruption } = digest_mismatch else {
        panic!("expected a digest mismatch: {digest_mismatch:?}");
    };
    let actual_bytes = fs::read(file).expect("truncated file is readable");
    assert_eq!(corruption.format(), Format::V3);
    assert_eq!(corruption.actual_digest(), Some(file_id(&actual_bytes)));
    // Content before the truncation point is intact, so the only region
    // is the truncated tail; the class is content, not path mismatch.
    assert_eq!(corruption.class(), CorruptionClass::Content);
    let [region] = corruption.regions() else {
        panic!("exactly one region: {:?}", corruption.regions());
    };
    assert_eq!(region.offset(), 3584);
    assert_eq!(region.size(), 512);
    assert!(
        matches!(
            region.pattern(),
            CorruptionPattern::Truncated {
                missing_bytes: 512,
                ..
            }
        ),
        "{:?}",
        region.pattern()
    );
}

#[test]
fn chunk_size_never_affects_success() {
    // test_verify_files_with_different_chunk_sizes, extended to a
    // corrupted store: the chunk size changes region granularity only.
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 4096);
    for chunk_size in [256, 1024, 2048] {
        assert!(verify_chunked(store.path(), chunk_size).success());
    }

    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    // Flip every byte: a fixed replacement can match the random original,
    // leaving offset 700 unchanged and making the region assertion flaky.
    let original = fs::read(file).expect("data file is readable");
    let corrupted: Vec<_> = original[700..764].iter().map(|byte| byte ^ 0xFF).collect();
    overwrite(file, 700, &corrupted);
    for chunk_size in [1, 256, 4096, 65536] {
        let report = verify_chunked(store.path(), chunk_size);
        assert!(!report.success(), "chunk size {chunk_size}");
        let [corruption] = &*report.corruption_reports().collect::<Vec<_>>() else {
            panic!("exactly one corruption report at chunk size {chunk_size}");
        };
        assert!(
            corruption
                .regions()
                .iter()
                .any(|region| region.offset() <= 700 && 700 < region.end()),
            "chunk size {chunk_size}: {:?}",
            corruption.regions()
        );
    }
}

#[test]
fn broken_chain_reports_missing_parent_and_orphan() {
    // test_verify_files_detects_broken_file_chain: deleting a mid-chain
    // file breaks its child's parent link and orphans its own parent.
    let store = tempfile::tempdir().expect("create temp store");
    let generation = generate(store.path(), 5, 1024);
    assert!(verify(store.path()).success());

    let tip = generation.chain_tip();
    let child = parent_of(store.path(), tip); // references the victim
    let victim = parent_of(store.path(), child);
    let orphaned = parent_of(store.path(), victim);
    fs::remove_file(hash_to_path(store.path(), victim)).expect("delete the mid-chain file");

    let report = verify(store.path());
    assert!(!report.success());
    assert_eq!(report.files_checked(), 4);
    let [missing_parent, orphan] = report.diagnostics() else {
        panic!("exactly two diagnostics: {:?}", report.diagnostics());
    };
    assert!(
        matches!(
            missing_parent,
            Diagnostic::MissingParent { path, parent, parent_path }
                if *parent == victim
                    && path == &hash_to_path(store.path(), child)
                    && parent_path == &hash_to_path(store.path(), victim)
        ),
        "{missing_parent:?}"
    );
    assert!(
        matches!(
            orphan,
            Diagnostic::OrphanedFile { path }
                if path == &hash_to_path(store.path(), orphaned)
        ),
        "{orphan:?}"
    );
}

#[test]
fn parent_at_a_mixed_case_spelling_is_missing() {
    // Path parsing is case-insensitive, so an uppercase spelling still
    // decodes to the parent's digest and verifies clean on its own, but
    // only the exact lowercase canonical path may satisfy the child's
    // parent link.
    let store = tempfile::tempdir().expect("create temp store");
    let generation = generate(store.path(), 2, 1024);
    let tip = generation.chain_tip();
    let parent = parent_of(store.path(), tip);

    let canonical = hash_to_path(store.path(), parent);
    let uppercase = store.path().join(
        hash_to_relpath(parent)
            .to_str()
            .expect("generated paths are UTF-8")
            .to_uppercase(),
    );
    fs::create_dir_all(uppercase.parent().expect("the layout has shards"))
        .expect("create the uppercase shards");
    fs::rename(&canonical, &uppercase).expect("move the parent");

    let report = verify(store.path());
    assert!(!report.success());
    assert_eq!(report.files_checked(), 2);
    let [missing] = report.diagnostics() else {
        panic!("exactly one diagnostic: {:?}", report.diagnostics());
    };
    assert!(
        matches!(
            missing,
            Diagnostic::MissingParent { path, parent: linked, parent_path }
                if path == &hash_to_path(store.path(), tip)
                    && *linked == parent
                    && parent_path == &canonical
        ),
        "{missing:?}"
    );
}

#[test]
fn detects_corrupted_metadata_aggregate() {
    // test_verify_files_detects_corrupted_metadata
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 2, 1024);
    fs::write(
        store.path().join(".metadata").join("all"),
        b"corrupted_metadata",
    )
    .expect("overwrite the aggregate");

    let report = verify(store.path());
    assert!(!report.success());
    assert!(
        report
            .diagnostics()
            .iter()
            .any(|diagnostic| matches!(diagnostic, Diagnostic::RootsMismatch { .. })),
        "{:?}",
        report.diagnostics()
    );
}

#[test]
fn zero_filled_corruption_merges_whole_chunks() {
    // test_verify_files_reports_zero_filled_corruption. With a 256-byte
    // chunk size, zeroing 1000..2024 fully covers the three chunks at
    // 1024..1792, which must merge into one zero-filled region.
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 4096);
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    overwrite(file, 1000, &[0_u8; 1024]);

    let report = verify_chunked(store.path(), 256);
    assert!(!report.success());
    let [corruption] = &*report.corruption_reports().collect::<Vec<_>>() else {
        panic!("exactly one corruption report");
    };
    let zero_filled: Vec<_> = corruption
        .regions()
        .iter()
        .filter(|region| region.pattern() == CorruptionPattern::ZeroFilled)
        .collect();
    let [merged] = &*zero_filled else {
        panic!("one merged zero-filled region: {:?}", corruption.regions());
    };
    assert_eq!(merged.offset(), 1024);
    assert_eq!(merged.size(), 768);
}

#[test]
fn aligned_zeroed_block_is_reported_as_one_physical_chunk() {
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 3 * 4096);
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    overwrite(file, 4096, &[0_u8; 4096]);

    let report = verify(store.path());
    let [corruption] = &*report.corruption_reports().collect::<Vec<_>>() else {
        panic!("exactly one corruption report");
    };
    let [region] = corruption.regions() else {
        panic!("one aligned corruption region: {:?}", corruption.regions());
    };
    assert_eq!(region.offset(), 4096);
    assert_eq!(region.size(), 4096);
    assert_eq!(region.pattern(), CorruptionPattern::ZeroFilled);
    assert_eq!(corruption.total_corrupted_bytes(), 4096);
}

#[test]
fn repeated_byte_corruption_reports_the_value() {
    // test_verify_files_reports_repeated_byte_corruption
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 4096);
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    overwrite(file, 1500, &[0xFF; 1024]);

    let report = verify_chunked(store.path(), 512);
    assert!(!report.success());
    let [corruption] = &*report.corruption_reports().collect::<Vec<_>>() else {
        panic!("exactly one corruption report");
    };
    assert!(
        corruption.regions().iter().any(|region| matches!(
            region.pattern(),
            CorruptionPattern::RepeatedByte { value: 0xFF, .. }
        )),
        "{:?}",
        corruption.regions()
    );
}

#[test]
fn distinct_corruption_areas_yield_multiple_regions() {
    // Structured equivalent of
    // test_verify_files_generates_corruption_visualization: two separate
    // corrupted areas produce distinct regions with their own patterns
    // (the CLI tests cover bar rendering).
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 8192);
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    overwrite(file, 500, &[0_u8; 500]);
    overwrite(file, 7000, &[0xFF; 500]);

    let report = verify_chunked(store.path(), 256);
    let [corruption] = &*report.corruption_reports().collect::<Vec<_>>() else {
        panic!("exactly one corruption report");
    };
    assert!(
        corruption.regions().len() >= 2,
        "{:?}",
        corruption.regions()
    );
    let patterns: Vec<&str> = corruption
        .regions()
        .iter()
        .map(|region| region.pattern().name())
        .collect();
    assert!(patterns.contains(&"zero-filled"), "{patterns:?}");
    assert!(patterns.contains(&"repeated-byte"), "{patterns:?}");
}

// --- Additional error coverage ---------------------------------------

#[test]
fn extra_bytes_report_size_mismatch_and_region() {
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 4096);
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    let mut existing = fs::read(file).expect("data files are readable");
    existing.extend_from_slice(&[0xAB; 100]);
    fs::write(file, &existing).expect("append extra bytes");

    let report = verify(store.path());
    assert!(!report.success());
    let [size_mismatch, digest_mismatch] = report.diagnostics() else {
        panic!("exactly two diagnostics: {:?}", report.diagnostics());
    };
    assert!(matches!(
        size_mismatch,
        Diagnostic::SizeMismatch {
            expected: 4096,
            actual: 4196,
            ..
        }
    ));
    let Diagnostic::DigestMismatch { report: corruption } = digest_mismatch else {
        panic!("expected a digest mismatch: {digest_mismatch:?}");
    };
    assert_eq!(corruption.format(), Format::V3);
    assert_eq!(corruption.actual_digest(), Some(file_id(&existing)));
    assert_eq!(corruption.class(), CorruptionClass::Content);
    let [region] = corruption.regions() else {
        panic!("exactly one region: {:?}", corruption.regions());
    };
    assert_eq!(region.offset(), 4096);
    assert!(
        matches!(
            region.pattern(),
            CorruptionPattern::ExtraBytes {
                extra_count: 100,
                ..
            }
        ),
        "{:?}",
        region.pattern()
    );
}

#[test]
fn partial_header_is_an_invalid_header() {
    // A file shorter than 60 bytes cannot be validated further; the
    // short read surfaces as a truncated-header diagnostic, nothing
    // else (the size check runs only after the header parses).
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 4096);
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    truncate(file, 30);

    let report = verify(store.path());
    assert!(!report.success());
    let [diagnostic] = report.diagnostics() else {
        panic!("exactly one diagnostic: {:?}", report.diagnostics());
    };
    assert!(
        matches!(
            diagnostic,
            Diagnostic::InvalidHeader { source, .. } if source.is_truncated()
        ),
        "{diagnostic:?}"
    );
}

#[test]
fn nonzero_reserved_bytes_fail_verification() {
    // A self-consistent file (path matches the real
    // digest, valid checksum) with nonzero reserved bytes passes Python
    // `verify` but must fail the Rust verifier as an invalid header.
    let store = tempfile::tempdir().expect("create temp store");
    let seed = ContentSeed::from_bytes(*b"reserved-quirk!!");
    let mut bytes = clean_file_bytes(seed, 1024);
    bytes[55] = 0xFF; // Inside the reserved range; not checksummed.
    let digest = Digest::compute(&bytes);
    let path = hash_to_path(store.path(), digest);
    fs::create_dir_all(path.parent().expect("hash paths have parents"))
        .expect("create shard directories");
    fs::write(&path, &bytes).expect("write the file");
    write_roots_metadata(store.path(), &[&digest.to_hex()]);

    let report = verify(store.path());
    assert!(!report.success());
    let [diagnostic] = report.diagnostics() else {
        panic!("exactly one diagnostic: {:?}", report.diagnostics());
    };
    assert!(
        matches!(
            diagnostic,
            Diagnostic::InvalidHeader { source, .. } if source.is_reserved_not_zero()
        ),
        "{diagnostic:?}"
    );
}

#[test]
fn wrong_path_classifies_as_path_mismatch() {
    // Valid content stored under a different digest's path: zero
    // corrupted bytes, equal sizes, class path-mismatch; the copy is
    // also an orphan because nothing references its path digest.
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 512);
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    let bytes = fs::read(file).expect("data files are readable");
    let real_digest = file_id(&bytes);
    let mut hex = real_digest.to_hex();
    let flipped = if hex.starts_with('0') { "f" } else { "0" };
    hex.replace_range(0..1, flipped);
    let wrong_digest = Digest::from_hex(&hex).expect("still valid hex");
    let wrong_path = hash_to_path(store.path(), wrong_digest);
    fs::create_dir_all(wrong_path.parent().expect("hash paths have parents"))
        .expect("create shard directories");
    fs::write(&wrong_path, &bytes).expect("write the copy");

    let report = verify(store.path());
    assert!(!report.success());
    assert_eq!(report.files_checked(), 2);
    let [digest_mismatch, orphan] = report.diagnostics() else {
        panic!("exactly two diagnostics: {:?}", report.diagnostics());
    };
    let Diagnostic::DigestMismatch { report: corruption } = digest_mismatch else {
        panic!("expected a digest mismatch: {digest_mismatch:?}");
    };
    assert_eq!(corruption.class(), CorruptionClass::PathMismatch);
    assert_eq!(corruption.total_corrupted_bytes(), 0);
    assert_eq!(corruption.expected_digest(), wrong_digest);
    assert_eq!(corruption.actual_digest(), Some(real_digest));
    assert!(matches!(orphan, Diagnostic::OrphanedFile { path } if path == &wrong_path));
}

#[test]
fn stray_temp_file_is_loudly_reported() {
    // A leftover temporary in the store root never
    // matches the layout, so it is reported (and orphan-checked).
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 512);
    let stray = store.path().join("00000000000000001234abcd");
    fs::write(&stray, b"interrupted write").expect("write the stray file");

    let report = verify(store.path());
    assert!(!report.success());
    assert_eq!(report.files_checked(), 2);
    let [layout, orphan] = report.diagnostics() else {
        panic!("exactly two diagnostics: {:?}", report.diagnostics());
    };
    assert!(matches!(layout, Diagnostic::InvalidPathLayout { path } if path == &stray));
    assert!(matches!(orphan, Diagnostic::OrphanedFile { path } if path == &stray));
}

#[test]
fn missing_roots_directory_is_not_a_store() {
    // Python: "not a valid CAF store (missing .metadata/roots)".
    let store = tempfile::tempdir().expect("create temp store");
    fs::create_dir(store.path().join(".metadata")).expect("create .metadata only");
    let err = Verifier::new(store.path())
        .verify()
        .expect_err("a store without roots is invalid");
    assert!(err.is_not_a_store());
}

#[test]
fn missing_aggregate_is_unreadable_metadata() {
    // Python crashed with a FileNotFoundError traceback; the Rust
    // verifier reports the missing `.metadata/all` as a finding and still
    // checks every file (documented divergence, same failed outcome).
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 2, 512);
    let [first, _] = &*data_files(store.path()) else {
        panic!("exactly two data files are generated");
    };
    overwrite(first, 100, b"junk");
    let all_path = store.path().join(".metadata").join("all");
    fs::remove_file(&all_path).expect("delete the aggregate");

    let report = verify(store.path());
    assert!(!report.success());
    assert_eq!(report.files_checked(), 2);
    let [corruption, unreadable] = report.diagnostics() else {
        panic!("exactly two diagnostics: {:?}", report.diagnostics());
    };
    assert!(
        matches!(corruption, Diagnostic::DigestMismatch { report } if report.path() == first),
        "{corruption:?}"
    );
    assert!(
        matches!(
            unreadable,
            Diagnostic::UnreadableMetadata { path, source }
                if path == &all_path && source.kind() == io::ErrorKind::NotFound
        ),
        "{unreadable:?}"
    );
    assert_eq!(unreadable.severity(), Severity::Unreadable);
    assert_eq!(unreadable.path(), all_path);
}

#[test]
fn diagnostics_are_ordered_by_sorted_path() {
    // Report order is deterministic and byte-wise on the path.
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 3, 2048);
    let files = data_files(store.path());
    overwrite(&files[0], 100, b"junk");
    overwrite(&files[2], 100, b"junk");

    let report = verify(store.path());
    let reported: Vec<&Path> = report
        .corruption_reports()
        .map(caf_store::CorruptionReport::path)
        .collect();
    assert_eq!(reported, vec![files[0].as_path(), files[2].as_path()]);
}

#[test]
fn metadata_substring_in_the_store_path_changes_nothing() {
    // The Python implementation skipped every directory whose full path
    // merely contained the substring ".metadata" and would verify this
    // store trivially; Rust must verify its files normally.
    let base = tempfile::tempdir().expect("create temp dir");
    let store = base.path().join("backup.metadata-store");
    generate(&store, 3, 512);
    let report = verify(&store);
    assert!(report.success());
    assert_eq!(report.files_checked(), 3);
}

#[test]
fn nested_metadata_directory_is_not_skipped() {
    // Only the `.metadata` child of the store root is
    // special. A nested `.metadata` directory is walked and its files
    // are outside the layout, so they are loudly reported (Python
    // silently skipped them).
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 512);
    let nested = store.path().join("aa").join(".metadata");
    fs::create_dir_all(&nested).expect("create the nested directory");
    fs::write(nested.join("stowaway"), b"data").expect("write the nested file");

    let report = verify(store.path());
    assert!(!report.success());
    assert!(
        report.diagnostics().iter().any(|diagnostic| matches!(
            diagnostic,
            Diagnostic::InvalidPathLayout { path } if path == &nested.join("stowaway")
        )),
        "{:?}",
        report.diagnostics()
    );
}

#[cfg(unix)]
#[test]
fn unreadable_data_file_is_reported_and_the_rest_verified() {
    use std::os::unix::fs::PermissionsExt as _;

    // A file that cannot be opened is a finding, not the end of the run.
    // Its header, and so its parent link, is unknown: the file's parent
    // is a false orphan, exactly as for an invalid header, while its
    // child still finds it.
    let store = tempfile::tempdir().expect("create temp store");
    let generation = generate(store.path(), 3, 512);
    let middle = parent_of(store.path(), generation.chain_tip());
    let first = parent_of(store.path(), middle);
    let middle_path = hash_to_path(store.path(), middle);
    fs::set_permissions(&middle_path, fs::Permissions::from_mode(0o000)).expect("drop permissions");
    if fs::read(&middle_path).is_ok() {
        eprintln!("skipping: running with CAP_DAC_OVERRIDE (root)");
        return;
    }

    for jobs in [1, 4] {
        let snapshots = Arc::new(Mutex::new(Vec::new()));
        let reported = Arc::clone(&snapshots);
        let report = Verifier::new(store.path())
            .jobs(positive(jobs))
            .progress(move |snapshot| {
                reported.lock().expect("progress log").push(snapshot);
            })
            .verify()
            .expect("verification runs");
        assert!(!report.success(), "jobs {jobs}");
        assert_eq!(report.files_checked(), 3, "jobs {jobs}");
        let [unreadable, orphan] = report.diagnostics() else {
            panic!("jobs {jobs}: two diagnostics: {:?}", report.diagnostics());
        };
        assert!(
            matches!(
                unreadable,
                Diagnostic::UnreadableFile { path, source, report: None }
                    if path == &middle_path && source.kind() == io::ErrorKind::PermissionDenied
            ),
            "jobs {jobs}: {unreadable:?}"
        );
        assert_eq!(unreadable.severity(), Severity::Unreadable);
        assert!(
            matches!(
                orphan,
                Diagnostic::OrphanedFile { path } if path == &hash_to_path(store.path(), first)
            ),
            "jobs {jobs}: {orphan:?}"
        );
        assert_eq!(report.corruption_reports().count(), 0, "jobs {jobs}");

        // The unopened file's bytes still complete the progress total.
        let snapshots = snapshots.lock().expect("progress log");
        let last = snapshots.last().expect("a final snapshot");
        assert_eq!(last.total_bytes(), Some(3 * 512), "jobs {jobs}");
        assert_eq!(last.bytes_completed(), 3 * 512, "jobs {jobs}");
        assert_eq!(last.files_completed(), 3, "jobs {jobs}");
    }
    fs::set_permissions(&middle_path, fs::Permissions::from_mode(0o644))
        .expect("restore permissions");
}

#[cfg(unix)]
#[test]
fn unreadable_directory_is_reported_and_suppresses_dependent_checks() {
    use std::os::unix::fs::PermissionsExt as _;

    // Python's os.walk silently skipped unreadable directories, which
    // could verify nothing and still succeed; the Rust verifier reports
    // the directory instead (documented divergence). Every other file is
    // still checked, but the hidden file's child, its parent, and the
    // chain tip cannot be judged, so no missing-parent or orphan finding
    // is reported for them.
    let store = tempfile::tempdir().expect("create temp store");
    let generation = generate(store.path(), 8, 512);
    let middle = hash_to_path(
        store.path(),
        parent_of(
            store.path(),
            parent_of(store.path(), generation.chain_tip()),
        ),
    );
    let shard = middle
        .parent()
        .expect("data files live in shard directories");
    let hidden = data_files(store.path())
        .iter()
        .filter(|path| path.starts_with(shard))
        .count() as u64;
    fs::set_permissions(shard, fs::Permissions::from_mode(0o000)).expect("drop permissions");
    if fs::read_dir(shard).is_ok() {
        fs::set_permissions(shard, fs::Permissions::from_mode(0o755)).expect("restore");
        eprintln!("skipping: running with CAP_DAC_OVERRIDE (root)");
        return;
    }

    // A multi-job walk lists subtrees concurrently but reports the same
    // directory as the serial walk.
    for jobs in [1, 4] {
        let report = Verifier::new(store.path())
            .jobs(positive(jobs))
            .verify()
            .expect("verification runs");
        assert!(!report.success(), "jobs {jobs}");
        assert_eq!(report.files_checked(), 8 - hidden, "jobs {jobs}");
        let [unlisted] = report.diagnostics() else {
            panic!("jobs {jobs}: one diagnostic: {:?}", report.diagnostics());
        };
        assert!(
            matches!(
                unlisted,
                Diagnostic::UnreadableDirectory { path, source }
                    if path == shard && source.kind() == io::ErrorKind::PermissionDenied
            ),
            "jobs {jobs}: {unlisted:?}"
        );
        assert_eq!(unlisted.severity(), Severity::Unreadable);
    }
    fs::set_permissions(shard, fs::Permissions::from_mode(0o755)).expect("restore permissions");
}

#[test]
fn transient_directory_listing_failure_is_reported_by_every_walk() {
    // A listing that fails once is a finding even though listing the
    // directory again would succeed. Serial and parallel walks report the
    // same unlisted subtrees, in path order, and check every other file.
    let (generator, ctrl) = Generator::builder_mocked("/store");
    generator
        .max_files(8)
        .file_sizes(SizeChooser::fixed(512))
        .build()
        .generate()
        .expect("generation succeeds");
    let subtrees: Vec<PathBuf> = ctrl
        .paths()
        .into_iter()
        .filter(|path| path.parent() == Some(Path::new("/store")) && !path.ends_with(".metadata"))
        .collect();
    let [first, .., last] = &*subtrees else {
        panic!("the store has at least two subtrees: {subtrees:?}");
    };
    let files_below = |dirs: &[&PathBuf]| {
        mock_data_files(&ctrl)
            .iter()
            .filter(|path| dirs.iter().any(|dir| path.starts_with(dir)))
            .count() as u64
    };

    for failing in [vec![first], vec![last, first]] {
        let mut expected: Vec<&PathBuf> = failing.clone();
        expected.sort_unstable();
        for jobs in [1, 4] {
            ctrl.clear_failures();
            for path in &failing {
                ctrl.fail_once(path, io::ErrorKind::Other);
            }
            let report = ctrl
                .verifier("/store")
                .jobs(positive(jobs))
                .verify()
                .expect("verification runs");
            assert_eq!(
                report.files_checked(),
                8 - files_below(&failing),
                "jobs {jobs}"
            );
            let unlisted: Vec<&Path> = report
                .diagnostics()
                .iter()
                .map(|diagnostic| {
                    let Diagnostic::UnreadableDirectory { path, source } = diagnostic else {
                        panic!("jobs {jobs}: only unlisted directories: {diagnostic:?}");
                    };
                    assert_eq!(source.kind(), io::ErrorKind::Other);
                    path.as_path()
                })
                .collect();
            assert_eq!(unlisted, expected, "jobs {jobs}");
        }
    }
}

/// Data files in a mocked store, sorted byte-wise like the verifier's
/// walk.
fn mock_data_files(ctrl: &MockCtrl) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = ctrl
        .paths()
        .into_iter()
        .filter(|path| !path.starts_with("/store/.metadata") && ctrl.read_file(path).is_ok())
        .collect();
    files.sort_unstable_by(|a, b| {
        a.as_os_str()
            .as_encoded_bytes()
            .cmp(b.as_os_str().as_encoded_bytes())
    });
    files
}

/// Generates a one-chain mocked store at `/store` and returns its
/// controller and the chain's data files, from the chain root to the tip.
fn mock_chain(format: Format, files: u64, size: u64) -> (MockCtrl, Vec<PathBuf>) {
    let (generator, ctrl) = Generator::builder_mocked("/store");
    let generation = generator
        .format(format)
        .max_files(files)
        .file_sizes(SizeChooser::fixed(size))
        .build()
        .generate()
        .expect("generation succeeds");
    let mut chain = Vec::new();
    let mut digest = generation.chain_tip();
    while !digest.is_zero() {
        let path = hash_to_path(Path::new("/store"), digest);
        let bytes = ctrl.read_file(&path).expect("chain files exist");
        digest = Header::parse(&bytes)
            .expect("chain headers are valid")
            .parent();
        chain.push(path);
    }
    chain.reverse();
    (ctrl, chain)
}

/// Verifies the mocked store at `/store` with `jobs` workers.
fn verify_mocked(ctrl: &MockCtrl, jobs: usize) -> VerificationReport {
    ctrl.verifier("/store")
        .jobs(positive(jobs))
        .verify()
        .expect("verification runs")
}

/// The analysis chunk that holds `offset` at the default chunk size.
fn default_chunk_at(offset: u64) -> (u64, u64) {
    let chunk = caf_store::DEFAULT_ANALYSIS_CHUNK_SIZE.get() as u64;
    (offset / chunk * chunk, chunk)
}

#[test]
fn mid_file_read_failure_is_unreadable_with_a_corruption_report() {
    // A read error partway through a file with a valid header leaves its
    // identity unknown. Analysis still compares every readable chunk:
    // the failing chunk becomes an unreadable region, a corrupted chunk
    // elsewhere is still found, and the chain checks still run because
    // the header was read. Small files use whole-file reads; with eight
    // jobs, the 5 MiB file also gets within-file parallel reads.
    for format in [Format::V2, Format::V3] {
        for size in [64 * 1024, 5 * BLOCK_SIZE as u64 + 123] {
            let (ctrl, chain) = mock_chain(format, 3, 512);
            let generation = ctrl
                .generator("/store")
                .format(format)
                .max_files(1)
                .file_sizes(SizeChooser::fixed(size))
                .build()
                .generate()
                .expect("generation succeeds");
            let target = hash_to_path(Path::new("/store"), generation.chain_tip());
            let mut bytes = ctrl.read_file(&target).expect("the file exists");
            // Zero one chunk well away from the failing one.
            let zeroed = 3 * 4096;
            bytes[zeroed..zeroed + 4096].fill(0);
            ctrl.write_file(&target, bytes).expect("rewrite the file");
            // Only the large file reaches this offset.
            let failing = size - 1000;
            ctrl.fail_read_at(failing, io::ErrorKind::Other);

            let mut reports = Vec::new();
            for jobs in [1, 8] {
                let report = verify_mocked(&ctrl, jobs);
                assert_eq!(report.files_checked(), 4);
                let [diagnostic] = report.diagnostics() else {
                    panic!(
                        "{format:?} {size} jobs {jobs}: one diagnostic: {:?}",
                        report.diagnostics()
                    );
                };
                let Diagnostic::UnreadableFile {
                    path,
                    source,
                    report: Some(corruption),
                } = diagnostic
                else {
                    panic!("{format:?} {size} jobs {jobs}: {diagnostic:?}");
                };
                assert_eq!(path, &target);
                assert_eq!(source.kind(), io::ErrorKind::Other);
                assert_eq!(corruption.class(), CorruptionClass::Unreadable);
                assert_eq!(corruption.actual_digest(), None);
                assert_eq!(corruption.format(), format);
                let regions: Vec<(u64, u64, &str)> = corruption
                    .regions()
                    .iter()
                    .map(|region| (region.offset(), region.size(), region.pattern().name()))
                    .collect();
                let (chunk_offset, chunk_len) = default_chunk_at(failing);
                assert_eq!(
                    regions,
                    vec![
                        (zeroed as u64, 4096, "zero-filled"),
                        (
                            chunk_offset,
                            chunk_len.min(size - chunk_offset),
                            "unreadable"
                        ),
                    ],
                    "{format:?} {size} jobs {jobs}"
                );
                assert_eq!(corruption.total_corrupted_bytes(), 4096);
                assert_eq!(
                    corruption.unreadable_bytes(),
                    chunk_len.min(size - chunk_offset)
                );
                assert_eq!(report.corruption_reports().count(), 1);
                reports.push(corruption.clone());
            }
            assert_eq!(reports[0], reports[1], "{format:?} {size}");
            assert!(chain.iter().all(|path| path != &target));
        }
    }
}

#[test]
fn read_error_that_does_not_recur_leaves_a_report_without_regions() {
    // One failed positional read stops the identity pass, but rereading
    // for analysis succeeds and finds nothing wrong: the file is still
    // reported, because its identity was never confirmed.
    let (ctrl, chain) = mock_chain(Format::V2, 1, 5 * BLOCK_SIZE as u64);
    ctrl.fail_next_read_at(io::ErrorKind::Other);

    let report = verify_mocked(&ctrl, 4);
    let [
        Diagnostic::UnreadableFile {
            path,
            report: Some(corruption),
            ..
        },
    ] = report.diagnostics()
    else {
        panic!("one unreadable file: {:?}", report.diagnostics());
    };
    assert_eq!(path, &chain[0]);
    assert_eq!(corruption.class(), CorruptionClass::Unreadable);
    assert_eq!(corruption.regions(), []);
    assert_eq!(corruption.unreadable_bytes(), 0);

    // Without the failure, the same store is clean.
    assert!(verify_mocked(&ctrl, 4).success());
}

#[test]
fn unopenable_mid_chain_file_cascades_to_a_false_orphan() {
    // The mocked equivalent of a file that cannot be opened, independent
    // of permissions: only its parent link is lost.
    for format in [Format::V2, Format::V3] {
        let (ctrl, chain) = mock_chain(format, 3, 512);
        ctrl.fail(&chain[1], io::ErrorKind::PermissionDenied);
        for jobs in [1, 4] {
            let report = verify_mocked(&ctrl, jobs);
            assert_eq!(report.files_checked(), 3);
            let keys: Vec<String> = report.diagnostics().iter().map(diagnostic_key).collect();
            assert_eq!(
                keys,
                vec![
                    format!("unreadable {} PermissionDenied None", chain[1].display()),
                    format!("orphan {}", chain[0].display()),
                ],
                "{format:?} jobs {jobs}"
            );
        }
    }
}

#[test]
fn unlisted_directory_hides_a_parent_without_false_findings() {
    // The shard holding the middle file cannot be listed. Its child's
    // parent link points into that directory, so no missing parent is
    // reported, and no orphans are reported anywhere because the hidden
    // file might reference any of them.
    let (ctrl, chain) = mock_chain(Format::V3, 3, 512);
    let shard = chain[1].parent().expect("data files live in shards");
    ctrl.fail(shard, io::ErrorKind::Other);
    for jobs in [1, 4] {
        let report = verify_mocked(&ctrl, jobs);
        assert_eq!(report.files_checked(), 2);
        let keys: Vec<String> = report.diagnostics().iter().map(diagnostic_key).collect();
        assert_eq!(
            keys,
            vec![format!("unlisted {} Other", shard.display())],
            "jobs {jobs}"
        );
    }

    // A parent that is missing outside the unlisted directory is still
    // reported.
    let missing_parent = Digest::from_bytes([0x11; Digest::SIZE]);
    let bytes = chain_file_bytes(
        missing_parent,
        ContentSeed::from_bytes(*b"missing-parent!!"),
        512,
    );
    let child = hash_to_path(Path::new("/store"), Digest::compute(&bytes));
    ctrl.write_file(&child, bytes).expect("place the child");
    for jobs in [1, 4] {
        let report = verify_mocked(&ctrl, jobs);
        assert_eq!(report.files_checked(), 3);
        let keys: Vec<String> = report.diagnostics().iter().map(diagnostic_key).collect();
        assert_eq!(
            keys,
            vec![
                format!("unlisted {} Other", shard.display()),
                format!(
                    "parent {} {missing_parent} {}",
                    child.display(),
                    hash_to_path(Path::new("/store"), missing_parent).display()
                ),
            ],
            "jobs {jobs}"
        );
    }
}

#[test]
fn unlisted_directory_at_a_parents_own_path_does_not_hide_it() {
    // A directory that cannot be listed sits at the exact path of a
    // missing parent. A directory there means the parent file is not, so
    // the missing parent is still reported. Anything could be below the
    // directory, so orphans are still suppressed.
    let (ctrl, _chain) = mock_chain(Format::V2, 2, 512);
    let missing_parent = Digest::from_bytes([0x11; Digest::SIZE]);
    let bytes = chain_file_bytes(
        missing_parent,
        ContentSeed::from_bytes(*b"missing-parent!!"),
        512,
    );
    let child = hash_to_path(Path::new("/store"), Digest::compute(&bytes));
    ctrl.write_file(&child, bytes).expect("place the child");
    let parent_path = hash_to_path(Path::new("/store"), missing_parent);
    ctrl.create_dir_all(&parent_path)
        .expect("a directory takes the parent's path");
    ctrl.fail(&parent_path, io::ErrorKind::Other);
    for jobs in [1, 4] {
        let report = verify_mocked(&ctrl, jobs);
        assert_eq!(report.files_checked(), 3);
        let keys: Vec<String> = report.diagnostics().iter().map(diagnostic_key).collect();
        assert_eq!(
            keys,
            vec![
                format!("unlisted {} Other", parent_path.display()),
                format!(
                    "parent {} {missing_parent} {}",
                    child.display(),
                    parent_path.display()
                ),
            ],
            "jobs {jobs}"
        );
    }
}

#[test]
fn unlisted_store_root_checks_nothing_and_reports_only_the_root() {
    let (ctrl, _chain) = mock_chain(Format::V2, 3, 512);
    ctrl.fail("/store", io::ErrorKind::Other);
    for jobs in [1, 4] {
        let report = verify_mocked(&ctrl, jobs);
        assert!(!report.success());
        assert_eq!(report.files_checked(), 0);
        let keys: Vec<String> = report.diagnostics().iter().map(diagnostic_key).collect();
        assert_eq!(
            keys,
            vec!["unlisted /store Other".to_owned()],
            "jobs {jobs}"
        );
    }
}

#[cfg(unix)]
#[test]
fn unreadable_roots_directory_skips_only_the_marker_checks() {
    use std::os::unix::fs::PermissionsExt as _;

    // Without the marker names, the chain tip would look like an orphan
    // and the aggregate like a mismatch, so neither check runs. Every
    // file is still verified.
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 3, 512);
    let files = data_files(store.path());
    overwrite(&files[1], 100, b"junk");
    let roots = store.path().join(".metadata").join("roots");
    fs::set_permissions(&roots, fs::Permissions::from_mode(0o000)).expect("drop permissions");
    if fs::read_dir(&roots).is_ok() {
        fs::set_permissions(&roots, fs::Permissions::from_mode(0o755)).expect("restore");
        eprintln!("skipping: running with CAP_DAC_OVERRIDE (root)");
        return;
    }

    for jobs in [1, 4] {
        let report = Verifier::new(store.path())
            .jobs(positive(jobs))
            .verify()
            .expect("verification runs");
        assert_eq!(report.files_checked(), 3);
        let [unreadable, corruption] = report.diagnostics() else {
            panic!("jobs {jobs}: two diagnostics: {:?}", report.diagnostics());
        };
        assert!(
            matches!(
                unreadable,
                Diagnostic::UnreadableMetadata { path, source }
                    if path == &roots && source.kind() == io::ErrorKind::PermissionDenied
            ),
            "jobs {jobs}: {unreadable:?}"
        );
        assert!(
            matches!(corruption, Diagnostic::DigestMismatch { report } if report.path() == files[1]),
            "jobs {jobs}: {corruption:?}"
        );
    }
    fs::set_permissions(&roots, fs::Permissions::from_mode(0o755)).expect("restore permissions");
}

#[cfg(unix)]
#[test]
fn directory_symlink_contents_are_invisible() {
    // Directory symlinks are not followed; their contents
    // are neither verified nor orphan-checked.
    let base = tempfile::tempdir().expect("create temp dir");
    let store = base.path().join("store");
    generate(&store, 2, 512);
    let side = base.path().join("side");
    fs::create_dir(&side).expect("create the side directory");
    fs::write(side.join("junk"), b"not a caf file").expect("write junk");
    std::os::unix::fs::symlink(&side, store.join("linked")).expect("create the dir symlink");

    let report = verify(&store);
    assert!(report.success());
    assert_eq!(report.files_checked(), 2);
}

#[cfg(unix)]
#[test]
fn file_symlinks_are_followed() {
    // Symlinked files verify like regular files.
    let base = tempfile::tempdir().expect("create temp dir");
    let store = base.path().join("store");
    generate(&store, 1, 512);
    let [file] = &*data_files(&store) else {
        panic!("exactly one data file is generated");
    };
    let target = base.path().join("relocated");
    fs::rename(file, &target).expect("move the data file");
    std::os::unix::fs::symlink(&target, file).expect("create the file symlink");

    assert!(verify(&store).success());

    // Corruption behind the symlink is still detected.
    overwrite(&target, 100, b"junk");
    let report = verify(&store);
    assert!(!report.success());
    assert_eq!(report.corruption_reports().count(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_file_name_is_loudly_reported() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    // A non-UTF-8 file name inside the store cannot be hex and surfaces
    // as a layout diagnostic carrying the exact original bytes, never a
    // crash or a lossy conversion. Linux-only: APFS on macOS rejects
    // non-UTF-8 names with EILSEQ, so the fixture cannot exist there.
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 2, 512);
    assert!(verify(store.path()).success());

    let junk = store.path().join(OsStr::from_bytes(b"\xfe\xffjunk"));
    fs::write(&junk, b"data").expect("write the junk file");
    let report = verify(store.path());
    assert!(!report.success());
    let [layout, orphan] = report.diagnostics() else {
        panic!("exactly two diagnostics: {:?}", report.diagnostics());
    };
    assert!(matches!(layout, Diagnostic::InvalidPathLayout { path } if path == &junk));
    assert!(matches!(orphan, Diagnostic::OrphanedFile { path } if path == &junk));
}

#[test]
fn deleted_chains_report_missing_tips_in_digest_order() {
    for format in [Format::V2, Format::V3] {
        for surviving_files in [0, 2] {
            let store = tempfile::tempdir().expect("create temp store");
            let mut tips = Vec::new();
            for files in [1, 3] {
                let generated = Generator::builder(store.path())
                    .format(format)
                    .max_files(files)
                    .file_sizes(SizeChooser::fixed(512))
                    .build()
                    .generate()
                    .expect("generation succeeds");
                tips.push(generated.chain_tip());
            }
            assert!(verify(store.path()).success());
            for path in data_files(store.path()) {
                fs::remove_file(path).expect("delete both chains, preserving metadata");
            }
            generate(store.path(), surviving_files, 1024);
            tips.sort_unstable();

            let report = Verifier::new(store.path())
                .jobs(positive(1))
                .verify()
                .expect("verification runs");
            assert!(!report.success());
            assert_eq!(report.files_checked(), surviving_files);
            assert_eq!(report.diagnostics().len(), 2);
            for (diagnostic, expected) in report.diagnostics().iter().zip(tips) {
                let marker = store.path().join(".metadata/roots").join(expected.to_hex());
                assert!(matches!(
                    diagnostic,
                    Diagnostic::MissingChainTip { path, tip, tip_path }
                        if path == &marker && *tip == expected
                            && tip_path == &hash_to_path(store.path(), expected)
                ));
                assert_eq!(diagnostic.path(), marker);
                assert_eq!(diagnostic.severity(), Severity::Corruption);
            }
            assert_matches_serial(store.path(), &report, 8);
        }
    }
}

#[test]
fn chain_tip_must_exist_at_its_canonical_path() {
    let store = tempfile::tempdir().expect("create temp store");
    let generated = generate(store.path(), 1, 512);
    let tip = generated.chain_tip();
    let canonical = hash_to_path(store.path(), tip);
    let misplaced = store.path().join("nested").join(hash_to_relpath(tip));
    fs::create_dir_all(misplaced.parent().expect("hash paths have parents"))
        .expect("create nested shard directories");
    fs::rename(&canonical, &misplaced).expect("move the chain tip");

    let report = verify(store.path());
    assert!(!report.success());
    let [diagnostic] = report.diagnostics() else {
        panic!("expected one missing tip: {:?}", report.diagnostics());
    };
    assert!(
        matches!(diagnostic, Diagnostic::MissingChainTip { tip_path, .. }
        if tip_path == &canonical)
    );
    assert_matches_serial(store.path(), &report, 8);
}

#[test]
fn zero_file_store_verifies() {
    // The zero-file store (all-zero chain tip) is clean.
    let store = tempfile::tempdir().expect("create temp store");
    Generator::builder(store.path())
        .max_files(0)
        .build()
        .generate()
        .expect("generation succeeds");
    let report = verify(store.path());
    assert!(report.success());
    assert_eq!(report.files_checked(), 0);

    generate(store.path(), 2, 512);
    let report = verify(store.path());
    assert!(report.success(), "{:?}", report.diagnostics());
    assert_eq!(report.files_checked(), 2);
    assert_matches_serial(store.path(), &report, 8);
}

#[test]
fn default_analysis_chunk_size_matches_python() {
    // The default for --chunk-size is 4096.
    assert_eq!(caf_store::DEFAULT_ANALYSIS_CHUNK_SIZE.get(), 4096);
}

// --- Bounded parallel verification and the walk bound ----------------

/// Deterministic, backtrace-free rendering of a diagnostic for
/// serial-vs-parallel equality checks (`HeaderError`'s `Debug` output
/// includes a captured backtrace, which differs between otherwise
/// identical diagnostics when backtraces are enabled).
///
/// Read errors compare by kind: a mocked error's message names the
/// offset its read started at, and sequential and positional reads
/// cover a failing offset from different starts.
fn diagnostic_key(diagnostic: &Diagnostic) -> String {
    match diagnostic {
        Diagnostic::InvalidPathLayout { path } => format!("layout {}", path.display()),
        Diagnostic::InvalidHeader { path, source } => {
            format!("header {} {source}", path.display())
        }
        Diagnostic::SizeMismatch {
            path,
            expected,
            actual,
        } => format!("size {} {expected} {actual}", path.display()),
        Diagnostic::DigestMismatch { report } => format!(
            "digest {} {} {:?} {} {:?}",
            report.path().display(),
            report.expected_digest(),
            report.actual_digest(),
            report.actual_size(),
            report.regions(),
        ),
        Diagnostic::UnreadableFile {
            path,
            source,
            report,
        } => format!(
            "unreadable {} {:?} {:?}",
            path.display(),
            source.kind(),
            report,
        ),
        Diagnostic::UnreadableDirectory { path, source } => {
            format!("unlisted {} {:?}", path.display(), source.kind())
        }
        Diagnostic::UnreadableMetadata { path, source } => {
            format!("unreadable-metadata {} {:?}", path.display(), source.kind())
        }
        Diagnostic::MissingParent {
            path,
            parent,
            parent_path,
        } => format!(
            "parent {} {parent} {}",
            path.display(),
            parent_path.display()
        ),
        Diagnostic::OrphanedFile { path } => format!("orphan {}", path.display()),
        Diagnostic::RootsMismatch {
            path,
            stored,
            computed,
        } => format!("roots {} {stored:?} {computed}", path.display()),
        other => format!("{other:?}"),
    }
}

/// Verifies with `jobs` workers and requires a report identical to the
/// serial one: same counts, same success, same diagnostics in the same
/// order.
fn assert_matches_serial(store: &Path, serial: &VerificationReport, jobs: usize) {
    let parallel = Verifier::new(store)
        .jobs(positive(jobs))
        .verify()
        .expect("verification runs");
    assert_eq!(
        parallel.files_checked(),
        serial.files_checked(),
        "jobs {jobs}"
    );
    assert_eq!(parallel.success(), serial.success(), "jobs {jobs}");
    let serial_keys: Vec<String> = serial.diagnostics().iter().map(diagnostic_key).collect();
    let parallel_keys: Vec<String> = parallel.diagnostics().iter().map(diagnostic_key).collect();
    assert_eq!(parallel_keys, serial_keys, "jobs {jobs}");
}

#[test]
fn excessively_nested_directories_are_a_structured_error() {
    // The walk is iterative, and a pathologically nested tree yields a
    // structured error instead of a stack overflow.
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 512);
    let mut deep = store.path().join("zz");
    for _ in 0..70 {
        deep.push("d");
    }
    fs::create_dir_all(&deep).expect("create the nested directories");

    let err = Verifier::new(store.path())
        .verify()
        .expect_err("nesting beyond the walk bound is an error");
    assert!(err.is_excessive_nesting());
    assert!(!err.is_io());
    assert!(err.path().is_some());
    assert!(err.to_string().contains("nest more than"), "{err}");
}

#[test]
fn parallel_verification_matches_serial_on_a_clean_store() {
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 30, 2048);
    let serial = verify(store.path());
    assert!(serial.success());
    for jobs in [1, 2, 4, 8] {
        assert_matches_serial(store.path(), &serial, jobs);
    }
}

#[test]
fn parallel_verification_reports_exact_monotonic_progress() {
    let store = tempfile::tempdir().expect("create temp store");
    let file_size = 4 * BLOCK_SIZE as u64;
    generate(store.path(), 3, file_size);
    let snapshots = Arc::new(Mutex::new(Vec::new()));
    let reported = Arc::clone(&snapshots);

    let report = Verifier::new(store.path())
        .jobs(positive(4))
        .progress(move |snapshot| {
            reported.lock().expect("progress log").push(snapshot);
        })
        .verify()
        .expect("verification runs");
    assert!(report.success());

    let snapshots = snapshots.lock().expect("progress log");
    let first = snapshots.first().expect("an initial snapshot");
    assert_eq!(first.bytes_completed(), 0);
    assert_eq!(first.files_completed(), 0);
    assert_eq!(first.total_bytes(), Some(3 * file_size));
    assert_eq!(first.total_files(), Some(3));
    let last = snapshots.last().expect("a final snapshot");
    assert_eq!(last.bytes_completed(), 3 * file_size);
    assert_eq!(last.files_completed(), 3);
    assert!(
        snapshots.len() > 5,
        "large files report block-level updates"
    );
    assert!(snapshots.windows(2).all(|pair| {
        pair[0].bytes_completed() <= pair[1].bytes_completed()
            && pair[0].files_completed() <= pair[1].files_completed()
    }));
}

/// A stray file whose path is not a store layout is counted by the
/// preliminary byte total, so its bytes must also complete: otherwise a
/// finished run would end short of 100% and skew percentages and ETAs
/// throughout.
#[test]
fn stray_file_bytes_complete_the_progress_totals() {
    let store = tempfile::tempdir().expect("create temp store");
    let file_size = 512_u64;
    generate(store.path(), 1, file_size);
    let stray = store.path().join("leftover-temporary");
    let stray_size = 4096_usize;
    fs::write(&stray, vec![0x5A; stray_size]).expect("write the stray file");
    let snapshots = Arc::new(Mutex::new(Vec::new()));
    let reported = Arc::clone(&snapshots);

    let report = Verifier::new(store.path())
        .progress(move |snapshot| {
            reported.lock().expect("progress log").push(snapshot);
        })
        .verify()
        .expect("verification runs");
    assert!(!report.success(), "the stray file is diagnosed");

    let snapshots = snapshots.lock().expect("progress log");
    let last = snapshots.last().expect("a final snapshot");
    let total = file_size + stray_size as u64;
    assert_eq!(last.total_bytes(), Some(total));
    assert_eq!(last.bytes_completed(), total);
    assert_eq!(last.total_files(), Some(2));
    assert_eq!(last.files_completed(), 2);
}

#[test]
fn within_file_digest_and_analysis_match_serial_across_boundaries() {
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 9 * BLOCK_SIZE as u64 + 1);
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    // Cross both kinds of boundary: CAF blocks begin at absolute 1 MiB
    // offsets, while verification segments begin after the 60-byte
    // header. The non-divisor analysis chunk also crosses both rather
    // than accidentally splitting there.
    overwrite(file, BLOCK_SIZE as u64 - 17, &[0xA5; 64]);
    overwrite(
        file,
        HEADER_SIZE as u64 + 4 * BLOCK_SIZE as u64 - 19,
        &[0x5A; 80],
    );
    let chunk_size = positive(70_001);
    let serial = Verifier::new(store.path())
        .analysis_chunk_size(chunk_size)
        .verify()
        .expect("serial verification runs");
    assert!(!serial.success());

    for jobs in [2, 4, 8, 16] {
        let parallel = Verifier::new(store.path())
            .analysis_chunk_size(chunk_size)
            .jobs(positive(jobs))
            .verify()
            .expect("parallel verification runs");
        let serial_keys: Vec<String> = serial.diagnostics().iter().map(diagnostic_key).collect();
        let parallel_keys: Vec<String> =
            parallel.diagnostics().iter().map(diagnostic_key).collect();
        assert_eq!(parallel_keys, serial_keys, "jobs {jobs}");
    }
}

#[test]
fn parallel_verification_matches_serial_on_a_corrupted_store() {
    // One store with every diagnostic family at once: content
    // corruption, truncation, an invalid header, a stray temp file, a
    // wrong-path copy, a broken chain (missing parent plus orphan), and
    // a bad chain-tip aggregate.
    let store = tempfile::tempdir().expect("create temp store");
    let generation = generate(store.path(), 12, 2048);
    let files = data_files(store.path());
    let victim = hash_to_path(
        store.path(),
        parent_of(store.path(), generation.chain_tip()),
    );
    let fixtures: Vec<&PathBuf> = files
        .iter()
        .filter(|path| *path != &victim)
        .take(4)
        .collect();
    let [content_file, truncated_file, copy_file, invalid_header] = &*fixtures else {
        panic!("enough generated files remain for every corruption fixture");
    };
    overwrite(content_file, 100, b"corrupt_data");
    truncate(truncated_file, 1024);
    overwrite(invalid_header, 55, &[0x01]);
    fs::write(store.path().join("00000000000000005678cdef"), b"stray").expect("write the stray");
    let copy_bytes = fs::read(copy_file).expect("data files are readable");
    let real_digest = file_id(&copy_bytes);
    let mut hex = real_digest.to_hex();
    let flipped = if hex.starts_with('0') { "f" } else { "0" };
    hex.replace_range(0..1, flipped);
    let wrong_digest = Digest::from_hex(&hex).expect("still valid hex");
    let wrong_path = hash_to_path(store.path(), wrong_digest);
    fs::create_dir_all(wrong_path.parent().expect("hash paths have parents"))
        .expect("create shard directories");
    fs::write(&wrong_path, &copy_bytes).expect("write the copy");
    fs::remove_file(victim).expect("delete the mid-chain file");
    fs::write(store.path().join(".metadata/all"), b"bad").expect("damage the aggregate");

    let serial = verify(store.path());
    assert!(!serial.success());
    assert!(
        serial.diagnostics().len() >= 6,
        "{:?}",
        serial.diagnostics()
    );
    for jobs in [1, 2, 4, 8, 32] {
        assert_matches_serial(store.path(), &serial, jobs);
    }
}

#[test]
fn parallel_verification_is_deterministic_under_uneven_load() {
    // Per-file cost varies widely (multi-megabyte files among tiny ones),
    // so workers finish out of order. Repeated parallel runs must still
    // reproduce the serial report exactly.
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 3, 4 * 1024 * 1024);
    generate(store.path(), 30, 4096);
    let files = data_files(store.path());
    let large: Vec<&PathBuf> = files
        .iter()
        .filter(|file| fs::metadata(file).expect("data files are readable").len() > 1024 * 1024)
        .collect();
    let small: Vec<&PathBuf> = files
        .iter()
        .filter(|file| fs::metadata(file).expect("data files are readable").len() <= 4096)
        .collect();
    overwrite(large[0], 2000, &[0xAA; 100]);
    overwrite(small[0], 100, b"junk");
    overwrite(small[10], 100, b"junk");

    let serial = verify(store.path());
    assert!(!serial.success());
    for _ in 0..5 {
        assert_matches_serial(store.path(), &serial, 8);
    }
}

#[cfg(unix)]
#[test]
fn parallel_runs_report_unreadable_and_corrupted_files_like_serial() {
    use std::os::unix::fs::PermissionsExt as _;

    // An unreadable file no longer stops a run, so the corruption in
    // other files is still reported, and parallel runs report the same
    // findings as the serial run regardless of worker completion order.
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 8, 512);
    let files = data_files(store.path());
    overwrite(&files[1], 100, b"junk");
    overwrite(&files[6], 100, b"junk");
    fs::set_permissions(&files[4], fs::Permissions::from_mode(0o000)).expect("drop permissions");
    if fs::read(&files[4]).is_ok() {
        eprintln!("skipping: running with CAP_DAC_OVERRIDE (root)");
        return;
    }

    let serial = verify(store.path());
    assert_eq!(serial.files_checked(), 8);
    let reported: Vec<&Path> = serial
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity() != Severity::Orphan)
        .map(Diagnostic::path)
        .collect();
    assert_eq!(
        reported,
        vec![files[1].as_path(), files[4].as_path(), files[6].as_path()]
    );
    assert!(matches!(
        serial.diagnostics()[1],
        Diagnostic::UnreadableFile { report: None, .. }
    ));
    for jobs in [1, 2, 4, 8] {
        assert_matches_serial(store.path(), &serial, jobs);
    }
    fs::set_permissions(&files[4], fs::Permissions::from_mode(0o644)).expect("restore permissions");
}

#[test]
fn reserved_byte_flip_in_a_genuine_file_is_an_invalid_header() {
    // Flipping a reserved byte of a genuine generated file fails the
    // legacy Python implementation as PATH MISMATCH (content valid).
    // Rust rejects the invalid version 2 header before hashing.
    let store = tempfile::tempdir().expect("create temp store");
    generate(store.path(), 1, 1024);
    let [file] = &*data_files(store.path()) else {
        panic!("exactly one data file is generated");
    };
    overwrite(file, 55, &[0x01]); // The reserved range is bytes 52..60.

    let report = verify(store.path());
    assert!(!report.success());
    let [diagnostic] = report.diagnostics() else {
        panic!("exactly one diagnostic: {:?}", report.diagnostics());
    };
    assert!(
        matches!(
            diagnostic,
            Diagnostic::InvalidHeader { path, source }
                if path == file && source.is_reserved_not_zero()
        ),
        "{diagnostic:?}"
    );
}

#[test]
fn reserved_byte_mid_chain_file_cascades_to_a_false_orphan() {
    // A hand-crafted mid-chain file with
    // nonzero reserved bytes fails as an invalid header, so its parent
    // link is never read and the parent is additionally reported as a
    // false orphan. The legacy Python implementation accepted this
    // malformed store because it did not validate reserved bytes.
    let store = tempfile::tempdir().expect("create temp store");
    let parent_digest = place_file(
        store.path(),
        &clean_file_bytes(ContentSeed::from_bytes(*b"cascade-parent!!"), 512),
    );
    let mut tip_bytes = chain_file_bytes(
        parent_digest,
        ContentSeed::from_bytes(*b"cascade-tip-file"),
        512,
    );
    tip_bytes[55] = 0xFF; // Reserved range; not covered by the checksum.
    let tip_digest = place_file(store.path(), &tip_bytes);
    write_roots_metadata(store.path(), &[&tip_digest.to_hex()]);

    let report = verify(store.path());
    assert!(!report.success());
    assert_eq!(report.files_checked(), 2);
    let [header, orphan] = report.diagnostics() else {
        panic!("exactly two diagnostics: {:?}", report.diagnostics());
    };
    assert!(
        matches!(
            header,
            Diagnostic::InvalidHeader { path, source }
                if path == &hash_to_path(store.path(), tip_digest)
                    && source.is_reserved_not_zero()
        ),
        "{header:?}"
    );
    assert!(
        matches!(
            orphan,
            Diagnostic::OrphanedFile { path }
                if path == &hash_to_path(store.path(), parent_digest)
        ),
        "{orphan:?}"
    );
}

mod properties {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        /// Any in-place content corruption is detected with a region
        /// covering the corrupted offset, at any analysis chunk size.
        #[test]
        fn content_corruption_is_always_detected(
            file_size in 100_u64..4096,
            offset_fraction in 0.0_f64..1.0,
            corrupt_len in 1_usize..32,
            chunk_size in prop_oneof![Just(64_usize), Just(512), Just(4096)],
        ) {
            let store = tempfile::tempdir().expect("create temp store");
            generate(store.path(), 1, file_size);
            let [file] = &*data_files(store.path()) else {
                panic!("exactly one data file is generated");
            };

            let content_len = file_size - HEADER_SIZE as u64;
            #[expect(
                clippy::cast_precision_loss,
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "test sizes are tiny"
            )]
            let offset = HEADER_SIZE as u64 + (offset_fraction * (content_len - 1) as f64) as u64;
            let take = corrupt_len.min(usize::try_from(file_size - offset).expect("fits"));

            // XOR the range so every corrupted byte is guaranteed to
            // differ from the deterministic stream.
            let mut bytes = fs::read(file).expect("data files are readable");
            let end = usize::try_from(offset).expect("fits") + take;
            for byte in &mut bytes[usize::try_from(offset).expect("fits")..end] {
                *byte ^= 0xFF;
            }
            fs::write(file, &bytes).expect("write the corruption");

            let report = verify_chunked(store.path(), chunk_size);
            prop_assert!(!report.success());
            let reports: Vec<_> = report.corruption_reports().collect();
            prop_assert_eq!(reports.len(), 1);
            let corruption = reports[0];
            prop_assert_eq!(corruption.class(), CorruptionClass::Content);
            prop_assert!(
                corruption
                    .regions()
                    .iter()
                    .any(|region| region.offset() <= offset && offset < region.end()),
                "regions {:?} must cover offset {}",
                corruption.regions(),
                offset,
            );
        }
    }
}
