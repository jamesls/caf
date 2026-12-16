//! Store verification: file, parent, root, and orphan checks.
//!
//! [`Verifier`] walks data files in sorted order. Only the
//! `.metadata` directory that is a direct child of the store root is
//! skipped. Directory symlinks are not followed, while file symlinks are.
//! Header validation uses the shared
//! [`Header::parse`] implementation, which validates version dispatch,
//! the format-specific checksum and descriptor, and the minimum length.
//!
//! Clean files cost one complete read: header parse, size check, and a
//! version-specific identity pass. CAF v2 uses ordered BLAKE2b-160; CAF v3
//! computes physical-block Merkle leaves and checks canonical content in the
//! same pass. Expected v2 content is regenerated for
//! [corruption analysis](crate::CorruptionReport) only after its digest fails.
//! Results are structured ([`VerificationReport`], [`Diagnostic`]); nothing
//! here prints or renders.
//!
//! Read failures never stop a run. A data file that cannot be opened or
//! read, a store directory that cannot be listed, and store metadata that
//! cannot be read each become an [`UNREADABLE`](Severity::Unreadable)
//! diagnostic, and every other file is still checked. A file whose header
//! is valid but whose content cannot be read gets the same corruption
//! analysis as a digest mismatch, with the bytes that fail again on a
//! reread marked [`unreadable`](crate::CorruptionPattern::Unreadable).
//! Checks that need what could not be read are skipped rather than
//! guessed: an unlisted directory suppresses every orphan finding and any
//! missing-parent or missing-tip finding for a path below it, and
//! unreadable chain-tip markers suppress the orphan, missing-tip, and
//! aggregate checks. A v3 file too large for the verifier to allocate its
//! file ID state is not a read failure: its content is reported unchecked
//! ([`Diagnostic::UncheckedContent`]) without being read.
//!
//! [`Verifier::jobs`] is a global verification-worker budget. The
//! directory walk lists the root's subtrees concurrently. Contended
//! stores use the file pipeline, where a slow file never holds back the
//! other workers; when lanes outnumber unstarted files, spare lanes read
//! and analyze segments within large files. Serial and parallel runs
//! produce identical reports: per-file work is order-independent, and
//! collectors fold results back in sorted file order before the
//! store-level checks run. A worker thread the OS refuses narrows a stage
//! to the threads that did start, down to the calling thread alone;
//! thread-resource pressure never fails a run.

use std::backtrace::Backtrace;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::fmt::{self, Display, Formatter};
use std::io::{self, Read};
use std::num::NonZeroUsize;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

use caf_format::{
    BLOCK_SIZE, Digest, Format, HEADER_SIZE, Hasher, Header, HeaderError, MetadataDigest,
    MetadataHasher, hash_to_path, hash_to_relpath, parse_hash_from_path,
};

use crate::analysis::{self, CorruptionReport, read_full};
use crate::env::{DirEntry, Env, FileHandle};
use crate::metadata::{ALL_FILE, METADATA_DIR, ROOTS_DIR};
use crate::progress::{FileProgress, OperationProgress, ProgressCallback, ProgressTracker};
use crate::{MAX_JOBS, default_jobs, parallel_verify, pipeline};

/// Default corruption-analysis chunk size in bytes.
pub const DEFAULT_ANALYSIS_CHUNK_SIZE: NonZeroUsize = NonZeroUsize::new(4096).unwrap();

/// Largest corruption-analysis chunk size honored, in bytes (64 MiB).
///
/// A resource bound rather than a semantic one: analysis allocates two
/// buffers of this size at most, and granularity this coarse already
/// tells a reader nothing. [`Verifier::analysis_chunk_size`] clamps
/// larger requests instead of attempting the allocation.
pub const MAX_ANALYSIS_CHUNK_SIZE: NonZeroUsize = NonZeroUsize::new(64 * 1024 * 1024).unwrap();

/// Directories nested more than this many levels below the store root
/// stop the walk with a structured error.
///
/// Valid stores are three levels deep (`aa/bb/cc`); the bound exists so
/// a pathological tree yields [`VerifyError::is_excessive_nesting`]
/// instead of unbounded work or a stack overflow.
const MAX_WALK_DEPTH: usize = 64;

/// Verifies every file and the metadata of a CAF store.
///
/// This is a configuration builder: set the optional analysis chunk
/// size and worker count, then call [`Verifier::verify`]. Verification
/// never modifies the store.
///
/// # Examples
///
/// ```
/// use caf_store::{Generator, SizeChooser, Verifier};
///
/// let store = tempfile::tempdir()?;
/// Generator::builder(store.path())
///     .max_files(2)
///     .file_sizes(SizeChooser::fixed(1024))
///     .build()
///     .generate()?;
///
/// let report = Verifier::new(store.path()).verify()?;
/// assert!(report.success());
/// assert_eq!(report.files_checked(), 2);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Verifier {
    env: Env,
    root: PathBuf,
    analysis_chunk_size: NonZeroUsize,
    jobs: NonZeroUsize,
    progress: Option<ProgressCallback>,
}

impl Verifier {
    /// Creates a verifier for the store at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::with_env(Env::native(), root)
    }

    /// Creates a verifier that reads an in-memory filesystem, plus the
    /// controller that seeds and inspects it.
    ///
    /// Nothing reaches the real filesystem: seed a store through the
    /// returned [`MockCtrl`](crate::MockCtrl) (or generate one with
    /// [`Generator::builder_mocked`](crate::Generator::builder_mocked) and pass
    /// its controller's store on), then verify it. The mocked
    /// filesystem is thread-safe, so [`Verifier::jobs`] works as usual.
    #[cfg(feature = "test-util")]
    #[must_use]
    pub fn new_mocked(root: impl Into<PathBuf>) -> (Self, crate::MockCtrl) {
        let (env, ctrl) = Env::mocked();
        (Self::with_env(env, root), ctrl)
    }

    pub(crate) fn with_env(env: Env, root: impl Into<PathBuf>) -> Self {
        Self {
            env,
            root: root.into(),
            analysis_chunk_size: DEFAULT_ANALYSIS_CHUNK_SIZE,
            jobs: default_jobs(),
            progress: None,
        }
    }

    /// Compares corrupted files against regenerated content in chunks of
    /// `bytes` (default [`DEFAULT_ANALYSIS_CHUNK_SIZE`]).
    ///
    /// Chunks are aligned to absolute file offsets. Smaller chunks give
    /// finer-grained corruption regions. The chunk size never affects
    /// whether verification succeeds, only the granularity of
    /// [`CorruptionReport`] regions. Values above
    /// [`MAX_ANALYSIS_CHUNK_SIZE`] clamp to it. The CLI rejects values
    /// below one as a usage error.
    #[must_use]
    pub fn analysis_chunk_size(mut self, bytes: NonZeroUsize) -> Self {
        self.analysis_chunk_size = bytes.min(MAX_ANALYSIS_CHUNK_SIZE);
        self
    }

    /// Sets the store-wide verification worker limit.
    ///
    /// The default is [`default_jobs`]. Different files run concurrently.
    /// When the worker budget exceeds
    /// the remaining file count, large files receive spare workers for
    /// positional reads and corruption analysis. The report is identical
    /// to a serial run: results are folded back in sorted file order and
    /// store-level checks run after every file. Peak memory grows with the
    /// worker count: each worker checks v3 blocks in batches, with two
    /// buffers of up to 8 MiB each on CPUs with AVX-512 (4 MiB with AVX2,
    /// one block otherwise). A v3 file also keeps a transient 32-byte
    /// Merkle leaf for each 1 MiB block. Every file's outcome is kept for
    /// the store-level checks at any count; outcomes that finish ahead of
    /// a slow file wait for it in that same form. Values above
    /// [`MAX_JOBS`] clamp to it. The CLI rejects values below one as a
    /// usage error. The count is a budget, not a demand: if the OS refuses
    /// a worker thread, verification proceeds on the threads that did
    /// start — down to the calling thread alone — instead of failing.
    #[must_use]
    pub fn jobs(mut self, count: NonZeroUsize) -> Self {
        self.jobs = count.min(MAX_JOBS);
        self
    }

    /// Reports byte and file progress while verification runs.
    ///
    /// The callback may run on any verification worker thread and should
    /// return quickly. It receives an initial zero snapshot, block-level
    /// updates while large files are read, and a snapshot after each
    /// completed file. Omitting a callback does not add a preliminary file
    /// size scan and has no effect on the report.
    #[must_use]
    pub fn progress(mut self, report: impl Fn(OperationProgress) + Send + Sync + 'static) -> Self {
        self.progress = Some(ProgressCallback::new(report));
        self
    }

    /// Verifies the store and returns the structured report.
    ///
    /// Diagnostics appear in deterministic order: an unreadable
    /// chain-tip directory, then unlisted store directories (byte-wise on
    /// the path), then per-file findings in sorted data-file order (also
    /// byte-wise), orphaned files in the same order, missing chain tips in
    /// digest order, and finally the chain-tip aggregate check. The order
    /// does not depend on the [`Verifier::jobs`] count.
    ///
    /// Read failures are findings, not errors: an unreadable file,
    /// directory, or metadata entry becomes a
    /// [`Severity::Unreadable`] diagnostic and the run continues. See the
    /// variants of [`Diagnostic`] for which checks each one skips.
    ///
    /// # Errors
    ///
    /// Returns a [`VerifyError`] when the store root has no
    /// `.metadata/roots` directory, when checking for that directory fails
    /// (so the path cannot be shown to be a store), or when store
    /// directories nest deeper than the walk supports. Detected
    /// corruption and read failures are never errors: they are reported
    /// through [`VerificationReport::diagnostics`].
    pub fn verify(&self) -> Result<VerificationReport, VerifyError> {
        let roots_dir = self.root.join(METADATA_DIR).join(ROOTS_DIR);
        match self.env.metadata(&roots_dir) {
            Ok(metadata) if metadata.is_dir() => {}
            // Absent, or present as something other than a directory:
            // this is what makes a path "not a store". Any other
            // failure is a filesystem error and keeps its cause.
            Ok(_) => return Err(self.not_a_store()),
            Err(err) if is_absent(&err) => return Err(self.not_a_store()),
            Err(source) => {
                return Err(VerifyError::io(
                    "reading the chain-tip directory",
                    &roots_dir,
                    source,
                ));
            }
        }
        let mut diagnostics = Vec::new();
        // Unknown marker names leave no basis for the orphan, missing-tip,
        // or aggregate checks, so those are skipped below.
        let root_markers = match read_marker_names(&self.env, &roots_dir) {
            Ok(names) => Some(names),
            Err(source) => {
                diagnostics.push(Diagnostic::UnreadableMetadata {
                    path: roots_dir,
                    source,
                });
                None
            }
        };
        let marker_set = root_markers.as_deref().map(marker_digests);

        let Walk { files, unlisted } = collect_data_files(&self.env, &self.root, self.jobs)?;
        let unlisted_dirs: HashSet<PathBuf> = unlisted.iter().map(|dir| dir.path.clone()).collect();
        diagnostics.extend(
            unlisted.into_iter().map(|UnlistedDir { path, source }| {
                Diagnostic::UnreadableDirectory { path, source }
            }),
        );
        let files_checked = files.len() as u64;
        let total_bytes = self.progress.as_ref().map(|_callback| {
            files.iter().fold(0_u64, |total, path| {
                let size = self.env.metadata(path).map_or(0, crate::env::Metadata::len);
                total.saturating_add(size)
            })
        });
        let progress =
            ProgressTracker::new(self.progress.clone(), total_bytes, Some(files_checked));
        let mut checks = StoreChecks::new(files.len());
        let analysis_memory = analysis::AnalysisMemory::new();

        if self.jobs == NonZeroUsize::MIN {
            let mut scratch = parallel_verify::ScanBuffers::new();
            for path in files {
                checks.absorb(self.validate_file(
                    path,
                    1,
                    &mut scratch,
                    &analysis_memory,
                    &progress,
                ));
            }
        } else {
            self.validate_files_parallel(&files, &mut checks, &analysis_memory, &progress);
        }

        diagnostics.append(&mut checks.into_diagnostics(
            marker_set.as_ref(),
            &self.root,
            &unlisted_dirs,
        ));
        if let Some(root_markers) = root_markers {
            self.check_roots_aggregate(root_markers, &mut diagnostics);
        }

        Ok(VerificationReport {
            files_checked,
            diagnostics,
        })
    }

    fn not_a_store(&self) -> VerifyError {
        VerifyError::new(VerifyErrorKind::NotAStore {
            root: self.root.clone(),
        })
    }

    /// Runs the contended file pipeline, then lends all lanes across the
    /// final set of fewer-than-`jobs` files. The prefix keeps persistent
    /// worker buffers and performs no metadata planning, preserving the
    /// small-file path; tail outcomes are still folded in path order.
    fn validate_files_parallel(
        &self,
        files: &[PathBuf],
        checks: &mut StoreChecks,
        analysis_memory: &analysis::AnalysisMemory,
        progress: &ProgressTracker,
    ) {
        let jobs = self.jobs.get();
        let contended = parallel_verify::contended_prefix_len(files.len(), jobs);

        if contended > 0 {
            self.validate_contended_files(&files[..contended], checks, analysis_memory, progress);
        }
        self.validate_tail_files(&files[contended..], checks, analysis_memory, progress);
    }

    /// The file-level regime: fixed workers and no length planning. A
    /// worker on a large file holds back only collection; the others keep
    /// claiming files.
    fn validate_contended_files(
        &self,
        files: &[PathBuf],
        checks: &mut StoreChecks,
        analysis_memory: &analysis::AnalysisMemory,
        progress: &ProgressTracker,
    ) {
        // File validation reports every failure as a diagnostic, so no
        // task can cancel the run.
        let Ok(()) = pipeline::run(
            files.len(),
            self.jobs,
            || {
                let mut scratch = parallel_verify::ScanBuffers::new();
                move |index: usize| {
                    Ok::<_, Infallible>(self.validate_file(
                        files[index].clone(),
                        1,
                        &mut scratch,
                        analysis_memory,
                        progress,
                    ))
                }
            },
            |outcome| checks.absorb(outcome),
        );
    }

    /// Plans and runs the remaining files when the free lanes outnumber
    /// them. A failed planning metadata read deliberately gives that file
    /// width one; normal validation then reports the failure itself.
    fn validate_tail_files(
        &self,
        files: &[PathBuf],
        checks: &mut StoreChecks,
        analysis_memory: &analysis::AnalysisMemory,
        progress: &ProgressTracker,
    ) {
        if files.is_empty() {
            return;
        }
        let lengths: Vec<u64> = files
            .iter()
            .map(|path| self.env.metadata(path).map_or(0, crate::env::Metadata::len))
            .collect();
        let widths = parallel_verify::allocate_widths(&lengths, self.jobs.get());
        let mut start_order: Vec<usize> = (0..files.len()).collect();
        start_order.sort_unstable_by(|&left, &right| {
            lengths[right]
                .cmp(&lengths[left])
                .then_with(|| left.cmp(&right))
        });

        let (sender, receiver) = mpsc::channel();
        // One file group's whole task, shared by the spawned path and
        // the inline fallback when the OS refuses a thread.
        let run_group = |index: usize, sender: &mpsc::Sender<TailMessage>| {
            let result = panic::catch_unwind(AssertUnwindSafe(|| {
                let mut scratch = parallel_verify::ScanBuffers::new();
                self.validate_file(
                    files[index].clone(),
                    widths[index],
                    &mut scratch,
                    analysis_memory,
                    progress,
                )
            }));
            let message = match result {
                Ok(outcome) => TailMessage::Outcome { index, outcome },
                Err(payload) => TailMessage::Panic(payload),
            };
            let _ignored = sender.send(message);
        };
        let (mut outcomes, panic_payload) = thread::scope(|scope| {
            for index in start_order {
                let group_sender = sender.clone();
                let run_group = &run_group;
                let spawned = thread::Builder::new()
                    .spawn_scoped(scope, move || run_group(index, &group_sender));
                if spawned.is_err() {
                    // The OS refused a thread; run this file's group on
                    // the calling thread so resource pressure degrades
                    // to serial work instead of a panic.
                    run_group(index, &sender);
                }
            }
            drop(sender);

            let mut outcomes = BTreeMap::new();
            let mut panic_payload = None;
            for message in receiver {
                match message {
                    TailMessage::Outcome { index, outcome } => {
                        outcomes.insert(index, outcome);
                    }
                    TailMessage::Panic(payload) => {
                        if panic_payload.is_none() {
                            panic_payload = Some(payload);
                        }
                    }
                }
            }
            (outcomes, panic_payload)
        });

        if let Some(payload) = panic_payload {
            panic::resume_unwind(payload);
        }
        for index in 0..files.len() {
            checks.absorb(
                outcomes
                    .remove(&index)
                    .expect("every tail group returns an outcome unless it panics"),
            );
        }
    }

    /// Validates one data file and returns everything it contributes to
    /// the report. Self-contained per file, so serial and parallel runs
    /// produce identical outcomes.
    ///
    /// Never fails: a read error becomes an
    /// [`Diagnostic::UnreadableFile`] finding for this file alone.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear validation pipeline with shared early outcomes"
    )]
    fn validate_file(
        &self,
        path: PathBuf,
        width: usize,
        scratch: &mut parallel_verify::ScanBuffers,
        analysis_memory: &analysis::AnalysisMemory,
        progress: &ProgressTracker,
    ) -> FileOutcome {
        let Ok(digest_from_path) = parse_hash_from_path(&path) else {
            self.complete_unread_file(&path, progress);
            return FileOutcome {
                record: FileRecord {
                    path: path.clone(),
                    digest: None,
                    canonical_path: false,
                    parent: None,
                    format: None,
                },
                diagnostics: vec![Diagnostic::InvalidPathLayout { path }],
            };
        };
        let canonical_path = is_canonical_path(&path, &self.root, digest_from_path);

        let opened = self.env.open(&path).and_then(|file| {
            let actual_size = file.metadata()?.len();
            Ok((file, actual_size))
        });
        let (mut file, actual_size) = match opened {
            Ok(opened) => opened,
            Err(source) => {
                self.complete_unread_file(&path, progress);
                return unreadable_header_outcome(path, digest_from_path, canonical_path, source);
            }
        };
        let file_progress = FileProgress::new(progress, actual_size);

        let mut header_bytes = [0_u8; HEADER_SIZE];
        let header_len = match read_full(&mut file, &mut header_bytes) {
            Ok(header_len) => header_len,
            Err(source) => {
                file_progress.finish();
                return unreadable_header_outcome(path, digest_from_path, canonical_path, source);
            }
        };
        file_progress.add_bytes(header_len as u64);
        let mut diagnostics = Vec::new();
        let header = match Header::parse(&header_bytes[..header_len]) {
            Ok(header) => header,
            Err(source) => {
                diagnostics.push(Diagnostic::InvalidHeader {
                    path: path.clone(),
                    source,
                });
                file_progress.finish();
                return FileOutcome {
                    record: FileRecord {
                        path,
                        digest: Some(digest_from_path),
                        canonical_path,
                        parent: None,
                        format: None,
                    },
                    diagnostics,
                };
            }
        };

        if actual_size != header.file_length() {
            diagnostics.push(Diagnostic::SizeMismatch {
                path: path.clone(),
                expected: header.file_length(),
                actual: actual_size,
            });
        }

        // Reapply the cap to the opened file's size. Planning metadata
        // normally matches it, but this keeps a failed/stale planning
        // read from ever creating more lanes than the crossover allows.
        let width = width.min(parallel_verify::width_cap(actual_size));
        let identity = hash_validated_file(
            &mut file,
            &header,
            &header_bytes[..header_len],
            actual_size,
            width,
            scratch,
            &file_progress,
        );
        // `Ok` holds a mismatched identity; `Err`, the read error that
        // left the identity unknown.
        let failure = match identity {
            Ok((actual_digest, true)) if actual_digest == digest_from_path => None,
            Ok((actual_digest, _)) => Some(Ok(actual_digest)),
            Err(IdentityFailure::Read(source)) => Some(Err(source)),
            Err(IdentityFailure::Resources(source)) => {
                // Nothing was read, so nothing about the bytes is suspect
                // and an analysis reread could not explain the failure.
                diagnostics.push(Diagnostic::UncheckedContent {
                    path: path.clone(),
                    source,
                });
                None
            }
        };
        if let Some(failure) = failure {
            // Either way the bytes are suspect: analysis rereads the file,
            // compares what it can read, and marks what it cannot.
            let regions = analyze_mismatch(
                &mut file,
                &header,
                actual_size,
                self.analysis_chunk_size,
                width,
                analysis_memory,
            );
            let report = CorruptionReport {
                path: path.clone(),
                format: header.format(),
                expected: digest_from_path,
                actual: failure.as_ref().ok().copied(),
                actual_size,
                expected_size: header.file_length(),
                content_seed: header.content_seed(),
                regions,
            };
            diagnostics.push(match failure {
                Ok(_) => Diagnostic::DigestMismatch { report },
                Err(source) => Diagnostic::UnreadableFile {
                    path: path.clone(),
                    source,
                    report: Some(report),
                },
            });
        }

        let parent = if header.is_root() {
            None
        } else {
            Some(header.parent())
        };
        file_progress.finish();
        FileOutcome {
            record: FileRecord {
                path,
                digest: Some(digest_from_path),
                canonical_path,
                parent,
                format: Some(header.format()),
            },
            diagnostics,
        }
    }

    /// Completes the progress of a file whose content is never read.
    ///
    /// The preliminary scan counted this file's size in the byte total,
    /// so its bytes complete along with its file: a large stray or
    /// unopenable file must not hold the reported bytes short of the total
    /// for the whole run.
    fn complete_unread_file(&self, path: &Path, progress: &ProgressTracker) {
        if progress.enabled() {
            let size = self.env.metadata(path).map_or(0, crate::env::Metadata::len);
            progress.add_bytes(size);
        }
        progress.finish_file();
    }

    /// Recomputes the chain-tip aggregate and compares `.metadata/all`.
    ///
    /// A `.metadata/all` that cannot be read, including one that is
    /// missing, is reported as unreadable metadata.
    fn check_roots_aggregate(
        &self,
        mut root_markers: Vec<OsString>,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        root_markers.sort_unstable();
        let mut hasher = MetadataHasher::new();
        for name in &root_markers {
            hasher.update(name.as_encoded_bytes());
        }
        let computed = hasher.finalize();

        let all_path = self.root.join(METADATA_DIR).join(ALL_FILE);
        match self.env.read(&all_path) {
            Ok(stored) => {
                if stored != computed.to_hex().as_bytes() {
                    diagnostics.push(Diagnostic::RootsMismatch {
                        path: all_path,
                        stored,
                        computed,
                    });
                }
            }
            Err(source) => diagnostics.push(Diagnostic::UnreadableMetadata {
                path: all_path,
                source,
            }),
        }
    }
}

/// The outcome for a data file that could not be opened or whose header
/// could not be read.
///
/// The file is present, so it still satisfies its children's parent links
/// and its own chain-tip marker. Its parent link is unknown, so that
/// parent may be reported as an orphan, exactly as for an invalid header.
fn unreadable_header_outcome(
    path: PathBuf,
    digest_from_path: Digest,
    canonical_path: bool,
    source: io::Error,
) -> FileOutcome {
    FileOutcome {
        record: FileRecord {
            path: path.clone(),
            digest: Some(digest_from_path),
            canonical_path,
            parent: None,
            format: None,
        },
        diagnostics: vec![Diagnostic::UnreadableFile {
            path,
            source,
            report: None,
        }],
    }
}

/// Why a file's identity could not be computed.
enum IdentityFailure {
    /// The verifier could not allocate the state the identity needs.
    /// Nothing was read.
    Resources(io::Error),
    /// Reading the file failed.
    Read(io::Error),
}

/// Computes the version-specific identity and strict-content result.
fn hash_validated_file(
    file: &mut FileHandle,
    header: &Header,
    header_bytes: &[u8],
    actual_size: u64,
    width: usize,
    scratch: &mut parallel_verify::ScanBuffers,
    progress: &FileProgress<'_>,
) -> Result<(Digest, bool), IdentityFailure> {
    match header.format() {
        Format::V2 => {
            let digest = if width >= 2 {
                parallel_verify::hash_file(file, header_bytes, actual_size, width, Some(progress))
            } else {
                // A previous v3 file may have left the block buffer
                // shorter; whole-file reads want the full block.
                if scratch.block.len() < BLOCK_SIZE {
                    scratch.block.resize(BLOCK_SIZE, 0);
                }
                hash_whole_file(file, header_bytes, &mut scratch.block, Some(progress))
            }
            .map_err(IdentityFailure::Read)?;
            Ok((digest, true))
        }
        Format::V3 => {
            let leaves =
                parallel_verify::v3_leaves(actual_size).map_err(IdentityFailure::Resources)?;
            let result = parallel_verify::hash_v3_file(
                file,
                header,
                actual_size,
                leaves,
                width.max(1),
                scratch,
                Some(progress),
            )
            .map_err(IdentityFailure::Read)?;
            Ok((result.digest, result.content_matches))
        }
    }
}

fn analyze_mismatch(
    file: &mut FileHandle,
    header: &Header,
    actual_size: u64,
    chunk_size: NonZeroUsize,
    width: usize,
    memory: &analysis::AnalysisMemory,
) -> Vec<analysis::CorruptionRegion> {
    if width >= 2 {
        analysis::analyze_parallel(file, header, actual_size, chunk_size, width, memory)
    } else {
        analysis::analyze(file, header, actual_size, chunk_size)
    }
}

enum TailMessage {
    Outcome { index: usize, outcome: FileOutcome },
    Panic(Box<dyn std::any::Any + Send>),
}

/// What one data file contributed to the store-level checks.
struct FileRecord {
    path: PathBuf,
    /// The digest the path claims, when the path has the CAF layout.
    digest: Option<Digest>,
    /// Whether the path is exactly the canonical lowercase store path
    /// for its digest below the store root, rather than another
    /// spelling or depth that decodes to the same digest.
    canonical_path: bool,
    /// The parent link from a validated non-root header.
    parent: Option<Digest>,
    /// Parsed format of this file, absent when its header is invalid.
    format: Option<Format>,
}

/// Everything one file's validation contributes to the report: its
/// diagnostics (in intra-file order) and its store-level record.
struct FileOutcome {
    record: FileRecord,
    diagnostics: Vec<Diagnostic>,
}

/// Folds per-file outcomes, absorbed in sorted file order, into the
/// store-level state shared by the serial and parallel paths.
struct StoreChecks {
    referenced: HashSet<Digest>,
    outcomes: Vec<FileOutcome>,
}

impl StoreChecks {
    fn new(file_count: usize) -> Self {
        Self {
            referenced: HashSet::new(),
            outcomes: Vec::with_capacity(file_count),
        }
    }

    /// Absorbs one file's outcome; call in sorted file order.
    fn absorb(&mut self, outcome: FileOutcome) {
        if let Some(parent) = outcome.record.parent {
            self.referenced.insert(parent);
        }
        self.outcomes.push(outcome);
    }

    /// Runs the store-level checks and returns all diagnostics.
    ///
    /// Each file's chain-format finding joins its own diagnostics, so
    /// per-file findings stay in sorted path order; orphan findings
    /// follow in the same order. A file is orphaned when nothing
    /// references it and it is not a chain tip. Files outside the
    /// layout have no digest and are always orphans. Marker names are
    /// compared as exact lowercase hex.
    ///
    /// `markers` is `None` when the marker names could not be read, and
    /// `unlisted` holds the store directories that could not be listed.
    /// A check runs only when what it needs is known: an unlisted
    /// directory might hold a file's child or the parent and tip that it
    /// lacks, so it suppresses every orphan finding and any missing parent
    /// or tip below it, and unknown markers suppress the orphan and
    /// missing-tip checks.
    fn into_diagnostics(
        mut self,
        markers: Option<&HashSet<Digest>>,
        store_root: &Path,
        unlisted: &HashSet<PathBuf>,
    ) -> Vec<Diagnostic> {
        let records: HashMap<Digest, Option<Format>> = self
            .outcomes
            .iter()
            .filter_map(|outcome| {
                let record = &outcome.record;
                if !record.canonical_path {
                    return None;
                }
                Some((record.digest?, record.format))
            })
            .collect();
        let chain_findings = self.chain_findings(store_root, &records, unlisted);
        let mut diagnostics = Vec::new();
        for (outcome, finding) in self.outcomes.iter_mut().zip(chain_findings) {
            diagnostics.append(&mut outcome.diagnostics);
            diagnostics.extend(finding);
        }
        let Some(markers) = markers else {
            return diagnostics;
        };
        if unlisted.is_empty() {
            for outcome in self.outcomes {
                let record = outcome.record;
                let is_referenced = match record.digest {
                    Some(digest) => self.referenced.contains(&digest) || markers.contains(&digest),
                    None => false,
                };
                if !is_referenced {
                    diagnostics.push(Diagnostic::OrphanedFile { path: record.path });
                }
            }
        }
        // Zero marks an empty generation run, not a missing data file.
        let mut missing_tips: Vec<(Digest, PathBuf)> = markers
            .iter()
            .filter(|tip| !tip.is_zero() && !records.contains_key(tip))
            .map(|&tip| (tip, hash_to_path(store_root, tip)))
            .filter(|(_tip, tip_path)| !is_below_any(tip_path, unlisted))
            .collect();
        missing_tips.sort_unstable_by_key(|&(tip, _)| tip);
        for (tip, tip_path) in missing_tips {
            diagnostics.push(Diagnostic::MissingChainTip {
                path: store_root
                    .join(METADATA_DIR)
                    .join(ROOTS_DIR)
                    .join(tip.to_hex()),
                tip,
                tip_path,
            });
        }
        diagnostics
    }

    /// Computes each file's missing-parent and cross-version findings,
    /// index-aligned with the outcomes.
    ///
    /// Every data path has already been walked and validated, so parent
    /// presence and format are resolved from digest-keyed records
    /// without a redundant metadata syscall, `PathBuf` construction, or
    /// full-path hash per child. Only records at their canonical path
    /// enter the map, so another accepted path that decodes to the same
    /// digest can never stand in for the parent. A parent whose path lies
    /// below an `unlisted` directory may exist unseen, so it is never
    /// reported missing.
    fn chain_findings(
        &self,
        store_root: &Path,
        records: &HashMap<Digest, Option<Format>>,
        unlisted: &HashSet<PathBuf>,
    ) -> Vec<Option<Diagnostic>> {
        self.outcomes
            .iter()
            .map(|outcome| {
                let record = &outcome.record;
                let parent = record.parent?;
                let Some(parent_format) = records.get(&parent) else {
                    let parent_path = hash_to_path(store_root, parent);
                    if is_below_any(&parent_path, unlisted) {
                        return None;
                    }
                    return Some(Diagnostic::MissingParent {
                        path: record.path.clone(),
                        parent,
                        parent_path,
                    });
                };
                match (record.format, *parent_format) {
                    (Some(child_format), Some(parent_format)) if child_format != parent_format => {
                        Some(Diagnostic::ChainFormatMismatch {
                            path: record.path.clone(),
                            parent,
                            parent_path: hash_to_path(store_root, parent),
                            child_format,
                            parent_format,
                        })
                    }
                    _ => None,
                }
            })
            .collect()
    }
}

/// Returns `true` when `path` is exactly the canonical store path for
/// `digest`: the lowercase sharded spelling directly below `root`.
///
/// Layout parsing accepts any hex case, so on a case-sensitive
/// filesystem a mixed-case spelling can decode to a digest whose
/// canonical path holds no file. Only the exact spelling may satisfy a
/// parent link or supply a parent's format.
fn is_canonical_path(path: &Path, root: &Path, digest: Digest) -> bool {
    path.strip_prefix(root)
        .is_ok_and(|relative| relative == hash_to_relpath(digest))
}

/// Returns `true` when `path` lies strictly below one of `dirs`.
///
/// Each of `path`'s ancestors is looked up, so the cost is bounded by
/// the path's depth rather than by how many directories failed to list.
/// Paths compare by whole components, and every walked path and every
/// computed store path starts from the same store root.
///
/// `path` itself is not one of its ancestors. A directory at a data
/// file's exact path means the file is not there, so a missing parent or
/// chain tip at that path is still reported.
fn is_below_any(path: &Path, dirs: &HashSet<PathBuf>) -> bool {
    !dirs.is_empty()
        && path
            .ancestors()
            .skip(1)
            .any(|ancestor| dirs.contains(ancestor))
}

/// Returns `true` when a metadata failure means "nothing usable is
/// there", rather than a filesystem problem worth reporting: the path is
/// missing, or a component of it is not a directory.
fn is_absent(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// Hashes the already-read header bytes plus the rest of `file` through
/// BLAKE2b-160 in one sequential pass.
fn hash_whole_file(
    mut file: impl Read,
    header_bytes: &[u8],
    buffer: &mut [u8],
    progress: Option<&FileProgress<'_>>,
) -> io::Result<Digest> {
    let mut hasher = Hasher::new();
    hasher.update(header_bytes);
    loop {
        let n = match file.read(buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        hasher.update(&buffer[..n]);
        if let Some(progress) = progress {
            progress.add_bytes(n as u64);
        }
    }
    Ok(hasher.finalize())
}

/// Reads the chain-tip marker names from `.metadata/roots`.
fn read_marker_names(env: &Env, roots_dir: &Path) -> io::Result<Vec<OsString>> {
    let entries = env.read_dir(roots_dir)?;
    Ok(entries.into_iter().map(DirEntry::into_file_name).collect())
}

/// Parses exact lowercase digest marker names once, avoiding a hex-string
/// allocation for every data file during orphan checks.
fn marker_digests(names: &[OsString]) -> HashSet<Digest> {
    names
        .iter()
        .filter_map(|name| {
            let text = name.to_str()?;
            let digest = Digest::from_hex(text).ok()?;
            (digest.to_hex() == text).then_some(digest)
        })
        .collect()
}

/// What the directory walk found below the store root.
#[derive(Debug, Default)]
struct Walk {
    /// Every file found.
    files: Vec<PathBuf>,
    /// Every directory whose listing failed; nothing below it was seen.
    unlisted: Vec<UnlistedDir>,
}

impl Walk {
    fn append(&mut self, other: &mut Self) {
        self.files.append(&mut other.files);
        self.unlisted.append(&mut other.unlisted);
    }
}

/// A store directory that could not be listed.
#[derive(Debug)]
struct UnlistedDir {
    path: PathBuf,
    source: io::Error,
}

/// Returns every data file under `root`, and every directory that could
/// not be listed, each in byte-wise path order.
///
/// The walk uses an explicit worklist, never recursion, so store
/// nesting cannot translate into stack depth; directories deeper than
/// [`MAX_WALK_DEPTH`] produce a structured error. A directory whose
/// listing fails is recorded and skipped, and the walk continues. With
/// more than one job, the root's subdirectories are walked concurrently.
fn collect_data_files(env: &Env, root: &Path, jobs: NonZeroUsize) -> Result<Walk, VerifyError> {
    let mut found = if jobs == NonZeroUsize::MIN {
        walk(env, vec![(root.to_path_buf(), 0)])?
    } else {
        walk_parallel(env, root, jobs.get())?
    };
    found
        .files
        .sort_unstable_by(|a, b| path_bytes(a).cmp(path_bytes(b)));
    found
        .unlisted
        .sort_unstable_by(|a, b| path_bytes(&a.path).cmp(path_bytes(&b.path)));
    Ok(found)
}

fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_encoded_bytes()
}

/// Walks `pending` (directory, depth below the store root) depth-first
/// and returns what it found, in walk order.
fn walk(env: &Env, mut pending: Vec<(PathBuf, usize)>) -> Result<Walk, VerifyError> {
    let mut found = Walk::default();
    while let Some((dir, depth)) = pending.pop() {
        list_dir(env, &dir, depth, &mut found, &mut pending)?;
    }
    Ok(found)
}

/// Lists the directory `dir` at `depth` below the store root, adding its
/// files to `found` and its subdirectories to `pending`. A listing
/// failure records `dir` as unlisted.
fn list_dir(
    env: &Env,
    dir: &Path,
    depth: usize,
    found: &mut Walk,
    pending: &mut Vec<(PathBuf, usize)>,
) -> Result<(), VerifyError> {
    let entries = match env.read_dir(dir) {
        Ok(entries) => entries,
        Err(source) => {
            found.unlisted.push(UnlistedDir {
                path: dir.to_path_buf(),
                source,
            });
            return Ok(());
        }
    };
    let files = &mut found.files;
    for entry in entries {
        let file_type = entry.file_type();
        if file_type.is_symlink() {
            // Directory symlinks are invisible; file
            // symlinks (and broken ones) verify like regular files.
            match env.metadata(entry.path()) {
                Ok(target) if target.is_dir() => {}
                _ => files.push(entry.into_path()),
            }
        } else if file_type.is_dir() {
            // Skip exactly the `.metadata` directory
            // that is a direct child of the store root.
            if depth == 0 && entry.file_name() == OsStr::new(METADATA_DIR) {
                continue;
            }
            if depth >= MAX_WALK_DEPTH {
                return Err(VerifyError::new(VerifyErrorKind::ExcessiveNesting {
                    path: entry.into_path(),
                }));
            }
            pending.push((entry.into_path(), depth + 1));
        } else {
            files.push(entry.into_path());
        }
    }
    Ok(())
}

/// Lists the root on the calling thread, then walks its subdirectories
/// on up to `jobs` threads, each claiming whole subtrees.
///
/// Directory listings dominate the walk of a sparsely sharded store, and
/// separate subtrees share nothing, so they parallelize cleanly.
///
/// The serial walk pops subtrees off the end of the root listing and
/// finishes each one before the next, so subtrees are claimed in that
/// same order and each keeps its own result. The error returned is the
/// first one in serial order: exactly the one a single-job walk reports,
/// without listing any directory twice. After an error, subtrees not yet
/// claimed come later in serial order and are skipped. Unlisted
/// directories are findings, not errors, so every subtree is walked
/// unless the nesting bound is exceeded.
fn walk_parallel(env: &Env, root: &Path, jobs: usize) -> Result<Walk, VerifyError> {
    let mut found = Walk::default();
    let mut subtrees = Vec::new();
    list_dir(env, root, 0, &mut found, &mut subtrees)?;

    let next_claim = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let walk_subtrees = || {
        let mut walked = Vec::new();
        while !failed.load(Ordering::Relaxed) {
            let claim = next_claim.fetch_add(1, Ordering::Relaxed);
            let Some(subtree) = subtrees.iter().rev().nth(claim) else {
                break;
            };
            let result = walk(env, vec![subtree.clone()]);
            if result.is_err() {
                failed.store(true, Ordering::Relaxed);
            }
            walked.push((claim, result));
        }
        walked
    };
    let mut walked = Vec::with_capacity(subtrees.len());
    thread::scope(|scope| {
        let walk_subtrees = &walk_subtrees;
        // A refused thread only narrows the walk: the calling thread
        // below claims every remaining subtree itself.
        let handles: Vec<_> = (1..jobs.min(subtrees.len()))
            .map_while(|_| {
                thread::Builder::new()
                    .spawn_scoped(scope, walk_subtrees)
                    .ok()
            })
            .collect();
        walked.append(&mut walk_subtrees());
        for handle in handles {
            match handle.join() {
                Ok(mut found) => walked.append(&mut found),
                Err(payload) => panic::resume_unwind(payload),
            }
        }
    });

    // Claims are contiguous from zero, so sorting by claim puts every
    // walked subtree in serial order with no gaps before an error.
    walked.sort_unstable_by_key(|&(claim, _)| claim);
    for (_claim, result) in walked {
        found.append(&mut result?);
    }
    Ok(found)
}

/// Severity of a [`Diagnostic`].
///
/// `Display` yields the uppercase prefix `ERROR`, `CORRUPTION`, `ORPHAN`,
/// or `UNREADABLE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// The store layout is malformed (not corruption of a valid file).
    Error,
    /// File content, a header, a link, or metadata fails validation.
    Corruption,
    /// A file exists that nothing references.
    Orphan,
    /// A file, directory, or metadata entry could not be read, or the
    /// verifier could not allocate what checking a file needs, so the
    /// checks that need it did not run.
    Unreadable,
}

impl Display for Severity {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Error => "ERROR",
            Self::Corruption => "CORRUPTION",
            Self::Orphan => "ORPHAN",
            Self::Unreadable => "UNREADABLE",
        })
    }
}

/// One verification finding, in deterministic report order.
///
/// The CLI renders every variant as a diagnostic line. Any diagnostic
/// means verification
/// failed ([`VerificationReport::success`] is `false`).
#[derive(Debug)]
#[non_exhaustive]
pub enum Diagnostic {
    /// A file's path does not follow the `aa/bb/cc/<34-character>`
    /// store layout (severity `ERROR`).
    InvalidPathLayout {
        /// The offending file.
        path: PathBuf,
    },
    /// The 60-byte header failed validation; the file cannot be
    /// checked further (severity `CORRUPTION`). Includes unknown or
    /// unsupported descriptors and file lengths below the header size.
    InvalidHeader {
        /// The offending file.
        path: PathBuf,
        /// The failed header check.
        source: HeaderError,
    },
    /// The size on disk differs from the header's file length
    /// (severity `CORRUPTION`).
    SizeMismatch {
        /// The offending file.
        path: PathBuf,
        /// The file length recorded in the header.
        expected: u64,
        /// The size on disk.
        actual: u64,
    },
    /// The version-specific file identity does not match the path, or v3
    /// content is noncanonical (severity `CORRUPTION`); carries the full
    /// corruption analysis.
    DigestMismatch {
        /// The corruption analysis for the file.
        report: CorruptionReport,
    },
    /// A validated file names a parent that is not in the store
    /// (severity `CORRUPTION`).
    MissingParent {
        /// The file whose header names the parent.
        path: PathBuf,
        /// The missing parent's digest.
        parent: Digest,
        /// Where the parent would live in this store.
        parent_path: PathBuf,
    },
    /// A nonzero chain-tip marker names a missing data file
    /// (severity `CORRUPTION`).
    MissingChainTip {
        /// The marker naming the missing chain tip.
        path: PathBuf,
        /// The missing chain tip's digest.
        tip: Digest,
        /// Where the chain tip would live in this store.
        tip_path: PathBuf,
    },
    /// A child and its resolved parent use different CAF versions
    /// (severity `ERROR`). Stores may contain both versions, but one
    /// chain must be homogeneous.
    ChainFormatMismatch {
        /// The child file containing the invalid link.
        path: PathBuf,
        /// The parent identifier stored in the child header.
        parent: Digest,
        /// The resolved parent path.
        parent_path: PathBuf,
        /// Format parsed from the child header.
        child_format: Format,
        /// Format parsed from the parent header.
        parent_format: Format,
    },
    /// No file references this file and it is not a chain tip
    /// (severity `ORPHAN`).
    OrphanedFile {
        /// The unreferenced file.
        path: PathBuf,
    },
    /// `.metadata/all` does not match the digest of the sorted
    /// chain-tip marker names (severity `CORRUPTION`).
    RootsMismatch {
        /// The aggregate file (`.metadata/all`).
        path: PathBuf,
        /// The bytes stored in the aggregate file.
        stored: Vec<u8>,
        /// The digest recomputed from the marker names.
        computed: MetadataDigest,
    },
    /// Reading a data file failed (severity `UNREADABLE`).
    ///
    /// With a `report`, the header was valid but a later read failed
    /// before the file's identity was computed. The report's
    /// [`unreadable`](crate::CorruptionPattern::Unreadable) regions mark
    /// the bytes that failed again when the file was reread for analysis;
    /// its other regions are readable bytes that differ from the expected
    /// content. Analysis rereads only up to the header's file length, so a
    /// failure among extra bytes past it leaves no unreadable region. The
    /// parent link and format come from the valid header, so the chain
    /// checks still run.
    ///
    /// Without a report, the file could not be opened or its header could
    /// not be read. The file still counts as present, so its children and
    /// its chain-tip marker resolve, but its parent link is unknown: that
    /// parent may be reported as an orphan, as for an invalid header.
    UnreadableFile {
        /// The file.
        path: PathBuf,
        /// The read error. For a report, the error that stopped the
        /// identity pass.
        source: io::Error,
        /// The corruption analysis, when the header was valid.
        report: Option<CorruptionReport>,
    },
    /// A data file's content was not checked because the verifier could
    /// not allocate what computing its identity needs (severity
    /// `UNREADABLE`).
    ///
    /// Only a v3 file ID needs memory in proportion to the file: 32 bytes
    /// per 1 MiB block. Nothing past the header was read, so there is no
    /// corruption analysis. The header was valid, so the size and chain
    /// checks still ran.
    UncheckedContent {
        /// The file.
        path: PathBuf,
        /// The allocation failure.
        source: io::Error,
    },
    /// A store directory, possibly the store root, could not be listed
    /// (severity `UNREADABLE`).
    ///
    /// Nothing below it was checked or counted. Any file below it might
    /// reference another file or be a chain tip, so no orphans are
    /// reported for the store, and a missing parent or chain tip whose
    /// path lies below it is not reported.
    UnreadableDirectory {
        /// The directory.
        path: PathBuf,
        /// The listing error.
        source: io::Error,
    },
    /// Store metadata could not be read (severity `UNREADABLE`).
    ///
    /// For the `.metadata/roots` directory, the chain-tip markers are
    /// unknown, so the orphan, missing-tip, and aggregate checks did not
    /// run. For `.metadata/all`, including when it is missing, only the
    /// aggregate check did not run.
    UnreadableMetadata {
        /// The metadata file or directory.
        path: PathBuf,
        /// The read error.
        source: io::Error,
    },
}

impl Diagnostic {
    /// Returns the severity classification.
    #[must_use]
    pub fn severity(&self) -> Severity {
        match self {
            Self::InvalidPathLayout { .. } | Self::ChainFormatMismatch { .. } => Severity::Error,
            Self::InvalidHeader { .. }
            | Self::SizeMismatch { .. }
            | Self::DigestMismatch { .. }
            | Self::MissingParent { .. }
            | Self::MissingChainTip { .. }
            | Self::RootsMismatch { .. } => Severity::Corruption,
            Self::OrphanedFile { .. } => Severity::Orphan,
            Self::UnreadableFile { .. }
            | Self::UncheckedContent { .. }
            | Self::UnreadableDirectory { .. }
            | Self::UnreadableMetadata { .. } => Severity::Unreadable,
        }
    }

    /// Returns the file or directory this diagnostic is about.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::InvalidPathLayout { path }
            | Self::InvalidHeader { path, .. }
            | Self::SizeMismatch { path, .. }
            | Self::MissingParent { path, .. }
            | Self::MissingChainTip { path, .. }
            | Self::ChainFormatMismatch { path, .. }
            | Self::OrphanedFile { path }
            | Self::RootsMismatch { path, .. }
            | Self::UnreadableFile { path, .. }
            | Self::UncheckedContent { path, .. }
            | Self::UnreadableDirectory { path, .. }
            | Self::UnreadableMetadata { path, .. } => path,
            Self::DigestMismatch { report } => report.path(),
        }
    }
}

/// Structured results of one verification run.
///
/// Verification succeeds exactly when there are no diagnostics.
#[derive(Debug)]
pub struct VerificationReport {
    files_checked: u64,
    diagnostics: Vec<Diagnostic>,
}

impl VerificationReport {
    /// Returns `true` when the store verified cleanly.
    #[must_use]
    pub fn success(&self) -> bool {
        self.diagnostics.is_empty()
    }

    /// Number of data files examined (including files that failed or
    /// could not be read). Files below a directory that could not be
    /// listed were never seen and are not counted.
    #[must_use]
    pub fn files_checked(&self) -> u64 {
        self.files_checked
    }

    /// Returns all findings in deterministic report order.
    #[must_use]
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// Returns the corruption analyses, in diagnostic order.
    ///
    /// There is one for each file whose identity did not match its path
    /// ([`Diagnostic::DigestMismatch`]) and one for each file with a valid
    /// header whose content could not be read
    /// ([`Diagnostic::UnreadableFile`]).
    pub fn corruption_reports(&self) -> impl Iterator<Item = &CorruptionReport> {
        self.diagnostics
            .iter()
            .filter_map(|diagnostic| match diagnostic {
                Diagnostic::DigestMismatch { report }
                | Diagnostic::UnreadableFile {
                    report: Some(report),
                    ..
                } => Some(report),
                _ => None,
            })
    }
}

/// Error verifying a store.
///
/// Produced by [`Verifier::verify`] for the conditions that stop
/// verification: the root is not a store, or its directories nest too
/// deeply to walk. Detected corruption and read failures inside the store
/// are [`Diagnostic`]s, never errors. The `is_*` methods identify the
/// failure; [`VerifyError::path`] names the file or directory involved.
#[derive(Debug)]
pub struct VerifyError {
    inner: Box<VerifyErrorInner>,
}

#[derive(Debug)]
struct VerifyErrorInner {
    kind: VerifyErrorKind,
    #[expect(dead_code, reason = "surfaced through Debug output only")]
    backtrace: Backtrace,
}

#[derive(Debug)]
enum VerifyErrorKind {
    NotAStore {
        root: PathBuf,
    },
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    ExcessiveNesting {
        path: PathBuf,
    },
}

impl VerifyError {
    fn io(action: &'static str, path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::new(VerifyErrorKind::Io {
            action,
            path: path.into(),
            source,
        })
    }

    fn new(kind: VerifyErrorKind) -> Self {
        Self {
            inner: Box::new(VerifyErrorInner {
                kind,
                backtrace: Backtrace::capture(),
            }),
        }
    }

    /// Returns `true` if the root has no `.metadata/roots` directory.
    #[must_use]
    pub fn is_not_a_store(&self) -> bool {
        matches!(self.inner.kind, VerifyErrorKind::NotAStore { .. })
    }

    /// Returns `true` when checking for the `.metadata/roots` directory
    /// failed for a reason other than its absence, so the root could not
    /// be shown to be a store.
    #[must_use]
    pub fn is_io(&self) -> bool {
        matches!(self.inner.kind, VerifyErrorKind::Io { .. })
    }

    /// Returns `true` if store directories nest deeper than the walk
    /// supports (a pathological tree, never a generated store).
    #[must_use]
    pub fn is_excessive_nesting(&self) -> bool {
        matches!(self.inner.kind, VerifyErrorKind::ExcessiveNesting { .. })
    }

    /// Returns the file or directory involved in the failure.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match &self.inner.kind {
            VerifyErrorKind::NotAStore { root } => Some(root),
            VerifyErrorKind::Io { path, .. } | VerifyErrorKind::ExcessiveNesting { path } => {
                Some(path)
            }
        }
    }
}

impl Display for VerifyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.inner.kind {
            VerifyErrorKind::NotAStore { root } => write!(
                f,
                "{} is not a valid CAF store (missing {METADATA_DIR}/{ROOTS_DIR} directory)",
                root.display(),
            ),
            VerifyErrorKind::Io { action, path, .. } => {
                write!(f, "{action} at {}", path.display())
            }
            VerifyErrorKind::ExcessiveNesting { path } => write!(
                f,
                "store directories nest more than {MAX_WALK_DEPTH} levels deep at {}",
                path.display(),
            ),
        }
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.inner.kind {
            VerifyErrorKind::NotAStore { .. } | VerifyErrorKind::ExcessiveNesting { .. } => None,
            VerifyErrorKind::Io { source, .. } => Some(source),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::ffi::OsString;
    use std::num::NonZeroUsize;

    use super::{
        Diagnostic, MAX_ANALYSIS_CHUNK_SIZE, MAX_JOBS, Severity, VerificationReport, Verifier,
        VerifyError, marker_digests,
    };
    use caf_format::Digest;

    #[test]
    fn errors_and_results_are_safe_to_move_between_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<VerifyError>();
        assert_send_sync::<VerificationReport>();
        assert_send_sync::<Diagnostic>();
    }

    #[test]
    fn severity_displays_the_frozen_prefixes() {
        assert_eq!(Severity::Error.to_string(), "ERROR");
        assert_eq!(Severity::Corruption.to_string(), "CORRUPTION");
        assert_eq!(Severity::Orphan.to_string(), "ORPHAN");
        assert_eq!(Severity::Unreadable.to_string(), "UNREADABLE");
    }

    #[test]
    fn only_exact_lowercase_root_markers_resolve_to_digests() {
        let digest = Digest::from_bytes([0xab; Digest::SIZE]);
        let markers = [
            OsString::from(digest.to_hex()),
            OsString::from(digest.to_hex().to_uppercase()),
            OsString::from("not-a-digest"),
        ];
        assert_eq!(marker_digests(&markers), HashSet::from([digest]));
    }

    /// Oversized settings clamp to the documented resource bounds
    /// instead of reaching an allocation or a thread spawn that fails.
    #[test]
    fn oversized_settings_clamp_to_the_maximums() {
        let verifier = Verifier::new("/store")
            .analysis_chunk_size(NonZeroUsize::MAX)
            .jobs(NonZeroUsize::MAX);
        assert_eq!(verifier.analysis_chunk_size, MAX_ANALYSIS_CHUNK_SIZE);
        assert_eq!(verifier.jobs, MAX_JOBS);
    }

    #[test]
    fn missing_metadata_is_not_a_store() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let err = Verifier::new(dir.path())
            .verify()
            .expect_err("an empty directory is not a store");
        assert!(err.is_not_a_store());
        assert!(!err.is_io());
        assert_eq!(err.path(), Some(dir.path()));
        assert!(err.to_string().contains("not a valid CAF store"));
    }
}
