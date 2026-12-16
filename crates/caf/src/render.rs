//! Rendering of verification results: diagnostic lines and the Error
//! Analysis report.
//!
//! The output includes severity prefixes (`ERROR:`, `CORRUPTION:`,
//! `ORPHAN:`, `UNREADABLE:`), paths, expected and actual hashes, offsets,
//! sizes, corruption classes, and deterministic ordering. Colors, rule
//! widths, and column padding are presentation details.
//! Diagnostic lines go to standard error, the Error Analysis report to
//! standard output.

use std::io;

use caf_format::Format;
use caf_store::{
    CorruptionClass, CorruptionPattern, CorruptionRegion, CorruptionReport, Diagnostic,
    VerificationReport,
};

use crate::style::Style;
use crate::util::commas;

/// Width of the Error Analysis rule, matching rich's 80-column default
/// for non-terminal output.
const RULE_WIDTH: usize = 80;
/// Number of characters in the corruption visualization bar.
const BAR_LENGTH: usize = 60;

/// Prints one line per diagnostic to standard error, in report order.
pub fn diagnostics(diagnostics: &[Diagnostic], style: Style) {
    for diagnostic in diagnostics {
        let prefix = format!("{}:", diagnostic.severity());
        let prefix = match diagnostic.severity() {
            caf_store::Severity::Orphan => style.yellow_bold(prefix),
            _ => style.red_bold(prefix),
        };
        eprintln!("{prefix} {}", message(diagnostic));
    }
}

/// The message body for one diagnostic.
fn message(diagnostic: &Diagnostic) -> String {
    match diagnostic {
        Diagnostic::InvalidPathLayout { path } => {
            format!("Invalid CAF path layout: {}", path.display())
        }
        Diagnostic::InvalidHeader { path, source } => format!(
            "Header corrupted in {} - cannot proceed with validation ({source})",
            path.display()
        ),
        Diagnostic::SizeMismatch {
            path,
            expected,
            actual,
        } => format!(
            "File size mismatch in {}: expected {expected}, got {actual}",
            path.display()
        ),
        Diagnostic::DigestMismatch { report } => match report.format() {
            Format::V2 => format!(
                "Invalid checksum for file \"{}\": actual blake2b {}",
                report.path().display(),
                actual_id(report)
            ),
            Format::V3 if report.actual_digest() == Some(report.expected_digest()) => format!(
                "Noncanonical CAF v3 content in file \"{}\"",
                report.path().display()
            ),
            Format::V3 => format!(
                "Invalid file ID for file \"{}\": actual CAF-Merkle-BLAKE3-160 {}",
                report.path().display(),
                actual_id(report)
            ),
        },
        Diagnostic::MissingParent { parent_path, .. } => {
            format!("Parent hash not found: {}", parent_path.display())
        }
        Diagnostic::MissingChainTip { tip_path, .. } => {
            format!("Chain tip not found: {}", tip_path.display())
        }
        Diagnostic::ChainFormatMismatch {
            path,
            parent_path,
            child_format,
            parent_format,
            ..
        } => format!(
            "Chain format mismatch in {}: {child_format} child references {parent_format} parent {}",
            path.display(),
            parent_path.display()
        ),
        Diagnostic::OrphanedFile { path } => {
            format!("File not referenced by any files: {}", path.display())
        }
        Diagnostic::RootsMismatch { .. } => "Root hash is not valid, roots are missing.".to_owned(),
        Diagnostic::UnreadableFile { path, source, .. } => {
            format!("Cannot read file {}: {source}", path.display())
        }
        Diagnostic::UncheckedContent { path, source } => format!(
            "Cannot compute the file ID of {}: {source} (its content was not checked)",
            path.display()
        ),
        Diagnostic::UnreadableDirectory { path, source } => format!(
            "Cannot list directory {}: {source} (files below it were not checked)",
            path.display()
        ),
        Diagnostic::UnreadableMetadata { path, source } => {
            format!("Cannot read store metadata {}: {source}", path.display())
        }
        // `Diagnostic` is non-exhaustive; render future variants through
        // their severity and path rather than failing to compile.
        other => format!("Verification finding at {}", other.path().display()),
    }
}

/// The file identity computed over a report's bytes, or a note that a
/// read failed before it could be computed.
fn actual_id(report: &CorruptionReport) -> String {
    report.actual_digest().map_or_else(
        || "unknown (read failed)".to_owned(),
        |digest| digest.to_hex(),
    )
}

/// Prints the Error Analysis section for every corrupted file to
/// standard output; prints nothing when there are no corruption reports.
pub fn error_analysis(report: &VerificationReport, style: Style) {
    let mut reports = report.corruption_reports().peekable();
    if reports.peek().is_none() {
        return;
    }

    println!();
    println!("{}", rule("Error Analysis", style));
    for corruption in reports {
        println!();
        println!("{} {}", style.bold("File:"), corruption.path().display());
        match corruption.class() {
            CorruptionClass::PathMismatch => path_mismatch_block(corruption, style),
            CorruptionClass::Unreadable => content_block(
                corruption,
                &format!(
                    "{} (a read failed, so the file ID is unknown)",
                    style.red_bold("UNREADABLE")
                ),
                style,
            ),
            // `CorruptionClass` is non-exhaustive; the content body
            // reports the analysis in full, so it is the right fallback
            // for classes added later.
            _ => content_block(corruption, &style.red_bold("CONTENT CORRUPTED"), style),
        }
    }
    println!();
}

/// A centered `── title ──` rule spanning [`RULE_WIDTH`] columns.
fn rule(title: &str, style: Style) -> String {
    let dashes = RULE_WIDTH.saturating_sub(title.chars().count() + 2);
    let left = dashes / 2;
    let right = dashes - left;
    format!(
        "{} {title} {}",
        style.red("─".repeat(left)),
        style.red("─".repeat(right))
    )
}

/// Renders a two-column label/value table: labels are padded to the
/// widest label plus two spaces (rich's `padding=(0, 2, 0, 0)`).
fn table(rows: &[(&str, String)]) {
    let width = rows
        .iter()
        .map(|(label, _)| label.chars().count())
        .max()
        .unwrap_or(0)
        + 2;
    for (label, value) in rows {
        println!("{label:<width$}{value}");
    }
}

/// The `PATH MISMATCH (content valid)` report body.
fn path_mismatch_block(report: &CorruptionReport, style: Style) {
    println!(
        "{} {} (content valid)",
        style.bold("Status:"),
        style.yellow_bold("PATH MISMATCH")
    );
    table(&[
        (
            "File Size",
            format!("{} bytes", commas(report.actual_size())),
        ),
        ("Path indicates", report.expected_digest().to_hex()),
        ("Actual file ID", actual_id(report)),
    ]);
    println!();
    println!("The file content is valid but stored at an incorrect path.");
}

/// The `CONTENT CORRUPTED` or `UNREADABLE` report body under `status`:
/// sizes, hashes, region details, and the visualization bar.
fn content_block(report: &CorruptionReport, status: &str, style: Style) {
    println!("{} {status}", style.bold("Status:"));
    table(&[
        (
            "Actual Size",
            format!("{} bytes", commas(report.actual_size())),
        ),
        (
            "Header Size",
            format!("{} bytes", commas(report.expected_size())),
        ),
        (
            expected_id_label(report.format()),
            report.expected_digest().to_hex(),
        ),
        (actual_id_label(report.format()), actual_id(report)),
    ]);
    println!();
    // Analysis runs only on files whose header validated, so header
    // validation is always PASSED here.
    println!("Header Validation: {}", style.green("PASSED"));
    println!("Content Seed: {}", report.content_seed().to_hex());

    let analysis_size = report.actual_size().max(report.expected_size());
    println!();
    println!("{}", style.bold("Corruption Analysis"));
    println!("  Analysis size: {}", commas(analysis_size));
    println!(
        "  Bytes corrupted: {} ({:.2}%)",
        style.red(commas(report.total_corrupted_bytes())),
        report.corruption_percentage()
    );
    if report.unreadable_bytes() > 0 {
        println!(
            "  Bytes unreadable: {} ({:.2}%)",
            style.red(commas(report.unreadable_bytes())),
            report.unreadable_percentage()
        );
    } else if let Some(note) = reread_note(report) {
        println!("  Note: {note}");
    }
    println!("  Regions: {}", report.regions().len());

    for (index, region) in report.regions().iter().enumerate() {
        println!();
        println!(
            "  {} Offset {}–{} ({} bytes)",
            style.bold(format!("Region {}:", index + 1)),
            commas(region.offset()),
            commas(region.end()),
            commas(region.size())
        );
        let (name, details) = describe_pattern(region.pattern());
        println!("    Pattern: {name}");
        println!("    Details: {details}");
    }

    println!();
    visualization(analysis_size, report.regions(), style);
}

/// Explains an unreadable report whose analysis reread hit no read
/// failure, or returns `None` for any other report.
///
/// Analysis rereads only up to the header's file length. When the file
/// is longer, the failed read may lie in the extra bytes, which were not
/// reread, so a clean reread does not suggest a transient error.
fn reread_note(report: &CorruptionReport) -> Option<String> {
    if report.class() != CorruptionClass::Unreadable || report.unreadable_bytes() > 0 {
        return None;
    }
    let extra = report.actual_size().saturating_sub(report.expected_size());
    Some(if extra > 0 {
        format!(
            "rereading the file up to the header's file length succeeded, but the {} extra \
             bytes past it are not reread, so the read error may be there or transient; \
             verify again to check the file ID.",
            commas(extra)
        )
    } else {
        "rereading the file for analysis succeeded, so the read error may be transient; \
         verify again to check the file ID."
            .to_owned()
    })
}

fn expected_id_label(format: Format) -> &'static str {
    match format {
        Format::V2 => "Expected BLAKE2b",
        Format::V3 => "Expected v3 file ID",
    }
}

fn actual_id_label(format: Format) -> &'static str {
    match format {
        Format::V2 => "Actual BLAKE2b",
        Format::V3 => "Actual v3 file ID",
    }
}

/// The `(pattern name, details)` pair for one region.
fn describe_pattern(pattern: CorruptionPattern) -> (&'static str, String) {
    let details = match pattern {
        CorruptionPattern::ZeroFilled => "All bytes are 0x00".to_owned(),
        CorruptionPattern::RepeatedByte { value, .. } => {
            format!("All bytes are 0x{value:02x}")
        }
        CorruptionPattern::Sparse {
            corrupted_count, ..
        } => {
            format!("{corrupted_count} bytes corrupted")
        }
        CorruptionPattern::Aligned { boundary, .. } => {
            format!("Corruption aligned to {boundary}-byte boundaries")
        }
        CorruptionPattern::Random {
            corruption_rate, ..
        } => {
            format!("{:.1}% corruption rate", corruption_rate * 100.0)
        }
        CorruptionPattern::Truncated { missing_bytes, .. } => {
            format!("Missing {} bytes at end of file", commas(missing_bytes))
        }
        CorruptionPattern::ExtraBytes { extra_count, .. } => {
            format!("Unexpected {} extra bytes", commas(extra_count))
        }
        CorruptionPattern::Unreadable { kind, os_error, .. } => format!(
            "Read failed: {}",
            os_error.map_or_else(
                || kind.to_string(),
                |code| io::Error::from_raw_os_error(code).to_string()
            )
        ),
        // `CorruptionPattern` is non-exhaustive; describe future
        // patterns by their class name rather than failing to compile.
        _ => format!("{} corruption", pattern.name()),
    };
    (pattern.name(), details)
}

/// What one visualization slot shows. A later variant wins when regions
/// of both kinds share a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Intact,
    Unreadable,
    Corrupted,
}

/// Prints the 60-character corruption bar and its percentage footer,
/// plus a legend when unreadable regions appear on the bar.
fn visualization(file_size: u64, regions: &[CorruptionRegion], style: Style) {
    if file_size == 0 {
        return;
    }

    let slots = visualization_slots(file_size, regions);
    let bar: String = slots
        .iter()
        .map(|slot| match slot {
            Slot::Intact => style.dim("━"),
            Slot::Unreadable => style.red("▒"),
            Slot::Corrupted => style.red("█"),
        })
        .collect();
    println!("{}", style.bold("Visualization:"));
    println!("{bar}");
    println!("0%{}100%", " ".repeat(BAR_LENGTH - 4));
    if slots.contains(&Slot::Unreadable) {
        println!(
            "{} corrupted  {} unreadable",
            style.red("█"),
            style.red("▒")
        );
    }
}

/// Maps `regions` of a nonempty `file_size`-byte file onto the bar.
fn visualization_slots(file_size: u64, regions: &[CorruptionRegion]) -> [Slot; BAR_LENGTH] {
    let mut slots = [Slot::Intact; BAR_LENGTH];
    for region in regions {
        // Floor the scaled offsets, then mark start..=end clamped to the
        // bar. Widened to u128 so huge files
        // cannot overflow the scaling multiplication.
        let scale = |offset: u64| -> usize {
            usize::try_from(u128::from(offset) * BAR_LENGTH as u128 / u128::from(file_size))
                .unwrap_or(BAR_LENGTH)
        };
        let start = scale(region.offset());
        let end = (scale(region.end()) + 1).min(BAR_LENGTH);
        let mark = if region.pattern().is_unreadable() {
            Slot::Unreadable
        } else {
            Slot::Corrupted
        };
        for slot in slots.iter_mut().take(end).skip(start) {
            *slot = (*slot).max(mark);
        }
    }
    slots
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::num::NonZeroUsize;
    use std::path::{Path, PathBuf};

    use caf_format::hash_to_path;
    use caf_store::{
        CorruptionClass, CorruptionPattern, Diagnostic, Generator, Severity, SizeChooser,
        VerificationReport,
    };

    use super::{
        BAR_LENGTH, Slot, actual_id, describe_pattern, message, reread_note, visualization_slots,
    };

    const FILE_SIZE: u64 = 64 * 1024;

    /// Verifies a one-file mocked store whose chunk at 32 KiB is zeroed
    /// and whose next chunk cannot be read.
    fn unreadable_store_report() -> VerificationReport {
        let (generator, ctrl) = Generator::builder_mocked("/store");
        let generation = generator
            .max_files(1)
            .file_sizes(SizeChooser::fixed(FILE_SIZE))
            .build()
            .generate()
            .expect("generation succeeds");
        let path = hash_to_path(Path::new("/store"), generation.chain_tip());
        let mut bytes = ctrl.read_file(&path).expect("the file exists");
        bytes[32 * 1024..36 * 1024].fill(0);
        ctrl.write_file(&path, bytes).expect("the file is writable");
        ctrl.fail_read_at(40_000, io::ErrorKind::Other);
        ctrl.verifier("/store")
            .jobs(NonZeroUsize::MIN)
            .verify()
            .expect("verification runs")
    }

    #[test]
    fn unreadable_reports_render_apart_from_corruption() {
        let report = unreadable_store_report();
        let [diagnostic] = report.diagnostics() else {
            panic!("one diagnostic: {:?}", report.diagnostics());
        };
        let line = message(diagnostic);
        assert!(line.starts_with("Cannot read file /store/"), "{line}");
        assert!(line.contains(": the mocked read at offset "), "{line}");

        let corruption = report
            .corruption_reports()
            .next()
            .expect("an unreadable file with a valid header is analyzed");
        assert_eq!(corruption.class(), CorruptionClass::Unreadable);
        assert_eq!(actual_id(corruption), "unknown (read failed)");
        let [zeroed, unreadable] = corruption.regions() else {
            panic!("two regions: {:?}", corruption.regions());
        };
        assert_eq!(
            describe_pattern(zeroed.pattern()),
            ("zero-filled", "All bytes are 0x00".to_owned())
        );
        assert_eq!(
            describe_pattern(unreadable.pattern()),
            ("unreadable", "Read failed: other error".to_owned())
        );

        // The zeroed chunk spans slots 30..=33 and the unreadable chunk
        // slots 33..=37; the shared slot shows the corruption.
        let slots = visualization_slots(FILE_SIZE, corruption.regions());
        let expected: Vec<Slot> = (0..BAR_LENGTH)
            .map(|slot| match slot {
                30..=33 => Slot::Corrupted,
                34..=37 => Slot::Unreadable,
                _ => Slot::Intact,
            })
            .collect();
        assert_eq!(slots.to_vec(), expected);
    }

    /// The identity pass reads extra bytes past the header's file length,
    /// but analysis does not reread them. A read failure there leaves no
    /// unreadable region, and the note must not call the reread clean.
    #[test]
    fn reread_note_admits_that_extra_bytes_were_not_reread() {
        let (generator, ctrl) = Generator::builder_mocked("/store");
        let generation = generator
            .max_files(1)
            .file_sizes(SizeChooser::fixed(FILE_SIZE))
            .build()
            .generate()
            .expect("generation succeeds");
        let path = hash_to_path(Path::new("/store"), generation.chain_tip());
        let mut bytes = ctrl.read_file(&path).expect("the file exists");
        bytes.extend_from_slice(&[0xAB; 8192]);
        ctrl.write_file(&path, bytes).expect("the file is writable");
        ctrl.fail_read_at(FILE_SIZE + 5000, io::ErrorKind::PermissionDenied);
        let report = ctrl
            .verifier("/store")
            .jobs(NonZeroUsize::MIN)
            .verify()
            .expect("verification runs");

        let corruption = report
            .corruption_reports()
            .next()
            .expect("an unreadable file with a valid header is analyzed");
        assert_eq!(corruption.class(), CorruptionClass::Unreadable);
        assert_eq!(corruption.unreadable_bytes(), 0);
        let [extra] = corruption.regions() else {
            panic!("one region: {:?}", corruption.regions());
        };
        assert!(
            matches!(extra.pattern(), CorruptionPattern::ExtraBytes { .. }),
            "{extra:?}"
        );
        let note = reread_note(corruption).expect("an unreadable report gets a note");
        assert!(
            note.contains("the 8,192 extra bytes past it are not reread"),
            "{note}"
        );

        // A report whose reread failed again shows its unreadable bytes
        // instead of a note.
        let report = unreadable_store_report();
        let corruption = report
            .corruption_reports()
            .next()
            .expect("an unreadable file with a valid header is analyzed");
        assert!(corruption.unreadable_bytes() > 0);
        assert_eq!(reread_note(corruption), None);
    }

    #[test]
    fn unchecked_content_names_the_file_and_the_allocation_failure() {
        let diagnostic = Diagnostic::UncheckedContent {
            path: PathBuf::from("/store/aa/bb/cc/dd"),
            source: io::Error::from(io::ErrorKind::OutOfMemory),
        };
        assert_eq!(diagnostic.severity(), Severity::Unreadable);
        assert_eq!(
            message(&diagnostic),
            "Cannot compute the file ID of /store/aa/bb/cc/dd: out of memory (its content was \
             not checked)"
        );
    }
}
