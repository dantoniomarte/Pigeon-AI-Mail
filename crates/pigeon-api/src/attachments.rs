//! Lazy attachment extraction for mail that arrived before inbound extraction
//! existed (Gitea #150 S10).
//!
//! Every received message is stored as one sealed RFC822 document. Mail the
//! receive path stores today is scanned at ingest: [`crate::mime_read`] decodes
//! the parts once, the size policy decides what to keep, and one row per kept
//! part is written together with the completed-scan marker
//! (`messages.attachments_extracted`). Mail that was already in the mailbox when
//! that landed has the document sealed and no rows, so the first authorized read
//! runs the same scan here.
//!
//! # Why this is a shared module
//!
//! The HTTP reader and the MCP tools read the same stored documents, so they
//! must extract through one implementation: two copies of the policy would
//! drift, and a second numbering pass would seal a part under a different AAD
//! than the one a download binds. Both reach [`extract_missing`], which
//!
//! * runs only when the message's scan has not completed yet — the marker is
//!   what keeps a zero-attachment message from being parsed on every read;
//! * never adds rows beside rows that already exist. A pre-`0023` attachment
//!   stores `ordinal` NULL and the partial unique index does not cover it, so a
//!   second, ordinal-bearing set would sit beside it and the id-derived fallback
//!   would list both. Stored rows win: the scan is marked complete and nothing is
//!   inserted;
//! * never modifies `messages.sealed_body`: the document stays sealed verbatim,
//!   which is the whole point of the feature (S1);
//! * writes through [`ApiDb::store_attachment_scan`]: one `BEGIN IMMEDIATE`
//!   transaction of conflict-ignoring rows plus the marker, so two readers that
//!   decrypt the same historical message at the same time cannot duplicate a
//!   row.
//!
//! # What it deliberately does not take
//!
//! No master key. The caller opened the document before calling (it is reading
//! the body), so it already holds the content key and already paid the unwrap. A
//! helper that took the master key would have to unwrap and open a second time
//! to reach the same bytes — the material this needs is the content key and the
//! document it opens.

use store::StoreError;

use crate::aad;
use crate::db::{ApiDb, NewAttachmentRow};
use crate::mime_read::{self, ExtractedAttachment};

/// Most attachment parts one message stores (Gitea #150 S4).
///
/// The same caps a fresh delivery applies, so a historical message yields the
/// row set it would have yielded at ingest instead of a second, more generous
/// policy that depends on when the mail arrived. Kept in sync with
/// `pigeon-smtp`'s `local.rs`, the writer of every new copy.
pub const MAX_ATTACHMENT_PARTS: usize = 20;

/// Largest single decoded attachment part stored: 25 MiB.
pub const MAX_ATTACHMENT_PART_BYTES: usize = 25 * 1024 * 1024;

/// Largest total decoded attachment bytes stored for one message: 35 MiB.
pub const MAX_ATTACHMENT_TOTAL_BYTES: usize = 35 * 1024 * 1024;

/// The caps one scan applies, in decoded bytes.
///
/// A struct instead of three loose constants so the policy is one value: tests
/// drive the same code with tiny caps (the real ones need 25 MiB parts to trip),
/// and production has exactly one place to read them from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AttachmentCaps {
    parts: usize,
    part_bytes: usize,
    total_bytes: usize,
}

impl Default for AttachmentCaps {
    fn default() -> Self {
        Self {
            parts: MAX_ATTACHMENT_PARTS,
            part_bytes: MAX_ATTACHMENT_PART_BYTES,
            total_bytes: MAX_ATTACHMENT_TOTAL_BYTES,
        }
    }
}

/// What one document contributes to a message.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScannedAttachments {
    /// The parts the policy keeps, in document order, with the extractor's own
    /// ordinals: a skipped part still consumes its number, so nothing is
    /// renumbered.
    pub parts: Vec<ExtractedAttachment>,
    /// How many parts the policy dropped; recorded as `messages.skipped_parts`.
    pub skipped_parts: i64,
}

/// Decode one document's attachment parts and apply the size policy.
///
/// The policy never rejects the message (Gitea #150 R3): a part that breaks a cap
/// is skipped and counted, the scan logs the tally in one warning, and the caller
/// still reads the body. It also never renumbers, because the ordinal comes from
/// the extractor and the blob's AAD was sealed under it.
pub fn scan_document(document: &[u8]) -> ScannedAttachments {
    scan_document_with(document, AttachmentCaps::default())
}

fn scan_document_with(document: &[u8], caps: AttachmentCaps) -> ScannedAttachments {
    let mut scan = ScannedAttachments::default();
    let mut skipped = SkippedParts::default();
    let mut total_bytes: usize = 0;
    for part in mime_read::extract_attachments(document) {
        let size = part.bytes.len();
        if let Some(reason) = skip_reason(scan.parts.len(), total_bytes, size, caps) {
            skipped.record(reason);
            continue;
        }
        total_bytes += size;
        scan.parts.push(part);
    }
    // One warning per scan, not one per dropped part: a message with many small
    // parts over the count cap is one document, so it is one line.
    if !skipped.is_empty() {
        tracing::warn!(
            skipped = skipped.total(),
            reasons = %skipped.reasons(),
            "historical attachment parts skipped by the size policy; the message is stored without them"
        );
    }
    scan.skipped_parts = skipped.total();
    scan
}

/// Which cap dropped a part.
///
/// A named value rather than the reason string so [`SkippedParts`] can count
/// them exhaustively: a new cap cannot be added without a counter for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkipReason {
    PartCount,
    PartBytes,
    TotalBytes,
}

impl SkipReason {
    /// The label the scan's summary warning carries.
    fn as_str(self) -> &'static str {
        match self {
            Self::PartCount => "part count cap",
            Self::PartBytes => "per-part size cap",
            Self::TotalBytes => "total size cap",
        }
    }
}

/// What one scan's size policy dropped, counted per cap.
///
/// One counter per cap instead of one log line per part: the scan reports the
/// tally once, so a document that trips a cap on every part still writes a
/// single warning. The total is what `messages.skipped_parts` records.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct SkippedParts {
    part_count: usize,
    part_bytes: usize,
    total_bytes: usize,
}

impl SkippedParts {
    fn record(&mut self, reason: SkipReason) {
        match reason {
            SkipReason::PartCount => self.part_count += 1,
            SkipReason::PartBytes => self.part_bytes += 1,
            SkipReason::TotalBytes => self.total_bytes += 1,
        }
    }

    fn is_empty(&self) -> bool {
        self.part_count + self.part_bytes + self.total_bytes == 0
    }

    /// Every part the policy dropped, across all caps.
    fn total(&self) -> i64 {
        (self.part_count + self.part_bytes + self.total_bytes) as i64
    }

    /// The caps that fired, one `label (count)` per cap, in policy order.
    fn reasons(&self) -> String {
        let mut reasons = Vec::new();
        for (count, reason) in [
            (self.part_count, SkipReason::PartCount),
            (self.part_bytes, SkipReason::PartBytes),
            (self.total_bytes, SkipReason::TotalBytes),
        ] {
            if count > 0 {
                reasons.push(format!("{} ({count})", reason.as_str()));
            }
        }
        reasons.join(", ")
    }
}

/// Why the size policy drops a part, or `None` when it fits.
///
/// `kept` is how many parts are already accepted and `total` the decoded bytes
/// they hold, so the decision is a pure function of the scan state and is tested
/// at every boundary without allocating 25 MiB to prove an off-by-one.
fn skip_reason(kept: usize, total: usize, size: usize, caps: AttachmentCaps) -> Option<SkipReason> {
    if kept >= caps.parts {
        Some(SkipReason::PartCount)
    } else if size > caps.part_bytes {
        Some(SkipReason::PartBytes)
    } else if total.saturating_add(size) > caps.total_bytes {
        Some(SkipReason::TotalBytes)
    } else {
        None
    }
}

/// What one lazy extraction produced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AttachmentExtraction {
    /// Whether this call completed the message's scan: by parsing the document,
    /// or by recording the marker on a message that already held rows. False
    /// when the message was already scanned — including the moment another
    /// reader won the race.
    pub scanned: bool,
    /// Rows this call wrote. Zero on a message that was already scanned: a
    /// repeated read must never duplicate a part.
    pub stored: usize,
    /// Parts the policy dropped for the message, as stored in
    /// `messages.skipped_parts`.
    pub skipped_parts: i64,
}

/// Store the attachment rows of one historical message, if its scan is missing.
///
/// The caller must have authorized the read (scope `decrypt`, the `?sealed=false`
/// view) and decrypted the message's document: this function writes plaintext
/// metadata and sealed blobs and is not an authorization gate itself. It is
/// idempotent — the completion marker is the switch, and a message that already
/// has rows is completed rather than re-extracted — so a page reload, a second
/// client or two concurrent reads of the same message converge on one row set.
///
/// A message row that no longer exists (deleted between the read and this call)
/// yields an empty outcome instead of an error: the caller still has a body to
/// render. A message that already holds attachment rows — every pre-`0023` row
/// has a NULL ordinal, so the conflict-ignoring insert cannot see it — is
/// completed without inserting: the stored rows stay exactly as they are.
pub fn extract_missing(
    db: &ApiDb,
    account_id: i64,
    message_id: i64,
    content_key: &[u8; 32],
    document: &[u8],
) -> Result<AttachmentExtraction, StoreError> {
    let Some(scan) = db.attachment_scan(message_id)? else {
        return Ok(AttachmentExtraction::default());
    };
    if scan.extracted {
        return Ok(AttachmentExtraction {
            scanned: false,
            stored: 0,
            skipped_parts: scan.skipped_parts,
        });
    }
    // Rows that are already there own the message. A row written before `0023`
    // stores a NULL ordinal, which the partial unique index cannot see, so a
    // scan would insert a second copy of every part under an ordinal the legacy
    // row already answers to. Those rows are the ones the download path serves
    // and the AAD they were sealed under is the one bound to them, so the scan
    // records the marker and adds nothing.
    if !db.attachments_for(message_id)?.is_empty() {
        db.record_attachment_scan(message_id, scan.skipped_parts)?;
        return Ok(AttachmentExtraction {
            scanned: true,
            stored: 0,
            skipped_parts: scan.skipped_parts,
        });
    }

    let scanned = scan_document(document);
    // Seal every kept part before the transaction opens: a part that cannot be
    // sealed aborts the scan with nothing written, instead of leaving a
    // half-scanned message whose marker claims completion.
    let mut sealed_blobs = Vec::with_capacity(scanned.parts.len());
    for part in &scanned.parts {
        let attachment_aad = aad::attachment(account_id, message_id, part.ordinal, &part.filename);
        sealed_blobs.push(pigeon_crypto::seal_content(
            content_key,
            &part.bytes,
            attachment_aad.as_bytes(),
        )?);
    }
    let rows: Vec<NewAttachmentRow<'_>> = scanned
        .parts
        .iter()
        .zip(&sealed_blobs)
        .map(|(part, sealed)| NewAttachmentRow {
            ordinal: part.ordinal as i64,
            filename: &part.filename,
            size: part.bytes.len() as i64,
            content_type: &part.content_type,
            sealed_content: sealed,
        })
        .collect();

    let stored = db.store_attachment_scan(message_id, &rows, scanned.skipped_parts)?;
    // The row now holds the authoritative pair: a concurrent reader may have
    // completed the scan first, in which case its count is the stored one.
    let skipped_parts = db
        .attachment_scan(message_id)?
        .map(|scan| scan.skipped_parts)
        .unwrap_or(scanned.skipped_parts);
    Ok(AttachmentExtraction {
        scanned: true,
        stored,
        skipped_parts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pigeon_core::{Direction, EmailAddress};
    use store::{NewMessage, SqliteStorage, Storage};
    use tempfile::TempDir;

    /// Three parts in one document: a small first part, a second part of
    /// `big_bytes` bytes (the one a tiny per-part cap drops) and a small third
    /// part whose ordinal proves nothing was renumbered.
    fn three_parts_document(big_bytes: usize) -> Vec<u8> {
        let mut document = Vec::new();
        document.extend_from_slice(
            b"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
              --b\r\n\
              Content-Type: application/octet-stream\r\n\
              Content-Disposition: attachment; filename=\"first.bin\"\r\n\r\n\
              small\r\n\
              --b\r\n\
              Content-Type: application/octet-stream\r\n\
              Content-Disposition: attachment; filename=\"big.bin\"\r\n\r\n",
        );
        document.extend(std::iter::repeat_n(b'x', big_bytes));
        document.extend_from_slice(
            b"\r\n--b\r\n\
              Content-Type: application/octet-stream\r\n\
              Content-Disposition: attachment; filename=\"last.bin\"\r\n\r\n\
              tail\r\n\
              --b--\r\n",
        );
        document
    }

    fn tiny_caps(part_bytes: usize) -> AttachmentCaps {
        AttachmentCaps {
            parts: 10,
            part_bytes,
            total_bytes: 1024,
        }
    }

    #[test]
    fn the_documented_caps_are_the_ones_the_policy_applies() {
        // A historical message has to be extracted under exactly the caps a fresh
        // delivery applies; changing one without the other makes the row set a
        // function of when the mail arrived.
        let caps = AttachmentCaps::default();
        assert_eq!(caps.parts, 20);
        assert_eq!(caps.part_bytes, 25 * 1024 * 1024);
        assert_eq!(caps.total_bytes, 35 * 1024 * 1024);
    }

    #[test]
    fn a_skipped_middle_part_never_renumbers_its_siblings() {
        // The oversized part keeps ordinal 1 to itself: the part after it is
        // stored as ordinal 2, which is the value its AAD binds.
        let document = three_parts_document(64);
        let scan = scan_document_with(&document, tiny_caps(8));
        assert_eq!(
            scan.parts
                .iter()
                .map(|part| (part.ordinal, part.filename.as_str()))
                .collect::<Vec<_>>(),
            vec![(0, "first.bin"), (2, "last.bin")],
            "kept parts keep the document's ordinals"
        );
        assert_eq!(scan.skipped_parts, 1);
    }

    #[test]
    fn the_part_cap_is_counted_and_does_not_renumber() {
        let mut document = String::from("Content-Type: multipart/mixed; boundary=\"c\"\r\n\r\n");
        for index in 0..12 {
            document.push_str(&format!(
                "--c\r\nContent-Type: application/octet-stream\r\n\
                 Content-Disposition: attachment; filename=\"p{index}.bin\"\r\n\r\n\
                 body-{index}\r\n"
            ));
        }
        document.push_str("--c--\r\n");
        let scan = scan_document_with(
            document.as_bytes(),
            AttachmentCaps {
                parts: 3,
                part_bytes: 1024,
                total_bytes: 1024,
            },
        );
        assert_eq!(
            scan.parts
                .iter()
                .map(|part| part.ordinal)
                .collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert_eq!(scan.skipped_parts, 9);
    }

    #[test]
    fn the_per_part_and_total_caps_are_inclusive_of_their_limit() {
        let document = three_parts_document(64);
        // Exactly at the per-part cap: kept.
        let scan = scan_document_with(&document, tiny_caps(64));
        assert_eq!(scan.parts.len(), 3);
        assert_eq!(scan.skipped_parts, 0);
        // One byte over: the middle part is dropped, the rest survive.
        let scan = scan_document_with(&document, tiny_caps(63));
        assert_eq!(scan.parts.len(), 2);
        assert_eq!(scan.skipped_parts, 1);
        // The total cap counts decoded bytes across parts, in document order: the
        // 64-byte part no longer fits, and the small part after it does.
        let scan = scan_document_with(
            &document,
            AttachmentCaps {
                parts: 10,
                part_bytes: 1024,
                total_bytes: 50,
            },
        );
        assert_eq!(
            scan.parts
                .iter()
                .map(|part| part.filename.as_str())
                .collect::<Vec<_>>(),
            vec!["first.bin", "last.bin"],
            "a part over the remaining total is dropped, the next small one is not"
        );
        assert_eq!(scan.skipped_parts, 1);
    }

    #[test]
    fn skipped_parts_are_summarized_once_per_scan() {
        // The scan logs once, with the count and the caps that fired: a message
        // with many small parts over the count cap used to emit one warning per
        // dropped part. No tracing capture fixture exists in this crate, so this
        // pins the aggregate the one log line is built from.
        let mut skipped = SkippedParts::default();
        assert!(skipped.is_empty());
        assert_eq!(skipped.reasons(), "", "nothing dropped, nothing to name");
        for _ in 0..9 {
            skipped.record(SkipReason::PartCount);
        }
        skipped.record(SkipReason::TotalBytes);
        assert!(!skipped.is_empty());
        assert_eq!(skipped.total(), 10);
        assert_eq!(
            skipped.reasons(),
            "part count cap (9), total size cap (1)",
            "one summary names every cap that fired and how many parts it dropped"
        );
    }

    #[test]
    fn a_document_without_parts_contributes_nothing() {
        for document in [
            b"Content-Type: text/plain\r\n\r\nno parts\r\n".as_slice(),
            b"".as_slice(),
            // PGP/MIME armor is transport, not a file the sender attached.
            b"Content-Type: multipart/encrypted; boundary=\"pgp\"\r\n\r\n\
              --pgp\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\
              --pgp--\r\n"
                .as_slice(),
        ] {
            let scan = scan_document(document);
            assert!(scan.parts.is_empty());
            assert_eq!(scan.skipped_parts, 0);
        }
    }

    // ------------------------------------------------- persistence seam

    fn fixture() -> (TempDir, std::path::PathBuf, SqliteStorage, ApiDb, i64) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("api.db");
        let store = SqliteStorage::open(&path).expect("store migrations");
        let account_id = store
            .create_account(&EmailAddress::parse("owner@example.com").expect("address"))
            .expect("account");
        let db = ApiDb::open(&path).expect("open api db");
        (dir, path, store, db, account_id)
    }

    /// Attachment rows of one message, counted through a separate connection so
    /// the assertion sees what the database holds, not what the API believes.
    fn attachment_row_count(path: &std::path::Path, message_id: i64) -> i64 {
        let conn = rusqlite::Connection::open(path).expect("open raw connection");
        conn.query_row(
            "SELECT COUNT(*) FROM attachments WHERE message_id = ?1",
            [message_id],
            |row| row.get(0),
        )
        .expect("count attachments")
    }

    /// Insert one attachment row the way a **pre-`0023`** writer did: `ordinal`
    /// NULL, which is the shape the partial unique index deliberately does not
    /// cover and the read path resolves from the row id.
    fn seed_legacy_attachment(
        path: &std::path::Path,
        message_id: i64,
        filename: &str,
        sealed_content: &[u8],
    ) {
        let conn = rusqlite::Connection::open(path).expect("open raw connection");
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .expect("busy timeout");
        conn.execute(
            "INSERT INTO attachments (message_id, filename, size, sealed_content)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                message_id,
                filename,
                sealed_content.len() as i64,
                sealed_content
            ],
        )
        .expect("insert legacy attachment");
    }

    /// Store one inbound message row the way the receive path does: reserve the
    /// id, seal the document under it, insert. The extraction tests only need the
    /// parent row and its `direction`.
    fn seed_inbound(store: &SqliteStorage, account_id: i64) -> i64 {
        let reserved = store.reserve_message_id().expect("reserve id");
        let aad = format!("account:{account_id}:message:{reserved}");
        let sealed = pigeon_crypto::seal_content(
            &[0x24; 32],
            b"Content-Type: text/plain\r\n\r\nbody",
            aad.as_bytes(),
        )
        .expect("seal body");
        store
            .insert_message(
                NewMessage {
                    account_id,
                    direction: Direction::In,
                    from_addr: EmailAddress::parse("peer@example.net").expect("sender"),
                    to_addrs: vec![EmailAddress::parse("owner@example.com").expect("recipient")],
                    subject: "hi".to_string(),
                    sealed_body: sealed,
                    idempotency_key: None,
                    delivered_for: None,
                },
                reserved,
            )
            .expect("insert message");
        reserved
    }

    #[test]
    fn a_lazy_scan_stores_parts_under_the_message_aad_and_marks_the_row() {
        let (_dir, _path, store, db, account_id) = fixture();
        let message_id = seed_inbound(&store, account_id);
        let content_key = pigeon_crypto::generate_content_key();
        let document = three_parts_document(4);

        let extraction = extract_missing(&db, account_id, message_id, &content_key, &document)
            .expect("lazy extraction");
        assert!(extraction.scanned);
        assert_eq!(extraction.stored, 3);
        assert_eq!(extraction.skipped_parts, 0);

        let rows = db.attachments_for(message_id).expect("rows");
        assert_eq!(
            rows.iter()
                .map(|row| (row.ordinal, row.filename.as_str()))
                .collect::<Vec<_>>(),
            vec![(0, "first.bin"), (1, "big.bin"), (2, "last.bin")]
        );
        assert_eq!(
            db.attachment_scan(message_id).expect("scan"),
            Some(crate::db::AttachmentScan {
                extracted: true,
                skipped_parts: 0,
            })
        );

        // Every blob opens under the AAD the download path rebuilds, and holds
        // exactly the bytes the extractor found.
        for row in &rows {
            let stored = db
                .attachment(message_id, row.attachment_id)
                .expect("row")
                .expect("stored row");
            let aad = aad::attachment(account_id, message_id, row.ordinal as usize, &row.filename);
            let opened =
                pigeon_crypto::open_content(&content_key, &stored.sealed_content, aad.as_bytes())
                    .expect("open under the message AAD");
            assert_eq!(opened.len() as i64, row.size);
        }
    }

    #[test]
    fn a_completed_scan_is_never_replayed() {
        let (_dir, _path, store, db, account_id) = fixture();
        let message_id = seed_inbound(&store, account_id);
        let content_key = pigeon_crypto::generate_content_key();
        let document = three_parts_document(4);

        extract_missing(&db, account_id, message_id, &content_key, &document).expect("first scan");
        let replay = extract_missing(&db, account_id, message_id, &content_key, &document)
            .expect("replayed scan");
        assert!(!replay.scanned, "the marker must stop a second parse");
        assert_eq!(replay.stored, 0);
        assert_eq!(db.attachments_for(message_id).expect("rows").len(), 3);
    }

    #[test]
    fn a_legacy_row_without_an_ordinal_is_not_duplicated_by_lazy_extraction() {
        // R4: a pre-`0023` row stores `ordinal` NULL, so `0023`'s partial unique
        // index does not cover it. A message that still carries such a row and was
        // never marked scanned must not be extracted: the insert would add an
        // ordinal-bearing set beside the legacy row, the id-derived fallback would
        // list both, and the marker would make the duplicate permanent.
        let (_dir, path, store, db, account_id) = fixture();
        let message_id = seed_inbound(&store, account_id);
        let content_key = pigeon_crypto::generate_content_key();
        let document = three_parts_document(4);

        // The only row of the message, so its effective ordinal is the id-derived
        // 0 — the value its blob was sealed under.
        let aad = aad::attachment(account_id, message_id, 0, "legacy.bin");
        let sealed =
            pigeon_crypto::seal_content(&content_key, b"legacy", aad.as_bytes()).expect("seal");
        seed_legacy_attachment(&path, message_id, "legacy.bin", &sealed);
        assert_eq!(attachment_row_count(&path, message_id), 1);

        let extraction = extract_missing(&db, account_id, message_id, &content_key, &document)
            .expect("lazy extraction");
        assert_eq!(
            extraction.stored, 0,
            "a message that already has rows is not extracted again"
        );
        assert_eq!(
            attachment_row_count(&path, message_id),
            1,
            "the legacy row is preserved and no duplicate set is added"
        );
        let rows = db.attachments_for(message_id).expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].filename, "legacy.bin");
        assert_eq!(
            rows[0].ordinal, 0,
            "its effective id-derived ordinal is unchanged"
        );
        let stored = db
            .attachment(message_id, rows[0].attachment_id)
            .expect("row")
            .expect("stored row");
        let opened =
            pigeon_crypto::open_content(&content_key, &stored.sealed_content, aad.as_bytes())
                .expect("the legacy blob still opens under its own AAD");
        assert_eq!(opened, b"legacy");
        assert_eq!(
            db.attachment_scan(message_id).expect("scan"),
            Some(crate::db::AttachmentScan {
                extracted: true,
                skipped_parts: 0,
            }),
            "the scan is marked complete so later reads stop retrying"
        );

        // A second call is a no-op: the marker answers it before any row is read.
        let replay = extract_missing(&db, account_id, message_id, &content_key, &document)
            .expect("replayed extraction");
        assert!(!replay.scanned);
        assert_eq!(replay.stored, 0);
        assert_eq!(attachment_row_count(&path, message_id), 1);
        assert_eq!(db.attachments_for(message_id).expect("rows").len(), 1);
    }

    #[test]
    fn a_message_that_already_has_rows_is_marked_scanned_without_extracting() {
        // The same rule for a row set an interrupted writer left behind (rows
        // written, marker not): extraction does not add the parts that are
        // missing, because it cannot know whether the missing ones were dropped by
        // the size policy. It preserves what is there and marks the scan complete.
        let (_dir, _path, store, db, account_id) = fixture();
        let message_id = seed_inbound(&store, account_id);
        let content_key = pigeon_crypto::generate_content_key();
        let document = three_parts_document(4);

        let aad = aad::attachment(account_id, message_id, 1, "big.bin");
        let sealed =
            pigeon_crypto::seal_content(&content_key, b"winner", aad.as_bytes()).expect("seal");
        db.insert_attachment(
            message_id,
            1,
            "big.bin",
            6,
            "application/octet-stream",
            &sealed,
        )
        .expect("pre-existing row");

        let extraction = extract_missing(&db, account_id, message_id, &content_key, &document)
            .expect("lazy extraction");
        assert_eq!(extraction.stored, 0, "no part is written beside the row");
        let rows = db.attachments_for(message_id).expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ordinal, 1);
        let existing = db
            .attachment(message_id, rows[0].attachment_id)
            .expect("row")
            .expect("stored row");
        let opened =
            pigeon_crypto::open_content(&content_key, &existing.sealed_content, aad.as_bytes())
                .expect("the pre-existing blob still opens");
        assert_eq!(opened, b"winner", "the stored bytes were not replaced");
        assert_eq!(
            db.attachment_scan(message_id).expect("scan"),
            Some(crate::db::AttachmentScan {
                extracted: true,
                skipped_parts: 0,
            })
        );
    }

    #[test]
    fn a_legacy_null_ordinal_row_blocks_the_scan_instead_of_duplicating_it() {
        // A row written before `0023` stores a NULL ordinal, so `0023`'s partial
        // unique index cannot see it: a scan would insert a second copy of every
        // part under ordinals the legacy row already answers to. The rows that
        // are there own the message — they are what the download path serves,
        // under the AAD they were sealed with — so the marker is recorded and
        // nothing is inserted.
        let (_dir, _path, store, db, account_id) = fixture();
        let message_id = seed_inbound(&store, account_id);
        let content_key = pigeon_crypto::generate_content_key();
        let document = three_parts_document(4);

        let aad = aad::attachment(account_id, message_id, 0, "legacy.bin");
        let sealed =
            pigeon_crypto::seal_content(&content_key, b"winner", aad.as_bytes()).expect("seal");
        db.insert_legacy_attachment(message_id, "legacy.bin", 6, &sealed)
            .expect("pre-0023 row");

        let extraction = extract_missing(&db, account_id, message_id, &content_key, &document)
            .expect("lazy extraction");
        assert_eq!(
            extraction.stored, 0,
            "no part is written next to a legacy row"
        );
        let rows = db.attachments_for(message_id).expect("rows");
        assert_eq!(
            rows.iter()
                .map(|row| row.filename.as_str())
                .collect::<Vec<_>>(),
            vec!["legacy.bin"],
            "the message keeps exactly the rows it arrived with"
        );
        let existing = db
            .attachment(message_id, rows[0].attachment_id)
            .expect("row")
            .expect("stored row");
        let opened =
            pigeon_crypto::open_content(&content_key, &existing.sealed_content, aad.as_bytes())
                .expect("the legacy blob still opens under its own AAD");
        assert_eq!(opened, b"winner", "the stored bytes were not replaced");
        assert_eq!(
            db.attachment_scan(message_id).expect("scan"),
            Some(crate::db::AttachmentScan {
                extracted: true,
                skipped_parts: 0,
            }),
            "the message is scanned, so no later read parses the document again"
        );
    }

    #[test]
    fn a_deleted_message_yields_no_outcome_instead_of_an_error() {
        let (_dir, _path, store, db, account_id) = fixture();
        let message_id = seed_inbound(&store, account_id);
        store.delete_message(message_id).expect("delete message");

        let extraction = extract_missing(
            &db,
            account_id,
            message_id,
            &pigeon_crypto::generate_content_key(),
            b"Content-Type: text/plain\r\n\r\nbody",
        )
        .expect("missing row is not an error");
        assert_eq!(extraction, AttachmentExtraction::default());
        assert_eq!(
            db.attachment_scan(message_id).expect("scan"),
            None,
            "and nothing wrote a marker"
        );
    }
}
