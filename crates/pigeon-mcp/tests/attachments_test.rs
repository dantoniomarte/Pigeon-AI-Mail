//! End-to-end: an agent lists and downloads the attachments of received mail.
//!
//! Gitea #150 S6/R5 — "an agent can list and fetch an inbound attachment with
//! the same key that reads the message" — and S10: the message that motivated
//! the issue was already in the mailbox, sealed at ingest, with no attachment
//! rows. Reading it with `get_message` must therefore run the shared lazy
//! extraction the HTTP reader uses and list what it stored.
//!
//! The tools are driven through [`pigeon_mcp::tools::dispatch`], the same entry
//! point `tools/call` uses, against a real `SqliteStorage` on a real tempdir
//! database: the point is that the agent reads **the** rows the webmail reads.

mod support;

use base64::Engine as _;
use pigeon_mcp::{aux, tools};
use serde_json::{json, Value};

use support::{call, Fixture};

/// The document's PDF part: text with binary bytes, so a download that mangles
/// encoding or line endings cannot pass by comparing strings.
const PDF_BYTES: &[u8] = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n";

/// The document's second part: bytes that are not valid UTF-8 anywhere.
const BIN_BYTES: &[u8] = &[0x00, 0xff, 0x10, 0x80, 0x7f, 0x0a, 0x41, 0x00, 0xfe];

/// The only part of an attachment-only message: a zip payload (Gitea #196).
const DMARC_ZIP_BYTES: &[u8] = b"PK\x03\x04\x14\x00\x00\x00\x08\x00report";

/// A single-part attachment-only message: no text/html part anywhere.
fn attachment_only_document() -> Vec<u8> {
    let mut document = Vec::new();
    document.extend_from_slice(
        b"From: noreply-dmarc-support@google.com\r\n\
          To: admin@pigeon.local\r\n\
          Subject: Report domain: example.com\r\n\
          MIME-Version: 1.0\r\n\
          Content-Type: application/zip; name=\"google.com!example.com!123.zip\"\r\n\
          Content-Disposition: attachment; filename=\"google.com!example.com!123.zip\"\r\n\
          Content-Transfer-Encoding: base64\r\n\r\n",
    );
    document.extend_from_slice(
        base64::engine::general_purpose::STANDARD
            .encode(DMARC_ZIP_BYTES)
            .as_bytes(),
    );
    document.extend_from_slice(b"\r\n");
    document
}

/// A received MIME document: one plain-text body and two attachment parts.
fn inbound_document() -> Vec<u8> {
    let mut document = Vec::new();
    document.extend_from_slice(
        b"From: billing@example.net\r\n\
          To: admin@pigeon.local\r\n\
          Subject: TEXACO MADRESELVA - Documento Tributario Electronico\r\n\
          MIME-Version: 1.0\r\n\
          Content-Type: multipart/mixed; boundary=\"frontera\"\r\n\r\n\
          --frontera\r\n\
          Content-Type: text/plain; charset=utf-8\r\n\r\n\
          Adjunto su documento tributario.\r\n\
          --frontera\r\n\
          Content-Type: application/pdf\r\n\
          Content-Disposition: attachment; filename=\"documento.pdf\"\r\n\
          Content-Transfer-Encoding: base64\r\n\r\n",
    );
    document.extend_from_slice(
        base64::engine::general_purpose::STANDARD
            .encode(PDF_BYTES)
            .as_bytes(),
    );
    document.extend_from_slice(
        b"\r\n--frontera\r\n\
          Content-Type: application/octet-stream\r\n\
          Content-Disposition: attachment; filename=\"notas.bin\"\r\n\r\n",
    );
    document.extend_from_slice(BIN_BYTES);
    document.extend_from_slice(b"\r\n--frontera--\r\n");
    document
}

/// A document with `parts` attachment parts, each a few bytes: enough to trip
/// the 20-part cap of the size policy without allocating megabytes.
fn many_parts_document(parts: usize) -> Vec<u8> {
    let mut document =
        String::from("MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"c\"\r\n\r\n");
    for index in 0..parts {
        document.push_str(&format!(
            "--c\r\nContent-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"p{index}.bin\"\r\n\r\n\
             body-{index}\r\n"
        ));
    }
    document.push_str("--c--\r\n");
    document.into_bytes()
}

fn attachment_ids(view: &Value) -> Vec<String> {
    view["attachments"]
        .as_array()
        .unwrap_or_else(|| panic!("get_message must list attachments: {view}"))
        .iter()
        .map(|attachment| {
            attachment["id"]
                .as_str()
                .unwrap_or_else(|| panic!("every attachment needs an id: {attachment}"))
                .to_string()
        })
        .collect()
}

fn find_attachment<'a>(view: &'a Value, filename: &str) -> &'a Value {
    view["attachments"]
        .as_array()
        .unwrap_or_else(|| panic!("get_message must list attachments: {view}"))
        .iter()
        .find(|attachment| attachment["filename"] == filename)
        .unwrap_or_else(|| panic!("{filename} must be listed: {view}"))
}

/// S10: a message that arrived before inbound extraction existed has no
/// attachment rows. Its first authorized read extracts them, lists them, and
/// stores exactly the same metadata a fresh delivery would have stored.
#[tokio::test]
async fn get_message_lazily_extracts_a_historical_inbound_message() {
    let fixture = Fixture::new();
    let message_id = fixture.seed_inbound(1, &inbound_document());

    // The premise: sealed at ingest, no rows, scan not completed.
    assert!(
        fixture
            .api_db
            .attachments_for(message_id)
            .expect("rows")
            .is_empty(),
        "a historical message starts with no attachment rows"
    );
    assert_eq!(
        fixture.api_db.attachment_scan(message_id).expect("scan"),
        Some(pigeon_api::db::AttachmentScan {
            extracted: false,
            skipped_parts: 0,
        })
    );

    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;

    // The body is still the readable body.
    assert!(
        view["text"]
            .as_str()
            .unwrap_or_default()
            .contains("Adjunto su documento tributario."),
        "{view}"
    );

    // The list carries id, filename, size, content type and ordinal.
    let pdf = find_attachment(&view, "documento.pdf");
    assert!(
        pdf["id"].as_str().is_some_and(|id| id.starts_with("atc_")),
        "{pdf}"
    );
    assert_eq!(pdf["size"], PDF_BYTES.len() as u64, "{pdf}");
    assert_eq!(pdf["content_type"], "application/pdf", "{pdf}");
    assert_eq!(pdf["ordinal"], 0, "the first part keeps ordinal 0: {pdf}");
    let binary = find_attachment(&view, "notas.bin");
    assert_eq!(binary["size"], BIN_BYTES.len() as u64, "{binary}");
    assert_eq!(
        binary["content_type"], "application/octet-stream",
        "{binary}"
    );
    assert_eq!(binary["ordinal"], 1, "{binary}");
    assert_eq!(view["skipped_parts"], 0, "{view}");

    // And the rows landed in the same table the webmail reads, marker included.
    let stored = fixture
        .api_db
        .attachments_for(message_id)
        .expect("stored rows");
    assert_eq!(
        stored
            .iter()
            .map(|row| (row.ordinal, row.filename.as_str(), row.size))
            .collect::<Vec<_>>(),
        vec![
            (0, "documento.pdf", PDF_BYTES.len() as i64),
            (1, "notas.bin", BIN_BYTES.len() as i64),
        ]
    );
    assert_eq!(
        fixture.api_db.attachment_scan(message_id).expect("scan"),
        Some(pigeon_api::db::AttachmentScan {
            extracted: true,
            skipped_parts: 0,
        })
    );

    // A second read answers the same ids: the completed scan is not replayed, so
    // repeated reads never duplicate a part.
    let again = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;
    assert_eq!(attachment_ids(&again), attachment_ids(&view));
    assert_eq!(
        fixture
            .api_db
            .attachments_for(message_id)
            .expect("rows")
            .len(),
        2
    );
}

/// Gitea #196: an attachment-only message (a Google DMARC report zip) has no
/// text/html part. `get_message` uses the same `split_parts` reader as HTTP,
/// so it must omit both body fields and still list the attachment.
#[tokio::test]
async fn get_message_attachment_only_mail_has_no_body_and_lists_the_attachment() {
    let fixture = Fixture::new();
    let message_id = fixture.seed_inbound(1, &attachment_only_document());

    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;

    assert!(
        view.get("text").is_none(),
        "the wire must not become body text: {view}"
    );
    assert!(view.get("html").is_none(), "no html part exists: {view}");
    let zip = find_attachment(&view, "google.com!example.com!123.zip");
    assert_eq!(zip["content_type"], "application/zip", "{zip}");
    assert_eq!(zip["size"], DMARC_ZIP_BYTES.len() as u64, "{zip}");
}

/// Rule 2: the gate is deliberately narrow. Multipart attachment-only mail
/// keeps the baseline verbatim body; the attachment stays listed.
#[tokio::test]
async fn get_message_multipart_attachment_only_keeps_the_verbatim_body() {
    let fixture = Fixture::new();
    let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
        \r\n\
        --m\r\n\
        Content-Type: application/zip; name=\"report.zip\"\r\n\
        Content-Disposition: attachment; filename=\"report.zip\"\r\n\
        Content-Transfer-Encoding: base64\r\n\
        \r\n\
        UEsDBAoAAAAAAA==\r\n\
        --m--\r\n";
    let message_id = fixture.seed_inbound(1, document);

    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;

    let expected = std::str::from_utf8(document).expect("UTF-8 wire");
    assert_eq!(
        view["text"].as_str(),
        Some(expected),
        "multipart attachment-only mail must keep the verbatim body: {view}"
    );
    assert!(view.get("html").is_none(), "no html part exists: {view}");
    let zip = find_attachment(&view, "report.zip");
    assert_eq!(zip["content_type"], "application/zip", "{zip}");
}

/// Rule 4: a single-part attachment without Content-Disposition: attachment
/// is not listed as an attachment, so `get_message` keeps the verbatim body.
#[tokio::test]
async fn get_message_single_part_attachment_without_disposition_keeps_the_verbatim_body() {
    let fixture = Fixture::new();
    let document = b"Content-Type: application/zip; name=\"report.zip\"\r\n\
        Content-Transfer-Encoding: base64\r\n\
        \r\n\
        UEsDBAoAAAAAAA==\r\n";
    let message_id = fixture.seed_inbound(1, document);

    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;

    let expected = std::str::from_utf8(document).expect("UTF-8 wire");
    assert_eq!(
        view["text"].as_str(),
        Some(expected),
        "a part without explicit attachment disposition must surface verbatim: {view}"
    );
    assert!(view.get("html").is_none(), "no html part exists: {view}");
}

/// Rule 3: text/plain is a body type the reader shows even when the sender
/// marked it as an attachment.
#[tokio::test]
async fn get_message_single_part_text_attachment_still_reads_as_text() {
    let fixture = Fixture::new();
    let document = b"Content-Type: text/plain; charset=utf-8\r\n\
        Content-Disposition: attachment; filename=\"notes.txt\"\r\n\
        \r\n\
        readable text\r\n";
    let message_id = fixture.seed_inbound(1, document);

    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;

    assert_eq!(
        view["text"].as_str(),
        Some("readable text"),
        "text/plain must still read as the body: {view}"
    );
    assert!(view.get("html").is_none(), "no html part exists: {view}");
}

/// The #196 finding: an inline application/xhtml+xml part is not an explicit
/// attachment, so `get_message` keeps the verbatim body and lists the zip.
#[tokio::test]
async fn get_message_xhtml_part_with_attachment_keeps_the_verbatim_body() {
    let fixture = Fixture::new();
    let document = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\
        \r\n\
        --m\r\n\
        Content-Type: application/xhtml+xml; charset=utf-8\r\n\
        \r\n\
        <html><body>report</body></html>\r\n\
        --m\r\n\
        Content-Type: application/zip; name=\"report.zip\"\r\n\
        Content-Disposition: attachment; filename=\"report.zip\"\r\n\
        Content-Transfer-Encoding: base64\r\n\
        \r\n\
        UEsDBAoAAAAAAA==\r\n\
        --m--\r\n";
    let message_id = fixture.seed_inbound(1, document);

    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;

    let expected = std::str::from_utf8(document).expect("UTF-8 wire");
    assert_eq!(
        view["text"].as_str(),
        Some(expected),
        "xhtml content must surface verbatim: {view}"
    );
    assert!(view.get("html").is_none(), "no html part exists: {view}");
    let zip = find_attachment(&view, "report.zip");
    assert_eq!(zip["content_type"], "application/zip", "{zip}");
}

/// Every content-bearing leaf is an explicit attachment: `get_message` omits
/// both body fields and still lists the csv for download.
#[tokio::test]
async fn get_message_explicit_csv_attachment_only_has_no_body_and_lists_the_attachment() {
    let fixture = Fixture::new();
    let document = b"Content-Type: text/csv; name=\"report.csv\"\r\n\
        Content-Disposition: attachment; filename=\"report.csv\"\r\n\
        \r\n\
        name,value\r\n\
        a,1\r\n";
    let message_id = fixture.seed_inbound(1, document);

    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;

    assert!(
        view.get("text").is_none(),
        "the wire must not become body text: {view}"
    );
    assert!(view.get("html").is_none(), "no html part exists: {view}");
    let csv = find_attachment(&view, "report.csv");
    assert_eq!(csv["content_type"], "text/csv", "{csv}");
}

/// R1-001: a PGP/MIME message has no text/html part, but its armor is the
/// payload. `get_message` must keep the verbatim fallback instead of reporting
/// an empty body.
#[tokio::test]
async fn get_message_pgp_mime_mail_keeps_the_verbatim_body() {
    let fixture = Fixture::new();
    let document = b"Content-Type: multipart/encrypted; boundary=\"pgp\"\r\n\
        \r\n\
        --pgp\r\n\
        Content-Type: application/pgp-encrypted\r\n\
        \r\n\
        Version: 1\r\n\
        --pgp\r\n\
        Content-Type: application/octet-stream\r\n\
        \r\n\
        -----BEGIN PGP MESSAGE-----\r\n\
        hQEMA\r\n\
        --pgp--\r\n";
    let message_id = fixture.seed_inbound(1, document);

    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;

    let expected = std::str::from_utf8(document).expect("UTF-8 wire");
    assert_eq!(
        view["text"].as_str(),
        Some(expected),
        "PGP/MIME armor must surface verbatim: {view}"
    );
    assert!(view.get("html").is_none(), "no html part exists: {view}");
}

/// R4-001: a multipart without a boundary parameter is unreadable wire, not an
/// attachment-only message. `get_message` must keep the verbatim fallback.
#[tokio::test]
async fn get_message_malformed_multipart_keeps_the_verbatim_body() {
    let fixture = Fixture::new();
    let document = b"Content-Type: multipart/mixed\r\n\
        \r\n\
        --x\r\n\
        Content-Type: text/plain\r\n\
        \r\n\
        body\r\n\
        --x--\r\n";
    let message_id = fixture.seed_inbound(1, document);

    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;

    let expected = std::str::from_utf8(document).expect("UTF-8 wire");
    assert_eq!(
        view["text"].as_str(),
        Some(expected),
        "unreadable MIME must surface verbatim: {view}"
    );
    assert!(view.get("html").is_none(), "no html part exists: {view}");
}

/// S6/R5: the same read that lists an attachment can fetch its bytes, byte for
/// byte, with the metadata the download needs to name the file.
#[tokio::test]
async fn download_attachment_returns_byte_identical_base64_and_metadata() {
    let fixture = Fixture::new();
    let message_id = fixture.seed_inbound(1, &inbound_document());
    let message_public_id = aux::message_public_id(message_id);

    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": message_public_id }),
    )
    .await;

    for (filename, bytes, content_type) in [
        ("documento.pdf", PDF_BYTES, "application/pdf"),
        ("notas.bin", BIN_BYTES, "application/octet-stream"),
    ] {
        let attachment = find_attachment(&view, filename);
        let attachment_id = attachment["id"].as_str().expect("attachment id");
        let downloaded = call(
            &fixture.state,
            "download_attachment",
            json!({ "message_id": message_public_id, "attachment_id": attachment_id }),
        )
        .await;

        assert_eq!(downloaded["filename"], filename, "{downloaded}");
        assert_eq!(downloaded["content_type"], content_type, "{downloaded}");
        assert_eq!(downloaded["size"], bytes.len() as u64, "{downloaded}");
        assert_eq!(downloaded["attachment_id"], attachment_id, "{downloaded}");
        assert_eq!(downloaded["message_id"], message_public_id, "{downloaded}");
        assert_eq!(downloaded["encoding"], "base64", "{downloaded}");

        let encoded = downloaded["base64"]
            .as_str()
            .unwrap_or_else(|| panic!("the payload must be base64 text: {downloaded}"));
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("the payload must be valid base64");
        assert_eq!(
            decoded, bytes,
            "{filename} must come back byte-identical to what the sender attached"
        );

        // Never the sealed blob: the row keeps an envelope, the download holds
        // the plaintext part.
        let stored = fixture
            .api_db
            .attachments_for(message_id)
            .expect("rows")
            .into_iter()
            .find(|row| row.filename == filename)
            .expect("stored row");
        let sealed = fixture
            .api_db
            .attachment(message_id, stored.attachment_id)
            .expect("row")
            .expect("stored blob");
        assert_ne!(
            decoded, sealed.sealed_content,
            "a download must never hand out the sealed envelope"
        );
    }
}

/// Repeated downloads and repeated reads keep one row per part, and the key
/// that reads the message is the one that fetches its attachments.
#[tokio::test]
async fn repeated_downloads_never_duplicate_rows_and_need_the_reading_key() {
    let fixture = Fixture::new();
    let message_id = fixture.seed_inbound(1, &inbound_document());
    let message_public_id = aux::message_public_id(message_id);

    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": message_public_id }),
    )
    .await;
    let attachment_id = find_attachment(&view, "documento.pdf")["id"]
        .as_str()
        .expect("attachment id")
        .to_string();

    // An id that names no part of this message is refused as not found, and the
    // refusal writes nothing.
    let missing = tools::dispatch(
        "download_attachment",
        &json!({ "message_id": message_public_id, "attachment_id": "atc_0000ffff" }),
        &fixture.state,
    )
    .await
    .expect_err("an unknown attachment id must be refused");
    assert!(missing.contains("not found"), "{missing}");

    for _ in 0..3 {
        let downloaded = call(
            &fixture.state,
            "download_attachment",
            json!({ "message_id": message_public_id, "attachment_id": attachment_id }),
        )
        .await;
        assert_eq!(downloaded["size"], PDF_BYTES.len() as u64, "{downloaded}");
        // The same answer every time: the row set is not rebuilt per download.
        assert_eq!(
            fixture
                .api_db
                .attachments_for(message_id)
                .expect("rows")
                .len(),
            2,
            "repeated downloads must not duplicate a part"
        );
    }
    assert_eq!(
        fixture
            .api_db
            .attachments_for(message_id)
            .expect("rows")
            .iter()
            .map(|row| row.ordinal)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
}

/// Another mailbox's message is out of reach for both tools — and an attachment
/// id from a foreign message is not a way around it.
#[tokio::test]
async fn a_foreign_message_and_its_attachments_stay_unreachable() {
    let fixture = Fixture::new();
    let other_account = fixture.account("member@example.org");
    let foreign_message = fixture.seed_inbound(other_account, &inbound_document());
    let foreign_public_id = aux::message_public_id(foreign_message);

    // The foreign row carries a valid wrapped key, so only the account check can
    // stop the read: the refusal must be ownership, not a decryption accident.
    let read_error = tools::dispatch(
        "get_message",
        &json!({ "id": foreign_public_id }),
        &fixture.state,
    )
    .await
    .expect_err("a foreign message must never be readable");
    assert!(
        read_error.contains("belongs to another account"),
        "{read_error}"
    );
    assert!(!read_error.contains("unwrap"), "{read_error}");

    let download_error = tools::dispatch(
        "download_attachment",
        &json!({ "message_id": foreign_public_id, "attachment_id": "atc_00000001" }),
        &fixture.state,
    )
    .await
    .expect_err("a foreign attachment must never be downloadable");
    assert!(
        download_error.contains("belongs to another account"),
        "{download_error}"
    );

    // A foreign attachment row, reachable by id but not through the actor's own
    // message: the lookup is scoped to the message that was authorized.
    let own_message = fixture.seed_inbound(1, &inbound_document());
    let aad = format!("account:{other_account}:message:{foreign_message}:attachment:0:x.bin");
    let sealed = pigeon_crypto::seal_content(&[0x3cu8; 32], b"not yours", aad.as_bytes())
        .expect("seal foreign blob");
    fixture
        .api_db
        .insert_attachment(
            foreign_message,
            0,
            "theirs.bin",
            9,
            "application/octet-stream",
            &sealed,
        )
        .expect("foreign row");
    let foreign_attachment_id = fixture
        .api_db
        .attachments_for(foreign_message)
        .expect("foreign rows")
        .first()
        .expect("the seeded foreign row")
        .public_id
        .clone();
    let error = tools::dispatch(
        "download_attachment",
        &json!({
            "message_id": aux::message_public_id(own_message),
            "attachment_id": foreign_attachment_id,
        }),
        &fixture.state,
    )
    .await
    .expect_err("an attachment of another message is not reachable through this one");
    assert!(
        error.contains("not found"),
        "the lookup must be scoped to the authorized message: {error}"
    );
    assert!(
        !error.contains("not yours"),
        "no foreign byte may leak into the refusal: {error}"
    );

    // The foreign message's own scan never ran: refusing the read did not write
    // rows for a mailbox the actor does not own.
    assert!(
        fixture
            .api_db
            .attachments_for(foreign_message)
            .expect("rows")
            .iter()
            .all(|row| row.filename != "documento.pdf"),
        "a refused read must not extract into a foreign mailbox"
    );
}

/// R3: a message whose parts were dropped by the size policy says so, and the
/// parts it kept stay downloadable under their document ordinals.
#[tokio::test]
async fn get_message_reports_the_parts_the_size_policy_dropped() {
    let fixture = Fixture::new();
    let message_id = fixture.seed_inbound(1, &many_parts_document(21));
    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;

    let attachments = view["attachments"].as_array().expect("attachments");
    assert_eq!(
        attachments.len(),
        20,
        "the part-count cap keeps 20 parts: {view}"
    );
    assert_eq!(
        view["skipped_parts"], 1,
        "the dropped part is counted, not hidden: {view}"
    );
    // Nothing was renumbered: the last kept part still carries ordinal 19.
    assert_eq!(
        attachments.last().expect("last kept part")["ordinal"],
        19,
        "{view}"
    );

    let last = attachments.last().expect("last kept part");
    let downloaded = call(
        &fixture.state,
        "download_attachment",
        json!({
            "message_id": aux::message_public_id(message_id),
            "attachment_id": last["id"].as_str().expect("attachment id"),
        }),
    )
    .await;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(downloaded["base64"].as_str().expect("base64"))
        .expect("valid base64");
    assert_eq!(decoded, b"body-19", "the kept part is the sender's bytes");
}

/// A message with no attachments is still a completed scan: the marker stops a
/// reparse on every read, and the agent sees an honest empty list.
#[tokio::test]
async fn a_message_without_attachments_reports_an_empty_list_and_scans_once() {
    let fixture = Fixture::new();
    let message_id = fixture.seed_inbound(
        1,
        b"From: peer@example.net\r\nSubject: plain\r\n\r\njust text\r\n",
    );
    let view = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;
    assert_eq!(view["attachments"], json!([]), "{view}");
    assert_eq!(view["skipped_parts"], 0, "{view}");
    assert_eq!(
        fixture.api_db.attachment_scan(message_id).expect("scan"),
        Some(pigeon_api::db::AttachmentScan {
            extracted: true,
            skipped_parts: 0,
        }),
        "the zero-attachment message is marked scanned, so it is parsed once"
    );

    let again = call(
        &fixture.state,
        "get_message",
        json!({ "id": aux::message_public_id(message_id) }),
    )
    .await;
    assert_eq!(again["attachments"], json!([]), "{again}");
}

/// The catalog an agent lists before calling: both attachment surfaces are
/// advertised, with an object schema and a description that says what comes back.
#[test]
fn the_catalog_advertises_both_attachment_surfaces() {
    let catalog = tools::all_tools();
    assert_eq!(catalog.len(), 36, "the documented tool count");

    let download = catalog
        .iter()
        .find(|tool| tool["name"] == "download_attachment")
        .expect("download_attachment must be advertised");
    assert_eq!(download["inputSchema"]["type"], "object", "{download}");
    assert!(
        download["description"]
            .as_str()
            .is_some_and(|text| text.contains("base64")),
        "the description must say the payload is base64: {download}"
    );
    let required = download["inputSchema"]["required"]
        .as_array()
        .expect("required list");
    for field in ["message_id", "attachment_id"] {
        assert!(
            required.iter().any(|value| value == field),
            "`{field}` must be required: {download}"
        );
    }
    // The handler accepts `id` — the field `get_message` answers with — but a
    // schema-validating client can only use what the schema declares. The alias
    // is declared with the same type, `message_id` stays the preferred name.
    let id_alias = &download["inputSchema"]["properties"]["id"];
    assert_eq!(
        id_alias["type"], "string",
        "the alias is the same string type as message_id: {download}"
    );
    assert!(
        id_alias["description"].as_str().is_some_and(|text| {
            let description = text.to_lowercase();
            description.contains("alias") && description.contains("message_id")
        }),
        "the alias must name what it aliases and which name is preferred: {download}"
    );

    let get = catalog
        .iter()
        .find(|tool| tool["name"] == "get_message")
        .expect("get_message must stay advertised");
    assert!(
        get["description"]
            .as_str()
            .is_some_and(|text| text.contains("attachments") && text.contains("skipped_parts")),
        "get_message must document the attachment list: {get}"
    );
}
