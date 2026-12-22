//! Agent Volumes archive-and-integrity conformance runner (slice 1).
//!
//! Clean-room implementation of the normalized file-tree digest from the
//! Agent Volumes v0.1.0-rc.1 specification prose (agent-volumes-spec.md,
//! integrity section) and the archive transport profile rules, run against
//! the published fixture files digest-vectors.json,
//! digest-invalid-cases.json, and tar-archive-profile-cases.json.
//! Emits a conformance report in schemas/conformance-report.schema.json
//! shape. Maintained crates only: sha2, base64, serde_json.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::process::exit;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
struct FileEntry {
    path: String,
    entry_type: Option<String>,
    executable: bool,
    content: Vec<u8>,
}

/// Validate one digest-family entry set. Returns the failure category the
/// specification assigns, or None when the set may proceed to hashing.
/// Check order (named sensitivity: no case carries two faults, so the order
/// is taxonomy-derived, not vector-proven): non-regular entry, then path
/// validity, then duplicate normalized paths.
fn digest_reject(entries: &[FileEntry]) -> Option<&'static str> {
    for e in entries {
        if let Some(t) = &e.entry_type {
            if t != "file" {
                return Some("non-regular-file");
            }
        }
    }
    for e in entries {
        if e.path.is_empty() || e.path.starts_with('/') {
            return Some("invalid-path");
        }
        if e.path.split('/').any(|s| s == "." || s == ".." || s.is_empty()) {
            return Some("invalid-path");
        }
    }
    let mut seen = HashSet::new();
    for e in entries {
        if !seen.insert(e.path.clone()) {
            return Some("duplicate-path");
        }
    }
    None
}

/// Validate one tar-family entry set (archive entries are interpreted
/// before normalization). Check order: non-regular entry, then absolute or
/// parent-segment paths, then duplicates after normalization (dot segments
/// dropped), then remaining dot-segment / empty-normalized paths. The
/// duplicate-before-dot order is what the published cases require:
/// `skills/./example.md` beside `skills/example.md` is a duplicate, while a
/// lone `./volume.toml` is an invalid path.
fn archive_reject(entries: &[FileEntry]) -> Option<&'static str> {
    for e in entries {
        if let Some(t) = &e.entry_type {
            if t != "file" {
                return Some("non-regular-archive-entry");
            }
        }
    }
    for e in entries {
        if e.path.starts_with('/') || e.path.split('/').any(|s| s == "..") {
            return Some("invalid-archive-path");
        }
    }
    let normalized: Vec<String> = entries
        .iter()
        .map(|e| {
            e.path
                .split('/')
                .filter(|s| *s != "." && !s.is_empty())
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect();
    let mut seen = HashSet::new();
    for n in &normalized {
        if !seen.insert(n.clone()) {
            return Some("duplicate-archive-path");
        }
    }
    for (e, n) in entries.iter().zip(&normalized) {
        if n.is_empty() || e.path.split('/').any(|s| s == ".") {
            return Some("invalid-archive-path");
        }
    }
    None
}

/// Build the canonical byte stream: records sorted lexicographically by
/// normalized path (byte order of the UTF-8 path), each encoded as
/// `file <path> <executable-flag> <byte-length>\n<content>`.
fn canonical_bytes(entries: &[FileEntry]) -> Vec<u8> {
    let mut sorted: Vec<&FileEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let mut out = Vec::new();
    for e in sorted {
        out.extend_from_slice(
            format!(
                "file {} {} {}\n",
                e.path,
                if e.executable { 1 } else { 0 },
                e.content.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&e.content);
    }
    out
}

fn integrity(entries: &[FileEntry]) -> String {
    let digest = Sha256::digest(canonical_bytes(entries));
    format!("sha256:{}", hex(&digest))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn entry_from(v: &Value) -> FileEntry {
    let content = if let Some(s) = v.get("content").and_then(Value::as_str) {
        s.as_bytes().to_vec()
    } else if let Some(s) = v.get("contentBase64").and_then(Value::as_str) {
        STANDARD.decode(s).expect("contentBase64 decodes")
    } else {
        Vec::new()
    };
    FileEntry {
        path: v
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        entry_type: v
            .get("entryType")
            .and_then(Value::as_str)
            .map(str::to_string),
        executable: v.get("executable").and_then(Value::as_bool).unwrap_or(false),
        content,
    }
}

fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_utc(secs)
}

/// Format epoch seconds as an RFC 3339 UTC timestamp (civil-date conversion).
fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!(
            "usage: agent-volumes-runner <fixtures-dir> <report-out.json>"
        );
        exit(2);
    }
    let fixtures = std::path::Path::new(&args[1]);
    let started = utc_now();
    let mut results: Vec<Value> = Vec::new();
    let mut lines: Vec<String> = Vec::new();

    // --- digest golden vectors -------------------------------------------
    let dv: Value = serde_json::from_str(
        &std::fs::read_to_string(fixtures.join("digest-vectors.json")).unwrap(),
    )
    .unwrap();
    for f in dv["fixtures"].as_array().unwrap() {
        let name = f["name"].as_str().unwrap();
        let entries: Vec<FileEntry> = f["normalizedFiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(entry_from)
            .collect();
        let id = format!("digest-vectors/{name}");
        let mut fail = |cat: &str, msg: String| {
            results.push(json!({
                "id": id, "fixture": "digest-vectors.json", "case": name,
                "area": "digest", "outcome": "fail",
                "failureCategory": cat, "message": msg,
            }));
            lines.push(format!("FAIL {id}: {msg}"));
        };
        if let Some(cat) = digest_reject(&entries) {
            fail(cat, format!("golden vector set rejected as {cat}"));
            continue;
        }
        // Intermediate check: our constructed canonical bytes must equal
        // the canonical input the vector file itself states.
        let mine = canonical_bytes(&entries);
        let stated: Vec<u8> = if let Some(s) = f.get("canonicalInput").and_then(Value::as_str) {
            s.as_bytes().to_vec()
        } else {
            STANDARD
                .decode(f["canonicalInputBase64"].as_str().unwrap())
                .unwrap()
        };
        if mine != stated {
            fail(
                "canonical-input-mismatch",
                format!(
                    "constructed canonical input ({} bytes) differs from the vector's stated canonical input ({} bytes)",
                    mine.len(),
                    stated.len()
                ),
            );
            continue;
        }
        let got = integrity(&entries);
        let want = f["expectedIntegrity"].as_str().unwrap();
        if got == want {
            results.push(json!({
                "id": id, "fixture": "digest-vectors.json", "case": name,
                "area": "digest", "outcome": "pass",
                "message": format!("digest reproduced byte-for-byte: {got}"),
            }));
            lines.push(format!("PASS {id}: {got}"));
        } else {
            fail(
                "digest-mismatch",
                format!("computed {got}, expected {want}"),
            );
        }
    }

    // --- digest invalid cases --------------------------------------------
    let di: Value = serde_json::from_str(
        &std::fs::read_to_string(fixtures.join("digest-invalid-cases.json")).unwrap(),
    )
    .unwrap();
    for c in di["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let entries: Vec<FileEntry> = c["normalizedFiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(entry_from)
            .collect();
        let id = format!("digest-invalid-cases/{name}");
        let want_cat = c["expected"]["failureCategory"].as_str().unwrap();
        match digest_reject(&entries) {
            Some(cat) if cat == want_cat => {
                results.push(json!({
                    "id": id, "fixture": "digest-invalid-cases.json", "case": name,
                    "area": "digest", "outcome": "pass",
                    "message": format!("refused before hash construction with category {cat}"),
                }));
                lines.push(format!("PASS {id}: refused as {cat}"));
            }
            Some(cat) => {
                results.push(json!({
                    "id": id, "fixture": "digest-invalid-cases.json", "case": name,
                    "area": "digest", "outcome": "fail", "failureCategory": cat,
                    "message": format!("refused as {cat}, expected {want_cat}"),
                }));
                lines.push(format!("FAIL {id}: refused as {cat}, expected {want_cat}"));
            }
            None => {
                results.push(json!({
                    "id": id, "fixture": "digest-invalid-cases.json", "case": name,
                    "area": "digest", "outcome": "fail",
                    "failureCategory": "accepted",
                    "message": format!("accepted, expected refusal as {want_cat}"),
                }));
                lines.push(format!("FAIL {id}: accepted, expected {want_cat}"));
            }
        }
    }

    // --- tar archive profile cases ---------------------------------------
    let tp: Value = serde_json::from_str(
        &std::fs::read_to_string(fixtures.join("tar-archive-profile-cases.json")).unwrap(),
    )
    .unwrap();
    for c in tp["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let entries: Vec<FileEntry> = c["archiveEntries"]
            .as_array()
            .unwrap()
            .iter()
            .map(entry_from)
            .collect();
        let id = format!("tar-archive-profile-cases/{name}");
        let want_valid = c["expected"]["valid"].as_bool().unwrap();
        match (archive_reject(&entries), want_valid) {
            (None, true) => {
                results.push(json!({
                    "id": id, "fixture": "tar-archive-profile-cases.json", "case": name,
                    "area": "archive", "outcome": "pass",
                    "message": "archive entries accepted as valid",
                }));
                lines.push(format!("PASS {id}: accepted as valid"));
            }
            (Some(cat), false) => {
                let want_cat = c["expected"]["failureCategory"].as_str().unwrap();
                if cat == want_cat {
                    results.push(json!({
                        "id": id, "fixture": "tar-archive-profile-cases.json", "case": name,
                        "area": "archive", "outcome": "pass",
                        "message": format!("refused with category {cat}"),
                    }));
                    lines.push(format!("PASS {id}: refused as {cat}"));
                } else {
                    results.push(json!({
                        "id": id, "fixture": "tar-archive-profile-cases.json", "case": name,
                        "area": "archive", "outcome": "fail", "failureCategory": cat,
                        "message": format!("refused as {cat}, expected {want_cat}"),
                    }));
                    lines.push(format!("FAIL {id}: refused as {cat}, expected {want_cat}"));
                }
            }
            (None, false) => {
                let want_cat = c["expected"]["failureCategory"].as_str().unwrap();
                results.push(json!({
                    "id": id, "fixture": "tar-archive-profile-cases.json", "case": name,
                    "area": "archive", "outcome": "fail",
                    "failureCategory": "accepted",
                    "message": format!("accepted, expected refusal as {want_cat}"),
                }));
                lines.push(format!("FAIL {id}: accepted, expected {want_cat}"));
            }
            (Some(cat), true) => {
                results.push(json!({
                    "id": id, "fixture": "tar-archive-profile-cases.json", "case": name,
                    "area": "archive", "outcome": "fail", "failureCategory": cat,
                    "message": format!("refused as {cat}, expected valid"),
                }));
                lines.push(format!("FAIL {id}: refused as {cat}, expected valid"));
            }
        }
    }

    let total = results.len();
    let passed = results
        .iter()
        .filter(|r| r["outcome"] == "pass")
        .count();
    let failed = total - passed;
    let report = json!({
        "specVersion": "0.1.0-rc.1",
        "runner": {
            "name": "agent-volumes-runner",
            "version": "0.1.0",
            "command": "agent-volumes-runner <fixtures-dir> <report-out.json>",
        },
        "implementation": {
            "name": "agent-embassy-agent-volumes-runner",
            "version": "0.1.0",
            "roles": ["validator", "harness"],
        },
        "startedAt": started,
        "finishedAt": utc_now(),
        "summary": {
            "outcome": if failed == 0 { "pass" } else { "fail" },
            "total": total, "passed": passed, "failed": failed, "skipped": 0,
        },
        "results": results,
    });
    std::fs::write(
        &args[2],
        serde_json::to_string_pretty(&report).unwrap() + "\n",
    )
    .unwrap();
    for l in &lines {
        println!("{l}");
    }
    println!("TOTAL {total} PASSED {passed} FAILED {failed}");
    if failed > 0 {
        exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, ty: Option<&str>, exec: bool, content: &[u8]) -> FileEntry {
        FileEntry {
            path: path.to_string(),
            entry_type: ty.map(str::to_string),
            executable: exec,
            content: content.to_vec(),
        }
    }

    #[test]
    fn canonical_single_file_matches_published_vector() {
        // digest-vectors.json, single-file-minimal.
        let entries = vec![entry("volume.toml", None, false, b"hello")];
        assert_eq!(canonical_bytes(&entries), b"file volume.toml 0 5\nhello");
        assert_eq!(
            integrity(&entries),
            "sha256:f7e51421b3759bf543486409eed53c8eb4b3a06b840c21b1a72269c835c7f9d1"
        );
    }

    #[test]
    fn canonical_binary_matches_published_vector() {
        // digest-vectors.json, binary-byte-content (content bytes 00 ff 41).
        let entries = vec![entry("bin/blob.dat", None, false, &[0x00, 0xff, 0x41])];
        assert_eq!(
            integrity(&entries),
            "sha256:cb1cdaee35844f18e8313f5213e1826186c3694a6aebc1c67bcdc12a7c5218ca"
        );
    }

    #[test]
    fn digest_reject_categories() {
        assert_eq!(
            digest_reject(&[entry("/volume.toml", None, false, b"hello")]),
            Some("invalid-path")
        );
        assert_eq!(
            digest_reject(&[entry("../volume.toml", None, false, b"hello")]),
            Some("invalid-path")
        );
        assert_eq!(
            digest_reject(&[entry("./volume.toml", None, false, b"hello")]),
            Some("invalid-path")
        );
        assert_eq!(
            digest_reject(&[
                entry("volume.toml", None, false, b"hello"),
                entry("volume.toml", None, false, b"hello again"),
            ]),
            Some("duplicate-path")
        );
        assert_eq!(
            digest_reject(&[entry("linked-skill", Some("symlink"), false, b"")]),
            Some("non-regular-file")
        );
        assert_eq!(digest_reject(&[entry("volume.toml", None, false, b"hello")]), None);
    }

    #[test]
    fn archive_reject_categories() {
        assert_eq!(
            archive_reject(&[entry("/volume.toml", Some("file"), false, b"")]),
            Some("invalid-archive-path")
        );
        assert_eq!(
            archive_reject(&[entry(".", Some("file"), false, b"")]),
            Some("invalid-archive-path")
        );
        assert_eq!(
            archive_reject(&[
                entry("skills/example.md", Some("file"), false, b""),
                entry("skills/./example.md", Some("file"), false, b""),
            ]),
            Some("duplicate-archive-path")
        );
        assert_eq!(
            archive_reject(&[entry("skills/current", Some("symlink"), false, b"")]),
            Some("non-regular-archive-entry")
        );
        assert_eq!(
            archive_reject(&[
                entry("volume.toml", Some("file"), false, b""),
                entry("scripts/run.sh", Some("file"), true, b""),
            ]),
            None
        );
    }

    #[test]
    fn utc_format_epoch() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_735_689_600), "2025-01-01T00:00:00Z");
    }
}
