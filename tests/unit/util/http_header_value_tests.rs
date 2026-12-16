//! `header_value_from_text` keeps the RFC 9110 field-value set across http
//! releases (issue #8064).
//!
//! http 1.6 narrowed `HeaderValue::from_str` (and every other string
//! conversion) to visible ASCII. Ferrum builds header values from text through
//! one helper over `HeaderValue::from_bytes`, so forwarded and configured
//! values keep obs-text. These tests pin the accepted set and keep the string
//! conversions out of `src/`.

use ferrum_edge::util::http_headers::header_value_from_text;
use std::path::{Path, PathBuf};

#[test]
fn accepts_visible_ascii_space_and_tab() {
    let value = header_value_from_text("text/plain; q=0.5\tx").expect("ASCII value");
    assert_eq!(value.as_bytes(), b"text/plain; q=0.5\tx");
    assert_eq!(value.to_str().expect("ASCII view"), "text/plain; q=0.5\tx");
}

#[test]
fn accepts_utf8_text_as_obs_text_bytes() {
    let value = header_value_from_text("café").expect("obs-text value");
    assert_eq!(value.as_bytes(), "café".as_bytes());
    // obs-text has no `to_str()` view; callers read it with `as_bytes()`.
    assert!(value.to_str().is_err());
}

#[test]
fn accepts_the_same_set_as_from_bytes() {
    for byte in 0u8..=0x7f {
        let Some(ch) = char::from_u32(u32::from(byte)) else {
            continue;
        };
        let text = ch.to_string();
        assert_eq!(
            header_value_from_text(&text).is_ok(),
            http::HeaderValue::from_bytes(text.as_bytes()).is_ok(),
            "byte {byte:#04x}"
        );
    }
}

#[test]
fn refuses_control_characters() {
    for text in ["a\rb", "a\nb", "a\0b", "a\x7fb", "a\x01b", "a\x1fb"] {
        assert!(
            header_value_from_text(text).is_err(),
            "{text:?} must be refused"
        );
    }
}

#[test]
fn reqwest_builder_accepts_obs_text_passed_as_bytes() {
    // `RequestBuilder::header(name, &str)` converts through the narrowed
    // string path; Ferrum passes `value.as_bytes()` instead.
    let client = reqwest::Client::new();
    let request = client
        .get("http://127.0.0.1/")
        .header("x-forwarded-host", "café.example".as_bytes())
        .build()
        .expect("obs-text header value builds");
    assert_eq!(
        request
            .headers()
            .get("x-forwarded-host")
            .expect("header present")
            .as_bytes(),
        "café.example".as_bytes()
    );
}

/// Spellings that convert a `str` to a `HeaderValue` through http's string
/// path, which is visible-ASCII only from http 1.6.
fn string_conversion_spelling(line: &str) -> Option<&'static str> {
    if line.contains("HeaderValue::from_str(") {
        return Some("HeaderValue::from_str(");
    }
    if line.contains("HeaderValue::try_from(") {
        return Some("HeaderValue::try_from(");
    }
    let mut rest = line;
    while let Some(start) = rest.find("parse::<") {
        let after = &rest[start + "parse::<".len()..];
        if let Some(end) = after.find('>')
            && after[..end].ends_with("HeaderValue")
        {
            return Some("parse::<HeaderValue>()");
        }
        rest = after;
    }
    None
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_code_under_src_builds_a_header_value_through_the_string_path() {
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let helper = src_root.join("util").join("http_headers.rs");
    let mut files = Vec::new();
    rust_sources(&src_root, &mut files);
    assert!(!files.is_empty(), "no sources found under src/");

    let mut offenders = Vec::new();
    for path in files {
        if path == helper {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        for (index, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            if let Some(spelling) = string_conversion_spelling(line) {
                offenders.push(format!(
                    "{}:{}: {spelling}",
                    path.strip_prefix(&src_root).unwrap_or(&path).display(),
                    index + 1
                ));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "build header values with `util::http_headers::header_value_from_text` \
         (or pass `value.as_bytes()` to a `header(name, value)` builder):\n{}",
        offenders.join("\n")
    );
}

#[test]
fn the_guard_recognizes_every_string_spelling() {
    for line in [
        "let v = http::HeaderValue::from_str(s)?;",
        "let v = hyper::header::HeaderValue::try_from(s)?;",
        "let v = s.parse::<http::HeaderValue>()?;",
        "let v = s.parse::<HeaderValue>()?;",
    ] {
        assert!(string_conversion_spelling(line).is_some(), "{line}");
    }
    for line in [
        "let v = http::HeaderValue::from_bytes(s.as_bytes())?;",
        "let n = s.parse::<u16>()?;",
        "let n = s.parse::<http::HeaderName>()?;",
    ] {
        assert!(string_conversion_spelling(line).is_none(), "{line}");
    }
}
