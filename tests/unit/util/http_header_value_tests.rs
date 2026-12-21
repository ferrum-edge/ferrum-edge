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

/// The spelling, if any, by which `statement` converts text to a `HeaderValue`
/// through http's string path, which is visible-ASCII only from http 1.6.
///
/// `statement` has its whitespace removed, so a call split over several lines
/// reads like a one-line call. `returns_header_value` marks the first statement
/// of a block whose return type names `HeaderValue`.
fn string_conversion_spelling(statement: &str, returns_header_value: bool) -> Option<&'static str> {
    // No `(`, so passing the function as a value is found too.
    const NAMED: [&str; 2] = ["HeaderValue::from_str", "HeaderValue::try_from"];
    // Conversions whose target type is inferred or named elsewhere in the
    // statement.
    const INFERRED: [&str; 11] = [
        ".parse()",
        "str::parse(",
        ".try_into()",
        "FromStr::from_str",
        "FromStr>::from_str",
        "TryFrom::try_from",
        "TryFrom::<",
        "TryFrom<",
        "TryInto::try_into",
        "TryInto::<",
        "TryInto<",
    ];

    if let Some(spelling) = NAMED.into_iter().find(|name| statement.contains(name)) {
        return Some(spelling);
    }
    let parses_to_header_value = statement.split("parse::<").skip(1).any(|after| {
        after
            .split_once('>')
            .is_some_and(|(target, _)| target.trim_end_matches(',').ends_with("HeaderValue"))
    });
    if parses_to_header_value {
        return Some("parse::<HeaderValue>()");
    }
    // A `let` under a `HeaderValue` return type has a type of its own.
    let targets_header_value = statement.contains("HeaderValue")
        || (returns_header_value && !statement.starts_with("let"));
    if targets_header_value {
        return INFERRED.into_iter().find(|name| statement.contains(name));
    }
    None
}

/// Every string conversion to a `HeaderValue` in `source`, with the 1-based
/// line its statement starts on.
///
/// This reads text, not types: it splits on `;`, `{` and `}` and skips `//`
/// comments. It cannot see an inferred conversion whose statement does not name
/// `HeaderValue`, such as `headers.insert(NAME, text.parse()?)`. Clippy's
/// `disallowed-methods` would not help there: it matches the trait method, so it
/// would refuse `parse` and `try_into` for every type.
fn string_conversions(source: &str) -> Vec<(usize, &'static str)> {
    let mut found = Vec::new();
    let mut statement = String::new();
    let mut first_line = 1;
    let mut returns_header_value = false;
    for (index, line) in source.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        // The leading space keeps `http://` in a string literal intact.
        let code = line.split(" //").next().unwrap_or(line);
        for ch in code.chars().filter(|ch| !ch.is_whitespace()) {
            if !matches!(ch, ';' | '{' | '}') {
                if statement.is_empty() {
                    first_line = index + 1;
                }
                statement.push(ch);
                continue;
            }
            if let Some(spelling) = string_conversion_spelling(&statement, returns_header_value) {
                found.push((first_line, spelling));
            }
            returns_header_value = ch == '{'
                && statement
                    .rsplit_once("->")
                    .is_some_and(|(_, output)| output.contains("HeaderValue"));
            statement.clear();
        }
    }
    found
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
        for (line, spelling) in string_conversions(&text) {
            offenders.push(format!(
                "{}:{line}: {spelling}",
                path.strip_prefix(&src_root).unwrap_or(&path).display(),
            ));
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
    for source in [
        "let v = http::HeaderValue::from_str(s)?;",
        "let v = hyper::header::HeaderValue::try_from(s)?;",
        "let v = text.map(http::HeaderValue::from_str);",
        "let v = s.parse::<http::HeaderValue>()?;",
        "let v = s.parse::<HeaderValue>()?;",
        "let v = s\n    .parse::<\n        http::header::HeaderValue,\n    >()?;",
        "let v: http::HeaderValue = s.parse()?;",
        "let v: Option<HeaderValue> = s\n    .parse()\n    .ok();",
        "let v: http::HeaderValue = s.try_into()?;",
        "let v: HeaderValue = std::str::FromStr::from_str(s)?;",
        "let v: HeaderValue = TryFrom::try_from(s)?;",
        "let v: HeaderValue = TryFrom::<String>::try_from(s)?;",
        "let v: HeaderValue = TryInto::try_into(s)?;",
        "let v = <http::HeaderValue as core::str::FromStr>::from_str(s)?;",
        "let v = <HeaderValue as TryFrom<String>>::try_from(s)?;",
        "let v = <&str as TryInto<http::HeaderValue>>::try_into(s)?;",
        "fn f(s: &str) -> Result<HeaderValue, E> { s.parse() }",
        "fn f(s: &str) -> Result<HeaderValue, E> { s.try_into() }",
    ] {
        assert!(!string_conversions(source).is_empty(), "{source}");
    }
    for source in [
        "let v = http::HeaderValue::from_bytes(s.as_bytes())?;",
        "let v = http::HeaderValue::from_static(\"ok\");",
        "let n = s.parse::<u16>()?;",
        "let n: u16 = s.parse()?;",
        "let n = s.parse::<http::HeaderName>()?;",
        "let v = u64::try_from(n).map(http::HeaderValue::from)?;",
        "// let v = http::HeaderValue::from_str(s)?;",
        "let n: u16 = s.parse()?; // not a HeaderValue",
        "let v: HeaderValue = fallback; let n: u16 = s.parse()?;",
        "fn f(s: &str) -> Result<HeaderValue, E> { let n: u16 = s.parse()?; build(n) }",
    ] {
        assert!(string_conversions(source).is_empty(), "{source}");
    }
}

#[test]
fn the_guard_reports_the_line_a_statement_starts_on() {
    assert_eq!(
        string_conversions("let n = 1;\n\nlet v: HeaderValue = s\n    .parse()?;\n"),
        vec![(3, ".parse()")]
    );
}
