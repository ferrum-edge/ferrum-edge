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

#[derive(Copy, Clone, PartialEq, Eq)]
enum TokenKind<'a> {
    Ident(&'a str),
    ColonColon,
    Arrow,
    Colon,
    Eq,
    Dot,
    Lt,
    Gt,
    LParen,
    Semi,
    LBrace,
    RBrace,
    Other,
}

struct Token<'a> {
    kind: TokenKind<'a>,
    line: usize,
}

/// If `bytes[i..]` starts a raw string literal (`r"..."`, `r#"..."#`,
/// `br#"..."#`, `cr#"..."#`), return `(content_start, hash_count)`.
fn raw_string_prefix(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let hash_start = match bytes[i] {
        b'r' => i + 1,
        b'b' | b'c' if bytes.get(i + 1) == Some(&b'r') => i + 2,
        _ => return None,
    };
    let mut j = hash_start;
    while bytes.get(j) == Some(&b'#') {
        j += 1;
    }
    if bytes.get(j) == Some(&b'"') {
        Some((j + 1, j - hash_start))
    } else {
        None
    }
}

/// Lex Rust source into tokens with 1-based line numbers, skipping comments and
/// collapsing string/char/lifetime literals so multi-line calls, comments, and
/// string literals are handled accurately.
fn tokenize_rust_source(source: &str) -> Vec<Token<'_>> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut line = 1usize;

    while i < bytes.len() {
        let byte = bytes[i];
        if byte.is_ascii_whitespace() {
            if byte == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        // Line comment `//...`
        if byte == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment `/* ... */`
        if byte == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let mut depth = 1usize;
            i += 2;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`)
        if let Some((start, hashes)) = raw_string_prefix(bytes, i) {
            let start_line = line;
            i = start;
            while i < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'"'
                    && i + 1 + hashes <= bytes.len()
                    && bytes[i + 1..i + 1 + hashes]
                        .iter()
                        .all(|&hash| hash == b'#')
                {
                    i += 1 + hashes;
                    break;
                } else {
                    i += 1;
                }
            }
            tokens.push(Token {
                kind: TokenKind::Other,
                line: start_line,
            });
            continue;
        }
        // Regular, byte, or C string literal (`"..."`, `b"..."`, `c"..."`)
        let str_start = if byte == b'"' {
            Some(i + 1)
        } else if matches!(byte, b'b' | b'c') && bytes.get(i + 1) == Some(&b'"') {
            Some(i + 2)
        } else {
            None
        };
        if let Some(start) = str_start {
            let start_line = line;
            i = start;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => {
                        if bytes.get(i + 1) == Some(&b'\n') {
                            line += 1;
                        }
                        i = (i + 2).min(bytes.len());
                    }
                    b'"' => {
                        i += 1;
                        break;
                    }
                    b'\n' => {
                        line += 1;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            tokens.push(Token {
                kind: TokenKind::Other,
                line: start_line,
            });
            continue;
        }
        // Byte literal `b'...'`
        if byte == b'b' && bytes.get(i + 1) == Some(&b'\'') {
            let start_line = line;
            i += 2;
            if bytes.get(i) == Some(&b'\\') {
                i = (i + 2).min(bytes.len());
            }
            while i < bytes.len() && bytes[i] != b'\'' && bytes[i] != b'\n' {
                i += 1;
            }
            if bytes.get(i) == Some(&b'\'') {
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Other,
                line: start_line,
            });
            continue;
        }
        // Char literal `'...'` or lifetime `'a` / `'static` / `'_`
        if byte == b'\'' {
            let start_line = line;
            if bytes.get(i + 1) == Some(&b'\\') {
                i += 2;
                if i < bytes.len() {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                while i < bytes.len() && bytes[i] != b'\'' && bytes[i] != b'\n' {
                    i += 1;
                }
                if bytes.get(i) == Some(&b'\'') {
                    i += 1;
                }
            } else if let Some(ch) = source[i + 1..].chars().next()
                && ch != '\''
                && ch != '\n'
                && ch != '\r'
                && bytes.get(i + 1 + ch.len_utf8()) == Some(&b'\'')
            {
                i += 1 + ch.len_utf8() + 1;
            } else {
                i += 1;
                if i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                }
            }
            tokens.push(Token {
                kind: TokenKind::Other,
                line: start_line,
            });
            continue;
        }
        // Identifier or keyword
        if byte.is_ascii_alphabetic() || byte == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Ident(&source[start..i]),
                line,
            });
            continue;
        }
        if byte == b':' && bytes.get(i + 1) == Some(&b':') {
            tokens.push(Token {
                kind: TokenKind::ColonColon,
                line,
            });
            i += 2;
            continue;
        }
        if byte == b'-' && bytes.get(i + 1) == Some(&b'>') {
            tokens.push(Token {
                kind: TokenKind::Arrow,
                line,
            });
            i += 2;
            continue;
        }
        let kind = match byte {
            b':' => TokenKind::Colon,
            b'=' => TokenKind::Eq,
            b'.' => TokenKind::Dot,
            b'<' => TokenKind::Lt,
            b'>' => TokenKind::Gt,
            b'(' => TokenKind::LParen,
            b';' => TokenKind::Semi,
            b'{' => TokenKind::LBrace,
            b'}' => TokenKind::RBrace,
            _ => TokenKind::Other,
        };
        tokens.push(Token { kind, line });
        let step = source[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }

    tokens
}

fn matching_angle_end(tokens: &[Token<'_>], lt_index: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, token) in tokens[lt_index..].iter().enumerate() {
        match token.kind {
            TokenKind::Lt => depth += 1,
            TokenKind::Gt => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(lt_index + offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn has_ident(tokens: &[Token<'_>], expected: &str) -> bool {
    tokens
        .iter()
        .any(|token| matches!(token.kind, TokenKind::Ident(ident) if ident == expected))
}

fn is_string_type_args(tokens: &[Token<'_>]) -> bool {
    let mut saw_string_type = false;
    for token in tokens {
        if let TokenKind::Ident(ident) = token.kind {
            match ident {
                "str" | "String" => saw_string_type = true,
                "alloc" | "core" | "std" | "string" | "primitive" => {}
                _ => return false,
            }
        }
    }
    saw_string_type
}

fn let_has_explicit_non_header_value_type(stmt: &[Token<'_>]) -> bool {
    if !matches!(
        stmt.first().map(|token| token.kind),
        Some(TokenKind::Ident("let"))
    ) {
        return false;
    }
    let Some(eq_index) = stmt
        .iter()
        .position(|token| matches!(token.kind, TokenKind::Eq))
    else {
        return false;
    };
    let lhs = &stmt[1..eq_index];
    lhs.iter()
        .any(|token| matches!(token.kind, TokenKind::Colon))
        && !has_ident(lhs, "HeaderValue")
}

fn check_statement_spellings(
    stmt: &[Token<'_>],
    inherited_header_value_ctx: bool,
    offenders: &mut Vec<(usize, &'static str)>,
) {
    if stmt.is_empty() {
        return;
    }
    let mentions_header_value = has_ident(stmt, "HeaderValue");
    let in_header_value_ctx = mentions_header_value
        || (inherited_header_value_ctx && !let_has_explicit_non_header_value_type(stmt));
    let mut index = 0;

    while index < stmt.len() {
        if matches!(stmt[index].kind, TokenKind::Ident("HeaderValue"))
            && matches!(
                stmt.get(index + 1).map(|token| token.kind),
                Some(TokenKind::ColonColon)
            )
            && let Some(TokenKind::Ident(method @ ("from_str" | "try_from"))) =
                stmt.get(index + 2).map(|token| token.kind)
        {
            let label = if method == "from_str" {
                "HeaderValue::from_str"
            } else {
                "HeaderValue::try_from"
            };
            offenders.push((stmt[index].line, label));
            index += 3;
            continue;
        }

        if matches!(stmt[index].kind, TokenKind::Ident("parse"))
            && matches!(
                stmt.get(index + 1).map(|token| token.kind),
                Some(TokenKind::ColonColon)
            )
            && matches!(
                stmt.get(index + 2).map(|token| token.kind),
                Some(TokenKind::Lt)
            )
            && let Some(end) = matching_angle_end(stmt, index + 2)
            && has_ident(&stmt[index + 3..end], "HeaderValue")
        {
            offenders.push((stmt[index].line, "parse::<HeaderValue>()"));
            index = end + 1;
            continue;
        }

        if matches!(stmt[index].kind, TokenKind::Lt)
            && let Some(end) = matching_angle_end(stmt, index)
            && matches!(
                stmt.get(end + 1).map(|token| token.kind),
                Some(TokenKind::ColonColon)
            )
            && let Some(TokenKind::Ident(method @ ("from_str" | "try_from" | "try_into"))) =
                stmt.get(end + 2).map(|token| token.kind)
            && has_ident(&stmt[index + 1..end], "as")
            && has_ident(&stmt[index + 1..end], "HeaderValue")
        {
            let label = match method {
                "from_str" => "<HeaderValue as FromStr>::from_str",
                "try_from" => "<HeaderValue as TryFrom>::try_from",
                _ => "<_ as TryInto<HeaderValue>>::try_into",
            };
            offenders.push((stmt[index].line, label));
            index = end + 3;
            continue;
        }

        if matches!(stmt[index].kind, TokenKind::Ident("TryInto"))
            && matches!(
                stmt.get(index + 1).map(|token| token.kind),
                Some(TokenKind::ColonColon)
            )
            && matches!(
                stmt.get(index + 2).map(|token| token.kind),
                Some(TokenKind::Lt)
            )
            && let Some(end) = matching_angle_end(stmt, index + 2)
            && matches!(
                stmt.get(end + 1).map(|token| token.kind),
                Some(TokenKind::ColonColon)
            )
            && matches!(
                stmt.get(end + 2).map(|token| token.kind),
                Some(TokenKind::Ident("try_into"))
            )
            && (has_ident(&stmt[index + 3..end], "HeaderValue")
                || (in_header_value_ctx && has_ident(&stmt[index + 3..end], "_")))
        {
            offenders.push((stmt[index].line, "TryInto::<HeaderValue>::try_into"));
            index = end + 3;
            continue;
        }

        if matches!(stmt[index].kind, TokenKind::Ident("TryFrom"))
            && matches!(
                stmt.get(index + 1).map(|token| token.kind),
                Some(TokenKind::ColonColon)
            )
            && matches!(
                stmt.get(index + 2).map(|token| token.kind),
                Some(TokenKind::Lt)
            )
            && let Some(end) = matching_angle_end(stmt, index + 2)
            && matches!(
                stmt.get(end + 1).map(|token| token.kind),
                Some(TokenKind::ColonColon)
            )
            && matches!(
                stmt.get(end + 2).map(|token| token.kind),
                Some(TokenKind::Ident("try_from"))
            )
            && (is_string_type_args(&stmt[index + 3..end])
                || (in_header_value_ctx && has_ident(&stmt[index + 3..end], "_")))
        {
            offenders.push((stmt[index].line, "TryFrom::<...>::try_from"));
            index = end + 3;
            continue;
        }

        if in_header_value_ctx {
            if matches!(stmt[index].kind, TokenKind::Dot | TokenKind::ColonColon)
                && matches!(
                    stmt.get(index + 1).map(|token| token.kind),
                    Some(TokenKind::Ident("parse"))
                )
                && matches!(
                    stmt.get(index + 2).map(|token| token.kind),
                    Some(TokenKind::LParen)
                )
            {
                offenders.push((stmt[index + 1].line, "inferred parse() into HeaderValue"));
                index += 3;
                continue;
            }
            if matches!(stmt[index].kind, TokenKind::Dot)
                && matches!(
                    stmt.get(index + 1).map(|token| token.kind),
                    Some(TokenKind::Ident("try_into"))
                )
                && matches!(
                    stmt.get(index + 2).map(|token| token.kind),
                    Some(TokenKind::LParen)
                )
            {
                offenders.push((
                    stmt[index + 1].line,
                    "inferred .try_into() into HeaderValue",
                ));
                index += 3;
                continue;
            }
            if let TokenKind::Ident(trait_name @ ("FromStr" | "TryFrom" | "TryInto")) =
                stmt[index].kind
                && matches!(
                    stmt.get(index + 1).map(|token| token.kind),
                    Some(TokenKind::ColonColon)
                )
                && let Some(TokenKind::Ident(method @ ("from_str" | "try_from" | "try_into"))) =
                    stmt.get(index + 2).map(|token| token.kind)
                && matches!(
                    (trait_name, method),
                    ("FromStr", "from_str") | ("TryFrom", "try_from") | ("TryInto", "try_into")
                )
            {
                let label = match trait_name {
                    "FromStr" => "FromStr::from_str into HeaderValue",
                    "TryFrom" => "TryFrom::try_from into HeaderValue",
                    _ => "TryInto::try_into into HeaderValue",
                };
                offenders.push((stmt[index].line, label));
                index += 3;
                continue;
            }
        }

        index += 1;
    }
}

/// Find spellings in Rust source that convert a `str` / `String` to a
/// `HeaderValue` through http's string path, which is visible-ASCII only from
/// http 1.6.
///
/// Covers single- and multi-line `HeaderValue::from_str` / `HeaderValue::try_from`,
/// `parse::<...HeaderValue>()`, UFCS (`<HeaderValue as FromStr/TryFrom>::...`,
/// `<_ as TryInto<HeaderValue>>::try_into`, `TryInto::<HeaderValue>::try_into`),
/// `TryFrom::<&str/String>::try_from`, and type-inferred `.parse()`,
/// `.try_into()`, `FromStr::from_str`, `TryFrom::try_from`, and
/// `TryInto::try_into` in statements mentioning `HeaderValue` or inside blocks
/// whose return type or `let` binding mentions `HeaderValue`.
fn string_conversion_spellings(source: &str) -> Vec<(usize, &'static str)> {
    let tokens = tokenize_rust_source(source);
    let mut offenders = Vec::new();
    let mut brace_stack: Vec<bool> = Vec::new();
    let mut stmt_start = 0usize;

    for (index, token) in tokens.iter().enumerate() {
        match token.kind {
            TokenKind::Semi => {
                let inherited = brace_stack.last().copied().unwrap_or(false);
                check_statement_spellings(&tokens[stmt_start..index], inherited, &mut offenders);
                stmt_start = index + 1;
            }
            TokenKind::LBrace => {
                let header = &tokens[stmt_start..index];
                let inherited = brace_stack.last().copied().unwrap_or(false);
                check_statement_spellings(header, inherited, &mut offenders);
                let block_ctx = if let Some(arrow_pos) = header
                    .iter()
                    .rposition(|token| matches!(token.kind, TokenKind::Arrow))
                {
                    has_ident(&header[arrow_pos + 1..], "HeaderValue")
                } else if matches!(header.last().map(|token| token.kind), Some(TokenKind::Eq))
                    && has_ident(header, "HeaderValue")
                {
                    true
                } else {
                    inherited
                };
                brace_stack.push(block_ctx);
                stmt_start = index + 1;
            }
            TokenKind::RBrace => {
                let inherited = brace_stack.last().copied().unwrap_or(false);
                check_statement_spellings(&tokens[stmt_start..index], inherited, &mut offenders);
                brace_stack.pop();
                stmt_start = index + 1;
            }
            _ => {}
        }
    }
    let inherited = brace_stack.last().copied().unwrap_or(false);
    check_statement_spellings(&tokens[stmt_start..], inherited, &mut offenders);

    offenders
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
        for (line, spelling) in string_conversion_spellings(&text) {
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
    for snippet in [
        "let v = http::HeaderValue::from_str(s)?;",
        "let v = hyper::header::HeaderValue::try_from(s)?;",
        "let v = items.map(http::HeaderValue::from_str);",
        "let v = items.map(HeaderValue::try_from);",
        "let v = s.parse::<http::HeaderValue>()?;",
        "let v = s.parse::<HeaderValue>()?;",
        "let v = s\n    .parse::<\n        http::header::HeaderValue,\n    >()?;",
        "let v: http::HeaderValue = text.parse()?;",
        "let v: Option<HeaderValue> = text.parse().ok();",
        "let v: http::HeaderValue = text.try_into()?;",
        "let v: HeaderValue = std::str::FromStr::from_str(text)?;",
        "let v: HeaderValue = core::convert::TryFrom::try_from(text)?;",
        "let v: HeaderValue = TryInto::try_into(text)?;",
        "let v = TryFrom::<String>::try_from(text)?;",
        "let v = core::convert::TryFrom::<&'static str>::try_from(text)?;",
        "let v = <http::HeaderValue as core::str::FromStr>::from_str(text)?;",
        "let v = <HeaderValue as TryFrom<alloc::string::String>>::try_from(text)?;",
        "let v = <&str as TryInto<http::HeaderValue>>::try_into(text)?;",
        "let v = TryInto::<http::HeaderValue>::try_into(text)?;",
        "let v: http::HeaderValue = TryInto::<_>::try_into(text)?;",
        "let v: http::HeaderValue = TryFrom::<_>::try_from(text)?;",
        "fn convert(s: &str) -> Result<HeaderValue, InvalidHeaderValue> { s.parse() }",
        "fn convert(s: &str) -> Result<HeaderValue, InvalidHeaderValue> { s.try_into() }",
        "fn convert(s: &str) -> Result<http::HeaderValue, E> { if ok { return s.parse(); } s.try_into() }",
        "let v: http::HeaderValue = { text.parse()? };",
    ] {
        assert!(
            !string_conversion_spellings(snippet).is_empty(),
            "expected offender for:\n{snippet}"
        );
    }
    assert_eq!(
        string_conversion_spellings("/* line 1\n   line 2 */\nlet v: HeaderValue = text.parse()?;"),
        vec![(3, "inferred parse() into HeaderValue")]
    );
    for snippet in [
        "let v = http::HeaderValue::from_bytes(s.as_bytes())?;",
        "let v = http::HeaderValue::from_static(\"ok\");",
        "let n = s.parse::<u16>()?;",
        "let n = s.parse::<http::HeaderName>()?;",
        "let v: http::HeaderValue = http::HeaderValue::from_bytes(port.parse::<u16>()?.to_string().as_bytes())?;",
        "let v: http::HeaderValue = u64::try_from(n).map(http::HeaderValue::from)?;",
        "let v: http::HeaderValue = http::HeaderValue::from_bytes(TryInto::<&[u8]>::try_into(bytes)?)?;",
        "let v = TryFrom::<&[u8]>::try_from(bytes)?;",
        "// let v = http::HeaderValue::from_str(s)?;",
        "/* let v: HeaderValue = text.parse()?; */",
        "let doc = \"HeaderValue::from_str(s)\";",
        "let raw = r#\"let v: HeaderValue = text.try_into()?;\"#;",
        "fn parse_header(s: &str) -> Result<HeaderValue, E> { let _ = port.parse::<u16>()?; header_value_from_text(s) }",
        "fn parse_header(s: &str) -> Result<HeaderValue, E> { let port: u16 = raw.parse()?; header_value_from_text(s) }",
        "fn outer(s: &str) -> Result<HeaderValue, E> { fn inner(p: &str) -> Result<u16, E> { p.parse() } header_value_from_text(s) }",
    ] {
        assert!(
            string_conversion_spellings(snippet).is_empty(),
            "unexpected offender for:\n{snippet}"
        );
    }
}
