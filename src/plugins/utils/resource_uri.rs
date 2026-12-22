//! Comparing MCP resource URIs by the resource they name.
//!
//! One resource has many spellings: a server may percent-decode a template value
//! before its lookup, or parse the URI with a URL library, which ignores the
//! case of the scheme and authority, skips tabs and line breaks, reads `\` as
//! `/`, resolves dot segments and splits off the fragment. A deny that compares
//! strings holds for one spelling only. The helpers here reduce a URI to the
//! forms such a server may arrive at, so that a deny can be decided on the
//! resource. They are for refusals only: a URI that is sent upstream keeps the
//! spelling the client chose.

use percent_encoding::percent_decode_str;

/// Percent-encoding layers peeled off one URI. A URI that still changes after
/// this many has no form a policy can vouch for.
const MAX_DECODE_ROUNDS: usize = 8;

/// Stands for one `{...}` expression while a template's literal text is reduced.
/// A Unicode noncharacter: it has no meaning in a URI and survives every step.
const EXPRESSION: char = '\u{FFFF}';

/// Every form of a requested resource URI that a deny is compared with.
pub(crate) struct ResourceUriForms(Vec<String>);

impl ResourceUriForms {
    /// `None` when percent-encoding is nested more than [`MAX_DECODE_ROUNDS`]
    /// deep.
    ///
    /// Decoding and path resolution do not commute (an encoded `?` belongs to
    /// the path until it is decoded), so the path is resolved at every layer.
    pub(crate) fn of(uri: &str) -> Option<Self> {
        let layers = decode_layers(uri)?;
        let mut forms = Self(Vec::with_capacity(2));
        if let Some(decoded) = layers.last() {
            forms.add(lowercase_authority(decoded));
        }
        for layer in &layers {
            let without_fragment = layer.split_once('#').map(|(before, _)| before);
            for spelling in std::iter::once(layer.as_str()).chain(without_fragment) {
                let resolved = resolve_path(spelling);
                let decoded = decode_fully(&resolved)?;
                forms.add(resolve_path(&decoded));
                forms.add(lowercase_authority(&decoded));
                forms.add(resolved);
            }
        }
        Some(forms)
    }

    fn add(&mut self, form: String) {
        if !self.0.contains(&form) {
            self.0.push(form);
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }

    /// Whether one of the forms is `canonical` ([`canonical_resource_uri`]).
    pub(crate) fn contains(&self, canonical: &str) -> bool {
        self.iter().any(|form| form == canonical)
    }
}

/// The one form that all spellings of `uri` share: decoded, with a lowercase
/// scheme and authority, and with dot segments and empty path segments removed.
/// `None` under the same condition as [`ResourceUriForms::of`].
pub(crate) fn canonical_resource_uri(uri: &str) -> Option<String> {
    decode_fully(uri).map(|decoded| resolve_path(&decoded))
}

/// A resource URI template that matches [`ResourceUriForms`]. An expression
/// matches any text, as in template routing.
#[derive(Debug, Clone)]
pub(crate) struct ResourceUriPattern {
    /// The literal text around the expressions, for each form of the template.
    forms: Vec<Vec<String>>,
}

impl ResourceUriPattern {
    /// `None` when an expression is not closed, or for a URI
    /// [`canonical_resource_uri`] has no form for.
    pub(crate) fn new(template: &str) -> Option<Self> {
        let mut text = String::with_capacity(template.len());
        let mut rest = template;
        while let Some((literal, expression)) = rest.split_once('{') {
            text.push_str(literal);
            text.push(EXPRESSION);
            rest = expression.split_once('}')?.1;
        }
        text.push_str(rest);
        let decoded = decode_fully(&text)?;
        let resolved = resolve_path(&decoded);
        Some(Self {
            forms: vec![
                literals(&lowercase_authority(&decoded)),
                literals(&resolved),
            ],
        })
    }

    pub(crate) fn matches(&self, uri: &ResourceUriForms) -> bool {
        self.forms
            .iter()
            .any(|literals| uri.iter().any(|form| literals_match(literals, form)))
    }
}

fn literals(text: &str) -> Vec<String> {
    text.split(EXPRESSION).map(str::to_string).collect()
}

/// Whether `text` is the literals in order with any text between them.
fn literals_match(literals: &[String], text: &str) -> bool {
    let Some((first, rest)) = literals.split_first() else {
        return false;
    };
    let Some((last, middle)) = rest.split_last() else {
        return text == first;
    };
    let Some(mut remaining) = text
        .strip_prefix(first.as_str())
        .and_then(|text| text.strip_suffix(last.as_str()))
    else {
        return false;
    };
    for literal in middle {
        let Some((_, after)) = remaining.split_once(literal.as_str()) else {
            return false;
        };
        remaining = after;
    }
    true
}

/// `uri` without the characters a URL parser skips: tabs and line breaks
/// anywhere, spaces and control characters at either end.
fn without_skipped(uri: &str) -> String {
    let mut cleaned = uri.trim_matches(|ch: char| ch <= ' ').to_string();
    cleaned.retain(|ch| !matches!(ch, '\t' | '\n' | '\r'));
    cleaned
}

/// `uri` and each result of percent-decoding it once more, up to the one that
/// decoding leaves unchanged. Bytes that are not UTF-8 become U+FFFD.
fn decode_layers(uri: &str) -> Option<Vec<String>> {
    let mut layers = Vec::with_capacity(2);
    let mut current = without_skipped(uri);
    for _ in 0..=MAX_DECODE_ROUNDS {
        let next = without_skipped(&percent_decode_str(&current).decode_utf8_lossy());
        let settled = next == current;
        layers.push(current);
        if settled {
            return Some(layers);
        }
        current = next;
    }
    None
}

fn decode_fully(uri: &str) -> Option<String> {
    decode_layers(uri)?.pop()
}

/// The offset of the path: after `scheme://authority`, or after `scheme:`.
fn path_start(uri: &str) -> usize {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return 0;
    };
    let start = scheme.len() + 1;
    let slash = ['/', '\\'];
    match rest
        .strip_prefix(slash)
        .and_then(|rest| rest.strip_prefix(slash))
    {
        Some(rest) => start + 2 + rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len()),
        None => start,
    }
}

fn lowercase_authority(uri: &str) -> String {
    let (prefix, rest) = uri.split_at(path_start(uri));
    format!("{}{rest}", prefix.to_ascii_lowercase())
}

/// `uri` with a lowercase scheme and authority, and with `.`, `..` and empty
/// segments removed from its path, where `\` separates segments too. The local
/// spellings of a `file` URI (`file:/x`, `file://localhost/x`) become
/// `file:///x`. The query and the fragment are kept.
fn resolve_path(uri: &str) -> String {
    let (prefix, rest) = uri.split_at(path_start(uri));
    let (path, suffix) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split(['/', '\\']) {
        if segment.is_empty() || is_dots(segment, 1) {
            continue;
        }
        if is_dots(segment, 2) {
            segments.pop();
        } else {
            segments.push(segment);
        }
    }
    let mut resolved = prefix.to_ascii_lowercase().replace('\\', "/");
    if matches!(resolved.as_str(), "file:" | "file://localhost") {
        resolved = "file://".to_string();
    }
    for segment in segments {
        resolved.push('/');
        resolved.push_str(segment);
    }
    resolved.push_str(suffix);
    resolved
}

/// Whether `segment` is `count` dots, each written as `.` or `%2E`.
fn is_dots(segment: &str, count: usize) -> bool {
    let mut rest = segment;
    for _ in 0..count {
        let after = rest
            .strip_prefix('.')
            .or_else(|| rest.strip_prefix("%2e"))
            .or_else(|| rest.strip_prefix("%2E"));
        let Some(after) = after else {
            return false;
        };
        rest = after;
    }
    rest.is_empty()
}
