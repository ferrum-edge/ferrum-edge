//! JSON body transformation utilities using dot-notation field paths.
//!
//! Provides helpers for navigating and mutating nested JSON structures
//! using dot-delimited paths (e.g., `"user.address.city"`). Supports:
//! - Nested object traversal
//! - Array indexing via numeric segments (`"items.0.name"`)
//! - Dot escape via backslash for keys containing literal dots (`"weird\\.key"`)
//! - Literal backslash escape (`"\\\\"` → single `\`)
//!
//! Only `\.` and `\\` are recognized escape sequences. Any other `\X`
//! preserves both characters literally so that keys containing backslashes
//! (e.g. `device\serial`) behave the same as they did before dot-escape
//! support was introduced.
//!
//! Used by `request_transformer` and `response_transformer` plugins to
//! support `target: "body"` rules.
//!
//! ## Ambiguous and BOM-prefixed documents (GHSA-pq95-952r-2x32)
//!
//! One optional leading UTF-8 byte order mark is stripped before the body is
//! parsed, so the rules apply to a BOM-prefixed document exactly as they do to
//! the bare one; a rewritten document is re-serialized without the BOM.
//!
//! The (BOM-stripped) candidate is then screened with the shared bounded
//! duplicate-member scanner ([`crate::util::json_dup_keys`]) before
//! `serde_json` ever sees it. `serde_json` keeps the LAST of two same-named
//! members while many downstream parsers keep the FIRST, so a rule evaluated
//! over the collapsed value would leave the occurrence the next parser reads
//! untouched. A document the screen cannot vouch for (duplicate member names
//! compared after escape decoding, an invalid surrogate escape, or an exhausted
//! scan budget) is reported as [`RequestBodyRulesOutcome::Ambiguous`] /
//! [`BoundedBodyRulesOutcome::Ambiguous`] and the caller must refuse it rather
//! than forward the original bytes. So is a document the screen validated as
//! well-formed but `serde_json` could not materialize (for example nesting
//! deeper than its recursion limit): see [`UNMATERIALIZABLE_JSON_REASON`].
//! Bytes that are not JSON at all keep their existing parse-error handling. The screen runs only on the body-rule path,
//! so an instance without body rules pays nothing.
//!
//! ## Member-name case
//!
//! Rules match member names exactly, but many backends bind them ignoring case.
//! The request side therefore refuses a document with a member that a `remove`,
//! `update` or `rename` rule misses only because of letter case
//! ([`MEMBER_CASE_VARIANT_REASON`]), unless a rule names that spelling too.
//! `add` keeps a client value anyway, and a response is spelled by the
//! operator's own backend, so neither is checked.

use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};

use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use tracing::{debug, warn};

use crate::util::json_dup_keys::{self, JsonScanMemo};

/// The UTF-8 encoding of U+FEFF. RFC 8259 forbids emitting it but lets a
/// parser ignore it, and many backend JSON parsers do.
const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";

/// Strip one optional leading UTF-8 byte order mark.
///
/// Exactly one is removed: a second BOM is document content that every JSON
/// parser rejects, so it keeps its ordinary parse-error handling.
pub(crate) fn strip_utf8_bom(body: &[u8]) -> &[u8] {
    body.strip_prefix(UTF8_BOM).unwrap_or(body)
}

/// Fixed reason for a document the bounded duplicate-member screen validated as
/// well-formed JSON that `serde_json::Value` still could not materialize — for
/// example nesting between `serde_json`'s 128-level recursion limit and the
/// screen's deeper budget, or a number outside `f64` range
/// (GHSA-pq95-952r-2x32). A downstream parser can accept such a document, so
/// skipping the rules would forward a targeted field untouched.
pub const UNMATERIALIZABLE_JSON_REASON: &str =
    "JSON body is a well-formed document the body rules could not evaluate";

/// Fixed reason for a request document with a member whose name differs from a
/// rule's path segment only in letter case. The rule does not match it, but many
/// backends bind JSON members ignoring case and would read it as the member the
/// rule removes, overwrites or renames.
pub const MEMBER_CASE_VARIANT_REASON: &str =
    "JSON body has a member whose name differs from a body rule only in letter case";

// ── Path parsing ──────────────────────────────────────────────────────────

/// Iterator over dot-notation path segments, honoring `\\.` as a literal dot.
///
/// Fast path (no backslashes): zero heap allocation. Segments are borrowed
/// slices of the input path, yielded lazily by [`std::str::Split`].
///
/// Slow path (contains `\\`): one upfront `Vec<String>` allocation for the
/// parsed segments, then iteration over it.
enum PathSegments<'a> {
    Simple(std::str::Split<'a, char>),
    Escaped(std::vec::IntoIter<String>),
}

impl<'a> Iterator for PathSegments<'a> {
    type Item = Cow<'a, str>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            PathSegments::Simple(split) => split.next().map(Cow::Borrowed),
            PathSegments::Escaped(vec_iter) => vec_iter.next().map(Cow::Owned),
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledPath {
    segments: Vec<String>,
    has_numeric_segment: bool,
    /// `true` when any dot-delimited segment is empty: the empty path, a
    /// leading or trailing unescaped `.`, or two adjacent unescaped dots.
    /// Rule admission rejects such paths instead of mutating a `""` key.
    has_empty_segment: bool,
}

impl CompiledPath {
    fn parse(path: &str) -> Self {
        let segments: Vec<String> = path_segments(path).map(Cow::into_owned).collect();
        let has_numeric_segment = segments.iter().any(|seg| seg.parse::<usize>().is_ok());
        let has_empty_segment = segments.iter().any(String::is_empty);
        Self {
            segments,
            has_numeric_segment,
            has_empty_segment,
        }
    }
}

/// Build a path-segment iterator. Picks the zero-alloc fast path when the
/// path contains no `\`.
///
/// Only `\.` and `\\` are recognized escape sequences. Any other `\X`
/// sequence preserves the backslash literally (so `device\serial` yields a
/// single segment `device\serial`). This matches the behavior of the
/// pre-dot-escape path parser, which did a plain `split('.')`.
fn path_segments(path: &str) -> PathSegments<'_> {
    if !path.contains('\\') {
        return PathSegments::Simple(path.split('.'));
    }
    let mut segments: Vec<String> = Vec::new();
    let mut buf = String::new();
    let mut escape = false;
    for c in path.chars() {
        if escape {
            // Only `\.` and `\\` are recognized escapes. Any other `\X`
            // keeps the backslash as a literal character so keys like
            // `device\serial` continue to work.
            if c != '.' && c != '\\' {
                buf.push('\\');
            }
            buf.push(c);
            escape = false;
        } else if c == '\\' {
            escape = true;
        } else if c == '.' {
            segments.push(std::mem::take(&mut buf));
        } else {
            buf.push(c);
        }
    }
    if escape {
        // Trailing backslash — treat as literal.
        buf.push('\\');
    }
    segments.push(buf);
    PathSegments::Escaped(segments.into_iter())
}

/// Immutable child lookup: works on both objects and arrays (numeric index).
fn child<'a>(parent: &'a Value, segment: &str) -> Option<&'a Value> {
    match parent {
        Value::Object(map) => map.get(segment),
        Value::Array(arr) => segment.parse::<usize>().ok().and_then(|i| arr.get(i)),
        _ => None,
    }
}

/// Mutable child lookup: works on both objects and arrays (numeric index).
fn child_mut<'a>(parent: &'a mut Value, segment: &str) -> Option<&'a mut Value> {
    match parent {
        Value::Object(map) => map.get_mut(segment),
        Value::Array(arr) => segment
            .parse::<usize>()
            .ok()
            .and_then(move |i| arr.get_mut(i)),
        _ => None,
    }
}

// ── Member-name case ──────────────────────────────────────────────────────

/// Whether two member names are equal when letter case is ignored. ASCII case is
/// not enough: Go's `encoding/json` also reads U+017F as `s` and U+212A as `k`.
fn same_name_ignoring_case(a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    if a.is_ascii() && b.is_ascii() {
        return false;
    }
    folded(a).eq(folded(b))
}

/// `name` with letter case folded away. For an ASCII name this is its ASCII
/// lowercase form.
fn folded(name: &str) -> impl Iterator<Item = char> + '_ {
    name.chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
}

/// Hash of [`folded`], so names equal under [`same_name_ignoring_case`] hash
/// alike. Allocation-free.
fn folded_name_hash(hasher: &ahash::RandomState, name: &str) -> u64 {
    let mut state = hasher.build_hasher();
    if name.is_ascii() {
        for byte in name.bytes() {
            state.write_u32(u32::from(byte.to_ascii_lowercase()));
        }
    } else {
        for c in folded(name) {
            state.write_u32(u32::from(c));
        }
    }
    state.finish()
}

/// Whether a member path of the document is one the operator already spelled
/// out, so `rule` need not refuse it as a case variant of its own path: another
/// `remove`, `update` or `rename` rule acts on it (or on a member above it), or
/// it is where `rule` itself renames to.
fn rules_name_path(rules: &[BodyRule], rule: &BodyRule, path: &[&str]) -> bool {
    rules
        .iter()
        .filter(|other| other.operation != BodyOperation::Add)
        .map(|other| &other.key_path.segments)
        .any(|named| {
            named.len() <= path.len() && named.iter().zip(path).all(|(name, part)| name == part)
        })
        || rule
            .new_key_path
            .as_ref()
            .is_some_and(|target| target.segments.iter().eq(path.iter()))
}

/// A rule whose path still matches the member names walked so far when letter
/// case is ignored. `varied` says that one of those names already differs from
/// the rule's spelling.
#[derive(Clone, Copy)]
struct CaseCandidate<'a> {
    rule: &'a BodyRule,
    varied: bool,
}

/// Above this many candidate rules, an object's members are looked up in an
/// index of the rules' next segments instead of being compared with each one.
const MAX_UNINDEXED_CASE_CANDIDATES: usize = 8;

/// Whether `node`, reached over the member names in `path`, leads to a member
/// that matches a candidate rule's path only when letter case is ignored.
///
/// `remove` and `rename` act on an existing member, so only a complete path
/// counts. `update` also creates its path: a differently cased parent would sit
/// beside the one it creates, so for `update` the parent alone counts.
///
/// Every candidate at a node shares one walk over its members.
fn has_case_variant<'a>(
    node: &'a Value,
    candidates: &[CaseCandidate<'a>],
    rules: &[BodyRule],
    path: &mut Vec<&'a str>,
) -> bool {
    let depth = path.len();
    // Candidates with a segment left to match, beside that segment.
    let mut pending: Vec<(&'a str, CaseCandidate<'a>)> = Vec::with_capacity(candidates.len());
    for &candidate in candidates {
        let CaseCandidate { rule, varied } = candidate;
        let rest = rule.key_path.segments.get(depth..).unwrap_or_default();
        if varied && (rest.is_empty() || rule.operation == BodyOperation::Update) {
            path.extend(rest.iter().map(String::as_str));
            let named = rules_name_path(rules, rule, path);
            path.truncate(depth);
            if !named {
                return true;
            }
        } else if let Some(segment) = rest.first() {
            pending.push((segment.as_str(), candidate));
        }
    }
    if pending.is_empty() {
        return false;
    }
    match node {
        Value::Object(map) => {
            let index = (pending.len() > MAX_UNINDEXED_CASE_CANDIDATES).then(|| {
                let hasher = ahash::RandomState::new();
                let mut by_name: HashMap<u64, Vec<(&'a str, CaseCandidate<'a>)>, _> =
                    HashMap::with_capacity_and_hasher(pending.len(), hasher.clone());
                for &(segment, candidate) in &pending {
                    by_name
                        .entry(folded_name_hash(&hasher, segment))
                        .or_default()
                        .push((segment, candidate));
                }
                (hasher, by_name)
            });
            let mut matched: Vec<CaseCandidate<'a>> = Vec::new();
            for (name, value) in map {
                let possible = match &index {
                    Some((hasher, by_name)) => by_name
                        .get(&folded_name_hash(hasher, name))
                        .map(Vec::as_slice)
                        .unwrap_or_default(),
                    None => pending.as_slice(),
                };
                matched.clear();
                matched.extend(
                    possible
                        .iter()
                        .filter(|(segment, _)| same_name_ignoring_case(name, segment))
                        .map(|&(segment, CaseCandidate { rule, varied })| CaseCandidate {
                            rule,
                            varied: varied || name.as_str() != segment,
                        }),
                );
                if matched.is_empty() {
                    continue;
                }
                path.push(name);
                let found = has_case_variant(value, &matched, rules, path);
                path.pop();
                if found {
                    return true;
                }
            }
            false
        }
        Value::Array(_) => {
            pending.sort_by_key(|&(segment, _)| segment);
            pending.chunk_by(|a, b| a.0 == b.0).any(|same_index| {
                let Some(&(segment, _)) = same_index.first() else {
                    return false;
                };
                let Some(value) = child(node, segment) else {
                    return false;
                };
                let matched: Vec<CaseCandidate<'a>> =
                    same_index.iter().map(|&(_, candidate)| candidate).collect();
                path.push(segment);
                let found = has_case_variant(value, &matched, rules, path);
                path.pop();
                found
            })
        }
        _ => false,
    }
}

/// Whether the client's document has a member some rule would act on if letter
/// case were ignored, and no rule names it as spelled. `add` never replaces a
/// client value, so it is not checked. Only objects on some rule's path are
/// visited, each member once however many rules reach it.
fn has_unnamed_case_variant(document: &Value, rules: &[BodyRule]) -> bool {
    let candidates: Vec<CaseCandidate<'_>> = rules
        .iter()
        .filter(|rule| rule.operation != BodyOperation::Add)
        .map(|rule| CaseCandidate {
            rule,
            varied: false,
        })
        .collect();
    has_case_variant(document, &candidates, rules, &mut Vec::new())
}

// ── Path operations ────────────────────────────────────────────────────────────

/// Navigate a compiled dot-notation path and return a reference to the nested
/// value.
///
/// Numeric segments index into arrays; other segments are object keys. `\\.`
/// is a literal `.` in a key. Returns `None` if any segment along the path is
/// missing or the parent node is not an object/array (or the index is out of
/// bounds).
fn get_nested_value_compiled<'a>(root: &'a Value, path: &CompiledPath) -> Option<&'a Value> {
    let mut current = root;
    for segment in &path.segments {
        current = child(current, segment)?;
    }
    Some(current)
}

/// Set a value at a compiled dot-notation path, creating intermediate
/// **objects** as needed (arrays are never auto-created — their size is
/// user-controlled). On failure (non-object intermediate, out-of-bounds or
/// unparseable array index) the value is handed back so the caller can recover
/// it without an upfront clone.
fn set_nested_value_inner(
    root: &mut Value,
    path: &CompiledPath,
    value: Value,
) -> Result<(), Value> {
    let mut iter = path.segments.iter().peekable();
    if iter.peek().is_none() {
        return Err(value);
    }
    let mut current = root;
    loop {
        // `peek` above confirmed at least one segment; subsequent iterations
        // only reach this line after `peek().is_some()` on the prior check.
        let seg = match iter.next() {
            Some(s) => s,
            None => return Err(value),
        };
        let is_last = iter.peek().is_none();
        if is_last {
            return match current {
                Value::Object(map) => {
                    map.insert(seg.to_string(), value);
                    Ok(())
                }
                Value::Array(arr) => match seg.parse::<usize>() {
                    Ok(idx) if idx < arr.len() => {
                        arr[idx] = value;
                        Ok(())
                    }
                    _ => Err(value),
                },
                _ => Err(value),
            };
        }
        // Intermediate navigation.
        current = match current {
            Value::Object(map) => map
                .entry(seg.to_string())
                .or_insert_with(|| Value::Object(Map::new())),
            Value::Array(arr) => match seg.parse::<usize>() {
                Ok(idx) => match arr.get_mut(idx) {
                    Some(c) => c,
                    None => return Err(value),
                },
                Err(_) => return Err(value),
            },
            _ => return Err(value),
        };
    }
}

/// Remove the value at a compiled dot-notation path, returning it if it
/// existed. For arrays this uses `Vec::remove`, which shifts later elements.
/// For objects the remaining members keep their order: `Map::remove` is a
/// swap-remove under serde_json's `preserve_order` (which this build enables
/// transitively), and it would move the last member into the removed slot.
fn remove_nested_value_compiled(root: &mut Value, path: &CompiledPath) -> Option<Value> {
    let mut iter = path.segments.iter().peekable();
    iter.peek()?;
    let mut current = root;
    loop {
        let segment = iter.next()?;
        if iter.peek().is_none() {
            // Terminal: remove at current.
            return match current {
                Value::Object(map) => {
                    // `retain` visits every member, so an absent field must
                    // not reach it.
                    if !map.contains_key(segment) {
                        return None;
                    }
                    let mut removed = None;
                    map.retain(|key, value| {
                        if removed.is_none() && key == segment {
                            removed = Some(std::mem::take(value));
                            false
                        } else {
                            true
                        }
                    });
                    removed
                }
                Value::Array(arr) => segment.parse::<usize>().ok().and_then(|i| {
                    if i < arr.len() {
                        Some(arr.remove(i))
                    } else {
                        None
                    }
                }),
                _ => None,
            };
        }
        current = child_mut(current, segment)?;
    }
}

/// Rename a field: remove it at `old_path` and insert it at `new_path`,
/// creating intermediate objects as needed.
///
/// Rule admission rejects numeric segments in both rename paths, so a rename
/// only ever removes an object key. If inserting at `new_path` fails (the
/// destination traverses a non-object node), the value is put back at
/// `old_path` so no data is lost.
fn rename_nested_field_compiled(
    root: &mut Value,
    old_path: &CompiledPath,
    new_path: &CompiledPath,
    old_path_label: &str,
    new_path_label: &str,
) -> bool {
    let Some(value) = remove_nested_value_compiled(root, old_path) else {
        return false;
    };
    match set_nested_value_inner(root, new_path, value) {
        Ok(()) => true,
        Err(recovered) => {
            // A failing `set_nested_value_inner(new_path)` does not mutate the
            // tree (it fails at the terminal, or at an intermediate
            // non-object), so the parent object `old_path` was removed from is
            // still reachable and restoration succeeds. The `warn!` is a
            // defensive log for a future refactor that breaks this invariant:
            // if it ever fires, that is a bug, not a user error.
            if set_nested_value_inner(root, old_path, recovered).is_err() {
                debug_assert!(
                    false,
                    "body_transform: rename rollback invariant violated for {old_path_label} -> {new_path_label}"
                );
                warn!(
                    "body_transform: rename rollback failed for {} -> {}; data lost at {}",
                    old_path_label, new_path_label, old_path_label
                );
            }
            false
        }
    }
}

// ── Rule parsing & application ────────────────────────────────────────────

/// Represents a parsed body transformation rule.
#[derive(Debug, Clone)]
pub struct BodyRule {
    pub operation: BodyOperation,
    /// Dot-notation path to the field (e.g., `"user.address.city"`,
    /// `"items.0.id"`, `"weird\\.key"`).
    pub key: String,
    key_path: CompiledPath,
    /// Value for add/update operations (JSON string that will be parsed,
    /// or a raw string that becomes a JSON string value).
    pub value: Option<Value>,
    /// New dot-notation path for rename operations.
    pub new_key: Option<String>,
    new_key_path: Option<CompiledPath>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum BodyOperation {
    Add,
    Update,
    Remove,
    Rename,
}

/// Parse body rules from the plugin config's rules array.
///
/// Only extracts rules with `"target": "body"`. Each body rule must have:
/// - `operation`: `"add"`, `"update"`, `"remove"`, or `"rename"`
/// - `key`: dot-notation field path
/// - `value` (for add/update): a JSON value or string (required — missing ⇒ error)
/// - `new_key` (for rename): new dot-notation field path (required — missing ⇒ error)
///
/// Operation-incompatible properties are rejected by PRESENCE, not by parsed
/// value: `value` on remove/rename and `new_key` on add/update/remove fail even
/// when authored as an explicit JSON `null`. Explicit `null` remains a valid
/// body `value` on add/update — that sets the target field to JSON null.
///
/// Returns `Err` with a descriptive message if any body rule is malformed.
/// Rules whose `target` is not `"body"` are silently skipped (they are
/// validated by the caller — the request/response transformer plugins).
pub fn parse_body_rules(config: &Value) -> Result<Vec<BodyRule>, String> {
    let Some(rules_value) = config.get("rules") else {
        return Ok(Vec::new());
    };
    let Some(arr) = rules_value.as_array() else {
        return Err("`rules` must be an array".to_string());
    };

    let mut rules = Vec::new();
    for (idx, r) in arr.iter().enumerate() {
        let Some(rule_obj) = r.as_object() else {
            return Err(format!("`rule[{idx}]`: rule must be an object"));
        };
        let target = match r.get("target") {
            Some(Value::String(s)) => s.as_str(),
            None => {
                return Err(format!(
                    "`rule[{idx}]`: `target` is required (expected `header`/`query`/`body`)"
                ));
            }
            Some(_) => {
                return Err(format!(
                    "`rule[{idx}]`: `target` must be a string (expected `header`/`query`/`body`)"
                ));
            }
        };
        if target != "body" {
            continue;
        }

        let op_str = match r.get("operation") {
            Some(Value::String(s)) => s.as_str(),
            None => {
                return Err(format!(
                    "`rule[{idx}]`: `operation` is required for body rules"
                ));
            }
            Some(_) => {
                return Err(format!(
                    "`rule[{idx}]`: `operation` must be a string for body rules"
                ));
            }
        };
        let operation = match op_str {
            "add" => BodyOperation::Add,
            "update" => BodyOperation::Update,
            "remove" => BodyOperation::Remove,
            "rename" => BodyOperation::Rename,
            other => {
                return Err(format!(
                    "`rule[{idx}]`: unknown body `operation` {other:?} (expected `add`/`update`/`remove`/`rename`)"
                ));
            }
        };

        let key = match r.get("key") {
            Some(Value::String(s)) => s.clone(),
            None => {
                return Err(format!("`rule[{idx}]`: `key` is required for body rules"));
            }
            Some(_) => {
                return Err(format!(
                    "`rule[{idx}]`: `key` must be a string for body rules"
                ));
            }
        };

        // Parse value:
        // - Absent key ⇒ None (no value provided).
        // - Explicit JSON null ⇒ Some(Value::Null). Setting a field to null is
        //   a legitimate operation and must be preserved.
        // - String ⇒ parse as JSON first (so "42" → Number, "true" → Bool),
        //   fall back to a plain JSON string on parse failure.
        // - Any other JSON value ⇒ used verbatim.
        let value = r.get("value").map(|v| {
            if let Some(s) = v.as_str() {
                serde_json::from_str(s).unwrap_or_else(|_| v.clone())
            } else {
                v.clone()
            }
        });

        // Presence, not the parsed option: an explicit `new_key: null` is still
        // an incompatible property on add/update/remove, exactly as the
        // header/query constructors treat it. Parsing alone would collapse
        // "absent" and "explicitly null" and silently admit the second.
        let new_key_present = rule_obj.contains_key("new_key");
        let new_key = match r.get("new_key") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Null) | None => None,
            Some(_) => {
                return Err(format!(
                    "`rule[{idx}]`: `new_key` must be a string for body rules"
                ));
            }
        };
        let key_path = CompiledPath::parse(&key);
        let new_key_path = new_key.as_deref().map(CompiledPath::parse);

        // An empty dot-segment (`""`, `"user."`, `".user"`, `"a..b"`) is a
        // typo in every realistic config: it would silently read or write a
        // `""` member instead of the intended field. Reject it at load time,
        // like every other malformed-rule class. A literal dot in a key is
        // still expressible with the `\.` escape.
        if key_path.has_empty_segment {
            return Err(format!(
                "`rule[{idx}]`: body `key` {key:?} has an empty path segment (empty path, or a leading, trailing, or doubled `.`); escape a literal dot as `\\.`"
            ));
        }
        if new_key_path
            .as_ref()
            .is_some_and(|path| path.has_empty_segment)
        {
            return Err(format!(
                "`rule[{idx}]`: body `new_key` {:?} has an empty path segment (empty path, or a leading, trailing, or doubled `.`); escape a literal dot as `\\.`",
                new_key.as_deref().unwrap_or_default()
            ));
        }

        // Operation-specific required-field validation.
        match operation {
            BodyOperation::Add | BodyOperation::Update => {
                if value.is_none() {
                    return Err(format!(
                        "`rule[{idx}]`: body {op_str:?} operation requires a `value`"
                    ));
                }
                if new_key_present {
                    return Err(format!(
                        "`rule[{idx}]`: `new_key` must not be set for body {op_str:?} operation"
                    ));
                }
            }
            BodyOperation::Rename => {
                if value.is_some() {
                    return Err(format!(
                        "`rule[{idx}]`: `value` must not be set for body `rename` operation"
                    ));
                }
                if new_key.is_none() {
                    return Err(format!(
                        "`rule[{idx}]`: body `rename` operation requires a `new_key`"
                    ));
                }
                // Reject array indices in rename paths. Rename semantics on
                // arrays are inherently ambiguous (move? swap? overwrite?), and
                // the forward path combined with `Vec::remove`'s leftward shift
                // silently drops data when both paths target the same array.
                // `remove` + `add` is no substitute: `add` never inserts into an
                // array (an occupied index is skipped, a past-the-end index
                // fails), so the removed element would be lost (#7734). A known
                // array can be replaced whole with `update`.
                let new_key_ref = new_key.as_deref().unwrap_or("");
                let new_has_numeric_segment = new_key_path
                    .as_ref()
                    .is_some_and(|path| path.has_numeric_segment);
                if key_path.has_numeric_segment || new_has_numeric_segment {
                    return Err(format!(
                        "`rule[{idx}]`: body `rename` does not support array indices in `key` or `new_key` (got key={key:?}, new_key={new_key_ref:?}); body rules cannot move array elements (`add` never inserts into an array), so replace the whole array with `update` instead"
                    ));
                }
            }
            BodyOperation::Remove => {
                if value.is_some() {
                    return Err(format!(
                        "`rule[{idx}]`: `value` must not be set for body `remove` operation"
                    ));
                }
                if new_key_present {
                    return Err(format!(
                        "`rule[{idx}]`: `new_key` must not be set for body `remove` operation"
                    ));
                }
            }
        }

        rules.push(BodyRule {
            operation,
            key,
            key_path,
            value,
            new_key,
            new_key_path,
        });
    }

    Ok(rules)
}

/// Why a body-rule pass left a non-empty body unchanged.
///
/// Low-cardinality and value-free, so a request transformer can publish it as
/// transaction metadata without leaking any part of the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyRulesSkipReason {
    /// The body did not parse as one JSON document.
    ParseError,
    /// The document parsed, but no rule changed it (every targeted path was
    /// absent, out of bounds, or crossed a non-container node).
    NoRuleApplied,
}

impl BodyRulesSkipReason {
    /// Stable metadata value for this reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ParseError => "parse_error",
            Self::NoRuleApplied => "no_rule_applied",
        }
    }
}

/// Outcome of [`apply_request_body_rules`].
#[derive(Debug)]
pub enum RequestBodyRulesOutcome {
    /// The rules rewrote the document; these are the replacement bytes.
    Replaced(Vec<u8>),
    /// A non-empty body was left unchanged for this reason.
    Skipped(BodyRulesSkipReason),
    /// Nothing to report: no rules, an empty body, or a rewrite that could not
    /// be serialized.
    Unchanged,
    /// The body is a JSON document this gateway cannot evaluate faithfully —
    /// duplicate object member names (compared after escape decoding, at any
    /// depth), an invalid surrogate escape, a document past the bounded
    /// screen's budgets, or a well-formed document `serde_json` could not
    /// materialize ([`UNMATERIALIZABLE_JSON_REASON`]; GHSA-pq95-952r-2x32) —
    /// or it has a member a rule misses only because of letter case
    /// ([`MEMBER_CASE_VARIANT_REASON`]). No rule was applied, and the caller
    /// must refuse the request instead of forwarding the original bytes.
    /// The reason is a fixed-cardinality string that never echoes body bytes.
    Ambiguous(&'static str),
}

/// Outcome of the response-side [`apply_body_rules_bounded`] pass.
#[derive(Debug)]
pub(crate) enum BoundedBodyRulesOutcome {
    /// The ordinary bounded-construction outcome.
    Construction(crate::plugins::BoundedResponseBodyConstruction),
    /// The document's meaning is parser-dependent, or the bounded screen could
    /// not vouch for it (see [`RequestBodyRulesOutcome::Ambiguous`]). No rule
    /// was applied, and the caller must fail closed rather than forward the
    /// original bytes.
    Ambiguous(&'static str),
}

/// Internal result of one body-rule pass, before it is mapped onto the
/// response (bounded-construction) or request (outcome) surface.
enum BodyRulesPass {
    Construction(crate::plugins::BoundedResponseBodyConstruction),
    Skipped(BodyRulesSkipReason),
    Ambiguous(&'static str),
}

/// Request-side body-rule pass that reports why a body was left unchanged.
///
/// Rewriting a field re-serializes the whole document. `serde_json::Value`
/// stores a number as `u64`, `i64`, or `f64`, so without care an integer
/// outside the 64-bit range or a decimal with more precision than binary64
/// would reach the backend silently rounded even though no rule named it. This
/// pass therefore preserves every client number lexeme that is not an exactly
/// representable 64-bit integer byte for byte (see
/// [`rewrite_preserving_number_lexemes`]); the ordinary integer-only document
/// pays nothing extra.
///
/// The request side keeps an unbounded construction ceiling; its bounds live
/// on the request-body ceilings.
///
/// A leading UTF-8 BOM is stripped first, and a document the duplicate-member
/// screen cannot vouch for returns [`RequestBodyRulesOutcome::Ambiguous`]
/// (GHSA-pq95-952r-2x32). So does a document with a member that a `remove`,
/// `update` or `rename` rule misses only because of letter case
/// ([`MEMBER_CASE_VARIANT_REASON`]). Production calls
/// [`apply_request_body_rules_screened`] so the screen reuses the request's
/// memo; this entry point screens directly.
pub fn apply_request_body_rules(body: &[u8], rules: &[BodyRule]) -> RequestBodyRulesOutcome {
    request_body_rules_outcome(run_body_rules(
        body,
        rules,
        BodySide::Request,
        usize::MAX,
        None,
    ))
}

/// [`apply_request_body_rules`] with the duplicate-member screen served by the
/// request's [`JsonScanMemo`], so a body another governed plugin already
/// screened is not scanned twice.
pub(crate) fn apply_request_body_rules_screened(
    body: &[u8],
    rules: &[BodyRule],
    memo: &mut JsonScanMemo,
) -> RequestBodyRulesOutcome {
    request_body_rules_outcome(run_body_rules(
        body,
        rules,
        BodySide::Request,
        usize::MAX,
        Some(memo),
    ))
}

fn request_body_rules_outcome(pass: BodyRulesPass) -> RequestBodyRulesOutcome {
    use crate::plugins::BoundedResponseBodyConstruction;

    match pass {
        BodyRulesPass::Construction(BoundedResponseBodyConstruction::Replaced(bytes)) => {
            RequestBodyRulesOutcome::Replaced(bytes)
        }
        BodyRulesPass::Construction(
            BoundedResponseBodyConstruction::Unchanged
            | BoundedResponseBodyConstruction::CapacityRefused
            | BoundedResponseBodyConstruction::SizeLimitExceeded(_),
        ) => RequestBodyRulesOutcome::Unchanged,
        BodyRulesPass::Skipped(reason) => RequestBodyRulesOutcome::Skipped(reason),
        BodyRulesPass::Ambiguous(reason) => RequestBodyRulesOutcome::Ambiguous(reason),
    }
}

/// Response-side body-rule pass with an explicit ceiling on the produced
/// document. Content-type is checked by the caller — this function assumes
/// JSON input; an empty or unparseable body, or one no rule changed, returns
/// [`crate::plugins::BoundedResponseBodyConstruction::Unchanged`].
///
/// Like [`apply_request_body_rules`], this pass preserves every backend number
/// lexeme that is not an exactly representable 64-bit integer byte for byte,
/// so a rewrite that only touched other fields cannot round or re-spell a
/// backend value (issue #7149). The stand-in document is transient and the
/// rewritten output still goes through the same bounded sink.
///
/// The response side passes this response's retained ceiling so the rewritten
/// JSON is serialized THROUGH a bounded sink: a rule set that amplifies a
/// document past what the gateway reserved for it fails while the output is
/// being written, instead of materialising a larger `Vec` that is only rejected
/// afterwards (GHSA-pwcm-6rh8-f2gh). The request side keeps `usize::MAX`; its
/// bounds live on the request-body ceilings.
/// Returns [`crate::plugins::BoundedResponseBodyConstruction::SizeLimitExceeded`]
/// when a claimed rewrite exceeds the ceiling, or `CapacityRefused` for other
/// construction failures — distinct from an ordinary semantic no-op
/// ([`crate::plugins::BoundedResponseBodyConstruction::Unchanged`]).
///
/// A leading UTF-8 BOM is stripped before parsing, and a document the
/// duplicate-member screen cannot vouch for returns
/// [`BoundedBodyRulesOutcome::Ambiguous`] (GHSA-pq95-952r-2x32). `memo` is the
/// request's [`JsonScanMemo`] when the caller has a context.
pub(crate) fn apply_body_rules_bounded(
    body: &[u8],
    rules: &[BodyRule],
    ceiling: usize,
    memo: Option<&mut JsonScanMemo>,
) -> BoundedBodyRulesOutcome {
    match run_body_rules(body, rules, BodySide::Response, ceiling, memo) {
        BodyRulesPass::Construction(construction) => {
            BoundedBodyRulesOutcome::Construction(construction)
        }
        BodyRulesPass::Skipped(_) => BoundedBodyRulesOutcome::Construction(
            crate::plugins::BoundedResponseBodyConstruction::Unchanged,
        ),
        BodyRulesPass::Ambiguous(reason) => BoundedBodyRulesOutcome::Ambiguous(reason),
    }
}

/// Who wrote the document. A client can choose the case of a request member; a
/// response member is spelled by the operator's own backend.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BodySide {
    Request,
    Response,
}

fn run_body_rules(
    body: &[u8],
    rules: &[BodyRule],
    side: BodySide,
    ceiling: usize,
    memo: Option<&mut JsonScanMemo>,
) -> BodyRulesPass {
    use crate::plugins::BoundedResponseBodyConstruction;

    if rules.is_empty() || body.is_empty() {
        return BodyRulesPass::Construction(BoundedResponseBodyConstruction::Unchanged);
    }

    // One optional leading BOM is not part of the document: strip it so the
    // rules apply to what a BOM-tolerant downstream parser reads, instead of
    // failing the parse and forwarding the original bytes untouched
    // (GHSA-pq95-952r-2x32). Every later step — the screen, the parse, and the
    // number-lexeme scan — sees these same stripped bytes.
    let body = strip_utf8_bom(body);

    // Screen exactly the bytes `serde_json` is about to parse. A duplicate
    // member collapses to its LAST value here while a first-key-wins parser
    // reads the FIRST, so a rule could miss the occurrence the next hop acts on
    // (GHSA-pq95-952r-2x32, GHSA-c78j-5w9p-cpq6). Ordinary malformed input the
    // screen leaves alone keeps the parse-error handling below; an exhausted
    // screen budget fails closed like a duplicate.
    let ambiguity = match memo {
        Some(memo) => memo.ambiguity(body),
        None => json_dup_keys::slice_ambiguity(body),
    };
    if let Some(reason) = ambiguity {
        debug!(reason, "body_transform: refusing an ambiguous JSON body");
        return BodyRulesPass::Ambiguous(reason);
    }

    let mut json: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            // Rejection path only. The screen above returns `None` both for a
            // document it validated in full and for bytes both parsers reject,
            // so ask the bounded scanner which one this is. A well-formed
            // document `serde_json` could not materialize (nesting past its
            // recursion limit, an out-of-range number) is one a downstream
            // parser may accept: refuse it rather than forward a targeted field
            // untouched (GHSA-pq95-952r-2x32). Ordinary malformed bytes keep the
            // parse-error skip.
            if json_dup_keys::scan(body, &json_dup_keys::GOVERNED_JSON_LIMITS).is_ok() {
                debug!(
                    "body_transform: refusing a well-formed JSON body that could not be materialized"
                );
                return BodyRulesPass::Ambiguous(UNMATERIALIZABLE_JSON_REASON);
            }
            debug!("body_transform: failed to parse body as JSON: {}", e);
            return BodyRulesPass::Skipped(BodyRulesSkipReason::ParseError);
        }
    };

    // Judge the client's own document, before a rule adds or moves members.
    if side == BodySide::Request && has_unnamed_case_variant(&json, rules) {
        debug!("body_transform: refusing a JSON body with a case variant of a rule's member");
        return BodyRulesPass::Ambiguous(MEMBER_CASE_VARIANT_REASON);
    }

    if !apply_rules_to_document(&mut json, rules) {
        return BodyRulesPass::Skipped(BodyRulesSkipReason::NoRuleApplied);
    }

    let mut scan = DocumentNumberScan::default();
    scan_document_numbers(&json, &mut scan);
    // Only a document that still holds an `f64` can have lost a lexeme:
    // every integer serde_json kept as `u64` / `i64` re-serializes exactly.
    // The stand-in generation is one no string in the document already
    // uses, so a client string can never be mistaken for a stand-in and a
    // stand-in-shaped client string never disables the preservation.
    if scan.has_float {
        let spans = lossy_number_spans(body);
        if !spans.is_empty()
            && let Some(generation) =
                (0u64..).find(|candidate| !scan.used_stand_in_generations.contains(candidate))
            && let Some(construction) =
                rewrite_preserving_number_lexemes(body, &spans, rules, ceiling, generation)
        {
            return BodyRulesPass::Construction(construction);
        }
    }

    BodyRulesPass::Construction(serialize_document_bounded(&json, ceiling))
}

/// Apply every rule to `json` in order; `true` when any rule changed it.
fn apply_rules_to_document(json: &mut Value, rules: &[BodyRule]) -> bool {
    let mut modified = false;

    for rule in rules {
        match rule.operation {
            BodyOperation::Add => {
                // Only add if the field doesn't already exist.
                if let Some(ref value) = rule.value
                    && get_nested_value_compiled(json, &rule.key_path).is_none()
                    && set_nested_value_inner(json, &rule.key_path, value.clone()).is_ok()
                {
                    debug!("body_transform: added field {}", rule.key);
                    modified = true;
                }
            }
            BodyOperation::Update => {
                if let Some(ref value) = rule.value
                    && set_nested_value_inner(json, &rule.key_path, value.clone()).is_ok()
                {
                    debug!("body_transform: updated field {}", rule.key);
                    modified = true;
                }
            }
            BodyOperation::Remove => {
                if remove_nested_value_compiled(json, &rule.key_path).is_some() {
                    debug!("body_transform: removed field {}", rule.key);
                    modified = true;
                }
            }
            BodyOperation::Rename => {
                if let (Some(new_key), Some(new_key_path)) = (&rule.new_key, &rule.new_key_path)
                    && rename_nested_field_compiled(
                        json,
                        &rule.key_path,
                        new_key_path,
                        &rule.key,
                        new_key,
                    )
                {
                    debug!("body_transform: renamed field {} -> {}", rule.key, new_key);
                    modified = true;
                }
            }
        }
    }

    modified
}

/// Serialize a rewritten document through the ceiling-bounded sink.
fn serialize_document_bounded<T: Serialize + ?Sized>(
    document: &T,
    ceiling: usize,
) -> crate::plugins::BoundedResponseBodyConstruction {
    use crate::plugins::BoundedResponseBodyConstruction;

    let mut sink =
        crate::proxy::response_buffer_budget::BoundedResponseBodySink::with_ceiling(ceiling);
    let serialized = serde_json::to_writer(&mut sink, document).is_ok();
    if let Some(produced_bytes) = sink.size_refused_at() {
        return BoundedResponseBodyConstruction::SizeLimitExceeded(produced_bytes);
    }
    match serialized.then(|| sink.finish()).flatten() {
        Some(bytes) => BoundedResponseBodyConstruction::Replaced(bytes),
        None => {
            // A claimed rewrite that cannot fit the retained ceiling (or
            // cannot serialize) is a capacity construction refusal, not an
            // ordinary no-op — forwarding the original body would undo the
            // policy-governed rewrite (GHSA-pwcm-6rh8-f2gh).
            debug!("body_transform: transformed body was not serialized within its ceiling");
            BoundedResponseBodyConstruction::CapacityRefused
        }
    }
}

// ── Number-lexeme preservation ────────────────────────────────────────────

/// Family prefix of the private JSON strings that stand in for preserved
/// number lexemes while rules run. A stand-in is
/// `"\u{0}ferrum-number-<generation>:<index>"`, where `<generation>` is chosen
/// so that no string already in the document (client content or a rule value)
/// starts with `"\u{0}ferrum-number-<generation>:"`. Every stand-in in the
/// rewritten document is therefore one this module created.
const NUMBER_STAND_IN_FAMILY: &str = "\u{0}ferrum-number-";

#[derive(Default)]
struct DocumentNumberScan {
    has_float: bool,
    /// Stand-in generations some string in the document already spells.
    used_stand_in_generations: std::collections::HashSet<u64>,
}

/// The stand-in generation a string spells, if it starts with
/// `NUMBER_STAND_IN_FAMILY` followed by decimal digits and `:`.
fn stand_in_generation(text: &str) -> Option<u64> {
    let rest = text.strip_prefix(NUMBER_STAND_IN_FAMILY)?;
    let (digits, _) = rest.split_once(':')?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()
}

fn scan_document_numbers(value: &Value, scan: &mut DocumentNumberScan) {
    match value {
        Value::Number(number) => scan.has_float |= number.is_f64(),
        Value::String(text) => {
            if let Some(generation) = stand_in_generation(text) {
                scan.used_stand_in_generations.insert(generation);
            }
        }
        Value::Array(items) => {
            for item in items {
                scan_document_numbers(item, scan);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                scan_document_numbers(item, scan);
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

/// Whether a JSON number token re-serializes byte-identically through
/// `serde_json::Value`: an integer lexeme serde keeps as `u64` / `i64`.
/// `-0` is excluded because serde_json stores it as the float `-0.0`.
fn integer_lexeme_round_trips(token: &[u8]) -> bool {
    if token.iter().any(|byte| matches!(byte, b'.' | b'e' | b'E')) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(token) else {
        return false;
    };
    text != "-0" && (text.parse::<u64>().is_ok() || text.parse::<i64>().is_ok())
}

/// Byte spans of every number token in a VALID JSON document whose lexeme
/// would not survive a `serde_json::Value` round trip (fractions, exponents,
/// out-of-range integers, `-0`). The caller has already parsed `body`, so the
/// scan only has to tell string contents apart from tokens.
fn lossy_number_spans(body: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut index = 0;
    while let Some(&byte) = body.get(index) {
        match byte {
            b'"' => {
                index += 1;
                while let Some(&inner) = body.get(index) {
                    index += 1;
                    match inner {
                        // Skip the escaped byte (`\"`, `\\`, the `u` of `\uXXXX`).
                        b'\\' => index += 1,
                        b'"' => break,
                        _ => {}
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = index;
                while body.get(index).is_some_and(|candidate| {
                    matches!(candidate, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                }) {
                    index += 1;
                }
                if body
                    .get(start..index)
                    .is_some_and(|token| !integer_lexeme_round_trips(token))
                {
                    spans.push((start, index));
                }
            }
            _ => index += 1,
        }
    }
    spans
}

/// Re-run the rules over a copy of `body` in which every lossy number token is
/// replaced by a private stand-in string, then serialize the result with each
/// surviving stand-in written back as its ORIGINAL lexeme.
///
/// The rules address documents by path only — they never read a number's
/// value — so they behave identically on the stand-in document: a number a
/// rule removed or overwrote is gone, one a rename moved keeps its exact
/// spelling at the destination, and one no rule touched is unchanged. The
/// caller picked a `generation` no existing string spells, so every stand-in
/// in the result is one this function created. Returns `None` only on an
/// internal failure (a span that is not a valid JSON number, or a stand-in
/// document that does not re-parse), which the caller cannot reach for a body
/// that already parsed.
fn rewrite_preserving_number_lexemes(
    body: &[u8],
    spans: &[(usize, usize)],
    rules: &[BodyRule],
    ceiling: usize,
    generation: u64,
) -> Option<crate::plugins::BoundedResponseBodyConstruction> {
    use std::io::Write as _;

    let prefix = format!("{NUMBER_STAND_IN_FAMILY}{generation}:");
    let json_prefix = format!("\"\\u0000ferrum-number-{generation}:");
    let mut lexemes: Vec<Box<RawValue>> = Vec::with_capacity(spans.len());
    let mut substituted: Vec<u8> =
        Vec::with_capacity(body.len().saturating_add(spans.len().saturating_mul(32)));
    let mut cursor = 0;
    for (index, &(start, end)) in spans.iter().enumerate() {
        let lexeme = std::str::from_utf8(body.get(start..end)?).ok()?;
        lexemes.push(RawValue::from_string(lexeme.to_owned()).ok()?);
        substituted.extend_from_slice(body.get(cursor..start)?);
        substituted.extend_from_slice(json_prefix.as_bytes());
        write!(substituted, "{index}\"").ok()?;
        cursor = end;
    }
    substituted.extend_from_slice(body.get(cursor..)?);

    let mut document: Value = serde_json::from_slice(&substituted).ok()?;
    drop(substituted);
    if !apply_rules_to_document(&mut document, rules) {
        return None;
    }
    Some(serialize_document_bounded(
        &LexemePreservingDocument {
            value: &document,
            prefix: &prefix,
            lexemes: &lexemes,
        },
        ceiling,
    ))
}

/// The preserved lexeme a stand-in string names, if `text` is one.
fn preserved_lexeme<'a>(
    text: &str,
    prefix: &str,
    lexemes: &'a [Box<RawValue>],
) -> Option<&'a RawValue> {
    let digits = text.strip_prefix(prefix)?;
    if digits.is_empty()
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return None;
    }
    lexemes.get(digits.parse::<usize>().ok()?).map(|raw| &**raw)
}

/// Serializes a stand-in document, writing each stand-in string back as the
/// raw number lexeme it replaced and everything else exactly as
/// `serde_json::Value` would.
struct LexemePreservingDocument<'a> {
    value: &'a Value,
    /// This rewrite's stand-in prefix (`NUMBER_STAND_IN_FAMILY` + generation).
    prefix: &'a str,
    lexemes: &'a [Box<RawValue>],
}

impl Serialize for LexemePreservingDocument<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.value {
            Value::String(text) => match preserved_lexeme(text, self.prefix, self.lexemes) {
                Some(raw) => raw.serialize(serializer),
                None => serializer.serialize_str(text),
            },
            Value::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&LexemePreservingDocument {
                        value: item,
                        prefix: self.prefix,
                        lexemes: self.lexemes,
                    })?;
                }
                seq.end()
            }
            Value::Object(map) => {
                let mut entries = serializer.serialize_map(Some(map.len()))?;
                for (key, item) in map {
                    entries.serialize_entry(
                        key,
                        &LexemePreservingDocument {
                            value: item,
                            prefix: self.prefix,
                            lexemes: self.lexemes,
                        },
                    )?;
                }
                entries.end()
            }
            other => other.serialize(serializer),
        }
    }
}

/// Check if a content-type header value indicates JSON.
///
/// Recognizes `application/json` and any media type ending in `+json` (RFC
/// 6839), ignoring optional `;` parameters. ASCII case-insensitive and
/// allocation-free. Deliberately does not use substring matching: values such
/// as `application/jsonp`, `application/notjson`, or `text/application/json`
/// are not JSON media types for request/response body mutation.
pub fn is_json_content_type(content_type: &str) -> bool {
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
        || ascii_ends_with_ignore_case(media_type, "+json")
}

/// Whether a request body with this `Content-Type` is JSON to the request body
/// rules: [`is_json_content_type`], plus the older labels `text/json` and
/// `application/x-json`, which common backends (ASP.NET Core for `text/json`)
/// also parse as JSON. Every request-side eligibility decision uses this one
/// test. Response rules do not need it: there the backend chooses the label.
pub fn is_json_request_content_type(content_type: &str) -> bool {
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    is_json_content_type(content_type)
        || media_type.eq_ignore_ascii_case("text/json")
        || media_type.eq_ignore_ascii_case("application/x-json")
}

/// Check if a content-type header value carries length-prefixed gRPC framing.
///
/// Covers native gRPC (`application/grpc`, `application/grpc+proto`,
/// `application/grpc+json`) and gRPC-Web (`application/grpc-web*`,
/// `application/grpc-web-text*`, including their `+json` variants). Every one of
/// them carries *frames* — a 1-byte compressed flag, a 4-byte big-endian length,
/// then the message — not a bare document.
///
/// This matters to any body policy that keys off [`is_json_content_type`]: a
/// `+json` gRPC media type ends in `+json` and so looks like a plain JSON
/// document, when the bytes on the wire are frames no JSON-document rule can
/// parse or rewrite. The composition to use is therefore
/// `is_json_content_type(ct) && !is_framed_grpc_content_type(ct)`.
///
/// Delegates to the canonical, delimiter-aware classifiers already used by the
/// H1/H2/H3 dispatch path and the `grpc_web` plugin, so this cannot drift from
/// them (and, unlike a bare `application/grpc` prefix test, does not misread
/// `application/grpcfoo` as gRPC). Allocation-free.
pub fn is_framed_grpc_content_type(content_type: &str) -> bool {
    crate::proxy::backend_dispatch::is_native_grpc_content_type(content_type.as_bytes())
        || crate::plugins::grpc_web::is_grpc_web_content_type(content_type)
}

/// Check if a response Content-Type is Server-Sent Events.
///
/// ASCII case-insensitive and allocation-free. A substring (not exact
/// media-type) match is intentional here: callers use this only to skip
/// buffering/transforming streaming responses, so erring toward "leave it
/// streaming" is the safe default — vendor-prefixed SSE types (e.g.
/// `application/vnd.*-event-stream`) are also treated as SSE. The `event-stream`
/// substring already covers `text/event-stream`, so no second check is needed.
pub fn is_event_stream_content_type(content_type: &str) -> bool {
    ascii_contains_ignore_case(content_type, "event-stream")
}

/// ASCII-insensitive substring check. Zero allocation.
fn ascii_contains_ignore_case(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if nb.len() > hb.len() {
        return false;
    }
    // Compare byte-by-byte, lowercasing ASCII letters as we go.
    'outer: for start in 0..=(hb.len() - nb.len()) {
        for i in 0..nb.len() {
            if hb[start + i].eq_ignore_ascii_case(&nb[i]) {
                continue;
            }
            continue 'outer;
        }
        return true;
    }
    false
}

fn ascii_ends_with_ignore_case(haystack: &str, suffix: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = suffix.as_bytes();
    hb.len() >= sb.len()
        && hb[hb.len() - sb.len()..]
            .iter()
            .zip(sb)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}
