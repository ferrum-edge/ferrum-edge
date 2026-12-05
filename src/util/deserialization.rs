//! Configuration deserialization diagnostics, before an error becomes a retained cause.
//!
//! Serde's unexpected values are document content, even for fields that do not
//! normally hold credentials. Keep type/path/position and schema names, but never
//! keep an offending scalar in Display, Debug, or a nested source error. Paths
//! can contain document map keys; they must NEVER participate in classification.

use serde::de::{DeserializeOwned, Error as _};

pub const REDACTED_SCALAR: &str = "<redacted scalar>";

/// Sanitize a BARE serde diagnostic, never a path or context-prefixed rendering.
/// Callers must separate the path with `serde_path_to_error::Error::into_inner`.
/// Parser-level errors and arbitrary context use `sanitize_custom_message`.
pub fn sanitize_message(message: &str) -> String {
    for prefix in ["invalid type: ", "invalid value: ", "unknown variant "] {
        if let Some(tail) = message.strip_prefix(prefix) {
            // Unknown variants use UNESCAPED backticks: the value can itself
            // contain quotes and diagnostic text. The LAST expected clause is
            // schema-authored, after the complete offending value.
            let end = tail
                .rfind(", expected ")
                .max(tail.rfind(", there are no variants"));
            if let Some(end) = end {
                let unexpected = &tail[..end];
                let mut result = prefix.to_owned();
                if matches!(
                    unexpected,
                    "sequence" | "map" | "unit value" | "null" | "Option value"
                ) {
                    result.push_str(unexpected);
                } else {
                    if prefix != "unknown variant " {
                        for kind in [
                            "string ",
                            "character ",
                            "integer ",
                            "floating point ",
                            "boolean ",
                        ] {
                            if unexpected.starts_with(kind) {
                                result.push_str(kind);
                                break;
                            }
                        }
                    }
                    result.push_str(REDACTED_SCALAR);
                }
                result.push_str(&tail[end..]);
                return result;
            }
        }
    }

    // Field names and expected schema variants are not document scalar values.
    // Serde's invalid-length diagnostic carries a cardinality, not a value.
    if ["missing field ", "unknown field ", "duplicate field "]
        .iter()
        .any(|prefix| message.starts_with(prefix))
        || message.starts_with("data did not match any variant of untagged enum ")
        || message.strip_prefix("invalid length ").is_some_and(|tail| {
            tail.split_once(',').is_some_and(|(length, _)| {
                !length.is_empty() && length.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
    {
        return message.to_owned();
    }

    sanitize_custom_message(message)
}

/// Custom validators use backticks for schema names and double quotes (Debug
/// escaping) for document values. Single quotes are also withheld. An unmatched
/// opening quote consumes the remainder, including nested quotes of the other
/// kind; escaped delimiters never close a span. This is one linear pass.
///
/// One exception keeps prose readable: outside a span, an apostrophe that forms
/// an English contraction or possessive (`operation's`, `can't`, `you're`) is
/// text, not an opening quote (issue #7575). That needs a letter before it and
/// only a contraction suffix (`s`, `t`, `d`, `m`, `ll`, `re`, `ve`) after it,
/// followed by whitespace, the end, or sentence punctuation. Anything else,
/// including `name'value'` or `token=abc'def`, still opens a withheld span.
pub fn sanitize_custom_message(message: &str) -> String {
    let chars: Vec<char> = message.chars().collect();
    let mut result = String::with_capacity(message.len());
    let mut quote = None;
    let mut escaped = false;
    for (index, &ch) in chars.iter().enumerate() {
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == delimiter {
                quote = None;
            }
        } else if ch == '\'' && is_contraction_apostrophe(&chars, index) {
            result.push(ch);
        } else if matches!(ch, '"' | '\'') {
            quote = Some(ch);
            result.push_str(REDACTED_SCALAR);
        } else {
            result.push(ch);
        }
    }
    result
}

/// True when the apostrophe at `index` joins a word to a contraction or
/// possessive suffix (see [`sanitize_custom_message`]).
fn is_contraction_apostrophe(chars: &[char], index: usize) -> bool {
    if !index
        .checked_sub(1)
        .and_then(|before| chars.get(before))
        .is_some_and(|ch| ch.is_alphabetic())
    {
        return false;
    }
    let tail = &chars[index + 1..];
    ["s", "t", "d", "m", "ll", "re", "ve"].iter().any(|suffix| {
        let len = suffix.len();
        tail.len() >= len
            && tail[..len]
                .iter()
                .zip(suffix.chars())
                .all(|(have, want)| have.to_ascii_lowercase() == want)
            && tail.get(len).is_none_or(|next| {
                next.is_whitespace() || matches!(next, '.' | ',' | ';' | ':' | '!' | '?' | ')')
            })
    })
}

/// Replace a path adapter's error from a position-free value deserializer
/// (JSON/YAML Value or BSON Deserializer). Never pass native YAML errors here:
/// those embed a second path inside their inner Display.
pub fn sanitize_value_error<E: serde::de::Error>(error: serde_path_to_error::Error<E>) -> E {
    let path = error.path().to_string();
    let inner = error.into_inner();
    E::custom(with_path(&path, &sanitize_message(&inner.to_string())))
}

/// JSON document admission with field paths and the parser's line/column.
pub fn from_json_slice<T: DeserializeOwned>(input: &[u8]) -> Result<T, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    let value = serde_path_to_error::deserialize(&mut deserializer).map_err(|error| {
        let path = error.path().to_string();
        let inner = error.into_inner();
        let detail = json_error_detail(&inner);
        serde_json::Error::custom(with_path(&path, &detail))
    })?;
    // The path adapter only deserializes one value. Retain from_slice's rejection
    // of trailing input; accepting a valid prefix would change admission.
    deserializer
        .end()
        .map_err(|error| serde_json::Error::custom(json_error_detail(&error)))?;
    Ok(value)
}

fn json_error_detail(error: &serde_json::Error) -> String {
    // Position is parser metadata, not part of an unterminated custom quote.
    // Separate it before sanitizing, then restore it after withholding values.
    let rendered = error.to_string();
    let position = format!(" at line {} column {}", error.line(), error.column());
    let message = if error.line() > 0 {
        rendered.strip_suffix(&position).unwrap_or(&rendered)
    } else {
        &rendered
    };
    let mut detail = if error.is_data() {
        sanitize_message(message)
    } else {
        sanitize_custom_message(message)
    };
    if error.line() > 0 {
        detail.push_str(&position);
    }
    detail
}

pub fn from_json_str<T: DeserializeOwned>(input: &str) -> Result<T, serde_json::Error> {
    from_json_slice(input.as_bytes())
}

pub fn from_json_value<T: DeserializeOwned>(
    input: serde_json::Value,
) -> Result<T, serde_json::Error> {
    serde_path_to_error::deserialize(input).map_err(sanitize_value_error)
}

/// YAML's native error Display embeds its own path. Classify only the separate,
/// position-free error from Value deserialization; never classify that Display.
/// The native pass preserves admission semantics (including duplicate fields)
/// and supplies the original position. Only failed documents need a replay.
pub fn from_yaml_str<T: DeserializeOwned>(input: &str) -> Result<T, serde_yaml::Error> {
    let error = match serde_yaml::from_str(input) {
        Ok(value) => return Ok(value),
        Err(error) => error,
    };
    let location = error.location();
    let detail = match serde_yaml::from_str::<serde_yaml::Value>(input) {
        Ok(value) => match from_yaml_value::<T>(value) {
            Err(error) => error.to_string(),
            // Value can normalize a shape that the native parser rejects.
            // Do not admit it or retain its original, path-bearing diagnostic.
            Ok(_) => "invalid YAML document".to_string(),
        },
        // Value parsing has no path prefix. Its duplicate-key family carries a
        // document KEY, which may be echoed just like a serde duplicate field.
        // Never classify the native typed error (it can embed a hostile path).
        Err(error) => {
            let message = error.to_string();
            match message
                .strip_prefix("duplicate entry with key \"")
                .and_then(|tail| tail.rsplit_once('"'))
            {
                Some((key, suffix)) => {
                    format!("duplicate field `{key}`{}", sanitize_custom_message(suffix))
                }
                None => sanitize_custom_message(&message),
            }
        }
    };
    let detail = if let Some(location) = location {
        let position = format!(" at line {} column {}", location.line(), location.column());
        let detail = detail.strip_suffix(&position).unwrap_or(&detail);
        format!("{detail}{position}")
    } else {
        detail
    };
    Err(serde_yaml::Error::custom(detail))
}

pub fn from_yaml_value<T: DeserializeOwned>(
    input: serde_yaml::Value,
) -> Result<T, serde_yaml::Error> {
    serde_path_to_error::deserialize(input).map_err(sanitize_value_error)
}

fn with_path(path: &str, detail: &str) -> String {
    if path == "." {
        detail.to_owned()
    } else {
        // Includes document map keys, verbatim, as diagnostic context only.
        format!("{path}: {detail}")
    }
}
