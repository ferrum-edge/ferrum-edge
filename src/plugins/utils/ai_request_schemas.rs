//! The structured parts of an AI request that the model reads.
//!
//! Not every text of a request is a prompt, a message or a document. A backend
//! also shows the model the JSON schema of the answer, and it hands the client's
//! template arguments to the chat template that renders the prompt. This module
//! describes where a request keeps them, once for all plugins:
//!
//! * [`structured_members`]: the answer schemas and the template arguments of
//!   one request.
//! * [`StructuredMember::lines`]: such a value as one text, for a reader that
//!   judges what it says.
//! * [`visit_structured_texts`] and [`rewrite_structured_texts`]: the single
//!   strings, for a reader that looks for a value and may have to replace it.
//! * [`request_conflict`]: whether the template arguments replace what the
//!   plugins read elsewhere in the request.
//!
//! All walks are linear in the parsed body. Nesting is bounded by the JSON
//! parser that produced the [`Value`].

use serde_json::Value;

use super::ai_message_shapes::for_each_request_document;
use super::json_member_case::request_case_conflict;
use crate::util::json_dup_keys::str_ambiguity;

// ── Schemas ──────────────────────────────────────────────────────────────

/// What a value inside a JSON schema is, and so what the names and strings
/// below it are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Position {
    /// A schema, or an object that wraps one.
    Schema,
    /// A map from names of the client's choice to schemas, such as
    /// `properties`.
    Members,
    /// Text that explains: a description, or a sample value.
    Prose,
    /// Values that the schema accepts.
    Accepted,
}

impl Position {
    /// The position of the member `name` with the value `value`.
    fn member(self, name: &str, value: &Value) -> Self {
        match self {
            Self::Members => Self::Schema,
            Self::Prose | Self::Accepted => self,
            Self::Schema => match name {
                "description" | "title" | "$comment" if value.is_string() => Self::Prose,
                "default" | "example" | "examples" => Self::Prose,
                "enum" | "const" => Self::Accepted,
                "properties" | "patternProperties" | "$defs" | "definitions"
                | "dependentSchemas"
                    if value.is_object() =>
                {
                    Self::Members
                }
                _ => Self::Schema,
            },
        }
    }
}

/// Visit every string of a value and every member name in it. A name can be a
/// text of the client's choice like a string can.
fn visit_texts<'a>(value: &'a Value, visit: &mut dyn FnMut(&'a str)) {
    match value {
        Value::String(text) => visit(text),
        Value::Array(items) => {
            for item in items {
                visit_texts(item, visit);
            }
        }
        Value::Object(object) => {
            for (name, member) in object {
                visit(name);
                visit_texts(member, visit);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Rewrite the strings that explain. Every other string and every name decides
/// what the schema accepts, so it is left as it is.
fn rewrite_prose(value: &mut Value, position: Position, rewrite: &mut dyn FnMut(&mut String)) {
    match value {
        Value::String(text) if position == Position::Prose => rewrite(text),
        Value::Array(items) => {
            for item in items {
                rewrite_prose(item, position, rewrite);
            }
        }
        Value::Object(object) => {
            for (name, member) in object.iter_mut() {
                let position = position.member(name, member);
                rewrite_prose(member, position, rewrite);
            }
        }
        _ => {}
    }
}

/// Append the names and strings of `value`, one per line. A line break inside a
/// string becomes a space, so a line is always one whole string. A string that
/// is itself a JSON object, as Bedrock takes a schema, is read like one.
fn push_lines(value: &Value, lines: &mut String) {
    visit_texts(value, &mut |text| {
        if let Some(object) = json_object_text(text) {
            visit_texts(&object, &mut |text| push_line(text, lines));
        } else {
            push_line(text, lines);
        }
    });
}

fn push_line(text: &str, lines: &mut String) {
    if !lines.is_empty() {
        lines.push('\n');
    }
    lines.extend(text.chars().map(|character| match character {
        '\n' | '\r' => ' ',
        character => character,
    }));
}

/// The object that `text` spells, when every parser reads the same one.
fn json_object_text(text: &str) -> Option<Value> {
    if !text.trim_start().starts_with('{') || str_ambiguity(text).is_some() {
        return None;
    }
    serde_json::from_str(text).ok()
}

// ── Answer schemas and template arguments ────────────────────────────────

/// What a structured member of a request is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuredKind {
    /// The JSON schema that the answer has to follow.
    AnswerSchema,
    /// Variables for the chat template.
    TemplateArguments,
}

/// Where a request keeps a structured member.
struct StructuredPlace {
    path: &'static [&'static str],
    kind: StructuredKind,
    /// The name is an ordinary word in unrelated JSON, so it counts only in a
    /// request that names a model or a prompt.
    ordinary_word: bool,
}

const fn answer_schema(path: &'static [&'static str]) -> StructuredPlace {
    StructuredPlace {
        path,
        kind: StructuredKind::AnswerSchema,
        ordinary_word: false,
    }
}

const fn ordinary_answer_schema(path: &'static [&'static str]) -> StructuredPlace {
    StructuredPlace {
        path,
        kind: StructuredKind::AnswerSchema,
        ordinary_word: true,
    }
}

const fn template_arguments(path: &'static [&'static str]) -> StructuredPlace {
    StructuredPlace {
        path,
        kind: StructuredKind::TemplateArguments,
        ordinary_word: false,
    }
}

const STRUCTURED_PLACES: &[StructuredPlace] = &[
    // Chat Completions and Cohere v2: `{"type", "json_schema"}`.
    answer_schema(&["response_format"]),
    // OpenAI Responses: `{"type", "name", "schema"}`.
    ordinary_answer_schema(&["text", "format"]),
    // Ollama: the schema itself.
    ordinary_answer_schema(&["format"]),
    // Anthropic: `{"type", "schema"}`, and the older top-level spelling.
    ordinary_answer_schema(&["output_config", "format"]),
    ordinary_answer_schema(&["output_format"]),
    // Bedrock Converse: `{"type", "structure": {"jsonSchema": {"schema"}}}`,
    // where `schema` is JSON text.
    ordinary_answer_schema(&["outputConfig", "textFormat"]),
    // Gemini: the schema itself, in both ProtoJSON spellings.
    answer_schema(&["generationConfig", "responseSchema"]),
    answer_schema(&["generationConfig", "response_schema"]),
    answer_schema(&["generationConfig", "responseJsonSchema"]),
    answer_schema(&["generationConfig", "response_json_schema"]),
    answer_schema(&["generation_config", "responseSchema"]),
    answer_schema(&["generation_config", "response_schema"]),
    answer_schema(&["generation_config", "responseJsonSchema"]),
    answer_schema(&["generation_config", "response_json_schema"]),
    // vLLM, SGLang, llama.cpp and other self-hosted backends.
    template_arguments(&["chat_template_kwargs"]),
    template_arguments(&["chat_template_args"]),
];

/// Members that mark an AI request for a member whose name is an ordinary word.
const REQUEST_MARKERS: [&str; 4] = ["model", "messages", "prompt", "input"];

/// Whether an answer format holds a schema. The plain formats do not: `"json"`,
/// `{"type": "text"}` and `{"type": "json_object"}`.
fn holds_schema(format: &Value) -> bool {
    match format {
        Value::Object(object) => object
            .iter()
            .any(|(name, member)| !member.is_null() && !(name == "type" && member.is_string())),
        Value::Array(items) => items.iter().any(holds_schema),
        _ => false,
    }
}

impl StructuredPlace {
    fn value<'a>(&self, request: &'a Value) -> Option<&'a Value> {
        let value = self
            .path
            .iter()
            .try_fold(request, |value, name| value.get(name))?;
        let counts = match self.kind {
            StructuredKind::AnswerSchema => holds_schema(value),
            StructuredKind::TemplateArguments => value.is_object(),
        };
        (counts
            && (!self.ordinary_word
                || REQUEST_MARKERS
                    .iter()
                    .any(|marker| request.get(marker).is_some())))
        .then_some(value)
    }

    /// The position of the value for [`rewrite_prose`]. A template argument is
    /// data of the client in every place.
    fn position(&self) -> Position {
        match self.kind {
            StructuredKind::AnswerSchema => Position::Schema,
            StructuredKind::TemplateArguments => Position::Prose,
        }
    }
}

/// One structured member of a request.
#[derive(Debug, Clone, Copy)]
pub struct StructuredMember<'a> {
    pub kind: StructuredKind,
    path: &'static [&'static str],
    pub value: &'a Value,
}

impl StructuredMember<'_> {
    /// JSONPath of the member below the request, for telemetry.
    pub fn json_path(&self) -> String {
        format!("$.{}", self.path.join("."))
    }

    /// The text of the member, with one string or name per line and no escape
    /// sequences. The names of the template arguments themselves are left out:
    /// they are variables, so the model does not read them.
    pub fn lines(&self) -> String {
        let mut lines = String::new();
        match (self.kind, self.value) {
            (StructuredKind::TemplateArguments, Value::Object(arguments)) => {
                for argument in arguments.values() {
                    push_lines(argument, &mut lines);
                }
            }
            (_, value) => push_lines(value, &mut lines),
        }
        lines
    }
}

/// The answer schemas and template arguments of one request.
pub fn structured_members(request: &Value) -> impl Iterator<Item = StructuredMember<'_>> {
    STRUCTURED_PLACES.iter().filter_map(move |place| {
        place.value(request).map(|value| StructuredMember {
            kind: place.kind,
            path: place.path,
            value,
        })
    })
}

/// Visit every string and every member name of the [`structured_members`].
pub fn visit_structured_texts<'a>(request: &'a Value, visit: &mut dyn FnMut(&'a str)) {
    for member in structured_members(request) {
        visit_texts(member.value, visit);
    }
}

/// Rewrite those strings of the [`structured_members`] whose change keeps the
/// request valid: descriptions, titles and sample values of a schema, and the
/// strings of the template arguments. A name, and a value that a schema
/// accepts, is not rewritten. The caller has to look for what is left.
pub fn rewrite_structured_texts(request: &mut Value, rewrite: &mut dyn FnMut(&mut String)) {
    for place in STRUCTURED_PLACES {
        if place.value(request).is_none() {
            continue;
        }
        let value = place
            .path
            .iter()
            .try_fold(&mut *request, |value, name| value.get_mut(name));
        if let Some(value) = value {
            rewrite_prose(value, place.position(), rewrite);
        }
    }
}

// ── Replaced members ─────────────────────────────────────────────────────

/// Template arguments with a meaning of their own: a backend lets them take the
/// place of the request's messages and tools, or of the model's template.
const REPLACING_ARGUMENTS: [&str; 3] = ["messages", "tools", "chat_template"];

/// The reason [`request_conflict`] gives for a replaced member. It never
/// contains any byte of the body.
pub const REPLACED_REQUEST_MEMBER: &str =
    "JSON body replaces its messages, tools or chat template with a template argument";

/// Whether a request in `body` hands the chat template other messages, tools or
/// another template than the members that the plugins read.
pub fn replaces_request_members(body: &Value) -> bool {
    let mut replaces = false;
    for_each_request_document(body, &mut |request| {
        replaces = replaces
            || structured_members(request)
                .filter(|member| member.kind == StructuredKind::TemplateArguments)
                .any(|member| {
                    REPLACING_ARGUMENTS.iter().any(|name| {
                        member
                            .value
                            .get(name)
                            .is_some_and(|argument| !argument.is_null())
                    })
                });
    });
    replaces
}

/// Why a verdict on the members of a parsed AI request need not hold for what
/// the backend reads: a name in another letter case (see
/// [`request_case_conflict`]), or a template argument that takes the place of a
/// member (see [`replaces_request_members`]).
pub fn request_conflict(body: &Value) -> Option<&'static str> {
    request_case_conflict(body)
        .or_else(|| replaces_request_members(body).then_some(REPLACED_REQUEST_MEMBER))
}
