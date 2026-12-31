//! JSON member names in another letter case.
//!
//! A lookup in a `serde_json::Value` is exact. Some decoders are not: Go's
//! `encoding/json` fills the field `messages` from `Messages` as well, and when
//! an object has both, the later one wins. A plugin that inspects a body and
//! forwards its bytes then reads another document than such a backend does.
//! `crate::util::json_dup_keys` does not find this, because the two names are
//! different strings.
//!
//! A request with such a name is refused and never folded: which spelling a
//! backend uses depends on the backend. Every plugin that governs AI requests
//! asks [`request_case_conflict`], so all of them agree on the same body. The
//! JSON-RPC readers use the same comparison in [`super::mcp_jsonrpc`].
//!
//! Only names that a plugin reads count, and only where it reads them. Tool
//! schemas, tool arguments, retrieval documents, and metadata are the client's
//! own data, so their names are never compared.
//!
//! Nothing here allocates. The walk visits the objects that hold a request's
//! structure once, and the usual names are the first ones it compares with.

use serde_json::{Map, Value};

use super::ai_message_shapes::{is_context_block, is_media_object, is_typed_part};
use super::ai_output_caps::{OUTPUT_CAP_FIELDS, OutputCapField};

/// The reason [`request_case_conflict`] gives. It never contains any byte of
/// the body.
pub const REQUEST_MEMBER_CASE: &str =
    "JSON body spells a request member name in another letter case";

// ── Names ────────────────────────────────────────────────────────────────

/// Whether `key` is a spelling of the ASCII member name `name`, other than
/// `name` itself, that a decoder without regard to letter case reads as `name`.
///
/// Characters are compared after full case folding (upper, then lower). That
/// covers Unicode simple folding, which Go uses: U+017F LATIN SMALL LETTER
/// LONG S equals `s`, and U+212A KELVIN SIGN equals `k`.
pub fn is_case_variant_of(key: &str, name: &str) -> bool {
    if key == name {
        return false;
    }
    if key.is_ascii() {
        return key.eq_ignore_ascii_case(name);
    }
    // No character that folds to ASCII is longer than four bytes.
    if key.len() > name.len() * 4 {
        return false;
    }
    key.chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .eq(name.chars().map(|expected| expected.to_ascii_lowercase()))
}

/// Whether `key` is `name` in any letter case, `name` itself included.
pub fn is_any_case_of(key: &str, name: &str) -> bool {
    key == name || is_case_variant_of(key, name)
}

/// Whether one of `keys` is a member of `names` in another letter case.
pub fn has_case_variant<'k>(keys: impl IntoIterator<Item = &'k str>, names: &[&str]) -> bool {
    keys.into_iter()
        .any(|key| names.iter().any(|name| is_case_variant_of(key, name)))
}

/// Whether `body` has a member `name`, in any letter case, that is `true`.
pub fn flag_in_any_case(body: &Value, name: &str) -> bool {
    body.as_object().is_some_and(|object| {
        object
            .iter()
            .any(|(key, value)| value.as_bool() == Some(true) && is_any_case_of(key, name))
    })
}

fn has_any_case(object: &Map<String, Value>, names: &[&str]) -> bool {
    object
        .keys()
        .any(|key| names.iter().any(|name| is_any_case_of(key, name)))
}

// ── AI requests ──────────────────────────────────────────────────────────

/// What an object of a request holds, and so which of its members are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// A complete request: the body, or a request inside a batch.
    Request,
    /// The envelope and the entries of a batch.
    Batch,
    /// A message, a content block, a Gemini part, or a Responses API item.
    Block,
    /// What a tool returned: content blocks, or the tool's own JSON.
    ToolOutput,
    /// An entry of `documents`: a content block, or a map of the client's own.
    Document,
    /// A function call or a function response.
    Call,
    /// A tool or function definition.
    Tool,
    /// Generation settings and other parameters.
    Settings,
}

const REQUEST_MEMBERS: &[&str] = &[
    "model",
    "messages",
    "stream",
    "system",
    "tools",
    "temperature",
    "prompt",
    "input",
    "instructions",
    "contents",
    "systemInstruction",
    "system_instruction",
    "options",
    "modelId",
    "user",
    "n",
    "best_of",
    "num_generations",
    "previous_response_id",
    "inputs",
    "inputText",
    "texts",
    "message",
    "chat_history",
    "preamble",
    "documents",
    "context",
    "retrieved_context",
    "tool_results",
    "toolResults",
    "functions",
    "toolConfig",
    "data_sources",
    "dataSources",
    "suffix",
    "template",
    "chat_template",
    "input_prefix",
    "input_suffix",
    "input_extra",
    "response_format",
    "text",
    "format",
    "output_config",
    "output_format",
    "outputConfig",
    "chat_template_kwargs",
    "chat_template_args",
    "instances",
    "requests",
    "batch",
    "role",
    "content",
    "author",
    "developer",
];

const BATCH_MEMBERS: &[&str] = &[
    "params",
    "request",
    "requests",
    "input_config",
    "inputConfig",
    "content",
];

const BLOCK_MEMBERS: &[&str] = &[
    "role",
    "content",
    "type",
    "text",
    "parts",
    "name",
    "tool_calls",
    "function_call",
    "input",
    "arguments",
    "output",
    "source",
    "data",
    "media_type",
    "title",
    "context",
    "document",
    "searchResult",
    "toolUse",
    "toolResult",
    "guardContent",
    "json",
    "functionCall",
    "functionResponse",
    "function_response",
    "executableCode",
    "executable_code",
    "codeExecutionResult",
    "code_execution_result",
    "toolCall",
    "tool_call",
    "toolResponse",
    "tool_response",
    "citations",
    "citationsContent",
    "cited_text",
    "document_title",
    "sourceContent",
    "message",
    "tool_results",
    "author",
    "call",
    "action",
    "operation",
    "code",
    "queries",
    "reason",
    "outputs",
    "results",
    "result",
    "error",
    "summary",
    "tools",
];

const CALL_MEMBERS: &[&str] = &[
    "name",
    "toolName",
    "tool_name",
    "arguments",
    "function",
    "custom",
    "type",
    "args",
    "input",
    "parameters",
    "response",
    "code",
    "output",
];

const TOOL_MEMBERS: &[&str] = &[
    "type",
    "function",
    "name",
    "description",
    "parameters",
    "input_schema",
    "inputSchema",
    "toolSpec",
    "functionDeclarations",
    "function_declarations",
    "custom",
    "tools",
    "server_description",
    "parameter_definitions",
    "input_examples",
];

const SETTINGS_MEMBERS: &[&str] = &[
    "temperature",
    "candidateCount",
    "candidate_count",
    "best_of",
    "tools",
    "parameters",
    "role_information",
    "roleInformation",
    "filename",
    "text",
    "format",
    "textFormat",
    "responseSchema",
    "response_schema",
    "responseJsonSchema",
    "response_json_schema",
];

/// Members that mark an AI request on their own.
const PROMPT_MARKERS: &[&str] = &[
    "messages",
    "prompt",
    "input",
    "contents",
    "chat_history",
    "inputs",
    "inputText",
    "systemInstruction",
    "system_instruction",
    "previous_response_id",
    "texts",
    "chat_template",
    "input_prefix",
    "input_suffix",
    "input_extra",
];

/// Ordinary words. The plugins read the exact names as prompt text or context.
/// In another letter case they mark an AI request only beside a `model`.
const ORDINARY_MARKERS: &[&str] = &[
    "message",
    "instructions",
    "system",
    "preamble",
    "context",
    "documents",
    "retrieved_context",
    "tool_results",
    "toolResults",
    "tools",
    "functions",
    "data_sources",
    "dataSources",
];

/// Ordinary words that the plugins read only beside a `model` or a `prompt`.
const ORDINARY_SIDE_MARKERS: &[&str] = &["suffix", "template"];

/// Members that may hold complete requests or Gemini contents.
const PROMPT_HOLDERS: &[&str] = &["requests", "batch", "instances", "content"];

impl Shape {
    fn members(self) -> &'static [&'static str] {
        match self {
            Self::Request => REQUEST_MEMBERS,
            Self::Batch => BATCH_MEMBERS,
            Self::Block | Self::ToolOutput | Self::Document => BLOCK_MEMBERS,
            Self::Call => CALL_MEMBERS,
            Self::Tool => TOOL_MEMBERS,
            Self::Settings => SETTINGS_MEMBERS,
        }
    }

    /// The member of this object that `cap` uses, if any.
    fn cap_member(self, cap: &OutputCapField) -> Option<&'static str> {
        match self {
            Self::Request => Some(cap.container().unwrap_or(cap.field())),
            Self::Settings => cap.container().map(|_| cap.field()),
            _ => None,
        }
    }

    /// The name this object is read by that `key` spells in another letter
    /// case.
    fn case_variant(self, key: &str) -> Option<&'static str> {
        let members = self.members();
        if members.contains(&key) {
            return None;
        }
        members
            .iter()
            .copied()
            .chain(
                OUTPUT_CAP_FIELDS
                    .iter()
                    .filter_map(move |cap| self.cap_member(cap)),
            )
            .find(|member| is_case_variant_of(key, member))
    }

    /// What the member `name` of `object` holds, or `None` when its names are
    /// not read or belong to the client.
    fn member_shape(self, name: &str, object: &Map<String, Value>) -> Option<Self> {
        match self {
            Self::Request => match name {
                "messages" | "contents" | "content" | "system" | "systemInstruction"
                | "system_instruction" | "input" | "inputs" | "prompt" | "instructions"
                | "message" | "chat_history" | "retrieved_context" | "tool_results"
                | "toolResults" => Some(Self::Block),
                "documents" => Some(Self::Document),
                "tools" | "functions" => Some(Self::Tool),
                "toolConfig" | "data_sources" | "dataSources" | "input_extra" | "text"
                | "output_config" | "outputConfig" => Some(Self::Settings),
                "instances" => Some(Self::Request),
                "requests" | "batch" => Some(Self::Batch),
                _ => OUTPUT_CAP_FIELDS
                    .iter()
                    .any(|cap| cap.container() == Some(name))
                    .then_some(Self::Settings),
            },
            Self::Batch => match name {
                "params" | "request" => Some(Self::Request),
                "requests" | "input_config" | "inputConfig" => Some(Self::Batch),
                "content" => Some(Self::Block),
                _ => None,
            },
            Self::Block | Self::ToolOutput | Self::Document => match name {
                "content" if holds_tool_output(object) => Some(Self::ToolOutput),
                "content" | "parts" | "source" | "document" | "searchResult" | "toolResult"
                | "guardContent" | "text" | "summary" | "tool_results" | "citations"
                | "citationsContent" | "sourceContent" => Some(Self::Block),
                "output" | "outputs" | "results" | "result" | "error" => Some(Self::ToolOutput),
                "tools" => Some(Self::Tool),
                "tool_calls"
                | "function_call"
                | "functionCall"
                | "toolUse"
                | "call"
                | "functionResponse"
                | "function_response"
                | "executableCode"
                | "executable_code"
                | "codeExecutionResult"
                | "code_execution_result"
                | "toolCall"
                | "tool_call"
                | "toolResponse"
                | "tool_response" => Some(Self::Call),
                _ => None,
            },
            Self::Call => matches!(name, "function" | "custom").then_some(Self::Call),
            Self::Tool => matches!(
                name,
                "function"
                    | "toolSpec"
                    | "functionDeclarations"
                    | "function_declarations"
                    | "custom"
                    | "tools"
            )
            .then_some(Self::Tool),
            Self::Settings => match name {
                "tools" => Some(Self::Tool),
                "parameters" => Some(Self::Settings),
                _ => None,
            },
        }
    }
}

/// Whether the `content` of a block is what a tool returned: the block is a
/// `tool_result`, or the object that a Bedrock Converse `toolResult` holds. A
/// message with the role `tool` has ordinary content blocks.
fn holds_tool_output(object: &Map<String, Value>) -> bool {
    object.contains_key("toolUseId")
        || object
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|kind| kind.ends_with("tool_result"))
}

/// Whether an object that may be the client's own JSON is a content block, of
/// which the plugins read only the known members. Any other object is read
/// whole, so its names decide nothing.
fn is_content_block(value: &Value, object: &Map<String, Value>, shape: Shape) -> bool {
    let is_block = is_context_block(value) || is_media_object(object);
    match shape {
        Shape::Document => is_block && is_typed_part(object),
        _ => is_block || (object.contains_key("type") && object.contains_key("text")),
    }
}

/// Whether `value`, or a part of the request structure below it, has a member
/// name in another letter case.
fn has_conflict(value: &Value, shape: Shape) -> bool {
    match value {
        Value::Array(items) => items.iter().any(|item| has_conflict(item, shape)),
        Value::Object(object) => {
            if matches!(shape, Shape::ToolOutput | Shape::Document)
                && !is_content_block(value, object, shape)
            {
                // The result object of a server-side tool can hold blocks.
                return shape == Shape::ToolOutput
                    && object.contains_key("type")
                    && object.values().any(|member| has_conflict(member, shape));
            }
            object.iter().any(|(name, member)| {
                shape.case_variant(name).is_some()
                    || ((member.is_object() || member.is_array())
                        && shape
                            .member_shape(name, object)
                            .is_some_and(|shape| has_conflict(member, shape)))
            })
        }
        _ => false,
    }
}

/// Whether `value` holds a complete request or a Gemini `Content`, in any
/// letter case.
fn holds_prompt(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(holds_prompt),
        Value::Object(object) => {
            has_any_case(object, PROMPT_MARKERS)
                || has_any_case(object, &["parts"])
                || object.iter().any(|(name, member)| {
                    BATCH_MEMBERS
                        .iter()
                        .any(|known| is_any_case_of(name, known))
                        && holds_prompt(member)
                })
        }
        _ => false,
    }
}

/// Whether the body is an AI request when its names are read in any letter
/// case. Other JSON on a shared route may use any names.
fn is_ai_request_in_any_case(body: &Map<String, Value>) -> bool {
    has_any_case(body, PROMPT_MARKERS)
        || ORDINARY_MARKERS.iter().any(|name| body.contains_key(*name))
        || (has_any_case(body, &["model"])
            && (has_any_case(body, ORDINARY_MARKERS) || has_any_case(body, ORDINARY_SIDE_MARKERS)))
        // A single message, as the Assistants API takes it.
        || (has_any_case(body, &["role"]) && has_any_case(body, &["content"]))
        || body.iter().any(|(name, member)| {
            PROMPT_HOLDERS.iter().any(|known| is_any_case_of(name, known)) && holds_prompt(member)
        })
}

/// Whether the body has one request member in two spellings.
fn spells_a_member_twice(body: &Map<String, Value>) -> bool {
    body.keys().any(|key| {
        Shape::Request.case_variant(key).is_some_and(|name| {
            body.keys()
                .filter(|other| is_any_case_of(other, name))
                .nth(1)
                .is_some()
        })
    })
}

/// Why a parsed AI request cannot be read the same way by every backend: one
/// of its member names is a known one in another letter case.
///
/// In a body that is no AI request, only a request member in two spellings
/// (`model` and `Model`) is a conflict.
pub fn request_case_conflict(body: &Value) -> Option<&'static str> {
    let object = body.as_object()?;
    let conflict = if is_ai_request_in_any_case(object) {
        has_conflict(body, Shape::Request)
    } else {
        spells_a_member_twice(object)
    };
    conflict.then_some(REQUEST_MEMBER_CASE)
}
