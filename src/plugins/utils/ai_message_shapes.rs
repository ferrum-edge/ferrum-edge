//! Request-side provider shapes shared by the AI plugins.
//!
//! Prompt text does not only sit in a message's own `text`. Providers also put
//! it in document and search-result blocks, in tool results, in retrieval
//! documents, and in batch envelopes that wrap many complete requests. Each
//! plugin used to know its own subset of those shapes, so text one plugin
//! inspected was invisible to the next. This module describes them once:
//!
//! * [`for_each_request_document`] — the complete provider requests one body
//!   carries (Anthropic Message Batches, Gemini `batchGenerateContent`).
//! * [`visit_context_block`] — the attached or retrieved text and the tool text
//!   of one content block, Gemini part, or Responses API input item.
//! * [`for_each_gemini_content`] — the `Content` objects of a Gemini generation
//!   or embedding request, whose parts are such blocks.
//! * [`visit_rag_document`] and [`visit_cohere_tools`] — Cohere's `documents[]`
//!   entries and v1 tool exchange.
//! * [`visit_prompt_side_texts`] — the text a completion request carries beside
//!   its `prompt`: around the insertion point, or as the prompt template.
//!
//! What a plugin does with the text stays with the plugin. Every reader has a
//! rewriting twin (`rewrite_*`) that visits the same strings in the same order,
//! so a value that is detected can also be redacted.
//!
//! All walks are linear in the parsed body. Nesting is bounded by the JSON
//! parser that produced the [`Value`].

use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;

// ── Batch envelopes ──────────────────────────────────────────────────────

/// Where a batch envelope keeps its entries, and which member of an entry is
/// the complete provider request.
#[derive(Debug, PartialEq, Eq)]
struct BatchLayout {
    /// JSON pointer to the array of entries.
    entries: &'static str,
    /// JSONPath of the same array, for telemetry.
    entries_path: &'static str,
    request_member: &'static str,
}

const BATCH_LAYOUTS: &[BatchLayout] = &[
    // Anthropic Message Batches: `{"requests": [{"custom_id", "params"}]}`.
    BatchLayout {
        entries: "/requests",
        entries_path: "$.requests",
        request_member: "params",
    },
    // Gemini `batchGenerateContent` with inline requests:
    // `{"batch": {"input_config": {"requests": {"requests": [{"request"}]}}}}`,
    // in both ProtoJSON spellings.
    BatchLayout {
        entries: "/batch/input_config/requests/requests",
        entries_path: "$.batch.input_config.requests.requests",
        request_member: "request",
    },
    BatchLayout {
        entries: "/batch/inputConfig/requests/requests",
        entries_path: "$.batch.inputConfig.requests.requests",
        request_member: "request",
    },
];

/// One batch envelope of a request body.
#[derive(Debug, Clone, Copy)]
pub struct RequestBatch<'a> {
    layout: &'static BatchLayout,
    entries: &'a [Value],
}

impl<'a> RequestBatch<'a> {
    /// Every entry's request in order, or `None` for an entry that carries no
    /// request object.
    pub fn requests(self) -> impl Iterator<Item = Option<&'a Value>> {
        self.entries.iter().map(move |entry| {
            entry
                .get(self.layout.request_member)
                .filter(|request| request.is_object())
        })
    }

    /// JSONPath of entry `index`'s request.
    pub fn request_path(self, index: usize) -> String {
        format!(
            "{}[{index}].{}",
            self.layout.entries_path, self.layout.request_member
        )
    }

    /// The entry member that must hold the request object.
    pub fn request_member(self) -> &'static str {
        self.layout.request_member
    }
}

fn batch_entries<'a>(json: &'a Value, layout: &BatchLayout) -> Option<&'a [Value]> {
    let entries = json.pointer(layout.entries)?.as_array()?;
    entries
        .iter()
        .any(|entry| entry.get(layout.request_member).is_some())
        .then_some(entries.as_slice())
}

/// The batch envelopes `json` carries: none for an ordinary request, and in
/// practice at most one. An array counts only when an entry carries a request
/// member, so an unrelated `{"requests": [...]}` list is not a batch.
pub fn request_batches(json: &Value) -> impl Iterator<Item = RequestBatch<'_>> {
    BATCH_LAYOUTS.iter().filter_map(move |layout| {
        batch_entries(json, layout).map(|entries| RequestBatch { layout, entries })
    })
}

/// Whether `json` is a batch of AI requests: an envelope with at least one
/// entry whose request is an object.
pub fn is_request_batch(json: &Value) -> bool {
    request_batches(json)
        .flat_map(RequestBatch::requests)
        .flatten()
        .next()
        .is_some()
}

/// Whether the body itself is read as a request: always for an ordinary body,
/// and for a batch envelope that carries other top-level members, so a request
/// field cannot sit beside the batch unread.
pub fn body_is_request_document(json: &Value) -> bool {
    request_batches(json).next().is_none()
        || json.as_object().is_some_and(|object| object.len() > 1)
}

/// Visit every complete provider request in `json`: the body itself (see
/// [`body_is_request_document`]) and each batch entry's request. A batch inside
/// a batch entry is not expanded again.
pub fn for_each_request_document<'a>(json: &'a Value, visit: &mut impl FnMut(&'a Value)) {
    if body_is_request_document(json) {
        visit(json);
    }
    for request in request_batches(json)
        .flat_map(RequestBatch::requests)
        .flatten()
    {
        visit(request);
    }
}

/// Rewriting twin of [`for_each_request_document`].
pub fn for_each_request_document_mut(json: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    if body_is_request_document(json) {
        visit(json);
    }
    for layout in BATCH_LAYOUTS {
        if batch_entries(json, layout).is_none() {
            continue;
        }
        let Some(entries) = json
            .pointer_mut(layout.entries)
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        for entry in entries {
            if let Some(request) = entry
                .get_mut(layout.request_member)
                .filter(|request| request.is_object())
            {
                visit(request);
            }
        }
    }
}

// ── Paths ────────────────────────────────────────────────────────────────

/// Position of a visited value below the value the visitor was given. Kept on
/// the stack and rendered (`.source.content[0]`) only by a caller that needs it.
#[derive(Debug, Clone, Copy)]
pub struct TextPath<'p> {
    parent: Option<&'p TextPath<'p>>,
    step: PathStep<'p>,
}

#[derive(Debug, Clone, Copy)]
enum PathStep<'p> {
    Root,
    Member(&'p str),
    Index(usize),
}

impl<'p> TextPath<'p> {
    pub(super) const ROOT: TextPath<'static> = TextPath {
        parent: None,
        step: PathStep::Root,
    };

    /// A document can name its members freely, and a caller renders the path of
    /// each text below one. A name longer than any API defines is shown as `*`.
    pub(super) fn member(&'p self, name: &'p str) -> TextPath<'p> {
        const MAX_NAME_BYTES: usize = 64;
        let name = if name.len() > MAX_NAME_BYTES {
            "*"
        } else {
            name
        };
        TextPath {
            parent: Some(self),
            step: PathStep::Member(name),
        }
    }

    pub(super) fn index(&'p self, index: usize) -> TextPath<'p> {
        TextPath {
            parent: Some(self),
            step: PathStep::Index(index),
        }
    }
}

impl fmt::Display for TextPath<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(parent) = self.parent {
            fmt::Display::fmt(parent, formatter)?;
        }
        match self.step {
            PathStep::Root => Ok(()),
            PathStep::Member(name) => write!(formatter, ".{name}"),
            PathStep::Index(index) => write!(formatter, "[{index}]"),
        }
    }
}

// ── Context blocks ───────────────────────────────────────────────────────

/// What a visited text is to the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextKind {
    /// Text of an attached document or a search result.
    Document,
    /// Output of a tool, fed back to the model.
    ToolResult,
    /// Input of a tool call the client replays in its history.
    ToolArguments,
}

/// A visited value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ContextValue<'a> {
    Text(&'a str),
    /// The string members of one typed result object of a server-side tool,
    /// such as a web search hit. The object also holds members that are not
    /// text, so read it with [`Self::each_string`] or [`Self::text`].
    Fields(&'a Map<String, Value>),
    /// A tool's own JSON. It has no fixed members, so every string in it is
    /// model-visible.
    Json(&'a Value),
}

impl<'a> ContextValue<'a> {
    /// Visit every string of the value. JSON member names are left out, because
    /// a caller that rewrites cannot rename them.
    pub fn each_string(self, visit: &mut dyn FnMut(&'a str)) {
        match self {
            Self::Text(text) => visit(text),
            Self::Fields(object) => result_fields(object).for_each(visit),
            Self::Json(json) => visit_json_strings(json, visit),
        }
    }

    /// The value as one text, with one string per line and no escape sequences.
    /// JSON member names are included, because the model reads those too.
    pub fn text(self) -> Cow<'a, str> {
        let mut lines = String::new();
        match self {
            Self::Text(text) => return Cow::Borrowed(text),
            Self::Fields(object) => {
                for text in result_fields(object) {
                    push_line(text, &mut lines);
                }
            }
            Self::Json(json) => push_json_lines(json, &mut lines),
        }
        Cow::Owned(lines)
    }
}

/// Reader callback of the visitors below.
type Visit<'v, 'a> = &'v mut dyn FnMut(ContextKind, &TextPath<'_>, ContextValue<'a>);
/// Rewriter callback of their twins: called once per string.
type Rewrite<'v> = &'v mut dyn FnMut(&mut String);

/// Members of a typed result object that carry no prose: discriminators,
/// identifiers, provider directives, and ciphertext.
fn is_result_plumbing(member: &str) -> bool {
    matches!(
        member,
        "type" | "cache_control" | "citations" | "tool_use_id" | "call_id" | "id" | "file_id"
    ) || member.starts_with("encrypted_")
}

/// The string members of a typed result object that the model reads as text.
fn result_fields(object: &Map<String, Value>) -> impl Iterator<Item = &str> {
    object
        .iter()
        .filter(|(name, _)| !is_result_plumbing(name))
        .filter_map(|(_, member)| member.as_str())
}

/// Whether an object is an image, audio, video, or file part, whose payload is
/// encoded bytes or a reference rather than prose.
pub(super) fn is_media_object(object: &Map<String, Value>) -> bool {
    match object.get("type").and_then(Value::as_str) {
        Some(part_type) => matches!(
            part_type,
            "image"
                | "image_url"
                | "input_image"
                | "output_image"
                | "computer_screenshot"
                | "audio"
                | "input_audio"
                | "output_audio"
                | "video"
                | "file"
                | "input_file"
                | "container_upload"
        ),
        // Bedrock Converse unions name the variant instead of a `type`.
        None => ["image", "audio", "video"]
            .iter()
            .any(|variant| object.get(*variant).is_some_and(Value::is_object)),
    }
}

/// Whether an Anthropic document `source` holds plain text in `data`. An
/// explicit non-text type (`base64`, `url`, `file`) wins; an adapter that omits
/// the type is recognized by its text media type.
fn source_is_text_document(source: &Value) -> bool {
    match source.get("type").and_then(Value::as_str) {
        Some(source_type) => source_type == "text",
        None => source
            .get("media_type")
            .and_then(Value::as_str)
            .and_then(|media_type| media_type.as_bytes().get(..5))
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"text/")),
    }
}

/// How an object carries context text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockShape {
    /// The object is an Anthropic `document` block.
    Document,
    /// The object wraps a document under `document`: a Bedrock Converse block,
    /// or a Cohere v2 `{"type": "document", "document": {"data", "id"}}` part.
    WrappedDocument,
    /// The object is an Anthropic `search_result` block.
    SearchResult,
    /// The object wraps a Bedrock Converse search result under `searchResult`.
    WrappedSearchResult,
    /// Anthropic `tool_result`, or the result block of a server-side tool
    /// (`mcp_tool_result`, `web_fetch_tool_result`, ...).
    ToolResult,
    /// Bedrock Converse `toolResult`.
    WrappedToolResult,
    /// A Gemini part with tool text.
    GeminiPart,
    /// A Responses API tool item.
    ResponsesItem,
}

const GEMINI_FUNCTION_RESPONSE_KEYS: [&str; 2] = ["functionResponse", "function_response"];
const GEMINI_CODE_RESULT_KEYS: [&str; 2] = ["codeExecutionResult", "code_execution_result"];
const GEMINI_CODE_KEYS: [&str; 2] = ["executableCode", "executable_code"];
const GEMINI_TOOL_CALL_KEYS: [&str; 2] = ["toolCall", "tool_call"];
const GEMINI_TOOL_RESPONSE_KEYS: [&str; 2] = ["toolResponse", "tool_response"];

/// A member of a Gemini part in both spellings, the field of it that holds the
/// tool's own JSON, and what that JSON is.
type GeminiToolJson = ([&'static str; 2], &'static str, ContextKind);

const GEMINI_FUNCTION_RESPONSE: GeminiToolJson = (
    GEMINI_FUNCTION_RESPONSE_KEYS,
    "response",
    ContextKind::ToolResult,
);
/// The input and the result of a tool that Google ran. A client sends both back in
/// the next request.
const GEMINI_HOSTED_TOOL_JSON: [GeminiToolJson; 2] = [
    (GEMINI_TOOL_CALL_KEYS, "args", ContextKind::ToolArguments),
    (
        GEMINI_TOOL_RESPONSE_KEYS,
        "response",
        ContextKind::ToolResult,
    ),
];

/// Responses API tool items besides those whose type ends in `_call` or
/// `_call_output`.
const RESPONSES_TOOL_ITEMS: &[&str] = &[
    "mcp_approval_request",
    "mcp_approval_response",
    "program",
    "program_output",
    "tool_search_output",
];
/// Members of a Responses API tool item that hold the call's input.
const RESPONSES_INPUT_MEMBERS: &[&str] = &[
    "arguments",
    "input",
    "action",
    "operation",
    "code",
    "queries",
    "reason",
];
/// Members that hold what the tool returned.
const RESPONSES_OUTPUT_MEMBERS: &[&str] = &["output", "outputs", "results", "result", "error"];

/// The shape an object declares: by its `type`, or by its union member when it
/// has none.
fn block_shape(object: &Map<String, Value>) -> Option<BlockShape> {
    let Some(block_type) = object.get("type").and_then(Value::as_str) else {
        return union_shape(object);
    };
    match block_type {
        "document" if object_member(object, "document").is_some() => {
            Some(BlockShape::WrappedDocument)
        }
        "document" => Some(BlockShape::Document),
        "search_result" => Some(BlockShape::SearchResult),
        _ if block_type.ends_with("tool_result") => Some(BlockShape::ToolResult),
        _ if block_type.ends_with("_call")
            || block_type.ends_with("_call_output")
            || RESPONSES_TOOL_ITEMS.contains(&block_type) =>
        {
            Some(BlockShape::ResponsesItem)
        }
        _ => None,
    }
}

/// The shape to read a block of a message by. Bedrock Converse and Gemini
/// blocks have no `type`, so an unknown one beside their union member must not
/// hide what the member holds. Inside a tool result or a document map the same
/// object is data and is read member by member instead (see [`block_shape`]).
fn message_block_shape(object: &Map<String, Value>) -> Option<BlockShape> {
    block_shape(object).or_else(|| union_shape(object))
}

fn union_shape(object: &Map<String, Value>) -> Option<BlockShape> {
    if object_member(object, "document").is_some() {
        return Some(BlockShape::WrappedDocument);
    }
    if object_member(object, "searchResult").is_some() {
        return Some(BlockShape::WrappedSearchResult);
    }
    if object_member(object, "toolResult").is_some() {
        return Some(BlockShape::WrappedToolResult);
    }
    [
        GEMINI_FUNCTION_RESPONSE_KEYS,
        GEMINI_CODE_RESULT_KEYS,
        GEMINI_CODE_KEYS,
    ]
    .iter()
    .flatten()
    .any(|name| object_member(object, name).is_some())
    .then_some(BlockShape::GeminiPart)
}

fn object_member<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Map<String, Value>> {
    object.get(name).and_then(Value::as_object)
}

/// Whether `block` is one of the shapes [`visit_context_block`] reads.
pub fn is_context_block(block: &Value) -> bool {
    block.as_object().and_then(block_shape).is_some()
}

/// Visit the document, search-result, and tool text one content block, Gemini
/// part, or Responses API input item hands the model. Returns whether the value
/// is one of those shapes; a `true` with no visited text is a block that holds
/// only binary content or a reference.
///
/// A union member (`toolResult`, `document`, ...) beside a `type` that names no
/// such shape is visited too, but the result is `false`: the caller still has
/// to read the block as what its `type` says.
///
/// The input and the result of a tool that Google ran are visited the same way:
/// they never decide what the block is.
///
/// A block's own prose (`text`), what it cites, and the tool-call inputs that each
/// plugin attributes in its own way (`tool_use`, `toolUse`, `functionCall`), are
/// not visited.
pub fn visit_context_block<'a>(
    block: &'a Value,
    visit: &mut dyn FnMut(ContextKind, &TextPath<'_>, ContextValue<'a>),
) -> bool {
    let Some(object) = block.as_object() else {
        return false;
    };
    for member in GEMINI_HOSTED_TOOL_JSON {
        visit_gemini_json(object, member, &TextPath::ROOT, visit);
    }
    let Some(shape) = message_block_shape(object) else {
        return false;
    };
    visit_shape(object, shape, &TextPath::ROOT, visit);
    block_shape(object).is_some()
}

/// Visit what a tool that the provider ran returned in one block or part of a
/// model's answer, and the code that a Gemini model ran.
///
/// An answer can share its route with other JSON, so this reads less than
/// [`visit_context_block`]: a document or a search result outside a tool result
/// is not visited. Each shape is read for itself, so that no other member of the
/// block can hide it.
pub fn visit_tool_output<'a>(
    block: &'a Value,
    visit: &mut dyn FnMut(ContextKind, &TextPath<'_>, ContextValue<'a>),
) {
    let Some(object) = block.as_object() else {
        return;
    };
    let path = TextPath::ROOT;
    if is_typed_tool_result(object) {
        visit_shape(object, BlockShape::ToolResult, &path, visit);
    }
    visit_shape(object, BlockShape::WrappedToolResult, &path, visit);
    visit_gemini_code(object, &path, visit);
}

/// Visit the JSON that tools were given and returned in one part of a Gemini
/// answer: `functionResponse.response`, `toolCall.args` and
/// `toolResponse.response`.
///
/// Apart from [`visit_tool_output`], because only the parts of a Gemini answer
/// can hold these. In the `content` list of any other JSON they are its own data.
/// `functionCall` is left to the caller, as in [`visit_context_block`].
pub fn visit_gemini_tool_json<'a>(
    part: &'a Value,
    visit: &mut dyn FnMut(ContextKind, &TextPath<'_>, ContextValue<'a>),
) {
    if let Some(part) = part.as_object() {
        visit_gemini_json(part, GEMINI_FUNCTION_RESPONSE, &TextPath::ROOT, visit);
        for member in GEMINI_HOSTED_TOOL_JSON {
            visit_gemini_json(part, member, &TextPath::ROOT, visit);
        }
    }
}

/// The content of each tool result that [`visit_tool_output`] reads in a block.
pub fn tool_output_contents(block: &Value) -> impl Iterator<Item = &Value> {
    let typed = block
        .as_object()
        .filter(|object| is_typed_tool_result(object))
        .and_then(|object| object.get("content"));
    let wrapped = block
        .get("toolResult")
        .and_then(|result| result.get("content"));
    typed.into_iter().chain(wrapped)
}

/// Whether the `type` of a block is Anthropic's `tool_result`, or that of the
/// result of a server-side tool.
fn is_typed_tool_result(object: &Map<String, Value>) -> bool {
    object
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|block_type| block_type.ends_with("tool_result"))
}

/// [`visit_context_block`] for an object inside a tool result or a document map.
fn visit_block<'a>(block: &'a Value, path: &TextPath<'_>, visit: Visit<'_, 'a>) -> bool {
    let Some(object) = block.as_object() else {
        return false;
    };
    let Some(shape) = block_shape(object) else {
        return false;
    };
    visit_shape(object, shape, path, visit);
    true
}

fn visit_shape<'a>(
    object: &'a Map<String, Value>,
    shape: BlockShape,
    path: &TextPath<'_>,
    visit: Visit<'_, 'a>,
) {
    match shape {
        BlockShape::Document => visit_document(object, path, visit),
        BlockShape::WrappedDocument => {
            if let Some(document) = object_member(object, "document") {
                visit_document(document, &path.member("document"), visit);
            }
        }
        BlockShape::SearchResult => visit_search_result(object, path, visit),
        BlockShape::WrappedSearchResult => {
            if let Some(result) = object_member(object, "searchResult") {
                visit_search_result(result, &path.member("searchResult"), visit);
            }
        }
        BlockShape::ToolResult => {
            if let Some(content) = object.get("content") {
                visit_tool_result(content, &path.member("content"), visit);
            }
        }
        BlockShape::WrappedToolResult => {
            if let Some(content) =
                object_member(object, "toolResult").and_then(|result| result.get("content"))
            {
                let path = path.member("toolResult");
                visit_tool_result(content, &path.member("content"), visit);
            }
        }
        BlockShape::GeminiPart => visit_gemini_part(object, path, visit),
        BlockShape::ResponsesItem => {
            for (members, kind) in [
                (RESPONSES_INPUT_MEMBERS, ContextKind::ToolArguments),
                (RESPONSES_OUTPUT_MEMBERS, ContextKind::ToolResult),
            ] {
                for name in members {
                    if let Some(value) = responses_member(object, name) {
                        visit_responses_value(value, kind, &path.member(name), visit);
                    }
                }
            }
        }
    }
}

/// One member of a Responses API tool item, except the image an
/// `image_generation_call` returns in `result`.
fn responses_member<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    if name == "result" && is_image_generation(object) {
        return None;
    }
    object.get(name)
}

fn is_image_generation(object: &Map<String, Value>) -> bool {
    object.get("type").and_then(Value::as_str) == Some("image_generation_call")
}

fn visit_responses_value<'a>(
    value: &'a Value,
    kind: ContextKind,
    path: &TextPath<'_>,
    visit: Visit<'_, 'a>,
) {
    match (kind, value) {
        (_, Value::String(text)) => visit(kind, path, ContextValue::Text(text)),
        (ContextKind::ToolArguments, Value::Array(_) | Value::Object(_)) => {
            visit(kind, path, ContextValue::Json(value));
        }
        (ContextKind::ToolArguments, _) => {}
        _ => visit_tool_result(value, path, visit),
    }
}

fn visit_text<'a>(
    value: Option<&'a Value>,
    kind: ContextKind,
    path: &TextPath<'_>,
    visit: Visit<'_, 'a>,
) {
    if let Some(text) = value.and_then(Value::as_str) {
        visit(kind, path, ContextValue::Text(text));
    }
}

/// The union of the document shapes: Anthropic (`title`, `context`,
/// `source.data` / `source.content`), Bedrock Converse (`name`, `context`,
/// `source.text` / `source.content`), and Cohere v2 (`data`).
fn visit_document<'a>(document: &'a Map<String, Value>, path: &TextPath<'_>, visit: Visit<'_, 'a>) {
    let kind = ContextKind::Document;
    for name in ["title", "name", "context"] {
        visit_text(document.get(name), kind, &path.member(name), visit);
    }
    match document.get("data") {
        Some(Value::String(text)) => visit(kind, &path.member("data"), ContextValue::Text(text)),
        Some(data @ Value::Object(_)) => {
            visit(kind, &path.member("data"), ContextValue::Json(data));
        }
        _ => {}
    }
    let Some(source) = document.get("source") else {
        return;
    };
    let path = path.member("source");
    if source_is_text_document(source) {
        visit_text(source.get("data"), kind, &path.member("data"), visit);
    }
    visit_text(source.get("text"), kind, &path.member("text"), visit);
    visit_text_blocks(source.get("content"), kind, &path.member("content"), visit);
}

fn visit_search_result<'a>(
    result: &'a Map<String, Value>,
    path: &TextPath<'_>,
    visit: Visit<'_, 'a>,
) {
    let kind = ContextKind::Document;
    for name in ["title", "source"] {
        visit_text(result.get(name), kind, &path.member(name), visit);
    }
    visit_text_blocks(result.get("content"), kind, &path.member("content"), visit);
}

/// A string, or an array of strings and `{"text": ...}` blocks.
fn visit_text_blocks<'a>(
    content: Option<&'a Value>,
    kind: ContextKind,
    path: &TextPath<'_>,
    visit: Visit<'_, 'a>,
) {
    match content {
        Some(Value::String(text)) => visit(kind, path, ContextValue::Text(text)),
        Some(Value::Array(blocks)) => {
            for (index, block) in blocks.iter().enumerate() {
                let text = if block.is_object() {
                    block.get("text")
                } else {
                    Some(block)
                };
                visit_text(text, kind, &path.index(index), visit);
            }
        }
        _ => {}
    }
}

/// How an object inside a tool result is read, once documents, search results,
/// and media are ruled out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultObject {
    /// A text block: its `text` string.
    Text,
    /// A typed result object of a server-side tool: its string members, then
    /// the others one by one.
    Typed,
    /// A Bedrock Converse `{"json": ...}` block.
    WrappedJson,
    /// The tool's own JSON.
    Json,
}

fn result_object(object: &Map<String, Value>) -> ResultObject {
    let has_text = object.get("text").is_some_and(Value::is_string);
    if object.get("type").is_some_and(Value::is_string) {
        return if has_text {
            ResultObject::Text
        } else {
            ResultObject::Typed
        };
    }
    // An untyped block is a union with one member; more members make it data.
    if object.len() == 1 {
        if has_text {
            return ResultObject::Text;
        }
        if object.contains_key("json") {
            return ResultObject::WrappedJson;
        }
    }
    ResultObject::Json
}

/// The payload of a tool result: a string, content blocks (text, documents,
/// search results, Bedrock `json`), or the result object of a server-side tool.
fn visit_tool_result<'a>(value: &'a Value, path: &TextPath<'_>, visit: Visit<'_, 'a>) {
    let kind = ContextKind::ToolResult;
    match value {
        Value::String(text) => visit(kind, path, ContextValue::Text(text)),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                visit_tool_result(item, &path.index(index), visit);
            }
        }
        Value::Object(object) => {
            if visit_block(value, path, visit) {
                return;
            }
            if is_media_object(object) {
                visit_text(object.get("text"), kind, path, visit);
                return;
            }
            match result_object(object) {
                ResultObject::Text => visit_text(object.get("text"), kind, path, visit),
                ResultObject::Typed => {
                    if result_fields(object).next().is_some() {
                        visit(kind, path, ContextValue::Fields(object));
                    }
                    for (name, member) in object {
                        if !member.is_string() && !is_result_plumbing(name) {
                            visit_tool_result(member, &path.member(name), visit);
                        }
                    }
                }
                ResultObject::WrappedJson => {
                    if let Some(json) = object.get("json") {
                        visit(kind, &path.member("json"), ContextValue::Json(json));
                    }
                }
                ResultObject::Json => visit(kind, path, ContextValue::Json(value)),
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn visit_gemini_part<'a>(part: &'a Map<String, Value>, path: &TextPath<'_>, visit: Visit<'_, 'a>) {
    visit_gemini_json(part, GEMINI_FUNCTION_RESPONSE, path, visit);
    visit_gemini_code(part, path, visit);
}

fn visit_gemini_json<'a>(
    part: &'a Map<String, Value>,
    (keys, name, kind): GeminiToolJson,
    path: &TextPath<'_>,
    visit: Visit<'_, 'a>,
) {
    for key in keys {
        if let Some(json) = part.get(key).and_then(|member| member.get(name)) {
            let path = path.member(key);
            visit(kind, &path.member(name), ContextValue::Json(json));
        }
    }
}

/// The code that a Gemini model ran, and its output.
fn visit_gemini_code<'a>(part: &'a Map<String, Value>, path: &TextPath<'_>, visit: Visit<'_, 'a>) {
    for (keys, name, kind) in [
        (GEMINI_CODE_RESULT_KEYS, "output", ContextKind::ToolResult),
        (GEMINI_CODE_KEYS, "code", ContextKind::ToolArguments),
    ] {
        for key in keys {
            let text = part.get(key).and_then(|code| code.get(name));
            let path = path.member(key);
            visit_text(text, kind, &path.member(name), visit);
        }
    }
}

/// Rewriting twin of [`visit_context_block`]: calls `rewrite` for every string
/// that function visits, including each string of a visited JSON value.
pub fn rewrite_context_block(block: &mut Value, rewrite: &mut dyn FnMut(&mut String)) -> bool {
    let Some(object) = block.as_object_mut() else {
        return false;
    };
    for member in GEMINI_HOSTED_TOOL_JSON {
        rewrite_gemini_json(object, member, rewrite);
    }
    let Some(shape) = message_block_shape(object) else {
        return false;
    };
    let is_context_block = block_shape(object).is_some();
    rewrite_shape(object, shape, rewrite);
    is_context_block
}

/// Rewriting twin of [`visit_tool_output`].
pub fn rewrite_tool_output(block: &mut Value, rewrite: &mut dyn FnMut(&mut String)) {
    let Some(object) = block.as_object_mut() else {
        return;
    };
    if is_typed_tool_result(object) {
        rewrite_shape(object, BlockShape::ToolResult, rewrite);
    }
    rewrite_shape(object, BlockShape::WrappedToolResult, rewrite);
    rewrite_gemini_code(object, rewrite);
}

/// Rewriting twin of [`visit_gemini_tool_json`].
pub fn rewrite_gemini_tool_json(part: &mut Value, rewrite: &mut dyn FnMut(&mut String)) {
    if let Some(part) = part.as_object_mut() {
        rewrite_gemini_json(part, GEMINI_FUNCTION_RESPONSE, rewrite);
        for member in GEMINI_HOSTED_TOOL_JSON {
            rewrite_gemini_json(part, member, rewrite);
        }
    }
}

/// Rewriting twin of [`visit_block`].
fn rewrite_block(block: &mut Value, rewrite: Rewrite<'_>) -> bool {
    let Some(object) = block.as_object_mut() else {
        return false;
    };
    let Some(shape) = block_shape(object) else {
        return false;
    };
    rewrite_shape(object, shape, rewrite);
    true
}

fn rewrite_shape(object: &mut Map<String, Value>, shape: BlockShape, rewrite: Rewrite<'_>) {
    match shape {
        BlockShape::Document => rewrite_document(object, rewrite),
        BlockShape::WrappedDocument => {
            if let Some(document) = object.get_mut("document").and_then(Value::as_object_mut) {
                rewrite_document(document, rewrite);
            }
        }
        BlockShape::SearchResult => rewrite_search_result(object, rewrite),
        BlockShape::WrappedSearchResult => {
            if let Some(result) = object
                .get_mut("searchResult")
                .and_then(Value::as_object_mut)
            {
                rewrite_search_result(result, rewrite);
            }
        }
        BlockShape::ToolResult => {
            if let Some(content) = object.get_mut("content") {
                rewrite_tool_result(content, rewrite);
            }
        }
        BlockShape::WrappedToolResult => {
            if let Some(content) = object
                .get_mut("toolResult")
                .and_then(|result| result.get_mut("content"))
            {
                rewrite_tool_result(content, rewrite);
            }
        }
        BlockShape::GeminiPart => rewrite_gemini_part(object, rewrite),
        BlockShape::ResponsesItem => {
            let image = is_image_generation(object);
            for name in RESPONSES_INPUT_MEMBERS {
                if let Some(value) = object.get_mut(*name) {
                    rewrite_json_strings(value, rewrite);
                }
            }
            for name in RESPONSES_OUTPUT_MEMBERS {
                if image && *name == "result" {
                    continue;
                }
                if let Some(value) = object.get_mut(*name) {
                    rewrite_tool_result(value, rewrite);
                }
            }
        }
    }
}

fn rewrite_text(value: Option<&mut Value>, rewrite: Rewrite<'_>) {
    if let Some(Value::String(text)) = value {
        rewrite(text);
    }
}

fn rewrite_document(document: &mut Map<String, Value>, rewrite: Rewrite<'_>) {
    for name in ["title", "name", "context"] {
        rewrite_text(document.get_mut(name), rewrite);
    }
    if let Some(data) = document
        .get_mut("data")
        .filter(|data| data.is_string() || data.is_object())
    {
        rewrite_json_strings(data, rewrite);
    }
    let Some(source) = document.get_mut("source") else {
        return;
    };
    if source_is_text_document(source) {
        rewrite_text(source.get_mut("data"), rewrite);
    }
    rewrite_text(source.get_mut("text"), rewrite);
    rewrite_text_blocks(source.get_mut("content"), rewrite);
}

fn rewrite_search_result(result: &mut Map<String, Value>, rewrite: Rewrite<'_>) {
    for name in ["title", "source"] {
        rewrite_text(result.get_mut(name), rewrite);
    }
    rewrite_text_blocks(result.get_mut("content"), rewrite);
}

fn rewrite_text_blocks(content: Option<&mut Value>, rewrite: Rewrite<'_>) {
    match content {
        Some(Value::String(text)) => rewrite(text),
        Some(Value::Array(blocks)) => {
            for block in blocks {
                let text = if block.is_object() {
                    block.get_mut("text")
                } else {
                    Some(block)
                };
                rewrite_text(text, rewrite);
            }
        }
        _ => {}
    }
}

fn rewrite_tool_result(value: &mut Value, rewrite: Rewrite<'_>) {
    if rewrite_block(value, rewrite) {
        return;
    }
    match value {
        Value::String(text) => rewrite(text),
        Value::Array(items) => {
            for item in items {
                rewrite_tool_result(item, rewrite);
            }
        }
        Value::Object(object) => {
            if is_media_object(object) {
                rewrite_text(object.get_mut("text"), rewrite);
                return;
            }
            match result_object(object) {
                ResultObject::Text => rewrite_text(object.get_mut("text"), rewrite),
                ResultObject::Typed => {
                    // Strings first, like `ContextValue::Fields`.
                    for strings in [true, false] {
                        for (name, member) in object.iter_mut() {
                            if member.is_string() == strings && !is_result_plumbing(name) {
                                rewrite_tool_result(member, rewrite);
                            }
                        }
                    }
                }
                ResultObject::WrappedJson | ResultObject::Json => {
                    for member in object.values_mut() {
                        rewrite_json_strings(member, rewrite);
                    }
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn rewrite_gemini_part(part: &mut Map<String, Value>, rewrite: Rewrite<'_>) {
    rewrite_gemini_json(part, GEMINI_FUNCTION_RESPONSE, rewrite);
    rewrite_gemini_code(part, rewrite);
}

fn rewrite_gemini_json(
    part: &mut Map<String, Value>,
    (keys, name, _): GeminiToolJson,
    rewrite: Rewrite<'_>,
) {
    for key in keys {
        if let Some(json) = part.get_mut(key).and_then(|member| member.get_mut(name)) {
            rewrite_json_strings(json, rewrite);
        }
    }
}

fn rewrite_gemini_code(part: &mut Map<String, Value>, rewrite: Rewrite<'_>) {
    for (keys, name) in [
        (GEMINI_CODE_RESULT_KEYS, "output"),
        (GEMINI_CODE_KEYS, "code"),
    ] {
        for key in keys {
            rewrite_text(
                part.get_mut(key).and_then(|code| code.get_mut(name)),
                rewrite,
            );
        }
    }
}

/// Visit the values inside a context block whose adjacent text parts the
/// provider joins into one text, so a caller can look for a value that is split
/// across two parts. Returns what [`visit_context_block`] returns.
pub fn visit_context_block_parts<'a>(block: &'a Value, visit: &mut dyn FnMut(&'a [Value])) -> bool {
    let Some(object) = block.as_object() else {
        return false;
    };
    let Some(shape) = message_block_shape(object) else {
        return false;
    };
    let source_content = |document: Option<&'a Value>| {
        document
            .and_then(|document| document.get("source"))
            .and_then(|source| source.get("content"))
    };
    let content = match shape {
        BlockShape::Document => source_content(Some(block)),
        BlockShape::WrappedDocument => source_content(object.get("document")),
        BlockShape::SearchResult | BlockShape::ToolResult => object.get("content"),
        BlockShape::WrappedSearchResult => object
            .get("searchResult")
            .and_then(|result| result.get("content")),
        BlockShape::WrappedToolResult => object
            .get("toolResult")
            .and_then(|result| result.get("content")),
        BlockShape::ResponsesItem => object.get("output"),
        BlockShape::GeminiPart => None,
    };
    if let Some(parts) = content.and_then(Value::as_array) {
        visit(parts);
        // A tool result may itself hold documents and search results.
        for part in parts {
            visit_context_block_parts(part, visit);
        }
    }
    block_shape(object).is_some()
}

// ── Gemini contents ──────────────────────────────────────────────────────

/// The elements of a Gemini list. Its JSON mapping also takes a bare object for
/// a list of one (`"parts": {"text": "..."}`), which its own examples use for
/// `contents` and `parts`.
pub fn one_or_many(value: Option<&Value>) -> &[Value] {
    match value {
        Some(Value::Array(items)) => items,
        Some(value @ Value::Object(_)) => std::slice::from_ref(value),
        _ => &[],
    }
}

/// Mutable counterpart of [`one_or_many`].
pub fn one_or_many_mut(value: Option<&mut Value>) -> &mut [Value] {
    let Some(value) = value else {
        return &mut [];
    };
    match value {
        Value::Array(items) => items,
        Value::Object(_) => std::slice::from_mut(value),
        _ => &mut [],
    }
}

/// Visit every Gemini `Content` object of a request that carries prompt text:
/// each turn of `contents[]`, the `content` of an embedding request, and the
/// `content` of each `batchEmbedContents` entry. The system instruction is not
/// visited, because each plugin attributes it separately.
pub fn for_each_gemini_content<'a>(
    json: &'a Value,
    visit: &mut impl FnMut(&TextPath<'_>, &'a Value),
) {
    let root = TextPath::ROOT;
    let path = root.member("contents");
    for (index, content) in one_or_many(json.get("contents")).iter().enumerate() {
        visit(&path.index(index), content);
    }
    if let Some(content) = json.get("content").filter(|content| content.is_object()) {
        visit(&root.member("content"), content);
    }
    if let Some(entries) = json.get("requests").and_then(Value::as_array) {
        let path = root.member("requests");
        for (index, entry) in entries.iter().enumerate() {
            if let Some(content) = entry.get("content") {
                visit(&path.index(index).member("content"), content);
            }
        }
    }
}

/// Rewriting twin of [`for_each_gemini_content`].
pub fn for_each_gemini_content_mut(json: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    for content in one_or_many_mut(json.get_mut("contents")) {
        visit(content);
    }
    if let Some(content) = json
        .get_mut("content")
        .filter(|content| content.is_object())
    {
        visit(content);
    }
    if let Some(entries) = json.get_mut("requests").and_then(Value::as_array_mut) {
        for entry in entries {
            if let Some(content) = entry.get_mut("content") {
                visit(content);
            }
        }
    }
}

// ── Cohere v1 tools ──────────────────────────────────────────────────────

/// Visit the tool text of a Cohere v1 request or of one `chat_history[]` turn:
/// `tool_results[].{call.parameters, outputs}` and, on a turn,
/// `tool_calls[].parameters`.
pub fn visit_cohere_tools<'a>(
    turn: &'a Value,
    visit: &mut dyn FnMut(ContextKind, &TextPath<'_>, ContextValue<'a>),
) {
    fn container(value: Option<&Value>) -> Option<&Value> {
        value.filter(|value| value.is_object() || value.is_array())
    }
    let root = TextPath::ROOT;
    if let Some(calls) = turn.get("tool_calls").and_then(Value::as_array) {
        let path = root.member("tool_calls");
        for (index, call) in calls.iter().enumerate() {
            if let Some(parameters) = container(call.get("parameters")) {
                visit(
                    ContextKind::ToolArguments,
                    &path.index(index).member("parameters"),
                    ContextValue::Json(parameters),
                );
            }
        }
    }
    if let Some(results) = turn.get("tool_results").and_then(Value::as_array) {
        let path = root.member("tool_results");
        for (index, result) in results.iter().enumerate() {
            let path = path.index(index);
            let parameters = result.get("call").and_then(|call| call.get("parameters"));
            if let Some(parameters) = container(parameters) {
                visit(
                    ContextKind::ToolArguments,
                    &path.member("call").member("parameters"),
                    ContextValue::Json(parameters),
                );
            }
            if let Some(outputs) = container(result.get("outputs")) {
                visit(
                    ContextKind::ToolResult,
                    &path.member("outputs"),
                    ContextValue::Json(outputs),
                );
            }
        }
    }
}

/// Rewriting twin of [`visit_cohere_tools`].
pub fn rewrite_cohere_tools(turn: &mut Value, rewrite: &mut dyn FnMut(&mut String)) {
    fn rewrite_container(value: Option<&mut Value>, rewrite: Rewrite<'_>) {
        if let Some(value) = value.filter(|value| value.is_object() || value.is_array()) {
            rewrite_json_strings(value, rewrite);
        }
    }
    if let Some(calls) = turn.get_mut("tool_calls").and_then(Value::as_array_mut) {
        for call in calls {
            rewrite_container(call.get_mut("parameters"), rewrite);
        }
    }
    if let Some(results) = turn.get_mut("tool_results").and_then(Value::as_array_mut) {
        for result in results {
            let parameters = result
                .get_mut("call")
                .and_then(|call| call.get_mut("parameters"));
            rewrite_container(parameters, rewrite);
            rewrite_container(result.get_mut("outputs"), rewrite);
        }
    }
}

// ── Retrieval documents ──────────────────────────────────────────────────

/// Cohere document-map member holding the citation identifier. It is
/// bookkeeping for citation retrieval rather than prompt prose.
const DOCUMENT_ID_MEMBER: &str = "id";

/// Cohere document-map member naming the members the provider keeps out of the
/// model-visible rendering. Neither the list nor the members it names reach the
/// model.
const DOCUMENT_EXCLUDES_MEMBER: &str = "_excludes";

/// The members of one Cohere document map the provider keeps from the model.
/// The exclusion list is parsed once per document, so reading a document stays
/// linear in its size.
struct HiddenMembers<'a> {
    excluded: HashSet<&'a str>,
}

impl<'a> HiddenMembers<'a> {
    fn new(excludes: Option<&'a Value>) -> Self {
        let excluded = match excludes {
            Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
            // Tolerate the single-value spelling of the same control.
            Some(Value::String(excluded)) => HashSet::from([excluded.as_str()]),
            _ => HashSet::new(),
        };
        Self { excluded }
    }

    fn contains(&self, member: &str) -> bool {
        member == DOCUMENT_ID_MEMBER
            || member == DOCUMENT_EXCLUDES_MEMBER
            || self.excluded.contains(member)
    }
}

/// Whether a `documents[]` entry is a provider content part rather than a
/// document map: it declares a `type` and keeps its payload in a nested value.
/// `type` alone decides nothing, because a document map may have a member of
/// that name.
pub(super) fn is_typed_part(object: &Map<String, Value>) -> bool {
    object.get("type").is_some_and(Value::is_string)
        && object.iter().any(|(name, value)| {
            name != DOCUMENT_EXCLUDES_MEMBER && (value.is_object() || value.is_array())
        })
}

/// Visit the text of one entry of a top-level `documents[]` array.
///
/// Cohere serializes every eligible member of a document map into the prompt,
/// so an entry is read member by member rather than through one recognized
/// `text` member. Cohere v2 puts the map under `data`. A provider content part
/// in the array is read as that part, and a media part is skipped.
pub fn visit_rag_document<'a>(
    document: &'a Value,
    visit: &mut dyn FnMut(ContextKind, &TextPath<'_>, ContextValue<'a>),
) {
    let root = TextPath::ROOT;
    let kind = ContextKind::Document;
    let Some(object) = document.as_object() else {
        visit_text(Some(document), kind, &root, visit);
        return;
    };
    if is_typed_part(object) && (visit_block(document, &root, visit) || is_media_object(object)) {
        return;
    }
    let hidden = HiddenMembers::new(object.get(DOCUMENT_EXCLUDES_MEMBER));
    for (name, value) in object {
        if hidden.contains(name) {
            continue;
        }
        let path = root.member(name);
        match value {
            Value::String(text) => visit(kind, &path, ContextValue::Text(text)),
            Value::Array(_) | Value::Object(_) => visit(kind, &path, ContextValue::Json(value)),
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

/// Rewriting twin of [`visit_rag_document`].
pub fn rewrite_rag_document(document: &mut Value, rewrite: &mut dyn FnMut(&mut String)) {
    let Some(object) = document.as_object() else {
        rewrite_text(Some(document), rewrite);
        return;
    };
    let media = is_media_object(object);
    if is_typed_part(object) && (rewrite_block(document, rewrite) || media) {
        return;
    }
    let Some(object) = document.as_object_mut() else {
        return;
    };
    // Cloned because the map is borrowed mutably below, and only for a document
    // that carries the control.
    let excludes = object.get(DOCUMENT_EXCLUDES_MEMBER).cloned();
    let hidden = HiddenMembers::new(excludes.as_ref());
    for (name, value) in object.iter_mut() {
        if !hidden.contains(name) {
            rewrite_json_strings(value, rewrite);
        }
    }
}

// ── Text beside the prompt ───────────────────────────────────────────────

/// What a text beside the prompt is to the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptSideText {
    /// Text around the insertion point of a completion.
    Insertion,
    /// A template that replaces the model's own, and with it the instructions
    /// that the model's own one holds.
    Template,
}

/// A request member that holds text beside the prompt.
struct PromptSideMember {
    name: &'static str,
    kind: PromptSideText,
    /// The name is an ordinary word in unrelated JSON. It counts only as a text
    /// in a request that also names a `prompt` or a `model`. Every API that
    /// reads the member requires one of the two.
    ordinary_word: bool,
}

const PROMPT_SIDE_MEMBERS: &[PromptSideMember] = &[
    // OpenAI legacy completions, Ollama `/api/generate`, Mistral
    // fill-in-the-middle.
    PromptSideMember {
        name: "suffix",
        kind: PromptSideText::Insertion,
        ordinary_word: true,
    },
    // llama.cpp `/infill`, where the prompt is optional.
    PromptSideMember {
        name: "input_prefix",
        kind: PromptSideText::Insertion,
        ordinary_word: false,
    },
    PromptSideMember {
        name: "input_suffix",
        kind: PromptSideText::Insertion,
        ordinary_word: false,
    },
    // `[{"filename", "text"}]`; the model reads both.
    PromptSideMember {
        name: "input_extra",
        kind: PromptSideText::Insertion,
        ordinary_word: false,
    },
    // Ollama `/api/generate`.
    PromptSideMember {
        name: "template",
        kind: PromptSideText::Template,
        ordinary_word: true,
    },
    // vLLM chat completions.
    PromptSideMember {
        name: "chat_template",
        kind: PromptSideText::Template,
        ordinary_word: false,
    },
];

impl PromptSideMember {
    /// The member's value, when it counts in `request`.
    fn value<'a>(&self, request: &'a Value) -> Option<&'a Value> {
        let value = request.get(self.name).filter(|value| !value.is_null())?;
        let counts = !self.ordinary_word
            || (value.as_str().is_some_and(|text| !text.trim().is_empty())
                && (request.get("prompt").is_some() || request.get("model").is_some()));
        counts.then_some(value)
    }
}

/// Whether a request carries text beside its prompt. Some of these requests
/// have no `prompt` member at all.
pub fn has_prompt_side_text(request: &Value) -> bool {
    PROMPT_SIDE_MEMBERS
        .iter()
        .any(|member| member.value(request).is_some())
}

/// Visit every string that a request carries beside its prompt.
pub fn visit_prompt_side_texts<'a>(
    request: &'a Value,
    visit: &mut dyn FnMut(PromptSideText, &TextPath<'_>, &'a str),
) {
    let root = TextPath::ROOT;
    for member in PROMPT_SIDE_MEMBERS {
        if let Some(value) = member.value(request) {
            visit_strings_with_path(value, &root.member(member.name), &mut |path, text| {
                visit(member.kind, path, text);
            });
        }
    }
}

fn visit_strings_with_path<'a>(
    value: &'a Value,
    path: &TextPath<'_>,
    visit: &mut dyn FnMut(&TextPath<'_>, &'a str),
) {
    match value {
        Value::String(text) => visit(path, text),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                visit_strings_with_path(item, &path.index(index), visit);
            }
        }
        Value::Object(object) => {
            for (name, member) in object {
                visit_strings_with_path(member, &path.member(name), visit);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Rewriting twin of [`visit_prompt_side_texts`].
pub fn rewrite_prompt_side_texts(
    request: &mut Value,
    rewrite: &mut dyn FnMut(PromptSideText, &mut String),
) {
    for member in PROMPT_SIDE_MEMBERS {
        if member.value(request).is_none() {
            continue;
        }
        if let Some(value) = request.get_mut(member.name) {
            rewrite_json_strings(value, &mut |text| rewrite(member.kind, text));
        }
    }
}

// ── JSON values ──────────────────────────────────────────────────────────

/// Visit every string value of a JSON value. Member names are not visited: a
/// caller that rewrites cannot rename them.
pub fn visit_json_strings<'a>(value: &'a Value, visit: &mut dyn FnMut(&'a str)) {
    match value {
        Value::String(text) => visit(text),
        Value::Array(items) => {
            for item in items {
                visit_json_strings(item, visit);
            }
        }
        Value::Object(object) => {
            for member in object.values() {
                visit_json_strings(member, visit);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Rewriting twin of [`visit_json_strings`].
pub fn rewrite_json_strings(value: &mut Value, rewrite: &mut dyn FnMut(&mut String)) {
    match value {
        Value::String(text) => rewrite(text),
        Value::Array(items) => {
            for item in items {
                rewrite_json_strings(item, rewrite);
            }
        }
        Value::Object(object) => {
            for member in object.values_mut() {
                rewrite_json_strings(member, rewrite);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn push_line(text: &str, lines: &mut String) {
    if !lines.is_empty() {
        lines.push('\n');
    }
    lines.push_str(text);
}

fn push_json_lines(value: &Value, lines: &mut String) {
    match value {
        Value::String(text) => push_line(text, lines),
        Value::Array(items) => {
            for item in items {
                push_json_lines(item, lines);
            }
        }
        Value::Object(object) => {
            for (name, member) in object {
                push_line(name, lines);
                push_json_lines(member, lines);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}
