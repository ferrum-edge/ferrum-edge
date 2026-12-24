//! The structured parts of an AI request that the model reads.
//!
//! Not every text of a request is a prompt, a message or a document. A backend
//! also shows the model the tools it may call and the JSON schema of the answer,
//! and it hands the client's template arguments to the chat template that renders
//! the prompt. This module describes where a request keeps them, once for all
//! plugins:
//!
//! * [`tool_lists`] and [`nested_tools`]: where a request lists its tools, and
//!   how one entry of a list wraps a definition.
//! * [`visit_tool_definitions`]: the names, descriptions and schemas of all these
//!   definitions, for a reader that judges what they say.
//! * [`visit_tool_texts`] and [`rewrite_tool_texts`]: their single strings, for a
//!   reader that looks for a value and may have to replace it.
//! * [`structured_members`]: the answer schemas and the template arguments of
//!   one request.
//! * [`StructuredMember::lines`], [`visit_structured_texts`] and
//!   [`rewrite_structured_texts`]: the same for their values.
//! * [`request_conflict`]: whether the template arguments replace what the
//!   plugins read elsewhere in the request.
//!
//! All walks are linear in the parsed body. Nesting is bounded by the JSON
//! parser that produced the [`Value`].

use serde_json::{Map, Value};

use super::ai_message_shapes::{TextPath, for_each_request_document, one_or_many, one_or_many_mut};
use super::json_member_case::request_case_conflict;
use crate::util::json_dup_keys::str_ambiguity;

// ── Schemas ──────────────────────────────────────────────────────────────

/// What a value inside a JSON schema is, and so what the names and strings
/// below it are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Position {
    /// A schema, or an object that wraps one, such as a tool definition.
    Schema,
    /// A map from names of the client's choice to schemas, such as
    /// `properties` or Cohere's `parameter_definitions`.
    Members,
    /// Text that explains: a description, or a sample value.
    Prose,
    /// Values that the schema accepts.
    Accepted,
}

impl Position {
    /// The position of the member `name` with the value `value`.
    pub(super) fn member(self, name: &str, value: &Value) -> Self {
        match self {
            Self::Members => Self::Schema,
            Self::Prose | Self::Accepted => self,
            Self::Schema => match name {
                "description" | "server_description" | "title" | "$comment"
                    if value.is_string() =>
                {
                    Self::Prose
                }
                "default" | "example" | "examples" | "input_examples" => Self::Prose,
                "enum" | "const" => Self::Accepted,
                "properties"
                | "patternProperties"
                | "$defs"
                | "definitions"
                | "dependentSchemas"
                | "parameter_definitions"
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

/// Whether a request names a model or a prompt. A member whose name is an
/// ordinary word counts only beside one of them.
fn is_marked_request(request: &Value) -> bool {
    ["model", "messages", "prompt", "input"]
        .iter()
        .any(|marker| request.get(marker).is_some())
}

// ── Tool definitions ─────────────────────────────────────────────────────

/// A request member that lists tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolList {
    /// `tools`, in every API but the two below.
    Tools,
    /// `toolConfig.tools` of Bedrock Converse.
    ToolConfig,
    /// `functions` of older Chat Completions requests, whose entries are
    /// definitions without a wrapper.
    Functions,
}

impl ToolList {
    const ALL: [Self; 3] = [Self::Tools, Self::ToolConfig, Self::Functions];

    fn path(self) -> &'static [&'static str] {
        match self {
            Self::Tools => &["tools"],
            Self::ToolConfig => &["toolConfig", "tools"],
            Self::Functions => &["functions"],
        }
    }

    /// `functions` is an ordinary word in unrelated JSON.
    fn counts(self, request: &Value) -> bool {
        self != Self::Functions || is_marked_request(request)
    }

    fn shape(self) -> ToolShape {
        match self {
            Self::Tools => ToolShape::Function,
            Self::ToolConfig => ToolShape::BedrockSpec,
            Self::Functions => ToolShape::LegacyFunction,
        }
    }
}

/// The tool lists that one request has, whatever value they hold.
pub fn tool_lists(request: &Value) -> impl Iterator<Item = (ToolList, &Value)> {
    ToolList::ALL.into_iter().filter_map(move |list| {
        list.path()
            .iter()
            .try_fold(request, |value, name| value.get(name))
            .map(|value| (list, value))
    })
}

/// A Responses API input item that replays tools which were added to the
/// conversation after its first request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayedTools {
    /// `mcp_list_tools`: what an MCP server offers. The provider calls these
    /// tools itself, and it does not ask the server for its list again.
    McpListing,
    /// `tool_search_output`: what a search found, by the provider or by the
    /// client. The entries are those of a request's own list.
    SearchResult,
}

impl ReplayedTools {
    fn of(item: &Value) -> Option<Self> {
        match item.get("type")?.as_str()? {
            "mcp_list_tools" => Some(Self::McpListing),
            "tool_search_output" => Some(Self::SearchResult),
            _ => None,
        }
    }
}

/// The tool lists in the `input` items of one request, with the index of the
/// item.
pub fn replayed_tool_lists(
    request: &Value,
) -> impl Iterator<Item = (usize, ReplayedTools, &Value)> {
    let items = request.get("input").and_then(Value::as_array);
    items
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(index, item)| Some((index, ReplayedTools::of(item)?, item.get("tools")?)))
}

/// A member under which an entry of a tool list keeps a definition, or several.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestedTool {
    /// `function`: Chat Completions, Mistral, Cohere v2, Ollama.
    Function,
    /// `toolSpec`: Bedrock Converse.
    ToolSpec,
    /// `functionDeclarations`: Gemini, in both ProtoJSON spellings.
    Declarations,
    /// `custom`: a tool of Chat Completions that takes free text.
    Custom,
    /// `tools`: the entries of a Responses API namespace.
    Namespace,
}

const NESTED_TOOLS: &[(&str, NestedTool)] = &[
    ("function", NestedTool::Function),
    ("toolSpec", NestedTool::ToolSpec),
    ("functionDeclarations", NestedTool::Declarations),
    ("function_declarations", NestedTool::Declarations),
    ("custom", NestedTool::Custom),
    ("tools", NestedTool::Namespace),
];

/// The [`NestedTool`] members that an entry of a tool list has, whatever value
/// they hold. An entry with several of them is read by a backend in one way, and
/// the request does not say in which.
pub fn nested_tools(entry: &Value) -> impl Iterator<Item = (NestedTool, &Value)> {
    NESTED_TOOLS
        .iter()
        .filter_map(move |(name, nested)| entry.get(name).map(|value| (*nested, value)))
}

fn nested_tool(name: &str, value: &Value) -> Option<NestedTool> {
    if !value.is_object() && !value.is_array() {
        return None;
    }
    NESTED_TOOLS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, nested)| *nested)
}

/// A tool of the provider that an entry of Gemini's `tools` turns on with a
/// member of its own (`{"googleSearch": {}}`) in place of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BuiltInTool {
    /// The member as the API documentation writes it.
    pub name: &'static str,
    /// The other spelling that ProtoJSON reads.
    pub snake_case: &'static str,
}

/// The members of the `Tool` message in the Gemini API and in Vertex AI, besides
/// `functionDeclarations`.
const BUILT_IN_TOOLS: &[BuiltInTool] = &[
    BuiltInTool::new("googleSearch", "google_search"),
    BuiltInTool::new("googleSearchRetrieval", "google_search_retrieval"),
    BuiltInTool::new("googleMaps", "google_maps"),
    BuiltInTool::new("codeExecution", "code_execution"),
    BuiltInTool::new("urlContext", "url_context"),
    BuiltInTool::new("fileSearch", "file_search"),
    BuiltInTool::new("computerUse", "computer_use"),
    BuiltInTool::new("mcpServers", "mcp_servers"),
    BuiltInTool::new("retrieval", "retrieval"),
    BuiltInTool::new("enterpriseWebSearch", "enterprise_web_search"),
    BuiltInTool::new("parallelAiSearch", "parallel_ai_search"),
    BuiltInTool::new("exaAiSearch", "exa_ai_search"),
];

impl BuiltInTool {
    const fn new(name: &'static str, snake_case: &'static str) -> Self {
        Self { name, snake_case }
    }
}

/// The [`BuiltInTool`] members that an entry of a tool list has, in either
/// spelling. A member that is `null` is not there.
pub fn built_in_tools(entry: &Value) -> impl Iterator<Item = BuiltInTool> {
    BUILT_IN_TOOLS.iter().copied().filter(move |tool| {
        [tool.name, tool.snake_case]
            .iter()
            .any(|member| entry.get(member).is_some_and(|value| !value.is_null()))
    })
}

/// The member of a Bedrock Converse entry that names a tool of the provider:
/// `{"systemTool": {"name": …}}`.
pub const SYSTEM_TOOL: &str = "systemTool";

/// Whether an entry is a Bedrock Converse `cachePoint`, which marks a position in
/// the prompt and defines no tool. The API takes one member for each entry, so an
/// entry with another member is not a cache point alone.
pub fn is_cache_point(entry: &Value) -> bool {
    let mut members = entry
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, value)| !value.is_null());
    members.next().is_some_and(|(name, _)| name == "cachePoint") && members.next().is_none()
}

/// The provider shape of a visited definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolShape {
    /// An entry of `tools`, with or without a `function` wrapper: OpenAI,
    /// Anthropic, Mistral, Cohere, Ollama, MCP.
    Function,
    /// An entry of Gemini's `functionDeclarations`.
    GeminiDeclaration,
    /// A Bedrock Converse `toolSpec`.
    BedrockSpec,
    /// An entry of `functions`.
    LegacyFunction,
}

impl ToolShape {
    /// The shape of what an entry of this shape keeps under `nested`.
    fn below(self, nested: NestedTool) -> Self {
        match nested {
            NestedTool::ToolSpec => Self::BedrockSpec,
            NestedTool::Declarations => Self::GeminiDeclaration,
            NestedTool::Function | NestedTool::Custom | NestedTool::Namespace => self,
        }
    }
}

/// What an object in a tool list is, and so which of its members the model reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolEntry {
    /// The object inside a wrapper. It holds nothing but the definition.
    Wrapped,
    /// An entry that is a definition itself.
    Bare,
    /// A tool that the provider or an MCP server runs. Its settings are not for
    /// the model, and they can hold credentials.
    Hosted,
}

impl ToolEntry {
    fn of(object: &Map<String, Value>) -> Self {
        let names_a_function = object.get("name").is_some_and(Value::is_string)
            && matches!(
                object.get("type").and_then(Value::as_str),
                None | Some("function" | "custom")
            );
        if names_a_function {
            Self::Bare
        } else {
            Self::Hosted
        }
    }

    fn below(nested: NestedTool, value: &Value) -> Option<Self> {
        match nested {
            NestedTool::Namespace => value.as_object().map(Self::of),
            NestedTool::Function
            | NestedTool::ToolSpec
            | NestedTool::Declarations
            | NestedTool::Custom => Some(Self::Wrapped),
        }
    }

    /// What the member `name` of this entry says, or `None` when the model does
    /// not read it.
    fn part(self, name: &str, value: &Value) -> Option<ToolPart> {
        match name {
            "name" => Some(ToolPart::Name),
            "description" | "server_description" => Some(ToolPart::Description),
            "parameters" => Some(ToolPart::Parameters),
            "input_schema" | "inputSchema" | "parameter_definitions" | "input_examples" => {
                Some(ToolPart::Other)
            }
            // Switches of the API.
            "strict" | "defer_loading" if value.is_boolean() => None,
            "type" | "cache_control" if self == Self::Bare => None,
            // Some backends put the whole definition into the prompt.
            _ => (self != Self::Hosted).then_some(ToolPart::Other),
        }
    }
}

/// What a member of a tool definition says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolPart {
    Name,
    Description,
    /// The `parameters` schema.
    Parameters,
    /// A schema under any other name, examples, and every member beside them.
    Other,
}

/// One member of a tool definition.
#[derive(Debug, Clone, Copy)]
pub struct ToolMember<'a> {
    pub shape: ToolShape,
    pub part: ToolPart,
    name: &'a str,
    pub value: &'a Value,
}

impl<'a> ToolMember<'a> {
    /// The text of the member, with one string or name per line and no escape
    /// sequences.
    pub fn lines(&self) -> String {
        let mut lines = String::new();
        if self.part == ToolPart::Other {
            push_line(self.name, &mut lines);
        }
        push_lines(self.value, &mut lines);
        lines
    }

    /// Visit the strings and names that [`Self::lines`] has.
    fn visit_texts(self, visit: &mut dyn FnMut(&'a str)) {
        if self.part == ToolPart::Other {
            visit(self.name);
        }
        visit_texts(self.value, visit);
    }
}

type VisitTool<'v, 'a> = &'v mut dyn FnMut(&TextPath<'_>, ToolMember<'a>);

/// Visit every member of every tool definition of one request that the model
/// reads: its own [`tool_lists`], and the [`replayed_tool_lists`]. An entry is
/// read in every shape it has.
pub fn visit_tool_definitions<'a>(
    request: &'a Value,
    visit: &mut dyn FnMut(&TextPath<'_>, ToolMember<'a>),
) {
    let root = TextPath::ROOT;
    let config = root.member("toolConfig");
    for (list, value) in tool_lists(request) {
        if !list.counts(request) {
            continue;
        }
        let path = match list {
            ToolList::Tools => root.member("tools"),
            ToolList::ToolConfig => config.member("tools"),
            ToolList::Functions => root.member("functions"),
        };
        visit_tool_list(value, list.shape(), &path, visit);
    }
    let input = root.member("input");
    for (index, _, tools) in replayed_tool_lists(request) {
        let item = input.index(index);
        visit_tool_list(tools, ToolShape::Function, &item.member("tools"), visit);
    }
}

fn visit_tool_list<'a>(
    list: &'a Value,
    shape: ToolShape,
    path: &TextPath<'_>,
    visit: VisitTool<'_, 'a>,
) {
    for (index, entry) in one_or_many(Some(list)).iter().enumerate() {
        if let Some(object) = entry.as_object() {
            visit_tool_entry(
                object,
                list_entry(shape, object),
                shape,
                &path.index(index),
                visit,
            );
        }
    }
}

/// What an entry of a request's own tool list is. `functions` has definitions
/// only.
fn list_entry(shape: ToolShape, object: &Map<String, Value>) -> ToolEntry {
    if shape == ToolShape::LegacyFunction {
        ToolEntry::Wrapped
    } else {
        ToolEntry::of(object)
    }
}

fn visit_tool_entry<'a>(
    object: &'a Map<String, Value>,
    entry: ToolEntry,
    shape: ToolShape,
    path: &TextPath<'_>,
    visit: VisitTool<'_, 'a>,
) {
    for (name, value) in object {
        let path = path.member(name);
        if let Some(nested) = nested_tool(name, value) {
            let shape = shape.below(nested);
            for (index, item) in one_or_many(Some(value)).iter().enumerate() {
                let (Some(object), Some(entry)) =
                    (item.as_object(), ToolEntry::below(nested, item))
                else {
                    continue;
                };
                if value.is_array() {
                    visit_tool_entry(object, entry, shape, &path.index(index), visit);
                } else {
                    visit_tool_entry(object, entry, shape, &path, visit);
                }
            }
        } else if let Some(part) = entry.part(name, value) {
            let member = ToolMember {
                shape,
                part,
                name,
                value,
            };
            visit(&path, member);
        }
    }
}

/// Visit every string and every member name of the tool definitions of one
/// request (see [`visit_tool_definitions`]).
pub fn visit_tool_texts<'a>(request: &'a Value, visit: &mut dyn FnMut(&'a str)) {
    visit_tool_definitions(request, &mut |_, member| member.visit_texts(visit));
}

/// Rewrite the texts of the tool definitions whose change keeps the tools the
/// same: descriptions, titles, default values and examples. A name, or a value
/// that a schema accepts, is not rewritten. The caller has to look for what is
/// left.
pub fn rewrite_tool_texts(request: &mut Value, rewrite: &mut dyn FnMut(&mut String)) {
    for list in ToolList::ALL {
        if !list.counts(request) {
            continue;
        }
        let tools = list
            .path()
            .iter()
            .try_fold(&mut *request, |value, name| value.get_mut(name));
        rewrite_tool_list(tools, list.shape(), rewrite);
    }
    let items = request.get_mut("input").and_then(Value::as_array_mut);
    for item in items.into_iter().flatten() {
        if ReplayedTools::of(item).is_some() {
            rewrite_tool_list(item.get_mut("tools"), ToolShape::Function, rewrite);
        }
    }
}

fn rewrite_tool_list(
    list: Option<&mut Value>,
    shape: ToolShape,
    rewrite: &mut dyn FnMut(&mut String),
) {
    for entry in one_or_many_mut(list) {
        if let Some(object) = entry.as_object_mut() {
            let entry = list_entry(shape, object);
            rewrite_tool_entry(object, entry, rewrite);
        }
    }
}

fn rewrite_tool_entry(
    object: &mut Map<String, Value>,
    entry: ToolEntry,
    rewrite: &mut dyn FnMut(&mut String),
) {
    for (name, value) in object.iter_mut() {
        if let Some(nested) = nested_tool(name, value) {
            for item in one_or_many_mut(Some(value)) {
                let entry = ToolEntry::below(nested, item);
                if let (Some(object), Some(entry)) = (item.as_object_mut(), entry) {
                    rewrite_tool_entry(object, entry, rewrite);
                }
            }
        } else if entry.part(name, value).is_some() {
            let position = Position::Schema.member(name, value);
            rewrite_prose(value, position, rewrite);
        }
    }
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
        (counts && (!self.ordinary_word || is_marked_request(request))).then_some(value)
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
