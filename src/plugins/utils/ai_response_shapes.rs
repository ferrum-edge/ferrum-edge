//! Wire shapes of AI provider responses, shared by the plugins that read them.
//!
//! Two kinds of knowledge live here so that `ai_response_guard`,
//! `ai_semantic_firewall`, and `ai_tool_governor` cannot disagree about them:
//!
//! - **Framing.** A provider answers with one JSON document, with server-sent
//!   events ([`super::sse`]), with a sequence of JSON documents (Ollama
//!   `application/x-ndjson`, Cohere v1 `application/stream+json`), or with one
//!   JSON array of stream frames (Gemini `streamGenerateContent` without
//!   `alt=sse`). [`parse_json_records`] and [`stream_frame_array`] recognise the
//!   last two.
//! - **Fields.** [`visit_message_fields`] names every model-authored field of an
//!   assistant message, and [`visit_message_fields_mut`] visits the same fields
//!   for rewriting, so detection and redaction cannot drift apart.
//!   [`visit_output_item_fields`] and its twin do the same for one item of the
//!   Responses API `output[]`.
//!   [`RecordTextAssembler`] concatenates the fields a record stream delivers in
//!   fragments.
//!
//! Every function works on a body the caller already bounded; nothing here
//! retains more than the text of the body it was given.

use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;

use super::ai_message_shapes::{TextPath, one_or_many};
use super::ai_request_schemas::Position;
use super::sse::is_gemini_stream_frame;
use crate::plugins::waf::html_entity_decode;

/// Media types whose body is a sequence of JSON documents: newline-delimited
/// JSON under its various labels (Ollama sends `application/x-ndjson`), and
/// `application/stream+json`, which Cohere v1 `/v1/chat` streams under.
pub fn is_json_records_media_type(content_type: &str) -> bool {
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    [
        "application/x-ndjson",
        "application/ndjson",
        "application/jsonl",
        "application/x-jsonl",
        "application/x-jsonlines",
        "application/jsonlines",
        "application/stream+json",
    ]
    .iter()
    .any(|candidate| media_type.eq_ignore_ascii_case(candidate))
}

/// `body` without a leading UTF-8 byte-order mark, which `serde_json` refuses.
pub fn strip_json_bom(body: &[u8]) -> &[u8] {
    body.strip_prefix(b"\xEF\xBB\xBF".as_slice())
        .unwrap_or(body)
}

/// Whether the first non-whitespace byte of `body` (after an optional
/// byte-order mark) opens a JSON object or array.
pub fn looks_like_json(body: &[u8]) -> bool {
    matches!(
        strip_json_bom(body)
            .iter()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace()),
        Some(b'{') | Some(b'[')
    )
}

/// A body read as a sequence of JSON documents.
#[derive(Debug, Default)]
pub struct JsonRecords {
    /// The documents that parsed, in order.
    pub records: Vec<Value>,
    /// Every byte of the body belongs to a parsed document or to the whitespace
    /// between two. `false` means part of the stream was never read, so
    /// `records` proves nothing about the whole body.
    pub complete: bool,
    /// A record has duplicate object members (or exceeds the duplicate-member
    /// screen's budgets), so the parsed value is not what every client reads.
    pub ambiguous: bool,
}

/// Read `body` as a sequence of JSON documents separated by optional
/// whitespace, the form newline-delimited JSON takes.
///
/// Callers use this after `body` failed to parse as ONE document. `labelled`
/// says whether the response declared a record-stream media type
/// ([`is_json_records_media_type`]).
///
/// Returns `None` when nothing identifies the body as a record stream: it is
/// not labelled as one and holds no complete, non-empty JSON object. A labelled
/// body, or one that holds such a record, is always returned, with
/// [`JsonRecords::complete`] `false` when it could not be read to the end.
pub fn parse_json_records(body: &[u8], labelled: bool) -> Option<JsonRecords> {
    let body = strip_json_bom(body);
    let mut parsed = JsonRecords::default();
    let mut stream = serde_json::Deserializer::from_slice(body).into_iter::<Value>();
    let mut start = 0usize;
    parsed.complete = loop {
        match stream.next() {
            None => break true,
            Some(Err(_)) => break false,
            Some(Ok(record)) => {
                let end = stream.byte_offset();
                parsed.ambiguous |= body.get(start..end).is_none_or(|bytes| {
                    crate::util::json_dup_keys::slice_ambiguity(bytes).is_some()
                });
                start = end;
                parsed.records.push(record);
            }
        }
    };
    let identified = labelled
        || parsed.records.iter().any(holds_members)
        || (!parsed.complete && holds_json_object_line(body));
    identified.then_some(parsed)
}

/// Whether a record is a non-empty JSON object, or an array holding one. An
/// array of scalars does not count: plain text may open with one (`[1] See …`).
/// The parser's own nesting limit bounds the recursion.
fn holds_members(record: &Value) -> bool {
    match record {
        Value::Object(members) => !members.is_empty(),
        Value::Array(items) => items.iter().any(holds_members),
        _ => false,
    }
}

/// Whether any line of `body` is by itself a complete, non-empty JSON object. A
/// client that reads line by line and skips what it cannot parse still reads
/// such a line, so a body holding one is not simply malformed.
fn holds_json_object_line(body: &[u8]) -> bool {
    body.split(|byte| matches!(byte, b'\n' | b'\r'))
        .map(<[u8]>::trim_ascii)
        .filter(|line| line.len() > 2 && line.starts_with(b"{") && line.ends_with(b"}"))
        .any(|line| serde_json::from_slice::<serde::de::IgnoredAny>(line).is_ok())
}

/// Whether `body` is a stream of JSON records whatever its request asked for:
/// it is labelled as one, opens a second document after the first, or is an
/// array of provider stream frames.
///
/// Reads at most the first document of an unlabelled object body.
pub fn is_json_record_stream(content_type: &str, body: &[u8]) -> bool {
    if is_json_records_media_type(content_type) {
        return true;
    }
    if !looks_like_json(body) {
        return false;
    }
    let body = strip_json_bom(body);
    let mut stream =
        serde_json::Deserializer::from_slice(body).into_iter::<serde::de::IgnoredAny>();
    if !matches!(stream.next(), Some(Ok(_))) {
        return false;
    }
    if looks_like_json(body.get(stream.byte_offset()..).unwrap_or_default()) {
        return true;
    }
    body.trim_ascii_start().starts_with(b"[")
        && serde_json::from_slice::<Value>(body)
            .is_ok_and(|json| stream_frame_array(&json).is_some())
}

/// The frames of a response document that is one JSON ARRAY of provider stream
/// frames rather than one completion: Gemini `streamGenerateContent` without
/// `alt=sse`, whose elements are `GenerateContentResponse` objects.
///
/// One such element is enough, so an array that mixes frames with an error
/// object is still read frame by frame. A Hugging Face TGI array of
/// `{"generated_text": …}` objects is a buffered completion and is not claimed
/// here.
pub fn stream_frame_array(json: &Value) -> Option<&[Value]> {
    let frames = json.as_array()?;
    frames
        .iter()
        .any(is_gemini_stream_frame)
        .then_some(frames.as_slice())
}

/// Event names of a Cohere v1 `/v1/chat` stream, which it carries in
/// `event_type` over either framing.
const COHERE_V1_STREAM_EVENTS: &[&str] = &[
    "stream-start",
    "search-queries-generation",
    "search-results",
    "text-generation",
    "citation-generation",
    "tool-calls-chunk",
    "tool-calls-generation",
    "debug",
    "stream-end",
];

/// The `event_type` of a Cohere v1 `/v1/chat` stream event.
pub fn cohere_v1_event_type(record: &Value) -> Option<&str> {
    record
        .get("event_type")
        .and_then(Value::as_str)
        .filter(|event_type| COHERE_V1_STREAM_EVENTS.contains(event_type))
}

/// The buffered-form response a stream event repeats under `response`: Cohere v1
/// `stream-end`, and the OpenAI Responses API lifecycle events
/// (`response.created` … `response.completed`).
pub fn embedded_response_document(frame: &Value) -> Option<&Value> {
    if cohere_v1_event_type(frame).is_none() && !is_responses_event(frame) {
        return None;
    }
    frame
        .get("response")
        .filter(|response| response.is_object())
}

/// Rewriting twin of [`embedded_response_document`].
pub fn embedded_response_document_mut(frame: &mut Value) -> Option<&mut Value> {
    embedded_response_document(frame)?;
    frame.get_mut("response")
}

/// Whether a frame names itself an event of an OpenAI Responses API stream.
pub fn is_responses_event(frame: &Value) -> bool {
    frame
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|event_type| event_type.starts_with("response."))
}

/// What one member of an OpenAI Responses API stream event holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponsesEventField {
    /// A whole string: text, a refusal, a transcript, or a function name.
    Text,
    /// What a tool call is run with.
    Arguments,
    /// One content or summary part.
    Part,
    /// One output item, the element type of the buffered `output[]`.
    Item,
    /// One annotation of a content part (see [`visit_annotation_texts`]).
    Annotation,
}

/// What one member of an OpenAI Responses API output item holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputItemField {
    /// The name of a tool.
    ToolName,
    /// What a tool call is run with: a string, or a JSON document.
    ToolInput,
    /// What a tool the provider ran returned: a string, or a JSON document (see
    /// [`visit_tool_result_strings`]).
    ToolResult,
    /// The definitions of the tools that a server or a search offers (see
    /// [`visit_tool_descriptions`]).
    ToolDefinitions,
    /// Content or summary parts: an array of them, or one text.
    Parts,
}

/// The members of a Responses API output item that carry text.
///
/// Tool input: the serialized `arguments` of a function or MCP call, the
/// free-text `input` of a custom tool call, the `code` of a code interpreter
/// call, the `action` of a shell, computer, or web search call (`actions` when
/// it is a batch), the `operation` of a patch call, and the `queries` of a file
/// search. Tool results: the `output` and `error` of an MCP call, the `outputs`
/// of a code interpreter call, the `results` of a file search, the
/// `revised_prompt` of an image generation, and the `pending_safety_checks` that
/// a computer call asks the user to confirm.
const OUTPUT_ITEM_FIELDS: &[(&str, OutputItemField)] = &[
    ("name", OutputItemField::ToolName),
    ("arguments", OutputItemField::ToolInput),
    ("input", OutputItemField::ToolInput),
    ("code", OutputItemField::ToolInput),
    ("action", OutputItemField::ToolInput),
    ("actions", OutputItemField::ToolInput),
    ("operation", OutputItemField::ToolInput),
    ("queries", OutputItemField::ToolInput),
    ("output", OutputItemField::ToolResult),
    ("outputs", OutputItemField::ToolResult),
    ("results", OutputItemField::ToolResult),
    ("result", OutputItemField::ToolResult),
    ("error", OutputItemField::ToolResult),
    ("revised_prompt", OutputItemField::ToolResult),
    ("pending_safety_checks", OutputItemField::ToolResult),
    ("tools", OutputItemField::ToolDefinitions),
    ("content", OutputItemField::Parts),
    ("summary", OutputItemField::Parts),
];

/// Whether an output item holds the encoded bytes of an image in `result`.
fn is_image_generation(item: &Value) -> bool {
    item.get("type").and_then(Value::as_str) == Some("image_generation_call")
}

/// Visit every text-bearing member of one Responses API output item, with its
/// name.
pub fn visit_output_item_fields<'a>(
    item: &'a Value,
    visit: &mut impl FnMut(OutputItemField, &'static str, &'a Value),
) {
    let image = is_image_generation(item);
    for &(name, field) in OUTPUT_ITEM_FIELDS {
        if image && name == "result" {
            continue;
        }
        if let Some(value) = item.get(name) {
            visit(field, name, value);
        }
    }
}

/// Rewriting twin of [`visit_output_item_fields`].
pub fn visit_output_item_fields_mut(
    item: &mut Value,
    visit: &mut impl FnMut(OutputItemField, &'static str, &mut Value),
) {
    let image = is_image_generation(item);
    for &(name, field) in OUTPUT_ITEM_FIELDS {
        if image && name == "result" {
            continue;
        }
        if let Some(value) = item.get_mut(name) {
            visit(field, name, value);
        }
    }
}

/// Whether an object in a tool result is an image, audio, or file part, whose
/// payload is encoded bytes or a reference. Such a part may still have a `text`.
fn is_encoded_media(object: &Map<String, Value>) -> bool {
    matches!(
        object.get("type").and_then(Value::as_str),
        Some(
            "image"
                | "input_image"
                | "output_image"
                | "computer_screenshot"
                | "audio"
                | "input_audio"
                | "output_audio"
                | "input_file"
        )
    )
}

/// Whether a member of a tool result is read as text: identifiers,
/// discriminators, ciphertext, and the payload of a `media` part are not.
fn is_result_text_member(name: &str, media: bool) -> bool {
    if media {
        return name == "text";
    }
    !matches!(name, "type" | "id" | "call_id" | "file_id") && !name.starts_with("encrypted_")
}

/// Visit every string of a tool result a client shows or hands on. Member names
/// and numbers are left out, because a caller that rewrites cannot change them.
pub fn visit_tool_result_strings<'a>(value: &'a Value, visit: &mut impl FnMut(&'a str)) {
    match value {
        Value::String(text) => visit(text),
        Value::Array(items) => {
            for item in items {
                visit_tool_result_strings(item, visit);
            }
        }
        Value::Object(members) => {
            let media = is_encoded_media(members);
            for (name, member) in members {
                if is_result_text_member(name, media) {
                    visit_tool_result_strings(member, visit);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Rewriting twin of [`visit_tool_result_strings`]: every value it hands over is
/// a string.
pub fn visit_tool_result_strings_mut(value: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    match value {
        Value::String(_) => visit(value),
        Value::Array(items) => {
            for item in items {
                visit_tool_result_strings_mut(item, visit);
            }
        }
        Value::Object(members) => {
            let media = is_encoded_media(members);
            for (name, member) in members.iter_mut() {
                if is_result_text_member(name, media) {
                    visit_tool_result_strings_mut(member, visit);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Visit the texts that describe the tools in a list of definitions: every
/// `description` and `title`, those inside a schema included. The other strings
/// of a definition are names and accepted values, whatever they contain, which a
/// caller that rewrites must leave alone.
pub fn visit_tool_descriptions<'a>(value: &'a Value, visit: &mut impl FnMut(&'a str)) {
    visit_descriptions_at(value, Position::Schema, visit);
}

fn visit_descriptions_at<'a>(
    value: &'a Value,
    position: Position,
    visit: &mut impl FnMut(&'a str),
) {
    match value {
        Value::Array(items) => {
            for item in items {
                visit_descriptions_at(item, position, visit);
            }
        }
        Value::Object(members) => {
            for (name, member) in members {
                let position = position.member(name, member);
                match member {
                    // An accepted value can have a member of that name too.
                    _ if position == Position::Accepted => {}
                    Value::String(text) if is_description_member(name) => visit(text),
                    _ => visit_descriptions_at(member, position, visit),
                }
            }
        }
        _ => {}
    }
}

/// Rewriting twin of [`visit_tool_descriptions`]: every value it hands over is a
/// string.
pub fn visit_tool_descriptions_mut(value: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    visit_descriptions_at_mut(value, Position::Schema, visit);
}

fn visit_descriptions_at_mut(
    value: &mut Value,
    position: Position,
    visit: &mut impl FnMut(&mut Value),
) {
    match value {
        Value::Array(items) => {
            for item in items {
                visit_descriptions_at_mut(item, position, visit);
            }
        }
        Value::Object(members) => {
            for (name, member) in members.iter_mut() {
                let position = position.member(name, member);
                if position == Position::Accepted {
                    continue;
                }
                if member.is_string() && is_description_member(name) {
                    visit(member);
                } else {
                    visit_descriptions_at_mut(member, position, visit);
                }
            }
        }
        _ => {}
    }
}

fn is_description_member(name: &str) -> bool {
    matches!(name, "description" | "title")
}

/// Members of an annotation that a client shows as the source of an answer: the
/// title of a web page, or the name of a file.
const ANNOTATION_TEXT_MEMBERS: &[&str] = &["title", "filename"];

/// The annotations of one content part.
pub fn part_annotations(part: &Value) -> &[Value] {
    part.get("annotations")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Visit every text of one annotation, with the name of its member.
pub fn visit_annotation_texts<'a>(
    annotation: &'a Value,
    visit: &mut impl FnMut(&'static str, &'a str),
) {
    for &name in ANNOTATION_TEXT_MEMBERS {
        if let Some(text) = annotation.get(name).and_then(Value::as_str) {
            visit(name, text);
        }
    }
}

/// Rewriting twin of [`visit_annotation_texts`]: every value it hands over is a
/// string.
pub fn visit_annotation_texts_mut(annotation: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    for &name in ANNOTATION_TEXT_MEMBERS {
        if let Some(text) = annotation.get_mut(name).filter(|text| text.is_string()) {
            visit(text);
        }
    }
}

/// Members of a citation that hold text, in an Anthropic answer and in a Bedrock
/// Converse one: the passage it repeats, the title of its source, and the name
/// that the client gave a search result. The other members are a link, positions,
/// and references that Anthropic takes back unchanged only.
const CITATION_TEXT_MEMBERS: &[&str] = &["cited_text", "document_title", "title", "source"];

/// What a Bedrock Converse answer holds in place of a `text` block when it cites
/// a document or a search result: `content` is the answer itself, `citations` are
/// the sources.
const BEDROCK_CITED_ANSWER: &str = "citationsContent";

/// The parts of the answer in a Bedrock Converse `citationsContent` block.
pub fn cited_answer_parts(block: &Value) -> &[Value] {
    block
        .get(BEDROCK_CITED_ANSWER)
        .and_then(|cited| cited.get("content"))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Rewriting twin of [`cited_answer_parts`].
pub fn cited_answer_parts_mut(block: &mut Value) -> &mut [Value] {
    block
        .get_mut(BEDROCK_CITED_ANSWER)
        .and_then(|cited| cited.get_mut("content"))
        .and_then(Value::as_array_mut)
        .map_or(&mut [], Vec::as_mut_slice)
}

/// The parts of a content array in the order a client shows them. An answer that
/// cites is split into plain and cited parts, so a cited part continues the text
/// of the part before it.
///
/// A block with cited parts is itself a part only if the caller `reads_text` in
/// it, so that a member beside `citationsContent` neither hides a text nor comes
/// between two parts of the answer.
pub fn answer_parts(
    blocks: &[Value],
    reads_text: impl Fn(&Value) -> bool,
) -> impl Iterator<Item = &Value> {
    blocks.iter().flat_map(move |block| {
        let cited = cited_answer_parts(block);
        (cited.is_empty() || reads_text(block))
            .then_some(block)
            .into_iter()
            .chain(cited)
    })
}

/// Visit every text of the sources that one content block cites, with its path
/// below the block: `citations[]` of an Anthropic text block, and
/// `citationsContent.citations[]` of a Bedrock Converse one.
///
/// An entry of another kind in a list called `content` can have `citations` that
/// no model wrote, so only those of a text block are read.
pub fn visit_block_citations<'a>(block: &'a Value, visit: &mut impl FnMut(&TextPath<'_>, &'a str)) {
    if is_text_block(block) {
        let path = TextPath::ROOT.member("citations");
        visit_citations(block.get("citations"), &path, visit);
    }
    visit_cited_answer_sources(block, visit);
}

/// The part of [`visit_block_citations`] for a Bedrock Converse block.
pub fn visit_cited_answer_sources<'a>(
    block: &'a Value,
    visit: &mut impl FnMut(&TextPath<'_>, &'a str),
) {
    if let Some(cited) = block.get(BEDROCK_CITED_ANSWER) {
        let path = TextPath::ROOT.member(BEDROCK_CITED_ANSWER);
        visit_citations(cited.get("citations"), &path.member("citations"), visit);
    }
}

fn visit_citations<'a>(
    citations: Option<&'a Value>,
    path: &TextPath<'_>,
    visit: &mut impl FnMut(&TextPath<'_>, &'a str),
) {
    let citations = citations.and_then(Value::as_array);
    for (index, citation) in citations.into_iter().flatten().enumerate() {
        let path = path.index(index);
        for &name in CITATION_TEXT_MEMBERS {
            if let Some(text) = citation.get(name).and_then(Value::as_str) {
                visit(&path.member(name), text);
            }
        }
        // The passages that a Bedrock citation repeats.
        let path = path.member("sourceContent");
        let passages = citation.get("sourceContent").and_then(Value::as_array);
        for (index, passage) in passages.into_iter().flatten().enumerate() {
            if let Some(text) = passage.get("text").and_then(Value::as_str) {
                visit(&path.index(index).member("text"), text);
            }
        }
    }
}

/// Rewriting twin of [`visit_block_citations`]: every value it hands over is a
/// string.
pub fn visit_block_citations_mut(block: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    if is_text_block(block) {
        visit_citations_mut(block.get_mut("citations"), visit);
    }
    if let Some(cited) = block.get_mut(BEDROCK_CITED_ANSWER) {
        visit_citations_mut(cited.get_mut("citations"), visit);
    }
}

fn visit_citations_mut(citations: Option<&mut Value>, visit: &mut impl FnMut(&mut Value)) {
    let citations = citations.and_then(Value::as_array_mut);
    for citation in citations.into_iter().flatten() {
        for &name in CITATION_TEXT_MEMBERS {
            if let Some(text) = citation.get_mut(name).filter(|text| text.is_string()) {
                visit(text);
            }
        }
        let passages = citation
            .get_mut("sourceContent")
            .and_then(Value::as_array_mut);
        for passage in passages.into_iter().flatten() {
            if let Some(text) = passage.get_mut("text").filter(|text| text.is_string()) {
                visit(text);
            }
        }
    }
}

fn is_text_block(block: &Value) -> bool {
    block.get("type").and_then(Value::as_str) == Some("text")
}

/// The members of a Gemini candidate that say where its answer comes from, in
/// both ProtoJSON spellings.
const CANDIDATE_SOURCE_MEMBERS: [&str; 4] = [
    "groundingMetadata",
    "grounding_metadata",
    "citationMetadata",
    "citation_metadata",
];
const GROUNDING_SUPPORT_KEYS: [&str; 2] = ["groundingSupports", "grounding_supports"];
const RENDERED_CONTENT_KEYS: [&str; 2] = ["renderedContent", "rendered_content"];

/// What a text beside the answer of a Gemini candidate is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateText {
    /// A title or a passage of a source, or what the model searched for.
    Source,
    /// The part of the answer that a source supports, repeated letter by letter.
    AnswerCopy,
}

/// Members below [`CANDIDATE_SOURCE_MEMBERS`] that hold no prose: links,
/// identifiers, tokens, the name of a license, and encoded data. Google adds
/// members to these objects, so any other string is read.
fn is_source_plumbing(name: &str) -> bool {
    matches!(
        name,
        "id" | "key"
            | "uri"
            | "url"
            | "token"
            | "domain"
            | "license"
            | "documentName"
            | "document_name"
            | "fileSearchStore"
            | "file_search_store"
            | "sdkBlob"
            | "sdk_blob"
    ) || ["Uri", "_uri", "Url", "_url", "Id", "_id", "Token", "_token"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

/// Visit every text that a Gemini candidate holds beside its `content` to say
/// where the answer comes from, with the member of the candidate that holds it:
/// the titles and passages of its sources, the searches it ran, and the parts of
/// the answer that a source supports.
///
/// The names below that member can come from the document, so they are no part of
/// what a caller may report.
pub fn visit_candidate_sources<'a>(
    candidate: &'a Value,
    visit: &mut impl FnMut(&'static str, CandidateText, Cow<'a, str>),
) {
    for holder in CANDIDATE_SOURCE_MEMBERS {
        let members = candidate.get(holder).and_then(Value::as_object);
        for (name, member) in members.into_iter().flatten() {
            let supports = member
                .as_array()
                .filter(|_| GROUNDING_SUPPORT_KEYS.contains(&name.as_str()));
            let Some(supports) = supports else {
                visit_source_member(name, member, &mut |text| {
                    visit(holder, CandidateText::Source, text);
                });
                continue;
            };
            for support in supports {
                let copy = repeated_answer(candidate, support);
                visit_source_strings(support, &mut |text| {
                    // Another string of the entry can only look like the copy.
                    let is_copy = copy.is_some_and(|copy| std::ptr::eq(copy, &*text));
                    let kind = if is_copy {
                        CandidateText::AnswerCopy
                    } else {
                        CandidateText::Source
                    };
                    visit(holder, kind, text);
                });
            }
        }
    }
}

fn visit_source_strings<'a>(value: &'a Value, visit: &mut dyn FnMut(Cow<'a, str>)) {
    match value {
        Value::String(text) => visit(Cow::Borrowed(text)),
        Value::Array(items) => {
            for item in items {
                visit_source_strings(item, visit);
            }
        }
        Value::Object(members) => {
            for (name, member) in members {
                visit_source_member(name, member, visit);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn visit_source_member<'a>(name: &str, member: &'a Value, visit: &mut dyn FnMut(Cow<'a, str>)) {
    match member {
        Value::String(markup) if RENDERED_CONTENT_KEYS.contains(&name) => {
            for (is_text, piece) in markup_pieces(markup) {
                if is_text {
                    visit(html_entity_decode(piece));
                }
            }
        }
        _ if is_source_plumbing(name) => {}
        _ => visit_source_strings(member, visit),
    }
}

/// Rewriting twin of [`visit_candidate_sources`]: every value it hands over is a
/// string. HTML is not put together again: if a text that it shows is rewritten,
/// all of it goes.
pub fn visit_candidate_sources_mut(candidate: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    for holder in CANDIDATE_SOURCE_MEMBERS {
        if let Some(sources) = candidate.get_mut(holder).filter(|value| value.is_object()) {
            visit_source_strings_mut(sources, visit);
        }
    }
}

fn visit_source_strings_mut(value: &mut Value, visit: &mut dyn FnMut(&mut Value)) {
    match value {
        Value::String(_) => visit(value),
        Value::Array(items) => {
            for item in items {
                visit_source_strings_mut(item, visit);
            }
        }
        Value::Object(members) => {
            for (name, member) in members.iter_mut() {
                match member {
                    Value::String(markup) if RENDERED_CONTENT_KEYS.contains(&name.as_str()) => {
                        if rewrites_shown_text(markup, visit) {
                            markup.clear();
                        }
                    }
                    _ if is_source_plumbing(name) => {}
                    _ => visit_source_strings_mut(member, visit),
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The text of a `groundingSupports[]` entry, if it is the text at the position
/// that the entry names in the answer. In a stream the position counts from the
/// start of the answer, which an event does not hold, so there it is `None`.
fn repeated_answer<'a>(candidate: &Value, support: &'a Value) -> Option<&'a str> {
    let segment = support.get("segment")?;
    // Protobuf leaves out a zero.
    let position = |keys: [&str; 2]| match keys.iter().find_map(|key| segment.get(*key)) {
        None => Some(0),
        Some(position) => position
            .as_u64()
            .and_then(|position| usize::try_from(position).ok()),
    };
    let text = segment.get("text")?.as_str()?;
    let part = position(["partIndex", "part_index"])?;
    let start = position(["startIndex", "start_index"])?;
    let end = position(["endIndex", "end_index"])?;
    let answer = one_or_many(candidate.get("content")?.get("parts"))
        .get(part)?
        .get("text")?
        .as_str()?;
    (answer.as_bytes().get(start..end)? == text.as_bytes()).then_some(text)
}

/// Split HTML into what a page shows (`true`) and everything else: tags, whose
/// attributes are links and drawings, comments, the content of a `style` element,
/// and white space. A `<` that opens no tag is text like the characters around it.
/// An unfinished tag, comment, or style is read as text too, so that nothing can
/// hide behind it. Every byte is read a fixed number of times.
fn markup_pieces(markup: &str) -> impl Iterator<Item = (bool, &str)> {
    let mut rest = markup;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let (is_markup, len) = if !opens_tag(rest) {
            let mut opens = rest.match_indices('<').map(|(index, _)| index);
            let next = opens.find(|&index| opens_tag(&rest[index..]));
            (false, next.unwrap_or(rest.len()))
        } else if let Some(len) = hidden_markup_len(rest) {
            (true, len)
        } else {
            (false, rest.len())
        };
        let (piece, after) = rest.split_at(len);
        rest = after;
        Some((!is_markup && !piece.trim().is_empty(), piece))
    })
}

/// Whether `markup` starts with a tag or a comment, not with a `<` that a page
/// shows.
fn opens_tag(markup: &str) -> bool {
    markup.strip_prefix('<').is_some_and(|rest| {
        rest.starts_with(|next: char| next.is_ascii_alphabetic() || matches!(next, '/' | '!' | '?'))
    })
}

/// The length of the tag or comment that `markup` starts with, and of the content
/// of a `style` element. `None` if it has no end.
fn hidden_markup_len(markup: &str) -> Option<usize> {
    if markup.starts_with("<!--") {
        // `<!-->` and `<!--->` are whole comments, and `--!>` ends one too.
        let mut ends = markup.match_indices('>').map(|(index, _)| index);
        let end = ends.find(|&index| {
            let before = &markup["<!".len()..index];
            before.ends_with("--") || (before.len() > "--!-".len() && before.ends_with("--!"))
        })?;
        return Some(end + 1);
    }
    let tag = tag_len(markup)?;
    // In a drawing, `<style/>` has no content.
    if !is_tag_name(&markup[1..tag], "style") || markup[..tag].ends_with("/>") {
        return Some(tag);
    }
    let content = &markup[tag..];
    let mut ends = content.match_indices("</").map(|(index, _)| index);
    let end = ends.find(|index| is_tag_name(&content[index + 2..], "style"))?;
    Some(tag + end)
}

/// Where [`tag_len`] is in a tag.
enum TagPart {
    TagName,
    BeforeName,
    Name,
    AfterName,
    BeforeValue,
    Unquoted,
    Quoted(u8),
}

/// The length of the tag that `markup` starts with, as a browser reads it: only a
/// `>` in a quoted attribute value does not end the tag.
fn tag_len(markup: &str) -> Option<usize> {
    let name = markup
        .strip_prefix("</")
        .or_else(|| markup.strip_prefix('<'))?;
    if !name.starts_with(|next: char| next.is_ascii_alphabetic()) {
        // `<!doctype>` and `<?xml?>` have no attributes.
        return Some(markup.find('>')? + 1);
    }
    let mut part = TagPart::TagName;
    for (index, &byte) in name.as_bytes().iter().enumerate() {
        let is_space = byte.is_ascii_whitespace();
        part = match part {
            TagPart::Quoted(quote) if byte == quote => TagPart::BeforeName,
            TagPart::Quoted(quote) => TagPart::Quoted(quote),
            _ if byte == b'>' => return Some(markup.len() - name.len() + index + 1),
            TagPart::BeforeValue if is_space => TagPart::BeforeValue,
            TagPart::BeforeValue if matches!(byte, b'"' | b'\'') => TagPart::Quoted(byte),
            TagPart::BeforeValue => TagPart::Unquoted,
            TagPart::Unquoted if !is_space => TagPart::Unquoted,
            TagPart::Name | TagPart::AfterName if byte == b'=' => TagPart::BeforeValue,
            TagPart::Name | TagPart::AfterName if is_space => TagPart::AfterName,
            TagPart::TagName if !is_space && byte != b'/' => TagPart::TagName,
            _ if is_space || byte == b'/' => TagPart::BeforeName,
            _ => TagPart::Name,
        };
    }
    None
}

/// Whether the name that `tag` starts with is `name`.
fn is_tag_name(tag: &str, name: &str) -> bool {
    let end = |next: char| next.is_ascii_whitespace() || matches!(next, '/' | '>');
    tag.split(end)
        .next()
        .is_some_and(|start| start.eq_ignore_ascii_case(name))
}

/// Hand every text that `markup` shows to `visit`. Returns whether it rewrote one.
fn rewrites_shown_text(markup: &str, visit: &mut dyn FnMut(&mut Value)) -> bool {
    let mut is_rewritten = false;
    for (is_text, piece) in markup_pieces(markup) {
        if is_text {
            let shown = html_entity_decode(piece);
            let mut text = Value::String(shown.to_string());
            visit(&mut text);
            is_rewritten |= text.as_str() != Some(shown.as_ref());
        }
    }
    is_rewritten
}

/// Whether a JSON document is a Responses API response, rather than an error
/// body or another API's document.
fn is_responses_document(document: &Value) -> bool {
    document.get("object").and_then(Value::as_str) == Some("response")
        || document.get("output").is_some_and(Value::is_array)
}

/// Why a Responses API response failed: its `error.message`, which a client
/// shows in place of an answer.
pub fn response_error_message(document: &Value) -> Option<&Value> {
    if !is_responses_document(document) {
        return None;
    }
    document.get("error")?.get("message")
}

/// Rewriting twin of [`response_error_message`].
pub fn response_error_message_mut(document: &mut Value) -> Option<&mut Value> {
    response_error_message(document)?;
    document.get_mut("error")?.get_mut("message")
}

/// Why a Responses API stream broke off: the `message` at the root of its
/// `error` event. The Anthropic event of the same name nests its message in
/// `error`, where [`SseReassembler`](super::sse::SseReassembler) reads it.
pub fn stream_error_message(frame: &Value) -> Option<&Value> {
    if frame.get("type").and_then(Value::as_str) != Some("error") {
        return None;
    }
    frame.get("message").filter(|message| message.is_string())
}

/// Rewriting twin of [`stream_error_message`].
pub fn stream_error_message_mut(frame: &mut Value) -> Option<&mut Value> {
    stream_error_message(frame)?;
    frame.get_mut("message")
}

impl OutputItemField {
    /// The value of such a member as one text. `None` for [`Self::Parts`] and
    /// [`Self::ToolDefinitions`], which hold many texts, and for a value that is
    /// no text.
    ///
    /// A string is read as it is. Of a JSON document, tool input is serialized
    /// compactly, and a tool result is reduced to its strings.
    pub fn text(self, value: &Value) -> Option<Cow<'_, str>> {
        match self {
            Self::ToolName => value.as_str().map(Cow::Borrowed),
            Self::ToolInput => tool_input_text(value),
            Self::ToolResult => Some(tool_result_text(value)),
            Self::ToolDefinitions | Self::Parts => None,
        }
    }
}

/// A tool result as one text: a string as it is, a document as its strings, one
/// per line.
fn tool_result_text(value: &Value) -> Cow<'_, str> {
    if let Value::String(text) = value {
        return Cow::Borrowed(text);
    }
    let mut lines = String::new();
    visit_tool_result_strings(value, &mut |text| {
        if !lines.is_empty() {
            lines.push('\n');
        }
        lines.push_str(text);
    });
    Cow::Owned(lines)
}

/// What a tool call is run with as one text: a string as it is, a document
/// serialized compactly. `None` for a scalar, which is not tool input.
fn tool_input_text(value: &Value) -> Option<Cow<'_, str>> {
    match value {
        Value::String(text) => Some(Cow::Borrowed(text)),
        Value::Array(_) | Value::Object(_) => Some(Cow::Owned(value.to_string())),
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
    }
}

/// Members of a content or summary part that hold text a client shows, one per
/// part: `text`, a `refusal`, or the `transcript` of an audio part.
pub const CONTENT_PART_TEXT_MEMBERS: &[&str] = &["text", "refusal", "transcript"];

/// Members through which a Responses API stream event hands over a finished
/// piece of output whose fragments the `*.delta` events already streamed:
/// `*.done` (`text`, `refusal`, `transcript`, `name`, and a tool's `arguments`,
/// `input`, or `code`), `response.content_part.*` and
/// `response.reasoning_summary_part.*` (`part`), `response.output_item.*`
/// (`item`), and `response.output_text.annotation.added` (`annotation`).
const RESPONSES_EVENT_FIELDS: &[(&str, ResponsesEventField)] = &[
    ("text", ResponsesEventField::Text),
    ("refusal", ResponsesEventField::Text),
    ("transcript", ResponsesEventField::Text),
    ("name", ResponsesEventField::Text),
    ("arguments", ResponsesEventField::Arguments),
    ("input", ResponsesEventField::Arguments),
    ("code", ResponsesEventField::Arguments),
    ("part", ResponsesEventField::Part),
    ("item", ResponsesEventField::Item),
    ("annotation", ResponsesEventField::Annotation),
];

/// Whether [`visit_responses_event_fields`] reads the member `name`.
pub fn is_responses_event_field(name: &str) -> bool {
    RESPONSES_EVENT_FIELDS
        .iter()
        .any(|(field, _)| *field == name)
}

/// Visit every finished piece of output an OpenAI Responses API stream event
/// carries, with the name of its member. A frame of another dialect has none.
pub fn visit_responses_event_fields<'a>(
    frame: &'a Value,
    visit: &mut impl FnMut(ResponsesEventField, &'static str, &'a Value),
) {
    if !is_responses_event(frame) {
        return;
    }
    for &(name, field) in RESPONSES_EVENT_FIELDS {
        if let Some(value) = frame.get(name) {
            visit(field, name, value);
        }
    }
}

/// Rewriting twin of [`visit_responses_event_fields`].
pub fn visit_responses_event_fields_mut(
    frame: &mut Value,
    visit: &mut impl FnMut(ResponsesEventField, &'static str, &mut Value),
) {
    if !is_responses_event(frame) {
        return;
    }
    for &(name, field) in RESPONSES_EVENT_FIELDS {
        if let Some(value) = frame.get_mut(name) {
            visit(field, name, value);
        }
    }
}

/// Whether a response document is a completion in one of the modelled provider
/// shapes, whatever was or was not read out of it.
///
/// Three markers are shape-qualified rather than bare key presence, because the
/// key alone is common in unrelated JSON and callers REFUSE a document this
/// recognises when they could not read it:
///
/// * `content` must be an array with at least one object element carrying
///   `text` or `type` — the Anthropic Messages completion shape. A Spring-Data
///   `Page` (`{"content": [{"id": 1}], "totalPages": 3}`) is not an AI
///   response.
/// * `results` must be an array with at least one object element carrying
///   `outputText` or `completionReason` — the Bedrock Titan completion shape,
///   rather than every paginated list endpoint that answers `{"results": []}`.
/// * A top-level ARRAY document counts only when an element carries
///   `generated_text` — Hugging Face TGI, whose response has no object root —
///   or `candidates` — Gemini `streamGenerateContent` without `alt=sse`.
/// * `message` counts only as an object whose `role` is `assistant` — the
///   Cohere v2 and Ollama chat completion shape, not an error body's
///   `{"message": "…"}` string.
pub fn is_model_response_document(json: &Value) -> bool {
    const MARKERS: &[&str] = &[
        "choices",
        "output_text",
        "output",
        // Google Gemini / Vertex `generateContent`.
        "candidates",
    ];
    // Hugging Face TGI: a top-level array whose elements carry `generated_text`;
    // Gemini non-SSE `streamGenerateContent`: an array of `candidates` frames.
    if json.is_array() {
        return array_has_object_with_any(Some(json), &["generated_text", "candidates"]);
    }
    let Some(object) = json.as_object() else {
        return false;
    };
    if MARKERS.iter().any(|key| object.contains_key(*key))
        || object.get("type").and_then(Value::as_str) == Some("content_block_delta")
    {
        return true;
    }
    // Cohere v2 `/v2/chat` and Ollama `/api/chat`: an OBJECT `message` whose
    // `role` is `assistant`. Shape-qualified because a bare `message` string is
    // the most common error-body field there is.
    if object
        .get("message")
        .and_then(|message| message.get("role"))
        .and_then(Value::as_str)
        == Some("assistant")
    {
        return true;
    }
    array_has_object_with_any(object.get("content"), &["text", "type"])
        || array_has_object_with_any(object.get("results"), &["outputText", "completionReason"])
}

/// Whether `value` is an array holding at least one object that carries any of
/// `keys`.
fn array_has_object_with_any(value: Option<&Value>, keys: &[&str]) -> bool {
    let Some(items) = value.and_then(Value::as_array) else {
        return false;
    };
    let has_key = |item: &Value| keys.iter().any(|key| item.get(*key).is_some());
    items.iter().any(has_key)
}

/// Member names that carry model-authored text in the modelled dialects and in
/// the common ones beside them (`output` holds the completion, whole or as an
/// array of tokens, in prediction-style APIs). Used only by
/// [`carries_unread_text`].
const TEXT_MEMBERS: &[&str] = &[
    "text",
    "content",
    "output",
    "output_text",
    "outputText",
    "generated_text",
    "transcript",
    "refusal",
    "reasoning",
    "reasoning_content",
    "thinking",
    "summary",
];

/// Whether a completion document a caller read NO text field from still holds
/// text: a non-empty string (or an array holding one) under a text-bearing
/// member name.
///
/// The backstop for a completion envelope whose inner shape is new to the
/// caller. A completion that is genuinely empty (a filtered Gemini candidate
/// with only a `finishReason`, a `content: null` message) holds none and is not
/// reported.
pub fn carries_unread_text(json: &Value) -> bool {
    if !is_model_response_document(json) {
        return false;
    }
    // Iterative: nesting is chosen by the backend.
    let mut open: Vec<(bool, &Value)> = vec![(false, json)];
    while let Some((text_member, value)) = open.pop() {
        match value {
            Value::String(text) if text_member && !text.is_empty() => return true,
            Value::Array(items) => open.extend(items.iter().map(|item| (text_member, item))),
            Value::Object(members) => open.extend(
                members
                    .iter()
                    .map(|(name, member)| (TEXT_MEMBERS.contains(&name.as_str()), member)),
            ),
            _ => {}
        }
    }
    false
}

/// What one model-authored field of an assistant message holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageField {
    /// `content`: a string, or an array of content blocks.
    Content,
    /// A whole string beside `content`: refusal, reasoning, or tool plan.
    Text,
    /// The name of a tool the client is asked to run.
    ToolName,
    /// The arguments of that tool: a serialized JSON string (OpenAI, Cohere v2),
    /// an already decoded document (Ollama), or the free text of an OpenAI
    /// custom call.
    ToolArguments,
    /// A decoded JSON document returned beside the completion: the tool outputs
    /// and documents a Cohere v2 citation cites (`citations[].sources`).
    Document,
}

/// What a text beside an assistant message's answer is, whatever the dialect
/// calls it. A client shows each kind apart from the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageSideText {
    /// Why the model declined.
    Refusal,
    /// The model's reasoning before the answer or before a tool call.
    Reasoning,
    /// What an audio reply says.
    Transcript,
}

/// String members of an assistant message that reach the client beside
/// `content`: the OpenAI `refusal`, the chat-dialect `reasoning_content`
/// (DeepSeek, vLLM) and `reasoning` (OpenRouter), the Ollama `thinking`, and the
/// Cohere v2 `tool_plan`.
const MESSAGE_TEXT_MEMBERS: &[(&str, MessageSideText)] = &[
    ("refusal", MessageSideText::Refusal),
    ("reasoning_content", MessageSideText::Reasoning),
    ("reasoning", MessageSideText::Reasoning),
    ("thinking", MessageSideText::Reasoning),
    (MESSAGE_TOOL_PLAN, MessageSideText::Reasoning),
];

/// The member of [`MESSAGE_TEXT_MEMBERS`] in which Cohere v2 plans a tool call.
pub const MESSAGE_TOOL_PLAN: &str = "tool_plan";

/// Members of one `reasoning_details[]` entry that hold readable reasoning
/// (OpenRouter and compatible servers), with their location in the message.
const REASONING_DETAIL_MEMBERS: &[(&str, &str)] = &[
    ("text", "reasoning_details[*].text"),
    ("summary", "reasoning_details[*].summary"),
];

/// Visit every text an assistant message holds beside its answer, with what it
/// is and where it is in the message: the [`MESSAGE_TEXT_MEMBERS`],
/// `reasoning_details[]`, the OpenAI audio reply's `audio.transcript`, and the
/// `refusal` and `thinking` parts of a `content` array (`thinking` is a string
/// in Cohere v2 and an array of text parts in Mistral).
///
/// The locations are constant strings, so a caller that assembles a stream can
/// use them as keys. Values are not always strings: a caller decides what to do
/// with one that is not.
pub fn visit_message_side_texts<'a>(
    message: &'a Value,
    visit: &mut impl FnMut(MessageSideText, &'static str, &'a Value),
) {
    for &(name, kind) in MESSAGE_TEXT_MEMBERS {
        if let Some(text) = message.get(name) {
            visit(kind, name, text);
        }
    }
    let details = message.get("reasoning_details").and_then(Value::as_array);
    for detail in details.into_iter().flatten() {
        for &(name, location) in REASONING_DETAIL_MEMBERS {
            if let Some(text) = detail.get(name) {
                visit(MessageSideText::Reasoning, location, text);
            }
        }
    }
    if let Some(transcript) = message
        .get("audio")
        .and_then(|audio| audio.get("transcript"))
    {
        visit(MessageSideText::Transcript, "audio.transcript", transcript);
    }
    let parts = message.get("content").and_then(Value::as_array);
    for part in parts.into_iter().flatten() {
        if let Some(refusal) = part.get("refusal") {
            visit(MessageSideText::Refusal, "content[*].refusal", refusal);
        }
        match part.get("thinking") {
            Some(Value::Array(parts)) => {
                for text in parts.iter().filter_map(|part| part.get("text")) {
                    let location = "content[*].thinking[*].text";
                    visit(MessageSideText::Reasoning, location, text);
                }
            }
            Some(text) => visit(MessageSideText::Reasoning, "content[*].thinking", text),
            None => {}
        }
    }
}

/// The object that a chat-completion tool call of each type holds, and the
/// member of it with the input: a `function` call has JSON arguments, a `custom`
/// call free text. Both hold the tool's `name`.
pub const TOOL_CALL_WRAPPERS: [(&str, &str); 2] = [("function", "arguments"), ("custom", "input")];

/// The values of one chat-completion tool call that play the role of
/// `function.{field}`, each with its wrapper and member name. A call without a
/// `function` object is read as one.
pub fn tool_call_values<'a>(
    call: &'a Value,
    field: &'a str,
) -> impl Iterator<Item = (&'static str, &'a str, &'a Value)> {
    TOOL_CALL_WRAPPERS
        .into_iter()
        .filter_map(move |(wrapper, input)| {
            let holder = match call.get(wrapper) {
                Some(holder) => holder,
                None if wrapper == "function" => call,
                None => return None,
            };
            let member = if field == "arguments" { input } else { field };
            Some((wrapper, member, holder.get(member)?))
        })
}

/// Visit every model-authored field of one assistant message: `content`, the
/// [`MESSAGE_TEXT_MEMBERS`], `reasoning_details[]`, the OpenAI audio reply's
/// `audio.transcript`, the Cohere v2 `citations[].sources`, the legacy
/// `function_call`, and the [`TOOL_CALL_WRAPPERS`] of `tool_calls[]`.
///
/// `content` is visited whole, so the parts [`visit_message_side_texts`] reads
/// out of it are the caller's to find.
///
/// The same message object appears as `choices[].message` / `choices[].delta`
/// (OpenAI and compatible) and as the top-level `message` (Cohere v2 `/v2/chat`,
/// Ollama `/api/chat`).
pub fn visit_message_fields<'a>(
    message: &'a Value,
    visit: &mut impl FnMut(MessageField, &'a Value),
) {
    if let Some(content) = message.get("content") {
        visit(MessageField::Content, content);
    }
    for &(name, _) in MESSAGE_TEXT_MEMBERS {
        if let Some(text) = message.get(name) {
            visit(MessageField::Text, text);
        }
    }
    let details = message.get("reasoning_details").and_then(Value::as_array);
    for detail in details.into_iter().flatten() {
        for &(name, _) in REASONING_DETAIL_MEMBERS {
            if let Some(text) = detail.get(name) {
                visit(MessageField::Text, text);
            }
        }
    }
    if let Some(transcript) = message
        .get("audio")
        .and_then(|audio| audio.get("transcript"))
    {
        visit(MessageField::Text, transcript);
    }
    if let Some(citations) = message.get("citations").and_then(Value::as_array) {
        for sources in citations.iter().filter_map(|cited| cited.get("sources")) {
            visit(MessageField::Document, sources);
        }
    }
    let mut visit_call = |call: Option<&'a Value>, input: &str| {
        let Some(call) = call else {
            return;
        };
        if let Some(name) = call.get("name") {
            visit(MessageField::ToolName, name);
        }
        if let Some(input) = call.get(input) {
            visit(MessageField::ToolArguments, input);
        }
    };
    visit_call(message.get("function_call"), "arguments");
    if let Some(tool_calls) = message.get("tool_calls").and_then(Value::as_array) {
        for tool_call in tool_calls {
            for (wrapper, input) in TOOL_CALL_WRAPPERS {
                visit_call(tool_call.get(wrapper), input);
            }
        }
    }
}

/// Rewriting twin of [`visit_message_fields`]: the same fields, in the same
/// order.
pub fn visit_message_fields_mut(
    message: &mut Value,
    visit: &mut impl FnMut(MessageField, &mut Value),
) {
    if let Some(content) = message.get_mut("content") {
        visit(MessageField::Content, content);
    }
    for &(name, _) in MESSAGE_TEXT_MEMBERS {
        if let Some(text) = message.get_mut(name) {
            visit(MessageField::Text, text);
        }
    }
    let details = message
        .get_mut("reasoning_details")
        .and_then(Value::as_array_mut);
    for detail in details.into_iter().flatten() {
        for &(name, _) in REASONING_DETAIL_MEMBERS {
            if let Some(text) = detail.get_mut(name) {
                visit(MessageField::Text, text);
            }
        }
    }
    if let Some(transcript) = message
        .get_mut("audio")
        .and_then(|audio| audio.get_mut("transcript"))
    {
        visit(MessageField::Text, transcript);
    }
    if let Some(citations) = message.get_mut("citations").and_then(Value::as_array_mut) {
        for sources in citations
            .iter_mut()
            .filter_map(|cited| cited.get_mut("sources"))
        {
            visit(MessageField::Document, sources);
        }
    }
    let mut visit_call = |call: Option<&mut Value>, input: &str| {
        let Some(call) = call else {
            return;
        };
        if let Some(name) = call.get_mut("name") {
            visit(MessageField::ToolName, name);
        }
        if let Some(input) = call.get_mut(input) {
            visit(MessageField::ToolArguments, input);
        }
    };
    visit_call(message.get_mut("function_call"), "arguments");
    if let Some(tool_calls) = message.get_mut("tool_calls").and_then(Value::as_array_mut) {
        for tool_call in tool_calls {
            for (wrapper, input) in TOOL_CALL_WRAPPERS {
                visit_call(tool_call.get_mut(wrapper), input);
            }
        }
    }
}

/// Visit every assistant message of a response document: `choices[].message`,
/// `choices[].delta`, and an object `message` at the root. A `message` STRING
/// (the usual error-body field) is not a message.
pub fn visit_assistant_messages<'a>(json: &'a Value, visit: &mut impl FnMut(&'a Value)) {
    if let Some(choices) = json.get("choices").and_then(Value::as_array) {
        for choice in choices {
            for container in [choice.get("message"), choice.get("delta")]
                .into_iter()
                .flatten()
            {
                visit(container);
            }
        }
    }
    if let Some(message) = json.get("message").filter(|message| message.is_object()) {
        visit(message);
    }
}

/// Rewriting twin of [`visit_assistant_messages`].
pub fn visit_assistant_messages_mut(json: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    if let Some(choices) = json.get_mut("choices").and_then(Value::as_array_mut) {
        for choice in choices {
            for container in ["message", "delta"] {
                if let Some(message) = choice.get_mut(container) {
                    visit(message);
                }
            }
        }
    }
    if let Some(message) = json
        .get_mut("message")
        .filter(|message| message.is_object())
    {
        visit(message);
    }
}

/// A field that a record stream delivers in fragments, one per record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecordField {
    /// Ollama `/api/generate` `response`.
    OllamaResponse,
    /// Ollama `/api/chat` `message.content`.
    OllamaMessageContent,
    /// Ollama `/api/generate` `thinking`.
    OllamaThinking,
    /// Ollama `/api/chat` `message.thinking`.
    OllamaMessageThinking,
    /// Cohere v1 `text-generation` `text`.
    CohereText,
    /// Cohere v1 tool-planning text: `text` of a `tool-calls-generation` or
    /// `tool-calls-chunk` event, and `tool_call_delta.text`.
    CohereToolPlan,
    /// Cohere v1 `tool-calls-chunk` `tool_call_delta.parameters`, a serialized
    /// JSON document split across records, per tool index.
    CohereToolParameters(u64),
}

impl RecordField {
    /// The response path of the buffered document this field is a part of.
    pub fn json_path(self) -> &'static str {
        match self {
            Self::OllamaResponse => "$.response",
            Self::OllamaMessageContent => "$.message.content",
            Self::OllamaThinking => "$.thinking",
            Self::OllamaMessageThinking => "$.message.thinking",
            Self::CohereText | Self::CohereToolPlan => "$.text",
            Self::CohereToolParameters(_) => "$.tool_calls[*].parameters",
        }
    }

    /// Whether the assembled text is a serialized tool-argument document.
    pub fn is_tool_arguments(self) -> bool {
        matches!(self, Self::CohereToolParameters(_))
    }
}

/// Distinct Cohere v1 tool indexes one stream may open. The index is supplied
/// by the provider; one past the bound marks the stream unread instead of
/// growing the map.
const MAX_RECORD_TOOL_INDEXES: usize = 128;

/// Concatenates the fragments of a record stream into the texts a client
/// assembles from them. A value split across two records is whole only here.
#[derive(Debug, Default)]
pub struct RecordTextAssembler {
    texts: BTreeMap<RecordField, String>,
    unread: bool,
}

impl RecordTextAssembler {
    /// Fold one record of a JSON record stream. A fragment member that is not a
    /// string leaves the stream unread.
    pub fn push(&mut self, record: &Value) {
        self.fold(record, true);
    }

    /// [`Self::push`] for a frame [`super::sse::SseReassembler`] reads too. A
    /// frame that names its event in `type` belongs to a dialect that reuses
    /// these member names for whole objects (the Responses API `response`, the
    /// Anthropic `message`), so there only a string is a fragment.
    pub fn push_frame(&mut self, frame: &Value) {
        let names_event = frame.get("type").is_some_and(Value::is_string);
        self.fold(frame, !names_event);
    }

    fn fold(&mut self, record: &Value, strict: bool) {
        if let Some(event_type) = cohere_v1_event_type(record) {
            self.fold_cohere_v1_event(event_type, record);
            return;
        }
        self.append(RecordField::OllamaResponse, record.get("response"), strict);
        self.append(RecordField::OllamaThinking, record.get("thinking"), strict);
        if let Some(message) = record.get("message").filter(|message| message.is_object()) {
            let content = message.get("content");
            self.append(RecordField::OllamaMessageContent, content, strict);
            let thinking = message.get("thinking");
            self.append(RecordField::OllamaMessageThinking, thinking, strict);
        }
    }

    fn fold_cohere_v1_event(&mut self, event_type: &str, record: &Value) {
        let text = match event_type {
            "text-generation" => RecordField::CohereText,
            _ => RecordField::CohereToolPlan,
        };
        self.append(text, record.get("text"), true);
        let Some(delta) = record
            .get("tool_call_delta")
            .filter(|delta| !delta.is_null())
        else {
            return;
        };
        self.append(RecordField::CohereToolPlan, delta.get("text"), true);
        let index = delta.get("index").and_then(Value::as_u64).unwrap_or(0);
        self.append(
            RecordField::CohereToolParameters(index),
            delta.get("parameters"),
            true,
        );
    }

    fn append(&mut self, field: RecordField, fragment: Option<&Value>, strict: bool) {
        match fragment {
            None | Some(Value::Null) => {}
            Some(Value::String(fragment)) => {
                if self.texts.len() >= MAX_RECORD_TOOL_INDEXES && !self.texts.contains_key(&field) {
                    self.unread = true;
                    return;
                }
                self.texts.entry(field).or_default().push_str(fragment);
            }
            Some(_) => self.unread |= strict,
        }
    }

    /// Whether every fragment was a string this type could place. `false` means
    /// the assembled texts do not cover the stream.
    pub fn complete(&self) -> bool {
        !self.unread
    }

    /// The assembled texts, in a deterministic order.
    pub fn into_texts(self) -> impl Iterator<Item = (RecordField, String)> {
        self.texts.into_iter()
    }
}
