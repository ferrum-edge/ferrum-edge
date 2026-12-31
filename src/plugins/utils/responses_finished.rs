//! Finished output in an OpenAI Responses API stream.
//!
//! Such a stream delivers a text in fragments (`*.delta`) and then complete, up
//! to four times: in the matching `*.done` event, in its `part`, in its `item`,
//! and in the terminal `response`. A client may keep any of these copies. What a
//! tool that the provider runs returned has no fragments at all: it arrives only
//! in the finished `item` and in `response`. An event of a Gemini stream hands
//! over the sources of the answer the same way, and a later one may repeat them.
//!
//! [`visit_finished_texts`] names every text an event hands over finished, so a
//! caller reads the same members there as in the buffered `output[]`.
//! [`KnownTexts`] remembers what was already read, by digest, so that a copy
//! that only repeats it costs no second evaluation. A copy that says something
//! else is not known and is read like any other text.

use serde_json::Value;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;

use super::ai_response_shapes::{
    CONTENT_PART_TEXT_MEMBERS, OutputItemField, ResponsesEventField, embedded_response_document,
    is_responses_event, part_annotations, response_error_message, stream_error_message,
    visit_annotation_texts, visit_candidate_sources, visit_output_item_fields,
    visit_responses_event_fields,
};
use super::sse::{MAX_OPENAI_STREAM_ACCUMULATORS, SseTextKind};
use crate::fips::approved::Sha256;

/// Where a finished text is in the buffered response document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// `$.output_text`
    OutputText,
    /// `$.error.message`
    ErrorMessage,
    /// `$.output[item].<member>`
    Item { item: usize, member: &'static str },
    /// `$.output[item].<list>[part].<member>`
    Part {
        item: usize,
        list: &'static str,
        part: usize,
        member: &'static str,
    },
    /// `$.output[item].<list>[part].annotations[annotation].<member>`
    Annotation {
        item: usize,
        list: &'static str,
        part: usize,
        annotation: usize,
        member: &'static str,
    },
    /// Below `$.candidates[candidate].<member>`
    Source {
        candidate: usize,
        member: &'static str,
    },
}

/// One text a stream event hands over finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinishedText<'a> {
    pub kind: SseTextKind,
    pub text: Cow<'a, str>,
    place: Place,
}

impl FinishedText<'_> {
    /// Whether this is why the response failed, and no part of an answer.
    pub fn is_error_message(&self) -> bool {
        self.place == Place::ErrorMessage
    }

    /// The path of the text in the buffered response document.
    pub fn json_path(&self) -> String {
        match self.place {
            Place::OutputText => "$.output_text".to_string(),
            Place::ErrorMessage => "$.error.message".to_string(),
            Place::Item { item, member } => format!("$.output[{item}].{member}"),
            Place::Part {
                item,
                list,
                part,
                member,
            } => format!("$.output[{item}].{list}[{part}].{member}"),
            Place::Annotation {
                item,
                list,
                part,
                annotation,
                member,
            } => format!("$.output[{item}].{list}[{part}].annotations[{annotation}].{member}"),
            Place::Source { candidate, member } => format!("$.candidates[{candidate}].{member}"),
        }
    }
}

/// Visit every text a Responses API event hands over finished, and the sources
/// that an event of a Gemini stream names. An event that carries a fragment, and a
/// frame of another dialect, has none.
pub fn visit_finished_texts<'a>(frame: &'a Value, visit: &mut impl FnMut(FinishedText<'a>)) {
    push_text(
        borrowed(stream_error_message(frame)),
        SseTextKind::ResponsesText,
        Place::ErrorMessage,
        visit,
    );
    let candidates = frame.get("candidates").and_then(Value::as_array);
    for (candidate, value) in candidates.into_iter().flatten().enumerate() {
        // The event does not say whether anyone reads the part of the answer that
        // a source repeats.
        visit_candidate_sources(value, &mut |member, _, text| {
            let place = Place::Source { candidate, member };
            push_text(Some(trimmed(text)), SseTextKind::GeminiSource, place, visit);
        });
    }
    if !is_responses_event(frame) {
        return;
    }
    let index = |name: &str| {
        frame
            .get(name)
            .and_then(Value::as_u64)
            .and_then(|index| usize::try_from(index).ok())
    };
    let item = index("output_index").unwrap_or(0);
    // Only the events of a reasoning summary name a `summary_index`.
    let (list, part) = match index("summary_index") {
        Some(part) => ("summary", part),
        None => ("content", index("content_index").unwrap_or(0)),
    };
    visit_responses_event_fields(frame, &mut |field, name, value| match field {
        ResponsesEventField::Text if name == "name" => {
            visit_item_member(OutputItemField::ToolName, name, value, item, visit);
        }
        ResponsesEventField::Text => {
            visit_part_member(value, name, (item, list, part), visit);
        }
        ResponsesEventField::Arguments => {
            visit_item_member(OutputItemField::ToolInput, name, value, item, visit);
        }
        ResponsesEventField::Part => visit_part(value, (item, list, part), visit),
        ResponsesEventField::Item => visit_item(value, item, visit),
        ResponsesEventField::Annotation => {
            let annotation = index("annotation_index").unwrap_or(0);
            visit_annotation(value, (item, list, part), annotation, visit);
        }
    });
    let Some(response) = embedded_response_document(frame) else {
        return;
    };
    push_text(
        borrowed(response.get("output_text")),
        SseTextKind::ResponsesText,
        Place::OutputText,
        visit,
    );
    push_text(
        borrowed(response_error_message(response)),
        SseTextKind::ResponsesText,
        Place::ErrorMessage,
        visit,
    );
    let items = response.get("output").and_then(Value::as_array);
    for (index, item) in items.into_iter().flatten().enumerate() {
        visit_item(item, index, visit);
    }
}

fn visit_item<'a>(item: &'a Value, index: usize, visit: &mut impl FnMut(FinishedText<'a>)) {
    visit_output_item_fields(item, &mut |field, name, value| {
        visit_item_member(field, name, value, index, visit);
    });
}

fn visit_item_member<'a>(
    field: OutputItemField,
    member: &'static str,
    value: &'a Value,
    item: usize,
    visit: &mut impl FnMut(FinishedText<'a>),
) {
    let kind = match field {
        OutputItemField::ToolName => SseTextKind::ResponsesToolName,
        OutputItemField::ToolInput => SseTextKind::ResponsesArguments,
        OutputItemField::ToolResult => SseTextKind::ResponsesToolResult,
        // A definition steers the model, so it is judged in the request that
        // shows it to the model.
        OutputItemField::ToolDefinitions => return,
        OutputItemField::Parts if value.is_string() => {
            let kind = match member {
                "summary" => SseTextKind::ResponsesReasoningSummary,
                _ => SseTextKind::ResponsesText,
            };
            push_text(
                borrowed(Some(value)),
                kind,
                Place::Item { item, member },
                visit,
            );
            return;
        }
        OutputItemField::Parts => {
            for (part, value) in value.as_array().into_iter().flatten().enumerate() {
                visit_part(value, (item, member, part), visit);
            }
            return;
        }
    };
    push_text(field.text(value), kind, Place::Item { item, member }, visit);
}

fn visit_part<'a>(
    part: &'a Value,
    at: (usize, &'static str, usize),
    visit: &mut impl FnMut(FinishedText<'a>),
) {
    for &member in CONTENT_PART_TEXT_MEMBERS {
        if let Some(value) = part.get(member) {
            visit_part_member(value, member, at, visit);
        }
    }
    for (index, annotation) in part_annotations(part).iter().enumerate() {
        visit_annotation(annotation, at, index, visit);
    }
}

/// The sources an answer cites come from a tool that the provider ran.
fn visit_annotation<'a>(
    value: &'a Value,
    at: (usize, &'static str, usize),
    annotation: usize,
    visit: &mut impl FnMut(FinishedText<'a>),
) {
    let (item, list, part) = at;
    visit_annotation_texts(value, &mut |member, text| {
        let place = Place::Annotation {
            item,
            list,
            part,
            annotation,
            member,
        };
        let text = Some(trimmed(Cow::Borrowed(text)));
        push_text(text, SseTextKind::ResponsesToolResult, place, visit);
    });
}

/// `at` is the output index, `content` or `summary`, and the index in that list.
fn visit_part_member<'a>(
    value: &'a Value,
    member: &'static str,
    at: (usize, &'static str, usize),
    visit: &mut impl FnMut(FinishedText<'a>),
) {
    let (item, list, part) = at;
    let kind = match (list, member) {
        ("summary", _) => SseTextKind::ResponsesReasoningSummary,
        (_, "refusal") => SseTextKind::ResponsesRefusal,
        _ => SseTextKind::ResponsesText,
    };
    let place = Place::Part {
        item,
        list,
        part,
        member,
    };
    push_text(borrowed(Some(value)), kind, place, visit);
}

/// A source that differs only in the white space around it is the same one.
fn trimmed(text: Cow<'_, str>) -> Cow<'_, str> {
    match text {
        Cow::Borrowed(text) => Cow::Borrowed(text.trim()),
        Cow::Owned(text) => Cow::Owned(text.trim().to_string()),
    }
}

fn borrowed(value: Option<&Value>) -> Option<Cow<'_, str>> {
    value.and_then(Value::as_str).map(Cow::Borrowed)
}

fn push_text<'a>(
    text: Option<Cow<'a, str>>,
    kind: SseTextKind,
    place: Place,
    visit: &mut impl FnMut(FinishedText<'a>),
) {
    if let Some(text) = text.filter(|text| !text.trim().is_empty()) {
        visit(FinishedText { kind, text, place });
    }
}

/// Which fragments belong to one text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FragmentKey {
    kind: SseTextKind,
    item: usize,
    part: usize,
}

/// Length and digest of the fragments of one text so far.
#[derive(Clone, Default)]
struct RunningText {
    len: usize,
    digest: Sha256,
}

impl fmt::Debug for RunningText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunningText")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// The texts of one stream that were read, as fragments or finished.
///
/// Holds digests rather than text, because a windowed reader drops a text once
/// its window is released. Each family holds at most
/// [`MAX_OPENAI_STREAM_ACCUMULATORS`] entries; a text beyond that is not known,
/// so its next copy is read again.
#[derive(Debug, Clone, Default)]
pub struct KnownTexts {
    fragments: HashMap<FragmentKey, RunningText>,
    finished: HashSet<(SseTextKind, [u8; 32])>,
}

impl KnownTexts {
    /// Extend the text at output index `item` and content or summary index
    /// `part` by one fragment.
    pub(super) fn push_fragment(
        &mut self,
        kind: SseTextKind,
        item: usize,
        part: usize,
        fragment: &str,
    ) {
        let key = FragmentKey { kind, item, part };
        if !self.fragments.contains_key(&key)
            && self.fragments.len() >= MAX_OPENAI_STREAM_ACCUMULATORS
        {
            return;
        }
        let running = self.fragments.entry(key).or_default();
        running.len = running.len.saturating_add(fragment.len());
        running.digest.update(fragment);
    }

    /// Whether a finished text repeats one that was read: the fragments of one
    /// text joined, or an earlier finished text of the same kind.
    pub fn contains(&self, kind: SseTextKind, text: &str) -> bool {
        let mut same_length = self
            .fragments
            .iter()
            .filter(|(key, running)| key.kind == kind && running.len == text.len())
            .map(|(_key, running)| running)
            .peekable();
        if same_length.peek().is_none() && self.finished.is_empty() {
            return false;
        }
        let digest = Sha256::digest(text);
        self.finished.contains(&(kind, digest))
            || same_length.any(|running| running.digest.clone().finalize() == digest)
    }

    /// Remember a finished text that was read.
    pub fn insert(&mut self, kind: SseTextKind, text: &str) {
        if self.finished.len() < MAX_OPENAI_STREAM_ACCUMULATORS {
            self.finished.insert((kind, Sha256::digest(text)));
        }
    }

    /// Forget everything: part of the stream was let through without a verdict,
    /// so a later copy of it must be read.
    pub fn clear(&mut self) {
        self.fragments.clear();
        self.finished.clear();
    }
}
