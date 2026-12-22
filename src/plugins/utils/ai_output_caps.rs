//! Where a provider request carries its output-token cap, and how the provider
//! reads the number.
//!
//! `ai_request_guard` enforces the cap and `ai_rate_limiter` reserves budget
//! for it. Both read [`OUTPUT_CAP_FIELDS`], so a cap that one of them sees is a
//! cap for the other as well, and a new provider spelling is one new entry.
//!
//! Some backends have a number that means "no limit". Ollama generates until
//! the model stops when `num_predict` is zero or negative, and llama.cpp does so
//! for a negative `n_predict`. Such a value is present, but it is not a cap:
//! [`OutputCap::NoLimit`] is above every limit, and it reserves nothing.
//!
//! Ollama also serves OpenAI-compatible endpoints, which copy the OpenAI caps
//! into `num_predict`. There a `max_tokens` of zero means "no limit" too, while
//! other backends refuse it or generate nothing. So the reader has to say which
//! [`CapBackend`] will get the request.

use serde_json::{Map, Value};
use std::fmt;

use super::ai_providers::{IntegerControl, parse_integer_control};

/// One place where a request carries an output-token cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputCapField {
    /// The provider object that holds the field, or `None` for a member of the
    /// request itself.
    container: Option<&'static str>,
    field: &'static str,
    /// The field's path, for messages.
    label: &'static str,
    /// The highest number the backend reads as "no limit", if it has one.
    no_limit_up_to: Option<i32>,
    /// The same for a backend that is known to be Ollama.
    ollama_no_limit_up_to: Option<i32>,
}

/// What is known about the backend that will read a request's caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapBackend {
    /// Any backend that reads the field.
    Any,
    /// Ollama, on its native or its OpenAI-compatible API.
    Ollama,
}

/// Every output-token cap of the supported request shapes. Only these exact
/// paths are caps; the same name deeper in a tool schema or in content is
/// ordinary data. ProtoJSON accepts the lowerCamelCase and the snake_case name
/// of every field, so each Gemini path is listed in all four spellings.
pub const OUTPUT_CAP_FIELDS: &[OutputCapField] = &[
    // OpenAI Chat Completions and legacy completions, Anthropic, Cohere, Mistral.
    OutputCapField::top_level("max_tokens").ollama_no_limit_up_to(0),
    OutputCapField::top_level("max_output_tokens").ollama_no_limit_up_to(0),
    OutputCapField::top_level("max_completion_tokens").ollama_no_limit_up_to(0),
    // Text Generation Inference.
    OutputCapField::top_level("max_new_tokens"),
    // Anthropic text completions.
    OutputCapField::top_level("max_tokens_to_sample"),
    // Meta Llama on Amazon Bedrock.
    OutputCapField::top_level("max_gen_len"),
    OutputCapField::top_level("maxOutputTokens"),
    OutputCapField::top_level("maxTokens"),
    // llama.cpp, whose OpenAI-compatible endpoints prefer it to `max_tokens`.
    // Zero generates nothing there.
    OutputCapField::top_level("n_predict").no_limit_up_to(-1),
    OutputCapField::nested(
        "generationConfig",
        "maxOutputTokens",
        "generationConfig.maxOutputTokens",
    ),
    OutputCapField::nested(
        "generationConfig",
        "max_output_tokens",
        "generationConfig.max_output_tokens",
    ),
    OutputCapField::nested(
        "generation_config",
        "maxOutputTokens",
        "generation_config.maxOutputTokens",
    ),
    OutputCapField::nested(
        "generation_config",
        "max_output_tokens",
        "generation_config.max_output_tokens",
    ),
    // Amazon Bedrock Converse, and Amazon Nova's older native spelling.
    OutputCapField::nested("inferenceConfig", "maxTokens", "inferenceConfig.maxTokens"),
    OutputCapField::nested(
        "inferenceConfig",
        "max_new_tokens",
        "inferenceConfig.max_new_tokens",
    ),
    OutputCapField::nested(
        "inference_config",
        "max_tokens",
        "inference_config.max_tokens",
    ),
    // Amazon Titan.
    OutputCapField::nested(
        "textGenerationConfig",
        "maxTokenCount",
        "textGenerationConfig.maxTokenCount",
    ),
    // Text Generation Inference, and Vertex AI `predict`.
    OutputCapField::nested("parameters", "max_new_tokens", "parameters.max_new_tokens"),
    OutputCapField::nested(
        "parameters",
        "maxOutputTokens",
        "parameters.maxOutputTokens",
    ),
    // Ollama `/api/chat` and `/api/generate`.
    OutputCapField::nested("options", "num_predict", "options.num_predict").no_limit_up_to(0),
];

/// What a request asks for as its output limit. The order is by how much output
/// the value allows the client to ask for, with an unset cap first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutputCap {
    /// Absent or JSON `null`: the backend's own default applies.
    Unset,
    /// This many tokens.
    Tokens(u64),
    /// A number the backend reads as "no limit".
    NoLimit,
}

impl OutputCap {
    /// Whether the request asks for more than `limit` tokens. A request without
    /// a cap asks for nothing.
    pub fn exceeds(self, limit: u64) -> bool {
        match self {
            Self::Unset => false,
            Self::Tokens(tokens) => tokens > limit,
            Self::NoLimit => true,
        }
    }
}

impl fmt::Display for OutputCap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unset => formatter.write_str("no"),
            Self::Tokens(tokens) => write!(formatter, "{tokens}"),
            Self::NoLimit => formatter.write_str("unlimited"),
        }
    }
}

impl OutputCapField {
    const fn top_level(field: &'static str) -> Self {
        Self {
            container: None,
            field,
            label: field,
            no_limit_up_to: None,
            ollama_no_limit_up_to: None,
        }
    }

    const fn nested(container: &'static str, field: &'static str, label: &'static str) -> Self {
        Self {
            container: Some(container),
            field,
            label,
            no_limit_up_to: None,
            ollama_no_limit_up_to: None,
        }
    }

    const fn no_limit_up_to(self, highest: i32) -> Self {
        Self {
            no_limit_up_to: Some(highest),
            ..self
        }
    }

    const fn ollama_no_limit_up_to(self, highest: i32) -> Self {
        Self {
            ollama_no_limit_up_to: Some(highest),
            ..self
        }
    }

    /// The highest number that `backend` reads as "no limit" in this field.
    fn highest_no_limit(&self, backend: CapBackend) -> Option<i32> {
        match backend {
            CapBackend::Any => self.no_limit_up_to,
            CapBackend::Ollama => self.ollama_no_limit_up_to.or(self.no_limit_up_to),
        }
    }

    pub fn container(&self) -> Option<&'static str> {
        self.container
    }

    pub fn field(&self) -> &'static str {
        self.field
    }

    /// The cap `request` carries in this field. `Err` is the field's path when
    /// the value is neither a non-negative integer nor a "no limit" number.
    pub fn read(&self, request: &Value, backend: CapBackend) -> Result<OutputCap, &'static str> {
        let holder = match self.container {
            Some(container) => request.get(container),
            None => Some(request),
        };
        self.parse(holder.and_then(|holder| holder.get(self.field)), backend)
    }

    /// [`Self::read`] for a value that was already looked up.
    pub fn parse(
        &self,
        value: Option<&Value>,
        backend: CapBackend,
    ) -> Result<OutputCap, &'static str> {
        if let Some(highest) = self.highest_no_limit(backend)
            && value
                .and_then(numeric_value)
                .is_some_and(|number| number <= f64::from(highest))
        {
            return Ok(OutputCap::NoLimit);
        }
        match parse_integer_control(value) {
            IntegerControl::Absent => Ok(OutputCap::Unset),
            IntegerControl::Value(tokens) => Ok(OutputCap::Tokens(tokens)),
            IntegerControl::Invalid => Err(self.label),
        }
    }

    /// Whether `backend` reads `tokens` in this field as a cap, and not as "no
    /// limit".
    pub fn can_express(&self, tokens: u64, backend: CapBackend) -> bool {
        self.highest_no_limit(backend)
            .is_none_or(|highest| i128::from(tokens) > i128::from(highest))
    }

    /// Replace the field's value with `tokens`. Returns whether the request
    /// has an object that can hold it.
    fn write(&self, request: &mut Value, tokens: u64) -> bool {
        let holder = match self.container {
            Some(container) => request.get_mut(container),
            None => Some(request),
        };
        let Some(holder) = holder.and_then(Value::as_object_mut) else {
            return false;
        };
        holder.insert(self.field.to_string(), Value::from(tokens));
        true
    }
}

/// Numbers in the spellings [`parse_integer_control`] reads: JSON numbers and
/// quoted ones.
fn numeric_value(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

/// The largest cap the request carries in any field. `Err` is the path of the
/// first field whose value cannot be read as a cap.
pub fn largest_output_cap(request: &Value, backend: CapBackend) -> Result<OutputCap, &'static str> {
    OUTPUT_CAP_FIELDS
        .iter()
        .try_fold(OutputCap::Unset, |largest, field| {
            field.read(request, backend).map(|cap| largest.max(cap))
        })
}

/// The largest number of output tokens the request names, or 0. Values that
/// name no number (absent, "no limit", or unreadable) are skipped.
pub fn requested_output_tokens(request: &Value) -> u64 {
    OUTPUT_CAP_FIELDS
        .iter()
        .filter_map(|field| match field.read(request, CapBackend::Any) {
            Ok(OutputCap::Tokens(tokens)) => Some(tokens),
            _ => None,
        })
        .max()
        .unwrap_or(0)
}

/// Lower every cap above `limit` to it, "no limit" included. A field that
/// cannot express `limit` keeps its value, so that a zero limit never turns
/// into "no limit". Returns whether the request changed.
pub fn clamp_output_caps(request: &mut Value, limit: u64, backend: CapBackend) -> bool {
    let mut modified = false;
    for field in OUTPUT_CAP_FIELDS {
        if field.can_express(limit, backend)
            && matches!(field.read(request, backend), Ok(cap) if cap.exceeds(limit))
        {
            modified |= field.write(request, limit);
        }
    }
    modified
}

/// Replace every "no limit" with `tokens` where the field can express it.
/// Returns whether the request changed.
pub fn replace_no_limit(request: &mut Value, tokens: u64, backend: CapBackend) -> bool {
    let mut modified = false;
    for field in OUTPUT_CAP_FIELDS {
        if field.can_express(tokens, backend)
            && field.read(request, backend) == Ok(OutputCap::NoLimit)
        {
            modified |= field.write(request, tokens);
        }
    }
    modified
}

/// The cap field named `field` in `container`, or in the request itself.
pub fn output_cap_field(container: Option<&str>, field: &str) -> Option<&'static OutputCapField> {
    OUTPUT_CAP_FIELDS
        .iter()
        .find(|cap| cap.field == field && cap.container == container)
}

/// The listed name of `container` when a cap sits in it.
pub fn output_cap_container(container: &str) -> Option<&'static str> {
    OUTPUT_CAP_FIELDS
        .iter()
        .filter_map(|cap| cap.container)
        .find(|name| *name == container)
}

/// The spelling of a member that `object` uses: the alternate one only when it
/// is present and the canonical one is not. Writing the other spelling beside
/// an existing one would set the same field twice.
pub fn spelling_in_use(
    object: &Map<String, Value>,
    [canonical, alternate]: [&'static str; 2],
) -> &'static str {
    if object.contains_key(alternate) && !object.contains_key(canonical) {
        alternate
    } else {
        canonical
    }
}
