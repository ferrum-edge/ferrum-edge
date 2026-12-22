//! Which declared body encodings a plugin that reads UTF-8 can take at face
//! value.
//!
//! A body names its encoding in the `Content-Type` `charset` parameter, in an
//! XML declaration, or in a form's `_charset_` field, and the backend decodes it
//! accordingly. A plugin that reads the same bytes as UTF-8 judges the right
//! text only when both readings are the same:
//!
//! - UTF-8, or no declaration, always is;
//! - a charset that keeps every ASCII byte as it is (`iso-8859-1`,
//!   `windows-1252`, `gbk`, ...) is, for text that holds nothing but ASCII.
//!   Several HTTP client libraries label form fields and XML that way by default.
//!
//! A validator refuses everything else, including UTF-16 and the encodings that
//! write ASCII text in other bytes (UTF-7, ISO-2022, EBCDIC).

use super::mcp_jsonrpc::content_type_charset_is_utf8;

/// Refusal detail for [`content_type_reads_as_utf8`]. Fixed, so it never repeats
/// a byte of the request.
pub const UNSUPPORTED_CHARSET_DETAIL: &str =
    "Declared charset must be UTF-8, or ASCII-compatible with an ASCII-only body";

/// Refusal detail for [`xml_declaration_reads_as_utf8`].
pub const UNSUPPORTED_XML_ENCODING_DETAIL: &str = "Encoding in the XML declaration must be UTF-8, or ASCII-compatible with an ASCII-only document";

/// The form field that names the encoding of the other fields (RFC 7578
/// section 4.6, and the HTML form submission algorithm).
pub const FORM_CHARSET_FIELD: &str = "_charset_";

/// Whether `body` read as UTF-8 is the text its `Content-Type` declares.
///
/// Every `charset` parameter must be one plain `charset=<label>`. A parameter
/// that mentions `charset` in any other way counts as unreadable, because
/// parsers disagree on whether it declares one.
pub fn content_type_reads_as_utf8(content_type: &str, body: &[u8]) -> bool {
    let (media_type, parameters) = content_type.split_once(';').unwrap_or((content_type, ""));
    let mut ascii_compatible = true;
    for parameter in parameters.split(';') {
        if !mentions_charset(parameter) {
            continue;
        }
        let Some((name, value)) = parameter.split_once('=') else {
            return false;
        };
        if !name.trim().eq_ignore_ascii_case("charset") || mentions_charset(value) {
            return false;
        }
        ascii_compatible &= is_utf8_label(value) || is_ascii_compatible_label(value);
    }
    content_type_charset_is_utf8(content_type)
        || (ascii_compatible && text_is_ascii(media_type, body))
}

/// Whether text read as UTF-8 is the text its [`FORM_CHARSET_FIELD`] value
/// declares. `form` is the whole form body and `media_type` its media type.
pub fn form_charset_reads_as_utf8(label: &str, media_type: &str, form: &[u8]) -> bool {
    is_utf8_label(label) || (is_ascii_compatible_label(label) && text_is_ascii(media_type, form))
}

/// Whether an XML document read as UTF-8 is the text its own declaration
/// describes. A document without a declared encoding is UTF-8.
pub fn xml_declaration_reads_as_utf8(document: &str) -> bool {
    match read_xml_declaration(document.as_bytes()) {
        Ok(declaration) => declaration
            .and_then(|declaration| declaration.encoding)
            .is_none_or(|label| {
                is_utf8_label(label) || (is_ascii_compatible_label(label) && document.is_ascii())
            }),
        Err(_) => false,
    }
}

/// What an XML declaration says, and the document text after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlDeclaration<'a> {
    /// The `encoding` value, when the declaration names one.
    pub encoding: Option<&'a str>,
    /// Everything after the closing `?>`.
    pub rest: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlDeclarationError {
    /// The declaration does not follow the grammar, never ends, or is longer
    /// than `MAX_XML_DECLARATION_BYTES`.
    Malformed,
    /// The declaration names no usable encoding, or more than one.
    AmbiguousEncoding,
}

/// Longest declaration that is read. One that names a version, an encoding and
/// `standalone` stays well under 100 bytes.
const MAX_XML_DECLARATION_BYTES: usize = 1024;

/// Read the XML declaration at the start of `document`, after an optional UTF-8
/// byte order mark and whitespace. `Ok(None)` when there is none.
///
/// The target must be exactly `xml` followed by whitespace, so
/// `<?xml-stylesheet ...?>` is not a declaration.
pub fn read_xml_declaration(
    document: &[u8],
) -> Result<Option<XmlDeclaration<'_>>, XmlDeclarationError> {
    let mut start = document.trim_ascii_start();
    while let Some(after_mark) = start.strip_prefix(b"\xEF\xBB\xBF") {
        start = after_mark.trim_ascii_start();
    }
    let Some(attributes) = start
        .strip_prefix(b"<?xml")
        .filter(|after| after.first().is_some_and(|byte| byte.is_ascii_whitespace()))
    else {
        return Ok(None);
    };
    let window = attributes.len().min(MAX_XML_DECLARATION_BYTES);
    let mut cursor = &attributes[..window];
    let mut encoding = None;
    loop {
        cursor = cursor.trim_ascii_start();
        if let Some(after) = cursor.strip_prefix(b"?>") {
            return Ok(Some(XmlDeclaration {
                encoding,
                rest: &attributes[window - after.len()..],
            }));
        }
        let (name, value, after) =
            next_pseudo_attribute(cursor).ok_or(XmlDeclarationError::Malformed)?;
        cursor = after;
        if name.eq_ignore_ascii_case(b"encoding") {
            if encoding.is_some() || value.is_empty() {
                return Err(XmlDeclarationError::AmbiguousEncoding);
            }
            encoding = Some(value);
        }
    }
}

/// The `name = "value"` pair `text` starts with, and the text after it.
fn next_pseudo_attribute(text: &[u8]) -> Option<(&[u8], &str, &[u8])> {
    let name_len = text
        .iter()
        .take_while(|byte| {
            byte.is_ascii_alphanumeric() || matches!(**byte, b'_' | b':' | b'-' | b'.')
        })
        .count();
    let (name, after_name) = text.split_at(name_len);
    if name.is_empty() {
        return None;
    }
    let value = after_name
        .trim_ascii_start()
        .strip_prefix(b"=")?
        .trim_ascii_start();
    let (&quote, value) = value.split_first()?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let end = memchr::memchr(quote, value)?;
    let (value, after) = (&value[..end], &value[end + 1..]);
    // No value of a declaration holds markup. A quote that only closes past the
    // end of the declaration does.
    if value.iter().any(|byte| matches!(byte, b'<' | b'>' | b'?')) {
        return None;
    }
    Some((name, std::str::from_utf8(value).ok()?.trim(), after))
}

fn mentions_charset(text: &str) -> bool {
    text.as_bytes()
        .windows("charset".len())
        .any(|window| window.eq_ignore_ascii_case(b"charset"))
}

/// A label without the quotes and whitespace a parameter value may carry.
fn bare_label(value: &str) -> &str {
    let value = value.trim();
    value
        .strip_prefix('"')
        .and_then(|quoted| quoted.strip_suffix('"'))
        .unwrap_or(value)
        .trim()
}

fn is_utf8_label(value: &str) -> bool {
    let label = bare_label(value);
    label.eq_ignore_ascii_case("utf-8") || label.eq_ignore_ascii_case("utf8")
}

/// Charsets in which every ASCII byte is that ASCII character, wherever it
/// stands. `binary` declares no character encoding at all.
///
/// Shift_JIS is left out: some decoders read its `5C` and `7E` bytes as `¥`
/// and `‾`.
fn is_ascii_compatible_label(value: &str) -> bool {
    const LABELS: &[&str] = &[
        "us-ascii", "ascii", "latin1", "binary", "koi8-r", "koi8-u", "gb2312", "gbk", "gb18030",
        "big5", "euc-jp", "euc-kr",
    ];
    const NUMBERED_FAMILIES: &[&str] = &["iso-8859-", "windows-125", "cp125"];
    let label = bare_label(value);
    LABELS.iter().any(|known| label.eq_ignore_ascii_case(known))
        || NUMBERED_FAMILIES.iter().any(|family| {
            label
                .get(..family.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(family))
                && matches!(label.len() - family.len(), 1 | 2)
                && label[family.len()..]
                    .bytes()
                    .all(|byte| byte.is_ascii_digit())
        })
}

/// Whether `body` holds only ASCII text. A form also carries bytes as `%XX`,
/// which are decoded with the declared charset too.
fn text_is_ascii(media_type: &str, body: &[u8]) -> bool {
    body.is_ascii()
        && !(media_type
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            && body.windows(2).any(|pair| {
                pair[0] == b'%' && matches!(pair[1], b'8' | b'9' | b'a'..=b'f' | b'A'..=b'F')
            }))
}
