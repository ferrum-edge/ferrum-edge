//! The text an XML parser hands to the application.
//!
//! XML can spell one text value in several pieces: comments and processing
//! instructions may stand anywhere inside it, and any part of it may be a CDATA
//! section. Every parser joins the pieces, so a rule that reads only the
//! document source sees a token cut in two that the application receives whole.
//! [`joined_xml_text`] rewrites the source the way the parser reads it, as one
//! more inspection view.
//!
//! The pass is lexical: element tags and character references stay in place
//! (the layered decoder resolves the references), nothing is validated, and a
//! document that is not well formed still yields a view. It never decides
//! whether a body is XML: the media type is client-controlled, so any request
//! text holding one of the three delimiters gets the view.

const COMMENT_OPEN: &str = "<!--";
const COMMENT_CLOSE: &str = "-->";
const CDATA_OPEN: &str = "<![CDATA[";
const CDATA_CLOSE: &str = "]]>";
const INSTRUCTION_OPEN: &str = "<?";
const INSTRUCTION_CLOSE: &str = "?>";
const DOCTYPE_OPEN: &str = "<!DOCTYPE";

/// `text` with comments and processing instructions removed and CDATA sections
/// replaced by their content, or `None` when it holds none of them.
///
/// Linear in `text`: once a closing delimiter is known to be missing from the
/// rest of the text, that construct is not searched for again. The result is
/// never longer than `text`.
pub(super) fn joined_xml_text(text: &str) -> Option<String> {
    if ![COMMENT_OPEN, CDATA_OPEN, INSTRUCTION_OPEN]
        .iter()
        .any(|open| memchr::memmem::find(text.as_bytes(), open.as_bytes()).is_some())
    {
        return None;
    }
    let mut joined = String::with_capacity(text.len());
    let mut rest = text;
    let mut comments = true;
    let mut cdata = true;
    let mut instructions = true;
    // A document type declaration stands only ahead of the root element. Its
    // literals may hold any delimiter as plain characters, so it is copied as
    // one piece.
    let mut prolog = true;
    while let Some(at) = rest.find('<') {
        let (before, markup) = rest.split_at(at);
        joined.push_str(before);
        if let Some(body) = markup.strip_prefix(COMMENT_OPEN).filter(|_| comments) {
            if let Some((_, after)) = body.split_once(COMMENT_CLOSE) {
                rest = after;
                continue;
            }
            comments = false;
        } else if let Some(body) = markup.strip_prefix(CDATA_OPEN).filter(|_| cdata) {
            if let Some((content, after)) = body.split_once(CDATA_CLOSE) {
                joined.push_str(content);
                rest = after;
                continue;
            }
            cdata = false;
        } else if let Some(body) = markup
            .strip_prefix(INSTRUCTION_OPEN)
            .filter(|_| instructions)
        {
            if let Some((_, after)) = body.split_once(INSTRUCTION_CLOSE) {
                rest = after;
                continue;
            }
            instructions = false;
        } else if std::mem::take(&mut prolog)
            && let Some(length) = document_type_length(markup)
        {
            let (declaration, after) = markup.split_at(length);
            joined.push_str(declaration);
            rest = after;
            continue;
        }
        // An ordinary tag, or a construct that never closes: plain text.
        let (delimiter, after) = markup.split_at(1);
        joined.push_str(delimiter);
        rest = after;
    }
    joined.push_str(rest);
    (joined.len() < text.len()).then_some(joined)
}

/// The byte length of the document type declaration `markup` starts with,
/// through its closing `>`; `None` when it starts with none or it never ends.
/// Quoted literals, comments and processing instructions inside it are skipped,
/// and a `>` inside the internal subset (`[...]`) does not end it.
fn document_type_length(markup: &str) -> Option<usize> {
    if !markup.starts_with(DOCTYPE_OPEN) {
        return None;
    }
    let bytes = markup.as_bytes();
    let mut index = DOCTYPE_OPEN.len();
    let mut internal_subset = false;
    while let Some(tail) = bytes.get(index..).filter(|tail| !tail.is_empty()) {
        let past = |open: &str, close: &str| {
            let body = tail.strip_prefix(open.as_bytes())?;
            Some(
                memchr::memmem::find(body, close.as_bytes())
                    .map(|end| open.len() + end + close.len()),
            )
        };
        match tail[0] {
            quote @ (b'"' | b'\'') => {
                index += memchr::memchr(quote, &tail[1..])? + 2;
                continue;
            }
            b'<' => {
                if let Some(length) = past(COMMENT_OPEN, COMMENT_CLOSE)
                    .or_else(|| past(INSTRUCTION_OPEN, INSTRUCTION_CLOSE))
                {
                    index += length?;
                    continue;
                }
            }
            b'[' => internal_subset = true,
            b']' => internal_subset = false,
            // ASCII, so the length is a character boundary.
            b'>' if !internal_subset => return Some(index + 1),
            _ => {}
        }
        index += 1;
    }
    None
}
