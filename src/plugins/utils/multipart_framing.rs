//! Exact `multipart/*` framing, shared by every plugin that reads a multipart
//! body and then forwards the original bytes.
//!
//! RFC 2046 leaves room for transport padding, a preamble, and an epilogue, and
//! deployed parsers add their own leniency: some accept a delimiter line opened
//! by a bare LF or CR, some find the boundary in the middle of a line, and some
//! ignore whatever follows it. Each of those forms makes one parser start a new
//! part where another still reads content. A plugin that validates a body it
//! does not rewrite cannot pick one reading, so [`MultipartScanner`] accepts
//! only the framing all of them agree on and refuses the rest.

/// A recognized boundary delimiter *line*.
pub(crate) struct DelimiterLine {
    /// Offset of the first `-` of `--boundary`.
    pub(crate) line_start: usize,
    /// Offset just past the delimiter line, i.e. past its terminating CRLF (or
    /// at end of input for a closing delimiter that ends the body).
    pub(crate) next: usize,
    pub(crate) closing: bool,
}

/// The boundary token occurs somewhere other than on an exact delimiter line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InexactFraming;

/// Classify what follows `--boundary` on a line it opens.
///
/// Returns how many bytes the line occupies after the boundary token plus
/// whether this is the closing delimiter, or `None` when anything else follows
/// the token. The caller refuses the whole package on `None`; the line is never
/// skipped as payload.
///
/// Framing is exact CRLF and nothing else. RFC 2046 transport padding is
/// deliberately *not* accepted, on a part delimiter or on the close-delimiter:
/// a padded line is precisely the construct one parser treats as framing and
/// another as payload. Skipping it would frame the package from a later
/// delimiter while a padding-tolerant backend frames it from this one, so it
/// fails closed instead of choosing a reading the backend may not share.
fn delimiter_tail(rest: &[u8]) -> Option<(usize, bool)> {
    let Some(after_dashes) = rest.strip_prefix(b"--") else {
        // A part delimiter line ends in exactly CRLF and nothing else.
        return rest.starts_with(b"\r\n").then_some((2, false));
    };
    // Close-delimiter. RFC 2046 allows an epilogue after its CRLF, and allows
    // the body to simply end here.
    if after_dashes.starts_with(b"\r\n") {
        return Some((4, true));
    }
    if after_dashes.is_empty() {
        return Some((2, true));
    }
    None
}

/// A line-anchored scanner over one body's delimiter lines.
///
/// A delimiter line exists only at the very start of the body or immediately
/// after a CRLF, and the boundary token may appear nowhere else. An unanchored
/// byte-substring search would read a delimiter out of a part's own content.
/// Skipping a mid-line token as payload is not safe either: several widely
/// deployed parsers find the first delimiter without requiring it to open a
/// line, or match the token inside a part body, so a mid-line token in the
/// preamble or in a part frames different parts for them than CRLF framing
/// does.
///
/// Every boundary token is therefore decided, never skipped. After CRLF (or at
/// the body start) it must be an exact delimiter line; anywhere else —
/// mid-line, or opened by a bare LF or a bare CR — it refuses the body.
/// RFC 2046 already requires generators to choose a boundary that does not
/// occur in the encapsulated material, and generated boundaries (random UUIDs
/// or hex) never do in practice.
pub(crate) struct MultipartScanner<'a> {
    bytes: &'a [u8],
    dash_boundary: Vec<u8>,
}

impl<'a> MultipartScanner<'a> {
    pub(crate) fn new(bytes: &'a [u8], boundary: &str) -> Self {
        Self {
            bytes,
            dash_boundary: format!("--{boundary}").into_bytes(),
        }
    }

    /// The next delimiter line at or after `from`, or `Ok(None)` when the body
    /// has none left.
    ///
    /// Fails closed on the first boundary token that is not an exact delimiter
    /// line: a padded or otherwise non-CRLF tail, a token that does not open a
    /// line, or a line opened by a bare LF or bare CR. Each call stops at the
    /// first token it finds, so the work across a whole body is one forward
    /// pass bounded by the caller's part ceiling. `memchr::memmem` keeps that
    /// pass linear whatever boundary the client chose.
    pub(crate) fn next_from(&self, from: usize) -> Result<Option<DelimiterLine>, InexactFraming> {
        let Some(offset) = self.find_from(from) else {
            return Ok(None);
        };
        let line_start = from + offset;
        let before = self.bytes.get(..line_start).ok_or(InexactFraming)?;
        if !before.is_empty() && !before.ends_with(b"\r\n") {
            return Err(InexactFraming);
        }
        let after_boundary = line_start + self.dash_boundary.len();
        let rest = self.bytes.get(after_boundary..).ok_or(InexactFraming)?;
        let (tail_len, closing) = delimiter_tail(rest).ok_or(InexactFraming)?;
        Ok(Some(DelimiterLine {
            line_start,
            next: after_boundary + tail_len,
            closing,
        }))
    }

    /// Whether the boundary token occurs anywhere in `bytes[from..]`, anchored
    /// or not. Used for the epilogue, where any boundary-shaped bytes are
    /// ambiguous rather than ignorable.
    pub(crate) fn boundary_occurs_after(&self, from: usize) -> bool {
        self.find_from(from).is_some()
    }

    fn find_from(&self, from: usize) -> Option<usize> {
        memchr::memmem::find(self.bytes.get(from..)?, &self.dash_boundary)
    }
}

/// Whether `name` is an RFC 2231 extended or continuation form (`name*`,
/// `name*0`, `name*0*`, ...) of one of `bases`, compared case-insensitively.
///
/// Ferrum reads only the plain form, while parsers that implement RFC 2231
/// decode the extended form and let it replace or supply the plain value. A
/// request carrying one would be framed, typed, or named differently by such a
/// backend, so callers refuse it rather than ignore it.
pub(crate) fn is_extended_parameter_for(name: &str, bases: &[&str]) -> bool {
    let Some((base, _)) = name.split_once('*') else {
        return false;
    };
    bases.iter().any(|known| base.eq_ignore_ascii_case(known))
}

/// Whether a part's `Content-Transfer-Encoding` leaves its bytes as they are.
///
/// Any other value (`base64`, `quoted-printable`, an extension token) makes a
/// backend that honors the header decode content the plugin did not see.
pub(crate) fn transfer_encoding_is_identity(value: &str) -> bool {
    let value = value.trim();
    ["7bit", "8bit", "binary"]
        .iter()
        .any(|identity| value.eq_ignore_ascii_case(identity))
}
