//! Shortened form of a JSON record that is larger than its sink accepts.
//!
//! A log sink bounds the bytes of one record, but the length of a record
//! depends on the request it describes. Refusing an oversized record would
//! leave a served request without a log line, so the sinks write a shortened
//! record instead: long strings are cut, entries that no longer fit are left
//! out, and [`TRUNCATED_FIELDS_KEY`] at the end of the record names every
//! top-level field that lost something.
//!
//! The value is serialized a second time through a [`Formatter`] that applies
//! the limits while it writes, so nothing is buffered beyond the limit and the
//! same code serves the plain summaries and the `log_schema` projections. The
//! first serialization of a record that fits is untouched.

use std::cell::RefCell;
use std::io;

use serde::Serialize;
use serde_json::ser::{CharEscape, CompactFormatter, Formatter};

/// Root key added to a shortened record. Its value lists the root fields that
/// were cut or left out, in record order; a trailing `"..."` means that further
/// fields were, whose names had no room.
pub const TRUNCATED_FIELDS_KEY: &str = "truncated_fields";

/// Smallest limit a record is shortened to. A smaller one cannot hold the
/// identity, route, status and timing of a request next to the marker.
pub const MIN_SHORTENED_RECORD_BYTES: usize = 256;

/// Longest escaped object key kept in a shortened record. Schema keys are far
/// shorter; an entry with a longer key is left out.
const MAX_KEY_BYTES: usize = 256;

/// Smallest per-value limit, so that ids, timestamps and IP addresses stay
/// whole even in the smallest shortened record.
const MIN_VALUE_BYTES: usize = 64;

/// Bytes kept free for closing brackets and the marker, before the names.
const MARKER_OVERHEAD_BYTES: usize = 48;

/// Serialize `value` within `max_bytes`, shortening it where needed.
///
/// `Ok(None)` when `max_bytes` is below [`MIN_SHORTENED_RECORD_BYTES`] or the
/// value is not a JSON object, which has no place for the marker.
pub(crate) fn shorten_json_record<T: Serialize + ?Sized>(
    value: &T,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, serde_json::Error> {
    if max_bytes < MIN_SHORTENED_RECORD_BYTES {
        return Ok(None);
    }
    let record = RefCell::new(ShortRecord::new(max_bytes));
    let mut serializer =
        serde_json::Serializer::with_formatter(ScalarWriter(&record), ShortFormatter(&record));
    value.serialize(&mut serializer)?;
    Ok(record.into_inner().finish())
}

/// One open object or array.
struct Container {
    /// Length of the record before the current entry, comma included.
    entry_start: usize,
    has_entries: bool,
}

struct ShortRecord {
    bytes: Vec<u8>,
    max_bytes: usize,
    /// Entries stop here; the rest is kept for closing brackets and the marker.
    entry_limit: usize,
    value_limit: usize,
    names_limit: usize,
    containers: Vec<Container>,
    /// Depth of the entry being left out, while one is.
    skip_depth: Option<usize>,
    in_key: bool,
    string_start: usize,
    string_cut: bool,
    /// Escaped key of the current root entry. Kept apart from `bytes`, because
    /// a left-out entry is still named in the marker.
    root_key: Vec<u8>,
    root_key_too_long: bool,
    root_entry_cut: bool,
    cut_names: Vec<u8>,
    more_names: bool,
    complete: bool,
}

impl ShortRecord {
    fn new(max_bytes: usize) -> Self {
        let reserve = (max_bytes / 4).min(512);
        Self {
            bytes: Vec::with_capacity(max_bytes.min(4_096)),
            max_bytes,
            entry_limit: max_bytes - reserve,
            value_limit: (max_bytes / 32).max(MIN_VALUE_BYTES),
            names_limit: reserve.saturating_sub(MARKER_OVERHEAD_BYTES),
            containers: Vec::with_capacity(4),
            skip_depth: None,
            in_key: false,
            string_start: 0,
            string_cut: false,
            root_key: Vec::new(),
            root_key_too_long: false,
            root_entry_cut: false,
            cut_names: Vec::new(),
            more_names: false,
            complete: false,
        }
    }

    fn finish(self) -> Option<Vec<u8>> {
        (self.complete && self.bytes.len() <= self.max_bytes).then_some(self.bytes)
    }

    fn at_root(&self) -> bool {
        self.containers.len() == 1
    }

    /// Append part of an entry, or leave the entry out when it does not fit.
    fn push(&mut self, part: &[u8]) {
        if self.skip_depth.is_some() {
            return;
        }
        if part.len() > self.entry_limit.saturating_sub(self.bytes.len()) {
            self.omit_entry();
        } else {
            self.bytes.extend_from_slice(part);
        }
    }

    /// Remove the innermost open entry and ignore the rest of it.
    fn omit_entry(&mut self) {
        if let Some(container) = self.containers.last() {
            self.bytes.truncate(container.entry_start);
        }
        self.skip_depth = Some(self.containers.len());
        self.root_entry_cut = true;
    }

    fn open(&mut self, bracket: u8) {
        self.push(&[bracket]);
        self.containers.push(Container {
            entry_start: self.bytes.len(),
            has_entries: false,
        });
    }

    fn close(&mut self, bracket: u8) {
        let root_object = self.at_root() && bracket == b'}';
        let closed = self.containers.pop();
        if self.skip_depth.is_some() {
            return;
        }
        if root_object {
            self.push_marker(closed.is_some_and(|container| container.has_entries));
            self.complete = true;
        }
        // Closing brackets use the reserve: every opened container is closed.
        self.bytes.push(bracket);
    }

    fn push_marker(&mut self, has_entries: bool) {
        if self.cut_names.is_empty() && !self.more_names {
            return;
        }
        if has_entries {
            self.bytes.push(b',');
        }
        self.bytes.push(b'"');
        self.bytes
            .extend_from_slice(TRUNCATED_FIELDS_KEY.as_bytes());
        self.bytes.extend_from_slice(b"\":[");
        self.bytes.extend_from_slice(&self.cut_names);
        if self.more_names {
            if !self.cut_names.is_empty() {
                self.bytes.push(b',');
            }
            self.bytes.extend_from_slice(b"\"...\"");
        }
        self.bytes.push(b']');
    }

    fn begin_entry(&mut self) {
        if self.at_root() {
            self.root_key.clear();
            self.root_key_too_long = false;
            self.root_entry_cut = false;
        }
        if self.skip_depth.is_some() {
            return;
        }
        let entry_start = self.bytes.len();
        let mut needs_comma = false;
        if let Some(container) = self.containers.last_mut() {
            container.entry_start = entry_start;
            needs_comma = container.has_entries;
        }
        if needs_comma {
            self.push(b",");
        }
    }

    fn end_entry(&mut self) {
        let depth = self.containers.len();
        match self.skip_depth {
            Some(skipped) if skipped == depth => self.skip_depth = None,
            Some(_) => {}
            None => {
                if let Some(container) = self.containers.last_mut() {
                    container.has_entries = true;
                }
            }
        }
        if self.at_root() && self.root_entry_cut {
            self.name_cut_field();
        }
    }

    fn name_cut_field(&mut self) {
        let separator = usize::from(!self.cut_names.is_empty());
        let needed = self.root_key.len() + 2 + separator;
        if self.root_key_too_long || needed > self.names_limit.saturating_sub(self.cut_names.len())
        {
            self.more_names = true;
            return;
        }
        if separator == 1 {
            self.cut_names.push(b',');
        }
        self.cut_names.push(b'"');
        self.cut_names.extend_from_slice(&self.root_key);
        self.cut_names.push(b'"');
    }

    fn end_key(&mut self) {
        self.in_key = false;
        // The marker's own name is taken: a record never carries a key twice.
        if self.at_root()
            && self.skip_depth.is_none()
            && self.root_key == TRUNCATED_FIELDS_KEY.as_bytes()
        {
            self.omit_entry();
        }
    }

    fn note_root_key(&mut self, part: &[u8]) {
        if !self.in_key || !self.at_root() || self.root_key_too_long {
            return;
        }
        if part.len() > MAX_KEY_BYTES.saturating_sub(self.root_key.len()) {
            self.root_key_too_long = true;
        } else {
            self.root_key.extend_from_slice(part);
        }
    }

    fn begin_string(&mut self) {
        self.push(b"\"");
        self.string_start = self.bytes.len();
        self.string_cut = false;
    }

    /// Append `part` of the open string. An escape sequence arrives as one
    /// part and is kept or dropped whole; plain text is cut on a character
    /// boundary.
    fn push_string_part(&mut self, part: &[u8], text: Option<&str>) {
        self.note_root_key(part);
        if self.skip_depth.is_some() || self.string_cut {
            return;
        }
        let limit = if self.in_key {
            MAX_KEY_BYTES
        } else {
            self.value_limit
        };
        let room = limit.saturating_sub(self.bytes.len() - self.string_start);
        if part.len() <= room {
            self.push(part);
            return;
        }
        if self.in_key {
            self.omit_entry();
            return;
        }
        if let Some(text) = text {
            self.push(&part[..text.floor_char_boundary(room)]);
            if self.skip_depth.is_some() {
                return;
            }
        }
        self.string_cut = true;
        self.root_entry_cut = true;
        self.drop_partial_secret();
    }

    /// Cutting a string can split an externally resolved secret, which the
    /// redaction of finished records matches only as a whole.
    fn drop_partial_secret(&mut self) {
        let text = &self.bytes[self.string_start..];
        let keep = crate::secrets::len_without_partial_secret(text);
        if keep < text.len() {
            let end = self.string_start + escaped_boundary(text, keep);
            self.bytes.truncate(end);
        }
    }
}

/// Largest length up to `limit` that ends neither inside a character nor
/// inside an escape sequence of `text`, the escaped body of a JSON string.
fn escaped_boundary(text: &[u8], limit: usize) -> usize {
    let mut index = 0;
    while index < limit
        && let Some(&byte) = text.get(index)
    {
        let unit = match byte {
            b'\\' if text.get(index + 1) == Some(&b'u') => 6,
            b'\\' => 2,
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xFF => 4,
            _ => 1,
        };
        if index + unit > limit {
            break;
        }
        index += unit;
    }
    index
}

/// Receives what [`ShortFormatter`] leaves to the defaults: numbers, booleans
/// and null. Never fails; limits are applied by leaving entries out.
struct ScalarWriter<'a>(&'a RefCell<ShortRecord>);

impl io::Write for ScalarWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut record = self.0.borrow_mut();
        record.note_root_key(bytes);
        record.push(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Every borrow of the shared record ends inside the method that takes it, so
/// two of them never overlap.
struct ShortFormatter<'a>(&'a RefCell<ShortRecord>);

impl Formatter for ShortFormatter<'_> {
    fn begin_string<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.0.borrow_mut().begin_string();
        Ok(())
    }

    fn end_string<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.0.borrow_mut().push(b"\"");
        Ok(())
    }

    fn write_string_fragment<W: ?Sized + io::Write>(
        &mut self,
        _writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        self.0
            .borrow_mut()
            .push_string_part(fragment.as_bytes(), Some(fragment));
        Ok(())
    }

    fn write_char_escape<W: ?Sized + io::Write>(
        &mut self,
        _writer: &mut W,
        char_escape: CharEscape,
    ) -> io::Result<()> {
        // The longest escape sequence is `\u00XX`.
        let mut buffer = [0_u8; 8];
        let mut unused = &mut buffer[..];
        CompactFormatter.write_char_escape(&mut unused, char_escape)?;
        let length = 8 - unused.len();
        self.0
            .borrow_mut()
            .push_string_part(&buffer[..length], None);
        Ok(())
    }

    fn begin_array<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.0.borrow_mut().open(b'[');
        Ok(())
    }

    fn end_array<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.0.borrow_mut().close(b']');
        Ok(())
    }

    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        _writer: &mut W,
        _first: bool,
    ) -> io::Result<()> {
        self.0.borrow_mut().begin_entry();
        Ok(())
    }

    fn end_array_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.0.borrow_mut().end_entry();
        Ok(())
    }

    fn begin_object<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.0.borrow_mut().open(b'{');
        Ok(())
    }

    fn end_object<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.0.borrow_mut().close(b'}');
        Ok(())
    }

    fn begin_object_key<W: ?Sized + io::Write>(
        &mut self,
        _writer: &mut W,
        _first: bool,
    ) -> io::Result<()> {
        let mut record = self.0.borrow_mut();
        record.begin_entry();
        record.in_key = true;
        Ok(())
    }

    fn end_object_key<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.0.borrow_mut().end_key();
        Ok(())
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.0.borrow_mut().push(b":");
        Ok(())
    }

    fn end_object_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.0.borrow_mut().end_entry();
        Ok(())
    }
}
