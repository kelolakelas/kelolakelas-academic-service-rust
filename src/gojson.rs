//! Go `encoding/json` + gin `ShouldBindJSON` + go-playground validator emulation for the
//! KEL-262 write routes. Only the behaviour the Go handlers expose is reproduced: the
//! decode error text (first error wins), pointer/`null` semantics, case-insensitive field
//! matching, raw `json.RawMessage` bytes, and validator messages
//! `Key: 'T.F' Error:Field validation for 'F' failed on the 'tag' tag` joined by `\n`.

use std::collections::HashMap;

use serde_json::value::RawValue;
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::ops_routes::go_uuid;

pub type Raw = Box<RawValue>;

/// Decoded JSON object with Go field lookup (exact key first, then ASCII case-fold).
pub struct Obj {
    fields: HashMap<String, Raw>,
    ty: &'static str,
}

/// Bind failure: the message gin writes as the 400 body.
#[derive(Debug)]
pub struct BindError(pub String);

/// First decode error wins (Go `saveError`).
pub struct Decoder {
    pub error: Option<String>,
}

impl Decoder {
    pub fn new() -> Self {
        Self { error: None }
    }
    pub(crate) fn save(&mut self, message: String) {
        if self.error.is_none() {
            self.error = Some(message);
        }
    }
    pub fn finish(self) -> Result<(), BindError> {
        match self.error {
            Some(message) => Err(BindError(message)),
            None => Ok(()),
        }
    }
}

fn kind(raw: &str) -> &'static str {
    match raw.as_bytes().first() {
        Some(b'{') => "object",
        Some(b'[') => "array",
        Some(b'"') => "string",
        Some(b't' | b'f') => "bool",
        Some(b'n') => "null",
        _ => "number",
    }
}

fn syntax_message(body: &[u8], error: &serde_json::Error) -> String {
    if error.is_eof() {
        return "unexpected EOF".into();
    }
    // Go reports the offending byte; serde reports line/column of the same byte.
    let offset = body
        .split(|b| *b == b'\n')
        .take(error.line().saturating_sub(1))
        .map(|line| line.len() + 1)
        .sum::<usize>()
        + error.column().saturating_sub(1);
    match body.get(offset) {
        Some(byte) if byte.is_ascii_graphic() || *byte == b' ' => {
            format!(
                "invalid character '{}' looking for beginning of value",
                *byte as char
            )
        }
        _ => "invalid character looking for beginning of value".into(),
    }
}

/// gin `decodeJSON`: one value from the stream, trailing bytes ignored.
/// `Ok(None)` is a JSON `null` body (the struct stays zero-valued).
pub fn decode_body(body: &[u8], ty: &'static str, go_type: &str) -> Result<Option<Obj>, BindError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Err(BindError("EOF".into()));
    }
    let mut stream = serde_json::Deserializer::from_slice(body).into_iter::<Raw>();
    let raw = match stream.next() {
        Some(Ok(raw)) => raw,
        Some(Err(error)) => return Err(BindError(syntax_message(body, &error))),
        None => return Err(BindError("EOF".into())),
    };
    match kind(raw.get()) {
        "null" => Ok(None),
        "object" => object(&raw, ty)
            .map(Some)
            .ok_or_else(|| BindError("unexpected EOF".into())),
        other => Err(BindError(format!(
            "json: cannot unmarshal {other} into Go value of type {go_type}"
        ))),
    }
}

pub fn object(raw: &RawValue, ty: &'static str) -> Option<Obj> {
    serde_json::from_str::<HashMap<String, Raw>>(raw.get())
        .ok()
        .map(|fields| Obj { fields, ty })
}

impl Obj {
    pub fn get(&self, name: &str) -> Option<&RawValue> {
        if let Some(raw) = self.fields.get(name) {
            return Some(raw);
        }
        self.fields
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, raw)| raw.as_ref())
    }

    /// Present and not `null` (Go leaves pointers nil / values untouched on `null`).
    pub fn value(&self, name: &str) -> Option<&RawValue> {
        self.get(name).filter(|raw| raw.get() != "null")
    }

    fn mismatch(&self, d: &mut Decoder, name: &str, raw: &RawValue, go: &str) {
        let shown = match kind(raw.get()) {
            "number" => format!("number {}", raw.get()),
            other => other.to_string(),
        };
        d.save(format!(
            "json: cannot unmarshal {shown} into Go struct field {}.{name} of type {go}",
            self.ty
        ));
    }

    pub fn string(&self, d: &mut Decoder, name: &str) -> Option<String> {
        let raw = self.value(name)?;
        match serde_json::from_str::<String>(raw.get()) {
            Ok(text) => Some(text),
            Err(_) => {
                self.mismatch(d, name, raw, "string");
                None
            }
        }
    }

    pub fn boolean(&self, d: &mut Decoder, name: &str) -> Option<bool> {
        let raw = self.value(name)?;
        match raw.get() {
            "true" => Some(true),
            "false" => Some(false),
            _ => {
                self.mismatch(d, name, raw, "bool");
                None
            }
        }
    }

    /// Go integer field: rejects fractions/exponents and out-of-range values.
    pub fn int(&self, d: &mut Decoder, name: &str, go: &str, min: i64, max: i64) -> Option<i64> {
        let raw = self.value(name)?;
        match raw.get().parse::<i64>() {
            Ok(n) if (min..=max).contains(&n) => Some(n),
            _ => {
                self.mismatch(d, name, raw, go);
                None
            }
        }
    }

    pub fn uuid(&self, d: &mut Decoder, name: &str) -> Option<Uuid> {
        let raw = self.value(name)?;
        uuid_value(d, raw, || self.mismatch_text(name, raw, "uuid.UUID"))
    }

    fn mismatch_text(&self, name: &str, raw: &RawValue, go: &str) -> String {
        format!(
            "json: cannot unmarshal {} into Go struct field {}.{name} of type {go}",
            kind(raw.get()),
            self.ty
        )
    }

    pub fn time(&self, d: &mut Decoder, name: &str) -> Option<OffsetDateTime> {
        let raw = self.value(name)?;
        let Ok(text) = serde_json::from_str::<String>(raw.get()) else {
            d.save("Time.UnmarshalJSON: input is not a JSON string".into());
            return None;
        };
        match parse_rfc3339(&text) {
            Some(at) => Some(at),
            None => {
                // `Time.UnmarshalJSON` parses the literal between the quotes, escapes untouched.
                let literal = &raw.get()[1..raw.get().len() - 1];
                d.save(rfc3339_error(literal));
                None
            }
        }
    }

    /// Go `float64` field: a JSON number that `strconv.ParseFloat` accepts.
    pub fn float(&self, d: &mut Decoder, name: &str) -> Option<f64> {
        let raw = self.value(name)?;
        let parsed = if kind(raw.get()) == "number" {
            raw.get().parse::<f64>().ok().filter(|n| n.is_finite())
        } else {
            None
        };
        if parsed.is_none() {
            self.mismatch(d, name, raw, "float64");
        }
        parsed
    }

    /// `[]T` field: `None` when absent/null.
    pub fn array(&self, d: &mut Decoder, name: &str, go: &str) -> Option<Vec<Raw>> {
        let raw = self.value(name)?;
        match serde_json::from_str::<Vec<Raw>>(raw.get()) {
            Ok(items) => Some(items),
            Err(_) => {
                self.mismatch(d, name, raw, go);
                None
            }
        }
    }

    pub fn object(&self, d: &mut Decoder, name: &str, ty: &'static str, go: &str) -> Option<Obj> {
        let raw = self.value(name)?;
        match object(raw, ty) {
            Some(obj) => Some(obj),
            None => {
                self.mismatch(d, name, raw, go);
                None
            }
        }
    }

    /// `*json.RawMessage`: compacted raw bytes (Go `Marshal` compacts RawMessage).
    pub fn raw(&self, name: &str) -> Option<String> {
        self.value(name).map(|raw| compact(raw.get()))
    }
}

pub fn uuid_value(
    d: &mut Decoder,
    raw: &RawValue,
    mismatch: impl FnOnce() -> String,
) -> Option<Uuid> {
    if raw.get() == "null" {
        return Some(Uuid::nil());
    }
    let Ok(text) = serde_json::from_str::<String>(raw.get()) else {
        d.save(mismatch());
        return None;
    };
    match go_uuid(&text) {
        Some(id) => Some(id),
        None => {
            if matches!(text.len(), 32 | 36 | 38 | 45) {
                d.save("invalid UUID format".into());
            } else {
                d.save(format!("invalid UUID length: {}", text.len()));
            }
            None
        }
    }
}

/// `encoding/json.Compact` + the HTML escaping `json.Marshal` applies to RawMessage.
pub fn compact(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_string = false;
    let mut escaped = false;
    for ch in raw.chars() {
        if in_string {
            match ch {
                _ if escaped => {
                    escaped = false;
                    out.push(ch);
                }
                '\\' => {
                    escaped = true;
                    out.push(ch);
                }
                '"' => {
                    in_string = false;
                    out.push(ch);
                }
                '<' => out.push_str("\\u003c"),
                '>' => out.push_str("\\u003e"),
                '&' => out.push_str("\\u0026"),
                '\u{2028}' => out.push_str("\\u2028"),
                '\u{2029}' => out.push_str("\\u2029"),
                _ => out.push(ch),
            }
        } else if ch == '"' {
            in_string = true;
            out.push(ch);
        } else if !ch.is_ascii_whitespace() {
            out.push(ch);
        }
    }
    out
}

/// Go `json.Marshal` of a string (HTML-safe escaping).
pub fn go_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Validator error accumulator.
#[derive(Default)]
pub struct Violations(Vec<String>);

impl Violations {
    pub fn add(&mut self, key: &str, field: &str, tag: &str) {
        self.0.push(format!(
            "Key: '{key}' Error:Field validation for '{field}' failed on the '{tag}' tag"
        ));
    }
    pub fn finish(self) -> Result<(), BindError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(BindError(self.0.join("\n")))
        }
    }
}

pub fn runes(value: &str) -> usize {
    value.chars().count()
}

/// Go `time.Parse(time.RFC3339, s)` for the request-supplied instants.
pub fn parse_rfc3339(text: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(text, &Rfc3339).ok()
}

/// Go `time` package `quote` (used by `ParseError.Error`).
fn time_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        if ch as u32 >= 0x80 || (ch as u32) < 0x20 {
            let mut buf = [0u8; 4];
            for byte in ch.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("\\x{byte:02x}"));
            }
        } else {
            if ch == '"' || ch == '\\' {
                out.push('\\');
            }
            out.push(ch);
        }
    }
    out.push('"');
    out
}

const RFC3339_LAYOUT: &str = "2006-01-02T15:04:05Z07:00";

fn parse_error(value: &str, layout_elem: &str, value_elem: &str) -> String {
    format!(
        "parsing time {} as {}: cannot parse {} as {}",
        time_quote(value),
        time_quote(RFC3339_LAYOUT),
        time_quote(value_elem),
        time_quote(layout_elem)
    )
}

fn range_error(value: &str, message: &str) -> String {
    format!("parsing time {}{message}", time_quote(value))
}

/// Go `getnum`: one or two leading digits (`fixed` requires two).
fn getnum(s: &[u8], fixed: bool) -> Option<(i32, usize)> {
    let digit = |i: usize| s.get(i).is_some_and(u8::is_ascii_digit);
    if !digit(0) {
        return None;
    }
    if !digit(1) {
        return if fixed {
            None
        } else {
            Some((i32::from(s[0] - b'0'), 1))
        };
    }
    Some((i32::from(s[0] - b'0') * 10 + i32::from(s[1] - b'0'), 2))
}

fn days_in(month: i32, year: i32) -> i32 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The error `Time.UnmarshalJSON` reports for a JSON string that is not strict RFC 3339:
/// Go's layout walk of `time.Parse(RFC3339, ...)`, then the strict-only checks of
/// `parseStrictRFC3339`.
pub fn rfc3339_error(value: &str) -> String {
    let b = value.as_bytes();
    let mut rest: &[u8] = b;
    let text = |s: &[u8]| String::from_utf8_lossy(s).into_owned();
    let mut year = 0;
    let mut month = 0;
    let mut day = 0;
    // (prefix, std)
    let chunks = [
        ("", "2006"),
        ("-", "01"),
        ("-", "02"),
        ("T", "15"),
        (":", "04"),
        (":", "05"),
        ("", "Z07:00"),
    ];
    for (prefix, std) in chunks {
        if !rest.starts_with(prefix.as_bytes()) {
            return parse_error(value, prefix, &text(rest));
        }
        rest = &rest[prefix.len()..];
        let hold = rest;
        let bad = || parse_error(value, std, &text(hold));
        match std {
            "2006" => {
                if rest.len() < 4 || !rest[0].is_ascii_digit() {
                    return bad();
                }
                let Ok(y) = std::str::from_utf8(&rest[..4])
                    .unwrap_or("x")
                    .parse::<i32>()
                else {
                    return bad();
                };
                year = y;
                rest = &rest[4..];
            }
            "01" | "02" | "15" | "04" | "05" => {
                let Some((n, used)) = getnum(rest, std != "15") else {
                    return bad();
                };
                rest = &rest[used..];
                let (name, ok) = match std {
                    "01" => ("month", (1..=12).contains(&n)),
                    "02" => ("day", n >= 0),
                    "15" => ("hour", (0..24).contains(&n)),
                    "04" => ("minute", (0..60).contains(&n)),
                    _ => ("second", (0..60).contains(&n)),
                };
                if !ok {
                    return range_error(value, &format!(": {name} out of range"));
                }
                match std {
                    "01" => month = n,
                    "02" => day = n,
                    _ => {}
                }
                if std == "05"
                    && rest.len() >= 2
                    && matches!(rest[0], b'.' | b',')
                    && rest[1].is_ascii_digit()
                {
                    let mut n = 2;
                    while n < rest.len() && rest[n].is_ascii_digit() {
                        n += 1;
                    }
                    rest = &rest[n..];
                }
            }
            _ => {
                if rest.first() == Some(&b'Z') {
                    rest = &rest[1..];
                } else {
                    if rest.len() < 6 || rest[3] != b':' {
                        return bad();
                    }
                    let (Some((hr, 2)), Some((mm, 2))) =
                        (getnum(&rest[1..3], true), getnum(&rest[4..6], true))
                    else {
                        return bad();
                    };
                    if hr > 24 {
                        return range_error(value, ": time zone offset hour out of range");
                    }
                    if mm > 60 {
                        return range_error(value, ": time zone offset minute out of range");
                    }
                    if !matches!(rest[0], b'+' | b'-') {
                        return bad();
                    }
                    rest = &rest[6..];
                }
            }
        }
    }
    if !rest.is_empty() {
        return range_error(value, &format!(": extra text: {}", time_quote(&text(rest))));
    }
    if day < 1 || day > days_in(month, year) {
        return range_error(value, ": day out of range");
    }
    // Lenient Parse accepted it; parseStrictRFC3339's own checks.
    let num2 = |s: &[u8]| -> i32 {
        if s.len() >= 2 && s[0].is_ascii_digit() && s[1].is_ascii_digit() {
            i32::from(s[0] - b'0') * 10 + i32::from(s[1] - b'0')
        } else {
            -1
        }
    };
    let t = "2006-01-02T".len();
    if b.get(t + 1) == Some(&b':') {
        return parse_error(value, "15", &text(&b[t..t + 1]));
    }
    let secs = "2006-01-02T15:04:05".len();
    if b.len() > secs && b[secs] == b',' {
        return parse_error(value, ".", ",");
    }
    if b.last() != Some(&b'Z') {
        let tz = &b[b.len().saturating_sub(6)..];
        if num2(&b[b.len().saturating_sub(5)..]) >= 24 {
            return format!(
                "parsing time {} as {}: cannot parse {} as {}: timezone hour out of range",
                time_quote(value),
                time_quote(RFC3339_LAYOUT),
                time_quote(&text(tz)),
                time_quote("Z07:00")
            );
        }
        if num2(&b[b.len().saturating_sub(2)..]) >= 60 {
            return format!(
                "parsing time {} as {}: cannot parse {} as {}: timezone minute out of range",
                time_quote(value),
                time_quote(RFC3339_LAYOUT),
                time_quote(&text(tz)),
                time_quote("Z07:00")
            );
        }
    }
    parse_error(value, RFC3339_LAYOUT, value)
}

/// Go `time.Time.MarshalJSON` (RFC3339Nano, `Z` for a zero offset).
pub fn go_time(at: OffsetDateTime) -> String {
    let date = at.date();
    let mut out = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        date.year(),
        u8::from(date.month()),
        date.day(),
        at.hour(),
        at.minute(),
        at.second()
    );
    let nanos = at.nanosecond();
    if nanos != 0 {
        let fraction = format!("{nanos:09}");
        out.push('.');
        out.push_str(fraction.trim_end_matches('0'));
    }
    let offset = at.offset();
    if offset == UtcOffset::UTC {
        out.push('Z');
    } else {
        let (h, m, _) = offset.as_hms();
        let sign = if offset.is_negative() { '-' } else { '+' };
        out.push_str(&format!(
            "{sign}{:02}:{:02}",
            h.unsigned_abs(),
            m.unsigned_abs()
        ));
    }
    out
}

/// A `timestamp without time zone` column as Go reads it (UTC instant).
pub fn go_stamp(at: time::PrimitiveDateTime) -> String {
    go_time(at.assume_utc())
}

/// A `date` column as Go reads it (midnight UTC).
pub fn go_date(date: time::Date) -> String {
    go_time(date.midnight().assume_utc())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_errors_match_go() {
        assert_eq!(
            decode_body(b"{", "T", "domain.T").err().unwrap().0,
            "unexpected EOF"
        );
        assert_eq!(decode_body(b"", "T", "domain.T").err().unwrap().0, "EOF");
        assert_eq!(
            decode_body(b"[]", "T", "domain.T").err().unwrap().0,
            "json: cannot unmarshal array into Go value of type domain.T"
        );
        assert!(decode_body(b"null", "T", "domain.T").unwrap().is_none());
        assert!(
            decode_body(b"{} trailing", "T", "domain.T")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn field_lookup_folds_case() {
        let obj = decode_body(br#"{"NAME":"x"}"#, "T", "domain.T")
            .unwrap()
            .unwrap();
        let mut d = Decoder::new();
        assert_eq!(obj.string(&mut d, "name").as_deref(), Some("x"));
        assert!(d.finish().is_ok());
    }

    #[test]
    fn compact_and_strings_follow_go() {
        assert_eq!(
            compact(r#"{ "a" : [1, null, "<x>"] }"#),
            r#"{"a":[1,null,"\u003cx\u003e"]}"#
        );
        assert_eq!(go_string("a&b\u{0}"), "\"a\\u0026b\\u0000\"");
    }

    #[test]
    fn time_format_matches_go() {
        let at = parse_rfc3339("2040-01-02T00:00:00+07:00").unwrap();
        assert_eq!(go_time(at), "2040-01-02T00:00:00+07:00");
        let at = parse_rfc3339("2026-12-16T08:13:34.582051Z").unwrap();
        assert_eq!(go_time(at), "2026-12-16T08:13:34.582051Z");
    }
}
