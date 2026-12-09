//! Prompt-injection delimiters for untrusted text passed to an LLM.

use std::borrow::Cow;

/// Tag used by [`wrap_untrusted_text`] when the requested tag has no usable characters.
pub const DEFAULT_UNTRUSTED_TAG: &str = "untrusted_data";

fn sanitize_tag(tag: &str) -> String {
    let cleaned: String = tag
        .chars()
        .filter_map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                Some(ch.to_ascii_lowercase())
            } else if ch.is_whitespace() {
                Some('_')
            } else {
                None
            }
        })
        .collect();
    if cleaned.is_empty() {
        DEFAULT_UNTRUSTED_TAG.to_owned()
    } else {
        cleaned
    }
}

fn escape_closing_tag<'a>(text: &'a str, tag: &str) -> Cow<'a, str> {
    let needle = format!("</{tag}");
    let needle = needle.as_bytes();
    let bytes = text.as_bytes();
    if bytes.len() < needle.len() {
        return Cow::Borrowed(text);
    }

    let mut out: Option<String> = None;
    let mut copy_from = 0_usize;
    let mut search_from = 0_usize;

    while let Some(rel) = bytes
        .get(search_from..)
        .and_then(|rest| rest.iter().position(|&b| b == b'<'))
    {
        let start = search_from + rel;
        let Some(end) = start.checked_add(needle.len()) else {
            break;
        };
        let Some(candidate) = bytes.get(start..end) else {
            break;
        };
        if candidate.eq_ignore_ascii_case(needle) {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len() + 16));
            if let (Some(prefix), Some(tag_rest)) =
                (text.get(copy_from..start), text.get(start + 1..end))
            {
                buf.push_str(prefix);
                buf.push_str("&lt;");
                buf.push_str(tag_rest);
            }
            copy_from = end;
            search_from = end;
        } else {
            search_from = start + 1;
        }
    }

    match out {
        None => Cow::Borrowed(text),
        Some(mut buf) => {
            if let Some(tail) = text.get(copy_from..) {
                buf.push_str(tail);
            }
            Cow::Owned(buf)
        }
    }
}

/// Wraps untrusted text (file metadata, annotations, imported names) in
/// `<tag label="...">...</tag>` delimiters so an LLM treats it as data.
///
/// `tag` is reduced to lowercase ASCII letters, digits, `_`, and `-`. Any
/// embedded closing tag in `text` is escaped case-insensitively, and characters
/// that could break out of the `label` attribute are replaced with spaces.
#[must_use]
pub fn wrap_untrusted_text(tag: &str, label: &str, text: &str) -> String {
    let safe_tag = sanitize_tag(tag);
    let safe_label: String = label
        .chars()
        .map(|ch| match ch {
            '"' | '<' | '>' | '\r' | '\n' => ' ',
            other => other,
        })
        .collect();
    let safe_text = escape_closing_tag(text, &safe_tag);
    format!("<{safe_tag} label=\"{safe_label}\">{safe_text}</{safe_tag}>")
}
