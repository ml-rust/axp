//! Compiles JSON Schema `pattern` expressions (ECMA-262) with the linear-time `regex` crate.

use regex::{Regex, RegexBuilder};

/// Compiled size limit of one pattern, in bytes.
const MAX_COMPILED_BYTES: usize = 1 << 20;

/// ECMA-262 `WhiteSpace` and `LineTerminator`, as the body of a character class.
const SPACE: &str = r"\t\n\x0B\x0C\r \u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}";

/// Compile `pattern`, or say why it cannot be enforced.
pub(super) fn compile(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(&translate(pattern)?)
        .size_limit(MAX_COMPILED_BYTES)
        .build()
        .map_err(|err| match err {
            regex::Error::CompiledTooBig(limit) => {
                format!("the compiled pattern exceeds {limit} bytes")
            }
            _ => "the pattern has a syntax error or uses lookaround or a backreference".to_owned(),
        })
}

/// Rewrite the constructs that the `regex` crate reads differently from ECMA-262.
///
/// Without this, `\d` also accepts non-ASCII digits, so a pattern is weaker than
/// its author wrote it.
fn translate(pattern: &str) -> Result<String, String> {
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut in_class = false;
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                let escaped = chars.next().ok_or("the pattern ends with a single `\\`")?;
                match escaped {
                    'd' => out.push_str("[0-9]"),
                    'D' => out.push_str("[^0-9]"),
                    'w' => out.push_str("[0-9A-Za-z_]"),
                    'W' => out.push_str("[^0-9A-Za-z_]"),
                    's' => out.extend(["[", SPACE, "]"]),
                    'S' => out.extend(["[^", SPACE, "]"]),
                    'b' if in_class => out.push_str(r"\x08"),
                    'b' => out.push_str(r"(?-u:\b)"),
                    'B' if !in_class => out.push_str(r"(?-u:\B)"),
                    // `\<` and `\>` are word boundaries in the `regex` crate.
                    '<' | '>' => out.push(escaped),
                    _ => out.extend(['\\', escaped]),
                }
            }
            '[' if !in_class => {
                in_class = true;
                out.push('[');
                if chars.next_if_eq(&'^').is_some() {
                    out.push('^');
                }
                // ECMA-262 reads `[]` as a class that matches nothing.
                if chars.peek() == Some(&']') {
                    return Err("the pattern has an empty character class".to_owned());
                }
            }
            ']' if in_class => {
                in_class = false;
                out.push(']');
            }
            // The `regex` crate reads these as nested classes and set operations.
            '[' | '&' | '~' if in_class => out.extend(['\\', ch]),
            '-' if in_class && chars.peek() == Some(&'-') => {
                return Err("escape `--` inside a character class".to_owned());
            }
            '.' if !in_class => out.push_str(r"[^\n\r\u{2028}\u{2029}]"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, text: &str) -> bool {
        compile(pattern).expect(pattern).is_match(text)
    }

    #[test]
    fn shorthand_classes_follow_ecma_262() {
        assert!(matches(r"^\d+$", "0123"));
        assert!(!matches(r"^\d+$", "\u{0661}"));
        assert!(!matches(r"^\w$", "é"));
        assert!(matches(r"^[\w-]+$", "a_b-1"));
        assert!(matches(r"^[^\d]$", "x"));
        assert!(!matches(r"^[^\d]$", "1"));
        assert!(matches(r"^\s$", "\u{FEFF}"));
        assert!(!matches(r"^\s$", "\u{85}"));
        assert!(matches(r"^\S\D\W$", "ab-"));
        assert!(!matches(r"^.$", "\r"));
        assert!(matches(r"^.$", "é"));
        assert!(matches(r"\bcat\b", "a cat!"));
        assert!(!matches(r"\bcat\b", "concat"));
        assert!(matches(r"^\<a\/b\>$", "<a/b>"));
    }

    #[test]
    fn class_punctuation_is_literal() {
        assert!(matches(r"^[[&~]+$", "[&&~~"));
        assert!(!matches(r"^[a&&b]$", "c"));
        assert!(matches(r"^[a&&b]$", "a"));
    }

    #[test]
    fn unenforceable_patterns_are_refused() {
        for pattern in [
            r"(?=a)b",
            r"(?<!a)b",
            r"(a)\1",
            "(",
            "\\",
            "[]",
            "[^]",
            "[a--b]",
            "(a{1000}){1000}",
        ] {
            assert!(compile(pattern).is_err(), "{pattern}");
        }
    }
}
