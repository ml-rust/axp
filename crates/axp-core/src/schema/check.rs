//! Checks that every keyword of a capability schema is one that validation enforces.

use std::collections::{HashMap, HashSet};

use regex::Regex;
use serde_json::{Map, Value};

use super::{MAX_VALIDATION_DEPTH, SchemaValidationError, child_path, err, pattern};

/// Compiled `pattern` and `patternProperties` expressions, keyed by their source.
pub(super) type Patterns = HashMap<String, Regex>;

/// Largest count that every platform can hold.
const MAX_COUNT: f64 = u32::MAX as f64;

/// What the value of a keyword must look like.
enum Shape {
    /// No assertion. Any value is accepted and ignored.
    Annotation,
    Any,
    Bool,
    Number,
    PositiveNumber,
    Count,
    Strings,
    Array,
    Type,
    Pattern,
    Schema,
    Schemas,
    SchemaMap,
    PatternMap,
    StringsMap,
    Definitions,
    Ref,
    RootOnly,
}

fn shape_of(keyword: &str) -> Option<Shape> {
    Some(match keyword {
        "title" | "description" | "default" | "example" | "examples" | "deprecated"
        | "readOnly" | "writeOnly" | "$comment" | "$schema" | "format" | "contentEncoding"
        | "contentMediaType" | "contentSchema" => Shape::Annotation,
        "const" => Shape::Any,
        "uniqueItems" => Shape::Bool,
        "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" => Shape::Number,
        "multipleOf" => Shape::PositiveNumber,
        "minLength" | "maxLength" | "minItems" | "maxItems" | "minProperties" | "maxProperties"
        | "minContains" | "maxContains" => Shape::Count,
        "required" => Shape::Strings,
        "enum" => Shape::Array,
        "type" => Shape::Type,
        "pattern" => Shape::Pattern,
        "additionalProperties"
        | "propertyNames"
        | "items"
        | "contains"
        | "not"
        | "if"
        | "then"
        | "else" => Shape::Schema,
        "allOf" | "anyOf" | "oneOf" | "prefixItems" => Shape::Schemas,
        "properties" | "dependentSchemas" => Shape::SchemaMap,
        "patternProperties" => Shape::PatternMap,
        "dependentRequired" => Shape::StringsMap,
        "$defs" | "definitions" => Shape::Definitions,
        "$ref" => Shape::Ref,
        "$id" => Shape::RootOnly,
        _ if keyword.starts_with("x-") => Shape::Annotation,
        _ => return None,
    })
}

/// Check `root` and return its compiled patterns.
///
/// `field_path` of the error is the JSON Pointer of the keyword inside the schema.
/// Definitions are checked when a `$ref` reaches them.
pub(super) fn check(root: &Value) -> Result<Patterns, SchemaValidationError> {
    let mut checker = Checker {
        root,
        patterns: Patterns::new(),
        seen_refs: HashSet::new(),
        pending_refs: Vec::new(),
    };
    checker.schema(root, "", 0)?;
    while let Some((pointer, schema)) = checker.pending_refs.pop() {
        checker.schema(schema, &pointer, 0)?;
    }
    Ok(checker.patterns)
}

/// Resolve a `$ref` to a JSON Pointer and its target inside `root`.
pub(super) fn resolve_ref<'s>(
    root: &'s Value,
    reference: &str,
) -> Result<(String, &'s Value), String> {
    let fragment = reference
        .strip_prefix('#')
        .ok_or_else(|| format!("`$ref` `{reference}` must point inside the same schema"))?;
    let pointer = percent_decode(fragment)
        .ok_or_else(|| format!("`$ref` `{reference}` has an invalid percent escape"))?;
    let target = root
        .pointer(&pointer)
        .ok_or_else(|| format!("`$ref` `{reference}` points to nothing"))?;
    Ok((pointer, target))
}

fn percent_decode(raw: &str) -> Option<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut rest = raw.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let high = char::from(*tail.first()?).to_digit(16)?;
            let low = char::from(*tail.get(1)?).to_digit(16)?;
            out.push(u8::try_from(high * 16 + low).ok()?);
            rest = &tail[2..];
        } else {
            out.push(byte);
            rest = tail;
        }
    }
    String::from_utf8(out).ok()
}

struct Checker<'s> {
    root: &'s Value,
    patterns: Patterns,
    seen_refs: HashSet<String>,
    pending_refs: Vec<(String, &'s Value)>,
}

impl<'s> Checker<'s> {
    fn schema(
        &mut self,
        schema: &'s Value,
        path: &str,
        depth: usize,
    ) -> Result<(), SchemaValidationError> {
        if depth > MAX_VALIDATION_DEPTH {
            return Err(err(
                path,
                format!("schema nesting depth exceeded limit of {MAX_VALIDATION_DEPTH}"),
            ));
        }
        let map = match schema {
            Value::Bool(_) => return Ok(()),
            Value::Object(map) => map,
            _ => return Err(err(path, "schema must be a JSON object or boolean")),
        };
        for (keyword, value) in map {
            self.keyword(keyword, value, &child_path(path, keyword), path, depth)?;
        }
        Ok(())
    }

    fn keyword(
        &mut self,
        keyword: &str,
        value: &'s Value,
        path: &str,
        parent: &str,
        depth: usize,
    ) -> Result<(), SchemaValidationError> {
        let Some(shape) = shape_of(keyword) else {
            return Err(err(
                path,
                format!(
                    "AXP cannot enforce the keyword `{keyword}`. Remove it, or prefix it with `x-` if it is only a note"
                ),
            ));
        };
        let expect = |ok: bool, what: &str| {
            if ok {
                Ok(())
            } else {
                Err(err(path, format!("`{keyword}` must be {what}")))
            }
        };
        match shape {
            Shape::Annotation | Shape::Any => Ok(()),
            Shape::Bool => expect(value.is_boolean(), "a boolean"),
            Shape::Number => expect(finite(value).is_some(), "a finite number"),
            Shape::PositiveNumber => expect(
                finite(value).is_some_and(|n| n > 0.0),
                "a number greater than 0",
            ),
            Shape::Count => expect(
                finite(value).is_some_and(|n| n.fract() == 0.0 && (0.0..=MAX_COUNT).contains(&n)),
                "an integer from 0 to 4294967295",
            ),
            Shape::Strings => expect(is_strings(value), "an array of strings"),
            Shape::Array => expect(value.is_array(), "an array"),
            Shape::Type => expect(
                match value {
                    Value::String(name) => is_type_name(name),
                    Value::Array(names) => {
                        !names.is_empty()
                            && names.iter().all(|n| n.as_str().is_some_and(is_type_name))
                    }
                    _ => false,
                },
                "a JSON Schema type name or a non-empty array of them",
            ),
            Shape::Pattern => {
                let Some(source) = value.as_str() else {
                    return expect(false, "a string");
                };
                self.pattern(source, path)
            }
            Shape::Schema => self.schema(value, path, depth + 1),
            Shape::Schemas => {
                let Some(schemas) = value.as_array().filter(|list| !list.is_empty()) else {
                    return expect(false, "a non-empty array of schemas");
                };
                for (idx, schema) in schemas.iter().enumerate() {
                    self.schema(schema, &format!("{path}/{idx}"), depth + 1)?;
                }
                Ok(())
            }
            Shape::SchemaMap => {
                let Some(schemas) = value.as_object() else {
                    return expect(false, "an object of schemas");
                };
                self.schema_map(schemas, path, depth)
            }
            Shape::PatternMap => {
                let Some(schemas) = value.as_object() else {
                    return expect(false, "an object of schemas");
                };
                for source in schemas.keys() {
                    self.pattern(source, &child_path(path, source))?;
                }
                self.schema_map(schemas, path, depth)
            }
            Shape::StringsMap => expect(
                value
                    .as_object()
                    .is_some_and(|map| map.values().all(is_strings)),
                "an object of string arrays",
            ),
            Shape::Definitions => expect(value.is_object(), "an object of schemas"),
            Shape::Ref => {
                let Some(reference) = value.as_str() else {
                    return expect(false, "a string");
                };
                let (pointer, target) =
                    resolve_ref(self.root, reference).map_err(|message| err(path, message))?;
                if self.seen_refs.insert(pointer.clone()) {
                    self.pending_refs.push((pointer, target));
                }
                Ok(())
            }
            Shape::RootOnly => expect(parent.is_empty(), "at the root of the schema"),
        }
    }

    fn schema_map(
        &mut self,
        schemas: &'s Map<String, Value>,
        path: &str,
        depth: usize,
    ) -> Result<(), SchemaValidationError> {
        for (name, schema) in schemas {
            self.schema(schema, &child_path(path, name), depth + 1)?;
        }
        Ok(())
    }

    fn pattern(&mut self, source: &str, path: &str) -> Result<(), SchemaValidationError> {
        if !self.patterns.contains_key(source) {
            let regex = pattern::compile(source).map_err(|message| err(path, message))?;
            self.patterns.insert(source.to_owned(), regex);
        }
        Ok(())
    }
}

fn finite(value: &Value) -> Option<f64> {
    value.as_f64().filter(|n| n.is_finite())
}

fn is_strings(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().all(Value::is_string))
}

fn is_type_name(name: &str) -> bool {
    matches!(
        name,
        "null" | "boolean" | "string" | "number" | "integer" | "array" | "object"
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn unenforceable_keywords_are_refused_with_their_location() {
        for (schema, path) in [
            (json!({"minLenght": 3}), "/minLenght"),
            (
                json!({"properties": {"a/b": {"nullable": true}}}),
                "/properties/a~1b/nullable",
            ),
            (
                json!({"unevaluatedProperties": false}),
                "/unevaluatedProperties",
            ),
            (json!({"items": [{"type": "string"}]}), "/items"),
            (json!({"exclusiveMinimum": true}), "/exclusiveMinimum"),
            (json!({"multipleOf": 0}), "/multipleOf"),
            (json!({"type": "int"}), "/type"),
            (json!({"pattern": "(?=a)"}), "/pattern"),
            (
                json!({"patternProperties": {"(": true}}),
                "/patternProperties/(",
            ),
            (json!({"anyOf": []}), "/anyOf"),
            (json!({"$ref": "https://example.test/a.json"}), "/$ref"),
            (json!({"$ref": "#/$defs/missing"}), "/$ref"),
            (
                json!({"properties": {"a": {"$id": "b"}}}),
                "/properties/a/$id",
            ),
            (
                json!({"$ref": "#/$defs/a", "$defs": {"a": {"bogus": 1}}}),
                "/$defs/a/bogus",
            ),
        ] {
            let error = check(&schema).expect_err("schema must be refused");
            assert_eq!(error.field_path, path, "{schema}");
        }
    }

    #[test]
    fn annotations_and_recursive_references_are_accepted() {
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.test/tree",
            "title": "Tree",
            "format": "uuid",
            "x-unit": "mm",
            "$ref": "#/$defs/my%20node",
            "$defs": {"my node": {"properties": {"next": {"$ref": "#"}}}}
        });
        assert!(check(&schema).is_ok());
    }
}
