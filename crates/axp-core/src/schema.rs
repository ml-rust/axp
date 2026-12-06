//! Zero-dependency JSON Schema validator for capability invocation parameters.
//!
//! Validates parameter payloads against a focused subset of JSON Schema 2020-12
//! (`true`/`false`, `type`, `enum`, `required`, `properties`,
//! `additionalProperties`, `minLength`, `maxLength`, `minimum`, `maximum`,
//! `items`, `minItems`, `maxItems`) and emits RFC 6901 JSON Pointer paths.

use std::borrow::Cow;

use serde_json::{Map, Number, Value};

/// Maximum schema/instance nesting depth accepted by [`validate_schema`].
const MAX_VALIDATION_DEPTH: usize = 64;

/// Structured validation error returned by [`validate_schema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaValidationError {
    /// RFC 6901 JSON Pointer to the failing value (`""` for the root).
    pub field_path: String,
    /// Human-readable reason for the validation failure.
    pub message: String,
}

impl std::fmt::Display for SchemaValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.field_path.is_empty() {
            write!(f, "schema validation failed at root: {}", self.message)
        } else {
            write!(
                f,
                "schema validation failed at `{}`: {}",
                self.field_path, self.message
            )
        }
    }
}

impl std::error::Error for SchemaValidationError {}

/// Validate `instance` against `schema`, reporting mismatches with RFC 6901
/// JSON Pointer paths.
pub fn validate_schema(
    schema: &Value,
    instance: &Value,
) -> std::result::Result<(), SchemaValidationError> {
    validate_at(schema, instance, "", 0)
}

fn err(field_path: &str, message: impl Into<String>) -> SchemaValidationError {
    SchemaValidationError {
        field_path: field_path.to_owned(),
        message: message.into(),
    }
}

fn escape_pointer_token(token: &str) -> Cow<'_, str> {
    if !token.contains(['~', '/']) {
        return Cow::Borrowed(token);
    }
    let mut out = String::with_capacity(token.len() + 4);
    for ch in token.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            _ => out.push(ch),
        }
    }
    Cow::Owned(out)
}

fn child_path(parent: &str, token: &str) -> String {
    let escaped = escape_pointer_token(token);
    format!("{parent}/{escaped}")
}

fn validate_at(
    schema: &Value,
    instance: &Value,
    path: &str,
    depth: usize,
) -> std::result::Result<(), SchemaValidationError> {
    if depth > MAX_VALIDATION_DEPTH {
        return Err(err(
            path,
            format!("schema nesting depth exceeded limit of {MAX_VALIDATION_DEPTH}"),
        ));
    }

    let obj = match schema {
        Value::Bool(true) => return Ok(()),
        Value::Bool(false) => {
            return Err(err(path, "schema is false (value is not allowed)"));
        }
        Value::Object(map) => map,
        _ => return Err(err(path, "schema must be a JSON object or boolean")),
    };

    if let Some(type_val) = obj.get("type") {
        validate_type(type_val, instance, path)?;
    }

    if let Some(enum_val) = obj.get("enum") {
        validate_enum(enum_val, instance, path)?;
    }

    validate_string_keywords(obj, instance, path)?;
    validate_number_keywords(obj, instance, path)?;

    if let Value::Object(instance_obj) = instance {
        validate_object_keywords(obj, instance_obj, path, depth)?;
    }

    if let Value::Array(instance_arr) = instance {
        validate_array_keywords(obj, instance_arr, path, depth)?;
    }

    Ok(())
}

fn validate_type(
    type_val: &Value,
    instance: &Value,
    path: &str,
) -> std::result::Result<(), SchemaValidationError> {
    match type_val {
        Value::String(expected) => {
            if !matches_json_type(instance, expected, path)? {
                return Err(err(
                    path,
                    format!(
                        "expected type `{expected}`, got `{}`",
                        json_type_name(instance)
                    ),
                ));
            }
        }
        Value::Array(allowed) => {
            let mut names = Vec::with_capacity(allowed.len());
            let mut matched = false;
            for item in allowed {
                let Some(name) = item.as_str() else {
                    return Err(err(path, "`type` array entries must be strings"));
                };
                if matches_json_type(instance, name, path)? {
                    matched = true;
                }
                names.push(name);
            }
            if !matched {
                return Err(err(
                    path,
                    format!(
                        "expected one of types [{}], got `{}`",
                        names.join(", "),
                        json_type_name(instance)
                    ),
                ));
            }
        }
        _ => {
            return Err(err(
                path,
                "`type` keyword must be a string or array of strings",
            ));
        }
    }
    Ok(())
}

fn matches_json_type(
    instance: &Value,
    expected: &str,
    path: &str,
) -> std::result::Result<bool, SchemaValidationError> {
    match expected {
        "null" => Ok(instance.is_null()),
        "boolean" => Ok(instance.is_boolean()),
        "string" => Ok(instance.is_string()),
        "number" => Ok(instance.is_number()),
        "integer" => Ok(matches!(instance, Value::Number(n) if is_json_integer(n))),
        "array" => Ok(instance.is_array()),
        "object" => Ok(instance.is_object()),
        _ => Err(err(path, format!("unknown JSON Schema type `{expected}`"))),
    }
}

fn is_json_integer(n: &Number) -> bool {
    n.is_i64()
        || n.is_u64()
        || n.as_f64()
            .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn validate_enum(
    enum_val: &Value,
    instance: &Value,
    path: &str,
) -> std::result::Result<(), SchemaValidationError> {
    let Some(variants) = enum_val.as_array() else {
        return Err(err(path, "`enum` keyword must be an array"));
    };
    if !variants
        .iter()
        .any(|candidate| json_values_equal(candidate, instance))
    {
        return Err(err(path, "value is not one of the allowed enum variants"));
    }
    Ok(())
}

fn json_values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => json_numbers_equal(x, y),
        (Value::Array(xs), Value::Array(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| json_values_equal(x, y))
        }
        (Value::Object(xm), Value::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| json_values_equal(xv, yv)))
        }
        _ => false,
    }
}

fn json_numbers_equal(x: &Number, y: &Number) -> bool {
    if let (Some(a), Some(b)) = (x.as_i64(), y.as_i64()) {
        return a == b;
    }
    if let (Some(a), Some(b)) = (x.as_u64(), y.as_u64()) {
        return a == b;
    }
    if (x.is_i64() || x.is_u64()) && (y.is_i64() || y.is_u64()) {
        return false;
    }
    if let (Some(i), Some(f)) = (x.as_i64(), y.as_f64()) {
        return float_equals_i64(f, i);
    }
    if let (Some(f), Some(i)) = (x.as_f64(), y.as_i64()) {
        return float_equals_i64(f, i);
    }
    if let (Some(u), Some(f)) = (x.as_u64(), y.as_f64()) {
        return float_equals_u64(f, u);
    }
    if let (Some(f), Some(u)) = (x.as_f64(), y.as_u64()) {
        return float_equals_u64(f, u);
    }
    match (x.as_f64(), y.as_f64()) {
        (Some(a), Some(b)) => a == b,
        _ => x == y,
    }
}

fn float_equals_i64(f: f64, i: i64) -> bool {
    // 2^63 as f64 is exact; i64 covers [-2^63, 2^63 - 1].
    const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
    f.is_finite() && f.fract() == 0.0 && (-TWO_POW_63..TWO_POW_63).contains(&f) && (f as i64) == i
}

fn float_equals_u64(f: f64, u: u64) -> bool {
    // 2^64 as f64 is exact; u64 covers [0, 2^64 - 1].
    const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;
    f.is_finite() && f.fract() == 0.0 && (0.0..TWO_POW_64).contains(&f) && (f as u64) == u
}

fn parse_non_neg_usize(
    value: &Value,
    keyword: &str,
    path: &str,
) -> std::result::Result<usize, SchemaValidationError> {
    let raw = match value {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u
            } else if let Some(f) = n
                .as_f64()
                .filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0)
            {
                const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;
                if f >= TWO_POW_64 {
                    return Err(err(path, format!("`{keyword}` exceeds range")));
                }
                f as u64
            } else {
                return Err(err(
                    path,
                    format!("`{keyword}` must be a non-negative integer"),
                ));
            }
        }
        _ => {
            return Err(err(
                path,
                format!("`{keyword}` must be a non-negative integer"),
            ));
        }
    };
    usize::try_from(raw).map_err(|_| err(path, format!("`{keyword}` exceeds usize range")))
}

fn parse_f64_bound(
    value: &Value,
    keyword: &str,
    path: &str,
) -> std::result::Result<f64, SchemaValidationError> {
    value
        .as_f64()
        .filter(|f| f.is_finite())
        .ok_or_else(|| err(path, format!("`{keyword}` must be a finite number")))
}

fn validate_string_keywords(
    schema_obj: &Map<String, Value>,
    instance: &Value,
    path: &str,
) -> std::result::Result<(), SchemaValidationError> {
    let min_len = schema_obj
        .get("minLength")
        .map(|v| parse_non_neg_usize(v, "minLength", path))
        .transpose()?;
    let max_len = schema_obj
        .get("maxLength")
        .map(|v| parse_non_neg_usize(v, "maxLength", path))
        .transpose()?;

    if let Value::String(s) = instance {
        if min_len.is_some() || max_len.is_some() {
            let count = s.chars().count();
            if let Some(min) = min_len.filter(|min| count < *min) {
                return Err(err(
                    path,
                    format!("string length {count} is less than minLength {min}"),
                ));
            }
            if let Some(max) = max_len.filter(|max| count > *max) {
                return Err(err(
                    path,
                    format!("string length {count} exceeds maxLength {max}"),
                ));
            }
        }
    }
    Ok(())
}

fn validate_number_keywords(
    schema_obj: &Map<String, Value>,
    instance: &Value,
    path: &str,
) -> std::result::Result<(), SchemaValidationError> {
    let min_num = schema_obj
        .get("minimum")
        .map(|v| parse_f64_bound(v, "minimum", path))
        .transpose()?;
    let max_num = schema_obj
        .get("maximum")
        .map(|v| parse_f64_bound(v, "maximum", path))
        .transpose()?;

    if let Value::Number(n) = instance {
        let val = n
            .as_f64()
            .ok_or_else(|| err(path, "number is outside finite f64 range"))?;
        if let Some(min) = min_num.filter(|min| val < *min) {
            return Err(err(
                path,
                format!("number {val} is less than minimum {min}"),
            ));
        }
        if let Some(max) = max_num.filter(|max| val > *max) {
            return Err(err(path, format!("number {val} exceeds maximum {max}")));
        }
    }
    Ok(())
}

fn validate_object_keywords(
    schema_obj: &Map<String, Value>,
    instance_obj: &Map<String, Value>,
    path: &str,
    depth: usize,
) -> std::result::Result<(), SchemaValidationError> {
    if let Some(req_val) = schema_obj.get("required") {
        let Some(required) = req_val.as_array() else {
            return Err(err(path, "`required` keyword must be an array"));
        };
        for item in required {
            let Some(key) = item.as_str() else {
                return Err(err(path, "`required` entries must be strings"));
            };
            if !instance_obj.contains_key(key) {
                return Err(err(
                    &child_path(path, key),
                    format!("missing required property `{key}`"),
                ));
            }
        }
    }

    let props = match schema_obj.get("properties") {
        Some(Value::Object(map)) => Some(map),
        Some(_) => return Err(err(path, "`properties` keyword must be an object")),
        None => None,
    };

    let additional = schema_obj.get("additionalProperties");
    match additional {
        Some(Value::Bool(_) | Value::Object(_)) | None => {}
        Some(_) => {
            return Err(err(
                path,
                "`additionalProperties` must be a boolean or schema object",
            ));
        }
    }

    for (key, val) in instance_obj {
        if let Some(prop_schema) = props.and_then(|map| map.get(key)) {
            let prop_path = child_path(path, key);
            validate_at(prop_schema, val, &prop_path, depth + 1)?;
        } else if let Some(add_schema) = additional {
            match add_schema {
                Value::Bool(true) => {}
                Value::Bool(false) => {
                    let prop_path = child_path(path, key);
                    return Err(err(
                        &prop_path,
                        format!("additional property `{key}` is not allowed"),
                    ));
                }
                Value::Object(_) => {
                    let prop_path = child_path(path, key);
                    validate_at(add_schema, val, &prop_path, depth + 1)?;
                }
                _ => {}
            }
        }
    }

    Ok(())
}

fn validate_array_keywords(
    schema_obj: &Map<String, Value>,
    items_arr: &[Value],
    path: &str,
    depth: usize,
) -> std::result::Result<(), SchemaValidationError> {
    if let Some(min_val) = schema_obj.get("minItems") {
        let min = parse_non_neg_usize(min_val, "minItems", path)?;
        if items_arr.len() < min {
            return Err(err(
                path,
                format!(
                    "array length {} is less than minItems {min}",
                    items_arr.len()
                ),
            ));
        }
    }

    if let Some(max_val) = schema_obj.get("maxItems") {
        let max = parse_non_neg_usize(max_val, "maxItems", path)?;
        if items_arr.len() > max {
            return Err(err(
                path,
                format!("array length {} exceeds maxItems {max}", items_arr.len()),
            ));
        }
    }

    if let Some(items_schema) = schema_obj.get("items") {
        match items_schema {
            Value::Bool(_) | Value::Object(_) => {
                for (idx, elem) in items_arr.iter().enumerate() {
                    let elem_path = format!("{path}/{idx}");
                    validate_at(items_schema, elem, &elem_path, depth + 1)?;
                }
            }
            _ => {
                return Err(err(path, "`items` must be a boolean or schema object"));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn boolean_and_empty_schemas() {
        assert!(validate_schema(&json!(true), &json!({"a": 1})).is_ok());
        assert!(validate_schema(&json!(true), &json!(null)).is_ok());
        assert!(validate_schema(&json!({}), &json!("anything")).is_ok());

        let err = validate_schema(&json!(false), &json!(1)).unwrap_err();
        assert_eq!(err.field_path, "");
    }

    #[test]
    fn type_validation_single_and_union() {
        assert!(validate_schema(&json!({"type": "object"}), &json!({})).is_ok());
        assert!(validate_schema(&json!({"type": "array"}), &json!([])).is_ok());
        assert!(validate_schema(&json!({"type": "string"}), &json!("ok")).is_ok());
        assert!(validate_schema(&json!({"type": "boolean"}), &json!(true)).is_ok());
        assert!(validate_schema(&json!({"type": "null"}), &json!(null)).is_ok());
        assert!(validate_schema(&json!({"type": "number"}), &json!(1.5)).is_ok());
        assert!(validate_schema(&json!({"type": "number"}), &json!(3)).is_ok());
        assert!(validate_schema(&json!({"type": "integer"}), &json!(3)).is_ok());
        assert!(validate_schema(&json!({"type": "integer"}), &json!(3.0)).is_ok());

        let int_err = validate_schema(&json!({"type": "integer"}), &json!(3.5)).unwrap_err();
        assert_eq!(int_err.field_path, "");

        let union = json!({"type": ["string", "null"], "minLength": 2});
        assert!(validate_schema(&union, &json!(null)).is_ok());
        assert!(validate_schema(&union, &json!("ok")).is_ok());
        assert!(validate_schema(&union, &json!("x")).is_err());
        assert!(validate_schema(&union, &json!(42)).is_err());
    }

    #[test]
    fn enum_validation() {
        let schema = json!({"enum": ["fast", "exact", 1, null]});
        assert!(validate_schema(&schema, &json!("fast")).is_ok());
        assert!(validate_schema(&schema, &json!(1)).is_ok());
        assert!(validate_schema(&schema, &json!(1.0)).is_ok());
        assert!(validate_schema(&schema, &json!(null)).is_ok());

        let err = validate_schema(&schema, &json!("slow")).unwrap_err();
        assert_eq!(err.field_path, "");
    }

    #[test]
    fn string_min_and_max_length_use_char_count() {
        let schema = json!({"type": "string", "minLength": 2, "maxLength": 3});
        // Multi-byte UTF-8 chars: 2 chars, 8 bytes.
        assert!(validate_schema(&schema, &json!("🦀🦀")).is_ok());
        assert!(validate_schema(&schema, &json!("🦀")).is_err());
        assert!(validate_schema(&schema, &json!("🦀🦀🦀🦀")).is_err());
    }

    #[test]
    fn number_minimum_and_maximum() {
        let schema = json!({"type": "number", "minimum": -2.5, "maximum": 10.0});
        assert!(validate_schema(&schema, &json!(-2.5)).is_ok());
        assert!(validate_schema(&schema, &json!(10)).is_ok());
        assert!(validate_schema(&schema, &json!(-2.6)).is_err());
        assert!(validate_schema(&schema, &json!(10.1)).is_err());
    }

    #[test]
    fn nested_rfc6901_pointer_for_array_items_and_escaping() {
        let schema = json!({
            "type": "object",
            "properties": {
                "mesh": {
                    "type": "object",
                    "properties": {
                        "elements": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 4,
                            "items": { "type": "integer", "minimum": 0 }
                        }
                    },
                    "required": ["elements"]
                }
            },
            "required": ["mesh"]
        });

        let err = validate_schema(
            &schema,
            &json!({
                "mesh": {
                    "elements": [1, -3]
                }
            }),
        )
        .unwrap_err();
        assert_eq!(err.field_path, "/mesh/elements/1");

        let min_items_err = validate_schema(
            &schema,
            &json!({
                "mesh": {
                    "elements": []
                }
            }),
        )
        .unwrap_err();
        assert_eq!(min_items_err.field_path, "/mesh/elements");

        let max_items_err = validate_schema(
            &schema,
            &json!({
                "mesh": {
                    "elements": [1, 2, 3, 4, 5]
                }
            }),
        )
        .unwrap_err();
        assert_eq!(max_items_err.field_path, "/mesh/elements");

        let escaped_schema = json!({
            "type": "object",
            "properties": {
                "a/b": {
                    "type": "object",
                    "properties": {
                        "c~d": { "type": "string" }
                    },
                    "required": ["c~d"]
                }
            }
        });
        let escaped_err = validate_schema(
            &escaped_schema,
            &json!({
                "a/b": {
                    "c~d": 123
                }
            }),
        )
        .unwrap_err();
        assert_eq!(escaped_err.field_path, "/a~1b/c~0d");
    }

    #[test]
    fn additional_properties_bool_and_subschema() {
        let strict = json!({
            "type": "object",
            "properties": {
                "name": {"type": "string"}
            },
            "required": ["name"],
            "additionalProperties": false
        });
        assert!(validate_schema(&strict, &json!({"name": "ok"})).is_ok());

        let missing = validate_schema(&strict, &json!({})).unwrap_err();
        assert_eq!(missing.field_path, "/name");

        let extra = validate_schema(&strict, &json!({"name": "ok", "extra": 1})).unwrap_err();
        assert_eq!(extra.field_path, "/extra");

        let typed_additional = json!({
            "type": "object",
            "properties": {
                "name": {"type": "string"}
            },
            "additionalProperties": {"type": "integer"}
        });
        assert!(validate_schema(&typed_additional, &json!({"name": "ok", "count": 5})).is_ok());
        let bad_additional =
            validate_schema(&typed_additional, &json!({"name": "ok", "count": "five"}))
                .unwrap_err();
        assert_eq!(bad_additional.field_path, "/count");
    }
}
