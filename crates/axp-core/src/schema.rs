//! JSON Schema validator for capability invocation parameters.
//!
//! Validates parameter payloads against JSON Schema 2020-12 and emits RFC 6901
//! JSON Pointer paths. Every assertion keyword is either enforced or refused:
//! [`check_schema`] returns an error for a keyword that validation does not
//! enforce, so a rule in a schema is never silently skipped. Refused keywords
//! include `unevaluatedProperties`, `unevaluatedItems`, `$dynamicRef`, and a
//! `$ref` that leaves the schema. `format` is an annotation, as in the
//! 2020-12 default dialect.

mod check;
mod pattern;

use std::borrow::Cow;
use std::collections::HashSet;

use serde_json::{Map, Number, Value};

use check::Patterns;

/// Maximum schema/instance nesting depth accepted by [`validate_schema`].
const MAX_VALIDATION_DEPTH: usize = 64;

/// Maximum number of subschema evaluations in one [`validate_schema`] call.
///
/// Combinators over recursive references otherwise take exponential time.
const MAX_VALIDATION_STEPS: usize = 4_000_000;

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

/// Check that validation enforces every keyword of `schema`.
///
/// [`ProviderRegistry::register`](crate::ProviderRegistry::register) runs this
/// for each capability. `field_path` of the error points into the schema.
/// Names that start with `x-` are accepted as annotations.
pub fn check_schema(schema: &Value) -> std::result::Result<(), SchemaValidationError> {
    check::check(schema).map(|_| ())
}

/// Validate `instance` against `schema`, reporting mismatches with RFC 6901
/// JSON Pointer paths.
///
/// A schema that [`check_schema`] refuses fails every instance.
pub fn validate_schema(
    schema: &Value,
    instance: &Value,
) -> std::result::Result<(), SchemaValidationError> {
    let patterns = check::check(schema).map_err(|e| {
        err(
            "",
            format!("invalid schema at `{}`: {}", e.field_path, e.message),
        )
    })?;
    let mut validator = Validator {
        root: schema,
        patterns,
        steps: 0,
        aborted: false,
    };
    validator.validate_at(schema, instance, "", 0)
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

/// State of one [`validate_schema`] call.
struct Validator<'s> {
    root: &'s Value,
    patterns: Patterns,
    steps: usize,
    /// A limit was hit. The error must reach the caller, also through `not` or `anyOf`.
    aborted: bool,
}

impl Validator<'_> {
    fn validate_at(
        &mut self,
        schema: &Value,
        instance: &Value,
        path: &str,
        depth: usize,
    ) -> std::result::Result<(), SchemaValidationError> {
        self.steps += 1;
        if depth > MAX_VALIDATION_DEPTH {
            self.aborted = true;
            return Err(err(
                path,
                format!("schema nesting depth exceeded limit of {MAX_VALIDATION_DEPTH}"),
            ));
        }
        if self.steps > MAX_VALIDATION_STEPS {
            self.aborted = true;
            return Err(err(
                path,
                format!("schema validation exceeded limit of {MAX_VALIDATION_STEPS} steps"),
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
        if let Some(expected) = obj.get("const")
            && !json_values_equal(expected, instance)
        {
            return Err(err(path, format!("value must be {expected}")));
        }

        validate_string_keywords(obj, instance, path)?;
        validate_number_keywords(obj, instance, path)?;
        if let Value::String(text) = instance
            && let Some(source) = obj.get("pattern").and_then(Value::as_str)
            && !self.pattern_matches(source, text)
        {
            return Err(err(
                path,
                format!("string does not match pattern `{source}`"),
            ));
        }

        if let Value::Object(instance_obj) = instance {
            self.validate_object_keywords(obj, instance_obj, path, depth)?;
        }
        if let Value::Array(instance_arr) = instance {
            self.validate_array_keywords(obj, instance_arr, path, depth)?;
        }

        self.validate_applicators(obj, instance, path, depth)
    }

    fn pattern_matches(&self, source: &str, text: &str) -> bool {
        // The schema check compiled every pattern. A missing one matches nothing.
        self.patterns
            .get(source)
            .is_some_and(|regex| regex.is_match(text))
    }

    /// Evaluate a schema whose mismatch is a normal outcome.
    ///
    /// Returns the mismatch as `Ok(Some(_))` and a hit limit as `Err(_)`.
    fn mismatch(
        &mut self,
        schema: &Value,
        instance: &Value,
        path: &str,
        depth: usize,
    ) -> std::result::Result<Option<SchemaValidationError>, SchemaValidationError> {
        match self.validate_at(schema, instance, path, depth) {
            Ok(()) => Ok(None),
            Err(error) if self.aborted => Err(error),
            Err(error) => Ok(Some(error)),
        }
    }

    /// `$ref`, `allOf`, `anyOf`, `oneOf`, `not` and `if`/`then`/`else`.
    fn validate_applicators(
        &mut self,
        schema_obj: &Map<String, Value>,
        instance: &Value,
        path: &str,
        depth: usize,
    ) -> std::result::Result<(), SchemaValidationError> {
        if let Some(reference) = schema_obj.get("$ref").and_then(Value::as_str) {
            let (_, target) =
                check::resolve_ref(self.root, reference).map_err(|message| err(path, message))?;
            self.validate_at(target, instance, path, depth + 1)?;
        }

        for schema in schema_list(schema_obj, "allOf") {
            self.validate_at(schema, instance, path, depth + 1)?;
        }

        let any_of = schema_list(schema_obj, "anyOf");
        if !any_of.is_empty() {
            let mut errors = Vec::with_capacity(any_of.len());
            for schema in any_of {
                match self.mismatch(schema, instance, path, depth + 1)? {
                    Some(error) => errors.push(error),
                    None => break,
                }
            }
            if errors.len() == any_of.len() {
                return Err(self.no_branch_error("anyOf", any_of, errors, instance, path));
            }
        }

        let one_of = schema_list(schema_obj, "oneOf");
        if !one_of.is_empty() {
            let mut errors = Vec::with_capacity(one_of.len());
            let mut matched = None;
            for (idx, schema) in one_of.iter().enumerate() {
                match (self.mismatch(schema, instance, path, depth + 1)?, matched) {
                    (Some(error), _) => errors.push(error),
                    (None, None) => matched = Some(idx),
                    (None, Some(first)) => {
                        return Err(err(
                            path,
                            format!(
                                "value matches `oneOf` schemas {first} and {idx}, not exactly one"
                            ),
                        ));
                    }
                }
            }
            if matched.is_none() {
                return Err(self.no_branch_error("oneOf", one_of, errors, instance, path));
            }
        }

        if let Some(schema) = schema_obj.get("not")
            && self.mismatch(schema, instance, path, depth + 1)?.is_none()
        {
            return Err(err(path, "value matches the schema in `not`"));
        }

        if let Some(condition) = schema_obj.get("if") {
            let keyword = match self.mismatch(condition, instance, path, depth + 1)? {
                None => "then",
                Some(_) => "else",
            };
            if let Some(schema) = schema_obj.get(keyword) {
                self.validate_at(schema, instance, path, depth + 1)?;
            }
        }
        Ok(())
    }

    /// Describe an instance that matches no branch.
    ///
    /// When a constant property such as `"action": {"const": "save"}` selects
    /// one branch, the error of that branch names the real mistake.
    fn no_branch_error(
        &self,
        keyword: &str,
        branches: &[Value],
        errors: Vec<SchemaValidationError>,
        instance: &Value,
        path: &str,
    ) -> SchemaValidationError {
        let mut selected = branches
            .iter()
            .zip(errors)
            .filter(|(branch, _)| self.is_selected_branch(branch, instance));
        match (selected.next(), selected.next()) {
            (Some((_, error)), None) => error,
            _ => err(
                path,
                format!(
                    "value matches none of the {} `{keyword}` schemas",
                    branches.len()
                ),
            ),
        }
    }

    fn is_selected_branch(&self, branch: &Value, instance: &Value) -> bool {
        let branch = match branch.get("$ref").and_then(Value::as_str) {
            Some(reference) => match check::resolve_ref(self.root, reference) {
                Ok((_, target)) => target,
                Err(_) => return false,
            },
            None => branch,
        };
        let Some(properties) = branch.get("properties").and_then(Value::as_object) else {
            return false;
        };
        let mut constants = properties
            .iter()
            .filter_map(|(name, schema)| {
                let constant = schema.get("const").or_else(|| {
                    match schema.get("enum").and_then(Value::as_array)?.as_slice() {
                        [only] => Some(only),
                        _ => None,
                    }
                })?;
                Some((name, constant))
            })
            .peekable();
        constants.peek().is_some()
            && constants.all(|(name, constant)| {
                instance
                    .get(name)
                    .is_some_and(|value| json_values_equal(constant, value))
            })
    }

    fn validate_object_keywords(
        &mut self,
        schema_obj: &Map<String, Value>,
        instance_obj: &Map<String, Value>,
        path: &str,
        depth: usize,
    ) -> std::result::Result<(), SchemaValidationError> {
        require_keys(schema_obj.get("required"), instance_obj, path)?;

        let count = instance_obj.len();
        if let Some(min) = count_keyword(schema_obj, "minProperties", path)?
            && count < min
        {
            return Err(err(
                path,
                format!("object has {count} properties, fewer than minProperties {min}"),
            ));
        }
        if let Some(max) = count_keyword(schema_obj, "maxProperties", path)?
            && count > max
        {
            return Err(err(
                path,
                format!("object has {count} properties, more than maxProperties {max}"),
            ));
        }

        if let Some(dependents) = schema_obj
            .get("dependentRequired")
            .and_then(Value::as_object)
        {
            for (key, required) in dependents {
                if instance_obj.contains_key(key) {
                    require_keys(Some(required), instance_obj, path)?;
                }
            }
        }
        if let Some(dependents) = schema_obj
            .get("dependentSchemas")
            .and_then(Value::as_object)
        {
            let instance = Value::Object(instance_obj.clone());
            for (key, schema) in dependents {
                if instance_obj.contains_key(key) {
                    self.validate_at(schema, &instance, path, depth + 1)?;
                }
            }
        }

        let props = schema_obj.get("properties").and_then(Value::as_object);
        let pattern_props = schema_obj
            .get("patternProperties")
            .and_then(Value::as_object);
        let additional = schema_obj.get("additionalProperties");
        let names = schema_obj.get("propertyNames");

        for (key, val) in instance_obj {
            let prop_path = child_path(path, key);
            if let Some(schema) = names {
                self.validate_at(schema, &Value::String(key.clone()), &prop_path, depth + 1)?;
            }
            let mut evaluated = false;
            if let Some(schema) = props.and_then(|map| map.get(key)) {
                evaluated = true;
                self.validate_at(schema, val, &prop_path, depth + 1)?;
            }
            for (source, schema) in pattern_props.into_iter().flatten() {
                if self.pattern_matches(source, key) {
                    evaluated = true;
                    self.validate_at(schema, val, &prop_path, depth + 1)?;
                }
            }
            match additional {
                Some(Value::Bool(false)) if !evaluated => {
                    return Err(err(
                        &prop_path,
                        format!("additional property `{key}` is not allowed"),
                    ));
                }
                Some(schema) if !evaluated => {
                    self.validate_at(schema, val, &prop_path, depth + 1)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn validate_array_keywords(
        &mut self,
        schema_obj: &Map<String, Value>,
        items_arr: &[Value],
        path: &str,
        depth: usize,
    ) -> std::result::Result<(), SchemaValidationError> {
        let len = items_arr.len();
        if let Some(min) = count_keyword(schema_obj, "minItems", path)?
            && len < min
        {
            return Err(err(
                path,
                format!("array length {len} is less than minItems {min}"),
            ));
        }
        if let Some(max) = count_keyword(schema_obj, "maxItems", path)?
            && len > max
        {
            return Err(err(
                path,
                format!("array length {len} exceeds maxItems {max}"),
            ));
        }

        if schema_obj.get("uniqueItems") == Some(&Value::Bool(true)) {
            let mut seen = HashSet::with_capacity(len);
            for (idx, item) in items_arr.iter().enumerate() {
                let mut key = String::new();
                write_canonical(item, &mut key);
                if !seen.insert(key) {
                    return Err(err(
                        &format!("{path}/{idx}"),
                        "array item repeats an earlier item",
                    ));
                }
            }
        }

        let prefix = schema_list(schema_obj, "prefixItems");
        for (idx, (schema, item)) in prefix.iter().zip(items_arr).enumerate() {
            self.validate_at(schema, item, &format!("{path}/{idx}"), depth + 1)?;
        }
        if let Some(schema) = schema_obj.get("items") {
            for (idx, item) in items_arr.iter().enumerate().skip(prefix.len()) {
                self.validate_at(schema, item, &format!("{path}/{idx}"), depth + 1)?;
            }
        }

        if let Some(schema) = schema_obj.get("contains") {
            let min = count_keyword(schema_obj, "minContains", path)?.unwrap_or(1);
            let max = count_keyword(schema_obj, "maxContains", path)?;
            let mut found = 0_usize;
            for (idx, item) in items_arr.iter().enumerate() {
                let item_path = format!("{path}/{idx}");
                if self
                    .mismatch(schema, item, &item_path, depth + 1)?
                    .is_none()
                {
                    found += 1;
                }
            }
            if found < min {
                return Err(err(
                    path,
                    format!("{found} items match `contains`, fewer than {min}"),
                ));
            }
            if let Some(max) = max.filter(|max| found > *max) {
                return Err(err(
                    path,
                    format!("{found} items match `contains`, more than maxContains {max}"),
                ));
            }
        }
        Ok(())
    }
}

fn schema_list<'v>(schema_obj: &'v Map<String, Value>, keyword: &str) -> &'v [Value] {
    schema_obj
        .get(keyword)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn count_keyword(
    schema_obj: &Map<String, Value>,
    keyword: &str,
    path: &str,
) -> std::result::Result<Option<usize>, SchemaValidationError> {
    schema_obj
        .get(keyword)
        .map(|value| parse_non_neg_usize(value, keyword, path))
        .transpose()
}

fn require_keys(
    required: Option<&Value>,
    instance_obj: &Map<String, Value>,
    path: &str,
) -> std::result::Result<(), SchemaValidationError> {
    let missing = required
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .find(|key| !instance_obj.contains_key(*key));
    match missing {
        Some(key) => Err(err(
            &child_path(path, key),
            format!("missing required property `{key}`"),
        )),
        None => Ok(()),
    }
}

/// Write `value` so that two values are equal JSON exactly when their text is equal.
fn write_canonical(value: &Value, out: &mut String) {
    // 2^100: every integral f64 below it converts to i128 without loss.
    const EXACT_LIMIT: f64 = 1_267_650_600_228_229_401_496_703_205_376.0;
    match value {
        Value::Number(n) => match n.as_f64() {
            Some(f) if !n.is_i64() && !n.is_u64() && f.fract() == 0.0 && f.abs() < EXACT_LIMIT => {
                out.push_str(&(f as i128).to_string());
            }
            _ => out.push_str(&n.to_string()),
        },
        Value::Array(items) => {
            out.push('[');
            for item in items {
                write_canonical(item, out);
                out.push(',');
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by_key(|(key, _)| *key);
            out.push('{');
            for (key, item) in entries {
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(item, out);
                out.push(',');
            }
            out.push('}');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn is_multiple_of(value: &Number, divisor: &Number) -> bool {
    let integer = |n: &Number| {
        n.as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from))
    };
    if let (Some(value), Some(divisor)) = (integer(value), integer(divisor)) {
        return divisor != 0 && value % divisor == 0;
    }
    let (Some(value), Some(divisor)) = (value.as_f64(), divisor.as_f64()) else {
        return false;
    };
    // Decimal steps such as 0.1 have no exact f64 form, so allow rounding error.
    let quotient = value / divisor;
    quotient.is_finite()
        && (quotient - quotient.round()).abs() <= 4.0 * f64::EPSILON * quotient.abs().max(1.0)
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

    if let Value::String(s) = instance
        && (min_len.is_some() || max_len.is_some())
    {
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
        if let Some(bound) = schema_obj.get("exclusiveMinimum") {
            let min = parse_f64_bound(bound, "exclusiveMinimum", path)?;
            if val <= min {
                return Err(err(
                    path,
                    format!("number {val} must be greater than {min}"),
                ));
            }
        }
        if let Some(bound) = schema_obj.get("exclusiveMaximum") {
            let max = parse_f64_bound(bound, "exclusiveMaximum", path)?;
            if val >= max {
                return Err(err(path, format!("number {val} must be less than {max}")));
            }
        }
        if let Some(Value::Number(divisor)) = schema_obj.get("multipleOf")
            && !is_multiple_of(n, divisor)
        {
            return Err(err(
                path,
                format!("number {val} is not a multiple of {divisor}"),
            ));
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

    /// Assert each instance, and the path of each refused one.
    fn assert_cases(schema: Value, valid: &[Value], invalid: &[(Value, &str)]) {
        for instance in valid {
            let result = validate_schema(&schema, instance);
            assert!(
                result.is_ok(),
                "{schema} must accept {instance}: {result:?}"
            );
        }
        for (instance, path) in invalid {
            let error = validate_schema(&schema, instance)
                .expect_err(&format!("{schema} must refuse {instance}"));
            assert_eq!(error.field_path, *path, "{schema} on {instance}");
        }
    }

    #[test]
    fn scalar_keywords_are_enforced() {
        assert_cases(
            json!({"const": 1}),
            &[json!(1), json!(1.0)],
            &[(json!(2), "")],
        );
        assert_cases(
            json!({"pattern": "^[a-z]+$"}),
            &[json!("abc"), json!(5)],
            &[(json!("ABC"), "")],
        );
        assert_cases(
            json!({"exclusiveMinimum": 0, "exclusiveMaximum": 1}),
            &[json!(0.5)],
            &[(json!(0), ""), (json!(1), "")],
        );
        assert_cases(
            json!({"multipleOf": 0.1}),
            &[json!(0.3), json!(1), json!(-0.7)],
            &[(json!(0.35), "")],
        );
        assert_cases(
            json!({"multipleOf": 3}),
            &[json!(9), json!(0), json!(6.0)],
            &[(json!(9_007_199_254_740_992_u64), "")],
        );
    }

    #[test]
    fn object_keywords_are_enforced() {
        assert_cases(
            json!({"minProperties": 1, "maxProperties": 2}),
            &[json!({"a": 1})],
            &[(json!({}), ""), (json!({"a": 1, "b": 2, "c": 3}), "")],
        );
        assert_cases(
            json!({"propertyNames": {"maxLength": 2}}),
            &[json!({"ab": 1})],
            &[(json!({"abc": 1}), "/abc")],
        );
        assert_cases(
            json!({
                "properties": {"id": true},
                "patternProperties": {"^n_": {"type": "number"}},
                "additionalProperties": false
            }),
            &[json!({"id": "x", "n_a": 1})],
            &[
                (json!({"n_a": "1"}), "/n_a"),
                (json!({"other": 1}), "/other"),
            ],
        );
        assert_cases(
            json!({
                "dependentRequired": {"card": ["address"]},
                "dependentSchemas": {"vip": {"properties": {"level": {"minimum": 3}}}}
            }),
            &[json!({"card": 1, "address": 2}), json!({"level": 1})],
            &[
                (json!({"card": 1}), "/address"),
                (json!({"vip": 1, "level": 1}), "/level"),
            ],
        );
    }

    #[test]
    fn array_keywords_are_enforced() {
        assert_cases(
            json!({"uniqueItems": true}),
            &[json!([1, "1", true, {"a": 1}, {"a": 2}])],
            &[
                (json!([1, 2, 1.0]), "/2"),
                (json!([{"a": 1, "b": 2}, {"b": 2.0, "a": 1}]), "/1"),
            ],
        );
        assert_cases(
            json!({"prefixItems": [{"type": "string"}], "items": {"type": "number"}}),
            &[json!(["a", 1]), json!([])],
            &[(json!([1]), "/0"), (json!(["a", "b"]), "/1")],
        );
        assert_cases(
            json!({"contains": {"const": 1}, "maxContains": 2}),
            &[json!([1]), json!([0, 1, 1])],
            &[(json!([]), ""), (json!([1, 1, 1]), "")],
        );
        assert_cases(
            json!({"contains": {"const": 1}, "minContains": 0}),
            &[json!([])],
            &[],
        );
    }

    #[test]
    fn combinators_are_enforced() {
        assert_cases(
            json!({"allOf": [{"minimum": 1}, {"maximum": 3}]}),
            &[json!(2)],
            &[(json!(0), ""), (json!(4), "")],
        );
        assert_cases(
            json!({"anyOf": [{"type": "string"}, {"minimum": 5}]}),
            &[json!("a"), json!(5)],
            &[(json!(1), "")],
        );
        assert_cases(
            json!({"oneOf": [{"multipleOf": 2}, {"multipleOf": 3}]}),
            &[json!(2), json!(3)],
            &[(json!(6), ""), (json!(5), "")],
        );
        assert_cases(
            json!({"not": {"type": "null"}}),
            &[json!(1)],
            &[(json!(null), "")],
        );
        assert_cases(
            json!({"if": {"type": "string"}, "then": {"minLength": 2}, "else": {"minimum": 2}}),
            &[json!("ab"), json!(2)],
            &[(json!("a"), ""), (json!(1), "")],
        );
    }

    #[test]
    fn a_constant_property_selects_the_branch_that_explains_the_error() {
        let schema = json!({
            "oneOf": [
                {"properties": {"action": {"enum": ["circle"]}, "radius": {"exclusiveMinimum": 0}},
                 "required": ["action", "radius"]},
                {"$ref": "#/$defs/line"}
            ],
            "$defs": {"line": {
                "properties": {"action": {"const": "line"}, "length": {"type": "number"}},
                "required": ["action", "length"]
            }}
        });
        assert_cases(
            schema,
            &[
                json!({"action": "circle", "radius": 1}),
                json!({"action": "line", "length": 1}),
            ],
            &[
                (json!({"action": "circle", "radius": 0}), "/radius"),
                (json!({"action": "line"}), "/length"),
                (json!({"action": "square"}), ""),
            ],
        );
    }

    #[test]
    fn recursive_references_are_enforced() {
        assert_cases(
            json!({
                "type": "object",
                "properties": {"value": {"type": "integer"}, "next": {"$ref": "#"}},
                "additionalProperties": false
            }),
            &[json!({"value": 1, "next": {"value": 2, "next": {}}})],
            &[(
                json!({"next": {"next": {"value": "x"}}}),
                "/next/next/value",
            )],
        );
    }

    #[test]
    fn limits_fail_closed_inside_negation() {
        let endless = json!({"not": {"$ref": "#"}});
        let error = validate_schema(&endless, &json!(1)).unwrap_err();
        assert!(error.message.contains("depth"), "{error}");

        let mut doubling = serde_json::Map::new();
        for level in 0..30 {
            let next = json!({"$ref": format!("#/$defs/l{}", level + 1)});
            doubling.insert(format!("l{level}"), json!({"allOf": [next, next]}));
        }
        doubling.insert("l30".to_owned(), json!(true));
        let exponential = json!({"not": {"$ref": "#/$defs/l0"}, "$defs": doubling});
        let error = validate_schema(&exponential, &json!(1)).unwrap_err();
        // Each level costs two depth units, so one of the two limits stops it.
        assert!(error.message.contains("exceeded limit"), "{error}");
    }

    #[test]
    fn an_unenforceable_schema_refuses_every_instance() {
        let error = validate_schema(&json!({"minLenght": 3}), &json!("abcd")).unwrap_err();
        assert!(error.message.contains("/minLenght"), "{error}");
    }
}
