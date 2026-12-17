//! Reads the `params` of a hot method straight from the request text.
//!
//! One pass keeps scalar members as slices of the request, so a valid request builds no
//! `serde_json::Value` tree. The reader accepts a request only when the strict `1.x` rules
//! in [`crate::strict_validate::METHODS`] accept it and no field name repeats. It returns `None`
//! for everything else: an invalid request, a repeated name, or a `0.2.0` request that the older
//! rules allow. The caller then takes the general path, which owns every error message and every
//! `0.2.0` rule. A request that both paths accept yields the same typed request, so the two
//! paths answer alike.

use std::borrow::Cow;
use std::fmt;

use axp_core::RuntimeCapability;
use axp_proto::{Capability, MAX_SAFE_INTEGER};
use serde::Deserialize;
use serde::de::value::{MapAccessDeserializer, SeqAccessDeserializer};
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use serde_json::value::RawValue;

use crate::strict_validate::{Field, MethodSpec, Ty, is_extension_key, spec_for};

/// Most members that the reader keeps. The largest method has 11 fields. A request with
/// more members goes the general way. Members named `x-…` are skipped and never count.
const MAX_MEMBERS: usize = 12;

/// A member value. Scalars borrow from the request. Arrays, objects and numbers that are not
/// a plain `u64` are owned.
enum Raw<'a> {
    Str(Cow<'a, str>),
    U64(u64),
    Bool(bool),
    Null,
    Other(Value),
}

impl Raw<'_> {
    fn into_value(self) -> Value {
        match self {
            Raw::Str(text) => Value::String(text.into_owned()),
            Raw::U64(number) => Value::from(number),
            Raw::Bool(flag) => Value::Bool(flag),
            Raw::Null => Value::Null,
            Raw::Other(value) => value,
        }
    }
}

struct RawVisitor;

impl<'de> Visitor<'de> for RawVisitor {
    type Value = Raw<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_borrowed_str<E: de::Error>(self, text: &'de str) -> Result<Raw<'de>, E> {
        Ok(Raw::Str(Cow::Borrowed(text)))
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Raw<'de>, E> {
        Ok(Raw::Str(Cow::Owned(text.to_owned())))
    }

    fn visit_string<E: de::Error>(self, text: String) -> Result<Raw<'de>, E> {
        Ok(Raw::Str(Cow::Owned(text)))
    }

    fn visit_u64<E: de::Error>(self, number: u64) -> Result<Raw<'de>, E> {
        Ok(Raw::U64(number))
    }

    fn visit_i64<E: de::Error>(self, number: i64) -> Result<Raw<'de>, E> {
        Ok(Raw::Other(Value::from(number)))
    }

    fn visit_f64<E: de::Error>(self, number: f64) -> Result<Raw<'de>, E> {
        Ok(Raw::Other(Value::from(number)))
    }

    fn visit_bool<E: de::Error>(self, flag: bool) -> Result<Raw<'de>, E> {
        Ok(Raw::Bool(flag))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Raw<'de>, E> {
        Ok(Raw::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Raw<'de>, A::Error> {
        Vec::<Value>::deserialize(SeqAccessDeserializer::new(seq))
            .map(|items| Raw::Other(Value::Array(items)))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Raw<'de>, A::Error> {
        Value::deserialize(MapAccessDeserializer::new(map)).map(Raw::Other)
    }
}

impl<'de> Deserialize<'de> for Raw<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(RawVisitor)
    }
}

/// An object key. It borrows from the request unless it holds an escape.
pub(crate) struct Key<'a>(pub(crate) Cow<'a, str>);

struct KeyVisitor;

impl<'de> Visitor<'de> for KeyVisitor {
    type Value = Key<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object key")
    }

    fn visit_borrowed_str<E: de::Error>(self, text: &'de str) -> Result<Key<'de>, E> {
        Ok(Key(Cow::Borrowed(text)))
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Key<'de>, E> {
        Ok(Key(Cow::Owned(text.to_owned())))
    }
}

impl<'de> Deserialize<'de> for Key<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(KeyVisitor)
    }
}

type Member<'a> = (Cow<'a, str>, Raw<'a>);

/// The members of one `params` object, in request order, without the `x-` extensions.
/// A second `x-` member makes the reader give up.
struct Members<'a> {
    len: usize,
    slots: [Option<Member<'a>>; MAX_MEMBERS],
}

impl<'a> Members<'a> {
    fn new() -> Self {
        Self {
            len: 0,
            slots: std::array::from_fn(|_| None),
        }
    }

    fn pairs(&self) -> impl Iterator<Item = (&str, &Raw<'a>)> {
        self.slots
            .iter()
            .take(self.len)
            .flatten()
            .map(|(key, value)| (&**key, value))
    }

    fn get(&self, name: &str) -> Option<&Raw<'a>> {
        self.pairs()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
    }
}

struct MembersVisitor;

impl<'de> Visitor<'de> for MembersVisitor {
    type Value = Members<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members<'de>, A::Error> {
        let mut members = Members::new();
        let mut extensions = 0;
        while let Some(Key(key)) = map.next_key::<Key<'de>>()? {
            if is_extension_key(&key) {
                // Two `x-` members can repeat a name. The reader keeps no list of them, so a
                // second one sends the request to the general path, which checks the names.
                extensions += 1;
                if extensions > 1 {
                    return Err(de::Error::custom("more than one extension member"));
                }
                map.next_value::<de::IgnoredAny>()?;
                continue;
            }
            if members.len == MAX_MEMBERS {
                return Err(de::Error::custom("too many members"));
            }
            let value = map.next_value::<Raw<'de>>()?;
            members.slots[members.len] = Some((key, value));
            members.len += 1;
        }
        Ok(members)
    }
}

impl<'de> Deserialize<'de> for Members<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(MembersVisitor)
    }
}

/// Which credentials the HTTP headers supply for members that `params` leaves out.
#[derive(Clone, Copy)]
pub(crate) struct Credentials {
    session_id: bool,
    cap_token: bool,
}

impl Credentials {
    pub(crate) fn from_headers(bearer: Option<&str>, session_header: Option<&str>) -> Self {
        Self {
            session_id: session_header.is_some(),
            cap_token: bearer.is_some(),
        }
    }

    fn any(self) -> bool {
        self.session_id || self.cap_token
    }

    fn supplies(self, field: &str) -> bool {
        match field {
            "session_id" => self.session_id,
            "cap_token" => self.cap_token,
            _ => false,
        }
    }
}

/// A `params` object that passed the strict `1.x` check of its method.
pub(crate) struct Params<'a> {
    members: Members<'a>,
}

/// Read the `params` of `method`. `None` means that the general path must decide: the method
/// has no entry in `METHODS`, the text is not an object that the strict rules accept, or a
/// member has a type that this reader does not handle.
pub(crate) fn read<'a>(
    method: &str,
    raw: Option<&'a RawValue>,
    headers: Credentials,
) -> Option<Params<'a>> {
    let spec = spec_for(method)?;
    let text = raw.map_or("null", |raw| raw.get().trim());
    let members = if text == "null" {
        // The headers stand in for the credentials of an absent or null `params`.
        if !headers.any() {
            return None;
        }
        Members::new()
    } else {
        serde_json::from_str::<Members<'a>>(text).ok()?
    };
    accepts(spec, &members, headers).then_some(Params { members })
}

fn accepts(spec: &MethodSpec, members: &Members<'_>, headers: Credentials) -> bool {
    let variant = if spec.variants.is_empty() {
        None
    } else {
        let Some(Raw::Str(kind)) = members.get("kind") else {
            return false;
        };
        let Some(variant) = spec.variants.iter().find(|v| v.kind == &**kind) else {
            return false;
        };
        Some(variant)
    };
    let extra: &[Field] = match variant {
        Some(variant) => variant.fields,
        None => &[],
    };
    let field_of = |name: &str| spec.fields.iter().chain(extra).find(|f| f.name == name);
    for (index, (key, value)) in members.pairs().enumerate() {
        let Some(field) = field_of(key) else {
            return false;
        };
        // A repeated key goes the general way, which refuses it on a `1.x` session and keeps
        // the last value on a `0.2.0` session.
        if members
            .pairs()
            .take(index)
            .any(|(earlier, _)| earlier == key)
        {
            return false;
        }
        if !has_type(field, value) {
            return false;
        }
    }
    spec.fields
        .iter()
        .chain(extra)
        .all(|f| !f.required || members.get(f.name).is_some() || headers.supplies(f.name))
}

/// Check one member against its field. Only the types of the hot methods are handled.
fn has_type(field: &Field, value: &Raw<'_>) -> bool {
    match (field.ty, value) {
        (Ty::Any, _) => true,
        // `null` stands for an absent member under the strict rules.
        (_, Raw::Null) => false,
        (Ty::Str, Raw::Str(text)) => !(field.required && text.is_empty()),
        (Ty::Bool, Raw::Bool(_)) => true,
        (Ty::SafeU64, Raw::U64(number)) => *number <= MAX_SAFE_INTEGER,
        (Ty::Grants, Raw::Other(Value::Array(items))) => items.iter().all(|item| {
            item.as_str()
                .is_some_and(|grant| RuntimeCapability::parse_str_strict(grant).is_ok())
        }),
        _ => false,
    }
}

impl<'a> Params<'a> {
    pub(crate) fn str(&self, name: &str) -> Option<&str> {
        match self.members.get(name)? {
            Raw::Str(text) => Some(&**text),
            _ => None,
        }
    }

    pub(crate) fn u64(&self, name: &str) -> Option<u64> {
        match self.members.get(name)? {
            Raw::U64(number) => Some(*number),
            _ => None,
        }
    }

    pub(crate) fn bool(&self, name: &str) -> Option<bool> {
        match self.members.get(name)? {
            Raw::Bool(flag) => Some(*flag),
            _ => None,
        }
    }

    fn slot_mut(&mut self, name: &str) -> Option<&mut Raw<'a>> {
        for entry in self.members.slots.iter_mut().take(self.members.len) {
            if let Some((key, value)) = entry
                && **key == *name
            {
                return Some(value);
            }
        }
        None
    }

    /// Move a string member out. It still borrows from the request unless it held an escape.
    pub(crate) fn take_str(&mut self, name: &str) -> Option<Cow<'a, str>> {
        match self.slot_mut(name)? {
            Raw::Str(text) => Some(std::mem::take(text)),
            _ => None,
        }
    }

    /// Move a string member out as an owned `String`.
    pub(crate) fn take_string(&mut self, name: &str) -> Option<String> {
        self.take_str(name).map(Cow::into_owned)
    }

    /// Move a member of any type out as a `Value`.
    pub(crate) fn take_value(&mut self, name: &str) -> Option<Value> {
        Some(std::mem::replace(self.slot_mut(name)?, Raw::Null).into_value())
    }

    /// Move a grant array out. An absent member yields no grants.
    pub(crate) fn take_grants(&mut self, name: &str) -> Vec<Capability> {
        let Some(slot) = self.slot_mut(name) else {
            return Vec::new();
        };
        match std::mem::replace(slot, Raw::Null) {
            Raw::Other(Value::Array(items)) => items
                .into_iter()
                .filter_map(|item| match item {
                    Value::String(grant) => Some(Capability(grant)),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::strict_validate::{METHODS, validate_rpc_params_v1};

    fn raw(text: &str) -> Box<RawValue> {
        RawValue::from_string(text.to_owned()).expect("valid json")
    }

    fn reads(method: &str, text: &str) -> bool {
        let raw = raw(text);
        read(method, Some(&*raw), Credentials::from_headers(None, None)).is_some()
    }

    #[test]
    fn members_fit_the_largest_method() {
        for spec in METHODS {
            let extra = spec
                .variants
                .iter()
                .map(|v| v.fields.len())
                .max()
                .unwrap_or(0);
            assert!(
                spec.fields.len() + extra <= MAX_MEMBERS,
                "{}: raise MAX_MEMBERS",
                spec.method
            );
        }
    }

    #[test]
    fn the_reader_never_accepts_what_the_strict_check_refuses() {
        let cases = [
            ("axp.index", r#"{"session_id":"s","cap_token":"t"}"#),
            (
                "axp.index",
                r#"{"session_id":"s","cap_token":"t","limit":5}"#,
            ),
            (
                "axp.index",
                r#"{"session_id":"s","cap_token":"t","limit":9007199254740992}"#,
            ),
            (
                "axp.index",
                r#"{"session_id":"s","cap_token":"t","limit":-1}"#,
            ),
            (
                "axp.index",
                r#"{"session_id":"s","cap_token":"t","limit":1.0}"#,
            ),
            (
                "axp.index",
                r#"{"session_id":"s","cap_token":"t","limit":null}"#,
            ),
            (
                "axp.index",
                r#"{"session_id":"s","cap_token":"t","extra":1}"#,
            ),
            (
                "axp.index",
                r#"{"session_id":"s","cap_token":"t","x-trace":{"a":1}}"#,
            ),
            (
                "axp.index",
                r#"{"session_id":"s","cap_token":"t","query":3}"#,
            ),
            (
                "axp.index",
                r#"{"session_id":"s","session_id":"s","cap_token":"t"}"#,
            ),
            ("axp.index", r#"{"session_id":"","cap_token":"t"}"#),
            ("axp.index", r#"{"session_id":null,"cap_token":"t"}"#),
            ("axp.index", r#"{"cap_token":"t"}"#),
            (
                "axp.describe",
                r#"{"session_id":"s","cap_token":"t","name":"git_diff"}"#,
            ),
            (
                "axp.describe",
                r#"{"session_id":"s","cap_token":"t","name":""}"#,
            ),
            ("axp.describe", r#"{"session_id":"s","cap_token":"t"}"#),
            (
                "state.read",
                r#"{"session_id":"s","cap_token":"t","uri":"state://a"}"#,
            ),
            (
                "state.read",
                r#"{"session_id":"s","cap_token":"t","uri":"a\"b"}"#,
            ),
            (
                "job.start",
                r#"{"session_id":"s","cap_token":"t","kind":"command","command":"ls"}"#,
            ),
            (
                "job.start",
                r#"{"session_id":"s","cap_token":"t","kind":"command","code":"x"}"#,
            ),
            (
                "job.start",
                r#"{"session_id":"s","cap_token":"t","kind":"shell"}"#,
            ),
            (
                "job.start",
                r#"{"session_id":"s","cap_token":"t","kind":"code","code":"1","lang":"js"}"#,
            ),
            (
                "job.start",
                r#"{"session_id":"s","cap_token":"t","kind":"capability","name":"n","params":null}"#,
            ),
            (
                "job.start",
                r#"{"session_id":"s","cap_token":"t","kind":"capability","name":"n"}"#,
            ),
            (
                "job.start",
                r#"{"session_id":"s","cap_token":"t","kind":"command","command":"ls","capabilities":["proc.spawn","fs.read($workspace)"],"dry_run":true,"wait_ms":10}"#,
            ),
            (
                "job.start",
                r#"{"session_id":"s","cap_token":"t","kind":"command","command":"ls","capabilities":["read_file"]}"#,
            ),
            (
                "job.start",
                r#"{"session_id":"s","cap_token":"t","kind":"command","command":"ls","dry_run":"yes"}"#,
            ),
        ];
        for (method, text) in cases {
            let accepted = reads(method, text);
            let value: Value = serde_json::from_str(text).expect("valid json");
            let strict = validate_rpc_params_v1(method, &value, None).is_ok();
            assert!(
                !accepted || strict,
                "{method} {text}: the reader accepts what the strict check refuses"
            );
        }
    }

    #[test]
    fn a_plain_request_is_read_and_a_repeated_key_is_not() {
        assert!(reads(
            "axp.index",
            r#"{"session_id":"s","cap_token":"t","limit":5,"x-trace":[1,2]}"#
        ));
        assert!(!reads(
            "axp.index",
            r#"{"session_id":"s","session_id":"s","cap_token":"t"}"#
        ));
    }

    #[test]
    fn a_repeated_name_or_a_second_extension_never_reads() {
        assert!(!reads(
            "axp.index",
            r#"{"session_id":"s","session_id":"s","cap_token":"t"}"#
        ));
        assert!(!reads(
            "job.start",
            r#"{"session_id":"s","cap_token":"t","kind":"command","command":"ls","dry_run":true,"dry_run":false}"#
        ));
        assert!(reads(
            "axp.index",
            r#"{"session_id":"s","cap_token":"t","x-a":1}"#
        ));
        assert!(!reads(
            "axp.index",
            r#"{"session_id":"s","cap_token":"t","x-a":1,"x-a":2}"#
        ));
        // A second extension member goes the general way, which compares the names.
        assert!(!reads(
            "axp.index",
            r#"{"session_id":"s","cap_token":"t","x-a":1,"x-b":2}"#
        ));
    }

    #[test]
    fn headers_stand_in_for_credentials() {
        let none = Credentials::from_headers(None, None);
        let both = Credentials::from_headers(Some("t"), Some("s"));
        let only_token = Credentials::from_headers(Some("t"), None);
        assert!(read("axp.index", None, none).is_none());
        assert!(read("axp.index", None, both).is_some());
        assert!(read("axp.index", None, only_token).is_none());
        let params = raw(r#"{"namespace":"native"}"#);
        let read_params = read("axp.index", Some(&*params), both).expect("headers supply both");
        assert_eq!(read_params.str("namespace"), Some("native"));
        assert_eq!(read_params.str("session_id"), None);
    }

    #[test]
    fn members_move_out_as_the_typed_request_expects() {
        let params = raw(
            r#"{"session_id":"s","cap_token":"t","kind":"capability","name":"n",
                "params":{"a":[1,2.5,-3]},"capabilities":["proc.spawn"],"wait_ms":7}"#,
        );
        let mut read_params = read(
            "job.start",
            Some(&*params),
            Credentials::from_headers(None, None),
        )
        .expect("accepted");
        assert_eq!(read_params.take_string("name").as_deref(), Some("n"));
        assert_eq!(
            read_params.take_value("params"),
            Some(json!({ "a": [1, 2.5, -3] }))
        );
        assert_eq!(
            read_params.take_grants("capabilities"),
            vec![Capability("proc.spawn".to_owned())]
        );
        assert_eq!(read_params.u64("wait_ms"), Some(7));
        assert_eq!(read_params.bool("dry_run"), None);
        assert!(read_params.take_grants("missing").is_empty());
    }
}
