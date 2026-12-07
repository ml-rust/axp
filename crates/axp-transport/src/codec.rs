//! JSON wire codec dispatching between `serde_json` and optional `sonic-rs`.

use axum::{
    body::Body,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Serialize, de::DeserializeOwned};

/// Decode a JSON byte slice into `T`.
#[cfg(feature = "sonic")]
pub(crate) fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    sonic_rs::from_slice(bytes).map_err(|e| e.to_string())
}

/// Decode a JSON byte slice into `T`.
#[cfg(not(feature = "sonic"))]
pub(crate) fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}

/// Encode `value` as a JSON byte vector.
#[cfg(feature = "sonic")]
pub(crate) fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    sonic_rs::to_vec(value).map_err(|e| e.to_string())
}

/// Encode `value` as a JSON byte vector.
#[cfg(not(feature = "sonic"))]
pub(crate) fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|e| e.to_string())
}

/// Encode `value` as a JSON string.
#[cfg(feature = "sonic")]
pub(crate) fn to_string<T: Serialize>(value: &T) -> Result<String, String> {
    sonic_rs::to_string(value).map_err(|e| e.to_string())
}

/// Encode `value` as a JSON string.
#[cfg(not(feature = "sonic"))]
pub(crate) fn to_string<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| e.to_string())
}

/// Encode `value` as a JSON HTTP response with `Content-Type: application/json`,
/// falling back to `500 Internal Server Error` if serialization fails.
pub(crate) fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match to_vec(value) {
        Ok(bytes) => (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            Body::from(bytes),
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use axum::http::{StatusCode, header};
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};

    use super::*;
    use crate::jsonrpc::{JsonRpcError, JsonRpcResponse, METHOD_NOT_FOUND};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SamplePayload {
        id: u64,
        name: String,
        tags: Vec<String>,
    }

    struct FailingSerialize;

    impl Serialize for FailingSerialize {
        fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            Err(serde::ser::Error::custom("intentional failure"))
        }
    }

    #[test]
    fn round_trip_vec_and_string() {
        let sample = SamplePayload {
            id: 42,
            name: "codec".to_owned(),
            tags: vec!["fast".to_owned(), "json".to_owned()],
        };

        let bytes = to_vec(&sample).expect("to_vec");
        let decoded_from_bytes: SamplePayload = from_slice(&bytes).expect("from_slice vec");
        assert_eq!(decoded_from_bytes, sample);

        let text = to_string(&sample).expect("to_string");
        let decoded_from_str: SamplePayload =
            from_slice(text.as_bytes()).expect("from_slice string");
        assert_eq!(decoded_from_str, sample);
    }

    #[test]
    fn round_trip_json_value_and_envelope() {
        let input = br#"{"jsonrpc":"2.0","id":7,"method":"axp.index","params":{"limit":5}}"#;
        let value: Value = from_slice(input).expect("decode Value");
        assert_eq!(value["method"], "axp.index");
        assert_eq!(value["params"]["limit"], 5);

        let ok_resp = JsonRpcResponse::success(json!(7), json!({"entries": []}));
        let ok_bytes = to_vec(&ok_resp).expect("encode success JsonRpcResponse");
        let ok_val: Value = from_slice(&ok_bytes).expect("decode success JsonRpcResponse");
        assert_eq!(ok_val["jsonrpc"], "2.0");
        assert_eq!(ok_val["id"], 7);
        assert_eq!(ok_val["result"]["entries"], json!([]));

        let err_resp = JsonRpcResponse::error(
            json!(8),
            JsonRpcError {
                code: METHOD_NOT_FOUND,
                message: "missing".to_owned(),
                data: None,
            },
        );
        let err_str = to_string(&err_resp).expect("encode error JsonRpcResponse");
        let err_val: Value = from_slice(err_str.as_bytes()).expect("decode error JsonRpcResponse");
        assert_eq!(err_val["error"]["code"], METHOD_NOT_FOUND);
    }

    #[test]
    fn invalid_json_returns_error() {
        let err = from_slice::<SamplePayload>(b"{not-json").expect_err("must reject invalid JSON");
        assert!(!err.is_empty());
    }

    #[tokio::test]
    async fn json_response_sets_status_content_type_and_handles_errors() {
        let sample = SamplePayload {
            id: 9,
            name: "resp".to_owned(),
            tags: vec![],
        };
        let resp = json_response(StatusCode::CREATED, &sample);
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let body = to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        let decoded: SamplePayload = from_slice(&body).expect("decode body");
        assert_eq!(decoded, sample);

        let failed = json_response(StatusCode::OK, &FailingSerialize);
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
