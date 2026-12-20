//! Error types for the AXP HTTP client.

/// Result alias for AXP client operations.
pub type Result<T> = std::result::Result<T, Error>;

/// JSON-RPC error object returned by the server.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
#[non_exhaustive]
pub struct RpcError {
    /// Numeric JSON-RPC error code.
    pub code: i64,
    /// Human-readable server error message.
    pub message: String,
    /// Optional structured error data.
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

/// Error returned by the AXP HTTP client.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The configured server URL is not usable.
    #[error("invalid base URL: {0}")]
    InvalidBaseUrl(String),
    /// URL parsing or URL joining failed.
    #[error("url error: {0}")]
    Url(String),
    /// HTTP request or response handling failed.
    #[error("http error: {message}")]
    Http {
        /// Human-readable HTTP error description.
        message: String,
        /// Optional HTTP status code reported by the transport, if any.
        status: Option<u16>,
        /// Optional underlying transport error source.
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// The server returned a non-success HTTP status without a JSON-RPC body.
    #[error("http status {0}")]
    HttpStatus(u16),
    /// The server answered with an HTTP redirect, which the client never follows.
    ///
    /// A followed redirect can send the session token to another host.
    #[error(
        "refused http redirect {status} to {}: set the client base URL to the final AXP endpoint",
        location.as_deref().unwrap_or("an unnamed location")
    )]
    RedirectRefused {
        /// HTTP redirect status code.
        status: u16,
        /// Redirect target without credentials, query or fragment, if the server named a valid one.
        location: Option<String>,
    },
    /// JSON encoding or decoding failed.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// The server returned a JSON-RPC error response.
    #[error("json-rpc error {code}: {message}")]
    Rpc {
        /// Numeric JSON-RPC error code.
        code: i64,
        /// Human-readable server error message.
        message: String,
        /// Optional structured error data.
        data: Option<serde_json::Value>,
    },
    /// The server response did not match the JSON-RPC 2.0 response contract.
    #[error("invalid JSON-RPC response: {0}")]
    InvalidRpcResponse(String),
    /// Local run-directory endpoint discovery failed.
    #[error("local discovery error: {0}")]
    LocalDiscovery(String),
    /// The requested feature, profile, or operation is not supported by the target server version.
    #[error("unsupported by server: {0}")]
    UnsupportedByServer(String),
    /// WebSocket handshake or frame transport failed.
    #[cfg(feature = "preview")]
    #[error("websocket error: {message}")]
    WebSocket {
        /// Human-readable WebSocket error description.
        message: String,
        /// Optional underlying WebSocket error source.
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// Underlying network or stream I/O failed.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    pub(crate) fn from_reqwest(err: reqwest::Error) -> Self {
        let err = err.without_url();
        let status = err.status().map(|s| s.as_u16());
        let message = err.to_string();
        Self::Http {
            message,
            status,
            source: Some(Box::new(err)),
        }
    }

    #[cfg(feature = "preview")]
    pub(crate) fn from_tungstenite(err: tokio_tungstenite::tungstenite::Error) -> Self {
        let message = err.to_string();
        Self::WebSocket {
            message,
            source: Some(Box::new(err)),
        }
    }
}

impl From<RpcError> for Error {
    fn from(error: RpcError) -> Self {
        Error::Rpc {
            code: error.code,
            message: error.message,
            data: error.data,
        }
    }
}
