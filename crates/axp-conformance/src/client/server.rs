//! The scripted HTTP server that a client under test talks to.
//!
//! The server speaks plain HTTP/1.1 on `127.0.0.1` and closes every
//! connection after one answer, so a client of any language can use it. It
//! matches each request to the next scripted exchange of the same route and
//! records what it saw. It does not judge: `requests.rs` does that after the
//! client has ended.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::scenario::{Exchange, Route, SseEvent};

/// Longest request that the server reads.
const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;
/// Longest request head.
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// How long a connection can stay silent before the server drops it.
const READ_LIMIT: Duration = Duration::from_secs(15);
/// The base path of the scripted server. A path prefix catches a client that
/// hard-codes `/job/attach` instead of joining it to the base URL.
const BASE_PATH: &str = "/axp";

/// A request as the client sent it.
#[derive(Debug, Clone)]
pub(crate) struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    /// Header names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        header_of(&self.headers, name)
    }

    /// The body as JSON, when it is JSON.
    pub(crate) fn json_body(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

/// What the scripted server knows about the session that it opened.
#[derive(Debug, Clone)]
pub(crate) struct SessionFacts {
    pub session_id: String,
    pub cap_token: String,
    pub version: String,
}

/// The kind of a request that the server saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeenRoute {
    Discover,
    Open,
    Attach,
    Close,
    Other,
}

/// One request and what the server did with it.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub route: SeenRoute,
    /// Index of the exchange that answered it. `None` for a free request or an unexpected one.
    pub matched: Option<usize>,
    /// The session that was open when the request came.
    pub session: Option<SessionFacts>,
    pub request: HttpRequest,
}

/// What the server saw until it stopped.
#[derive(Debug)]
pub(crate) struct Finished {
    pub seen: Vec<Seen>,
    /// Requests that matched no exchange, and requests that HTTP could not read.
    pub problems: Vec<String>,
    /// Exchanges that the client had to use and did not.
    pub unmet: Vec<Route>,
}

/// A scripted server on a free port of the loopback interface.
pub(crate) struct ScriptedServer {
    /// Base URL that the client gets.
    pub url: String,
    shared: Arc<Mutex<Shared>>,
    accept: JoinHandle<()>,
}

impl ScriptedServer {
    pub(crate) async fn start(script: Vec<Exchange>) -> Result<Self, String> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("cannot listen on 127.0.0.1: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("cannot read the address of the listener: {e}"))?
            .port();
        let shared = Arc::new(Mutex::new(Shared {
            taken: vec![false; script.len()],
            script,
            next: 0,
            session: None,
            seen: Vec::new(),
            problems: Vec::new(),
        }));
        let accept = tokio::spawn(accept_loop(listener, Arc::clone(&shared)));
        Ok(Self {
            url: format!("http://127.0.0.1:{port}{BASE_PATH}"),
            shared,
            accept,
        })
    }

    /// Stop the server and return what it saw.
    pub(crate) fn finish(self) -> Finished {
        let guard = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let unmet = guard
            .script
            .iter()
            .zip(guard.taken.iter())
            .filter(|(exchange, taken)| !**taken && !exchange.optional)
            .map(|(exchange, _)| exchange.on)
            .collect();
        Finished {
            seen: guard.seen.clone(),
            problems: guard.problems.clone(),
            unmet,
        }
    }
}

impl Drop for ScriptedServer {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

struct Shared {
    script: Vec<Exchange>,
    taken: Vec<bool>,
    next: usize,
    session: Option<SessionFacts>,
    seen: Vec<Seen>,
    problems: Vec<String>,
}

/// The answer to one request.
enum Answer {
    Json {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Sse(Vec<String>),
}

impl Shared {
    fn handle(&mut self, request: HttpRequest) -> Answer {
        let relative = self.relative(&request.path);
        match (request.method.as_str(), relative.as_deref()) {
            ("GET", Some("")) => self.on_discover(request),
            ("POST", Some("")) => self.on_rpc(request),
            ("POST" | "GET", Some("/job/attach")) => self.on_attach(request),
            _ => {
                self.problems.push(format!(
                    "unexpected request {} {}: AXP serves the base URL and {BASE_PATH}/job/attach here",
                    request.method, request.path
                ));
                self.record(SeenRoute::Other, None, request);
                plain_error(404, "not found")
            }
        }
    }

    /// The part of `path` after the base path.
    fn relative(&self, path: &str) -> Option<String> {
        let trimmed = path.trim_end_matches('/');
        if trimmed == BASE_PATH {
            return Some(String::new());
        }
        trimmed
            .strip_prefix(BASE_PATH)
            .filter(|rest| rest.starts_with('/'))
            .map(str::to_owned)
    }

    fn record(&mut self, route: SeenRoute, matched: Option<usize>, request: HttpRequest) {
        self.seen.push(Seen {
            route,
            matched,
            session: self.session.clone(),
            request,
        });
    }

    /// Take the next exchange for `route`. An optional exchange of another
    /// route is skipped. A required one of another route stops the search.
    fn take_exchange(&mut self, route: Route) -> Option<(usize, Exchange)> {
        loop {
            let index = self.next;
            let exchange = self.script.get(index)?.clone();
            if exchange.on == route {
                self.next += 1;
                if let Some(flag) = self.taken.get_mut(index) {
                    *flag = true;
                }
                return Some((index, exchange));
            }
            if exchange.optional {
                self.next += 1;
                continue;
            }
            return None;
        }
    }

    fn on_discover(&mut self, request: HttpRequest) -> Answer {
        match self.take_exchange(Route::Discover) {
            Some((index, exchange)) => {
                self.record(SeenRoute::Discover, Some(index), request);
                let status = exchange.reply.status.unwrap_or(200);
                let headers: Vec<(String, String)> = exchange
                    .reply
                    .headers
                    .map(|map| map.into_iter().collect())
                    .unwrap_or_default();
                let body = exchange.reply.body.unwrap_or(Value::Null);
                Answer::Json {
                    status,
                    headers,
                    body: body.to_string().into_bytes(),
                }
            }
            None => {
                // A client can skip discovery, and it can also ask when the
                // scenario scripts no document.
                self.record(SeenRoute::Discover, None, request);
                plain_error(404, "no discovery document in this scenario")
            }
        }
    }

    fn on_rpc(&mut self, request: HttpRequest) -> Answer {
        let Some(body) = request.json_body() else {
            self.problems
                .push("a POST to the base URL has a body that is not JSON".to_owned());
            self.record(SeenRoute::Other, None, request);
            return rpc_error(Value::Null, -32700, "parse error");
        };
        let id = body.get("id").cloned().unwrap_or(Value::Null);
        let method = body
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if method == "session.close" {
            // RFC 0010 leaves the close free. The answer is the schema's.
            self.record(SeenRoute::Close, None, request);
            return rpc_result(&id, &json!({ "ok": true }));
        }
        if method != "session.open" {
            self.problems.push(format!(
                "unexpected JSON-RPC method `{method}`: the task needs only session.open and job/attach"
            ));
            self.record(SeenRoute::Other, None, request);
            return rpc_error(id, -32601, "method not found");
        }
        let Some((index, exchange)) = self.take_exchange(Route::Open) else {
            self.problems
                .push("unexpected session.open: the scenario expects no further open".to_owned());
            self.record(SeenRoute::Open, None, request);
            return rpc_error(
                id,
                -32603,
                "the scripted server expects no session.open now",
            );
        };
        self.record(SeenRoute::Open, Some(index), request);
        if let Some(result) = &exchange.reply.result {
            self.session = session_facts(result);
        }
        match (exchange.reply.result, exchange.reply.error) {
            (Some(result), _) => rpc_result(&id, &result),
            (None, Some(error)) => {
                json_answer(200, &json!({ "jsonrpc": "2.0", "id": id, "error": error }))
            }
            (None, None) => rpc_error(id, -32603, "the scenario has no reply"),
        }
    }

    fn on_attach(&mut self, request: HttpRequest) -> Answer {
        let Some((index, exchange)) = self.take_exchange(Route::Attach) else {
            self.problems
                .push("unexpected job/attach: the scenario expects no further attach".to_owned());
            self.record(SeenRoute::Attach, None, request);
            return plain_error(500, "the scripted server expects no job/attach now");
        };
        self.record(SeenRoute::Attach, Some(index), request);
        let frames = exchange
            .reply
            .events
            .unwrap_or_default()
            .iter()
            .map(render_event)
            .collect();
        Answer::Sse(frames)
    }
}

fn session_facts(result: &Value) -> Option<SessionFacts> {
    let text = |name: &str| result.get(name).and_then(Value::as_str).map(str::to_owned);
    Some(SessionFacts {
        session_id: text("session_id")?,
        cap_token: text("cap_token")?,
        version: text("protocol_version")?,
    })
}

fn render_event(event: &SseEvent) -> String {
    match event.id {
        Some(id) => format!("id: {id}\ndata: {}\n\n", event.data),
        None => format!("data: {}\n\n", event.data),
    }
}

fn json_answer(status: u16, body: &Value) -> Answer {
    Answer::Json {
        status,
        headers: Vec::new(),
        body: body.to_string().into_bytes(),
    }
}

fn rpc_result(id: &Value, result: &Value) -> Answer {
    json_answer(
        200,
        &json!({ "jsonrpc": "2.0", "id": id, "result": result }),
    )
}

fn rpc_error(id: Value, code: i64, message: &str) -> Answer {
    json_answer(
        200,
        &json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
    )
}

fn plain_error(status: u16, message: &str) -> Answer {
    json_answer(
        status,
        &json!({ "error": { "code": -32601, "message": message } }),
    )
}

async fn accept_loop(listener: TcpListener, shared: Arc<Mutex<Shared>>) {
    while let Ok((stream, _)) = listener.accept().await {
        let shared = Arc::clone(&shared);
        tokio::spawn(async move { serve_connection(stream, shared).await });
    }
}

async fn serve_connection(mut stream: TcpStream, shared: Arc<Mutex<Shared>>) {
    let request = match tokio::time::timeout(READ_LIMIT, read_request(&mut stream)).await {
        Ok(Ok(Some(request))) => request,
        Ok(Ok(None)) | Err(_) => return,
        Ok(Err(e)) => {
            let mut guard = shared.lock().unwrap_or_else(PoisonError::into_inner);
            guard.problems.push(format!(
                "the client sent an HTTP request that cannot be read: {e}"
            ));
            return;
        }
    };
    let answer = {
        let mut guard = shared.lock().unwrap_or_else(PoisonError::into_inner);
        guard.handle(request)
    };
    // A client that gave up has closed the socket, and one that never reads
    // must not hold the task. Nothing to do in either case.
    let _ = tokio::time::timeout(READ_LIMIT, write_answer(&mut stream, answer)).await;
}

async fn write_answer(stream: &mut TcpStream, answer: Answer) -> std::io::Result<()> {
    match answer {
        Answer::Json {
            status,
            headers,
            body,
        } => {
            let mut head = format!(
                "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                reason(status),
                body.len()
            );
            for (name, value) in &headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str("\r\n");
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&body).await?;
        }
        Answer::Sse(frames) => {
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
                )
                .await?;
            for frame in frames {
                stream.write_all(frame.as_bytes()).await?;
                stream.flush().await?;
            }
        }
    }
    stream.flush().await?;
    stream.shutdown().await
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

/// Read one request. `None` means the client closed the connection before it sent anything.
async fn read_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>, String> {
    let mut buf: Vec<u8> = Vec::new();
    let head_end = loop {
        if let Some(position) = find(&buf, b"\r\n\r\n") {
            break position;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err("the request head is larger than 64 KiB".to_owned());
        }
        if fill(stream, &mut buf).await? == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err("the connection closed inside the request head".to_owned())
            };
        }
    };

    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| "the request head is not UTF-8".to_owned())?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Err(format!("bad request line `{request_line}`"));
    };
    let method = method.to_owned();
    let target = target.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let mut body = buf[head_end + 4..].to_vec();

    let (path, query) = target.split_once('?').map_or_else(
        || (target.clone(), String::new()),
        |(path, query)| (path.to_owned(), query.to_owned()),
    );

    if header_of(&headers, "expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
    }
    if header_of(&headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        body = read_chunked(stream, body).await?;
    } else if let Some(length) = header_of(&headers, "content-length") {
        let length: usize = length
            .parse()
            .map_err(|_| format!("bad Content-Length `{length}`"))?;
        if length > MAX_REQUEST_BYTES {
            return Err("the request body is larger than 8 MiB".to_owned());
        }
        while body.len() < length {
            if fill(stream, &mut body).await? == 0 {
                return Err("the connection closed inside the request body".to_owned());
            }
        }
        body.truncate(length);
    }

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn header_of<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Decode a chunked body. `raw` holds the bytes that followed the head.
async fn read_chunked(stream: &mut TcpStream, mut raw: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = loop {
            if let Some(offset) = find(&raw[pos..], b"\r\n") {
                break pos + offset;
            }
            if raw.len() - pos > MAX_HEAD_BYTES {
                return Err("a chunk header is larger than 64 KiB".to_owned());
            }
            if fill(stream, &mut raw).await? == 0 {
                return Err("the connection closed inside a chunk header".to_owned());
            }
        };
        let size = {
            let text = std::str::from_utf8(&raw[pos..line_end])
                .map_err(|_| "a chunk size is not UTF-8".to_owned())?;
            let text = text.split(';').next().unwrap_or("").trim();
            usize::from_str_radix(text, 16).map_err(|_| format!("bad chunk size `{text}`"))?
        };
        pos = line_end + 2;
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > MAX_REQUEST_BYTES {
            return Err("the request body is larger than 8 MiB".to_owned());
        }
        while raw.len() < pos + size + 2 {
            if fill(stream, &mut raw).await? == 0 {
                return Err("the connection closed inside a chunk".to_owned());
            }
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
}

/// Read more bytes into `buf`. Return how many arrived, 0 at the end of the stream.
async fn fill(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<usize, String> {
    let mut chunk = [0u8; 8192];
    let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
    buf.extend_from_slice(&chunk[..n]);
    Ok(n)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_locates_the_end_of_a_head() {
        assert_eq!(find(b"GET / HTTP/1.1\r\n\r\nbody", b"\r\n\r\n"), Some(14));
        assert_eq!(find(b"GET /", b"\r\n\r\n"), None);
    }

    #[tokio::test]
    async fn the_server_reads_a_chunked_body_and_answers_json() {
        let server = ScriptedServer::start(vec![]).await.expect("server starts");
        let address = server
            .url
            .trim_start_matches("http://")
            .split('/')
            .next()
            .expect("host part")
            .to_owned();
        let mut stream = TcpStream::connect(&address).await.expect("connects");
        let payload = r#"{"jsonrpc":"2.0","id":7,"method":"session.close","params":{}}"#;
        let request = format!(
            "POST /axp HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{payload}\r\n0\r\n\r\n",
            payload.len()
        );
        stream
            .write_all(request.as_bytes())
            .await
            .expect("writes the request");
        let mut answer = String::new();
        stream
            .read_to_string(&mut answer)
            .await
            .expect("reads the answer");
        assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
        assert!(answer.contains(r#""id":7"#), "{answer}");
        let finished = server.finish();
        assert_eq!(finished.seen.len(), 1);
        assert_eq!(finished.seen[0].route, SeenRoute::Close);
        assert!(finished.problems.is_empty());
    }
}
