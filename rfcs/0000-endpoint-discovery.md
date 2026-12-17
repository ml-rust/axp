# RFC 0000 — Endpoint Discovery, Base-Path Mounting, and Browser-Friendly Self-Description

|                    |                 |
| ------------------ | --------------- |
| **Status**         | Accepted        |
| **Author(s)**      | AXP Maintainers |
| **Created**        | 2026-12-10      |
| **Tracking issue** | —               |
| **Supersedes**     | —               |

## Summary

This RFC defines unauthenticated **Layer 0 (L0) endpoint discovery** for AXP over HTTP (`GET`/`HEAD` on the AXP endpoint), configurable **base-path mounting** (such as `/axp`), and a **browser-friendly HTML notice** on `GET` to the inbound MCP edge (`/mcp`). The design serves one canonical URL to humans, unfamiliar AI agents, and programmatic AXP clients through HTTP content negotiation (`Accept`), while strictly limiting L0 output to basic AXP protocol metadata so user tools, runtime policy, and host state remain private behind authenticated sessions.

## Motivation

Sharing an agent-protocol URL in practice exposes two recurring failures:

1. **Broken human experience on bare `GET`:** Sharing an MCP endpoint such as `https://example.com/mcp` causes users clicking the link in a browser to hit an empty `404` or `405 Method Not Allowed`. Operators have to explain out of band that the URL is for AI agents, not a web page. Today AXP has the exact same problem: `build_router` (`crates/axp-transport/src/router.rs`) registers only `POST /` and `POST /mcp`, so opening either in a browser returns a blank `405`.
2. **Cold-start blindness for unfamiliar AI agents:** Unlike MCP, most models and generic HTTP agents do not yet know what AXP is or how to talk to it. When handed `https://example.com/axp`, an agent typically starts with an HTTP `GET`. A blank `405` gives the agent nothing to work with, whereas a compact, self-describing L0 response (~200–350 tokens) lets any HTTP-capable agent discover the protocol version, endpoint paths, spec link, and 4-step JSON-RPC bootstrap flow immediately.
3. **Subpath hosting under shared domains:** Today `axp-transport` hardcodes root paths (`/`, `/mcp`, `/job/attach`, `/artifacts`). Hosting AXP alongside a website at `https://example.com/axp` requires first-class base-path support that stays consistent between `axp-transport`, `axp-client`, and discovery responses.
4. **Strict separation between protocol basics and user tools:** AXP is an embeddable runtime where every deployment mounts its own private capabilities, MCP bridges, workspaces, and sandbox policies. Pre-connection discovery must expose **only** AXP protocol basics — never user capabilities, tool schemas, auth posture, or host internals.

## Guide-level explanation

### Hosting at `/` (default) or a subpath (`--base-path /axp`)

Local development continues to work unchanged at `http://127.0.0.1:7300/`. Public or shared-domain deployments can mount the entire AXP surface under a prefix:

```bash
axp serve \
  --addr 127.0.0.1:7300 \
  --base-path /axp \
  --allow-host example.com
```

All AXP routes live under that base path:

- `POST /axp` (and `POST /axp/`) — AXP JSON-RPC 2.0
- `GET /axp` (and `GET /axp/`) — L0 endpoint discovery (content-negotiated)
- `GET /axp/job/attach` — resumable SSE job stream (same path used by RFC 0001's `POST /axp/job/attach` and ticketed `GET`)
- `GET /axp/state/subscribe` — resumable SSE host-state change stream
- `PUT /axp/artifacts` and `GET /axp/artifacts/{id}` — content-addressed artifacts
- `POST /axp/mcp` and `DELETE /axp/mcp` — inbound MCP Streamable HTTP edge and session teardown
- `GET /axp/mcp` — browser HTML explainer (when `Accept` explicitly prefers `text/html`), or `405` (`Allow: POST, DELETE`) for MCP/non-HTML clients
### One URL for humans, unfamiliar agents, and AXP clients

- **Human opens `https://example.com/axp` in a browser** (`Accept: text/html, ...`):
  Receives a lightweight, zero-JS static HTML page explaining:
  - This URL is an **AXP (`0.1.0`)** endpoint for AI agents and programmatic clients, not an interactive web app.
  - Link to the AXP protocol repository and Runtime API reference.
  - The JSON-RPC endpoint path and a minimal `session.open` quickstart.
- **Unfamiliar AI agent fetches `https://example.com/axp`** (`Accept: text/markdown` or `text/plain`):
  Receives a compact Markdown card (~200–350 tokens) stating that this endpoint speaks AXP `0.1.0`, linking to the protocol spec for deep dive, and giving the 4-step workflow (`session.open` → `axp.index` → `axp.describe` → `job.start`).
- **Programmatic client probes `https://example.com/axp`** (`Accept: application/json` or `*/*`, e.g. `axp_client::Client::discover()`):
  Receives a typed `DiscoveryDocument` JSON object:

```json
{
  "protocol": "axp",
  "protocol_version": "0.1.0",
  "title": "AXP Runtime",
  "summary": "Agent Execution Protocol (AXP) JSON-RPC 2.0 endpoint for AI agents and programmatic clients.",
  "spec_url": "https://github.com/ml-rust/axp",
  "docs_url": "https://github.com/ml-rust/axp/blob/main/docs/RUNTIME-API.md",
  "endpoints": {
    "rpc": "/axp",
    "attach": "/axp/job/attach",
    "artifacts": "/axp/artifacts",
    "artifact": "/axp/artifacts/{id}",
    "state_subscribe": "/axp/state/subscribe",
    "mcp": "/axp/mcp"
  },
  "quickstart": [
    "POST /axp {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"session.open\",\"params\":{\"workspace\":\"<path>\",\"sandbox_tier\":\"kernel-lsm\",\"capabilities\":[\"tool:<name>\"]}} (omit workspace/sandbox_tier/capabilities if server defaults apply)",
    "POST /axp {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"axp.index\",\"params\":{}} (headers: Authorization: Bearer <cap_token>, x-axp-session-id: <session_id>)",
    "POST /axp {\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"axp.describe\",\"params\":{\"name\":\"<capability>\"}}",
    "POST /axp {\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"job.start\",\"params\":{\"kind\":\"capability\",\"name\":\"<capability>\",\"params\":{},\"wait_ms\":10000}} (stream SSE via GET /axp/job/attach)"
  ]
}
```

- **Human opens `https://example.com/axp/mcp` in a browser** (`Accept: text/html`):
  Receives a clear static HTML notice stating that this is an **MCP** endpoint (`POST`, Streamable HTTP) **served under AXP (`0.1.0`)**, with links to the MCP specification, the AXP protocol specification, and the parent AXP endpoint (`/axp`). MCP clients probing `GET /axp/mcp` with `Accept: text/event-stream` still receive `405 Method Not Allowed` per MCP Streamable HTTP requirements.

## Reference-level explanation

### 1. Three-layer disclosure boundary

AXP strictly separates discovery into three layers. Pre-connection L0 discovery MUST NEVER leak L1 or L2 information.

| Layer | Surface | Auth | Allowed content |
| --- | --- | --- | --- |
| **L0: Pre-connection** | `GET`/`HEAD` on AXP endpoint (and HTML notice on `GET` MCP edge) | None | Static AXP protocol basics: protocol id, `PROTOCOL_VERSION`, canonical spec/docs URLs, mounted route paths, minimal bootstrap steps, optional opt-in public `title`/`summary`. |
| **L1: Session scope** | `session.open`, `axp.index`, `state.list` | Bootstrap token / `cap_token` | Negotiated `features`, `granted_tier`, authorized capability summaries (`name`, 1-line `desc`), permitted state URI summaries. |
| **L2: Deep dive** | `axp.describe`, `axp.describe_batch`, `state.read`, external `spec_url`/`docs_url` | `cap_token` (or public docs) | Full input/output JSON Schemas, signatures, safety annotations, state values, full protocol specification. |

**Strict L0 exclusion list (MUST NOT appear in L0 responses):**

- Registered or mounted capabilities/tools (built-in, custom, in-process, or MCP mounts), tool counts, or capability schemas.
- Negotiated or compiled runtime features (`SUPPORTED_FEATURES`, `codemode` availability, `TrustedInProcess` provider presence). Feature negotiation remains exclusively in `session.open`.
- Sandbox configuration or host probes (`kernel-lsm`, `container`, `process-token`, `--allow-dev-none`, OS/kernel info).
- Workspace paths or `--workspace-root` allowlists.
- Authentication posture (whether `AXP_BOOTSTRAP_TOKEN` / `--bootstrap-token-file` is configured vs open, or token file paths).
- Active sessions, job IDs, audit events, artifacts, or `state.*` URIs.
- Full JSON-RPC method/error catalogs (link to `docs_url` instead to keep L0 compact).

### 2. Base-path mounting and trailing-slash semantics

An AXP HTTP server has a configured `base_path` defaulting to `"/"`.

**Validation rules for `base_path`:**

- MUST start with `'/'`.
- MUST NOT contain `'?'`, `'#'`, `'\\'`, whitespace, control characters, percent-encoded path traversal, or empty/dot segments (`//`, `.`, `..`).
- Trailing `'/'` on a non-root prefix is normalized away during configuration (`"/axp/"` → `"/axp"`). Root remains `"/"`.

**Registered route table:**

| Logical route | When `base_path = "/"` | When `base_path = "/axp"` | Methods |
| --- | --- | --- | --- |
| AXP endpoint | `/` | `/axp` and `/axp/` | `POST` (JSON-RPC), `GET`/`HEAD` (L0 discovery) |
| Job attach SSE | `/job/attach` | `/axp/job/attach` | `GET` (RFC 0001 adds `POST` on same path) |
| State subscribe SSE | `/state/subscribe` | `/axp/state/subscribe` | `GET` |
| Artifact upload | `/artifacts` | `/axp/artifacts` | `PUT` |
| Artifact fetch | `/artifacts/{id}` | `/axp/artifacts/{id}` | `GET` |
| MCP edge (optional) | `/mcp` | `/axp/mcp` | `POST` (MCP JSON-RPC), `DELETE` (MCP session teardown), `GET`/`HEAD` (conditional HTML notice / `405`); omitted when disabled |
**Why both `/axp` and `/axp/` are bound directly:**

- `axp-client`'s `parse_base_url` (`crates/axp-client/src/client.rs`) normalizes base URLs to end with `'/'` (e.g. `https://example.com/axp/`) so `Url::join("job/attach")` resolves under `/axp/job/attach`.
- Humans and `curl` users commonly request `https://example.com/axp` without a trailing slash.
- Binding both `/axp` and `/axp/` directly avoids `301`/`302` redirects that break `POST` requests or strip headers.
- A single validated `BasePath` type MUST be shared across route registration, `security_middleware`, and `DiscoveryEndpoints` construction so route matching, `POST` `Content-Type: application/json` enforcement (on `<base>`, `<base>/`, and `<base>/mcp` when enabled), and advertised paths cannot drift.
- `security_middleware` MUST reject requests with a missing `Host` header (`403 Forbidden`) in addition to duplicate, malformed, or disallowed `Host` values.

**Origin-relative endpoint paths and proxy-header safety:**

- `endpoints` fields use origin-relative paths starting with `'/'` (e.g. `"/axp"`, `"/axp/job/attach"`, `"/axp/artifacts"`, `"/axp/artifacts/{id}"`, `"/axp/mcp"`).
- Origin-relative paths resolve unambiguously under RFC 3986 regardless of whether the client fetched `/axp` or `/axp/`.
- Deployments behind a reverse proxy under a subpath SHOULD forward the prefix intact and configure `--base-path /axp` so advertised paths match external URLs.
- Servers MUST NOT derive `endpoints.*`, `Link` targets, or HTML links from untrusted request headers such as `X-Forwarded-Prefix` or `X-Forwarded-Host` (prevents cache poisoning and link injection).

### 3. `DiscoveryDocument` wire schema (`axp-proto`)

> **Protocol `1.x`:** [RFC 0010](0010-v1-scope-and-compatibility.md) replaces the meaning of `protocol_version`, here and in the local manifest (section 7), and adds `supported_versions`. The original text stays in force for `0.2.0`.

Add pure data types to `axp-proto` (re-exported at crate root):

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryEndpoints {
    pub rpc: String,
    pub attach: String,
    pub artifacts: String,
    pub artifact: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_subscribe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryDocument {
    pub protocol: String,          // MUST be "axp"
    pub protocol_version: String,  // axp_proto::PROTOCOL_VERSION ("0.1.0")
    pub title: String,             // default "AXP Runtime"
    pub summary: String,           // default generic AXP description
    pub spec_url: String,          // default "https://github.com/ml-rust/axp"
    pub docs_url: String,          // default "https://github.com/ml-rust/axp/blob/main/docs/RUNTIME-API.md"
    pub endpoints: DiscoveryEndpoints,
    pub quickstart: Vec<String>,
}
```

Single-source-of-truth rule: JSON, Markdown, and HTML representations on `GET <base>` MUST all render from the same `DiscoveryDocument` value so representations cannot drift.

### 4. HTTP content negotiation (`GET` / `HEAD` on AXP endpoint)

`GET` and `HEAD` on `<base>` (and `<base>/` for non-root mounts) return `200 OK` with:

- `Vary: Accept`
- `AXP-Protocol-Version: <PROTOCOL_VERSION>`
- `Content-Length: <exact-byte-length>`
- `ETag: "<fmt>-<sha256-prefix>"` — bound explicitly to the negotiated representation (`"json-..."`, `"md-..."`, `"txt-..."`, `"html-..."`) so caches and clients switching `Accept` headers never collide on `304`.
- `Cache-Control: public, max-age=300`
- `X-Content-Type-Options: nosniff`
- `Link: <https://github.com/ml-rust/axp>; rel="service-doc"`

**Conditional requests (`If-None-Match`) and `HEAD` parity:**

- `If-None-Match` MUST be evaluated per RFC 9110 §13.1.2: handle `*`, comma-separated entity-tag lists, and weak comparison (ignoring leading `W/`). On match, return `304 Not Modified` with an empty body while preserving `ETag`, `Vary: Accept`, `Cache-Control`, `AXP-Protocol-Version`, and `X-Content-Type-Options`.
- `HEAD` on `<base>`, `<base>/`, and `<base>/mcp` MUST return the exact same status and headers as `GET` (`Content-Type`, `Content-Length`, `ETag`, `Vary: Accept`, `AXP-Protocol-Version`, `Cache-Control`, `X-Content-Type-Options`, `Link`, and CSP on HTML) with an empty body, and MUST honor `If-None-Match` → `304`.
**`Accept` header negotiation (RFC 9110):**

Parse media ranges and quality values (`q`, default `1.0`, ignoring `q=0`). Select the highest-scoring supported representation among:

1. `application/json` → `Content-Type: application/json; charset=utf-8` (`DiscoveryDocument` JSON)
2. `text/markdown` → `Content-Type: text/markdown; charset=utf-8` (compact Markdown quickstart)
3. `text/plain` → `Content-Type: text/plain; charset=utf-8` (same compact Markdown/plain quickstart)
4. `text/html` → `Content-Type: text/html; charset=utf-8` + `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'`

**Tie-breaking and defaults:**

- Missing `Accept`, `*/*`, or equal-priority tie including `application/json` → `application/json` (ensures `curl` and programmatic clients get JSON by default).
- Browser default `Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8` → `text/html` (higher specificity and `q=1.0` over `*/*;q=0.8`).
- Agent fetcher `Accept: text/markdown, text/html;q=0.8, */*;q=0.5` → `text/markdown`.
- `Accept` explicitly excluding all supported types (e.g. `Accept: image/png` with no `*/*`) → `406 Not Acceptable` with `Vary: Accept`, `AXP-Protocol-Version: <PROTOCOL_VERSION>`, and `X-Content-Type-Options: nosniff`.

**Markdown representation requirements:**

- Deterministic, concise (~200–350 tokens with default metadata).
- Includes: title, protocol (`AXP <PROTOCOL_VERSION>`), summary, spec & Runtime API links, mounted endpoint table, and the 4-step JSON-RPC quickstart (`session.open` → `axp.index` → `axp.describe` → `job.start`).

**HTML representation requirements:**

- Self-contained static HTML5 document: zero JavaScript, zero external fonts/scripts/stylesheets/images, minimal inline `<style>` only.
- Clearly informs humans that the URL is an AXP endpoint for AI agents and programmatic clients, displays the protocol version and mounted paths, links to the AXP spec and docs, and shows a minimal `curl` `session.open` snippet.
- All dynamic/operator-supplied strings MUST be HTML-escaped (`&`, `<`, `>`, `"`, `'`).

### 5. MCP edge browser explainer (`GET` / `HEAD` on `<base>/mcp`)

AXP's inbound MCP edge (`crates/axp-transport/src/mcp_edge.rs`) negotiates MCP protocol versions `2025-06-18` and `2025-03-26` (defaulting to `2025-03-26` when omitted). Per MCP Streamable HTTP `2025-03-26`, clients probing for an unsolicited server-to-client SSE stream send `GET /mcp` with `Accept: text/event-stream` and expect `405 Method Not Allowed` when SSE `GET` is unsupported.

To preserve strict MCP client compatibility while eliminating blank browser pages:

- **If `Accept` explicitly lists `text/event-stream` (with `q > 0`), OR does NOT explicitly include `text/html` with `q >= application/json` and `q >= */*`:**
  Return `405 Method Not Allowed` with `Allow: POST, DELETE` (exact MCP Streamable HTTP behavior; identical to `curl`, MCP SDKs, and SSE probes).
- **If `Accept` explicitly includes `text/html` (with `q > 0`), `q >= application/json` and `q >= */*`, and does NOT request `text/event-stream` (i.e. normal browser navigation):**
  Return `200 OK` with `Content-Type: text/html; charset=utf-8`, `Content-Length`, representation-bound `ETag: "mcp-html-..."` (honoring `If-None-Match` → `304`), `Vary: Accept`, `Cache-Control: public, max-age=300`, `AXP-Protocol-Version: <PROTOCOL_VERSION>`, `X-Content-Type-Options: nosniff`, and strict CSP (`default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'`). `HEAD` returns the same status and headers with an empty body.

When an embedder disables the MCP edge (`ServerPolicy::with_mcp_edge(false)`), `<base>/mcp` is not mounted and `DiscoveryEndpoints.mcp` is omitted (`None`).
The MCP browser notice MUST:

1. State clearly that this URL is an **MCP (Model Context Protocol) Streamable HTTP (`POST`) endpoint** for AI clients, not a web page.
2. State that this MCP server is **served under AXP (`<PROTOCOL_VERSION>`)**, linking to:
   - the MCP specification (`https://modelcontextprotocol.io/specification`),
   - the AXP protocol specification (`spec_url`), and
   - the parent AXP endpoint (`endpoints.rpc`, e.g. `/axp`).
3. Include only static protocol facts (the MCP protocol version served by the edge and the required `POST` headers `Authorization: Bearer <cap_token>` and `x-axp-session-id`), with the same strict L0 exclusion list (no tool lists, no resource lists, no host internals).

### 6. Optional operator-supplied public metadata

Operators may optionally configure public branding via `ServerPolicy` / `axp serve` flags:

- `--title <TEXT>` (default: `"AXP Runtime"`)
- `--summary <TEXT>` (default: generic AXP description)
- `--base-path <PATH>` (default: `"/"`)

Validation rules (fail fast at startup):

- `title`: 1..=80 UTF-8 bytes, single line (no `\r`, `\n`, or ASCII control characters).
- `summary`: 1..=240 UTF-8 bytes, single line (no `\r`, `\n`, or ASCII control characters).
- `spec_url` and `docs_url` remain fixed to canonical AXP links in the initial revision (preventing arbitrary link injection in HTML/Link headers).

### 7. Part 2 — Local run-directory endpoint discovery

> **Protocol `1.x`:** [RFC 0010](0010-v1-scope-and-compatibility.md) replaces the meaning of `protocol_version` in `LocalEndpointManifest` and adds `supported_versions`. The original text stays in force for `0.2.0`.

HTTP L0 discovery solves known-URL endpoints (`https://example.com/axp`). Local desktop and
embedded hosts (e.g. `127.0.0.1:0` ephemeral ports) also need zero-configuration local
discovery without hardcoding ports.

**Directory layout and permissions:**

- Default run directory (`default_local_run_dir`):
  1. `$AXP_RUNTIME_DIR` when set and non-empty,
  2. Unix: `$XDG_RUNTIME_DIR/axp`, else macOS `$HOME/Library/Application Support/axp/run`,
     else `$HOME/.local/state/axp/run`,
  3. Windows: `%LOCALAPPDATA%\axp\run`.
- Per-application directory: `<run_dir>/<app>/`, where `<app>` MUST match
  `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` (`axp_proto::validate_local_app_name`).
- On Unix, `<run_dir>` and `<run_dir>/<app>` MUST be `0700`, and manifest files MUST be written
  atomically (temp file + `sync_all` + `rename`) with `0600` permissions.

**Manifest schema (`axp_proto::LocalEndpointManifest`):**

```rust
pub struct LocalEndpointManifest {
    pub protocol: String,          // "axp"
    pub protocol_version: String,  // PROTOCOL_VERSION ("0.1.0")
    pub app: String,               // validated app slug
    pub pid: u32,                  // owning OS process ID
    pub started_at_millis: u64,    // epoch ms
    pub url: String,               // loopback HTTP(S) URL only
    pub bootstrap_token: Option<String>, // redacted in Debug; protected by 0600 mode
    pub title: Option<String>,
}
```

**Lifecycle and safety invariants:**

- On publish (`LocalEndpointGuard::publish` / `publish_in`), the host prunes dead-PID
  `<pid>.json` files and writes both `<pid>.json` and `latest.json` atomically.
- On `Drop`, `LocalEndpointGuard` removes `<pid>.json` and removes `latest.json` only if
  `latest.json` still references its own `pid`.
- Both publisher and client (`axp_client::Client::connect_local` / `discover_local_in`) MUST
  reject non-loopback URLs and URLs carrying embedded credentials so a tampered manifest cannot
  redirect bootstrap tokens to a remote host.
- Client discovery checks `latest.json` first, falling back to the newest live `<pid>.json`
  when `latest.json` is absent or points to a dead PID.

### 8. Client API and conformance requirements

- **`axp-client`:**
  - `Client::discover(&self) -> Result<DiscoveryDocument>`, issuing `GET <base_url>` with `Accept: application/json`, validating `protocol == "axp"`, and decoding `DiscoveryDocument`.
  - `Client::connect_local(app)` / `Client::connect_local_in(run_dir, app)` returning `LocalConnection { client, manifest }`.
- **Conformance suite (`crates/axp-transport/tests/conformance.rs`):**
  - `GET /` and `GET /axp` / `GET /axp/` content negotiation across `application/json`, `text/markdown`, `text/plain`, `text/html`, `*/*`, missing `Accept`, and unsupported `Accept` (`406`).
  - `HEAD` parity (exact headers + `Content-Length`, empty body), representation-scoped `ETag` uniqueness across JSON/Markdown/plain/HTML, and RFC 9110 `If-None-Match` (`*`, comma list, `W/` weak match → `304`).
  - Optional MCP edge disablement: `with_mcp_edge(false)` omits `endpoints.mcp` and returns `404` on `/mcp`.
  - Zero-leak assertion: mount custom tools, MCP bridges, workspace roots, and bootstrap token; verify none of their names, paths, or auth posture appear in JSON, Markdown, or HTML L0 outputs.
  - `GET`/`HEAD /mcp` returns `405` (`Allow: POST, DELETE`) for `Accept: text/event-stream`, `Accept: application/json`, and missing `Accept`, and returns `200 text/html` referencing MCP + AXP for browser `Accept: text/html,application/xhtml+xml,...`.
  - Security regression: `Origin` header still returns `403` on `GET` and `POST`; missing or disallowed `Host` returns `403`; `X-Forwarded-Prefix` / `X-Forwarded-Host` are ignored; HTML escapes `<script>` payloads in `title`/`summary`; `POST /axp` and `POST /axp/` both require `Content-Type: application/json` and execute full RPC lifecycle.
  - `axp-client` round-trip against both `/` and `--base-path /axp` (`discover()` + `open_session()` + `index()` + `attach_job()` + artifact `put`/`get`).

## Security implications

- **No capability or privilege leakage:** By excluding capabilities, features, sandbox tiers, workspaces, and auth posture from L0, unauthenticated `GET` reveals nothing beyond "an AXP `0.1.0` runtime listens at this path". This follows the same principle as MCP SEP-2127 excluding primitives from Server Cards and preserves AXP's zero-existence-oracle guarantee.
- **Local daemon anti-fingerprinting (`Origin` check kept strict):** Unlike cloud-only Server Cards that recommend `Access-Control-Allow-Origin: *`, AXP runs on `127.0.0.1:7300` by default. Allowing cross-origin `GET` by default would let arbitrary websites probe localhost ports to detect local AXP daemons. Keeping `security_middleware`'s `Origin` rejection active on `GET` blocks browser cross-origin reads while still allowing top-level human navigation (browsers do not send `Origin` on top-level `GET`).
- **DNS rebinding and proxy-header spoofing protection:** `Host` header validation in `security_middleware` rejects missing, duplicate, malformed, or disallowed `Host` values (`403 Forbidden`) on every route. Untrusted `X-Forwarded-Prefix` / `X-Forwarded-Host` headers are never used to construct `endpoints.*` or HTML links.
- **XSS and injection hardening:** HTML responses are static, script-free, escaped for all interpolated fields, and guarded by `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'` and `X-Content-Type-Options: nosniff`.
- **Local manifest credential containment:** `LocalEndpointManifest` may hold a local `bootstrap_token`, so manifests MUST reside in `0700` per-user directories with `0600` file permissions, redact `bootstrap_token` in `Debug`, and allow loopback URLs only.
- **Honest limit:** Any party with network reachability to the bound address and a valid `Host` header can learn that an AXP `0.1.0` endpoint exists at that path. Operators running private runtimes should rely on UDS (`0600`), loopback binding, or network/proxy access controls.

## Backward compatibility

This proposal is **strictly additive and backward compatible**:

- Default `base_path` remains `"/"`.
- Existing routes (`POST /`, `POST /mcp`, `GET /job/attach`, `PUT /artifacts`, `GET /artifacts/{id}`) keep identical request/response semantics.
- Existing `axp-client` callers require no changes; `Client::discover()` is opt-in.
- MCP clients calling `POST /mcp` or probing `GET /mcp` with `Accept: text/event-stream` observe identical behavior (`405` on SSE `GET`).
- Only clients that previously relied on `GET /` returning `405` will now receive `200 OK` discovery metadata.

## Alternatives considered

1. **Primary discovery at `/.well-known/axp.json`:** Rejected as the primary mechanism. Per RFC 8615 guidance, well-known URIs are origin-wide (1:1 per host) and break subpath or multi-instance deployments such as `https://example.com/axp` or multi-tenant hosts. Endpoint-scoped `GET <base>` works everywhere (root, subpath, localhost port) without IANA registration. Domain-level discovery can optionally layer on standard RFC 9727 `/.well-known/api-catalog` later.
2. **Advertising capabilities or negotiated features in L0:** Rejected. Tools and feature grants depend on the authenticated session and deployment policy; advertising them pre-auth leaks private host surface and creates drift against `session.open` / `axp.index`.
3. **Enabling `Access-Control-Allow-Origin: *` on `GET` discovery by default:** Rejected. Unsafe for AXP's default loopback deployment because web pages could fingerprint local daemons.
4. **Hardcoding `/axp` as the mandatory path:** Rejected. Breaks existing `/` clients/tests and violates HTTP/RFC 9727 practice of letting operators choose mount paths.
5. **Leaving `GET /mcp` as an empty `405` for browsers:** Rejected. Browsers opening `/mcp` still hit a dead end; discriminating strictly on `Accept` preserves MCP `405` compliance for SSE/programmatic clients while giving humans a clear explanation linking MCP and AXP.

## Unresolved questions

1. **Opt-in public CORS for L0 discovery:** Should a future flag (e.g. `--allow-public-discovery-cors`) permit cross-origin `GET` discovery for public web registries/directories hosted behind non-loopback domains, while keeping loopback strict?
2. **RFC 9727 `/.well-known/api-catalog` integration:** Should `axp serve` (or reverse-proxy docs) include a recipe for linking `/axp` from a domain's `/.well-known/api-catalog` document?
3. **`AXP-Protocol-Version` header rollout:** RFC 0001 introduces `AXP-Protocol-Version: 0.1.0` across HTTP responses; implementation of this RFC should emit `AXP-Protocol-Version` on `GET`/`HEAD` discovery responses and align with RFC 0001's header validation when implemented.
