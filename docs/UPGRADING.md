# Move to AXP 1.0

This guide is for projects that use an AXP `0.x` release. Find your part:

- [You run `axp serve`](#you-run-axp-serve)
- [You call a server](#you-call-a-server)
- [You embed the Rust crates](#you-embed-the-rust-crates)

## You run `axp serve`

1. Stop the server and copy the whole state directory. The new version converts it once. An older version cannot open it afterwards, so a downgrade needs your copy.
2. Give every tool its prefix in `--default-capability` and in your config files: `tool:read_file`, not `read_file`. The server stops at the start when one has no prefix, and names it.
3. Pass `--allow-code-jobs` if your clients send `code` jobs. They are off by default, because they run inside the server process.
4. Start the new version. Sessions that used protocol `0.1.0` end, and so do their jobs.

Clients that use protocol `0.2.0` still work. When all of them have moved, pass `--min-protocol-version 1.0.0`.

Scripts that call `axp run` now get the exit code of the job. Before, every error gave `1`.

## You call a server

### From protocol `0.2.0`

| Topic | `0.2.0` | `1.0.0` |
| ----- | ------- | ------- |
| Version | `"protocol_version": "0.2.0"` | `"protocol_version": "1.0.0"` |
| Tool grant | `read_file` or `tool:read_file` | `tool:read_file` |
| Unknown field, wrong value | Ignored, or an error without a reason | Error `-32602`. `field_path` names the field and `details.reason` says why. |
| Field that appears twice | The last value counts | Error `duplicate_field` |
| Own fields | Any name | The name starts with `x-` |
| Profiles, when you leave them out | Every profile of the server | The four stable ones |
| Version of a stable profile | `"0.2"` | `"1.0"` |
| `code` jobs | Part of `axp.execution` | Name the profile `"axp.code": ["0.1"]` |
| Job stream | `format` selects `log` or `structured` | Always structured events. Leave `format` out. |
| Output bytes in the stream | A list of numbers in the `log` format, Base64 in `structured` | Base64 |
| Number of the first event | `0` in the `log` format, `1` in `structured` | `1` |
| Sandbox tier that the host cannot run | `session.open` works and the job fails | `session.open` fails with `tier_unavailable` |
| Large integers | Any 64-bit number | At most `2^53 - 1` |

### From protocol `0.1.0`

The server refuses `0.1.0`, and also a `session.open` without `protocol_version`. Besides the table above:

- Put the workspace in `resources`: `[{"kind": "workspace", "id": "/absolute/path"}]`. The field `workspace` is gone.
- Ask for `fs.read($workspace)` in `capabilities`. Before, a session could read its workspace without asking.
- Use `profiles` in place of `features`.

A request that opens a session and reads the workspace:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "session.open",
  "params": {
    "protocol_version": "1.0.0",
    "resources": [{ "kind": "workspace", "id": "/absolute/path" }],
    "sandbox_tier": "kernel-lsm",
    "capabilities": ["fs.read($workspace)", "proc.spawn"]
  }
}
```

### Work with old and new servers

Send `1.0.0` first. An old server answers with `unsupported_protocol_version` and no `details.supported_versions`. You can then try once more with `0.2.0`. On `0.2.0`, check fields and grants yourself before you send them, because the server ignores mistakes. The Rust client does all of this for you.

### Check your client

`axp-conformance client` runs your client against a scripted server and reports each rule that it breaks. See [CONFORMANCE.md](CONFORMANCE.md#check-a-client).

## You embed the Rust crates

`axp-proto`, `axp-client` and `axp-cli` move to `1.0.0`. The other crates move to `0.11.0`. Update them together.

| Before | Now |
| ------ | --- |
| `SessionOpenRequest { .. }` and other struct literals | The constructors, such as `SessionOpenRequest::v1_0().with_capabilities(..)`. The structs are `#[non_exhaustive]`. |
| `match` over a wire enum without a wildcard | Add a `_` arm |
| `Client::with_http_client` | `Client::builder(url)?.timeout(..).build()` |
| Types for channels, leases and environments in `axp-client` | Turn on the Cargo feature `preview` |
| `ServerPolicy { default_capabilities, max_capabilities, .. }` | `with_default_capabilities_wire` and `with_max_capabilities_wire`. They return an error for a wrong grant. |
| `CapabilitySet::from_wire` | `from_wire_strict_indexed` for your own config, `from_wire_lenient` for `0.2.0` clients |
| `SessionOptions::default()` opened a `0.1.0` session | It opens a `1.0.0` session with the stable profiles |
| `code` jobs worked without a switch | `ServerPolicy::with_allow_code_jobs(true)` |
| `LocalEndpointGuard::publish(..)` | It also takes the lowest protocol version that you accept |

An application that gives its own functions to agents (`InProcessProvider`) keeps working. Grant each function as `tool:<name>`.

Registration now refuses an input schema with a keyword that AXP cannot enforce, such as a misspelled `minLenght`. Rules that were skipped before, such as `pattern` and `oneOf`, now apply to every call. See [Input schemas](RUNTIME-API.md#input-schemas).

## Something does not work

[Open a beta report](https://github.com/ml-rust/axp/issues/new?template=beta-report.yml) with the version you come from.
