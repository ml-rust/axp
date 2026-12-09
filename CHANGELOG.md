# Changelog

All notable changes to this project appear in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `studio`: desktop apps can share one assistant runtime (activity feed, LLM client, tool loop, and local server) instead of keeping their own copy. Depend on the new `axp-studio` crate and describe your app's tools to it.

## [0.1.0] - 2026-12-07

### Added

- `runtime`: add an embeddable in-process runtime, typed tool schemas, and synchronous job waiting.
- `client`: add token login, batch discovery and state reads, approval replies, structured streams, and artifact transfers.
- `protocol`: add v0.1 negotiation, session delegation, job approvals, dry runs, and optimistic concurrency checks.
- `discovery`: add catalog filters, pagination, batch capability inspection, and read-only host state queries.
- `artifacts`: add content-addressed artifact storage, byte-range downloads, and structured job event streams.
- `mcp`: add an inbound MCP HTTP endpoint with artifact reads and a live MCP stdio client.
- `sandbox`: add Linux resource and seccomp limits, macOS Seatbelt support, and host capability probing.

### Changed

- `features`: allow disabling WebAssembly code mode and add optional zero-copy binary types, fast JSON parsing, and `reqwest` 0.13.

### Security

- `auth`: add bearer and session headers, bootstrap tokens, and workspace-root containment flags.
- `http`: add `Host`, `Origin`, and `Content-Type` request checks, process-group cleanup, and constant-time session auth.
