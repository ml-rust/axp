# Contributing to AXP

Thanks for your interest in AXP. The protocol is being designed in the open, and contributions —
ideas, critiques, prototypes, and implementations — are all welcome. Protocol `1.0.0` is frozen, so a
protocol change needs an RFC.

## Ways to contribute

- **Discuss the design.** Open an issue to ask a question, point out a gap, or challenge a decision.
  Honest technical pushback is valued.
- **Propose a change via RFC.** Anything that affects the protocol surface (messages, capabilities,
  discovery, security model, transports) goes through a written RFC so the rationale is recorded and
  reviewable. See *RFC process* below.
- **Prototype.** Experimental clients, providers, sandbox backends, or SDKs are great even if rough —
  real implementations surface real problems.
- **Test the beta.** Run your application, server or client on AXP `1.0` and
  [open a beta report](https://github.com/ml-rust/axp/issues/new?template=beta-report.yml).
- **Improve docs.** Clarifications, examples, and corrections to `docs/` are appreciated.

Report a vulnerability privately, never in a public issue or pull request. See [SECURITY.md](SECURITY.md).

## RFC process

1. **Open an issue first** to sketch the idea and gauge interest, so effort isn't wasted on something
   out of scope.
2. **Submit an RFC** by copying [`rfcs/0000-template.md`](rfcs/0000-template.md) and opening a PR.
   A good RFC covers: the motivation, the proposed design, alternatives considered, security
   implications, and backward-compatibility. See [`rfcs/README.md`](rfcs/README.md) for details.
3. **Discussion happens on the PR.** Decisions favor clear technical reasoning and the project's
   design principles (see `docs/AXP-ARCHITECTURE.md`).
4. **Acceptance** is recorded in the RFC. Implementation can then proceed.

Small, non-protocol changes (typos, doc fixes, bug fixes in tooling) can skip the RFC and go straight
to a PR.

## Design principles

AXP aims to be **safe by default, lean on context, and interoperable**. Proposals are weighed against:

- **Security first** — does it preserve least-privilege, the sandbox boundary, and control/data-plane
  separation? Changes that weaken the default security posture need strong justification.
- **Honest guarantees** — capabilities and sandbox tiers must state what they provide across
  platforms. They must not imply more.
- **Interoperability** — does it stay compatible with MCP interop where relevant?
- **Simplicity** — prefer the smallest design that solves the real need.

## Development setup

The runtime is written in **Rust**. Use Rust 1.88 or later. Run these commands from the repo root. The root `Cargo.toml` defines the whole workspace.

```bash
cargo build
cargo test
```

The `kernel-lsm` sandbox works on Linux only. See [README](README.md#sandbox-tiers).

## Conformance

`axp-conformance` checks a running server over HTTP and SSE. See [docs/CONFORMANCE.md](docs/CONFORMANCE.md).

## Versions and releases

The workspace has two version lines (RFC 0010 section 10).

| Line | Crates | Version in the manifest |
| ---- | ------ | ----------------------- |
| Stable | `axp-proto`, `axp-client`, `axp-cli` | The tag version, for example `1.0.0` |
| Internal | `axp-core`, `axp-transport`, `axp-sandbox`, `axp-codemode`, `axp-studio`, `axp-env-*` | `0.M.P`. A breaking change raises `M`. |

`axp-conformance` is never published.

A release runs in this order:

1. The release commit sets the versions in the manifests. It raises the internal `0.M.P` whenever internal code changed, because the release skips a crate version that crates.io already has. It adds a changelog section named with the tag version, and names the internal version in that section.
2. Push the tag `vX.Y.Z` or `vX.Y.Z-label.N`. `Release Prepare` checks the tag against the manifests and the changelog, then runs the whole CI suite.
3. When `Release Prepare` is green, start `Release` by hand with the tag. It publishes the crates in dependency order and creates the GitHub release.

| Tag | `axp-proto`, `axp-client`, `axp-cli` | Other published crates |
| --- | ------------------------------------ | ---------------------- |
| `v1.0.0` | `1.0.0` | `0.M.P` from the manifests |
| `v1.0.0-beta.1` | `1.0.0-beta.1` | `0.M.P-beta.1` |

A tag with a label is a GitHub pre-release and is never the latest release. `cargo install axp-cli` skips it. Install it with `cargo install axp-cli --version 1.0.0-beta.1`. The stamp of a pre-release makes `Cargo.lock` stale for the workspace crates, so run `cargo update --workspace` before a `--locked` build of a stamped tree.

## Code of conduct

Please be respectful and constructive. We follow the [Contributor Covenant](CODE_OF_CONDUCT.md).
Assume good faith, critique ideas rather than people, and keep discussion technical.

## Licensing

By contributing, you agree that your contributions are licensed under the project's **Apache License
2.0**. The project has not confirmed a Developer Certificate of Origin (DCO) sign-off requirement.
Use `git commit -s` to add a sign-off.

## Questions

Open an issue, or ask on [Discord](https://discord.gg/jBhFk9kHPg). If you are not sure whether
something is worth raising, raise it. AXP `1.0` is in public beta, so a report now can still change it.
