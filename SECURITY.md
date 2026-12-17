# Security policy

## Report a vulnerability

Report it privately through GitHub: [open a private report](https://github.com/ml-rust/axp/security/advisories/new). Do not open a public issue or pull request for it.

Include what you can:

- The AXP version, the operating system and the CPU architecture.
- The sandbox tier, the grants and the `axp serve` options in use.
- The steps or the code that shows the problem.
- What an attacker gains.

We discuss the report and the fix with you in that private thread. We publish an advisory with the release that contains the fix, and credit you there unless you ask us not to.

## Supported versions

Security support follows RFC 0010 §11. AXP `1.0` is in public beta, so the `1.x` rows start with `1.0.0`.

| Release line | Security fixes |
| ------------ | -------------- |
| Latest `1.x` minor (including its runtime crates, e.g. `axp-core` `0.x`) | Yes |
| Older `1.x` minors | No (upgrade within `1.x` is compatible) |
| Last `1.x` minor after `2.0.0` | 12 months after `2.0.0` |
| `0.10.x` | Until `1.0.0` is released |
| `0.9.x` and older | No |
| Pre-releases of `1.0.0` | In the next pre-release. Upgrade to it. |

Published advisories are on the [advisories page](https://github.com/ml-rust/axp/security/advisories). The `Security` sections of the [changelog](CHANGELOG.md) list every security fix.

## What counts as a vulnerability

Report anything that lets a client, a job or a guest do more than its grants and its sandbox tier allow. Examples:

- A job reads, writes or connects outside its grants.
- WebAssembly code or an environment guest reaches the host.
- A session uses another session's jobs, channels, leases, artifacts or state.
- A request passes without a valid token, `Host` or `Origin`.
- A tier or a grant is reported as enforced when it is not.
- One client stops the server for all clients.

These are known limits and operator switches:

- One server is one trust domain. Every session runs as the server's OS user. Run one server per OS user for tenants that do not trust each other.
- `dev-none` confines nothing. It runs only with `--allow-dev-none`.
- `axp.code` (`0.1` preview) runs WebAssembly components inside the server process. It is disabled by default; enable only with `--allow-code-jobs`.
- `0.2.0` sessions ignore unknown request fields and treat bare words as tool grants. Pass `--min-protocol-version 1.0.0` to refuse `0.2.0` sessions.
- The server speaks plain HTTP. Put a TLS proxy in front of it for remote use.
- An operating system sandbox shares the host kernel, so it does not stop a kernel exploit.
- A sandbox does not stop prompt injection. It limits what an injected agent can do.

The [architecture document](docs/AXP-ARCHITECTURE.md#7-security-model-zero-trust-local-execution) describes the security model, and the [threat model](docs/THREAT-MODEL.md) maps guarantees to CI test coverage and known gaps.
