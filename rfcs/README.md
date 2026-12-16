# AXP RFCs

Substantial changes to AXP go through an **RFC (Request for Comments)** process, so the reasoning
behind the protocol stays visible and reviewable. This keeps the design honest and lets the community
weigh in before something becomes part of the spec.

## When an RFC is needed

Use an RFC for anything that affects the **protocol surface or its guarantees**, such as:

- New or changed messages, methods, or capabilities
- Changes to the discovery, execution, session, or sandbox model
- Security-model changes (capabilities, tiers, egress, control/data-plane separation)
- New transports or wire-format options
- MCP interop behavior
- Anything that affects backward compatibility

You do **not** need an RFC for: typo and documentation fixes, small bug fixes in tooling, examples,
or internal refactors that don't change observable behavior. Send those as a normal PR.

## Process

1. **Open an issue first** to float the idea and check scope/interest before investing in a full write-up.
2. **Copy `0000-template.md`** to `rfcs/0000-my-feature.md` (keep `0000` until a number is assigned)
   and open a pull request.
3. **Discussion happens on the PR.** Expect questions and revisions. Decisions favor clear technical
   reasoning and the project's design principles (see `docs/AXP-ARCHITECTURE.md` and `CONTRIBUTING.md`).
4. **On acceptance**, the RFC is assigned its number, merged with status `Accepted`, and implementation
   can begin. Rejected RFCs are still merged (with status `Rejected` and a short rationale) so the
   history of decisions — including the roads not taken — is preserved.

## Statuses

| Status       | Meaning                                         |
| ------------ | ----------------------------------------------- |
| `Draft`      | Under discussion on a PR                        |
| `Accepted`   | Approved; may be implemented                    |
| `Rejected`   | Not adopted; kept for the record with rationale |
| `Superseded` | Replaced by a later RFC (linked)                |

## Index

| RFC | Title | Status |
| --- | --- | --- |
| [0000](0000-endpoint-discovery.md) | Endpoint Discovery, Base-Path Mounting, and Browser-Friendly Self-Description | Accepted |
| [0001](0001-v0-1-protocol-and-embeddable-runtime.md) | v0.1 Protocol and Embeddable Runtime | Accepted |
| [0002](0002-resources-profiles-guarantees.md) | Resources, Profiles, Security Guarantees, and Session Lifecycle | Accepted |
| [0003](0003-channels-and-terminal.md) | Channels and the Terminal Profile | Accepted |
| [0004](0004-control-leases.md) | Control Leases and Takeover | Accepted |
| [0005](0005-network-egress.md) | Network Egress Enforcement | Accepted |
| [0006](0006-environment-profile.md) | Execution Environments | Accepted |
| [0007](0007-windows-process-token.md) | Windows Process-Token Sandbox | Accepted |
| [0008](0008-vm-environments.md) | VM Environments on macOS and Windows | Accepted |
| [0009](0009-reattach-running.md) | Running Process Trees Across a Host Restart | Accepted |
| [0010](0010-v1-scope-and-compatibility.md) | v1 Scope and Compatibility Policy | Accepted |
