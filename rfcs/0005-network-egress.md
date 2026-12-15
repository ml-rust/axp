# RFC 0005 — Network Egress Enforcement

|                    |                                            |
| ------------------ | ------------------------------------------ |
| **Status**         | Accepted                                   |
| **Author(s)**      | AXP Maintainers                            |
| **Created**        | 2026-12-12                                 |
| **Tracking issue** | https://github.com/ml-rust/axp/issues/9    |
| **Supersedes**     | —                                          |

## Summary

This RFC makes `net.connect(<host>)` an enforced grant. Today it fails with `grant_unenforced` on every sandboxed tier of a `0.2.0` session. A sandboxed agent cannot install a package or call an API.

The design has two parts:

- **Egress proxy:** the AXP runtime runs an HTTP and SOCKS5 proxy for each sandboxed process tree. The proxy allows a connection only when a `net.connect` grant covers the requested host and port.
- **OS confinement:** the sandbox backend removes every other network path. On Linux, the process tree runs in its own network namespace with loopback only. On macOS, the Seatbelt profile allows outbound TCP to the proxy port only.

The `net.egress_scope` guarantee, reserved in RFC 0002, becomes available on `kernel-lsm` and `process-token`. The grant syntax gains an optional port, an exact-host form `=<name>` and exact IP literals. Sandboxed tiers also reject grants that cannot be enforced safely, such as `localhost` or a public suffix. No method or profile is added. The protocol version stays `0.2.0`.

## Motivation

RFC 0002 made `net.connect` fail closed on sandboxed tiers, because nothing filtered the network. That removed a false promise. It left a gap:

- **No network in a sandbox:** a client must choose between a sandbox with no network and `dev-none` with no sandbox at all.
- **All or nothing:** the sandbox's only network switch (`allow_network`) gives the child every IP address, every port and unfiltered DNS. A prompt-injected agent can send the workspace anywhere.
- **No audit:** network attempts are not audited (`docs/AXP-ARCHITECTURE.md` §7.5). An operator cannot see what an agent tried to reach.

Every workload in the charter hits the gap:

| Workload | Needs to reach | Must not reach |
| --- | --- | --- |
| Coding agent | `crates.io`, `registry.npmjs.org`, `github.com` | Any other host, the cloud metadata service |
| Browser agent | The sites in its task | The operator's intranet |
| Agent computer | A model API, a ticket system | The host's own AXP endpoint on loopback |
| Industrial agent | One historian service by IP address | The rest of the plant network |

Operating systems have no kernel primitive that filters by domain name. A domain allowlist therefore needs a process outside the sandbox that resolves names and makes the connection. That process is the egress proxy.

## Guide-level explanation

### Asking for network access

A client lists the hosts a session may reach:

```jsonc
// session.open params
{
  "protocol_version": "0.2.0",
  "resources": [{ "kind": "workspace", "id": "/projects/app" }],
  "sandbox_tier": "kernel-lsm",
  "capabilities": [
    "fs.read($workspace)", "fs.write($workspace)", "proc.spawn",
    "net.connect(=index.crates.io:443)", "net.connect(=static.crates.io:443)",
    "net.connect(github.com:443)"
  ],
  "required_guarantees": ["net.egress_scope"]
}
```

```jsonc
// result, grants excerpt
{ "grant": "net.connect(=index.crates.io:443)",  "enforced_by": "runtime", "guarantees": ["net.egress_scope"] },
{ "grant": "net.connect(=static.crates.io:443)", "enforced_by": "runtime", "guarantees": ["net.egress_scope"] },
{ "grant": "net.connect(github.com:443)",        "enforced_by": "runtime", "guarantees": ["net.egress_scope"] }
```

- `net.connect(=index.crates.io:443)` covers that one host on port 443.
- `net.connect(github.com:443)` covers `github.com` and every subdomain, on port 443.

### What the process sees

A process tree with a `net.connect` grant starts with proxy variables set. On Linux:

```sh
HTTP_PROXY=http://axp:4f1c…@127.0.0.1:3128
HTTPS_PROXY=http://axp:4f1c…@127.0.0.1:3128
ALL_PROXY=socks5h://axp:4f1c…@127.0.0.1:3128
```

`cargo fetch`, `curl`, `git` and `pip` read these variables and work unchanged. A program that ignores them gets a connection error. It never gets a direct path to the network.

### What a denial looks like

```text
$ curl https://example.org
curl: (56) CONNECT tunnel failed, response 403
```

The proxy body names the host and the reason, `egress_not_granted`. The session's `session.audit` log records an `egress_denied` event. A name the grants do not cover is never resolved, so a denied name never reaches DNS.

## Reference-level explanation

### 1. Versioning and scope

- **No new profile:** this RFC adds no method, frame or resource kind. A client opts in through grants and `required_guarantees`.
- **Protocol version:** stays `0.2.0`. Accepting `net.connect` on sandboxed tiers, where it never worked, is additive. The Backward compatibility section lists every narrowing, each a security or defect fix.
- **Discovery of support:** a client learns whether a host enforces egress from the `session.open` grant report. `required_guarantees: ["net.egress_scope"]` makes the open fail on a host that cannot.
- **`0.1.0` sessions:** a sandboxed `0.1.0` session with `net.connect` gets the same proxy. Where the host has no egress backend, it fails with `grant_unenforced`. Today such a session gets an unfiltered network through `allow_network`. That path is removed on every sandboxed tier.

**Process trees:** the runtime starts processes on three paths. Each one with a `net.connect` grant in its effective set gets a proxy. Without one it cannot create `AF_INET` or `AF_INET6` sockets, as today. That is not a full no-network guarantee: see Unix sockets in §5 and the unresolved questions.

| Path | Effective set |
| --- | --- |
| `command` job | The session's grants after job-level attenuation (`job.start` `capabilities`) |
| Subprocess tool job (`tool:<name>` with a resolved program) | The same |
| Terminal channel | The session's grants. A channel has no per-channel attenuation. |

Codemode jobs run in WebAssembly with no WASI or socket imports, so they have no network. Trusted in-process callbacks (`tool:*` implemented in the host process) and external MCP stdio servers run outside the sandbox and are not confined.

### 2. Grant syntax and matching

```text
net.connect(<host>)
net.connect(<host>:<port>)
host = dns-name | "=" dns-name | ipv4-literal | "[" ipv6-literal "]"
port = 1..65535
```

| Host form | Example | Covers |
| --- | --- | --- |
| DNS name (subtree) | `net.connect(example.com)` | `example.com` and every name that ends in `.example.com` |
| DNS name (exact) | `net.connect(=registry.npmjs.org)` | `registry.npmjs.org` only |
| IPv4 literal | `net.connect(10.0.4.20)` | That one address |
| IPv6 literal | `net.connect([fd00::14])` | That one address |

A subtree grant is broader than it looks. `net.connect(github.com)` also covers `gist.github.com` and every other subdomain, on every port. It also lets the tree make the proxy resolve any name under `github.com` (see DNS in Security implications). Clients that know the exact host and port use the exact form with a port, for example `net.connect(=github.com:443)`.

**Representation:** one parser reads every `net.connect` string: session requests on both protocol versions, `session.delegate`, and the server's `default_capabilities` and `max_capabilities`. It yields a typed value `{ host, port }`. `host` is one of `Subtree(name)`, `Exact(name)`, `Ip(addr)` or `Legacy(text)`. `port` is optional.

- **Extended syntax everywhere:** `:port`, the `=` prefix and bracketed IPv6 literals parse on every tier. They failed to parse before, so this is additive. IPv4 literals parsed before as names. They now parse as `Ip`. Under `dev-none` they are reported with `enforced_by: none`, like every `dev-none` grant.
- **`Legacy`:** a string that today's parser accepts but the strict rules below reject, for example `localhost`, `*`, a non-ASCII name or `10.0.0`. It carries no port. It keeps today's meaning: the name and every name that ends in `.<name>`.

**Server config:** a `Legacy` grant in `default_capabilities` or `max_capabilities` is a startup config error when the server allows any sandboxed tier. The server refuses to start and names the grant. A client never gets `invalid_params` for a grant it did not send.

**Strict grammar:** a session on a sandboxed tier, on either protocol version, accepts only grants that pass every rule below. A grant that parses as `Legacy`, or fails a rule, fails `session.open` with kind `invalid_params`.

- **DNS name:** ASCII only. At least two labels. Each label is 1 to 63 bytes of letters, digits and hyphens, with no leading or trailing hyphen. A label may be an A-label (`xn--…`). The last label is not all digits and does not start with `0x`, so no DNS name can be read as an IPv4 address. Total length is at most 253 bytes. The parser lowercases the name.
- **Non-ASCII names:** rejected. The error message says to use the A-label (punycode) form.
- **Public suffixes:** a subtree grant equal to a public suffix is rejected, for example `net.connect(github.io)`, `net.connect(co.uk)` or `net.connect(amazonaws.com)`. The runtime checks the ICANN and private sections of the Public Suffix List, from a snapshot bundled with each release. The exact form (`=github.io`) is accepted, because it covers one host.
- **IP literals:** an IPv4 literal is four decimal octets. An IPv6 literal is bracketed, in any RFC 4291 text form, with no zone id. The parser stores the canonical form. An IPv4-mapped IPv6 literal (`[::ffff:a.b.c.d]`) is stored as the IPv4 literal.
- **Single-label names and wildcards:** `net.connect(com)`, `net.connect(localhost)` and `net.connect(*)` are rejected.
- **Port:** optional. Omitted means every port. Port `0` is rejected.

**`dev-none` grammar:** a `dev-none` session also accepts `Legacy` grants, so no existing `dev-none` grant stops parsing. Nothing enforces a grant under `dev-none`.

**Attenuation (`permits`):** a parent grant permits a child grant when both hold:

- **Host:** one of these holds:
  - **Subtree parent:** the child's DNS name, subtree or exact, equals the parent or ends in `.<parent>`.
  - **Exact parent:** the child is the exact form of the same name.
  - **IP literal parent:** the child is the same IP literal.
  - **`Legacy` parent:** the child's name, of any kind except `Ip`, equals the parent or ends in `.<parent>`. This is today's rule.
  - **`Legacy` child:** only a `Legacy` parent can permit it. A strict parent never does.
- **Port:** the parent has no port, or both ports are equal.

The current `permits` applies the dot-suffix rule to IP literals, so `net.connect(0.0.5)` permits `net.connect(10.0.0.5)`. The IP literal rule above removes this defect on every tier.

**Destination matching:** the proxy allows a request for `(host, port)` when at least one grant in the tree's effective set covers it under the same rules. The request host is normalized first (§3).

### 3. The egress proxy

The runtime runs one proxy listener per sandboxed process tree. The listener belongs to the trusted AXP process, outside the sandbox.

**Protocols:**

| Protocol | Request | Requested destination |
| --- | --- | --- |
| HTTP forward proxy | `GET http://host[:port]/path` (absolute form) | URI host and port. Port defaults to 80. |
| HTTP `CONNECT` | `CONNECT host:port` | `host:port` |
| SOCKS5 `CONNECT` | Address type domain name, IPv4 or IPv6 | Address and port |

- **SOCKS5 `BIND` and `UDP ASSOCIATE`:** refused with SOCKS reply `0x07` (command not supported). UDP, QUIC and HTTP/3 are out of scope.
- **SOCKS4 and SOCKS4a:** refused. The proxy closes the connection.
- **Authentication:** every request carries the per-tree credential, user `axp` and a 128-bit random password. HTTP uses `Proxy-Authorization: Basic`. SOCKS5 uses username/password auth (RFC 1929). A missing or wrong credential fails with HTTP `407` or SOCKS auth failure. The credential stops other local processes from using the listener. It is not a secret from the sandboxed tree.

**Request host normalization:** before matching, the proxy:

- **Case and dot:** lowercases the host and removes one trailing dot.
- **Mapped addresses:** rewrites an IPv4-mapped IPv6 address to its IPv4 form.
- **Rejects:** a non-ASCII host, a zone id, or userinfo (`user@host`) in the URI or `CONNECT` authority. These fail with reason `invalid_host`.

**HTTP forward proxy rules:**

- **One request per connection:** the proxy reads one request head per client connection. It sends the request upstream with `Connection: close`, then relays bytes until either side closes. The destination is fixed for the life of the connection. Bytes after the first request go only to that granted destination.
- **`Host` header:** a `Host` header that differs from the URI authority fails with HTTP `400`.
- **Header stripping:** the proxy removes `Proxy-Authorization`, `Proxy-Connection`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade` and every header named in `Connection` before it forwards the head. The per-tree credential never leaves the host.
- **Strict framing:** the proxy fails these with HTTP `400` and closes the connection:
  - **Head size:** a request head over 16 KiB.
  - **Line format:** a bare CR or LF, obsolete line folding, or a header name with whitespace or non-token bytes.
  - **Duplicates:** more than one `Host`, `Content-Length` or `Proxy-Authorization` header, or a `Content-Length` with a list of values.
  - **Body framing:** `Transfer-Encoding` with `Content-Length`, or a `Transfer-Encoding` whose last coding is not `chunked`.
  - **Version:** anything other than `HTTP/1.0` or `HTTP/1.1`.
  - **`CONNECT` with a body.**
- **No body parsing:** the proxy relays body bytes as they arrive and never parses them.

**Decision order:** the proxy applies these steps in order and stops at the first denial.

1. **Request:** read and parse the request within `egress_request_timeout_ms`.
2. **Credential:** a missing or wrong credential is refused.
3. **Grant:** the normalized destination must match a grant. A DNS name is matched before any resolution.
4. **Limits:** every limit in §7 must have room, including a lookup slot for a DNS name.
5. **Resolution:** the proxy resolves a DNS name with the host's resolver within `egress_resolve_timeout_ms`. It never resolves a name that failed step 3.
6. **Address class:** every resolved address must be public (see below). One non-public address denies the request.
7. **Connect:** the proxy connects to a checked address within `egress_connect_timeout_ms`. It never resolves the name a second time.
8. **Reply:** the proxy sends its success reply (HTTP `200` for `CONNECT`, SOCKS5 success) and starts relaying in both directions.

The time before a decision is therefore bounded by the sum of the request, resolve and connect timeouts.

**Non-public addresses:** an address is public only when the IANA IPv4 and IPv6 Special-Purpose Address Registries do not mark its range "Globally Reachable: False". The runtime bundles a snapshot of both registries with each release. It also treats as non-public:

| Range | Rule |
| --- | --- |
| `::ffff:0:0/96`, `::/96` | Judged by the embedded IPv4 address |
| `64:ff9b::/96` | Judged by the embedded IPv4 address |
| `64:ff9b:1::/48` | Judged by the embedded IPv4 address. The network picks the prefix length, so the address is public only when its `/48`, `/56`, `/64` and `/96` readings (RFC 6052) are all public. When bits 48 to 95 are zero, only the `/96` reading counts. |
| `2002::/16` (6to4) | Judged by the embedded IPv4 address |
| `2001::/23`, which holds Teredo (`2001::/32`) | Non-public, except `2001:1::1` to `2001:1::3`, `2001:3::/32` and `2001:4:112::/48` |

Examples of non-public ranges: loopback, RFC 1918 private ranges, `fc00::/7`, link-local (`169.254.0.0/16`, which holds cloud metadata services, and `fe80::/10`), `100.64.0.0/10`, the documentation ranges, `fec0::/10`, multicast and broadcast.

Two cases skip the address class check:

- **IP literal grant:** a grant such as `net.connect(10.0.4.20)` names its address. The operator chose it.
- **Host policy:** a DNS name listed in `egress_private_hosts` may resolve to non-public addresses.

**TLS name check:** a best-effort hardening step on `CONNECT` and SOCKS5 tunnels to a DNS-name destination. It is not part of the guarantee (§6).

- **Server-first protocols:** relay starts in both directions at step 8. Bytes from the server go to the client at once, so SSH, SMTP and IMAP work.
- **When it runs:** only when the first client byte is `0x16` (a TLS handshake record) and no server byte arrived before it. Otherwise the tunnel is not TLS and the check is skipped.
- **Reading the ClientHello:** the proxy holds client bytes until the ClientHello is complete, then checks it. It reassembles across TCP segments and TLS records, up to 16 KiB, within `egress_request_timeout_ms` of the first byte. Checked bytes then go upstream unchanged.
- **Server name present:** it must equal the requested host. Otherwise the tunnel closes with `egress_tls_name_mismatch`.
- **Server name absent, or Encrypted ClientHello:** the tunnel passes.
- **Malformed, over the cap, or late:** the tunnel closes with `egress_tls_invalid`.
- **IP literal destination:** no check. The grant names the address.

**Denial responses:**

| Reason | HTTP status | SOCKS5 |
| --- | --- | --- |
| `egress_not_granted` | `403` | Reply `0x02` |
| `egress_private_address` | `403` | Reply `0x02` |
| `egress_resolve_failed` | `502` | Reply `0x04` |
| `egress_connect_failed` | `502` | Reply `0x05` |
| `egress_limit` | `429` | Reply `0x01` |
| `invalid_host` | `400` | Reply `0x08` |
| `egress_tls_name_mismatch`, `egress_tls_invalid` | Tunnel closed after `200` | Tunnel closed after success |

An HTTP denial body is plain text: the reason, the host and the port. It never lists the grants.

**Teardown:**

- **Idle timeout:** a tunnel with no bytes in either direction for `egress_idle_timeout_ms` closes.
- **Tree end:** when the job ends or the terminal channel closes, the runtime closes the listener and every open tunnel.
- **Session end:** ending a session ends its jobs and channels, so it closes their proxies.
- **Grant binding:** each tunnel records the grants that covered its destination when it opened. When a grant leaves the tree's effective set, the proxy closes at once every tunnel that no remaining grant covers. Today a grant leaves the set only when the session or tree ends. A later RFC that withdraws grants mid-session inherits this rule unchanged.

### 4. Environment passed to the process tree

| Variable | Value |
| --- | --- |
| `HTTP_PROXY`, `http_proxy` | `http://axp:<password>@127.0.0.1:<port>` |
| `HTTPS_PROXY`, `https_proxy` | Same as `HTTP_PROXY` |
| `ALL_PROXY`, `all_proxy` | `socks5h://axp:<password>@127.0.0.1:<port>` |
| `NO_PROXY`, `no_proxy` | Empty |

- **Port:** `3128` on Linux, a fixed port inside each tree's own namespace. On macOS, the port of the host-side listener (§5).
- **Programs that ignore the variables:** they fail to connect. Confinement does not depend on a program honoring them.
- **Command and tool jobs:** `job.start` takes no environment, so a job cannot override the variables.
- **Terminal channels:** when the channel gets a proxy, the runtime drops `channel.open` `env` entries with these names, in any letter case. This matches how it already drops `PATH`, `LD_*` and the other blocked keys (`is_blocked_env_key`).
- **No grant:** a tree with no `net.connect` grant gets no proxy and no variables. Its network sockets stay blocked as today.

### 5. OS confinement

The proxy enforces the allowlist only if the tree has no other way out. Each backend removes every other path.

**Every backend:**

- **Inherited descriptors:** before exec, the child marks every descriptor above 2 close-on-exec. A socket, pipe or file the AXP process holds never reaches the tree. On Linux this uses `close_range(3, ~0, CLOSE_RANGE_CLOEXEC)`. Where `close_range` is missing or fails, the hook calls `fcntl` on each descriptor below the soft `RLIMIT_NOFILE`, capped at 2^20. This applies to every tier, `dev-none` included. RFC 0002's `fs.write_scope` already promises it.
- **Descriptor passing:** with the Unix socket rules below, the tree shares a socket only with its own processes, or with a process that connects in to a socket the tree serves. The second case needs a cooperating local process outside the tree. Such a process can already reach the network itself, so it is outside this threat model.

**Linux (`kernel-lsm`):** the child runs these `pre_exec` hooks in this order. Each runs post-fork, pre-exec, uses only async-signal-safe system calls, and allocates nothing. A terminal channel registers its `setsid` and `TIOCSCTTY` hook before all of them.

1. **Descriptor hook:** the close-on-exec step above.
2. **Namespace hook:**
   1. `unshare(CLONE_NEWUSER | CLONE_NEWNET)`.
   2. Write `deny` to `/proc/self/setgroups`, then a one-line `gid_map` and `uid_map` that map the tree's GID and UID to the same values outside. The parent formats the buffers before fork.
   3. Bring `lo` up with the `SIOCSIFFLAGS` ioctl.
   4. Create, bind and listen on `127.0.0.1:3128`. A fixed port is safe, because the namespace belongs to this tree alone.
   5. Send the listening socket to the parent with `SCM_RIGHTS` over a socketpair the parent created before spawn. Then close the child's copies of both.
   6. Drop every capability, in this order, while `CAP_SETPCAP` is still held in the new namespace:
      1. Set the secure bits `SECBIT_NOROOT`, `SECBIT_NOROOT_LOCKED`, `SECBIT_NO_SETUID_FIXUP`, `SECBIT_NO_SETUID_FIXUP_LOCKED`, `SECBIT_KEEP_CAPS_LOCKED`, `SECBIT_NO_CAP_AMBIENT_RAISE` and `SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED`. `SECBIT_KEEP_CAPS` itself stays clear, and the lock keeps it clear.
      2. Clear the ambient set with `PR_CAP_AMBIENT_CLEAR_ALL`.
      3. Drop each capability from the bounding set with `PR_CAPBSET_DROP`, from 0 to the value of `/proc/sys/kernel/cap_last_cap`. The parent reads that value before fork.
      4. Zero the effective, permitted and inheritable sets with `capset`.

      A tree that runs as UID 0 therefore holds no capability in its namespace, before or after exec.
3. **Landlock hook:** sets `no_new_privs` and calls `restrict_self`, as today. It runs after the namespace hook, because Landlock denies the `/proc/self` map writes. It needs no capability.
4. **seccomp hook:** as today, plus the egress rules below. It runs last, because it denies `unshare`. It needs only `no_new_privs`.

`spawn` returns only after every hook has run and exec has started, so the listening socket is already queued on the socketpair. The parent reads it at once with a non-blocking `recvmsg` and starts the proxy on it. The listener lives in the tree's namespace. The runtime creates every upstream socket in its own namespace.

- **Errors:** if a hook fails, the child never execs and `spawn` returns the error. If `recvmsg` returns no descriptor, the parent kills the tree's process group at once. Either way, the job or `channel.open` fails with kind `forbidden`, reason `grant_unenforced`, `details.cause: egress_setup_failed`. The runtime closes every partial resource: socketpair, listener, process group.
- **No privilege:** the runtime needs no `CAP_NET_ADMIN`, no setuid helper and no root. It needs unprivileged user namespaces. Some distributions turn them off, for example with `kernel.apparmor_restrict_unprivileged_userns`. Without them, `net.connect` fails with `grant_unenforced`, `details.cause: egress_backend_unavailable`.

**seccomp rules, every `kernel-lsm` tree:** `unshare` and `setns` are denied (baseline). `clone` with any `CLONE_NEW*` flag is denied. `clone3` returns `ENOSYS`, so the C library falls back to `clone`, whose flags seccomp can read. These rules are already in place.

**seccomp rules for a tree with a proxy:** `socket` and `socketpair` are allowed only for the families below. Every other family fails with `EPERM`. `AF_VSOCK` matters most, because a network namespace does not isolate it.

| Kernel | `socket(2)` | `socketpair(2)` |
| --- | --- | --- |
| Landlock ABI 9 or later | `AF_UNIX`, `AF_INET`, `AF_INET6`, and `AF_NETLINK` with protocol `NETLINK_ROUTE` | `AF_UNIX` |
| Older | `AF_INET`, `AF_INET6`, and `AF_NETLINK` with protocol `NETLINK_ROUTE` | `AF_UNIX` |

seccomp reads the protocol from `socket(2)` argument 2. `NETLINK_ROUTE` is allowed because the C library's `getaddrinfo` and several language runtimes read interface lists through it. In the tree's namespace it shows only `lo`.

**Unix sockets:**

- **Abstract sockets:** for a tree with a proxy, the network namespace scopes them, so the tree cannot reach a host process through one. Landlock `Scope` (ABI 6, Linux 6.12) also scopes them for every `kernel-lsm` tree on kernels that have it.
- **Pathname sockets:** the network namespace does not isolate them, and Landlock file rules before ABI 9 do not check `connect(2)` on a socket file. A host socket such as a Docker or Podman socket, an SSH agent or a session bus would be a way out. The backend closes it in one of two ways:
  - **Landlock ABI 9 or later (Linux 7.1):** the ruleset handles `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` and grants it on no path. The right covers `connect(2)` and `sendmsg(2)` with a recipient address, and a denial returns `EACCES`. Sockets created inside the tree's own Landlock domain stay reachable, so `tmux`, `ssh` control sockets and test servers inside the tree keep working. This applies to every `kernel-lsm` tree, with or without a proxy.
  - **Older kernels:** for a tree with a proxy, seccomp denies `socket(2)` with `AF_UNIX`. `socketpair(2)` stays allowed, because its sockets have no path. Programs that create or connect to a socket file fail with `EPERM`, for example `tmux`, `screen`, `ssh -M` and `syslog(3)`.
- **`fs.*` rules:** the ruleset never puts `ResolveUnix` in the rights of an `fs.read` or `fs.write` rule. `AccessFs::from_write(ABI::V9)` includes it, so the backend builds its rights without it.

**Read paths:** a tree with a proxy keeps read access to the CA paths (`/etc/ssl`, `/etc/ca-certificates`), so TLS clients can verify servers. It loses `/etc/resolv.conf` and `/etc/hosts`, because the proxy resolves names. The macOS profile grants the same CA reads.

**macOS (`process-token`):**

- **Listener:** the runtime binds the proxy on `127.0.0.1:<port>` and `[::1]:<port>` in the host network stack before spawn. Seatbelt's `localhost` matches both addresses, so the runtime holds both and no other process can serve that port.
- **Seatbelt network rule:** the profile replaces `(allow network*)` with outbound TCP to `localhost:<port>` only. It allows no bind, no inbound connections, and no outbound connection to another address or to a Unix socket.
- **Mach services:** the profile replaces `(allow mach-lookup)` with an allowlist of global names. This applies to every `process-token` profile. The allowlist lives in `axp-sandbox`, with a test for each entry. It contains only services that never open a network connection or resolve a name for the caller. Without it, a sandboxed process can reach the network through a system service.

**Windows and the `container` tier:** no backend. `net.connect` fails with `grant_unenforced`, as today.

**`dev-none`:** no network confinement and no proxy. `net.connect` is granted with `enforced_by: none` and no guarantees, as today.

### 6. Grant report and guarantee

- **Grant state:** on a host whose backend passes the probe in §8, `net.connect` moves from "Implemented, not enforced" to "Implemented and enforced".
- **Report:** `{ "enforced_by": "runtime", "guarantees": ["net.egress_scope"] }`. The runtime's proxy makes the allow decision, so `enforced_by` is `runtime`. The OS backend is a precondition of the guarantee.
- **Backend missing:** on a sandboxed tier with no working backend, `session.open` fails as today with kind `forbidden`, reason `grant_unenforced`, `details.cause: egress_backend_unavailable`.

**What the guarantee means:** proxy-authorized TCP egress. "Destination" means the host the process asked the proxy for, and the port. It does not mean the service that finally handles the data.

| Layer | Restricted by `net.egress_scope` |
| --- | --- |
| Requested host and port | Yes. The grant check. |
| Resolved IP address | Yes. The address class check, with no second resolution. |
| TLS server name | No. Checked when visible, as hardening only. |
| HTTP `Host`, method and path inside TLS | No |
| Data sent to a granted host | No |

**Preconditions:** the guarantee holds only when both of these hold. A host that cannot meet one omits the guarantee.

- **Backend:** the probe in §8 passed for the granted tier. On `process-token` this includes the mach allowlist.
- **Descriptors:** the tree inherits no descriptor above 2 (§5).

**Guarantee registry row (replaces the RFC 0002 row):**

| Guarantee | Applies to | Scope & property | Does not guarantee | Runtime |
| --- | --- | --- | --- | --- |
| `net.egress_scope` | `net.connect(...)` | Sandboxed child processes open TCP connections only through the runtime's proxy, and only to a requested host and port that a `net.connect` grant covers. A DNS name no grant covers is never resolved. Holds under the preconditions above. | Does not restrict trusted in-process callbacks, MCP stdio servers or UDP. Does not restrict TLS server names, HTTP identity inside TLS, or data sent to a granted host. | `runtime` under `kernel-lsm` (with unprivileged user namespaces) and `process-token` |

### 7. Host policy and resource limits

`ServerPolicy` gains these fields:

| Field | Default | Meaning |
| --- | --- | --- |
| `egress_private_hosts` | `[]` | DNS names, matched like grants, that may resolve to non-public addresses |
| `max_egress_connections` | `64` | Open client connections per tree, in handshake or relaying |
| `max_egress_connections_per_session` | `256` | The same, summed over every tree of one session |
| `max_egress_connections_total` | `1024` | The same, summed over the whole AXP process |
| `max_egress_handshakes` | `16` | Client connections per tree that have not reached step 8 |
| `egress_connect_rate_per_second` | `20` | New upstream connect attempts per tree, as a token bucket with a burst of the same size |
| `max_egress_lookups` | `8` | Concurrent DNS lookups per tree |
| `max_egress_lookups_total` | `256` | Concurrent DNS lookups in the whole AXP process |
| `egress_request_timeout_ms` | `10000` | Accept to parsed request (step 1), and first byte to complete ClientHello |
| `egress_resolve_timeout_ms` | `5000` | DNS resolution (step 5) |
| `egress_connect_timeout_ms` | `10000` | Upstream connect (step 7) |
| `egress_idle_timeout_ms` | `300000` | Idle tunnel timeout |
| `max_egress_audit_events` | `1024` | Egress audit events per session (§9) |

- **At accept:** `max_egress_handshakes`, `max_egress_connections_total` and the descriptor budget are checked when a client connects. Over any of them, the proxy closes the connection silently, before it reads a byte.
- **After parsing (step 4):** `max_egress_connections`, `max_egress_connections_per_session`, the connect rate and the lookup limits. Over any of them, the request fails with `egress_limit` (HTTP `429` or SOCKS5 reply `0x01`).
- **Lookups:** the proxy resolves on a pool of `max_egress_lookups_total` threads. A lookup holds its slot until its thread returns. When `egress_resolve_timeout_ms` passes first, the request fails with `egress_resolve_failed`, but the slot stays taken until the thread is free. While every slot is taken, new requests fail at once with `egress_limit`. Requests never queue for a resolver thread.
- **Descriptor budget:** each open tunnel uses two descriptors. At startup the runtime raises its soft `RLIMIT_NOFILE` toward the hard limit. It then caps `max_egress_connections_total` at (soft limit − 256 − `max_egress_lookups_total`) / 2. It reserves 256 descriptors for its own listeners, files and jobs, and one per resolver thread. If the cap comes out below 16, egress is unavailable and `net.connect` fails with `grant_unenforced`, `details.cause: egress_limit`. Each proxied tree's listener, and the socketpair used while it starts, count against the same budget. A tree that starts when fewer than 3 budgeted descriptors are free fails with `grant_unenforced`, `details.cause: egress_limit`. On `EMFILE` or `ENFILE`, the proxy fails new requests with `egress_limit`, pauses `accept` on that listener for 100 ms, and never closes another connection to make room.
- **Memory:** per connection, the proxy holds at most one 16 KiB request or ClientHello buffer and two 16 KiB relay buffers. That is 48 KiB per connection, 48 MiB at the default process-wide limit.
- **`egress_private_hosts`:** widens no grant. A name in it is still reachable only when a session holds a grant that covers it.

### 8. Backend probe

`axp_sandbox` gains `async fn probe_egress(tier) -> bool`. It runs the probe once per tier and caches the result in a process-wide `OnceLock` per tier. `SandboxCapabilities` becomes `#[non_exhaustive]` and gains no field. The runtime reports `net.egress_scope` only when `probe_egress` returns `true` for the granted tier.

- **When it runs:** lazily, at the first `session.open` that needs it. The probe runs once per process in `spawn_blocking`, with a 5-second timeout, and the result is cached. `probe_capabilities` stays a pure query.
- **Evidence:** the probe runs the whole enforcement chain in a short-lived sandboxed child. Creating a namespace alone is not evidence. A failed probe is logged with the step that failed.
- **Linux:** `true` when every step passes:
  1. Landlock passes its existing probe.
  2. The §5 hooks run in order, and the parent receives the listener.
  3. Only `lo` exists in the child's namespace, and it is up.
  4. The child connects to the listener.
  5. A direct TCP connect to `192.0.2.1:9` (TEST-NET-1) fails with `ENETUNREACH`.
  6. `socket(AF_VSOCK)`, `unshare` and `clone(CLONE_NEWUSER)` fail.
  7. The child cannot connect to a Unix socket the runtime binds outside the child's domain.
  8. After exec, the child's effective, permitted, inheritable, ambient and bounding sets are empty, and its secure bits match §5.
- **macOS:** `true` when every step passes:
  1. The profile with the network rule and mach allowlist compiles.
  2. The sandboxed child connects to the proxy port.
  3. A direct TCP connect to another loopback port fails.
  4. A connect to `192.0.2.1:9` fails.
- **Elsewhere:** `false`.

### 9. Audit events

`session.audit` gains two events. Allowed connections are counted, not recorded one by one, so a busy tree cannot push lifecycle events out of the bounded audit log.

| `event` | When | Extra fields |
| --- | --- | --- |
| `egress_denied` | The first denial of each `(host, port, reason)` in a tree | `job_id` or `channel_id`, `host`, `port`, `reason` |
| `egress_summary` | The tree ends, if it had a proxy | `job_id` or `channel_id`, `destinations`, `truncated` |

- **`destinations`:** up to 64 entries of `{ host, port, allowed, denied, bytes_up, bytes_down }`, sorted by request count, highest first. `allowed` and `denied` count requests.
- **`truncated`:** `true` when the tree reached more than 64 destinations, or a table below filled.
- **Per-tree tables:** the proxy tracks at most 256 denial keys and 256 destinations per tree. Past either bound it stops adding keys. Counts for tracked keys keep rising.
- **Per-session cap:** a session records at most `max_egress_audit_events` egress events. The next one is replaced by a single `egress_audit_truncated` event, with no extra fields, and later egress events are dropped. Lifecycle events are never dropped for egress.
- **Order:** a tree's `egress_denied` events come before its `egress_summary`. When a session closes with trees running, every tree's summary comes before `session_closed`.
- **`host`:** the requested host as normalized in §3. Resolved addresses are never recorded.
- **Older clients:** `SessionAuditEventKind` gains a `#[serde(other)] Unknown` variant, so a client parses a response that holds events it does not know. Clients built before this change fail to parse such a response, for example a `0.4.x` client reading the lease events of a `0.5.0` host.

### 10. Rust crate impact

| Crate | Change |
| --- | --- |
| `axp-sandbox` | `landlock` `0.4.8` or later in `Cargo.toml` and `Cargo.lock`, for `AccessFs::ResolveUnix`. Descriptor hook. Namespace hook and listener hand-off on Linux. seccomp family allowlist and `AF_UNIX` fallback. SBPL network rule, dual-stack listener and mach allowlist on macOS. `SandboxCapabilities` `#[non_exhaustive]`. `probe_egress`. `SandboxPolicy` carries egress state in place of `allow_network`. `BASELINE_NET_READ_PATHS` splits into CA paths, kept for proxied trees, and resolver paths, dropped. `SandboxPolicy::apply` and `PtyHandle::spawn` return an `EgressHandoff` that the caller resolves after `spawn` to get the listener. |
| `axp-core` | New `egress/` module: listener, HTTP and SOCKS5 parsing, matcher, address classes, ClientHello reader, limits, audit events. Strict and lenient `net.connect` parsing, the Public Suffix List snapshot, and the `permits` fix. `evaluate_grants` reports `net.egress_scope`. `build_sandbox_policy` wires the proxy on all three spawn paths: `spawn_sandboxed_command`, `prepare_subprocess_capability` and the terminal spawn. Typed `net.connect` representation with `Legacy`. |
| `axp-transport` | `ServerPolicy` fields. The `net.connect` check in `handlers.rs` moves into `evaluate_grants`, and the `0.1.0` path calls it too. `details.cause` on `grant_unenforced`. |
| `axp-proto` | Audit event types and the `Unknown` catch-all. |

## Conformance

Each case runs against every backend for which `probe_egress` returns `true`.

**Grants and parsing:**

| Case | Expected |
| --- | --- |
| Sandboxed `session.open` with `net.connect(localhost)`, `net.connect(*)`, a non-ASCII name, port `0`, `net.connect(github.io)`, or `net.connect(10.0.0)` | `invalid_params` |
| `dev-none` `session.open` with `net.connect(localhost)` | Granted, `enforced_by: none` |
| `dev-none` `session.open` with `net.connect(=index.crates.io:443)` | Granted, `enforced_by: none` |
| `0.1.0` sandboxed `session.open` with `net.connect(localhost)` | `invalid_params` |
| `permits`: `Legacy` `net.connect(localhost)` over `net.connect(a.localhost)` | `true` |
| `permits`: `net.connect(example.com)` over `Legacy` `net.connect(*)` | `false` |
| `max_capabilities` holding `net.connect(github.com:443)` | Parses. Ceiling checks use the typed value. |
| `max_capabilities` holding `net.connect(localhost)` on a server that allows `kernel-lsm` | The server refuses to start |
| Sandboxed `session.open` with `net.connect(=github.io)` | Granted |
| Windows host or `container` tier with `net.connect` | `grant_unenforced` |
| `net.connect([::ffff:10.0.4.20])` | Stored as `net.connect(10.0.4.20)` |
| `net.connect([2001:DB8::0:1])` | Stored as `net.connect([2001:db8::1])` |
| `permits`: `net.connect(0.0.5)` over `net.connect(10.0.0.5)` | `false` |
| `permits`: `net.connect(example.com:443)` over `net.connect(api.example.com:443)` | `true` |
| `permits`: `net.connect(example.com:443)` over `net.connect(example.com)` | `false` |
| `permits`: `net.connect(npmjs.org)` over `net.connect(=registry.npmjs.org)` | `true` |
| `permits`: `net.connect(=npmjs.org)` over `net.connect(registry.npmjs.org)` | `false` |
| Linux, user namespaces off, `kernel-lsm` with `net.connect` | `forbidden`, `grant_unenforced`, `egress_backend_unavailable` |
| `0.1.0` sandboxed session with `net.connect`, host has a backend | Job traffic goes through the proxy. A host no grant covers is denied. |
| `0.1.0` sandboxed session with `net.connect`, no backend | `grant_unenforced` |

**Proxy decisions:**

| Case | Expected |
| --- | --- |
| `curl` to a granted host, and to a subdomain of a subtree grant | Succeeds |
| `curl` to a host no grant covers | `403`, `egress_not_granted`. No DNS query for the name leaves the host. |
| `net.connect(=registry.npmjs.org)`, request to `cdn.registry.npmjs.org` | `403`, `egress_not_granted` |
| Grant with port `443`, request on port `80` | `403`, `egress_not_granted` |
| Request host `GITHUB.COM.` with grant `github.com` | Succeeds |
| `GET http://granted.example/` with grant `net.connect(granted.example:80)` | Succeeds. Port 80 is used. |
| SOCKS5 request to `[::ffff:10.0.4.20]` with grant `net.connect(10.0.4.20)` | Succeeds |
| Request host with userinfo, a zone id or non-ASCII bytes | `400`, `invalid_host` |
| Granted name that resolves to `127.0.0.1`, `::ffff:127.0.0.1`, `2002:7f00:1::1` or a Teredo address | `403`, `egress_private_address` |
| Same name listed in `egress_private_hosts` | Succeeds |
| `net.connect(10.0.4.20)` and a request to that address | Succeeds |
| Request to `169.254.169.254` with no IP literal grant | `403` |
| Granted name whose resolution fails, or exceeds `egress_resolve_timeout_ms` | `502`, `egress_resolve_failed` |
| Upstream that does not answer within `egress_connect_timeout_ms` | `502`, `egress_connect_failed` |
| Request without the credential | `407` |
| SOCKS5 request with a wrong password | Auth failure, connection closed |
| Forwarded request at the upstream server | Carries no `Proxy-Authorization` header |
| SOCKS4 request | Connection closed |
| SOCKS5 `BIND` or `UDP ASSOCIATE` | Reply `0x07` |

**Framing and TLS:**

| Case | Expected |
| --- | --- |
| Request head with `Content-Length` and `Transfer-Encoding`, two `Host` headers, a `Host` that differs from the URI, or `CONNECT` with a body | `400` |
| Bytes after the first forward-proxy request | Relayed only to the same destination |
| Request head over 16 KiB, a bare LF, obsolete line folding, `Transfer-Encoding: gzip`, or `HTTP/2.0` | `400` |
| TLS tunnel whose ClientHello has no server name | Passes |
| ClientHello split across 3 TCP segments and 2 TLS records | Server name read and checked |
| `CONNECT` to a granted host, ClientHello names another host | Tunnel closed, `egress_tls_name_mismatch` |
| First client byte `0x16`, then malformed bytes | Tunnel closed, `egress_tls_invalid` |
| SOCKS5 `CONNECT` to a granted SSH server, server speaks first | Banner relayed, session works past `egress_request_timeout_ms` |
| Client sends half a request head and stalls | Closed after `egress_request_timeout_ms` |

**Limits and lifecycle:**

| Case | Expected |
| --- | --- |
| `max_egress_connections + 1` open tunnels in one tree | The last request fails with `egress_limit` |
| `max_egress_connections_per_session` reached across trees of one session | The next request fails with `egress_limit` |
| `max_egress_connections_total` reached | The next client connection is closed at accept, with no reply |
| `max_egress_handshakes + 1` stalled clients | The last one is closed at accept |
| `max_egress_lookups + 1` concurrent lookups to a slow resolver | The last request fails with `egress_limit` |
| `max_egress_lookups_total` lookups stall past `egress_resolve_timeout_ms` | Each fails with `egress_resolve_failed`. The next lookup fails at once with `egress_limit`. |
| New tree starts with fewer than 3 budgeted descriptors free | `grant_unenforced`, `egress_limit` |
| Connect attempts above `egress_connect_rate_per_second` | `egress_limit` |
| Soft and hard `RLIMIT_NOFILE` of 2048 at startup, default policy | Effective process-wide limit is 768 |
| Soft and hard `RLIMIT_NOFILE` of 512 at startup, default policy | `net.connect` fails with `grant_unenforced`, `egress_limit` |
| Tunnel idle for `egress_idle_timeout_ms` | Closed |
| The proxy hits `EMFILE` | New requests fail with `egress_limit`. `accept` pauses 100 ms. Open tunnels stay open. |
| Job ends with a tunnel open | Tunnel closed. One `egress_summary` event. |
| Same denial repeated 10 times in one tree | One `egress_denied` event. The summary counts 10. |
| A tree reaches 300 distinct destinations | Summary lists 64, `truncated: true` |
| A session reaches `max_egress_audit_events` | One `egress_audit_truncated`. Lifecycle events still recorded. |
| Old-shape client parses a `session.audit` response with an unknown event | Parses. The event is `Unknown`. |

**Spawn paths and environment:**

| Case | Expected |
| --- | --- |
| Job-level attenuation drops a grant | The dropped host is denied for that job |
| Subprocess tool job in a session with `net.connect` | Its traffic goes through a proxy |
| Codemode job | No network |
| Terminal `channel.open` with `net.connect` and `HTTPS_PROXY` in `env` | The entry is dropped. The proxy value is set. |
| Tree with a proxy reads `NO_PROXY` and `no_proxy` | Both empty |
| Tree with a proxy reads `http_proxy`, `https_proxy` and `all_proxy` | Same values as the upper-case names |
| Terminal `channel.open` with `net.connect` and `no_proxy` in `env` | The entry is dropped |
| `dev-none` job with `net.connect` | No proxy variables. Direct network. |
| `job.start` narrows `capabilities` on a terminal's session | The terminal's grants do not change |
| `curl`, Python `urllib` and a Go HTTP client in a tree with a proxy | Each reaches a granted host |
| Session closes with a tree running | The tree's `egress_denied` events come before its `egress_summary`. Both come before `session_closed`. |

**OS confinement:**

| Case | Expected |
| --- | --- |
| Direct TCP connect to a public IP with proxy variables unset | Fails |
| Linux `kernel-lsm` tree with no `net.connect` grant creates an `AF_INET` or `AF_INET6` socket | `EPERM` |
| Direct UDP send to a public resolver on port 53 | Fails |
| AXP process holds a socket without close-on-exec, then starts a tree | The socket is not open in the tree |
| `clone(CLONE_NEWUSER)` or `clone3` in a `kernel-lsm` tree with `proc.spawn` | `EPERM` and `ENOSYS` |
| `socket(AF_VSOCK)`, `socket(AF_PACKET)` or `socket(AF_NETLINK, …, NETLINK_AUDIT)` in a tree with a proxy | `EPERM` |
| `socket(AF_NETLINK, …, NETLINK_ROUTE)` in a tree with a proxy | Succeeds. Lists only `lo`. |
| Tree with a proxy opens `/etc/ssl` and `/etc/resolv.conf` | First succeeds, second fails |
| Tree run as UID 0 reads its capability sets after exec | All empty |
| A test broker listens on a Unix socket in a path the tree can read, and the tree connects | Linux ABI 9+: `EACCES`. Older Linux with a proxy: `socket(AF_UNIX)` fails with `EPERM`. macOS: denied. |
| Linux ABI 9+: the tree runs a Unix socket server and client inside itself | Succeeds |
| Linux: the namespace hook fails | `grant_unenforced`, `egress_setup_failed`. No process runs. No listener remains. |
| Linux: `recvmsg` after `spawn` returns no descriptor | The tree's process group is killed at once. `egress_setup_failed`. |
| Probe on a host where namespaces work but `lo` cannot be raised | `probe_egress` returns `false` |
| Two `session.open` calls that need the probe | The probe runs once |
| Probe child that hangs | `probe_egress` returns `false` after 5 seconds |
| macOS tree with no `net.connect` grant uses a system service to fetch a URL | Fails |
| macOS: the profile with the mach allowlist fails to compile | `probe_egress` returns `false` |
| macOS: tree with a proxy connects to a Unix socket | Denied |
| macOS: another process listens on `[::1]:<port>` before spawn | Impossible. The runtime holds both addresses. |

## Security implications

- **Capability model:** unchanged. `net.connect` already exists. This RFC makes it enforceable on sandboxed tiers and fixes its attenuation for IP literals.
- **New trusted code:** the proxy parses untrusted bytes from the sandboxed tree: HTTP request heads, SOCKS5 messages and TLS ClientHello records. It runs in the AXP process. The requirements:
  - **Size caps and timeouts:** 16 KiB per request head or ClientHello, and the §7 timeouts. A parse error closes the connection.
  - **Strict framing:** the §3 rules. A connection has one destination for its whole life, so smuggled bytes cannot reach another host.
  - **No body parsing:** the proxy relays body and tunnel bytes without reading them.
  - **Fuzzing:** each parser has a fuzz target in CI: HTTP head, SOCKS5 negotiation, ClientHello reassembly, and grant parsing.
  - **No `unsafe`:** the parsers are safe Rust.
- **Loopback services:** the address class check stops a granted name that resolves to loopback from reaching the AXP endpoint or any other local service.
- **DNS:** the tree cannot send DNS queries itself. The proxy resolves only names that a grant covers. A subtree grant still lets the tree choose labels under it, for example `<data>.example.com`. Each such name reaches the authoritative server for `example.com`, which carries data out through DNS even when the connect then fails. The exact form `=<name>` closes this.
- **Data sent to a granted host:** not prevented. A grant to a host that stores user content (a code host, a paste site) lets the tree send workspace data there. Clients grant the narrowest hosts and ports the task needs.
- **TLS server names:** the check is hardening only. The client controls its first bytes, so it can omit the server name, use Encrypted ClientHello, or send a server name that a CDN routes differently from its HTTP `Host`. The proxy cannot see the HTTP `Host` inside TLS.
- **Shared IP addresses:** a grant to a host on a shared CDN address does not grant the other hosts on it, because the proxy checks names, not addresses.
- **Pathname Unix sockets:** a host socket that can open connections (a Docker socket, an SSH agent, a session bus) would bypass the proxy completely. On Linux 7.1 or later, `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` closes this for every `kernel-lsm` tree. On older kernels, the seccomp `AF_UNIX` block closes it only for trees with a proxy. A tree without a `net.connect` grant on an older kernel can still reach host Unix sockets. It claims no network guarantee. macOS denies Unix socket connects in the Seatbelt profile.
- **Inherited descriptors:** closed at exec on every tier (§5). A tree starts with stdio only.
- **Kernel attack surface:** unprivileged user namespaces widen the kernel surface the tree can reach. The tree cannot create further namespaces: seccomp denies `unshare`, `setns` and `clone` with `CLONE_NEW*`, and makes `clone3` fail. The tree holds no capabilities after exec.
- **Honest limits:** the guarantee covers sandboxed child processes. Trusted in-process callbacks (`tool:*` in the host process) and external MCP stdio servers are not confined.

## Backward compatibility

On sandboxed tiers of `0.2.0` sessions, `net.connect` always failed before this RFC. Accepting it there is additive. These narrowings apply:

| Surface | Before | After |
| --- | --- | --- |
| `0.1.0` sandboxed session with `net.connect` | Accepted, with unfiltered network | Proxied, or `grant_unenforced` without a backend. A deliberate security narrowing. |
| `0.1.0` sandboxed session with a `Legacy` grant (`localhost`, `*`, a non-ASCII name) | Accepted | `invalid_params` |
| `0.2.0` sandboxed session with a `Legacy` grant | `forbidden`, `grant_unenforced` | `invalid_params` |
| Linux tree with a proxy, read paths | — | No `/etc/resolv.conf` or `/etc/hosts` |
| `permits` for IPv4 literals | Dot-suffix match | Exact match. A defect fix on every tier. |
| Terminal `env` proxy variables, on a channel with a proxy | Passed through | Dropped |
| macOS `process-token` mach services | Every service | Allowlist. A job that relied on a network-capable system service fails. That access was never granted. |
| macOS tree with a proxy | — | Cannot bind or reach other loopback ports, so a client and server inside one tree cannot talk over TCP on macOS. |
| Linux tree with a proxy, kernel before 7.1 | — | Cannot create `AF_UNIX` sockets with `socket(2)` |
| Linux 7.1+ `kernel-lsm` tree, any grants | Could connect to host Unix sockets | Cannot. Sockets inside the tree still work. |
| `kernel-lsm` tree with `proc.spawn` | `clone(CLONE_NEW*)` and `clone3` allowed | Denied. Already applied. |
| `SandboxCapabilities` | Exhaustive struct | `#[non_exhaustive]`. A literal constructor in an embedder stops compiling. |
| `SessionAuditEventKind` | Closed enum | Gains `Unknown`. An exhaustive `match` in an embedder needs a new arm. |

- **`dev-none` grammar:** unchanged. Every grant that parsed before still parses.
- **Older clients:** a client that ignores `net.egress_scope` sees a new guarantee name and ignores it, per RFC 0002.

## Alternatives considered

- **Landlock TCP port rules (ABI 4):** Landlock can restrict `connect` by port. It cannot restrict by address, so a grant for port 443 opens port 443 on every host. Rejected as the main mechanism.
- **seccomp on `connect`:** seccomp cannot read the address behind the `sockaddr` pointer. Rejected.
- **A user-space notifier (`SECCOMP_RET_USER_NOTIF`) that checks `connect` addresses:** it filters addresses, not names, and a checked address can change before the kernel uses it. Rejected.
- **Transparent interception (iptables, nftables, eBPF):** needs root or `CAP_NET_ADMIN` on the host. AXP runs unprivileged. Rejected.
- **Binding the listener from the parent with `setns`:** an unprivileged parent has no `CAP_SYS_ADMIN` over a namespace its child created, and `setns` on a multithreaded process is limited. The child binds and hands the socket over instead.
- **TLS interception with a runtime CA:** gives full URL filtering. It breaks certificate pinning, puts every TLS session's plaintext in the AXP process, and needs CA trust inside the tree. Rejected for this RFC. A later RFC can add it as an opt-in path filter.
- **A separate proxy executable:** isolates the parsers in their own process. It adds a process to manage per tree and an IPC channel for decisions and audit. The listener in the AXP process reuses its async runtime and audit log. A later change can move the parsers out without a wire change.
- **Exact match as the default, with `*.` for subtrees:** clearer. It would change the meaning of every existing grant and the `session.delegate` attenuation rule. The `=` prefix adds exact grants without that break. Rejected.
- **A different guarantee name, such as `net.proxy_egress`:** RFC 0002 reserved `net.egress_scope`, and clients may already list it in `required_guarantees`. §6 defines its meaning precisely instead.
- **Strict grammar on `dev-none` too:** simpler. It would break `dev-none` grants that parse today, with no security gain, because nothing enforces them. Rejected.
- **Do nothing:** keeps agents choosing between no network and no sandbox.

## Unresolved questions

- **Upstream proxy:** hosts behind a corporate proxy need the egress proxy to chain through it.
- **Bandwidth limits:** per-tree byte rate or byte totals.
- **Windows backend:** AppContainer with a loopback exemption, once the Windows `process-token` tier exists.
- **Container and microVM tiers:** a network bridge with the proxy as the only route.
- **Path-level HTTP filtering:** `net.http(GET https://api.example.com/v1/*)`, which needs TLS interception.
- **No-network guarantee:** a guarantee that a tree without `net.connect` has no network path, including host Unix sockets on kernels before 7.1.
- **macOS certificate checks:** whether TLS clients in the tree need `trustd`, and whether its revocation fetches count as network access for the caller.
- **UDP:** Landlock ABI 10 (Linux 7.2) adds UDP rules. A later RFC can add UDP egress through the proxy or Landlock.
- **SNI-less tunnels:** whether a host policy can require a TLS server name on every tunnel to a DNS-name grant.
