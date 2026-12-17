#!/usr/bin/env python3
"""Measurements for scripts/bench-vs-mcp/run.sh.

Subcommands:

  calls     Latency, concurrency and session setup, AXP against MCP.
  keepers   Open a session and start N long-running command jobs.
  status    Check that a job is still running after a server restart.

Every subcommand prints one JSON object on stdout. Any error answer stops it
with exit status 1 and a message on stderr: an HTTP error status, a JSON-RPC
`error`, an MCP result with `isError: true`, a job that does not exit with
code 0, and output that is not the expected file content.
"""

import argparse
import base64
import concurrent.futures
import json
import statistics
import sys
import time
import urllib.error
import urllib.request

# The content of bench.txt in the workspace. Both protocols must return it.
PAYLOAD = "benchmark payload\n"
WARMUP = 5
TIMEOUT_SECS = 30


class BenchError(Exception):
    """The server answered with something other than success."""


class Client:
    def __init__(self, base_url, bootstrap_token):
        self.base_url = base_url.rstrip("/")
        self.bootstrap_token = bootstrap_token

    def request(self, method, path, body=None, headers=None):
        """Send one request. Returns the open response. Raises BenchError on an HTTP error."""
        data = None if body is None else json.dumps(body).encode()
        merged = {"content-type": "application/json"}
        merged.update(headers or {})
        req = urllib.request.Request(
            self.base_url + path, data=data, headers=merged, method=method
        )
        try:
            return urllib.request.urlopen(req, timeout=TIMEOUT_SECS)
        except urllib.error.HTTPError as err:
            text = err.read().decode(errors="replace")
            raise BenchError(f"{method} {path} answered HTTP {err.code}: {text}") from None
        except urllib.error.URLError as err:
            raise BenchError(f"{method} {path} failed: {err.reason}") from None

    def rpc(self, method, params, bearer=None, path="/", extra_headers=None):
        """Call a JSON-RPC method. Returns `result`. Raises BenchError on `error`."""
        headers = {"authorization": f"Bearer {bearer or self.bootstrap_token}"}
        headers.update(extra_headers or {})
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        with self.request("POST", path, body, headers) as resp:
            answer = json.loads(resp.read().decode())
            session_header = resp.headers.get("mcp-session-id")
        if "error" in answer:
            raise BenchError(f"{method} returned a JSON-RPC error: {json.dumps(answer['error'])}")
        if "result" not in answer:
            raise BenchError(f"{method} returned neither result nor error: {json.dumps(answer)}")
        if session_header:
            answer["result"] = dict(answer["result"], _mcp_session_id=session_header)
        return answer["result"]


def percentile(values, p):
    ordered = sorted(values)
    rank = max(1, -(-len(ordered) * p // 100))
    return round(ordered[int(rank) - 1], 3)


def summarize(values):
    return {"p50": percentile(values, 50), "p95": percentile(values, 95), "n": len(values)}


def elapsed_ms(start):
    return (time.perf_counter() - start) * 1000.0


# ---- AXP operations ----------------------------------------------------------


def open_session(client, workspace, tier, capabilities):
    result = client.rpc(
        "session.open",
        {
            "protocol_version": "1.0.0",
            "resources": [{"kind": "workspace", "id": workspace}],
            "sandbox_tier": tier,
            "capabilities": capabilities,
        },
    )
    return result["session_id"], result["cap_token"]


def close_session(client, sid, cap):
    client.rpc("session.close", {"session_id": sid, "cap_token": cap}, bearer=cap)


def start_read_file(client, sid, cap):
    """job.start for read_file. Returns the job id once the job has exited with code 0."""
    result = client.rpc(
        "job.start",
        {
            "session_id": sid,
            "cap_token": cap,
            "kind": "capability",
            "name": "read_file",
            "params": {"path": "bench.txt"},
            "wait_ms": 5000,
        },
        bearer=cap,
    )
    status = result.get("status")
    if status != {"status": "exited", "code": 0}:
        raise BenchError(f"job.start read_file did not exit with code 0: {json.dumps(result)}")
    return result["job_id"]


def read_job_output(client, sid, cap, job_id):
    """POST job/attach and read the stream to its terminal frame. Returns stdout as text."""
    body = {"session_id": sid, "job_id": job_id}
    out = bytearray()
    terminal = None
    with client.request(
        "POST", "/job/attach", body, {"authorization": f"Bearer {cap}"}
    ) as resp:
        for raw in resp:
            line = raw.decode().strip()
            if not line.startswith("data:"):
                continue
            frame = json.loads(line[len("data:"):])
            if frame.get("kind") == "log" and frame.get("stream") == "stdout":
                out += base64.b64decode(frame["data"])
            elif frame.get("kind") == "terminal":
                terminal = frame.get("status")
                break
    if terminal != {"status": "exited", "code": 0}:
        raise BenchError(f"job/attach ended with {json.dumps(terminal)}")
    return out.decode()


def axp_call(client, sid, cap):
    """The AXP way to read a file and get its bytes: job.start, then job/attach."""
    job_id = start_read_file(client, sid, cap)
    text = read_job_output(client, sid, cap, job_id)
    if text != PAYLOAD:
        raise BenchError(f"AXP returned {text!r}, expected {PAYLOAD!r}")


def mcp_call(client, sid, cap):
    """The MCP way: one tools/call on the same session. It returns the output."""
    result = client.rpc(
        "tools/call",
        {"name": "read_file", "arguments": {"path": "bench.txt"}},
        bearer=cap,
        path="/mcp",
        extra_headers={"x-axp-session-id": sid},
    )
    if result.get("isError") is not False:
        raise BenchError(f"tools/call returned an error result: {json.dumps(result)}")
    content = result.get("content") or []
    text = content[0].get("text") if content else None
    if text != PAYLOAD:
        raise BenchError(f"MCP returned {text!r}, expected {PAYLOAD!r}")


def mcp_initialize(client, sid, cap):
    client.rpc(
        "initialize",
        {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "bench", "version": "1"},
        },
        bearer=cap,
        path="/mcp",
        extra_headers={"x-axp-session-id": sid},
    )


# ---- Phases ------------------------------------------------------------------


def phase_latency(client, ws, tier, caps, iterations):
    """One session per protocol, same workspace, grants and tier. Calls alternate."""
    a_sid, a_cap = open_session(client, ws, tier, caps)
    m_sid, m_cap = open_session(client, ws, tier, caps)
    mcp_initialize(client, m_sid, m_cap)
    axp, mcp, start_only = [], [], []
    for i in range(WARMUP + iterations):
        t0 = time.perf_counter()
        axp_call(client, a_sid, a_cap)
        t_axp = elapsed_ms(t0)

        t0 = time.perf_counter()
        mcp_call(client, m_sid, m_cap)
        t_mcp = elapsed_ms(t0)

        t0 = time.perf_counter()
        start_read_file(client, a_sid, a_cap)
        t_start = elapsed_ms(t0)

        if i >= WARMUP:
            axp.append(t_axp)
            mcp.append(t_mcp)
            start_only.append(t_start)
    close_session(client, a_sid, a_cap)
    close_session(client, m_sid, m_cap)
    return {
        "axp_job_start_and_attach_ms": summarize(axp),
        "mcp_tools_call_ms": summarize(mcp),
        "axp_job_start_only_ms": summarize(start_only),
    }


def phase_concurrency(client, ws, tier, caps, workers, rounds):
    """`workers` clients in parallel, each: session.open, one read_file call, session.close."""

    def unit(call):
        sid, cap = open_session(client, ws, tier, caps)
        call(client, sid, cap)
        close_session(client, sid, cap)

    def wave(call):
        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(unit, call) for _ in range(workers)]
            for future in futures:
                future.result()
        return elapsed_ms(t0)

    wave(axp_call)
    wave(mcp_call)
    axp, mcp = [], []
    for _ in range(rounds):
        axp.append(wave(axp_call))
        mcp.append(wave(mcp_call))
    return {
        "workers": workers,
        "rounds": rounds,
        "axp_wave_wall_ms": {"median": round(statistics.median(axp), 2), "max": round(max(axp), 2)},
        "mcp_wave_wall_ms": {"median": round(statistics.median(mcp), 2), "max": round(max(mcp), 2)},
    }


def phase_session_setup(client, iterations):
    """Open and close a session with the server defaults, on each protocol."""
    axp, mcp = [], []
    for i in range(WARMUP + iterations):
        t0 = time.perf_counter()
        result = client.rpc("session.open", {"protocol_version": "1.0.0"})
        close_session(client, result["session_id"], result["cap_token"])
        t_axp = elapsed_ms(t0)

        t0 = time.perf_counter()
        result = client.rpc(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "bench", "version": "1"},
            },
            path="/mcp",
        )
        mcp_id = result["_mcp_session_id"]
        with client.request(
            "DELETE",
            "/mcp",
            headers={
                "authorization": f"Bearer {client.bootstrap_token}",
                "mcp-session-id": mcp_id,
            },
        ):
            pass
        t_mcp = elapsed_ms(t0)

        if i >= WARMUP:
            axp.append(t_axp)
            mcp.append(t_mcp)
    return {"axp_open_close_ms": summarize(axp), "mcp_initialize_delete_ms": summarize(mcp)}


def cmd_calls(args):
    client = Client(args.base_url, args.token)
    caps = ["fs.read($workspace)", "proc.spawn", "tool:read_file"]
    out = {
        "latency": phase_latency(client, args.workspace, args.tier, caps, args.iterations),
        "concurrency": phase_concurrency(
            client, args.workspace, args.tier, caps, args.concurrency, args.rounds
        ),
        "session_setup": phase_session_setup(client, args.iterations),
    }
    print(json.dumps(out))


def cmd_keepers(args):
    client = Client(args.base_url, args.token)
    sid, cap = open_session(
        client, args.workspace, args.tier, ["fs.read($workspace)", "proc.spawn"]
    )
    job_ids = []
    for _ in range(args.count):
        result = client.rpc(
            "job.start",
            {
                "session_id": sid,
                "cap_token": cap,
                "kind": "command",
                "command": "sleep 300",
            },
            bearer=cap,
        )
        job_ids.append(result["job_id"])
    print(json.dumps({"session_id": sid, "cap_token": cap, "job_ids": job_ids}))


def cmd_status(args):
    client = Client(args.base_url, args.token)
    result = client.rpc(
        "job.status",
        {"session_id": args.session_id, "cap_token": args.cap_token, "job_id": args.job_id},
        bearer=args.cap_token,
    )
    if result.get("status", {}).get("status") != "running":
        raise BenchError(f"job {args.job_id} is not running after the restart: {json.dumps(result)}")
    if result.get("reattachable") is not True:
        raise BenchError(f"job {args.job_id} is not reattachable: {json.dumps(result)}")
    print(json.dumps({"job_id": args.job_id, "status": "running", "reattachable": True}))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--token", required=True, help="bootstrap token")
    sub = parser.add_subparsers(dest="command", required=True)

    calls = sub.add_parser("calls")
    calls.add_argument("--workspace", required=True)
    calls.add_argument("--tier", required=True)
    calls.add_argument("--iterations", type=int, required=True)
    calls.add_argument("--concurrency", type=int, required=True)
    calls.add_argument("--rounds", type=int, required=True)
    calls.set_defaults(func=cmd_calls)

    keepers = sub.add_parser("keepers")
    keepers.add_argument("--workspace", required=True)
    keepers.add_argument("--tier", required=True)
    keepers.add_argument("--count", type=int, required=True)
    keepers.set_defaults(func=cmd_keepers)

    status = sub.add_parser("status")
    status.add_argument("--session-id", required=True)
    status.add_argument("--cap-token", required=True)
    status.add_argument("--job-id", required=True)
    status.set_defaults(func=cmd_status)

    args = parser.parse_args()
    try:
        args.func(args)
    except BenchError as err:
        print(f"bench: {err}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
