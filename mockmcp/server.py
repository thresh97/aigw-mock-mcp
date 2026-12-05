"""Mock MCP servers over Streamable HTTP, stdlib only. One process serves any number of server instances, each on its own
path with its own set of tools from the registry (mockmcp/tools). Lab test tool, not a product.

    python3 -m mockmcp.server          (env PORT default 8080, MCP_SERVERS, MCP_TOOLS_DIR)

MCP_SERVERS: JSON (inline, or @/path/to/file.json) listing the instances:
    [{"name": "echo", "path": "/echo/mcp", "tools": ["echo"]},
     {"name": "slow", "path": "/slow/mcp", "tools": ["sleep", "stream"], "token_env": "SLOW_TOKEN"}]
"tools": ["*"] = every registered tool. "token_env" (optional) names an env var holding a bearer token the instance
requires (Authorization: Bearer <token>). "echo" (optional): ["headers", "jwt"] appends the request echo (below) to every
tool result of that instance. Default: one instance "mock" at /mcp with every tool.

Request echo, for seeing what the gateway forwards: the argument "mock_echo": "headers,jwt" (or "all") on any tool call, or
the instance's "echo", adds one more text content block after the tool's result: a JSON dump of the request headers
(credentials as a fingerprint) and every JWT found in a header, decoded without verification.

Stateless: no Mcp-Session-Id. POST <path> takes one JSON-RPC message or a batch. The reply is JSON, or an SSE stream when the
client accepts text/event-stream and the tool sends progress. GET /healthz answers 200. One JSON log line per request, and
one per stream ({"mock": "stream", ..., "aborted": true} when the connection closed before the end).
"""
import base64
import hashlib
import json
import os
import re
import signal
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import tools as registry

PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
VERSION = "0.1.0"


SECRET_HEADER = re.compile(r"authorization|cookie|token|key|secret|password|credential", re.I)


def mask(k, v):
    """Header value for the log: credentials as a fingerprint only (scheme, length, sha256 prefix); long values shortened."""
    if SECRET_HEADER.search(k):
        scheme, _, rest = v.partition(" ") if " " in v else ("", "", v)
        return f"{scheme + ' ' if scheme else ''}<{len(rest)} chars sha256:{hashlib.sha256(rest.encode()).hexdigest()[:8]}>"
    return v if len(v) <= 64 else f"{v[:40]}…({len(v)} chars)"


JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")


def b64json(part):
    try:
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, TypeError):
        return None


def jwts(headers):
    """Every JWT in a header value, decoded without verification."""
    found = []
    for k, v in sorted(headers.items()):
        for m in JWT_RE.finditer(v):
            head, payload, sig = (m.group(0).split(".") + [""])[:3]
            found.append({"header_name": k, "header": b64json(head), "claims": b64json(payload),
                          "signature": f"<{len(sig)} chars>", "verified": False})
    return found


def echo_parts(value):
    want = set(value.split(",")) if isinstance(value, str) else set(value or [])
    if "all" in want:
        want = {"headers", "jwt"}
    return sorted(want & {"headers", "jwt"})


def echo_block(want, headers):
    dump = {}
    if "headers" in want:
        dump["headers"] = {k: mask(k, v) for k, v in sorted(headers.items())}
    if "jwt" in want:
        dump["jwt"] = jwts(headers)
    return {"type": "text", "text": json.dumps(dump, indent=1, sort_keys=True)}


def load_servers(spec, tools):
    """[{name, path, tools: {name: module}, token}] from the MCP_SERVERS value."""
    if not spec:
        spec = '[{"name": "mock", "path": "/mcp", "tools": ["*"]}]'
    if spec.startswith("@"):
        with open(spec[1:]) as f:
            spec = f.read()
    servers, seen = [], set()
    for s in json.loads(spec):
        name, path = s.get("name"), s.get("path")
        if not name or not isinstance(path, str) or not path.startswith("/") or path in seen or path == "/healthz":
            raise ValueError(f"server needs a unique name and a path starting with / (not /healthz): {s}")
        seen.add(path)
        want = s.get("tools") or ["*"]
        unknown = [t for t in want if t != "*" and t not in tools]
        if unknown:
            raise ValueError(f"server {name}: unknown tools {unknown}; registered: {sorted(tools)}")
        chosen = dict(tools) if "*" in want else {t: tools[t] for t in want}
        token = os.environ.get(s["token_env"], "") if s.get("token_env") else ""
        if s.get("token_env") and not token:
            raise ValueError(f"server {name}: env {s['token_env']} is empty")
        echo = echo_parts(s.get("echo"))
        if s.get("echo") and not echo:
            raise ValueError(f"server {name}: echo takes headers, jwt or all")
        servers.append({"name": name, "path": path.rstrip("/") or "/", "tools": chosen, "token": token, "echo": echo})
    return servers


class Ctx:
    """Passed to a tool's run(). progress() is a no-op unless the reply is a stream."""

    def __init__(self, server, token=None, emit=None):
        self.server, self._token, self._emit = server, token, emit

    def progress(self, progress, total=None, message=None):
        if not self._emit:
            return
        if self._token is not None:
            params = {"progressToken": self._token, "progress": progress}
            params.update({k: v for k, v in (("total", total), ("message", message)) if v is not None})
            self._emit({"jsonrpc": "2.0", "method": "notifications/progress", "params": params})
        else:
            self._emit({"jsonrpc": "2.0", "method": "notifications/message",
                        "params": {"level": "info", "logger": self.server, "data": message or f"{progress}/{total}"}})


def rpc_error(mid, code, message):
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def handle(server, msg, emit=None, headers=None):
    """One JSON-RPC message -> response dict, or None for a notification."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return rpc_error(msg.get("id") if isinstance(msg, dict) else None, -32600, "invalid request")
    method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
    if mid is None:
        return None
    if method == "initialize":
        asked = params.get("protocolVersion")
        result = {"protocolVersion": asked if asked in PROTOCOLS else PROTOCOLS[0],
                  "capabilities": {"tools": {"listChanged": False}, "logging": {}},
                  "serverInfo": {"name": server["name"], "version": VERSION}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [m.TOOL for m in server["tools"].values()]}
    elif method == "tools/call":
        mod = server["tools"].get(params.get("name"))
        if not mod:
            return rpc_error(mid, -32602, f"unknown tool: {params.get('name')}")
        token = (params.get("_meta") or {}).get("progressToken")
        args = dict(params.get("arguments") or {})
        want = echo_parts(args.pop("mock_echo", None)) or server.get("echo") or []
        try:
            out = mod.run(args, Ctx(server["name"], token, emit))
            content = [{"type": "text", "text": out}] if isinstance(out, str) else list(out)
            result = {"content": content, "isError": False}
        except registry.ToolError as e:
            result = {"content": [{"type": "text", "text": str(e)}], "isError": True}
        if want:
            result["content"].append(echo_block(want, {k.lower(): v for k, v in (headers or {}).items()}))
    else:
        return rpc_error(mid, -32601, f"method not found: {method}")
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def make_handler(servers):
    by_path = {s["path"]: s for s in servers}

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, code, body=None):
            data = b"" if body is None else json.dumps(body).encode()
            self.send_response(code)
            if body is not None:
                self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _server(self):
            return by_path.get(self.path.split("?")[0].rstrip("/") or "/")

        def _log(self, server, msgs, status):
            calls = [m for m in msgs if isinstance(m, dict)]
            print(json.dumps({"mock": "request", "server": server and server["name"], "path": self.path.split("?")[0],
                              "status": status, "source_ip": self.client_address[0],
                              "methods": [m.get("method") for m in calls],
                              "tools": [(m.get("params") or {}).get("name") for m in calls if m.get("method") == "tools/call"],
                              "headers": {k.lower(): mask(k, v) for k, v in sorted(self.headers.items())}}), flush=True)

        def do_GET(self):
            if self.path.split("?")[0] == "/healthz":
                return self._send(200, {"ok": True, "servers": sorted(by_path)})
            self._send(405 if self._server() else 404, {"error": "POST JSON-RPC to a server path"})

        def do_DELETE(self):
            self._send(405 if self._server() else 404)

        def do_POST(self):
            server = self._server()
            n = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(n) if n else b""
            if not server:
                self._log(None, [], 404)
                return self._send(404, {"error": "not found"})
            if server["token"] and self.headers.get("authorization", "") != f"Bearer {server['token']}":
                self._log(server, [], 401)
                return self._send(401, {"error": "unauthorized"})
            try:
                msg = json.loads(raw or b"null")
            except ValueError:
                self._log(server, [], 400)
                return self._send(400, rpc_error(None, -32700, "parse error"))
            msgs = msg if isinstance(msg, list) else [msg]
            streams = "text/event-stream" in self.headers.get("accept", "") and any(
                isinstance(m, dict) and m.get("method") == "tools/call" for m in msgs)
            self._log(server, msgs, 200)
            if streams:
                return self._stream(server, msgs, isinstance(msg, list))
            out = [r for r in (handle(server, m, None, dict(self.headers.items())) for m in msgs) if r is not None]
            if not out:
                return self._send(202)
            self._send(200, out if isinstance(msg, list) else out[0])

        def _stream(self, server, msgs, batch):
            """SSE: progress events as tools send them, then the response(s). Written as it goes (chunked)."""
            self.send_response(200)
            for k, v in (("content-type", "text/event-stream"), ("cache-control", "no-cache"),
                         ("x-accel-buffering", "no"), ("transfer-encoding", "chunked")):
                self.send_header(k, v)
            self.end_headers()
            t0, sent = time.monotonic(), [0]

            def emit(obj):
                data = f"event: message\nid: {uuid.uuid4().hex[:12]}\ndata: {json.dumps(obj)}\n\n".encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                self.wfile.flush()
                sent[0] += 1

            aborted = False
            try:
                out = [r for r in (handle(server, m, emit, dict(self.headers.items())) for m in msgs) if r is not None]
                if out:
                    emit(out if batch else out[0])
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                aborted, self.close_connection = True, True
            print(json.dumps({"mock": "stream", "server": server["name"], "events": sent[0],
                              "seconds": round(time.monotonic() - t0, 3), "aborted": aborted}), flush=True)

        def log_message(self, *args):
            pass  # one JSON line per request instead

    return H


def serve(port, servers, host="0.0.0.0"):
    return ThreadingHTTPServer((host, port), make_handler(servers))


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # PID 1 in a container gets no default SIGTERM handling
    tools = registry.load(os.environ.get("MCP_TOOLS_DIR"))
    servers = load_servers(os.environ.get("MCP_SERVERS", ""), tools)
    srv = serve(int(os.environ.get("PORT", "8080")), servers)
    for s in servers:
        print(json.dumps({"mock": "server", "name": s["name"], "path": s["path"], "tools": sorted(s["tools"]),
                          "auth": bool(s["token"])}), flush=True)
    print(f"mock MCP listening on :{srv.server_port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
