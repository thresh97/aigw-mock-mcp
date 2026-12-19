"""Mock MCP servers over Streamable HTTP, stdlib only. One process serves any number of server instances, each on its own
path with its own set of tools from the registry (mockmcp/tools). Lab test tool, not a product.

    python3 -m mockmcp.server          (env PORT default 8080, MCP_SERVERS, MCP_TOOLS_DIR)

MCP_SERVERS: JSON (inline, or @/path/to/file.json) listing the instances:
    [{"name": "echo", "path": "/echo/mcp", "tools": ["echo"]},
     {"name": "slow", "path": "/slow/mcp", "tools": ["sleep", "stream"], "token_env": "SLOW_TOKEN"}]
"tools": ["*"] = every registered tool. "tool_suffix" (optional, e.g. "_oauth") is appended to every tool name the
instance lists and accepts, so instances that differ only in auth show distinct tool names. "token_env" (optional) names an
env var holding a bearer token the instance requires (Authorization: Bearer <token>); with "header_name" (optional, e.g.
"x-api-key") the token is required as that header's whole value instead. "echo" (optional): ["headers", "jwt"] appends
the request echo (below) to every tool result of that instance. Default: one instance "mock" at /mcp with every tool.

"oauth" (optional): protect the instance with OAuth access tokens (RFC 9728 metadata, RS256 JWT validation; see
mockmcp/oauth.py). "recorder" (optional, lab only): the instance is also a fake authorization server (mockmcp/recorder.py).

Request echo, for seeing what the gateway forwards: the argument "mock_echo": "headers,jwt" (or "all") on any tool call, or
the instance's "echo", adds one more text content block after the tool's result: a JSON dump of the request headers
(credentials as a fingerprint) and every JWT found in a header, decoded without verification.

Stateless: no Mcp-Session-Id. POST <path> takes one JSON-RPC message or a batch. The reply is JSON, or an SSE stream when the
client accepts text/event-stream and the tool sends progress. GET /healthz answers 200. One JSON log line per request, and
one per stream ({"mock": "stream", ..., "aborted": true} when the connection closed before the end).
"""
import base64
import hashlib
import hmac
import json
import os
import re
import signal
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from . import tools as registry
from .oauth import AuthError, Protected, UserJWT, split_jwt
from .recorder import Recorder
from .rsa import PrivateKey

PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
VERSION = "0.2.0"


SECRET_HEADER = re.compile(r"authorization|cookie|token|key|secret|password|credential", re.I)
TOOL_SUFFIX = re.compile(r"[A-Za-z0-9_.-]{1,32}")
HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")


def token_ok(server, headers):
    """The instance's static token is present: "Authorization: Bearer <token>", or the whole value of its header_name."""
    want = server["token"] if server["token_header"] != "authorization" else f"Bearer {server['token']}"
    return hmac.compare_digest(headers.get(server["token_header"], "").encode(), want.encode())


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


def jwts(headers, verified_token=None):
    """Every JWT in a header value, decoded. "verified" is true only for the token the instance's oauth block validated."""
    found = []
    for k, v in sorted(headers.items()):
        for m in JWT_RE.finditer(v):
            head, payload, sig = (m.group(0).split(".") + [""])[:3]
            found.append({"header_name": k, "header": b64json(head), "claims": b64json(payload),
                          "signature": f"<{len(sig)} chars>", "verified": m.group(0) == verified_token})
    return found


def echo_parts(value):
    want = set(value.split(",")) if isinstance(value, str) else set(value or [])
    if "all" in want:
        want = {"headers", "jwt"}
    return sorted(want & {"headers", "jwt"})


def echo_block(want, headers, verified_token=None):
    dump = {}
    if "headers" in want:
        dump["headers"] = {k: mask(k, v) for k, v in sorted(headers.items())}
    if "jwt" in want:
        dump["jwt"] = jwts(headers, verified_token)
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
        suffix = s.get("tool_suffix") or ""
        if not isinstance(suffix, str) or (suffix and not TOOL_SUFFIX.fullmatch(suffix)):
            raise ValueError(f"server {name}: tool_suffix takes 1-32 of A-Z a-z 0-9 _ - .")
        chosen = {t + suffix: m for t, m in (tools.items() if "*" in want else ((t, tools[t]) for t in want))}
        token = os.environ.get(s["token_env"], "") if s.get("token_env") else ""
        if s.get("token_env") and not token:
            raise ValueError(f"server {name}: env {s['token_env']} is empty")
        header = s.get("header_name")
        if header is not None and (not token or not isinstance(header, str) or not HEADER_NAME.fullmatch(header)):
            raise ValueError(f"server {name}: header_name needs token_env and a header name (A-Z a-z 0-9 -)")
        header = (header or "authorization").lower()
        echo = echo_parts(s.get("echo"))
        if s.get("echo") and not echo:
            raise ValueError(f"server {name}: echo takes headers, jwt or all")
        path = path.rstrip("/") or "/"
        protected, recorder = oauth_for(name, path, s)
        if protected and token:
            raise ValueError(f"server {name}: use token_env or oauth, not both")
        user_jwt = UserJWT(s["user_jwt"]) if s.get("user_jwt") else None
        servers.append({"name": name, "path": path, "tools": chosen, "token": token, "echo": echo,
                        "token_header": header, "oauth": protected, "recorder": recorder, "user_jwt": user_jwt})
    return servers


def oauth_for(name, path, s):
    """(Protected, Recorder) for an instance's "oauth" and "recorder" settings; (None, None) without them.

    "recorder": true (or {"key_file": "<PEM>", "access_ttl": <seconds>}) makes the instance its own fake authorization
    server; issuer, jwks_uri and authorization_servers are then derived from oauth.resource and must not be set."""
    cfg, rec = s.get("oauth"), s.get("recorder")
    if cfg is None and not rec:
        return None, None
    if not isinstance(cfg, dict) or not isinstance(cfg.get("resource"), str):
        raise ValueError(f"server {name}: oauth needs at least a resource URL")
    if not rec:
        return Protected(cfg), None
    opts = rec if isinstance(rec, dict) else {}
    if rec is not True and not isinstance(rec, dict) or set(opts) - {"key_file", "access_ttl"}:
        raise ValueError(f"server {name}: recorder is true or {{key_file, access_ttl}}")
    derived = [k for k in ("issuer", "jwks_uri", "authorization_servers") if k in cfg]
    if derived:
        raise ValueError(f"server {name}: with recorder, oauth {derived} are derived from resource; remove them")
    key = None
    if opts.get("key_file"):
        with open(opts["key_file"]) as f:
            key = PrivateKey.from_pem(f.read())
    recorder = Recorder(name, path, cfg["resource"], key=key, scopes=cfg.get("scopes_supported") or (),
                        access_ttl=int(opts.get("access_ttl", 300)))
    return Protected({**cfg, **recorder.oauth_defaults()}, jwks_source=recorder.jwks), recorder


class Ctx:
    """Passed to a tool's run(). progress() is a no-op unless the reply is a stream."""

    def __init__(self, server, token=None, emit=None, identity=None, headers=None, user_jwt=None):
        self.server, self._token, self._emit = server, token, emit
        self.user_jwt = user_jwt  # UserJWT verifier of the instance ("user_jwt" setting), else None
        self.identity = identity  # validated token ({header, claims, signature, verified}) on an oauth instance, else None
        self.headers = headers or {}  # request headers, lower-case names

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


def handle(server, msg, emit=None, headers=None, identity=None):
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
        result = {"tools": [dict(m.TOOL, name=n) for n, m in server["tools"].items()]}
    elif method == "tools/call":
        mod = server["tools"].get(params.get("name"))
        if not mod:
            return rpc_error(mid, -32602, f"unknown tool: {params.get('name')}")
        token = (params.get("_meta") or {}).get("progressToken")
        args = dict(params.get("arguments") or {})
        want = echo_parts(args.pop("mock_echo", None)) or server.get("echo") or []
        low = {k.lower(): v for k, v in (headers or {}).items()}
        try:
            shown = identity and {k: v for k, v in identity.items() if k != "token"}  # tools never get the raw token
            out = mod.run(args, Ctx(server["name"], token, emit, shown, low, server.get("user_jwt")))
            content = [{"type": "text", "text": out}] if isinstance(out, str) else list(out)
            result = {"content": content, "isError": False}
        except registry.ToolError as e:
            result = {"content": [{"type": "text", "text": str(e)}], "isError": True}
        if want:
            result["content"].append(echo_block(want, low, identity and identity.get("token")))
    else:
        return rpc_error(mid, -32601, f"method not found: {method}")
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def authenticate(server, authorization):
    """Identity for a request to an oauth instance; raises AuthError."""
    claims, token = server["oauth"].authenticate(authorization)
    header, _, _, sig = split_jwt(token)
    return {"header": header, "claims": claims, "signature": f"<{len(sig)} bytes, redacted>", "verified": True,
            "token": token}


def make_handler(servers):
    by_path = {s["path"]: s for s in servers}
    routes = {}  # extra GET/POST paths: protected resource metadata and recorder endpoints -> (server, endpoint)
    for s in servers:
        if s["oauth"]:
            for p in {s["oauth"].metadata_path, "/.well-known/oauth-protected-resource" + s["path"].rstrip("/")}:
                routes[p] = (s, "prm")
        if s["recorder"]:
            routes.update({p: (s, e) for p, e in s["recorder"].routes().items()})

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, code, body=None, headers=None):
            data = b"" if body is None else json.dumps(body).encode()
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            if body is not None:
                self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _server(self):
            return by_path.get(self.path.split("?")[0].rstrip("/") or "/")

        def _log(self, server, msgs, status, **extra):
            calls = [m for m in msgs if isinstance(m, dict)]
            print(json.dumps({"mock": "request", "server": server and server["name"], "path": self.path.split("?")[0],
                              "status": status, "source_ip": self.client_address[0],
                              "methods": [m.get("method") for m in calls],
                              "tools": [(m.get("params") or {}).get("name") for m in calls if m.get("method") == "tools/call"],
                              "headers": {k.lower(): mask(k, v) for k, v in sorted(self.headers.items())}, **extra}),
                  flush=True)

        def _route(self, method, body=b""):
            """Answer a protected-resource-metadata or recorder path; False if the path is not one."""
            path, _, qs = self.path.partition("?")
            server, endpoint = routes.get(path, (None, None))
            if not server:
                return False
            if endpoint == "prm":
                if server["recorder"]:
                    server["recorder"].record("prm")
                if method != "GET":
                    self._send(405, {"error": "GET only"})
                else:
                    self._send(200, server["oauth"].metadata())
                return True
            status, headers, out = server["recorder"].handle(endpoint, method, parse_qs(qs), dict(self.headers.items()), body)
            self._send(status, out, headers)
            return True

        def do_GET(self):
            if self.path.split("?")[0] == "/healthz":
                return self._send(200, {"ok": True, "servers": sorted(by_path)})
            if self._route("GET"):
                return
            self._send(405 if self._server() else 404, {"error": "POST JSON-RPC to a server path"})

        def do_DELETE(self):
            self._send(405 if self._server() else 404)

        def do_POST(self):
            server = self._server()
            n = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(n) if n else b""
            if not server:
                if self._route("POST", raw):
                    return
                self._log(None, [], 404)
                return self._send(404, {"error": "not found"})
            if server["token"] and not token_ok(server, self.headers):
                self._log(server, [], 401)
                return self._send(401, {"error": "unauthorized"})
            identity, extra = None, {}
            if server["oauth"]:
                try:
                    identity = authenticate(server, self.headers.get("authorization"))
                except AuthError as e:
                    if server["recorder"]:
                        server["recorder"].record("mcp", token="absent" if e.error is None else "rejected", why=e.description)
                    self._log(server, [], e.status, auth_error=e.description)
                    body = {"error": e.error or "invalid_request", "error_description": e.description}
                    return self._send(e.status, body, {"www-authenticate": server["oauth"].challenge(e.error and e)})
                c = identity["claims"]
                extra = {"identity": {k: c.get(k) for k in ("sub", "username", "client_id")}}
                if server["recorder"]:
                    server["recorder"].record("mcp", token="valid", aud="present" if "aud" in c else "absent",
                                              scope=c.get("scope", "").split() if isinstance(c.get("scope"), str) else [])
            try:
                msg = json.loads(raw or b"null")
            except ValueError:
                self._log(server, [], 400)
                return self._send(400, rpc_error(None, -32700, "parse error"))
            msgs = msg if isinstance(msg, list) else [msg]
            streams = "text/event-stream" in self.headers.get("accept", "") and any(
                isinstance(m, dict) and m.get("method") == "tools/call" for m in msgs)
            self._log(server, msgs, 200, **extra)
            if streams:
                return self._stream(server, msgs, isinstance(msg, list), identity)
            out = [r for r in (handle(server, m, None, dict(self.headers.items()), identity) for m in msgs) if r is not None]
            if not out:
                return self._send(202)
            self._send(200, out if isinstance(msg, list) else out[0])

        def _stream(self, server, msgs, batch, identity=None):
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
                out = [r for r in (handle(server, m, emit, dict(self.headers.items()), identity) for m in msgs) if r is not None]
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
                          "auth": "oauth" if s["oauth"] else bool(s["token"]), "recorder": bool(s["recorder"]),
                          **({"resource": s["oauth"].resource, "issuer": s["oauth"].issuer} if s["oauth"] else {})}),
              flush=True)
    print(f"mock MCP listening on :{srv.server_port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
