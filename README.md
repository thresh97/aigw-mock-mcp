# aigw-mock-mcp

Mock MCP servers (Streamable HTTP) for testing what an AI gateway, and everything in front of it, does with MCP traffic:
one process serves any number of MCP server instances, each on its own path with its own tools. Stdlib Python, one
container image. Companion to [aigw-mock-llm](https://github.com/thresh97/aigw-mock-llm).

> Lab test tool, not a product. No support. Unofficial. [MIT License](LICENSE).

| Path | What |
|---|---|
| `mockmcp/server.py` | HTTP server, JSON-RPC handling, server instances from `MCP_SERVERS` |
| `mockmcp/tools/` | The tool registry: one module per tool (`echo`, `sleep`, `stream`) |
| `Dockerfile` | The image (`python3 -m mockmcp.server`, runs as nobody) |
| `tests/` | `python3 -I -m unittest discover tests` |

## Tools

| Tool | Arguments | Does | Tests |
|---|---|---|---|
| `echo` | `text` | Returns `text` | The basic path through the gateway |
| `sleep` | `seconds` (≤ 3600) | Sends nothing for that long, then returns | Idle timeouts on every hop (load balancers, proxies, the gateway's own MCP timeouts) |
| `stream` | `count`, `interval` | Sends `count` progress events, one every `interval` seconds, then returns | Buffering (do events arrive as sent, or all at the end?) and stream survival |

Progress goes out only when the reply is a stream (the client sent `Accept: text/event-stream`): as
`notifications/progress` if the call carried `_meta.progressToken`, otherwise as `notifications/message`. A JSON-only client
gets the plain result after the same wait.

## Echo what the gateway forwarded

Add `"mock_echo": "headers,jwt"` (or `"all"`) to the arguments of **any** tool call, or set `"echo": ["headers", "jwt"]` on
a server instance (for clients that can't add arguments). The result gets one more text block after the tool's own: a JSON
dump of `headers` (credential headers such as `authorization`, `cookie`, `*-key`, `*token*` as `<n chars sha256:xxxxxxxx>`,
never the value) and/or `jwt` (every JWT found in any header: its header and claims, decoded **without verification**,
signature replaced by its length). The argument is removed before the tool runs, so it combines with every tool:
`sleep` + echo shows what arrived after a long call, `stream` + echo after a stream.

## Server instances

`MCP_SERVERS` (inline JSON, or `@/path/to/file.json`) lists the instances. Default: one instance `mock` at `/mcp` with every
tool.

```json
[
  {"name": "echo", "path": "/echo/mcp", "tools": ["echo"]},
  {"name": "slow", "path": "/slow/mcp", "tools": ["sleep", "stream"], "token_env": "SLOW_TOKEN"}
]
```

- `tools`: names from the registry, or `["*"]` for all.
- `token_env` (optional): the name of an env var holding a bearer token; the instance then answers 401 without
  `Authorization: Bearer <token>`.
- `echo` (optional): `["headers"]`, `["jwt"]` or `["headers", "jwt"]`, appended to every tool result of the instance.
- Register each instance with the gateway as its own MCP server (`http://<service>/<path>`). One Deployment can serve them
  all, or run one Deployment per instance with a one-entry `MCP_SERVERS`.

## Add a tool

A tool is a Python module with a `TOOL` dict (what `tools/list` returns) and `run(args, ctx)`:

```python
TOOL = {"name": "upper", "description": "Upper-case the text.",
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}}

def run(args, ctx):                       # return a str or a list of MCP content blocks
    ctx.progress(1, 1, "working")         # optional; a no-op unless the reply is a stream
    return args.get("text", "").upper()   # raise mockmcp.tools.ToolError("...") for an isError result
```

Put it in `mockmcp/tools/` to build it in, or in a directory named by `MCP_TOOLS_DIR` (for example a ConfigMap mounted into
the pod) to add it at start-up without rebuilding. A module there with the same name as a built-in replaces it.

## Run

```bash
docker build -t aigw-mock-mcp .
docker run --rm -p 8080:8080 aigw-mock-mcp
curl -s localhost:8080/mcp -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}'
curl -sN localhost:8080/mcp -H 'accept: text/event-stream' -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stream","arguments":{"count":5,"interval":1}}}'
```

Without Docker: `python3 -m mockmcp.server` from the repo root. `PORT` (default 8080). `GET /healthz` answers 200 and lists
the instance paths, for probes.

Plain HTTP: put TLS in front if something needs HTTPS. In a cluster, the gateway reaches it through a Service; list the host
in the gateway's trusted hosts as its docs require.

## Behavior

- Stateless: no `Mcp-Session-Id`, so any replica can answer any request.
- `POST <path>`: one JSON-RPC message or a batch; `initialize`, `ping`, `tools/list`, `tools/call`; notifications get 202.
  `GET` and `DELETE` on a server path: 405 (no server-initiated stream).
- Protocol versions offered: `2025-06-18` (default), `2025-03-26`, `2024-11-05`; the client's choice is echoed if supported.
- Logs one JSON line per request (`"mock": "request"`: instance, methods, tool names, headers with credentials reduced to a
  fingerprint) and one per stream (`"mock": "stream"`: events sent, seconds, `aborted: true` if the connection closed before
  the end).
