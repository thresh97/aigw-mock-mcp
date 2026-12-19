# aigw-mock-mcp

Mock MCP servers (Streamable HTTP) for testing what an AI gateway, and everything in front of it, does with MCP traffic:
one process serves any number of MCP server instances, each on its own path with its own tools. Stdlib Python, one
container image. Companion to [aigw-mock-llm](https://github.com/thresh97/aigw-mock-llm).

> Lab test tool, not a product. No support. Unofficial. [MIT License](LICENSE).

| Path | What |
|---|---|
| `mockmcp/server.py` | HTTP server, JSON-RPC handling, server instances from `MCP_SERVERS` |
| `mockmcp/oauth.py` | OAuth-protected instances: RFC 9728 metadata, `WWW-Authenticate` challenges, RS256 JWT validation (verify only) |
| `mockmcp/recorder.py`, `mockmcp/rsa.py` | Recorder mode: a fake OAuth authorization server per instance, and the RSA signing it needs (lab only) |
| `mockmcp/tools/` | The tool registry: one module per tool (`echo`, `sleep`, `stream`, `whoami`, `search_parts`, `get_part`) |
| `Dockerfile` | The image (`python3 -m mockmcp.server`, runs as nobody) |
| `tests/` | `python3 -I -m unittest discover -s tests` (needs `openssl` for test keys; the contract tests need the MCP SDK or `npx`, below) |

## Tools

| Tool | Arguments | Does | Tests |
|---|---|---|---|
| `echo` | `text` | Returns `text` | The basic path through the gateway |
| `sleep` | `seconds` (≤ 3600) | Sends nothing for that long, then returns | Idle timeouts on every hop (load balancers, proxies, the gateway's own MCP timeouts) |
| `stream` | `count`, `interval` | Sends `count` progress events, one every `interval` seconds, then returns | Buffering (do events arrive as sent, or all at the end?) and stream survival |
| `whoami` | none | Returns the access token's header and claims (signature redacted): validated on an `oauth` instance (`"verified": true`), otherwise the `Authorization` JWT decoded without verification. Plus `user_jwt` (the gateway's identity assertion, verified when the instance has a `user_jwt` setting) and `obo`: the user, the acting party (`azp`, `client_id`, `act`) and the agent named in the assertion, each with the token it came from and whether that token was verified | Which user, which client and which agent reached the upstream, and on whose behalf |
| `search_parts` | `query` | Searches a small canned list of **invented** parts (all words must match) | A read-only "business" tool behind OAuth |
| `get_part` | `part_number` | Details of one invented part (case-insensitive) | Same |

`search_parts` and `get_part` return made-up data (`MOCK-…` part numbers, fictional manufacturers). They don't mirror any
vendor's real API or catalogue.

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
- `tool_suffix` (optional, 1-32 of `A-Z a-z 0-9 _ - .`): appended to every tool name the instance lists and accepts
  (`"_oauth"` → `echo_oauth`, `whoami_oauth`). Use it when several instances differ only in how they authenticate, so a
  client connected to all of them sees distinct tool names and a trace shows which instance answered.
- `token_env` (optional): the name of an env var holding a bearer token; the instance then answers 401 without
  `Authorization: Bearer <token>`.
- `header_name` (optional, with `token_env`): require the token as the whole value of this header instead (for example
  `"x-api-key"`: `x-api-key: <token>`, no `Bearer` prefix). `Authorization` is then not checked. Compared in constant time.
- `echo` (optional): `["headers"]`, `["jwt"]` or `["headers", "jwt"]`, appended to every tool result of the instance.
- `oauth` (optional): protect the instance with OAuth access tokens (below). Not together with `token_env`.
- `recorder` (optional, lab only): make the instance its own fake authorization server (below).
- `user_jwt` (optional): verify a gateway's identity assertion header for `whoami`: `{"jwks_uri": "...", "issuer": "...",
  "header": "x-user-jwt"}` (header default `x-user-jwt`; RS256 only, `iss` exact when set, `exp` required). For the AIRS
  AI Gateway: `jwks_uri` `<MCP host>/.well-known/jwks.json`, `issuer` `portkey-mcp-gateway`. It doesn't gate requests.
- Register each instance with the gateway as its own MCP server (`http://<service>/<path>`). One Deployment can serve them
  all, or run one Deployment per instance with a one-entry `MCP_SERVERS`.

## OAuth-protected instances

```json
{"name": "p1", "path": "/p1/mcp", "tools": ["search_parts", "get_part", "whoami"],
 "oauth": {
   "issuer": "https://cognito-idp.us-west-2.amazonaws.com/<poolId>",
   "jwks_uri": "https://cognito-idp.us-west-2.amazonaws.com/<poolId>/.well-known/jwks.json",
   "resource": "https://mcp-mock.example.com/p1/mcp",
   "authorization_servers": ["https://cognito-idp.us-west-2.amazonaws.com/<poolId>"],
   "scopes_supported": ["https://mcp-mock.example.com/p1/mcp/parts.read"],
   "required_scopes": [],
   "audience": "ignore",
   "allowed_client_ids": ["<client id>"]
 }}
```

| Field | Required | Meaning |
|---|---|---|
| `issuer` | yes | Expected `iss`, compared exactly |
| `jwks_uri` | yes | Where the signing keys are; fetched on first use, cached, refetched on an unknown `kid` at most every 30 s |
| `resource` | yes | The instance's public URL, exactly as clients and the gateway use it. Becomes `resource` in the metadata |
| `authorization_servers` | no | Listed in the metadata. Default `[issuer]` |
| `scopes_supported` | no | Listed in the metadata |
| `required_scopes` | no | Every one must be in the token's space-separated `scope` claim, else 403 |
| `audience` | no | `ignore` (default) or `require-resource`: `aud` (string, or list) must contain `resource` |
| `allowed_client_ids` | no | When set, the `client_id` claim must be one of them |
| `token_use` | no | Required value of the `token_use` claim. Default `access` (Amazon Cognito access tokens); `null` skips the check (Keycloak and most other IdPs don't send it) |

- `GET /.well-known/oauth-protected-resource<path>` serves the RFC 9728 metadata (`resource`, `authorization_servers`,
  `scopes_supported`, `bearer_methods_supported: ["header"]`). If `resource` has a different path than the instance,
  the metadata is also served under the resource's path.
- No bearer token: `401`, `WWW-Authenticate: Bearer resource_metadata="<origin of resource>/.well-known/oauth-protected-resource<resource path>"`.
  A token that fails validation: `401`, `Bearer error="invalid_token", resource_metadata="…"`. A valid token without a
  required scope: `403`, `Bearer error="insufficient_scope", scope="<required scopes>", resource_metadata="…"`. The reason
  is in the JSON body (`error_description`) and the request log line (`auth_error`), never the token.
- Accepted tokens: **RS256 only** (`alg` `none`, `HS*`, `RS512`, `PS*`, `ES*` are rejected), signature checked against the
  JWKS in stdlib (`pow(s, e, n)` and an EMSA-PKCS1-v1_5 / SHA-256 comparison in constant time, signature length = modulus
  length); `iss` exact; `exp` required and `nbf` honoured with 60 s skew; `token_use` must be `access` (Amazon Cognito
  access tokens); then `client_id`, `aud` and scopes as configured. Cognito ID tokens are refused.
- The request log line carries `identity` (`sub`, `username`, `client_id`) of the validated token; `whoami` and the
  `jwt` echo mark the validated token `"verified": true`.
- A JWKS that can't be fetched makes requests fail with `401 invalid_token` (reason `JWKS unavailable`).

## Recorder mode (lab only)

`"recorder": true` on an instance with an `oauth` block that sets at least `resource` makes the instance its own minimal
OAuth authorization server, so you can see what an MCP client or gateway sends before a real one exists. Never point real
users at it: it approves every authorization request without a login.

```json
{"name": "rec", "path": "/rec/mcp", "tools": ["whoami", "search_parts", "get_part"],
 "recorder": true,
 "oauth": {"resource": "https://mcp-mock.example.com/rec/mcp", "scopes_supported": ["parts.read"]}}
```

`"recorder": {"key_file": "/keys/rec.pem", "access_ttl": 300}` loads the signing key from a PEM (`openssl genrsa` or
`openssl genpkey -algorithm RSA`) instead of generating a 2048-bit key at start-up (pure Python, usually under a few
seconds; a new key per start invalidates earlier tokens), and sets the access-token lifetime (default 300 s).

The issuer is `<resource>/oauth`; `issuer`, `jwks_uri` and `authorization_servers` are derived and must not be set. With
`resource` `https://host/rec/mcp`, the instance serves:

| Path | What |
|---|---|
| `/.well-known/oauth-protected-resource/rec/mcp` | RFC 9728 metadata, `authorization_servers: ["https://host/rec/mcp/oauth"]` |
| `/.well-known/oauth-authorization-server/rec/mcp/oauth` | RFC 8414 metadata |
| `/.well-known/openid-configuration/rec/mcp/oauth`, `/rec/mcp/oauth/.well-known/openid-configuration` | OIDC discovery |
| `/rec/mcp/oauth/register` | RFC 7591 registration: returns a `client_id` (and a `client_secret` unless `token_endpoint_auth_method` is `none`) |
| `/rec/mcp/oauth/authorize` | Auto-approves: `302` to `redirect_uri` with `code`, `state` (as sent) and `iss` (RFC 9207). PKCE optional, `S256` only. Unknown `client_id`s are accepted (pre-registered clients); a registered client's `redirect_uri` must match |
| `/rec/mcp/oauth/token` | `authorization_code` (code single-use, 120 s, PKCE verified when a challenge was sent), `refresh_token` (no rotation) and `client_credentials` (secret required; no refresh token; `sub` = client id, no `username`, `aud` = `resource` if sent). Client auth `client_secret_basic`, `client_secret_post` or `none` |
| `/rec/mcp/oauth/jwks.json` | The signing key |
| `/rec/mcp/_recorder/events` | What was recorded (JSON list, last 1000) |

For `client_credentials`, an unregistered (static) `client_id` is accepted with **any** secret (it only has to be
present), so a gateway configured with a fixed client id and secret keeps working across mock restarts. A registered
confidential client's secret is checked.

Access tokens are RS256 JWTs shaped like Cognito access tokens (`iss`, `sub`, `username: recorder-user`, `client_id`,
`token_use: access`, `scope` as requested, `aud` = the `resource` sent on authorize, if any). They go through the same
validation as any `oauth` instance, so `audience`, `required_scopes` and `allowed_client_ids` apply.

Each request to these endpoints (and each MCP request: token absent / rejected / valid) becomes an event, logged as a
`{"mock": "recorder", ...}` line and kept for `/_recorder/events`. Events carry **parameter names and shapes, never
values**: `code`, `code_verifier`, `code_challenge`, `state`, secrets, tokens and `client_id` appear only as
`<present, N chars>`; scope names, enum values (`grant_type`, `code_challenge_method`, `token_endpoint_auth_method`, …)
and URLs as `scheme://host:port/path` are kept. For example:

```json
{"mock": "recorder", "endpoint": "authorize", "client": "registered", "pkce": "S256", "resource": "equals instance",
 "params": {"code_challenge_method": "S256", "redirect_uri": "https://gw.example.com/oauth/upstream-callback",
            "resource": "https://mcp-mock.example.com/rec/mcp (equals instance)", "scope": ["parts.read"],
            "state": "<present, 43 chars>", "client_id": "<present, 20 chars>", "code_challenge": "<present, 43 chars>",
            "response_type": "code"}}
{"mock": "recorder", "endpoint": "token", "client_auth": "basic", "resource": "absent", "client": "unknown",
 "params": {"grant_type": "authorization_code", "code": "<present, 32 chars>", "code_verifier": "<present, 64 chars>", ...}}
```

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

## Tests

```bash
python3 -I -m unittest discover -s tests     # unit tests (stdlib + the openssl CLI) and the contract tests
```

The contract test (`tests/contract/`) starts the server with a recorder instance and drives it with the official MCP Python
SDK client: 401, protected resource metadata, authorization server metadata, registration, authorize, token, initialize,
`tools/list`, `tools/call whoami`. The SDK is not a dependency of the mock; the test skips unless it finds an interpreter
with it:

```bash
python3 -m venv ~/.venvs/mcp-contract && ~/.venvs/mcp-contract/bin/pip install mcp   # or set MCP_CONTRACT_PYTHON
```

A second contract test (`tests/contract/test_mcp_remote.py`) runs the same flow with the `mcp-remote` npm client
(`npx -y mcp-remote@0.18.0`, pinned; override with `MCP_REMOTE_VERSION`), JSON-RPC over its stdin/stdout, and once more
with `--static-oauth-client-info` (a pre-registered public client, fixed callback port, no registration). The browser it
opens is `tests/contract/fake_browser.py` via `$BROWSER` (it follows the auto-approved redirect to mcp-remote's callback);
the token cache goes to a temporary `MCP_REMOTE_CONFIG_DIR`. Linux only; skipped without `npx` or the package.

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
