"""Contract driver: the official MCP Python SDK client against a running mock. Run with an interpreter that has `mcp`:

    ~/.venvs/mcp-contract/bin/python -I tests/contract/sdk_client.py http://127.0.0.1:PORT/rec/mcp

Does what a user's MCP client does with no prior state: POST -> 401 -> protected resource metadata -> authorization server
metadata -> dynamic client registration -> authorize (the "browser" is an HTTP GET whose redirect is read, since the
recorder auto-approves) -> token (PKCE) -> initialize -> tools/list -> tools/call whoami. Prints one JSON object.
Tokens are never printed.
"""
import asyncio
import json
import sys
from urllib.parse import parse_qs, urlsplit

import httpx2
from mcp import Client
from mcp.client.auth import AuthorizationCodeResult, OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import OAuthClientInformationFull, OAuthClientMetadata, OAuthToken

REDIRECT = "http://localhost:19413/oauth/callback"


class Memory:
    def __init__(self):
        self.tokens, self.client = None, None

    async def get_tokens(self) -> OAuthToken | None:
        return self.tokens

    async def set_tokens(self, tokens: OAuthToken) -> None:
        self.tokens = tokens

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        return self.client

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        self.client = client_info


async def main(url):
    seen, storage = {}, Memory()

    async def redirect_handler(auth_url):
        q = parse_qs(urlsplit(auth_url).query)
        seen["authorize_params"] = sorted(q)
        seen["authorize_resource"] = q.get("resource", [None])[0]
        seen["authorize_scope"] = q.get("scope", [None])[0]
        async with httpx2.AsyncClient() as http:
            r = await http.get(auth_url, follow_redirects=False)
        loc = urlsplit(r.headers["location"])
        seen["callback"] = {k: v[0] for k, v in parse_qs(loc.query).items()}
        seen["callback_target"] = f"{loc.scheme}://{loc.netloc}{loc.path}"

    async def callback_handler():
        cb = seen["callback"]
        return AuthorizationCodeResult(code=cb["code"], state=cb.get("state"), iss=cb.get("iss"))

    provider = OAuthClientProvider(
        server_url=url,
        client_metadata=OAuthClientMetadata(client_name="mock-contract", redirect_uris=[REDIRECT],
                                            grant_types=["authorization_code", "refresh_token"],
                                            response_types=["code"], token_endpoint_auth_method="none"),
        storage=storage, redirect_handler=redirect_handler, callback_handler=callback_handler)
    async with httpx2.AsyncClient(auth=provider, timeout=20) as http:
        async with Client(streamable_http_client(url, http_client=http), mode="legacy") as client:
            tools = await client.list_tools()
            who = await client.call_tool("whoami", {})
            parts = await client.call_tool("search_parts", {"query": "ldo"})
    return {
        "client_id": storage.client.client_id if storage.client else None,
        "token_type": storage.tokens.token_type if storage.tokens else None,
        "has_refresh_token": bool(storage.tokens and storage.tokens.refresh_token),
        "authorize_params": seen.get("authorize_params"),
        "authorize_resource": seen.get("authorize_resource"),
        "authorize_scope": seen.get("authorize_scope"),
        "callback_target": seen.get("callback_target"),
        "tools": sorted(t.name for t in tools.tools),
        "whoami": json.loads(who.content[0].text),
        "whoami_is_error": who.is_error,
        "search_count": json.loads(parts.content[0].text)["count"],
    }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(sys.argv[1]))))
