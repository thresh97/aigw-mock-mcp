"""whoami: who reached this server. On an oauth instance, the validated access token (header and claims; the signature
is redacted). Elsewhere, the JWT in the Authorization header decoded without verification, or null."""
import json

from ..oauth import split_jwt

TOOL = {
    "name": "whoami",
    "description": "Show the identity the server sees: the access token's claims (validated on an OAuth instance), "
                   "with the signature redacted.",
    "inputSchema": {"type": "object", "properties": {}},
}


def run(args, ctx):
    out = {"server": ctx.server}
    if ctx.identity:
        out.update({k: ctx.identity[k] for k in ("verified", "header", "claims", "signature")})
    else:
        scheme, _, token = ctx.headers.get("authorization", "").partition(" ")
        try:
            header, claims, _, sig = split_jwt(token.strip()) if scheme.lower() == "bearer" else split_jwt("")
            out.update({"verified": False, "header": header, "claims": claims, "signature": f"<{len(sig)} bytes, redacted>"})
        except (ValueError, TypeError):
            out.update({"verified": False, "claims": None})
    return [{"type": "text", "text": json.dumps(out, indent=1, sort_keys=True)}]
