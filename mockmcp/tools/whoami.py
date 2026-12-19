"""whoami: who reached this server, and on whose behalf.

- The access token: validated on an oauth instance ("verified": true), otherwise the Authorization JWT decoded without
  verification, or null. Signature redacted.
- user_jwt: the gateway's identity assertion (for example X-User-JWT), verified against the instance's "user_jwt"
  JWKS when that setting is present, otherwise decoded without verification if the header is there.
- obo: one summary of the delegation chain, built only from those two: the user, the party holding the access token
  (azp / client_id / act), and the agent named in the gateway's assertion. Each part says which token it came from and
  whether that token was verified."""
import json

from ..oauth import split_jwt

TOOL = {
    "name": "whoami",
    "description": "Show the identity the server sees: the access token's claims (validated on an OAuth instance), the "
                   "gateway's signed user assertion, and an on-behalf-of summary (user, acting party, agent).",
    "inputSchema": {"type": "object", "properties": {}},
}

USER_KEYS = ("sub", "preferred_username", "email", "name", "username")


def _pick(claims, keys):
    return {k: claims[k] for k in keys if isinstance(claims, dict) and claims.get(k) is not None}


def _user_jwt(ctx):
    if ctx.user_jwt:
        return ctx.user_jwt.check(ctx.headers)
    token = ctx.headers.get("x-user-jwt", "").strip()
    if not token:
        return None
    try:
        header, claims, _, sig = split_jwt(token)
        return {"present": True, "verified": False, "header_name": "x-user-jwt", "header": header, "claims": claims,
                "signature": f"<{len(sig)} bytes, redacted>", "error": "not verified (no user_jwt setting)"}
    except (ValueError, TypeError):
        return {"present": True, "verified": False, "header_name": "x-user-jwt", "error": "malformed JWT"}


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
    uj = _user_jwt(ctx)
    if uj is not None:
        out["user_jwt"] = uj
    at = out.get("claims") if isinstance(out.get("claims"), dict) else {}
    ujc = (uj or {}).get("claims") or {}
    obo = {}
    if _pick(at, USER_KEYS):
        obo["user"] = {"from": "access token", "verified": bool(out.get("verified")), **_pick(at, USER_KEYS)}
    elif _pick(ujc, USER_KEYS):
        obo["user"] = {"from": "user_jwt", "verified": bool((uj or {}).get("verified")), **_pick(ujc, USER_KEYS)}
    acting = _pick(at, ("azp", "client_id", "act", "aud", "scope"))
    if acting:
        obo["acting_party"] = {"from": "access token", "verified": bool(out.get("verified")), **acting}
    if ujc.get("client_id"):
        obo["agent"] = {"from": "user_jwt", "verified": bool((uj or {}).get("verified")),
                        **_pick(ujc, ("client_id", "workspace_id", "scope", "iss"))}
    if obo:
        out["obo"] = obo
    return [{"type": "text", "text": json.dumps(out, indent=1, sort_keys=True)}]
