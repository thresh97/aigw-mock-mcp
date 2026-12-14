"""Recorder mode: a minimal fake OAuth authorization server for one server instance (lab only, never for real users).

It lets you see what an MCP client or gateway sends before a real authorization server exists. For an instance whose
oauth.resource is R (for example https://host/rec/mcp), the issuer is R + "/oauth" and it serves, under the instance path P:

    /.well-known/oauth-authorization-server{P}/oauth   RFC 8414 metadata
    /.well-known/openid-configuration{P}/oauth         OIDC discovery (RFC 8414 section 5 placement)
    {P}/oauth/.well-known/openid-configuration         OIDC discovery (OIDC placement)
    {P}/oauth/authorize    GET: auto-approves, redirects to redirect_uri with code, state and iss
    {P}/oauth/token        POST: authorization_code (PKCE S256 checked when a challenge was sent), refresh_token, and
                           client_credentials (RFC 6749 4.4: client authentication with a secret required; no refresh token)
    {P}/oauth/register     POST: RFC 7591 dynamic client registration
    {P}/oauth/jwks.json    the signing key
    {P}/_recorder/events   GET: what was recorded (JSON list)

Access tokens are short-lived RS256 JWTs shaped like Amazon Cognito access tokens (iss, sub, username, client_id,
token_use=access, scope, aud = resource when the client sent one; client_credentials tokens: sub = client_id and no
username, like Cognito's machine tokens). They validate through the instance's normal oauth path.

Recorded events carry parameter names and shapes, never values: no code, verifier, challenge, state, secret or token
value is stored or logged. Scope names, enum values (grant_type, code_challenge_method, ...) and URL host + path are kept.
"""
import base64
import collections
import hashlib
import hmac
import json
import secrets
import threading
import time
from urllib.parse import parse_qs, unquote_plus, urlencode, urlsplit

from .rsa import PrivateKey

SECRET_PARAMS = {"code", "code_verifier", "code_challenge", "state", "nonce", "client_secret", "refresh_token",
                 "access_token", "id_token", "assertion", "client_assertion", "password", "registration_access_token"}
ENUM_PARAMS = {"response_type", "grant_type", "code_challenge_method", "token_endpoint_auth_method", "prompt",
               "response_mode", "client_assertion_type", "token_type_hint", "application_type"}
URL_PARAMS = {"redirect_uri", "resource", "client_uri", "logo_uri", "tos_uri", "policy_uri", "jwks_uri"}
CODE_TTL, ACCESS_TTL = 120, 300


def url_shape(value, resource=None):
    """scheme://host[:port]/path of a URL, without query, fragment or userinfo; marks equality with the resource."""
    try:
        u = urlsplit(value)
    except ValueError:
        return "<not a URL>"
    if not u.scheme or not u.hostname:
        return f"<not a URL, {len(value)} chars>"
    shape = f"{u.scheme}://{u.hostname}{':%d' % u.port if u.port else ''}{u.path}"
    if u.query or u.fragment:
        shape += " (+query/fragment)"
    if resource is not None:
        shape += " (equals instance)" if value == resource else " (differs from instance)"
    return shape


def shape(name, value, resource):
    """What may be recorded about one parameter."""
    if isinstance(value, list):
        if name in ("redirect_uris",):
            return [url_shape(v) if isinstance(v, str) else type(v).__name__ for v in value]
        if name in ("grant_types", "response_types", "scopes"):
            return [v if isinstance(v, str) and len(v) <= 64 else "<?>" for v in value]
        return f"<list of {len(value)}>"
    if not isinstance(value, str):
        return f"<{type(value).__name__}>"
    if name in SECRET_PARAMS:
        return f"<present, {len(value)} chars>"
    if name == "scope":
        return value.split()
    if name in ENUM_PARAMS:
        return value if len(value) <= 64 and value.replace("_", "").replace("-", "").replace(":", "").replace(".", "").isalnum() else "<?>"
    if name in URL_PARAMS:
        return url_shape(value, resource if name == "resource" else None)
    return f"<present, {len(value)} chars>"


def shapes(params, resource):
    return {k: shape(k, v, resource) for k, v in sorted(params.items())}


class OAuthFail(Exception):
    def __init__(self, status, error, description=""):
        super().__init__(description)
        self.status, self.error, self.description = status, error, description


class Recorder:
    def __init__(self, name, path, resource, key=None, scopes=(), access_ttl=ACCESS_TTL, clock=time.time, emit=None):
        self.name, self.path, self.resource = name, path, resource
        self.issuer = resource.rstrip("/") + "/oauth"
        self.key = key or PrivateKey.generate()
        self.scopes, self.access_ttl, self.clock = list(scopes), access_ttl, clock
        self.events = collections.deque(maxlen=1000)
        self.clients, self.codes, self.refresh = {}, {}, {}
        self._lock = threading.Lock()
        self._emit = emit or (lambda ev: print(json.dumps(ev), flush=True))

    # --- what the instance's oauth block is derived from -----------------------------------------------------------
    def oauth_defaults(self):
        return {"issuer": self.issuer, "jwks_uri": self.issuer + "/jwks.json", "authorization_servers": [self.issuer]}

    def jwks(self):
        return {"keys": [self.key.jwk()]}

    def metadata(self, oidc=False):
        doc = {"issuer": self.issuer, "authorization_endpoint": self.issuer + "/authorize",
               "token_endpoint": self.issuer + "/token", "registration_endpoint": self.issuer + "/register",
               "jwks_uri": self.issuer + "/jwks.json", "response_types_supported": ["code"],
               "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
               "code_challenge_methods_supported": ["S256"],
               "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
               "authorization_response_iss_parameter_supported": True}
        if self.scopes:
            doc["scopes_supported"] = self.scopes
        if oidc:
            doc.update({"subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"]})
        return doc

    # --- routing --------------------------------------------------------------------------------------------------
    def routes(self):
        """{request path: endpoint name} this recorder answers."""
        p, o = self.path, self.path + "/oauth"
        return {f"/.well-known/oauth-authorization-server{o}": "as-metadata",
                f"/.well-known/openid-configuration{o}": "oidc-discovery", f"{o}/.well-known/openid-configuration": "oidc-discovery",
                f"{o}/authorize": "authorize", f"{o}/token": "token", f"{o}/register": "register", f"{o}/jwks.json": "jwks",
                f"{p}/_recorder/events": "events"}

    def record(self, endpoint, **fields):
        ev = {"mock": "recorder", "server": self.name, "endpoint": endpoint, "at": round(self.clock(), 3), **fields}
        self.events.append(ev)
        self._emit(ev)
        return ev

    def handle(self, endpoint, method, query, headers, body):
        """(status, headers dict, body: dict | None) for a request to one of routes()."""
        try:
            if endpoint in ("as-metadata", "oidc-discovery", "jwks", "events"):
                if method != "GET":
                    raise OAuthFail(405, "invalid_request", "GET only")
                if endpoint == "events":
                    return 200, {}, list(self.events)
                self.record(endpoint)
                if endpoint == "jwks":
                    return 200, {}, self.jwks()
                return 200, {}, self.metadata(oidc=endpoint == "oidc-discovery")
            if endpoint == "authorize":
                return self.authorize(query)
            if method != "POST":
                raise OAuthFail(405, "invalid_request", "POST only")
            if endpoint == "register":
                return self.register(headers, body)
            return self.token(headers, body)
        except OAuthFail as e:
            self.record(endpoint, result=f"error {e.error}", why=e.description)
            return e.status, {"cache-control": "no-store"}, {"error": e.error, "error_description": e.description}

    # --- endpoints ------------------------------------------------------------------------------------------------
    def register(self, headers, body):
        try:
            meta = json.loads(body or b"{}")
        except ValueError:
            raise OAuthFail(400, "invalid_client_metadata", "body is not JSON")
        if not isinstance(meta, dict):
            raise OAuthFail(400, "invalid_client_metadata", "body is not a JSON object")
        method = meta.get("token_endpoint_auth_method", "client_secret_basic")
        uris = meta.get("redirect_uris")
        self.record("register", params=shapes(meta, self.resource),
                    authenticated="authorization" in {k.lower() for k in headers})
        if method not in ("none", "client_secret_basic", "client_secret_post"):
            raise OAuthFail(400, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
        if not isinstance(uris, list) or not uris or not all(isinstance(u, str) for u in uris):
            raise OAuthFail(400, "invalid_redirect_uri", "redirect_uris required")
        client = {"client_id": "rec-" + secrets.token_hex(8), "client_id_issued_at": int(self.clock()),
                  "redirect_uris": uris, "token_endpoint_auth_method": method,
                  "grant_types": meta.get("grant_types") or ["authorization_code", "refresh_token"],
                  "response_types": meta.get("response_types") or ["code"]}
        for k in ("client_name", "scope"):
            if isinstance(meta.get(k), str):
                client[k] = meta[k]
        if method != "none":
            client["client_secret"] = secrets.token_urlsafe(24)
            client["client_secret_expires_at"] = 0
        with self._lock:
            self.clients[client["client_id"]] = client
        return 201, {"cache-control": "no-store"}, client

    def authorize(self, query):
        q = {k: v[0] for k, v in query.items()}
        client = self.clients.get(q.get("client_id"))
        self.record("authorize", params=shapes(q, self.resource),
                    client="registered" if client else ("unknown" if q.get("client_id") else "absent"),
                    pkce=q.get("code_challenge_method", "plain") if q.get("code_challenge") else "absent",
                    resource="absent" if "resource" not in q else ("equals instance" if q["resource"] == self.resource else "differs"))
        redirect = q.get("redirect_uri")
        if not redirect or not q.get("client_id"):
            raise OAuthFail(400, "invalid_request", "client_id and redirect_uri required")
        if client and redirect not in client["redirect_uris"]:
            raise OAuthFail(400, "invalid_request", "redirect_uri not registered for this client")
        if q.get("response_type") != "code":
            raise OAuthFail(400, "unsupported_response_type", "response_type must be code")
        if q.get("code_challenge") and q.get("code_challenge_method", "plain") != "S256":
            raise OAuthFail(400, "invalid_request", "code_challenge_method must be S256")
        code = secrets.token_urlsafe(24)
        with self._lock:
            self.codes[code] = {"client_id": q["client_id"], "redirect_uri": redirect, "challenge": q.get("code_challenge"),
                                "scope": q.get("scope"), "resource": q.get("resource"), "exp": self.clock() + CODE_TTL}
        out = {"code": code, "iss": self.issuer}
        if "state" in q:
            out["state"] = q["state"]
        sep = "&" if urlsplit(redirect).query else "?"
        return 302, {"location": redirect + sep + urlencode(out)}, None

    def _client_auth(self, headers, form):
        """(method, client_id, secret) from an Authorization: Basic header or the body."""
        auth = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
        if auth.lower().startswith("basic "):
            try:
                cid, _, secret = base64.b64decode(auth[6:].strip()).decode().partition(":")
            except (ValueError, UnicodeDecodeError):
                raise OAuthFail(401, "invalid_client", "bad Basic header")
            return "basic", unquote_plus(cid), unquote_plus(secret)
        if "client_secret" in form:
            return "post", form.get("client_id"), form["client_secret"]
        return "none", form.get("client_id"), None

    def token(self, headers, body):
        try:
            form = {k: v[0] for k, v in parse_qs((body or b"").decode(), keep_blank_values=True).items()}
        except UnicodeDecodeError:
            raise OAuthFail(400, "invalid_request", "body is not form-encoded")
        method, cid, secret = self._client_auth(headers, form)
        client = self.clients.get(cid)
        self.record("token", params=shapes(form, self.resource), client_auth=method,
                    client="registered" if client else ("unknown" if cid else "absent"),
                    resource="present" if "resource" in form else "absent")
        if not cid:
            raise OAuthFail(401, "invalid_client", "no client_id")
        if client and client["token_endpoint_auth_method"] != "none":
            if secret is None or not hmac.compare_digest(secret.encode(), client["client_secret"].encode()):
                raise OAuthFail(401, "invalid_client", "client authentication failed")
        grant = form.get("grant_type")
        if grant == "authorization_code":
            with self._lock:
                c = self.codes.pop(form.get("code", ""), None)
            if not c or c["exp"] < self.clock():
                raise OAuthFail(400, "invalid_grant", "unknown, used or expired code")
            if c["client_id"] != cid or c["redirect_uri"] != form.get("redirect_uri"):
                raise OAuthFail(400, "invalid_grant", "client_id or redirect_uri does not match the authorization request")
            if c["challenge"]:
                verifier = form.get("code_verifier", "")
                calc = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                if not verifier or not hmac.compare_digest(calc.encode(), c["challenge"].encode()):
                    raise OAuthFail(400, "invalid_grant", "PKCE verification failed")
            grant_info = {"client_id": cid, "scope": c["scope"], "resource": c["resource"]}
            refresh = secrets.token_urlsafe(32)
            with self._lock:
                self.refresh[refresh] = grant_info
        elif grant == "refresh_token":
            grant_info = self.refresh.get(form.get("refresh_token", ""))
            if not grant_info or grant_info["client_id"] != cid:
                raise OAuthFail(400, "invalid_grant", "unknown refresh token")
            refresh = None  # no rotation: the client keeps its refresh token
        elif grant == "client_credentials":
            # confidential clients only: a registered client was checked above; an unregistered (static) one must send a secret
            if (client and client["token_endpoint_auth_method"] == "none") or (not client and secret is None):
                raise OAuthFail(401 if not client else 400, "invalid_client" if not client else "unauthorized_client",
                                "client_credentials needs client authentication with a secret")
            grant_info = {"client_id": cid, "scope": form.get("scope"), "resource": form.get("resource"), "machine": True}
            refresh = None
        else:
            raise OAuthFail(400, "unsupported_grant_type", "authorization_code, refresh_token or client_credentials")
        self.record("token", result="issued", grant_type=grant)
        out = {"access_token": self.issue(grant_info), "token_type": "Bearer", "expires_in": self.access_ttl}
        if grant_info["scope"]:
            out["scope"] = grant_info["scope"]
        if refresh:
            out["refresh_token"] = refresh
        return 200, {"cache-control": "no-store", "pragma": "no-cache"}, out

    def issue(self, grant):
        now = int(self.clock())
        claims = {"iss": self.issuer, "sub": "00000000-0000-4000-8000-recorder0001", "username": "recorder-user",
                  "client_id": grant["client_id"], "token_use": "access", "scope": grant["scope"] or "",
                  "auth_time": now, "iat": now, "exp": now + self.access_ttl, "jti": secrets.token_hex(8)}
        if grant.get("machine"):            # no user: Cognito puts the client id in sub and has no username
            claims["sub"] = grant["client_id"]
            del claims["username"], claims["auth_time"]
        if grant.get("resource"):
            claims["aud"] = grant["resource"]
        return self.key.sign_jwt(claims)
