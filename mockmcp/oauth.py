"""OAuth-protected server instances (RFC 9728 resource metadata, RFC 6750 challenges) and RS256 JWT validation, stdlib only.

Verification only: RS256 = RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 8.2.2): s^e mod n, compared in constant time with the
EMSA-PKCS1-v1_5 encoding of the SHA-256 digest. No other algorithm is accepted (alg "none", HS*, ES*, PS* are rejected).

Claim checks follow Amazon Cognito access tokens: iss exact, exp/nbf with LEEWAY seconds, token_use == "access",
client_id in allowed_client_ids (when set), scopes from the space-separated "scope" claim, and aud == resource (string,
or a list containing it) when audience is "require-resource".
"""
import base64
import hashlib
import hmac
import json
import threading
import time
import urllib.request
from urllib.parse import urlsplit

LEEWAY = 60  # seconds of clock skew allowed on exp / nbf
JWKS_MIN_REFETCH = 30  # seconds between JWKS fetches triggered by an unknown kid
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")  # DER DigestInfo prefix (RFC 8017 9.2 note 1)
OAUTH_KEYS = ("issuer", "jwks_uri", "resource", "authorization_servers", "scopes_supported", "required_scopes",
              "audience", "allowed_client_ids", "token_use")


class AuthError(Exception):
    """A request that fails authentication (401 invalid_token) or authorization (403 insufficient_scope)."""

    def __init__(self, status, error, description, scope=None):
        super().__init__(description)
        self.status, self.error, self.description, self.scope = status, error, description, scope


def b64url_decode(part):
    if not isinstance(part, str) or "=" in part:
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_uint(part):
    return int.from_bytes(b64url_decode(part), "big")


def emsa_pkcs1_v15_sha256(message, k):
    """EMSA-PKCS1-v1_5 encoding (RFC 8017 9.2) of SHA-256(message) for a k-byte modulus."""
    t = SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    if k < len(t) + 11:
        raise ValueError("modulus too short")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def rs256_verify(n, e, message, signature):
    """True if signature is a valid RSASSA-PKCS1-v1_5 SHA-256 signature of message under the public key (n, e)."""
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    try:
        expected = emsa_pkcs1_v15_sha256(message, k)
    except ValueError:
        return False
    return hmac.compare_digest(pow(s, e, n).to_bytes(k, "big"), expected)


def split_jwt(token):
    """(header, claims, signing_input, signature) of a compact JWS; ValueError if it isn't one."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("not a compact JWS")
    header, claims = json.loads(b64url_decode(parts[0])), json.loads(b64url_decode(parts[1]))
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("header and claims must be JSON objects")
    return header, claims, f"{parts[0]}.{parts[1]}".encode(), b64url_decode(parts[2])


def rsa_keys(jwks):
    """{kid: (n, e)} for the RSA signing keys of a JWKS document."""
    keys = {}
    for k in (jwks or {}).get("keys", []):
        if k.get("kty") != "RSA" or k.get("alg", "RS256") != "RS256" or k.get("use", "sig") != "sig" or "n" not in k:
            continue
        keys[k.get("kid")] = (b64url_uint(k["n"]), b64url_uint(k.get("e", "AQAB")))
    return keys


def fetch_json(url, timeout=5):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"accept": "application/json"}), timeout=timeout) as r:
        return json.load(r)


class JWKSCache:
    """Keys from a JWKS source, cached. An unknown kid triggers a refetch, at most once per min_refetch seconds."""

    def __init__(self, source, min_refetch=JWKS_MIN_REFETCH, clock=time.monotonic):
        self.source = source if callable(source) else (lambda: fetch_json(source))
        self.min_refetch, self.clock = min_refetch, clock
        self.keys, self.fetched_at, self.fetches = {}, None, 0
        self._lock = threading.Lock()

    def get(self, kid):
        with self._lock:
            if kid in self.keys:
                return self.keys[kid]
            if self.fetched_at is None or self.clock() - self.fetched_at >= self.min_refetch:
                self.fetched_at = self.clock()
                self.fetches += 1
                try:
                    self.keys = rsa_keys(self.source())
                except (OSError, ValueError) as e:
                    raise AuthError(401, "invalid_token", f"JWKS unavailable ({type(e).__name__})")
            return self.keys.get(kid)


def _claim_list(value):
    return [value] if isinstance(value, str) else list(value) if isinstance(value, list) else []


class Protected:
    """The `oauth` block of one server instance: resource metadata, challenges and token validation."""

    def __init__(self, cfg, jwks_source=None, clock=time.time):
        unknown = sorted(set(cfg) - set(OAUTH_KEYS))
        if unknown:
            raise ValueError(f"oauth: unknown keys {unknown}")
        for key in ("issuer", "jwks_uri", "resource"):
            if not isinstance(cfg.get(key), str) or not cfg[key].startswith(("https://", "http://")):
                raise ValueError(f"oauth.{key} must be an http(s) URL")
        self.issuer, self.jwks_uri, self.resource = cfg["issuer"], cfg["jwks_uri"], cfg["resource"]
        self.authorization_servers = list(cfg.get("authorization_servers") or [self.issuer])
        self.scopes_supported = list(cfg.get("scopes_supported") or [])
        self.required_scopes = list(cfg.get("required_scopes") or [])
        self.audience = cfg.get("audience", "ignore")
        if self.audience not in ("ignore", "require-resource"):
            raise ValueError("oauth.audience must be ignore or require-resource")
        self.allowed_client_ids = list(cfg.get("allowed_client_ids") or [])
        # token_use: required value of the token_use claim (Amazon Cognito access tokens: "access", the default);
        # null or "" skips the check (Keycloak and most other IdPs don't send token_use).
        self.token_use = cfg.get("token_use", "access")
        if self.token_use is not None and not isinstance(self.token_use, str):
            raise ValueError("oauth.token_use must be a string or null")
        self.jwks = JWKSCache(jwks_source or self.jwks_uri)
        self.clock = clock
        u = urlsplit(self.resource)
        self.metadata_path = "/.well-known/oauth-protected-resource" + u.path.rstrip("/")
        self.metadata_url = f"{u.scheme}://{u.netloc}{self.metadata_path}"

    def metadata(self):
        """RFC 9728 protected resource metadata."""
        doc = {"resource": self.resource, "authorization_servers": self.authorization_servers,
               "bearer_methods_supported": ["header"], "resource_signing_alg_values_supported": ["RS256"]}
        if self.scopes_supported:
            doc["scopes_supported"] = self.scopes_supported
        return doc

    def challenge(self, err=None):
        """WWW-Authenticate value for a 401 (err None = no token sent) or an AuthError."""
        if err is None:
            return f'Bearer resource_metadata="{self.metadata_url}"'
        if err.error == "insufficient_scope":
            return f'Bearer error="insufficient_scope", scope="{" ".join(err.scope or [])}", resource_metadata="{self.metadata_url}"'
        return f'Bearer error="{err.error}", resource_metadata="{self.metadata_url}"'

    def validate(self, token):
        """Claims of a valid access token; raises AuthError. Token errors are 401 invalid_token, a missing scope 403."""
        def bad(why):
            return AuthError(401, "invalid_token", why)
        try:
            header, claims, signing_input, sig = split_jwt(token)
        except (ValueError, TypeError):
            raise bad("malformed token")
        if header.get("alg") != "RS256":
            raise bad(f"alg {header.get('alg')!r} not accepted (RS256 only)")
        if header.get("crit"):
            raise bad("crit header not supported")
        key = self.jwks.get(header.get("kid"))
        if key is None:
            raise bad("unknown kid")
        if not rs256_verify(key[0], key[1], signing_input, sig):
            raise bad("bad signature")
        now = self.clock()
        if claims.get("iss") != self.issuer:
            raise bad("iss mismatch")
        exp, nbf = claims.get("exp"), claims.get("nbf")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool) or exp + LEEWAY <= now:
            raise bad("expired or no exp")
        if nbf is not None and (not isinstance(nbf, (int, float)) or nbf - LEEWAY > now):
            raise bad("not yet valid (nbf)")
        if self.token_use and claims.get("token_use") != self.token_use:
            raise bad(f"token_use is not {self.token_use}")
        if self.allowed_client_ids and claims.get("client_id") not in self.allowed_client_ids:
            raise bad("client_id not allowed")
        if self.audience == "require-resource" and self.resource not in _claim_list(claims.get("aud")):
            raise bad("aud does not contain the resource")
        granted = claims.get("scope").split() if isinstance(claims.get("scope"), str) else []
        missing = [s for s in self.required_scopes if s not in granted]
        if missing:
            raise AuthError(403, "insufficient_scope", f"missing scope {missing}", scope=self.required_scopes)
        return claims

    def authenticate(self, authorization):
        """(claims, token) for an Authorization header value; raises AuthError (status 401, error None: no token)."""
        scheme, _, token = (authorization or "").strip().partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthError(401, None, "no bearer token")
        return self.validate(token.strip()), token.strip()


class UserJWT:
    """Verifies an identity assertion a gateway adds to requests (for example the AIRS AI Gateway's X-User-JWT:
    RS256, iss portkey-mcp-gateway, keys at <MCP host>/.well-known/jwks.json). Instance setting "user_jwt":
    {"jwks_uri": ..., "issuer": ..., "header": "x-user-jwt"}. check() never raises: it reports what it found."""

    KEYS = ("jwks_uri", "issuer", "header")

    def __init__(self, cfg, jwks_source=None, clock=time.time):
        unknown = sorted(set(cfg) - set(self.KEYS))
        if unknown:
            raise ValueError(f"user_jwt: unknown keys {unknown}")
        if not isinstance(cfg.get("jwks_uri"), str) or not cfg["jwks_uri"].startswith(("https://", "http://")):
            raise ValueError("user_jwt.jwks_uri must be an http(s) URL")
        self.issuer = cfg.get("issuer")
        self.header = (cfg.get("header") or "x-user-jwt").lower()
        self.jwks = JWKSCache(jwks_source or cfg["jwks_uri"])
        self.clock = clock

    def check(self, headers):
        """{present, verified, header, claims, error} for the configured request header (lower-case names)."""
        token = (headers or {}).get(self.header, "").strip()
        if not token:
            return {"present": False, "verified": False, "header_name": self.header}
        out = {"present": True, "verified": False, "header_name": self.header}
        try:
            header, claims, signing_input, sig = split_jwt(token)
        except (ValueError, TypeError):
            return {**out, "error": "malformed JWT"}
        out.update({"header": header, "claims": claims, "signature": f"<{len(sig)} bytes, redacted>"})
        if header.get("alg") != "RS256":
            return {**out, "error": f"alg {header.get('alg')!r} not accepted (RS256 only)"}
        try:
            key = self.jwks.get(header.get("kid"))
        except Exception as e:  # JWKS unreachable
            return {**out, "error": f"JWKS unavailable ({type(e).__name__})"}
        if key is None:
            return {**out, "error": "unknown kid"}
        if not rs256_verify(key[0], key[1], signing_input, sig):
            return {**out, "error": "bad signature"}
        if self.issuer and claims.get("iss") != self.issuer:
            return {**out, "error": "iss mismatch"}
        exp = claims.get("exp")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool) or exp + LEEWAY <= self.clock():
            return {**out, "error": "expired or no exp"}
        return {**out, "verified": True}

