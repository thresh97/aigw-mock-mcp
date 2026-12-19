"""OAuth mode, RS256 verification, recorder mode, parts tools. python3 -I -m unittest discover tests

RSA keys are generated with `openssl` in setUpModule (throwaway, in a temp dir); nothing secret is committed.
"""
import base64
import hashlib
import http.client
import io
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from urllib.parse import parse_qs, urlencode, urlsplit

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from mockmcp import oauth, server, tools  # noqa: E402
from mockmcp.oauth import AuthError, Protected, b64url_encode  # noqa: E402
from mockmcp.recorder import Recorder  # noqa: E402
from mockmcp.rsa import PrivateKey  # noqa: E402

KEYS = {}
TMP = None
ISS = "https://cognito-idp.us-west-2.amazonaws.com/us-west-2_TEST"
RES = "https://se-mock.example.test/p1/mcp"
NOW = 1_800_000_000


def setUpModule():
    global TMP
    if not shutil.which("openssl"):
        raise unittest.SkipTest("openssl not found")
    TMP = tempfile.mkdtemp()
    for name, cmd in (("a", ["genrsa", "-out", "{}", "2048"]), ("b", ["genrsa", "-out", "{}", "2048"]),
                      ("p8", ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "{}"])):
        path = os.path.join(TMP, f"{name}.pem")
        subprocess.run(["openssl"] + [c.format(path) for c in cmd], check=True, capture_output=True)
        with open(path) as f:
            KEYS[name] = PrivateKey.from_pem(f.read())
        KEYS[name + "_path"] = path


def tearDownModule():
    if TMP:
        shutil.rmtree(TMP, ignore_errors=True)


def jwks(*keys, kid=None):
    out = []
    for k in keys:
        j = k.jwk()
        if kid:
            j["kid"] = kid
        out.append(j)
    return {"keys": out}


def claims(**over):
    c = {"iss": ISS, "sub": "user-a-sub", "username": "se-user-a", "client_id": "client-1", "token_use": "access",
         "scope": "openid parts.read", "iat": NOW - 10, "exp": NOW + 3600}
    c.update(over)
    return {k: v for k, v in c.items() if v is not None}


def sign(key, body, header=None, kid=None):
    head = header or {"alg": "RS256", "kid": kid or key.kid}
    h = b64url_encode(json.dumps(head).encode())
    b = b64url_encode(json.dumps(body).encode())
    return f"{h}.{b}.{b64url_encode(key.sign(f'{h}.{b}'.encode()))}"


def protected(source=None, **cfg):
    base = {"issuer": ISS, "jwks_uri": ISS + "/.well-known/jwks.json", "resource": RES}
    base.update(cfg)
    return Protected(base, jwks_source=source or (lambda: jwks(KEYS["a"])), clock=lambda: NOW)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RS256(unittest.TestCase):
    def test_matches_openssl(self):
        msg = os.path.join(TMP, "msg")
        with open(msg, "wb") as f:
            f.write(b"header.payload")
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", KEYS["a_path"], msg], check=True,
                             capture_output=True).stdout
        k = KEYS["a"]
        self.assertTrue(oauth.rs256_verify(k.n, k.e, b"header.payload", sig))
        self.assertEqual(k.sign(b"header.payload"), sig)
        self.assertFalse(oauth.rs256_verify(k.n, k.e, b"header.payloaX", sig))

    def test_pkcs8_key_and_generated_key(self):
        for k in (KEYS["p8"], PrivateKey.generate(1024)):
            self.assertTrue(oauth.rs256_verify(k.n, k.e, b"m", k.sign(b"m")))

    def test_token_cases(self):
        p = protected()
        good = sign(KEYS["a"], claims())
        self.assertEqual(p.validate(good)["username"], "se-user-a")
        h, b, s = good.split(".")
        raw = base64.urlsafe_b64decode(s + "==")
        tampered = b64url_encode(json.dumps(claims(username="se-user-b")).encode())
        cases = {
            "wrong key": sign(KEYS["b"], claims(), kid=KEYS["a"].kid),
            "tampered payload": f"{h}.{tampered}.{s}",
            "alg none": b64url_encode(b'{"alg":"none"}') + f".{b}.",
            "alg none with kid": b64url_encode(json.dumps({"alg": "none", "kid": KEYS["a"].kid}).encode()) + f".{b}.{s}",
            "HS256": b64url_encode(json.dumps({"alg": "HS256", "kid": KEYS["a"].kid}).encode()) + f".{b}.{s}",
            "RS512": b64url_encode(json.dumps({"alg": "RS512", "kid": KEYS["a"].kid}).encode()) + f".{b}.{s}",
            "PS256": b64url_encode(json.dumps({"alg": "PS256", "kid": KEYS["a"].kid}).encode()) + f".{b}.{s}",
            "short signature": f"{h}.{b}.{b64url_encode(raw[:-1])}",
            "long signature": f"{h}.{b}." + b64url_encode(bytes(1) + raw),
            "signature >= n": f"{h}.{b}." + b64url_encode(bytes([255]) * len(raw)),
            "unknown kid": sign(KEYS["a"], claims(), kid="nope"),
            "two parts": f"{h}.{b}",
            "not base64": "!!.??.**",
            "padding": f"{h}=.{b}.{s}",
        }
        for name, token in cases.items():
            with self.subTest(name), self.assertRaises(AuthError) as e:
                p.validate(token)
            self.assertEqual((e.exception.status, e.exception.error), (401, "invalid_token"))


class Claims(unittest.TestCase):
    def check(self, p, c, want):
        token = sign(KEYS["a"], c)
        if want == 200:
            self.assertIsInstance(p.validate(token), dict)
        else:
            with self.assertRaises(AuthError) as e:
                p.validate(token)
            self.assertEqual(e.exception.status, want, e.exception.description)
            return e.exception

    def test_table(self):
        L = oauth.LEEWAY
        plain = protected()
        strict = protected(audience="require-resource", allowed_client_ids=["client-1", "client-2"],
                           required_scopes=["parts.read"])
        rows = [
            (plain, claims(), 200),
            (plain, claims(iss=ISS + "/"), 401),
            (plain, claims(iss="https://issuer-cognito-idp.us-west-2.amazonaws.com/us-west-2_TEST"), 401),
            (plain, claims(iss=None), 401),
            (plain, claims(exp=NOW - L + 5), 200),
            (plain, claims(exp=NOW - L - 1), 401),
            (plain, claims(exp=None), 401),
            (plain, claims(exp="soon"), 401),
            (plain, claims(nbf=NOW + L - 5), 200),
            (plain, claims(nbf=NOW + L + 5), 401),
            (plain, claims(token_use="id"), 401),
            (plain, claims(token_use=None), 401),
            (plain, claims(client_id="anything"), 200),
            (plain, claims(scope=None), 200),
            (plain, claims(aud="https://elsewhere"), 200),
            (strict, claims(aud=RES), 200),
            (strict, claims(aud=["x", RES]), 200),
            (strict, claims(aud=None), 401),
            (strict, claims(aud=RES + "/"), 401),
            (strict, claims(aud=["x"]), 401),
            (strict, claims(aud=RES, client_id="client-3"), 401),
            (strict, claims(aud=RES, client_id=None), 401),
            (strict, claims(aud=RES, client_id="client-2"), 200),
            (strict, claims(aud=RES, scope="openid"), 403),
            (strict, claims(aud=RES, scope=None), 403),
            (strict, claims(aud=RES, scope="parts.readx"), 403),
        ]
        for i, (p, c, want) in enumerate(rows):
            with self.subTest(i=i, claims=c):
                self.check(p, c, want)
        err = self.check(strict, claims(aud=RES, scope="openid"), 403)
        self.assertEqual((err.error, err.scope), ("insufficient_scope", ["parts.read"]))

    def test_config_errors(self):
        for cfg in ({"audience": "maybe"}, {"bogus": 1}, {"issuer": "not-a-url"}):
            with self.subTest(cfg=cfg), self.assertRaises(ValueError):
                protected(**cfg)


class Metadata(unittest.TestCase):
    def test_prm_and_challenges(self):
        p = protected(scopes_supported=["parts.read"])
        self.assertEqual(p.metadata(), {"resource": RES, "authorization_servers": [ISS], "scopes_supported": ["parts.read"],
                                        "bearer_methods_supported": ["header"],
                                        "resource_signing_alg_values_supported": ["RS256"]})
        url = "https://se-mock.example.test/.well-known/oauth-protected-resource/p1/mcp"
        self.assertEqual(p.metadata_url, url)
        self.assertEqual(p.challenge(), f'Bearer resource_metadata="{url}"')
        self.assertEqual(p.challenge(AuthError(401, "invalid_token", "x")),
                         f'Bearer error="invalid_token", resource_metadata="{url}"')
        self.assertEqual(p.challenge(AuthError(403, "insufficient_scope", "x", ["a", "b"])),
                         f'Bearer error="insufficient_scope", scope="a b", resource_metadata="{url}"')
        self.assertNotIn("scopes_supported", protected().metadata())
        self.assertEqual(protected(authorization_servers=["https://as"]).metadata()["authorization_servers"], ["https://as"])


class JWKS(unittest.TestCase):
    def test_refetch_on_unknown_kid_is_rate_limited(self):
        now, docs, calls = [0.0], [jwks(KEYS["a"])], []

        def source():
            calls.append(now[0])
            return docs[0]
        cache = oauth.JWKSCache(source, min_refetch=30, clock=lambda: now[0])
        self.assertIsNotNone(cache.get(KEYS["a"].kid))
        self.assertIsNotNone(cache.get(KEYS["a"].kid))
        self.assertEqual(len(calls), 1)
        docs[0] = jwks(KEYS["a"], KEYS["b"])  # key rotation at the IdP
        now[0] = 10
        self.assertIsNone(cache.get(KEYS["b"].kid))  # too soon: no fetch
        self.assertIsNone(cache.get("junk"))
        self.assertEqual(len(calls), 1)
        now[0] = 31
        self.assertIsNotNone(cache.get(KEYS["b"].kid))
        self.assertEqual(calls, [0.0, 31])
        for _ in range(5):
            cache.get("junk")
        self.assertEqual(len(calls), 2)

    def test_jwks_filtering_and_errors(self):
        a = KEYS["a"].jwk()
        doc = {"keys": [{**a, "kid": "enc", "use": "enc"}, {**a, "kid": "es", "alg": "ES256"}, {"kty": "EC", "kid": "ec"}, a]}
        self.assertEqual(sorted(oauth.rsa_keys(doc)), [KEYS["a"].kid])

        def down():
            raise OSError("down")
        with self.assertRaises(AuthError) as e:
            protected(source=down).validate(sign(KEYS["a"], claims()))
        self.assertEqual(e.exception.status, 401)


class HTTPBase(unittest.TestCase):
    """A running server on a free port; self.port, self.base."""
    SPEC = None

    def setUp(self):
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.out = io.StringIO()
        with redirect_stdout(self.out):
            self.servers = server.load_servers(json.dumps(self.spec()), tools.load())
            self.srv = server.serve(self.port, self.servers, "127.0.0.1")
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def request(self, method, path, body=None, headers=None):
        """(status, headers lower-cased, parsed body or raw bytes). Never follows redirects."""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        if isinstance(body, dict) and (headers or {}).get("content-type") == "application/x-www-form-urlencoded":
            body = urlencode(body)
        elif isinstance(body, (dict, list)):
            body = json.dumps(body)
            headers = {"content-type": "application/json", **(headers or {})}
        with redirect_stdout(self.out):
            c.request(method, path, body=body, headers=headers or {})
            r = c.getresponse()
            data = r.read()
        c.close()
        try:
            data = json.loads(data)
        except ValueError:
            pass
        return r.status, {k.lower(): v for k, v in r.getheaders()}, data


class OAuthHTTP(HTTPBase):
    def spec(self):
        self.jwks_hits = 0
        return [{"name": "p1", "path": "/p1/mcp", "tools": ["whoami", "search_parts"], "echo": ["jwt"],
                 "oauth": {"issuer": ISS, "jwks_uri": "http://127.0.0.1:1/never-fetched", "resource": f"http://127.0.0.1:{self.port}/p1/mcp",
                           "scopes_supported": ["parts.read"], "required_scopes": ["parts.read"]}},
                {"name": "open", "path": "/open/mcp", "tools": ["echo"]}]

    def setUp(self):
        super().setUp()
        p1 = self.servers[0]["oauth"]
        p1.jwks = oauth.JWKSCache(lambda: jwks(KEYS["a"]))
        p1.clock = time.time

    def call(self, token=None, tool="whoami", args=None):
        h = {"authorization": f"Bearer {token}"} if token else {}
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args or {}}}
        return self.request("POST", "/p1/mcp", msg, h)

    def test_challenges_on_the_wire(self):
        url = f"http://127.0.0.1:{self.port}/.well-known/oauth-protected-resource/p1/mcp"
        code, h, body = self.call()
        self.assertEqual((code, h["www-authenticate"]), (401, f'Bearer resource_metadata="{url}"'))
        code, h, body = self.request("POST", "/p1/mcp", {}, {"authorization": "Basic dTpw"})
        self.assertEqual((code, h["www-authenticate"]), (401, f'Bearer resource_metadata="{url}"'))
        code, h, body = self.call("not.a.jwt")
        self.assertEqual((code, h["www-authenticate"]), (401, f'Bearer error="invalid_token", resource_metadata="{url}"'))
        self.assertEqual(body["error"], "invalid_token")
        now = int(time.time())
        code, h, body = self.call(sign(KEYS["a"], claims(scope="openid", iat=now, exp=now + 60)))
        self.assertEqual((code, h["www-authenticate"]),
                         (403, f'Bearer error="insufficient_scope", scope="parts.read", resource_metadata="{url}"'))
        code, h, prm = self.request("GET", "/.well-known/oauth-protected-resource/p1/mcp")
        self.assertEqual((code, prm["resource"], prm["authorization_servers"]), (200, f"http://127.0.0.1:{self.port}/p1/mcp", [ISS]))
        self.assertEqual(self.request("POST", "/.well-known/oauth-protected-resource/p1/mcp", {})[0], 405)
        self.assertEqual(self.request("GET", "/.well-known/oauth-protected-resource/open/mcp")[0], 404)
        self.assertEqual(self.request("POST", "/open/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})[0], 200)

    def test_whoami_shows_validated_claims_without_signature(self):
        now = int(time.time())
        token = sign(KEYS["a"], claims(iat=now, exp=now + 60))
        code, _, body = self.call(token)
        self.assertEqual(code, 200)
        who = json.loads(body["result"]["content"][0]["text"])
        self.assertEqual((who["verified"], who["claims"]["username"], who["claims"]["client_id"]), (True, "se-user-a", "client-1"))
        self.assertRegex(who["signature"], r"^<256 bytes, redacted>$")
        echoed = json.loads(body["result"]["content"][1]["text"])["jwt"]
        self.assertEqual([j["verified"] for j in echoed], [True])
        self.assertNotIn(token.split(".")[2], json.dumps(body))
        log = [json.loads(line) for line in self.out.getvalue().splitlines() if '"mock": "request"' in line]
        self.assertEqual(log[-1]["identity"], {"sub": "user-a-sub", "username": "se-user-a", "client_id": "client-1"})
        self.assertNotIn(token, self.out.getvalue())


class Tools(unittest.TestCase):
    def setUp(self):
        self.s = server.load_servers("", tools.load())[0]

    def call(self, name, args, headers=None, identity=None):
        return server.handle(self.s, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                      "params": {"name": name, "arguments": args}}, headers=headers, identity=identity)["result"]

    def test_search_parts(self):
        r = json.loads(self.call("search_parts", {"query": "ldo"})["content"][0]["text"])
        self.assertEqual([p["part_number"] for p in r["results"]], ["MOCK-LDO-3V3-100", "MOCK-LDO-1V8-300"])
        self.assertIn("not a real", r["notice"])
        r = json.loads(self.call("search_parts", {"query": "regulator 3.3"})["content"][0]["text"])
        self.assertEqual(r["count"], 1)
        self.assertEqual(json.loads(self.call("search_parts", {"query": "zzz"})["content"][0]["text"])["count"], 0)
        for bad in ({}, {"query": ""}, {"query": 5}):
            self.assertTrue(self.call("search_parts", bad)["isError"])

    def test_get_part(self):
        r = json.loads(self.call("get_part", {"part_number": "mock-mcu-m0-64k"})["content"][0]["text"])
        self.assertEqual((r["part_number"], r["parameters"]["flash"]), ("MOCK-MCU-M0-64K", "64 KB"))
        for bad in ({}, {"part_number": "NOPE-1"}, {"part_number": " "}):
            self.assertTrue(self.call("get_part", bad)["isError"])
        self.assertTrue(all(t.TOOL["annotations"]["readOnlyHint"] for t in (tools.load()["get_part"], tools.load()["search_parts"])))

    def test_whoami_without_oauth(self):
        token = sign(KEYS["a"], claims())
        who = json.loads(self.call("whoami", {}, headers={"Authorization": f"Bearer {token}"})["content"][0]["text"])
        self.assertEqual((who["verified"], who["claims"]["sub"]), (False, "user-a-sub"))
        self.assertNotIn(token.split(".")[2], json.dumps(who))
        self.assertEqual(json.loads(self.call("whoami", {})["content"][0]["text"]), {"server": "mock", "verified": False,
                                                                                     "claims": None})



GW_ISS = "portkey-mcp-gateway"


def user_jwt(source=None):
    return oauth.UserJWT({"jwks_uri": "https://gw.example.test/.well-known/jwks.json", "issuer": GW_ISS},
                         jwks_source=source or (lambda: jwks(KEYS["a"])), clock=lambda: NOW)


def assertion(**over):
    c = {"iss": GW_ISS, "email": "user@example.test", "username": "portkey-user-1", "client_id": "pk_agent",
         "workspace_id": "ws-1", "scope": "mcp:*", "iat": NOW - 5, "exp": NOW + 300}
    c.update(over)
    return {k: v for k, v in c.items() if v is not None}


class OBO(unittest.TestCase):
    def test_token_use_optional(self):
        token = sign(KEYS["a"], claims(token_use=None))
        with self.assertRaises(AuthError):
            protected().validate(token)                      # default: Cognito's token_use == access
        self.assertEqual(protected(token_use=None).validate(token)["sub"], "user-a-sub")
        with self.assertRaises(ValueError):
            protected(token_use=5)

    def test_user_jwt_check(self):
        uj = user_jwt()
        good = sign(KEYS["a"], assertion())
        r = uj.check({"x-user-jwt": good})
        self.assertEqual((r["present"], r["verified"], r["claims"]["client_id"]), (True, True, "pk_agent"))
        self.assertNotIn(good.split(".")[2], json.dumps(r))
        self.assertEqual(uj.check({})["present"], False)
        for token, why in ((sign(KEYS["b"], assertion(), kid=KEYS["a"].kid), "bad signature"),
                           (sign(KEYS["a"], assertion(iss="someone-else")), "iss mismatch"),
                           (sign(KEYS["a"], assertion(exp=NOW - 3600)), "expired or no exp"),
                           (sign(KEYS["a"], assertion(), kid="nope"), "unknown kid"),
                           ("not-a-jwt", "malformed JWT")):
            with self.subTest(why=why):
                r = uj.check({"x-user-jwt": token})
                self.assertEqual((r["verified"], r["error"]), (False, why))
        with self.assertRaises(ValueError):
            oauth.UserJWT({"jwks_uri": "nope"})
        with self.assertRaises(ValueError):
            oauth.UserJWT({"jwks_uri": "https://x/jwks", "extra": 1})

    def test_whoami_obo_summary(self):
        s = server.load_servers('[{"name": "obo", "path": "/obo/mcp", "tools": ["whoami"]}]', tools.load())[0]
        s["user_jwt"] = user_jwt()
        identity = {"verified": True, "header": {"alg": "RS256"}, "signature": "<256 bytes, redacted>", "token": "t",
                    "claims": {"iss": "https://idp.example.test/realms/r", "sub": "kc-user-1", "preferred_username": "user-a",
                               "email": "user@example.test", "azp": "gateway-upstream", "aud": RES, "scope": "upstream.read",
                               "act": {"client_id": "ai-gateway"}}}
        r = server.handle(s, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}},
                          headers={"x-user-jwt": sign(KEYS["a"], assertion())}, identity=identity)["result"]
        who = json.loads(r["content"][0]["text"])
        obo = who["obo"]
        self.assertEqual((obo["user"]["from"], obo["user"]["verified"], obo["user"]["preferred_username"]),
                         ("access token", True, "user-a"))
        self.assertEqual((obo["acting_party"]["azp"], obo["acting_party"]["act"]), ("gateway-upstream", {"client_id": "ai-gateway"}))
        self.assertEqual((obo["agent"]["client_id"], obo["agent"]["verified"]), ("pk_agent", True))
        self.assertTrue(who["user_jwt"]["verified"])
        self.assertNotIn('"token"', r["content"][0]["text"])
        # no access token, unverified assertion only: the user comes from the assertion, marked unverified
        s["user_jwt"] = None
        r = server.handle(s, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}},
                          headers={"x-user-jwt": sign(KEYS["a"], assertion())})["result"]
        obo = json.loads(r["content"][0]["text"])["obo"]
        self.assertEqual((obo["user"]["from"], obo["user"]["verified"], obo["agent"]["verified"]), ("user_jwt", False, False))

class Config(unittest.TestCase):
    def test_oauth_and_recorder_config(self):
        t = tools.load()
        ok = server.load_servers(json.dumps([{"name": "p", "path": "/p", "oauth": {"issuer": ISS, "jwks_uri": ISS + "/j", "resource": RES}}]), t)
        self.assertIsNone(ok[0]["recorder"])
        os.environ["T_X"] = "x"
        try:
            bad = [{"oauth": {"issuer": ISS}},
                   {"oauth": {"issuer": ISS, "jwks_uri": ISS, "resource": RES}, "token_env": "T_X"},
                   {"recorder": True},
                   {"recorder": True, "oauth": {"resource": RES, "issuer": ISS}},
                   {"recorder": {"nope": 1}, "oauth": {"resource": RES}},
                   {"recorder": "yes", "oauth": {"resource": RES}}]
            for extra in bad:
                with self.subTest(extra=extra), self.assertRaises(ValueError):
                    server.load_servers(json.dumps([{"name": "p", "path": "/p", **extra}]), t)
        finally:
            del os.environ["T_X"]
        rec = server.load_servers(json.dumps([{"name": "r", "path": "/r/mcp", "recorder": {"key_file": KEYS["a_path"]},
                                               "oauth": {"resource": RES}}]), t)[0]
        self.assertEqual(rec["recorder"].key.kid, KEYS["a"].kid)
        self.assertEqual((rec["oauth"].issuer, rec["oauth"].authorization_servers), (RES + "/oauth", [RES + "/oauth"]))


def pkce():
    verifier = secrets.token_urlsafe(48)
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


class RecorderHTTP(HTTPBase):
    REDIRECT = "http://localhost:19413/oauth/callback"

    def spec(self):
        self.resource = f"http://127.0.0.1:{self.port}/rec/mcp"
        return [{"name": "rec", "path": "/rec/mcp", "tools": ["whoami"], "recorder": {"key_file": KEYS["b_path"]},
                 "oauth": {"resource": self.resource, "scopes_supported": ["parts.read"], "audience": "require-resource"}}]

    def register(self, method="none"):
        code, _, client = self.request("POST", "/rec/mcp/oauth/register",
                                       {"redirect_uris": [self.REDIRECT], "token_endpoint_auth_method": method,
                                        "grant_types": ["authorization_code", "refresh_token"], "client_name": "t"})
        self.assertEqual(code, 201)
        return client

    def authorize(self, client_id, challenge, state="st-" + secrets.token_hex(8), method="S256", resource=True):
        q = {"response_type": "code", "client_id": client_id, "redirect_uri": self.REDIRECT, "state": state,
             "code_challenge": challenge, "code_challenge_method": method, "scope": "parts.read"}
        if resource:
            q["resource"] = self.resource
        code, h, _ = self.request("GET", "/rec/mcp/oauth/authorize?" + urlencode(q))
        if code != 302:
            return code, None
        loc = urlsplit(h["location"])
        self.assertEqual(f"{loc.scheme}://{loc.netloc}{loc.path}", self.REDIRECT)
        got = {k: v[0] for k, v in parse_qs(loc.query).items()}
        self.assertEqual((got["state"], got["iss"]), (state, self.resource + "/oauth"))
        return code, got["code"]

    def token(self, form, headers=None):
        return self.request("POST", "/rec/mcp/oauth/token", form,
                            {"content-type": "application/x-www-form-urlencoded", **(headers or {})})

    def events(self):
        return self.request("GET", "/rec/mcp/_recorder/events")[2]

    def test_discovery_documents(self):
        iss = self.resource + "/oauth"
        for path in ("/.well-known/oauth-authorization-server/rec/mcp/oauth", "/.well-known/openid-configuration/rec/mcp/oauth",
                     "/rec/mcp/oauth/.well-known/openid-configuration"):
            code, _, doc = self.request("GET", path)
            self.assertEqual((code, doc["issuer"], doc["code_challenge_methods_supported"]), (200, iss, ["S256"]))
            self.assertEqual(doc["token_endpoint"], iss + "/token")
        prm = self.request("GET", "/.well-known/oauth-protected-resource/rec/mcp")[2]
        self.assertEqual((prm["resource"], prm["authorization_servers"]), (self.resource, [iss]))
        keys = self.request("GET", "/rec/mcp/oauth/jwks.json")[2]
        self.assertEqual(keys["keys"][0]["kid"], KEYS["b"].kid)
        self.assertEqual([e["endpoint"] for e in self.events()], ["as-metadata", "oidc-discovery", "oidc-discovery", "prm", "jwks"])

    def test_pkce_s256_is_checked(self):
        client = self.register()
        verifier, challenge = pkce()
        _, code = self.authorize(client["client_id"], challenge)
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.REDIRECT, "client_id": client["client_id"]}
        self.assertEqual(self.token({**form, "code_verifier": "x" * 43})[2]["error"], "invalid_grant")
        _, code = self.authorize(client["client_id"], challenge)
        self.assertEqual(self.token({**form, "code": code})[2]["error"], "invalid_grant")  # no verifier
        _, code = self.authorize(client["client_id"], challenge)
        status, _, tok = self.token({**form, "code": code, "code_verifier": verifier})
        self.assertEqual(status, 200)
        self.assertEqual(self.token({**form, "code": code, "code_verifier": verifier})[2]["error"], "invalid_grant")  # reuse
        self.assertEqual(self.authorize(client["client_id"], challenge, method="plain")[0], 400)
        self.assertEqual(self.request("GET", "/rec/mcp/oauth/authorize?" + urlencode(
            {"response_type": "code", "client_id": client["client_id"], "redirect_uri": "http://evil.test/cb"}))[0], 400)

    def test_tokens_validate_and_refresh_works(self):
        client = self.register()
        verifier, challenge = pkce()
        _, code = self.authorize(client["client_id"], challenge)
        _, _, tok = self.token({"grant_type": "authorization_code", "code": code, "redirect_uri": self.REDIRECT,
                                "client_id": client["client_id"], "code_verifier": verifier})
        rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}}
        status, _, body = self.request("POST", "/rec/mcp", rpc, {"authorization": f"Bearer {tok['access_token']}"})
        self.assertEqual(status, 200)
        who = json.loads(body["result"]["content"][0]["text"])
        self.assertEqual((who["verified"], who["claims"]["username"], who["claims"]["aud"], who["claims"]["client_id"]),
                         (True, "recorder-user", self.resource, client["client_id"]))
        status, _, new = self.token({"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                                     "client_id": client["client_id"]})
        self.assertEqual(status, 200)
        self.assertNotEqual(new["access_token"], tok["access_token"])
        self.assertEqual(self.request("POST", "/rec/mcp", rpc, {"authorization": f"Bearer {new['access_token']}"})[0], 200)
        self.assertEqual(self.token({"grant_type": "refresh_token", "refresh_token": "nope", "client_id": client["client_id"]})[0], 400)
        # no resource on authorize: no aud, so this require-resource instance refuses the token
        _, code = self.authorize(client["client_id"], challenge, resource=False)
        _, _, tok = self.token({"grant_type": "authorization_code", "code": code, "redirect_uri": self.REDIRECT,
                                "client_id": client["client_id"], "code_verifier": verifier})
        status, h, _ = self.request("POST", "/rec/mcp", rpc, {"authorization": f"Bearer {tok['access_token']}"})
        self.assertEqual((status, h["www-authenticate"].split(",")[0]), (401, 'Bearer error="invalid_token"'))

    def test_confidential_client_auth_methods_are_recorded(self):
        for method in ("client_secret_basic", "client_secret_post"):
            client = self.register(method)
            verifier, challenge = pkce()
            _, code = self.authorize(client["client_id"], challenge)
            form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.REDIRECT, "code_verifier": verifier}
            basic = base64.b64encode(f"{client['client_id']}:{client['client_secret']}".encode()).decode()
            wrong = base64.b64encode(f"{client['client_id']}:wrong".encode()).decode()
            self.assertEqual(self.token(form, {"authorization": f"Basic {wrong}"})[0], 401)
            if method == "client_secret_basic":
                status = self.token(form, {"authorization": f"Basic {basic}"})[0]
            else:
                status = self.token({**form, "client_id": client["client_id"], "client_secret": client["client_secret"]})[0]
            self.assertEqual(status, 200)
        auths = [e["client_auth"] for e in self.events() if e["endpoint"] == "token" and "client_auth" in e]
        self.assertEqual(auths, ["basic", "basic", "basic", "post"])

    def test_client_credentials_grant(self):
        rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}}
        conf = self.register("client_secret_basic")
        basic = base64.b64encode(f"{conf['client_id']}:{conf['client_secret']}".encode()).decode()
        form = {"grant_type": "client_credentials", "scope": "parts.read", "resource": self.resource}
        status, _, tok = self.token(form, {"authorization": f"Basic {basic}"})
        self.assertEqual(status, 200)
        self.assertNotIn("refresh_token", tok)
        self.assertEqual((tok["token_type"], tok["scope"]), ("Bearer", "parts.read"))
        status, _, body = self.request("POST", "/rec/mcp", rpc, {"authorization": f"Bearer {tok['access_token']}"})
        self.assertEqual(status, 200)
        claims = json.loads(body["result"]["content"][0]["text"])["claims"]
        self.assertEqual((claims["sub"], claims["client_id"], claims["aud"], claims["scope"]),
                         (conf["client_id"], conf["client_id"], self.resource, "parts.read"))
        self.assertNotIn("username", claims)
        # an unregistered (static) client with a secret in the body: accepted, like the other grants
        self.assertEqual(self.token({**form, "client_id": "static-m2m", "client_secret": "s3cret-value"})[0], 200)
        # refused: wrong secret, a public client, no secret at all
        wrong = base64.b64encode(f"{conf['client_id']}:wrong".encode()).decode()
        self.assertEqual(self.token(form, {"authorization": f"Basic {wrong}"})[0], 401)
        public = self.register()
        self.assertEqual(self.token({**form, "client_id": public["client_id"]})[2]["error"], "unauthorized_client")
        self.assertEqual(self.token({**form, "client_id": "static-m2m"})[2]["error"], "invalid_client")
        issued = [e for e in self.events() if e["endpoint"] == "token" and e.get("result") == "issued"]
        self.assertEqual([e["grant_type"] for e in issued], ["client_credentials", "client_credentials"])
        req = [e for e in self.events() if e["endpoint"] == "token" and "params" in e][0]
        self.assertEqual((req["params"]["grant_type"], req["params"]["scope"], req["client_auth"], req["resource"]),
                         ("client_credentials", ["parts.read"], "basic", "present"))
        self.assertNotIn("s3cret-value", json.dumps(self.events()))
        meta = self.request("GET", "/.well-known/oauth-authorization-server/rec/mcp/oauth")[2]
        self.assertIn("client_credentials", meta["grant_types_supported"])

    def test_recorded_events_contain_no_secret_values(self):
        client = self.register("client_secret_post")
        verifier, challenge = pkce()
        state = "STATE-" + secrets.token_hex(12)
        _, code = self.authorize(client["client_id"], challenge, state=state)
        _, _, tok = self.token({"grant_type": "authorization_code", "code": code, "redirect_uri": self.REDIRECT,
                                "client_id": client["client_id"], "client_secret": client["client_secret"],
                                "code_verifier": verifier, "resource": self.resource})
        _, _, new = self.token({"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                                "client_id": client["client_id"], "client_secret": client["client_secret"]})
        rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}}
        self.assertEqual(self.request("POST", "/rec/mcp", rpc, {"authorization": f"Bearer {new['access_token']}"})[0], 200)
        self.request("POST", "/rec/mcp", rpc, {"authorization": "Bearer garbage-token-value"})
        events = self.events()
        dump, logs = json.dumps(events), self.out.getvalue()
        secrets_sent = {"code": code, "verifier": verifier, "challenge": challenge, "state": state,
                        "access": tok["access_token"], "access2": new["access_token"], "refresh": tok["refresh_token"],
                        "client_secret": client["client_secret"], "garbage": "garbage-token-value"}
        for name, value in secrets_sent.items():
            with self.subTest(name):
                self.assertNotIn(value, dump)
                self.assertNotIn(value, logs)
        self.assertNotIn(client["client_id"], dump)  # recorder events say registered/unknown; the request log names it
        for jwt_part in tok["access_token"].split(".") + new["access_token"].split("."):
            self.assertNotIn(jwt_part, dump + logs)
        auth = next(e for e in events if e["endpoint"] == "authorize")
        self.assertEqual(auth["params"]["code_challenge_method"], "S256")
        self.assertEqual(auth["params"]["scope"], ["parts.read"])
        self.assertEqual(auth["params"]["redirect_uri"], "http://localhost:19413/oauth/callback")
        self.assertEqual(auth["params"]["resource"], f"{self.resource} (equals instance)")
        self.assertEqual((auth["pkce"], auth["resource"], auth["client"]), ("S256", "equals instance", "registered"))
        self.assertRegex(auth["params"]["state"], r"^<present, \d+ chars>$")
        reg = next(e for e in events if e["endpoint"] == "register")
        self.assertEqual((reg["params"]["token_endpoint_auth_method"], reg["params"]["grant_types"]),
                         ("client_secret_post", ["authorization_code", "refresh_token"]))
        tokens = [e for e in events if e["endpoint"] == "token" and "client_auth" in e]
        self.assertEqual([(e["params"]["grant_type"], e["client_auth"], e["resource"]) for e in tokens],
                         [("authorization_code", "post", "present"), ("refresh_token", "post", "absent")])
        self.assertEqual([e["token"] for e in events if e["endpoint"] == "mcp"], ["valid", "rejected"])


if __name__ == "__main__":
    unittest.main()
