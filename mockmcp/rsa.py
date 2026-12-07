"""Minimal RSA private-key operations for the recorder's test tokens (lab only), stdlib only.

A key is generated at start-up (pure Python Miller-Rabin, 2048 bits, typically a few seconds) or loaded from a PEM file
made by `openssl genrsa` (PKCS#1 "RSA PRIVATE KEY") or `openssl genpkey -algorithm RSA` (PKCS#8 "PRIVATE KEY").
Signing is RS256 (RSASSA-PKCS1-v1_5, SHA-256) with CRT. Not hardened against side channels: never use for real secrets.
"""
import base64
import hashlib
import json
import re
import secrets

from .oauth import b64url_encode, emsa_pkcs1_v15_sha256

SMALL_PRIMES = [p for p in range(3, 2000) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def _probable_prime(n, rounds=40):
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits, e):
    while True:
        c = secrets.randbits(bits) | (3 << (bits - 2)) | 1  # top two bits set: p*q has exactly 2*bits bits
        if c % e != 1 and _probable_prime(c):
            return c


class PrivateKey:
    def __init__(self, n, e, d, p, q):
        self.n, self.e, self.d, self.p, self.q = n, e, d, p, q
        self.dp, self.dq, self.qinv = d % (p - 1), d % (q - 1), pow(q, -1, p)
        self.k = (n.bit_length() + 7) // 8
        self.kid = hashlib.sha256(n.to_bytes(self.k, "big")).hexdigest()[:16]

    @classmethod
    def generate(cls, bits=2048, e=65537):
        while True:
            p, q = _prime(bits // 2, e), _prime(bits // 2, e)
            if p != q:
                break
        d = pow(e, -1, (p - 1) * (q - 1))
        return cls(p * q, e, d, max(p, q), min(p, q))

    @classmethod
    def from_pem(cls, text):
        m = re.search(r"-----BEGIN (RSA )?PRIVATE KEY-----(.*?)-----END (RSA )?PRIVATE KEY-----", text, re.S)
        if not m:
            raise ValueError("no PEM RSA private key found")
        der = base64.b64decode("".join(m.group(2).split()))
        if not m.group(1):  # PKCS#8: SEQUENCE {version, AlgorithmIdentifier, OCTET STRING(RSAPrivateKey)}
            outer = _der_next(der, 0)[1]
            tag, der, _ = _der_next(outer, _der_skip(outer, 0, 2))
            if tag != 0x04:
                raise ValueError("unexpected PKCS#8 structure")
        seq = _der_seq(der)
        version, n, e, d, p, q = seq[:6]
        if version != 0:
            raise ValueError("unsupported RSA key version")
        return cls(n, e, d, p, q)

    def jwk(self):
        return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid,
                "n": b64url_encode(self.n.to_bytes(self.k, "big")),
                "e": b64url_encode(self.e.to_bytes((self.e.bit_length() + 7) // 8, "big"))}

    def sign(self, message):
        m = int.from_bytes(emsa_pkcs1_v15_sha256(message, self.k), "big")
        s1, s2 = pow(m, self.dp, self.p), pow(m, self.dq, self.q)
        s = s2 + self.q * ((self.qinv * (s1 - s2)) % self.p)
        return s.to_bytes(self.k, "big")

    def sign_jwt(self, claims):
        head = b64url_encode(json.dumps({"alg": "RS256", "typ": "JWT", "kid": self.kid}, separators=(",", ":")).encode())
        body = b64url_encode(json.dumps(claims, separators=(",", ":")).encode())
        return f"{head}.{body}.{b64url_encode(self.sign(f'{head}.{body}'.encode()))}"


def _der_next(der, i):
    """(tag, content, next offset) of the TLV at i."""
    tag, length = der[i], der[i + 1]
    j = i + 2
    if length & 0x80:
        nb = length & 0x7F
        length, j = int.from_bytes(der[j:j + nb], "big"), j + nb
    return tag, der[j:j + length], j + length


def _der_skip(der, i, count):
    for _ in range(count):
        i = _der_next(der, i)[2]
    return i


def _der_seq(der):
    """The INTEGERs at the top level of a DER SEQUENCE (other elements as None)."""
    tag, body, _ = _der_next(der, 0)
    if tag != 0x30:
        raise ValueError("not a DER SEQUENCE")
    out, i = [], 0
    while i < len(body):
        tag, content, i = _der_next(body, i)
        out.append(int.from_bytes(content, "big", signed=True) if tag == 0x02 else None)
    return out
