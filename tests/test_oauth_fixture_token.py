"""The OAuth-protected MCP fixture's token verifier, cross-checked against PyJWT.

The fixture verifies RS256 signatures with the standard library alone. PyJWT, a project
dependency, signs the tokens here, so the verifier is judged against an independent
implementation. Needs no stack and no network.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

FIXTURE = Path(__file__).parent / "core" / "fixtures" / "oauth-mcp" / "jwt_verify.py"
ISSUER = "http://keycloak:8900/realms/upstream"
NOW = 1_000_000
GOOD = {"iss": ISSUER, "typ": "Bearer", "exp": NOW + 60}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("oauth_fixture_jwt_verify", FIXTURE)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verifier = _load()


class Keys:
    def __init__(self) -> None:
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.pem = self.private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.private.public_key()))
        self.jwks: dict[str, Any] = {"keys": [{**jwk, "kid": "k1", "alg": "RS256"}]}

    def sign(self, claims: dict[str, Any], kid: str = "k1") -> str:
        return jwt.encode(claims, self.pem, algorithm="RS256", headers={"kid": kid})


@pytest.fixture(scope="module")
def keys() -> Keys:
    return Keys()


@pytest.fixture(scope="module")
def other_keys() -> Keys:
    return Keys()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def test_accepts_a_token_pyjwt_signed(keys: Keys) -> None:
    claims = verifier.verify_token(keys.sign(GOOD), keys.jwks, ISSUER, NOW)
    assert claims["iss"] == ISSUER


def test_rejects_a_token_signed_by_another_key(keys: Keys, other_keys: Keys) -> None:
    with pytest.raises(verifier.VerifyError, match="bad signature"):
        verifier.verify_token(other_keys.sign(GOOD), keys.jwks, ISSUER, NOW)


def test_rejects_a_tampered_payload(keys: Keys) -> None:
    head, _, signature = keys.sign(GOOD).split(".")
    forged = _b64url(json.dumps({**GOOD, "sub": "attacker"}).encode())
    with pytest.raises(verifier.VerifyError, match="bad signature"):
        verifier.verify_token(f"{head}.{forged}.{signature}", keys.jwks, ISSUER, NOW)


def test_rejects_a_truncated_or_empty_signature(keys: Keys) -> None:
    head, body, signature = keys.sign(GOOD).split(".")
    for bad in (signature[:-8], ""):
        with pytest.raises(verifier.VerifyError, match="bad signature"):
            verifier.verify_token(f"{head}.{body}.{bad}", keys.jwks, ISSUER, NOW)


def test_rejects_a_foreign_issuer(keys: Keys) -> None:
    token = keys.sign({**GOOD, "iss": "http://keycloak:8900/realms/dial"})
    with pytest.raises(verifier.VerifyError, match="wrong issuer"):
        verifier.verify_token(token, keys.jwks, ISSUER, NOW)


@pytest.mark.parametrize("expiry", [NOW - 1, NOW, None, "soon", True])
def test_rejects_an_expired_or_unusable_expiry(keys: Keys, expiry: Any) -> None:
    claims = (
        {"iss": ISSUER, "typ": "Bearer"} if expiry is None else {**GOOD, "exp": expiry}
    )
    # PyJWT refuses to sign a non-numeric `exp`, so the token is built by hand.
    head = _b64url(json.dumps({"alg": "RS256", "kid": "k1"}).encode())
    body = _b64url(json.dumps(claims).encode())
    signed = keys.private.sign(
        f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256()
    )
    token = f"{head}.{body}.{_b64url(signed)}"
    with pytest.raises(verifier.VerifyError, match="expired"):
        verifier.verify_token(token, keys.jwks, ISSUER, NOW)


@pytest.mark.parametrize("token_type", ["ID", "Refresh", "Offline", None])
def test_rejects_a_token_that_is_not_an_access_token(
    keys: Keys, token_type: str | None
) -> None:
    claims = {k: v for k, v in GOOD.items() if k != "typ"}
    if token_type is not None:
        claims["typ"] = token_type
    with pytest.raises(verifier.VerifyError, match="wrong token type"):
        verifier.verify_token(keys.sign(claims), keys.jwks, ISSUER, NOW)


def test_rejects_alg_none(keys: Keys) -> None:
    token = jwt.encode(GOOD, key="", algorithm="none", headers={"kid": "k1"})
    with pytest.raises(verifier.VerifyError, match="unsupported algorithm"):
        verifier.verify_token(token, keys.jwks, ISSUER, NOW)


def test_rejects_an_hmac_token_keyed_with_the_public_modulus(keys: Keys) -> None:
    head = _b64url(json.dumps({"alg": "HS256", "kid": "k1"}).encode())
    body = _b64url(json.dumps(GOOD).encode())
    mac = hmac.new(
        keys.jwks["keys"][0]["n"].encode(), f"{head}.{body}".encode(), hashlib.sha256
    ).digest()
    with pytest.raises(verifier.VerifyError, match="unsupported algorithm"):
        verifier.verify_token(f"{head}.{body}.{_b64url(mac)}", keys.jwks, ISSUER, NOW)


def test_rejects_an_unknown_key_id_and_a_malformed_token(keys: Keys) -> None:
    with pytest.raises(verifier.VerifyError, match="unknown key"):
        verifier.verify_token(keys.sign(GOOD, kid="other"), keys.jwks, ISSUER, NOW)
    for malformed in ("not-a-token", "a.b.c", "", "..", "e30.e30"):
        with pytest.raises(verifier.VerifyError, match="malformed"):
            verifier.verify_token(malformed, keys.jwks, ISSUER, NOW)
