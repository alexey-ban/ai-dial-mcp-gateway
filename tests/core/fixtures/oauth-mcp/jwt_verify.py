"""Bearer-token verification for the OAuth-protected MCP fixture.

Standard library only: the fixture runs on a stock Python image with no install step. An
RS256 token is accepted only if its signature, issuer and expiry all hold.

The signature check is RSASSA-PKCS1-v1_5 verification done by re-encoding: the signature
is raised to the public exponent, and the result must equal, byte for byte, the block the
standard prescribes for the token's SHA-256 digest. The padding is never parsed, so a
malformed block cannot be mistaken for a valid one.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from typing import Any

# DER prefix of a DigestInfo for SHA-256 (RFC 8017, section 9.2, note 1).
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
_MIN_MODULUS_BITS = 2048


class VerifyError(Exception):
    """The token is not acceptable; the message names the reason."""


def _b64url_decode(value: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as error:
        raise VerifyError("malformed token") from error


def _decode_json(value: str) -> dict[str, Any]:
    try:
        decoded = json.loads(_b64url_decode(value))
    except (UnicodeDecodeError, ValueError) as error:
        raise VerifyError("malformed token") from error
    if not isinstance(decoded, dict):
        raise VerifyError("malformed token")
    return decoded


def _jwk_integer(jwk: dict[str, Any], name: str) -> int:
    value = jwk.get(name)
    if not isinstance(value, str):
        raise VerifyError("unknown key")
    return int.from_bytes(_b64url_decode(value), "big")


def _verify_rs256(signing_input: bytes, signature: bytes, jwk: dict[str, Any]) -> None:
    modulus = _jwk_integer(jwk, "n")
    exponent = _jwk_integer(jwk, "e")
    if modulus.bit_length() < _MIN_MODULUS_BITS or exponent < 3:
        raise VerifyError("unknown key")
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        raise VerifyError("bad signature")
    number = int.from_bytes(signature, "big")
    if number >= modulus:
        raise VerifyError("bad signature")
    actual = pow(number, exponent, modulus).to_bytes(size, "big")
    digest_info = _SHA256_DIGEST_INFO + hashlib.sha256(signing_input).digest()
    padding = b"\xff" * (size - len(digest_info) - 3)
    expected = b"\x00\x01" + padding + b"\x00" + digest_info
    if not hmac.compare_digest(actual, expected):
        raise VerifyError("bad signature")


def verify_token(
    token: str, jwks: dict[str, Any], issuer: str, now: float
) -> dict[str, Any]:
    """Return the token's claims, or raise `VerifyError` naming the reason.

    `jwks` is a JWKS document, `issuer` the exact issuer required, `now` seconds since
    the epoch.
    """
    parts = str(token).split(".")
    if len(parts) != 3:
        raise VerifyError("malformed token")
    header = _decode_json(parts[0])
    claims = _decode_json(parts[1])
    signature = _b64url_decode(parts[2])
    if header.get("alg") != "RS256":
        raise VerifyError("unsupported algorithm")
    keys = jwks.get("keys") or []
    jwk = next(
        (
            key
            for key in keys
            if isinstance(key, dict)
            and key.get("kid") == header.get("kid")
            and key.get("kty") == "RSA"
        ),
        None,
    )
    if jwk is None:
        raise VerifyError("unknown key")
    _verify_rs256(f"{parts[0]}.{parts[1]}".encode("ascii"), signature, jwk)
    if claims.get("iss") != issuer:
        raise VerifyError("wrong issuer")
    expiry = claims.get("exp")
    if isinstance(expiry, bool) or not isinstance(expiry, int | float) or expiry <= now:
        raise VerifyError("expired")
    return claims
