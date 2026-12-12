"""The gateway's Core-facing legs against a real Core and Keycloak (marker: `core`)."""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx
import pytest

from tests.core.conftest import KEYCLOAK_URL

pytestmark = pytest.mark.core

HTTP_OK = 200
HTTP_UNAUTHORIZED = 401
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


def _claims(token: str) -> dict[str, Any]:
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    claims: dict[str, Any] = json.loads(base64.urlsafe_b64decode(payload))
    return claims


def test_keycloak_token_carries_issuer_and_roles(user_token: str) -> None:
    claims = _claims(user_token)
    assert claims["iss"] == f"{KEYCLOAK_URL}/realms/dial"
    assert "admin" in claims["roles"]


def test_core_rejects_a_foreign_token_then_accepts_keycloak(
    core_url: str, user_token: str
) -> None:
    # Negative control first: a token no provider in Core matches is refused.
    foreign = httpx.get(
        f"{core_url}/v1/user/info",
        headers={"Authorization": "Bearer not.a.token"},
        timeout=30,
    )
    assert foreign.status_code == HTTP_UNAUTHORIZED

    accepted = httpx.get(
        f"{core_url}/v1/user/info",
        headers={"Authorization": f"Bearer {user_token}"},
        timeout=30,
    )
    assert accepted.status_code == HTTP_OK


def test_app_mcp_initialize_then_tools_list(
    core_url: str, user_token: str, registered_app: str
) -> None:
    url = f"{core_url}/v1/deployments/{registered_app}/mcp"
    headers = {"Authorization": f"Bearer {user_token}", **MCP_HEADERS}
    init = httpx.post(
        url,
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "core-test", "version": "0"},
            },
        },
        timeout=60,
    )
    assert init.status_code == HTTP_OK, init.text

    listing = httpx.post(
        url,
        headers=headers,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        timeout=60,
    )
    assert listing.status_code == HTTP_OK, listing.text
    assert "echo" in listing.text
