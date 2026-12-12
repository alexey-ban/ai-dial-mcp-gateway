"""The gateway's sign-in against a real Core, Keycloak and OAuth-protected upstream.

Every call to the gateway crosses the stack's router. Both logins (the identity provider's
and the upstream's) are driven over HTTP by `tests/core/signin.py`.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlencode

import httpx
import pytest

from tests.core.conftest import (
    APP_NAME,
    GATEWAY_ORIGIN,
    TEST_PASSWORD,
    TEST_USER,
    TOOLSET_NAME,
    UPSTREAM_USER,
)
from tests.core.signin import Browser, Credentials, drive_sign_in, new_pkce

pytestmark = pytest.mark.core

HTTP_OK = 200
CLIENT_REDIRECT = "http://127.0.0.1:8767/callback"
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}
CREDENTIALS = {
    "dial": Credentials(TEST_USER, TEST_PASSWORD),
    "upstream": Credentials(UPSTREAM_USER, TEST_PASSWORD),
}


@pytest.fixture
def browser(gateway: str) -> Iterator[Browser]:
    session = Browser(rewrites={GATEWAY_ORIGIN: gateway})
    yield session
    session.close()


def _register_client(gateway: str) -> str:
    response = httpx.post(
        f"{gateway}/dial/register",
        json={"redirect_uris": [CLIENT_REDIRECT], "client_name": "core-test"},
        timeout=30,
    )
    assert response.status_code in (200, 201), response.text
    return str(response.json()["client_id"])


def _mint_token(gateway: str, browser: Browser, resource: str) -> str:
    """Run the authorization-code flow for `resource` and return the gateway's token."""
    client_id = _register_client(gateway)
    pkce = new_pkce()
    query = urlencode(
        {
            "client_id": client_id,
            "redirect_uri": CLIENT_REDIRECT,
            "response_type": "code",
            "resource": resource,
            "code_challenge": pkce.challenge,
            "code_challenge_method": "S256",
            "state": pkce.state,
        }
    )
    returned = drive_sign_in(
        browser,
        f"{GATEWAY_ORIGIN}/dial/authorize?{query}",
        CLIENT_REDIRECT,
        CREDENTIALS,
    )
    assert returned.get("state") == pkce.state, returned
    assert "code" in returned, returned
    response = httpx.post(
        f"{gateway}/dial/token",
        data={
            "grant_type": "authorization_code",
            "code": returned["code"],
            "client_id": client_id,
            "redirect_uri": CLIENT_REDIRECT,
            "code_verifier": pkce.verifier,
            "resource": resource,
        },
        timeout=30,
    )
    assert response.status_code == HTTP_OK, response.text
    return str(response.json()["access_token"])


def _mcp(url: str, token: str, method: str, request_id: int) -> dict[str, Any]:
    """One JSON-RPC call; the answer is plain JSON or the first server-sent event."""
    params: dict[str, Any] = (
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "core-test", "version": "0"},
        }
        if method == "initialize"
        else {}
    )
    response = httpx.post(
        url,
        headers={"Authorization": f"Bearer {token}", **MCP_HEADERS},
        json={"jsonrpc": "2.0", "id": request_id, "method": method, "params": params},
        timeout=120,
    )
    assert response.status_code == HTTP_OK, response.text
    for line in response.text.splitlines():
        if line.startswith("data:"):
            return dict(json.loads(line[5:].strip()))
    return dict(response.json())


def test_core_accepts_a_token_the_gateway_minted(
    gateway: str, browser: Browser, registered_app: str
) -> None:
    """An app flow needs only the identity login, so a success isolates Core's trust of
    the gateway's keys: Core fetched them from the gateway and accepted the signature."""
    token = _mint_token(gateway, browser, f"{GATEWAY_ORIGIN}/apps/{APP_NAME}/mcp")
    url = f"{gateway}/apps/{registered_app}/mcp"
    _mcp(url, token, "initialize", 1)
    listing = _mcp(url, token, "tools/list", 2)
    assert listing["result"]["tools"][0]["name"] == "echo"


def test_discovery_and_dynamic_registration(
    gateway: str, registered_toolset: str
) -> None:
    metadata = httpx.get(
        f"{gateway}/.well-known/oauth-authorization-server", timeout=30
    )
    assert metadata.status_code == HTTP_OK, metadata.text
    document = metadata.json()
    assert document["issuer"] == GATEWAY_ORIGIN
    assert document["registration_endpoint"].endswith("/dial/register")

    resource_path = f"/dial/toolsets/platform/{registered_toolset}/mcp"
    resource = httpx.get(
        f"{gateway}/.well-known/oauth-protected-resource{resource_path}", timeout=30
    )
    assert resource.status_code == HTTP_OK, resource.text
    assert resource.json()["resource"] == f"{GATEWAY_ORIGIN}{resource_path}"

    assert _register_client(gateway)


def test_sign_in_reaches_the_protected_upstream(
    gateway: str, browser: Browser, registered_toolset: str
) -> None:
    """Authorize, identity login, upstream login, code exchange, credential establishment,
    then `tools/list` through Core. The upstream answers only to a token it verified, so
    seeing its tool proves the credential reached it."""
    path = f"/dial/toolsets/platform/{registered_toolset}/mcp"
    token = _mint_token(gateway, browser, f"{GATEWAY_ORIGIN}{path}")
    url = f"{gateway}{path}"
    _mcp(url, token, "initialize", 1)
    listing = _mcp(url, token, "tools/list", 2)
    names = [tool["name"] for tool in listing["result"]["tools"]]
    assert names == ["echo"], listing
    assert TOOLSET_NAME in path
