"""Fixtures for the tests that run against a real Core and Keycloak.

The whole directory is skipped unless `CORE_URL` is set, so the default `pytest` run (and
every contributor without the stack) never touches the network. Start the stack with
`scripts/core.sh up`, then run `CORE_URL=http://localhost:8181 pytest -m core`.
"""

from __future__ import annotations

import os

import httpx
import pytest

# The Keycloak origin the stack's realm issues tokens for. The same string is the issuer on
# the host, inside the compose network and in the devcontainer.
KEYCLOAK_URL = os.environ.get("CORE_TEST_KEYCLOAK_URL", "http://keycloak:8900")
TOKEN_CLIENT = "core-test-token"
# The realm export's own dummy values; they are test fixtures, not credentials.
TOKEN_CLIENT_SECRET = "TEST-ONLY-not-a-real-secret"
TEST_USER = "test-user"
TEST_PASSWORD = "TEST-ONLY-not-a-real-password"

APP_NAME = "mcp-fixture"
APP_ENDPOINT = "http://mcp-fixture:9000/mcp"


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    if os.environ.get("CORE_URL"):
        return
    skip = pytest.mark.skip(
        reason="CORE_URL is not set; start scripts/core.sh up first"
    )
    for item in items:
        if "tests/core" in str(item.path).replace("\\", "/"):
            item.add_marker(skip)


@pytest.fixture(scope="session")
def core_url() -> str:
    return os.environ["CORE_URL"].rstrip("/")


@pytest.fixture(scope="session")
def user_token() -> str:
    """A Keycloak access token for the test user, minted through the test client."""
    response = httpx.post(
        f"{KEYCLOAK_URL}/realms/dial/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": TOKEN_CLIENT,
            "client_secret": TOKEN_CLIENT_SECRET,
            "username": TEST_USER,
            "password": TEST_PASSWORD,
        },
        timeout=30,
    )
    response.raise_for_status()
    return str(response.json()["access_token"])


@pytest.fixture(scope="session")
def registered_app(core_url: str, user_token: str) -> str:
    """Register the keyless MCP fixture as an application resource, idempotently."""
    url = f"{core_url}/v1/applications/platform/{APP_NAME}"
    headers = {"Authorization": f"Bearer {user_token}"}
    httpx.delete(url, headers=headers, timeout=30)
    response = httpx.put(
        url,
        headers={**headers, "If-None-Match": "*"},
        json={
            "display_name": "MCP fixture (test only)",
            "endpoint": APP_ENDPOINT,
            "mcp": {"endpoint": APP_ENDPOINT},
        },
        timeout=30,
    )
    assert response.status_code in (200, 201), response.text
    return APP_NAME
