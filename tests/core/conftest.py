"""Fixtures for the tests that run against a real Core and Keycloak.

The whole directory is skipped unless `CORE_URL` is set, so the default `pytest` run (and
every contributor without the stack) never touches the network. Start the stack with
`scripts/core.sh up`, then run `CORE_URL=http://localhost:8181 pytest -m core`.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

# The Keycloak origin the stack's realm issues tokens for. The same string is the issuer on
# the host, inside the compose network and in the devcontainer.
HTTP_OK = 200
KEYCLOAK_URL = os.environ.get("CORE_TEST_KEYCLOAK_URL", "http://keycloak:8900")
TOKEN_CLIENT = "core-test-token"
# The realm export's own dummy values; they are test fixtures, not credentials.
TOKEN_CLIENT_SECRET = "TEST-ONLY-not-a-real-secret"
TEST_USER = "test-user"
TEST_PASSWORD = "TEST-ONLY-not-a-real-password"

APP_NAME = "mcp-fixture"
APP_ENDPOINT = "http://mcp-fixture:9000/mcp"

# The OAuth-protected upstream the toolset points at, and the realm that protects it.
TOOLSET_NAME = "oauth-fixture"
TOOLSET_ENDPOINT = "http://mcp-oauth-fixture:9100/mcp"
UPSTREAM_USER = "upstream-user"

# The gateway's public origin: the issuer Core trusts and the origin every discovery
# document names. The stack's router, which shares this container's network namespace,
# serves it, so it is reachable here as `localhost`. The gateway itself listens on 8091.
GATEWAY_ORIGIN = "http://localhost:8090"
GATEWAY_INTERNAL_URL = "http://127.0.0.1:8091"
REPO_ROOT = Path(__file__).resolve().parents[2]
GATEWAY_WAIT_SECONDS = 60

# The two identity providers the test gateway fronts. `dial` is the stack's first realm, with
# the gateway client the provisioning script manages (its values come from `.env`); `dial2` is
# the second realm, whose gateway client is defined in its own realm export.
FIRST_PROVIDER = "dial"
SECOND_PROVIDER = "dial2"
SECOND_REALM_USER = "second-user"
SECOND_CLIENT_ID = "dial-mcp-proxy-2"
# The second realm's gateway client secret, as its realm export carries it.
# FAKE TEST CREDENTIAL - not a real secret
SECOND_CLIENT_SECRET = "TEST-ONLY-not-a-real-secret"  # gitleaks:allow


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


@pytest.fixture(scope="session")
def gateway(core_url: str, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """The gateway, run from the working tree for the session, behind the stack's router.

    The router shares this container's network namespace, so it reaches the gateway on
    loopback and Core reaches it by the `workspace` service name. The process reads the
    gitignored `.env` that `scripts/core.sh up` seeded; the values set here are the ones the
    tests depend on regardless of that file. It is always stopped at session end. Yields the
    gateway's public origin, which the router serves.
    """
    if not (REPO_ROOT / ".env").exists():
        pytest.fail(".env is missing: run scripts/core.sh up first")
    workdir = tmp_path_factory.mktemp("gateway")
    log_path = workdir / "gateway.log"
    (workdir / ".env").write_text(_workdir_env(workdir), encoding="utf-8")
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("IDP_")},
        "DIAL_CORE_BASE_URL": core_url,
        "GATEWAY_PUBLIC_ORIGIN": GATEWAY_ORIGIN,
        "GATEWAY_INTERNAL_PORT": "8091",
        "DCR_ENABLED": "true",
        "DCR_STORE_PATH": str(workdir / "dcr.json"),
        # The router's published port reaches the gateway from one local address, so the
        # per-source bound would count the whole suite against a single source.
        "GATEWAY_RATE_PER_SOURCE_PER_MINUTE": "600",
        "PYTHONPATH": str(REPO_ROOT),
    }
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            [sys.executable, "-m", "gateway"],
            cwd=workdir,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            _wait_for_gateway(process, log_path)
            yield GATEWAY_ORIGIN
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def _env_file_values(path: Path) -> dict[str, str]:
    """The `KEY=VALUE` pairs of a dotenv file, comments and blanks skipped, quotes kept."""
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        values[key.strip()] = value.strip().strip("\"'")
    return values


def _workdir_env(workdir: Path) -> str:
    """The gateway's env file for the run: the repo's `.env` minus the single-provider
    settings, plus environment entries naming both realms.

    The gateway reads `.env` from its working directory, so it runs from a scratch directory
    holding this file. The single-provider `IDP_*` values are replaced by the provider entries
    (the spellings cannot be mixed); the first provider carries the same values the
    single-provider configuration did, so it is the stack's own gateway client unchanged.
    """
    source = REPO_ROOT / ".env"
    values = _env_file_values(source)
    first_secret = workdir / "first-provider-secret"
    first_secret.write_text(values["IDP_CLIENT_SECRET"], encoding="utf-8")
    second_secret = workdir / "second-provider-secret"
    second_secret.write_text(SECOND_CLIENT_SECRET, encoding="utf-8")
    first_backchannel = values.get("IDP_BACKCHANNEL_BASE_URL", KEYCLOAK_URL)
    session_bound = int(values.get("IDP_SSO_SESSION_MAX_SECONDS", "86400"))
    providers = {
        FIRST_PROVIDER: {
            "display_name": "First realm",
            "issuer": values["IDP_ISSUER"],
            "backchannel_base_url": first_backchannel,
            "client_id": values.get("IDP_CLIENT_ID", "dial-mcp-proxy"),
            "client_secret_file": str(first_secret),
            "client_scopes": values.get("IDP_CLIENT_SCOPES", "profile,email"),
            "sso_session_max_seconds": session_bound,
        },
        SECOND_PROVIDER: {
            "display_name": "Second realm",
            "issuer": f"{KEYCLOAK_URL}/realms/dial2",
            "backchannel_base_url": KEYCLOAK_URL,
            "client_id": SECOND_CLIENT_ID,
            "client_secret_file": str(second_secret),
            "client_scopes": "profile,email",
            "sso_session_max_seconds": session_bound,
        },
    }
    kept = [
        line
        for line in source.read_text(encoding="utf-8").splitlines()
        if not line.strip().startswith("IDP_")
    ]
    # The providers are given as environment entries (IDP_PROVIDERS_<ID>_<FIELD>), the
    # form a compose or Kubernetes deployment uses, so the whole core suite exercises it.
    kept.extend(
        f'IDP_PROVIDERS_{provider_id.upper()}_{member.upper()}="{value}"'
        for provider_id, members in providers.items()
        for member, value in members.items()
    )
    return "\n".join(kept) + "\n"


def _wait_for_gateway(process: subprocess.Popen[bytes], log_path: Path) -> None:
    probes = (f"{GATEWAY_INTERNAL_URL}/healthz", f"{GATEWAY_ORIGIN}/healthz")
    deadline = time.monotonic() + GATEWAY_WAIT_SECONDS
    while time.monotonic() < deadline:
        if process.poll() is not None:
            tail = log_path.read_text(errors="replace")[-2000:]
            pytest.fail(f"the gateway exited with {process.returncode}:\n{tail}")
        try:
            if all(httpx.get(url, timeout=3).status_code == HTTP_OK for url in probes):
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    tail = log_path.read_text(errors="replace")[-2000:]
    pytest.fail(
        f"the gateway did not answer at {probes} within {GATEWAY_WAIT_SECONDS}s:\n{tail}"
    )


def _register_toolset(core_url: str, user_token: str, name: str) -> str:
    """Register the OAuth-protected fixture as a toolset called `name`, idempotently.

    The toolset lives in the `public` bucket: the gateway reads it as `toolsets/public/<name>`
    through Core's deployment resolution, which refuses a stored toolset in the `platform`
    bucket under that id even to its admin author.

    The write is a fresh create each time so Core repeats its client registration at the
    upstream realm. Core stores the first allowlisted redirect URI as the toolset's own, so
    the gateway's upstream callback must come first there; the stack's configuration
    carries it first.
    """
    url = f"{core_url}/v1/toolsets/public/{name}"
    headers = {"Authorization": f"Bearer {user_token}"}
    httpx.delete(url, headers=headers, timeout=30)
    response = httpx.put(
        url,
        headers={**headers, "If-None-Match": "*"},
        json={
            "display_name": "OAuth MCP fixture (test only)",
            "endpoint": TOOLSET_ENDPOINT,
            "transport": "HTTP",
            "description": "An OAuth-protected MCP upstream for the core tests",
            "auth_settings": {
                "authentication_type": "OAUTH",
                "redirect_uri": f"{GATEWAY_ORIGIN}/dial/callback/upstream",
            },
        },
        timeout=120,
    )
    assert response.status_code in (200, 201), response.text
    return name


@pytest.fixture(scope="session")
def registered_toolset(core_url: str, user_token: str) -> str:
    """The shared OAuth-protected fixture toolset, recreated once per session."""
    return _register_toolset(core_url, user_token, TOOLSET_NAME)


@pytest.fixture
def unused_toolset(core_url: str, user_token: str) -> str:
    """A toolset under a name no earlier run used.

    Core keeps a user's stored credential after the toolset is deleted and recreated, so a
    test that needs a user with no credential yet registers its own toolset.
    """
    return _register_toolset(
        core_url, user_token, f"{TOOLSET_NAME}-{uuid.uuid4().hex[:8]}"
    )
