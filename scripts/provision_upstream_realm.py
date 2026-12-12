"""Let a client Core registers at the `upstream` realm request every scope the realm advertises.

Core copies the realm's whole `scopes_supported` into a toolset's public settings and
refuses a registration that sets it, so the gateway's authorization request names every
advertised scope. Keycloak lists two built-in scopes, `service_account` and `kc-admin-api`,
that it assigns to no client, and answers `invalid_scope` for a client that asks for them.
This script assigns both as realm default-optional scopes, which every client registered
afterwards inherits. Idempotent: a second run changes nothing. Test stack only.

Reads `KEYCLOAK_ADMIN_URL` (default `http://keycloak:8900`), `KEYCLOAK_ADMIN_USER`
(default `admin`) and `KEYCLOAK_ADMIN_PASSWORD` from the environment.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

REALM = "upstream"
SCOPES = ("service_account", "kc-admin-api")
HTTP_OK = 200
TIMEOUT_SECONDS = 30


def call(
    method: str, url: str, token: str | None = None, form: dict[str, str] | None = None
) -> Any:
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    request = urllib.request.Request(url, data=data, method=method)  # noqa: S310
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        body = response.read()
    return json.loads(body) if body else None


def main() -> int:
    base = os.environ.get("KEYCLOAK_ADMIN_URL", "http://keycloak:8900").rstrip("/")
    password = os.environ.get("KEYCLOAK_ADMIN_PASSWORD")
    if not password:
        print("KEYCLOAK_ADMIN_PASSWORD is not set", file=sys.stderr)
        return 1
    token = call(
        "POST",
        f"{base}/realms/master/protocol/openid-connect/token",
        form={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": os.environ.get("KEYCLOAK_ADMIN_USER", "admin"),
            "password": password,
        },
    )["access_token"]
    admin = f"{base}/admin/realms/{REALM}"
    ids = {s["name"]: s["id"] for s in call("GET", f"{admin}/client-scopes", token)}
    assigned = {
        s["name"]
        for kind in ("default-default-client-scopes", "default-optional-client-scopes")
        for s in call("GET", f"{admin}/{kind}", token)
    }
    for name in SCOPES:
        if name not in ids:
            print(
                f"upstream realm: scope {name} does not exist here, nothing to assign"
            )
        elif name in assigned:
            print(f"upstream realm: scope {name} is already a default scope")
        else:
            call("PUT", f"{admin}/default-optional-client-scopes/{ids[name]}", token)
            print(f"upstream realm: scope {name} is now a default optional scope")
    return 0


if __name__ == "__main__":
    sys.exit(main())
