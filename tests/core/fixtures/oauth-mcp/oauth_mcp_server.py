"""A minimal OAuth-protected MCP upstream for the core test stack.

Without a valid bearer token it answers 401 with a challenge naming its protected-resource
metadata (RFC 9728), which points at the `upstream` Keycloak realm. With one it serves
`initialize` and `tools/list`. Test-only: plain http, no persistence.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from jwt_verify import UNKNOWN_KEY, VerifyError, verify_token

PORT = int(os.environ.get("PORT", "9100"))
SELF = os.environ.get("SELF_ORIGIN", "http://mcp-oauth-fixture:9100")
ISSUER = os.environ.get("UPSTREAM_ISSUER", "http://keycloak:8900/realms/upstream")
JWKS_URL = f"{ISSUER}/protocol/openid-connect/certs"
RESOURCE = f"{SELF}/mcp"
METADATA_PATH = "/.well-known/oauth-protected-resource"
BEARER = re.compile(r"^Bearer (.+)$")

# Replaced whole, never mutated, so a request thread reads either the old or the new set.
_jwks: dict[str, Any] = {"keys": []}


def refresh_keys() -> None:
    global _jwks  # noqa: PLW0603
    with urllib.request.urlopen(JWKS_URL, timeout=10) as response:  # noqa: S310
        _jwks = json.load(response)


def authorize(header: str | None) -> bool:
    match = BEARER.match(header or "")
    if match is None:
        return False
    token = match.group(1)
    try:
        verify_token(token, _jwks, ISSUER, time.time())
    except VerifyError as first:
        # A key the cache lacks may be a rotated one: refetch once, then decide.
        if str(first) != UNKNOWN_KEY:
            return False
        try:
            refresh_keys()
            verify_token(token, _jwks, ISSUER, time.time())
        except (VerifyError, OSError, ValueError):
            return False
    return True


class Handler(BaseHTTPRequestHandler):
    def _send(
        self, status: int, body: Any = None, headers: dict[str, str] | None = None
    ) -> None:
        payload = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def _handle(self) -> None:
        path = self.path.split("?")[0]
        if self.command == "GET" and path in (METADATA_PATH, f"{METADATA_PATH}/mcp"):
            self._send(
                200,
                {
                    "resource": RESOURCE,
                    "authorization_servers": [ISSUER],
                    "bearer_methods_supported": ["header"],
                },
            )
            return
        if path != "/mcp":
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not authorize(self.headers.get("Authorization")):
            self._send(
                401,
                {"error": "unauthorized"},
                {
                    "WWW-Authenticate": f'Bearer resource_metadata="{SELF}{METADATA_PATH}/mcp"'
                },
            )
            return
        try:
            request = json.loads(raw or b"{}")
        except ValueError:
            request = {}
        if not isinstance(request, dict) or "id" not in request:
            self._send(202)
            return
        result: dict[str, Any] = {}
        if request.get("method") == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mcp-oauth-fixture", "version": "0.1.0"},
            }
        elif request.get("method") == "tools/list":
            result = {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo a value back",
                        "inputSchema": {"type": "object"},
                    }
                ]
            }
        self._send(200, {"jsonrpc": "2.0", "id": request["id"], "result": result})

    do_GET = _handle  # noqa: N815
    do_POST = _handle  # noqa: N815


def main() -> None:
    # The realm may still be starting when this container is: keep trying until the first
    # key fetch succeeds, then listen.
    while True:
        try:
            refresh_keys()
            break
        except (OSError, ValueError):
            time.sleep(2)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()  # noqa: S104


if __name__ == "__main__":
    main()
