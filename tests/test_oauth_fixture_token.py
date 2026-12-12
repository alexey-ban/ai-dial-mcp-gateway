"""Runs the OAuth-protected MCP fixture's own token checks (Node's built-in test runner)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parent / "core" / "fixtures" / "oauth-mcp"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_fixture_token_verification() -> None:
    result = subprocess.run(  # noqa: S603
        [shutil.which("node") or "node", "--test", str(FIXTURE)],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
