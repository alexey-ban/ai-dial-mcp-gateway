#!/usr/bin/env bash
# Start or stop the throwaway DIAL Core, Redis and Keycloak defined in
# tests/core/docker-compose.yml.
#
#   scripts/core.sh up     start the stack, wait for health, provision the gateway's client
#   scripts/core.sh down   remove its containers, networks and volumes
#   scripts/core.sh url    print the Core base URL
#   scripts/core.sh logs   print recent logs of the stack
#
# External Core: with CORE_URL set, or when no container engine daemon is reachable (the
# devcontainer), `up` only waits for that Core's /health, `down` does nothing, and no engine
# is needed. Run `up` on the host and point CORE_URL at it from the devcontainer.
#
# Env: CORE_URL (external Core), CORE_VERSION (image tag, default 0.51.2), CORE_PORT
#      (default 8181, distinct from a local DIAL instance's 8081), CORE_BIND (publish address, default 0.0.0.0 so the devcontainer can reach
#      the stack through the host alias; use 127.0.0.1 on an untrusted network), CORE_WAIT (seconds, default 180),
#      CONTAINER_ENGINE (podman or docker; default: the first whose `info` succeeds).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export CORE_VERSION="${CORE_VERSION:-0.51.2}"
export CORE_PORT="${CORE_PORT:-8181}"
export CORE_BIND="${CORE_BIND:-0.0.0.0}"
wait_seconds="${CORE_WAIT:-180}"
network="dial-mcp-gateway-test_default"

engine="${CONTAINER_ENGINE:-}"
if [ -z "$engine" ]; then
  for candidate in docker podman; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" info >/dev/null 2>&1; then
      engine="$candidate"
      break
    fi
  done
elif ! command -v "$engine" >/dev/null 2>&1 || ! "$engine" info >/dev/null 2>&1; then
  engine=""
fi

external=false
if [ -n "${CORE_URL:-}" ] || [ -z "$engine" ]; then
  external=true
fi
core_url="${CORE_URL:-http://localhost:${CORE_PORT}}"

compose() {
  "$engine" compose -f "$root/tests/core/docker-compose.yml" "$@"
}

wait_for() {
  local url="$1" label="$2" deadline=$((SECONDS + wait_seconds))
  until curl -fs -o /dev/null "$url"; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      echo "timed out after ${wait_seconds}s waiting for ${label} (${url})" >&2
      return 1
    fi
    sleep 2
  done
}

env_value() {
  # Reads KEY from the gitignored .env without sourcing it; empty when absent.
  sed -n "s/^$1=//p" "$root/.env" 2>/dev/null | head -n1
}

set_env() {
  # Sets KEY=value in the gitignored .env, replacing an existing line or appending one.
  # The value is passed through the environment so it never appears in an argument list.
  KEY="$1" VALUE="$2" python3 - "$root/.env" <<'PY'
import os
import sys
from pathlib import Path

path = Path(sys.argv[1])
key, value = os.environ["KEY"], os.environ["VALUE"]
lines = path.read_text(encoding="utf-8").splitlines()
out, done = [], False
for line in lines:
    if line.startswith(key + "="):
        out.append(f"{key}={value}")
        done = True
    else:
        out.append(line)
if not done:
    out.append(f"{key}={value}")
path.write_text("\n".join(out) + "\n", encoding="utf-8")
PY
}

case "${1:-}" in
  url)
    echo "$core_url"
    ;;
  up)
    if [ "$external" = true ]; then
      echo "external Core: waiting for ${core_url}/health"
      wait_for "${core_url}/health" "Core"
      echo "Core is healthy at ${core_url}"
      exit 0
    fi
    # The realm's administrator and the provisioning helper share the credential in .env.
    # The helper refuses the shipped placeholder, so a missing or placeholder password is
    # replaced with a generated one, written to the gitignored .env and never printed.
    [ -e "$root/.env" ] || cp "$root/.env.example" "$root/.env"
    KEYCLOAK_ADMIN_USER="$(env_value KEYCLOAK_ADMIN_USER)"
    KEYCLOAK_ADMIN_PASSWORD="$(env_value KEYCLOAK_ADMIN_PASSWORD)"
    case "$KEYCLOAK_ADMIN_PASSWORD" in
      ""|change-me|generate-me)
        KEYCLOAK_ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
        set_env KEYCLOAK_ADMIN_PASSWORD "$KEYCLOAK_ADMIN_PASSWORD"
        echo "generated a Keycloak admin password into .env (KEYCLOAK_ADMIN_PASSWORD)"
        ;;
    esac
    export KEYCLOAK_ADMIN_USER KEYCLOAK_ADMIN_PASSWORD
    compose up -d --wait
    wait_for "${core_url}/health" "Core"
    echo "Core is healthy at ${core_url}"
    # `keycloak` must resolve on this host (a hosts entry, or the devcontainer's alias).
    PYTHONUTF8=1 python3 "$root/scripts/provision_keycloak.py"
    echo
    echo "Put this line in .env to join the gateway's compose project to this stack:"
    echo "DIAL_COMPOSE_NETWORK=${network}"
    ;;
  down)
    if [ "$external" = true ]; then
      echo "external Core: nothing to remove"
      exit 0
    fi
    compose down -v --remove-orphans
    ;;
  logs)
    if [ "$external" = true ]; then
      echo "external Core: no stack logs here" >&2
      exit 1
    fi
    compose logs --tail 200
    ;;
  *)
    echo "usage: $0 up|down|url|logs" >&2
    exit 2
    ;;
esac
