#!/usr/bin/env bash
# Bootstrap, and remove, the throwaway DIAL Core test stack defined in
# tests/core/docker-compose.yml.
#
# The stack's containers are started by the editor's devcontainer (the `workspace` service
# is the container you work in) or by CI; this script never starts one.
#
#   scripts/core.sh up     bootstrap a running stack, from inside the workspace: wait for
#                          Core and Keycloak, seed the gitignored .env, provision the
#                          gateway's Keycloak client. Safe to repeat; needs no container engine.
#   scripts/core.sh down   on the host: remove the stack's containers, networks and volumes
#   scripts/core.sh logs   on the host: print recent logs of the stack
#   scripts/core.sh url    print the Core base URL
#
# Env: CORE_URL (default http://core:8080), KEYCLOAK_URL (default http://keycloak:8900),
#      CORE_WAIT (seconds to wait for each, default 180), CONTAINER_ENGINE (podman or
#      docker, for down and logs; default: the first whose `info` succeeds).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
core_url="${CORE_URL:-http://core:8080}"
keycloak_url="${KEYCLOAK_URL:-http://keycloak:8900}"
wait_seconds="${CORE_WAIT:-180}"
network="dial-mcp-gateway-test_default"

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

seed_env() {
  # seed_env KEY VALUE [PLACEHOLDER...]: sets KEY in .env only while it is missing, empty or
  # one of the shipped placeholders, so a value the operator chose is never replaced.
  local key="$1" value="$2" current candidate placeholder=false
  shift 2
  current="$(env_value "$key")"
  if [ -n "$current" ]; then
    for candidate in "$@"; do
      if [ "$current" = "$candidate" ]; then placeholder=true; fi
    done
    [ "$placeholder" = true ] || return 0
  fi
  set_env "$key" "$value"
}

seed_stack_env() {
  # The values this stack determines, written to the gitignored .env and never printed.
  seed_env IDP_ISSUER "${keycloak_url}/realms/dial" "https://idp.example.com/"
  seed_env IDP_BACKCHANNEL_BASE_URL "$keycloak_url"
  seed_env KEYCLOAK_ADMIN_URL "$keycloak_url" "http://localhost:8900"
  seed_env KEYCLOAK_ADMIN_USER "admin"
  if [ -z "${KEYCLOAK_ADMIN_PASSWORD:-}" ]; then
    echo "KEYCLOAK_ADMIN_PASSWORD is not set: run this inside the stack's workspace container" >&2
    return 1
  fi
  seed_env KEYCLOAK_ADMIN_PASSWORD "$KEYCLOAK_ADMIN_PASSWORD" "change-me" "generate-me"
  if [ -z "$(env_value IDP_CLIENT_SECRET)" ]; then
    set_env IDP_CLIENT_SECRET "$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
    echo "generated a gateway client secret into .env (IDP_CLIENT_SECRET)"
  fi
  if [ -z "$(env_value GATEWAY_SIGNING_KEY)" ] || [ "$(env_value GATEWAY_SIGNING_KEY)" = "generate-me" ]; then
    # One line with literal \n escapes, the spelling the gateway reads from an env file.
    set_env GATEWAY_SIGNING_KEY "$(openssl genrsa 2048 2>/dev/null | awk 'BEGIN{ORS="\\n"} {print}')"
    echo "generated a gateway signing key into .env (GATEWAY_SIGNING_KEY)"
  fi
  if [ -z "$(env_value GATEWAY_CUSTODY_KEYS)" ]; then
    set_env GATEWAY_CUSTODY_KEYS "{\"k-local\":\"$(openssl rand -base64 32)\"}"
    echo "generated a gateway custody key into .env (GATEWAY_CUSTODY_KEYS)"
  fi
}

engine() {
  # The container engine for `down` and `logs`, which only make sense on the host.
  local candidate="${CONTAINER_ENGINE:-}"
  if [ -n "$candidate" ]; then
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" info >/dev/null 2>&1; then
      echo "$candidate"
      return 0
    fi
  else
    for candidate in docker podman; do
      if command -v "$candidate" >/dev/null 2>&1 && "$candidate" info >/dev/null 2>&1; then
        echo "$candidate"
        return 0
      fi
    done
  fi
  echo "no container engine is reachable: run this on the host" >&2
  return 1
}

compose() {
  local eng
  eng="$(engine)" || exit 1
  "$eng" compose -f "$root/tests/core/docker-compose.yml" "$@"
}

case "${1:-}" in
  url)
    echo "$core_url"
    ;;
  up)
    [ -e "$root/.env" ] || cp "$root/.env.example" "$root/.env"
    wait_for "${core_url}/health" "Core"
    wait_for "${keycloak_url}/realms/dial" "Keycloak"
    wait_for "${keycloak_url}/realms/upstream" "the upstream realm"
    echo "Core and Keycloak are healthy"
    seed_stack_env
    # The dial provisioning reads its target from `.env`, which an operator may have pointed at
    # another Keycloak; it runs here only when `.env` names this stack's own.
    if [ "$(env_value KEYCLOAK_ADMIN_URL)" = "$keycloak_url" ]; then
      PYTHONUTF8=1 python3 "$root/scripts/provision_keycloak.py"
    else
      echo "KEYCLOAK_ADMIN_URL in .env is not this stack's Keycloak (${keycloak_url}): skipping the dial realm provisioning" >&2
    fi
    PYTHONUTF8=1 python3 "$root/scripts/provision_upstream_realm.py"
    echo
    echo "Put this line in .env to join the gateway's compose project to this stack:"
    echo "DIAL_COMPOSE_NETWORK=${network}"
    ;;
  down)
    compose down -v --remove-orphans
    ;;
  logs)
    compose logs --tail 200
    ;;
  *)
    echo "usage: $0 up|down|url|logs" >&2
    exit 2
    ;;
esac
