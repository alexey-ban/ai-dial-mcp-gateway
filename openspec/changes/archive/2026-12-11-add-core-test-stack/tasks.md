# Tasks

## 1. Stack

- [x] 1.1 Add `tests/core/docker-compose.yml` (project `dial-mcp-gateway-test`): Core
  (default `0.51.2`, `CORE_VERSION` override), Redis (Valkey), Keycloak with the committed
  realm import; ports on `CORE_BIND` (default `0.0.0.0`); pinned Keycloak port; image tags
  chosen and recorded by checking the registries. Verify: `docker compose config` succeeds
  and shows the tags and bindings.
- [x] 1.2 Add Core's configuration (authorization server, three redirect callbacks with
  the gateway's first, the Keycloak and gateway identity-provider entries). Verify: Core
  starts and `GET /v1/user/info` with a stack-issued token resolves the test user, while a
  token with another issuer is rejected (negative control first).
- [x] 1.3 Add the realm export (`dial` realm, test user, DIAL chat role) with TEST-ONLY dummy
  values. Verify: `python3 scripts/check_publication_leaks.py` exits 0 with no baseline
  entry; if it flags them, add a keyed baseline entry with a stated reason.
- [x] 1.4 Add `scripts/core.sh` (`up`, `down`, `url`, `logs`): engine detection, health
  wait, provisioning after Keycloak is healthy, the printed `DIAL_COMPOSE_NETWORK` line,
  external-Core fallback. Verify on a host with Docker: `up` then `down` leaves nothing of
  the project; with `CORE_URL` set and no daemon, `up` only waits and `down` removes nothing;
  `shellcheck` is clean if available.

## 2. Tests

- [x] 2.1 Register the `core` marker and `--strict-markers` in `pyproject.toml`; add
  `tests/core/conftest.py` skipping the directory unless `CORE_URL` is set. Verify: plain
  `pytest` reports the directory skipped and the existing suite is unchanged.
- [x] 2.2 Write the `core` tests: a Keycloak token carrying the issuer and roles, Core
  accepting it and refusing a foreign token, and an application MCP `initialize` plus
  `tools/list`. The upstream credential sign-in round trip is out of scope: it needs an
  upstream OAuth authorization server, which the stack does not contain. Verify: with the
  stack up and `CORE_URL` set, `pytest -m core` passes, and the foreign-token case is the
  negative control for the identity test.

## 3. CI and docs

- [x] 3.1 Add the job to `.github/workflows/pr.yml` beside the reusable call: start the
  stack, `pytest -m core`, logs on failure, `down` always; actions pinned by SHA. Verify:
  the workflow lints (`actionlint` if available) and a pull-request run is green.
- [x] 3.2 Document the stack in `docs/local-environment.md`: running `core.sh` on the host,
  reaching it from the devcontainer, the gateway profile (issuer and back-channel base),
  the `.env` network line, `CORE_BIND`. Verify: placeholders only; leak check passes.
- [x] 3.3 Update `AGENTS.md`'s command list with `scripts/core.sh` and `pytest -m core`.
  Verify: the commands named exist.

## 4. Checks

- [x] 4.1 Run `make lint`, `make test`, `make audit` and `make leak-check`. Verify: all green.
- [x] 4.2 Boot check on the host: `scripts/core.sh up`, `docker compose up` for this repo's
  own stack joined to the new network, health probes pass. Verify: output recorded in the
  change folder.

## Workflow follow-up

- Sync `specs/dial-core-test-stack/spec.md` to `openspec/specs/` and archive after the CI
  job is green.
- Maintainer decision on the stage placement.
