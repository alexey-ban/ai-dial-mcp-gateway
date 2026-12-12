# Proposal

## Why

Every test in the suite mocks the outbound legs (respx), so nothing proves the gateway
works against a real DIAL Core or a real Keycloak. The acceptance runs that do use them
depend on a separate local-only instance repository that is not available to other
contributors or to CI. A throwaway Core, Redis and Keycloak stack that anyone can start with
one command, and that CI can start the same way, closes that gap.

## What Changes

- Add `scripts/core.sh` (`up`, `down`, `url`, `logs`) and `tests/core/docker-compose.yml`,
  a compose project of its own (`dial-mcp-gateway-test`) running DIAL Core, Redis (Valkey)
  and Keycloak on plain http.
- Core validates Keycloak-issued JWTs and is configured with what this repository requires
  of Core (the gateway as authorization server, the three redirect callbacks, the gateway's
  identity-provider entry).
- Keycloak starts from a small committed realm export (`dial` realm, a test user, the DIAL
  chat client role); `scripts/provision_keycloak.py` then creates the gateway's confidential
  client and writes its secret to the gitignored `.env`. Dummy values in the export are
  marked TEST-ONLY.
- Core is pinned to 0.51.2 by default, overridable with `CORE_VERSION`.
- Published ports bind `0.0.0.0` by default, so the devcontainer reaches them through the
  host alias (`CORE_BIND=127.0.0.1` narrows). The Keycloak issuer is
  `http://keycloak:<port>/realms/dial`, with `IDP_BACKCHANNEL_BASE_URL` set to the same
  origin; the gateway's issuer validation is not relaxed.
- `core.sh up` prints the `DIAL_COMPOSE_NETWORK=dial-mcp-gateway-test_default` line to put
  in `.env`; `docker-compose.yml` and `.env.example` are not edited.
- With `CORE_URL` set, or with no reachable Docker daemon (the devcontainer), `core.sh`
  only waits for that Core's health.
- Add `tests/core/` with its own `conftest.py` and a registered `core` pytest marker. The
  tests run only when `CORE_URL` is set and cover the Keycloak token's claims, Core's acceptance
  and refusal of tokens, and an application MCP
  `initialize` plus `tools/list`. The upstream credential sign-in round trip is out of scope:
  it needs an upstream OAuth authorization server the stack does not contain. The default
  `pytest` run excludes them.
- Add a job to `.github/workflows/pr.yml`, beside the existing reusable call, that starts
  the stack, runs `pytest -m core`, dumps logs on failure and always tears down. Actions are
  pinned by SHA.
- Document it in `docs/local-environment.md`.

## Capabilities

### New Capabilities
- `dial-core-test-stack`: the throwaway Core, Redis and Keycloak stack, its helper script,
  its Core-facing tests, and their CI job.

### Modified Capabilities

None. No gateway behavior changes.

## Stage placement (flagged, not decided)

`ROADMAP.md` lists Stages 0 to 4 for the current iteration, and this change is test
infrastructure that none of them names. Stage 4's acceptance criteria are the natural
consumer of a repeatable real-Core stack. Proposed: treat this as a supporting item
delivered before Stage 4's run, not as a new gateway stage. The placement needs the
maintainer's decision.

## Impact

- New: `scripts/core.sh`, `tests/core/` (compose file, realm export, conftest, tests),
  a `pr.yml` job, a `docs/local-environment.md` section, a `pyproject.toml` marker entry.
- Unchanged: `gateway/`, `router/`, `docker-compose.yml`, `.env.example`, the default test
  run.
- Dependency: a host with Docker (or Podman) to run the stack; the devcontainer has none.
