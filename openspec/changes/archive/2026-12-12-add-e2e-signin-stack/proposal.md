# Proposal

## Why

The throwaway Core stack proves identity and application MCP, but not the gateway's actual
job: establishing a toolset credential through an upstream OAuth sign-in. The stack has no
upstream authorization server, and a gateway cannot be tested against it from the
devcontainer: the stack ran on the host, and nothing on the host could reach a gateway
running inside the container. Every fix cycle needed a person with Docker. The stack should
run where the code under test runs, and the same definition should serve CI.

## What Changes

- Add a second Keycloak realm, `upstream`, as the upstream authorization server, and an
  OAuth-protected MCP fixture that verifies bearer tokens against it.
- Make the devcontainer the `workspace` service of the test stack's compose file. The editor
  starts the stack with the container, so service names (`core`, `keycloak`, `workspace`)
  resolve inside it, and the gateway runs from source in the workspace.
- Put the repository's unmodified nginx router in the workspace's network namespace, as in
  the real pod, so it dials the gateway at `127.0.0.1:8091`. Core's JWKS entry names the
  `workspace` service.
- Give the development image two targets: `test` (what running the tests needs) and `dev`
  (adds the developer tools).
- Turn `core.sh up` into a bootstrap of a running stack (seed `.env`, provision Keycloak,
  idempotent, no container engine); `down` and `logs` stay host conveniences.
- Run CI through the `devcontainers/ci` action on a CI configuration that names the same
  compose file with the `test` target.
- Add the sign-in test harness (headless logins, toolset registration, a gateway session
  fixture) and tests for the gateway's JWKS trust, discovery with dynamic client
  registration, and the full sign-in to `tools/list` through Core.
- Default published ports to loopback; the devcontainer no longer needs host aliases.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `dial-core-test-stack`: the stack gains the upstream realm, the protected MCP fixture, the
  workspace service and router wiring, a bootstrap `up`, loopback publishing and a CI job
  that reuses the devcontainer; the `core` tests now cover the upstream sign-in.
- `devcontainer`: the container is the stack's `workspace` service with `test` and `dev`
  image targets; the host aliases are removed because the stack's names resolve natively.

## Impact

- `.devcontainer/` (Dockerfile targets, compose overlay, `devcontainer.json`, new CI
  configuration), `tests/core/docker-compose.yml`, new realm and fixture sources.
- `scripts/core.sh`, `tests/core/conftest.py`, new test modules.
- `.github/workflows/pr.yml`: the `core_integration` job; one new third-party action,
  pinned by commit SHA.
- `docs/local-environment.md`, `AGENTS.md` (Devcontainer and CI wording).
- No change to `gateway/`, `router/`, the root `docker-compose.yml` or `.env.example`.
- Out of scope: refresh-token rotation and failure-path tests.
