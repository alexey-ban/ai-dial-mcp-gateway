# dial-core-test-stack Specification

## Purpose
A throwaway DIAL Core, Redis and Keycloak stack that a developer or CI can start with one
command, plus the tests that exercise the gateway's Core-facing legs against it.

## Requirements

### Requirement: The stack is a separate, throwaway compose project

`scripts/core.sh up` MUST start DIAL Core, Redis and Keycloak from `tests/core/docker-compose.yml`
under the project name `dial-mcp-gateway-test`, and `down` MUST remove its containers,
networks and volumes. The stack MUST NOT depend on any file outside this repository.
`docker-compose.yml` and `.env.example` MUST NOT be modified by this change. `up` MUST print
`DIAL_COMPOSE_NETWORK=dial-mcp-gateway-test_default` for the operator to place in `.env`.

#### Scenario: Up and down leave nothing behind

- **WHEN** `scripts/core.sh up` succeeds and `scripts/core.sh down` is then run
- **THEN** no container, network or volume of the project `dial-mcp-gateway-test` remains

#### Scenario: Up prints the network line

- **WHEN** `scripts/core.sh up` succeeds
- **THEN** its output contains `DIAL_COMPOSE_NETWORK=dial-mcp-gateway-test_default`

### Requirement: Core is pinned and overridable

The Core image tag MUST default to `0.51.2` and MUST be overridable with `CORE_VERSION`.
Changing the default MUST be a change to this requirement.

#### Scenario: Default and override

- **WHEN** `core.sh up` runs with `CORE_VERSION` unset, then with `CORE_VERSION` set to another tag
- **THEN** the running Core image tag is `0.51.2` in the first run and the given tag in the second

### Requirement: Core validates Keycloak-issued tokens

Core MUST be configured so that a JWT issued by the stack's Keycloak realm resolves to a
user identity, and a token with another issuer is rejected. The configuration MUST carry
what this repository requires of Core: the gateway as authorization server for toolsets,
the gateway's, DIAL Chat's and DIAL Admin's redirect callbacks with the gateway's first,
and the gateway's identity-provider entry.

#### Scenario: Keycloak token accepted, foreign token rejected

- **WHEN** a request to Core's user-info route carries a token from the stack's Keycloak, and another carries a token with a different issuer
- **THEN** the first resolves the test user and the second is rejected with 401

### Requirement: The realm is seeded from a committed export with test-only values

Keycloak MUST start from a committed realm export of the `dial` realm holding a test user
and the DIAL chat client role. Every secret-shaped value in it MUST be a fake, non-hex,
non-UUID value carrying a `TEST-ONLY` marker. After Keycloak reports healthy, `up` MUST run
`scripts/provision_keycloak.py`, which creates the gateway's confidential client and writes
its secret to the gitignored `.env`. No real credential is committed.

#### Scenario: The leak check passes

- **WHEN** `python3 scripts/check_publication_leaks.py` runs on the tracked tree containing the realm export and compose file
- **THEN** it exits 0 and `scripts/leak-baseline.json` has no entry for them

#### Scenario: The gateway client exists after up

- **WHEN** `core.sh up` has completed
- **THEN** the realm holds the confidential client `dial-mcp-proxy`, and `.env` holds its secret

### Requirement: The Keycloak issuer is plain http on one pinned origin

The Keycloak issuer MUST be `http://keycloak:<pinned port>/realms/dial`, and the stack's
documented gateway profile MUST set `IDP_BACKCHANNEL_BASE_URL` to the same origin. The
gateway's issuer validation MUST NOT be relaxed to accept it.

#### Scenario: The gateway accepts the profile

- **WHEN** the gateway starts with the documented issuer and back-channel base
- **THEN** it starts without a settings refusal

### Requirement: Published ports bind a configurable address, all interfaces by default

Every port the stack publishes MUST bind the address in `CORE_BIND`, defaulting to
`0.0.0.0` so a devcontainer reaches the stack through the host alias. The documentation
MUST say that the stack is then reachable by anyone on the host's network and how to
narrow it.

#### Scenario: Default binding

- **WHEN** `core.sh up` runs with `CORE_BIND` unset
- **THEN** the stack's published ports listen on all interfaces, and Core answers through `host.docker.internal` from the devcontainer

#### Scenario: Narrowed binding

- **WHEN** `core.sh up` runs with `CORE_BIND=127.0.0.1`
- **THEN** no published port of the project listens on a non-loopback address

### Requirement: An external Core is only waited for

When `CORE_URL` is set, or when no container engine daemon is reachable, `up` MUST start
nothing and wait only for that Core's health, `down` MUST remove nothing, and neither MAY
require Docker.

#### Scenario: No daemon

- **WHEN** `core.sh up` runs with `CORE_URL` set and no Docker daemon reachable
- **THEN** it exits 0 once `CORE_URL`'s health answers, and `core.sh down` removes nothing

### Requirement: Core-facing tests are opt-in

Tests under `tests/core/` MUST carry a registered `core` marker and MUST be skipped as a
whole unless `CORE_URL` is set. The default `pytest` run MUST NOT run them.

#### Scenario: Default run skips them

- **WHEN** `pytest` runs with `CORE_URL` unset
- **THEN** every `tests/core/` test is reported skipped, and no unregistered-marker error occurs

### Requirement: Core-facing tests cover identity and MCP, not the upstream sign-in

With the stack up, the `core` tests MUST cover the Keycloak token's issuer and role claims,
Core accepting that token and refusing a foreign one, and an application MCP `initialize`
followed by `tools/list`. The upstream credential sign-in round trip is out of scope: it needs
an upstream OAuth authorization server, which the stack does not contain.

#### Scenario: Marked run exercises the stack

- **WHEN** the stack is up and `CORE_URL` is set, and `pytest -m core` runs
- **THEN** the token-claims test, the Core identity test with its foreign-token refusal, and the MCP `initialize` plus `tools/list` test pass

### Requirement: CI runs the stack on pull requests

`.github/workflows/pr.yml` MUST contain a job, beside the existing reusable call, that
starts the stack with `scripts/core.sh up`, runs `pytest -m core`, prints Core logs on
failure and always runs `core.sh down`. Every action it uses MUST be pinned by commit SHA.

#### Scenario: Teardown on failure

- **WHEN** the tests in that job fail
- **THEN** logs are printed and `core.sh down` still runs
