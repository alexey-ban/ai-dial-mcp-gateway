# dial-core-test-stack Specification

## Purpose
A throwaway DIAL Core, Redis and Keycloak stack that a developer or CI can start with one
command, plus the tests that exercise the gateway's Core-facing legs against it.

## Requirements

### Requirement: The stack is a separate, throwaway compose project

The stack MUST be defined in `tests/core/docker-compose.yml` under the project name
`dial-mcp-gateway-test`, so its network cannot collide with a real DIAL instance. It MUST
start from the editor's devcontainer or one `docker compose up` of that file. `core.sh down`
MUST remove its containers, networks and volumes. `core.sh up` MUST NOT start containers and
MUST print `DIAL_COMPOSE_NETWORK=dial-mcp-gateway-test_default`.

#### Scenario: Up and down leave nothing behind

- **WHEN** the stack is up and `scripts/core.sh down` is then run on the host
- **THEN** no container, network or volume of the project `dial-mcp-gateway-test` remains

#### Scenario: Up prints the network line

- **WHEN** `scripts/core.sh up` succeeds
- **THEN** its output contains `DIAL_COMPOSE_NETWORK=dial-mcp-gateway-test_default` and it started no container

### Requirement: Core is pinned and overridable

The Core image tag MUST default to `0.51.2` and MUST be overridable with `CORE_VERSION`.
Changing the default MUST be a change to this requirement.

#### Scenario: Default and override

- **WHEN** the stack is started with `CORE_VERSION` unset, then with `CORE_VERSION` set to another tag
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

### Requirement: Core-facing tests are opt-in

Tests under `tests/core/` MUST carry a registered `core` marker and MUST be skipped as a
whole unless `CORE_URL` is set. The default `pytest` run MUST NOT run them.

#### Scenario: Default run skips them

- **WHEN** `pytest` runs with `CORE_URL` unset
- **THEN** every `tests/core/` test is reported skipped, and no unregistered-marker error occurs

### Requirement: Core-facing tests cover identity, MCP and the upstream sign-in

With the stack up, the `core` tests MUST cover Core's identity handling, the application
MCP path, the gateway's trust, discovery and registration, and the full upstream sign-in.
Both logins of the sign-in MUST be driven headlessly over HTTP, with no browser. Refresh
rotation and failure paths are not covered by this requirement.

#### Scenario: Marked run exercises the stack

- **WHEN** the stack is up and `CORE_URL` is set, and `pytest -m core` runs
- **THEN** the token-claims test, the Core identity test with its foreign-token refusal, the application MCP `initialize` plus `tools/list` test, the gateway-trust test, and the discovery and registration test pass

#### Scenario: Sign-in reaches the protected upstream

- **WHEN** the end-to-end test completes authorization, the identity login, the upstream login, code exchange and credential establishment
- **THEN** Core's `tools/list` for the toolset returns the protected fixture's `echo` tool, which the fixture served only after verifying the upstream-issued token

### Requirement: CI runs the stack on pull requests

`.github/workflows/pr.yml` MUST contain a job, beside the existing reusable call, that runs
the repository's CI devcontainer configuration with `scripts/core.sh up` followed by
`pytest -m core`, using the same compose file as the developer's devcontainer. The job MUST
print the stack's logs on failure and always remove the stack. Every action it uses MUST be
pinned by commit SHA.

#### Scenario: Same stack as the devcontainer

- **WHEN** the CI devcontainer configuration and the developer's devcontainer configuration are read
- **THEN** both name `tests/core/docker-compose.yml` and the same `workspace` service

#### Scenario: Teardown on failure

- **WHEN** the tests in that job fail
- **THEN** logs are printed and the stack is still removed

### Requirement: The stack contains an upstream authorization server

The stack MUST include a second Keycloak realm, `upstream`, imported from a committed
export beside `dial`. It MUST serve OIDC discovery, accept anonymous dynamic client
registration from Core, run the authorization-code flow with PKCE, and hold one seeded
user. Every secret-shaped value in its export MUST be a fake carrying a `TEST-ONLY` marker.

#### Scenario: Upstream discovery and registration

- **WHEN** the stack is up and Core registers a client at the `upstream` realm
- **THEN** the realm's discovery document answers and the registration succeeds without credentials

#### Scenario: The leak check passes

- **WHEN** `python3 scripts/check_publication_leaks.py` runs on the tracked tree containing the export
- **THEN** it exits 0 and `scripts/leak-baseline.json` has no entry for it

#### Scenario: A registered client can request every scope the realm advertises

- **WHEN** Core registers a client at the `upstream` realm and the gateway's authorization request carries the realm's whole `scopes_supported`, which Core copies into the toolset's public settings and a registration cannot override
- **THEN** the realm accepts the request: each advertised scope is assigned to the client by default or as optional, so no `invalid_scope` answer is returned, and `scripts/provision_upstream_realm.py` makes the two scopes Keycloak lists but assigns to no client (`service_account`, `kc-admin-api`) default-optional, changing nothing on a second run

#### Scenario: The seeded user can grant an offline token

- **WHEN** Core exchanges the authorization code for the seeded user, the request including `offline_access`
- **THEN** the realm issues the token: the user holds the `offline_access` realm role, so the answer is never "offline tokens not allowed"

### Requirement: The stack contains an OAuth-protected MCP fixture

The stack MUST include an MCP fixture that refuses a request without a valid bearer token
with 401 and a challenge naming its protected-resource metadata, publishes that metadata
naming the `upstream` realm as its authorization server, and serves `initialize` and
`tools/list` to a caller presenting a token. It MUST accept a token only if its signature
verifies against the `upstream` realm's keys, its issuer is that realm and it has not
expired. The keyless fixture MUST remain.

#### Scenario: No token

- **WHEN** a request without a bearer token reaches the fixture's MCP endpoint
- **THEN** it answers 401 with a challenge naming the resource metadata, and the metadata names the `upstream` realm

#### Scenario: Forged or foreign token

- **WHEN** a request carries a token signed by another key or issued by the `dial` realm
- **THEN** the fixture answers 401

### Requirement: The workspace service is where the gateway and the tests run

The stack MUST define a `workspace` service, built from the repository's development image
and mounting the working tree. The developer's devcontainer and CI MUST both run in it. The
gateway MUST run from the working tree inside it, and Core's entry for the gateway's keys
MUST name the `workspace` service on the stack's network.

#### Scenario: One service for both

- **WHEN** the developer's devcontainer configuration and the CI configuration are read
- **THEN** each names `tests/core/docker-compose.yml` and the service `workspace`

#### Scenario: Core fetches the gateway's keys

- **WHEN** Core validates a token the gateway minted
- **THEN** it has fetched the gateway's keys from the `workspace` service

### Requirement: The repository's router fronts the gateway unmodified

The stack MUST run an nginx router that shares the `workspace` service's network namespace,
mounts `router/nginx.conf` without changing it, and is the only publisher of the gateway's
public port. The gateway's own port MUST NOT be published to the host.

#### Scenario: Discovery through the router

- **WHEN** a client in the workspace requests the gateway's discovery document at its public origin
- **THEN** the request crosses the router and is answered by the gateway

#### Scenario: The router's configuration is the committed file

- **WHEN** the router's mounted configuration is compared with `router/nginx.conf`
- **THEN** they are the same file

### Requirement: `up` bootstraps a running stack

`scripts/core.sh up` MUST wait for Core and the `dial` and `upstream` realms to answer,
write into the gitignored `.env` the values the stack determines where they are missing or
placeholders (the identity-provider profile, the Keycloak administrator credential, a
gateway client secret, signing key and custody key), run `scripts/provision_keycloak.py`
only when the `.env` Keycloak admin URL names this stack's Keycloak (otherwise skip it with
a warning), run `scripts/provision_upstream_realm.py`, and be safe to repeat. It MUST NOT print a secret or overwrite a value the operator has set, and MUST NOT
require a container engine.

#### Scenario: Another Keycloak is never provisioned

- **WHEN** `.env` holds a Keycloak admin URL that is not this stack's and `core.sh up` runs
- **THEN** the `dial` realm provisioning is skipped with a warning naming the URL, no request reaches that Keycloak, and the exit status stays 0

#### Scenario: Operator values survive

- **WHEN** `.env` already holds a non-placeholder gateway secret and `core.sh up` runs
- **THEN** that value is unchanged and no secret appears in the output

#### Scenario: Repeating up changes nothing

- **WHEN** `core.sh up` runs twice against the same stack
- **THEN** the second run exits 0 and `.env` is unchanged by it

#### Scenario: The realm and the gateway agree

- **WHEN** `core.sh up` completes
- **THEN** the secret of the realm's `dial-mcp-proxy` client equals the `IDP_CLIENT_SECRET` in `.env`

### Requirement: Core's log is readable from the workspace

Core MUST also write its log to a file on a named volume, in the same JSON layout as its
console log, and the `workspace` service MUST mount that volume read-only. The file MUST be
recreated when Core starts and the volume MUST be removed with the rest of the stack. The
stack MUST NOT mount a container-engine socket for this purpose.

#### Scenario: A request Core answered appears in the file

- **WHEN** a request is made to Core and the workspace reads the log file
- **THEN** the file holds Core's JSON log line for that request, including its method, URI and status

#### Scenario: The workspace cannot change the log

- **WHEN** a process in the workspace tries to write to the mounted log directory
- **THEN** the write fails because the mount is read-only

### Requirement: The core tests start the gateway themselves

The `core` tests MUST start the gateway as a subprocess from the working tree for the test
session, wait for it through the router, and stop it at session end, so a bare
`pytest -m core` needs no separate gateway step. Each test resource they need, including the
toolset in Core, MUST be created by the tests idempotently.

#### Scenario: Session lifecycle

- **WHEN** `pytest -m core` runs against a stack that is up
- **THEN** no gateway process remains after the session, whether it passed or failed

### Requirement: Published ports bind loopback by default

Every port the stack publishes to the host MUST bind the address in `CORE_BIND`, defaulting
to `127.0.0.1`. The tests and the gateway reach the stack by service name, so no published
port is needed for them. The documentation MUST say that a wider `CORE_BIND` exposes the
throwaway services, whose passwords are public test values, to the host's network.

#### Scenario: Default binding

- **WHEN** the stack starts with `CORE_BIND` unset
- **THEN** every published port of the project listens on loopback only

#### Scenario: Widened binding

- **WHEN** the stack starts with `CORE_BIND=0.0.0.0`
- **THEN** the published ports listen on all interfaces
