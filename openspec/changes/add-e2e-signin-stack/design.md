# Design

## Context

The stack (`tests/core/docker-compose.yml`) runs Redis, Keycloak (realm `dial`), a keyless
MCP fixture and Core, started from the host by `core.sh up`; the devcontainer reached it
through host aliases. A gateway running in the devcontainer was unreachable from the router
and Core running in host Docker, because the devcontainer publishes no ports. The devcontainer
spec forbids a Docker socket in the container, so the stack cannot be started from inside it.
See proposal.md for motivation.

## Goals / Non-Goals

**Goals:**
- The code under test, the tests and the stack share one network, so a fix cycle needs no
  one with a Docker host: edit, run `pytest -m core`.
- One compose definition for the developer and CI.
- The real pod shape for the router, and no new third-party image.

**Non-Goals:**
- Giving the container a Docker socket (still forbidden).
- Refresh rotation and failure-path tests (follow-up).
- Any change to `gateway/`, `router/`, the root compose file or `.env.example`.

## Decisions

**The devcontainer is a compose service of the stack.** The editor starts the stack with
the container (host Docker does the work; the container still has no socket), so the
service names resolve inside it. The shared definition is one `workspace` service in
`tests/core/docker-compose.yml`; `.devcontainer/docker-compose.yml` overlays only what is
personal (the `dev` image target, home volume, Claude Code state mounts, the developer's
env-file). Alternatives: a socket mount (forbidden), a gateway container image (tests an
image, and every gateway edit needs a rebuild by someone with Docker).

**The router joins the workspace's network namespace.** `network_mode: service:workspace`
reproduces the production pod: the unmodified `router/nginx.conf` dials `127.0.0.1:8091`,
which is the gateway process in the workspace, and the router reaches Core by name on the
shared network. The workspace publishes 8090 for browsing; 8091 is not published. Core's
JWKS URL is `http://workspace:8091/...`, the one `aidial.*` value that changes. The router
has no health probe because it proxies to a gateway that does not run until the tests start
it.

**Two image targets, one Dockerfile.** `test` carries Python, uv, git, make and openssl;
`dev` adds Node (the npm-installed Claude Code and OpenSpec need it), Trivy, Gitleaks, `gh`
and sudo on top. CI builds `test`, so it does not download developer tools.

**`core.sh up` bootstraps a running stack.** Its duties, seeding `.env` (the identity
provider profile, the Keycloak administrator credential, the gateway's client secret,
signing and custody keys) and provisioning the realm client, need no engine, so they run
in the workspace after the editor starts the stack (as a start command) and in CI. They are
idempotent. The Keycloak administrator password becomes a fixed, obviously fake test value
shared by the compose file and the workspace environment, because the stack now starts
before any script can generate one; with that, published ports default to loopback.

**CI reuses the devcontainer through `devcontainers/ci`.** The action builds and starts the
CI configuration, `.devcontainer/ci/devcontainer.json`, which names the same compose file
with the `test` target, then runs `core.sh up` and `pytest -m core` in it. This costs one
third-party action pinned by commit SHA; the alternative, plain compose commands, avoids it
but repeats the wiring.

**Podman is supported by narrow, optional settings.** Rootless Podman maps the host user to
root in a container, so `node` cannot write the host-owned checkout. `DEVCONTAINER_USERNS`
(`keep-id` for Podman, unset for Docker) sets `userns_mode` on the `workspace` service only:
the router shares its network namespace and the other services own files in their images, so
a stack-wide setting breaks them. Podman also refuses to remove the workspace container
while the router exists, so a host-side `initializeCommand` removes the router first when
`podman` is present; Compose recreates it. The command names the router as
`dial-mcp-gateway-test-router-1`, derived from the compose project `name` and the service
name, so the spec requires the project name to stay fixed. It ends in `; true`, so a
missing container never blocks a start. Alternatives: a stack-wide user namespace (breaks
the router and the other services), dropping the shared namespace (loses the pod shape).
The overlay's `localhost/` image name keeps the image name stable across Docker and Podman
and needs no spec text.

**CI skips the git setup.** The CI configuration sets `CI`, and `post-create.sh` then skips
the git identity, GitHub access and the SSH-to-HTTPS rule: a CI run neither pushes nor pulls
over SSH. The developer's devcontainer is unchanged.

**The fixtures are Python, standard library only.** Both MCP fixtures in the test stack (the
keyless one and the OAuth-protected one) are plain Python scripts that run from the repository
on the stock `python:<release>-slim` image, so the stack has no Node and the fixtures need no
install step or image of their own. The OAuth-protected fixture verifies the RS256 signature
itself: it checks `pow(signature, e, n)` against the whole expected PKCS#1 v1.5 encoding of
the token's SHA-256 digest (it re-encodes and compares, never parses the padding), then the
issuer and expiry, and accepts only `alg: RS256`. Its unit test, which runs in `make test`,
cross-checks the verifier against PyJWT, a project dependency: tokens PyJWT signs must pass,
and tampered, wrong-issuer, expired and `alg: none` tokens must fail. The compose files cannot
read the Dockerfile's `PYTHON_VERSION`, so the stack names the full release through a variable
with that release as its default (`${PYTHON_VERSION:-<release>}`); a bump is one change in the
Dockerfile and one default. Alternatives: PyJWT inside the fixture (a separate container has
no access to the workspace's virtualenv, so it needs an install at start or its own image),
asking Keycloak to introspect the token (the fixture then checks neither issuer nor expiry
itself, and introspection needs client credentials). The root `docker-compose.yml` is out of
scope.

**The sign-in test meets Core and Keycloak as they are.** Three facts of the live stack shape
the registration and the realm. Core resolves a stored toolset through deployment resolution
by its resource path and refuses one in the `platform` bucket under that id, even to its admin
author, so the test registers and addresses the toolset in the `public` bucket, as the
gateway's own tests do. Core copies the upstream realm's whole `scopes_supported` into the
toolset's public settings and rejects a registration that sets it, so the realm must assign
every scope it advertises to the clients Core registers: the bootstrap makes the two Keycloak
lists but assigns to no client, `service_account` and `kc-admin-api`, default-optional realm
scopes through the admin API (declaring them in the realm export does not work: the import
ignores the list for them). The gateway's authorization request includes `offline_access`, so
the realm export gives the seeded user that realm role. None is a manual step.

**Core's log reaches the workspace through a volume, not an engine.** The development
container has no container-engine socket, so the engine's log reader is unavailable to it, and
the failures the sign-in test meets (a 403 on a deployment read, a 400 on the credential call)
show only in Core's log. Core's image accepts JVM options through `JAVA_OPTS` and its
entrypoint hands the log directory to its user, so a logback configuration mounted into Core
adds a file appender, in the image's own JSON layout, writing to a named volume at that
directory; the workspace mounts the volume read-only. The devcontainer's mount rule gains
that one named volume. Alternatives: a socket mount (forbidden), a sidecar that tails the
engine's log (needs the socket).

**The fixture accepts access tokens only, and `up` never provisions a foreign Keycloak.** A
review of this change found two low risks. The OAuth fixture checked signature, issuer and
expiry, so an ID token from the same realm would have passed; it now also requires the access
token type (`typ` `Bearer`). The dial provisioning script takes its target from `.env`, and
`up` now runs on every container start, so `up` provisions only when `.env` names this
stack's Keycloak and skips with a warning otherwise. The fixed administrator password and its
published port stay, as a documented tradeoff of a throwaway stack.

**Tests own their resources and the gateway process.** A session fixture starts the gateway
from the working tree and waits on it through the router; the toolset is registered by an
idempotent fixture. Both logins are driven with `httpx` over HTTP, so no browser is needed.

## Risks / Trade-offs

- [Compose-based devcontainers behave differently from image-based ones] → keep the overlay
  small, and let CI exercise the same compose file through the same action.
- [A fixed Keycloak administrator password in the repository] → it is a labelled test
  value for a throwaway stack; ports bind loopback by default.
- [Keycloak's registration policies differ by version] → the image is pinned.
- [The two extra scope names exist only in recent Keycloak releases] → the script skips a scope the realm lacks and the image is pinned.
- [The Podman router name is derived, so renaming the project or the service breaks the rebuild silently] → the spec ties the command to the fixed project name; verify the name when either changes.
- [The compose default and the Dockerfile's Python release can drift apart] → both are named in one task's check; a bump touches both.
- [A hand-written RSA verification could accept a token it should refuse] → the fixture is test-only, compares the whole expected encoding, and its unit test cross-checks it against PyJWT on valid and invalid tokens.
- [The mounted logback configuration drifts from the image's default across Core versions] → it is a copy beside the pinned Core version, so a Core version bump re-reads the image's own file.
- [Login page markup changes break the scraper] → the helper fails naming the page's path.
- [The action's pin goes stale] → bumped as any pinned action is.

## Migration Plan

Developers rebuild the devcontainer once ("Rebuild Container"); the old host-run
`core.sh up` flow is replaced. A rebuild is the rollback: revert the commit and rebuild.

## Open Questions

None. `core.sh up` runs automatically as the editor's start command; dropping it needs no
spec change.
