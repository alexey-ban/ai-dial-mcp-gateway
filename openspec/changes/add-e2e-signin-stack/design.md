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

**Two image targets, one Dockerfile.** `test` carries Python, uv, Node (for the fixture's
own checks), git, make and openssl; `dev` adds Claude Code, OpenSpec, Trivy, Gitleaks, `gh`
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

**Tests own their resources and the gateway process.** A session fixture starts the gateway
from the working tree and waits on it through the router; the toolset is registered by an
idempotent fixture. Both logins are driven with `httpx` over HTTP, so no browser is needed.

## Risks / Trade-offs

- [Compose-based devcontainers behave differently from image-based ones] → keep the overlay
  small, and let CI exercise the same compose file through the same action.
- [A fixed Keycloak administrator password in the repository] → it is a labelled test
  value for a throwaway stack; ports bind loopback by default.
- [Keycloak's registration policies differ by version] → the image is pinned.
- [Login page markup changes break the scraper] → the helper fails naming the page's path.
- [The action's pin goes stale] → bumped as any pinned action is.

## Migration Plan

Developers rebuild the devcontainer once ("Rebuild Container"); the old host-run
`core.sh up` flow is replaced. A rebuild is the rollback: revert the commit and rebuild.

## Open Questions

- Whether the editor's start command should run `core.sh up` automatically or leave it to
  the developer is a convenience choice; this change runs it automatically and it can be
  dropped without touching the specs.
