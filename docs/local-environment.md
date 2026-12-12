# Local DIAL environment

How to reach the local DIAL instance this PoC runs against, what the deployment has to be
configured with, and which script applies each part. **No credential in this file is
real** — local values go in `.env` (gitignored), from `.env.example`.

## The instance

The development instance lives in the sibling folder `../<local-instance>/`
(a local-only git repository with no remote) and is started with:

```
wsl -e docker compose up -d
```

It runs the full DIAL stack; this PoC needs only **core**, **keycloak** and **redis** of
it. The gateway and its front router are a separate compose project in this repository,
joined to the instance's network as an external network — see the repository `README.md`.

## Endpoints (local values, from `.env`)

| Service | URL | Used for |
|---|---|---|
| DIAL Core | `http://localhost:8081` | The toolset MCP endpoint and the credential API |
| Gateway front door | `http://localhost:8090` | The origin a harness talks to: discovery, sign-in, and the MCP path |
| Keycloak | `https://keycloak:8443` (realm `dial`) | User authentication; the realm's well-known documents |
| Keycloak (admin) | `http://localhost:8900` | Realm administration, and the port `scripts/provision_keycloak.py` uses |

`127.0.0.1 keycloak` must be in the Windows hosts file — the realm's issuer is
`https://keycloak:8443/realms/dial`, and a mismatched issuer is a hard failure (clients
reject an unexpected issuer by specification).

The gateway's federation profile for this local shape goes in the same `.env` (the
shipped `.env.example` carries the placeholder shape only — the gateway is
provider-neutral, so no provider's address is baked into its defaults):

```
IDP_ISSUER=https://keycloak:8443/realms/dial
IDP_BACKCHANNEL_BASE_URL=http://keycloak:8900
```

The back-channel override points the gateway's server-to-server calls at the instance's
internal plain-http port — scheme and host swapped, the realm's path kept — so they
sidestep the self-signed certificate entirely; the browser-facing redirect and issuer
matching stay on the issuer above.

### An external provider's profile (the sketch)

The same settings carry an external provider's profile, in the deployment's
own real values — the gateway is provider-neutral and names a provider class, never a
product; nothing below is a value to copy:

- `IDP_ISSUER` — the provider's issuer for the **one sign-in journey this deployment
  federates**, pinned exactly. For a provider whose issuers vary across its sign-in
  journeys, that is one journey's issuer, and the provider must be configured for
  journey-distinct issuance (one `iss` per journey) — with that absent, every sign-in
  fails at issuer verification.
- `IDP_CLIENT_ID` / `IDP_CLIENT_SECRET` — the client registered in the provider's own
  admin console: a **confidential** client, its secret required at startup in both
  positions of `IDP_PKCE_ENABLED` (the secret authenticates every identity-leg token
  request; the toggle governs only the PKCE challenge).
- `IDP_CLIENT_SCOPES` — the client's own scopes, with `openid` where the provider
  requires it to issue an identity token (the local realm above forbids it; an external
  provider commonly requires it). Never `offline_access`.
- `ROLES_SOURCE_PATH` — the claim path the provider's tokens carry roles at.
- `IDP_SSO_SESSION_MAX_SECONDS` — the provider's own refresh-token window for a client
  of this shape.

A provider reachable at one TLS origin for both browser and server-to-server calls
needs no `IDP_BACKCHANNEL_BASE_URL`. The full settings reference, the endpoint source
modes (discovery or the directly configured trio), and the startup refusals are in
[`gateway-configuration.md`](gateway-configuration.md).

## Toolset

A toolset named `notion`, pointing at the public Notion MCP server
(`https://mcp.notion.com/mcp`), is registered in Core. It must be created through Core's
API (`PUT /v1/toolsets/platform/{name}`) — a toolset declared in `config.json` is **not**
dynamically registered against the upstream, and its OAuth settings are never populated.
`scripts/spike_register_toolset.py` performs the registration and is idempotent.

Two facts about that script's re-registration path are worth knowing before using it:

- Core does **not** store the `redirect_uri` the request body carries. It registers the
  deployment's `allowedRedirectUris` with the upstream and stores the **first** entry back
  (see point 1 above), so the list's order is what decides the stored value. The gateway
  no longer reads that stored value on any leg — it derives its own upstream callback
  from configuration — so the ordering no longer decides whether the gateway's own
  consent works; the script still reports and checks the stored value as deployment
  hygiene, because a reader that remains elsewhere still depends on it.
- A `PUT` over an **existing** toolset cannot move that stored value: with the
  idempotency header it answers `412` ("Resource already exists"), and without it `400`,
  demanding the explicit OAuth fields the dynamic-registration mode forbids. Moving it
  means re-registering — `--replace` deletes the toolset first so the upstream
  registration step re-runs. Both cases are covered by the finding
  `openspec/changes/build-mcp-sign-in-gateway-poc/evidence/finding-toolset-redirect-uri.md`.

```
PYTHONUTF8=1 python scripts/spike_register_toolset.py --replace
```

The script reports the stored settings and fails if the stored `redirect_uri` is not the
gateway's callback.

Its public OAuth settings are readable on the one live Core route the sign-in flow
reads:

```
GET {core}/openai/toolsets/notion   # the listing read: the stored settings, plus the per-caller auth statuses
```

It returns `auth_settings` with `client_id`, `authorization_endpoint`, `redirect_uri`,
`code_challenge`, `code_challenge_method` and `scopes_supported`, enriched with the
caller's `user_level_auth_status` and `global_auth_status`. **The PKCE
`code_verifier` and the `client_secret` are never exposed** — they are generated and held
inside Core, which is why only Core can exchange an upstream authorization code.

This listing route is also the sign-in flow's availability oracle: its authorization is
Core's deployment resolution of the toolset name against the caller's roles — the same
decision the MCP data path makes of every call — so it answers 200 exactly when the user
could call the toolset, 403 when that decision refuses them, and 404 for a name it does
not know. The flow reads it once and decides everything on that one answer.

## App (an application with an MCP endpoint)

DIAL applications that expose an MCP endpoint are sign-in-able through the gateway's
second front-door path shape, `{GATEWAY_PUBLIC_ORIGIN}/apps/{name}/mcp`. Unlike a toolset,
an app carries **no upstream credential** — an `Application` in Core has no authentication
settings — so an app sign-in takes no consent screen and no credential call: the flow is
the identity leg, the app read as the user, and the kind-driven short-circuit.

Because this repository's local environment ships no application resource of its own
(Core's static `config.json` lists none, and the `notion` entry above is a **toolset**),
the app acceptance needs a fixture, and it is two pieces:

- **A minimal MCP-speaking upstream service** in this repository's `docker-compose.yml`,
  joined to the instance network, with no external credential. It is a **test fixture**, so
  it is gated behind the Compose `acceptance` profile — a plain `wsl -e docker compose up -d`
  starts only the gateway and its router, and the fixture is brought up explicitly with
  `wsl -e docker compose --profile acceptance up -d mcp-app-fixture`. Core reaches it by
  service name at `http://mcp-app-fixture:9000/mcp`, and the registration script's `endpoint`
  equals that URL — it registers the app `skills-demo` via
  `PUT /v1/applications/platform/skills-demo`. The fixture carries no stored credential on
  the app's upstream leg by design — Core's app MCP injector sends the application id and
  optional header config only — which is what keeps the acceptance hermetic.
- **`scripts/spike_register_app.py`**, the sibling of `scripts/spike_register_toolset.py`:
  it registers the application resource in Core (the documented apps recipe — a `PUT`
  carrying an `mcp` block whose `endpoint` is the fixture's URL), admin-gated exactly as the
  toolset script is, and **idempotent** — a repeat write is reported as idempotent success,
  and `--replace` deletes the app first so the write re-runs.

```
PYTHONUTF8=1 python scripts/spike_register_app.py
PYTHONUTF8=1 python scripts/spike_register_app.py --replace   # delete first, then register
```

A registered app resolves in Core on `GET {core}/openai/applications/{id}`, whose answer
must carry the `mcp` block Core's apps MCP proxy requires (an application whose `mcp` block
is null is refused). The acceptance run then points a harness at the app's front-door path,
`{GATEWAY_PUBLIC_ORIGIN}/apps/{name}/mcp`, where `{name}` is the app the script registered.
Core serves that MCP path at `/v1/deployments/{id}/mcp` behind the same unauthenticated
401-challenge tier as the toolset path — the router's apps location is what a harness
actually lands on.

## Keycloak realm state

The gateway's own Keycloak client is created by **`scripts/provision_keycloak.py`** — the
script this repository ships for the job. It is idempotent; run it twice and the second
run changes nothing. It registers the confidential client `dial-mcp-proxy` (standard
flow only, S256, `publicClient: false`, redirect
`http://localhost:8090/dial/callback/idp`, default scopes `profile`/`email`, plus the
`sub`, `project` and `roles` mappers the flow needs) through the realm's Admin API, taking
its administrative credential from `KEYCLOAK_ADMIN_USER`/`KEYCLOAK_ADMIN_PASSWORD` in
`.env`:

```
PYTHONUTF8=1 python scripts/provision_keycloak.py
PYTHONUTF8=1 python scripts/provision_keycloak.py --verify-claims   # also runs a real flow
```

The local profile's bring-up includes the client secret: the helper converges the
client's secret to the profile's `IDP_CLIENT_SECRET`, generating a value and writing it
to the local `.env` where the profile carries none (a value the profile supplies is
kept), and it never prints the secret. A compose boot against the profile therefore
carries the secret the realm expects, whichever way `IDP_PKCE_ENABLED` is set.

The realm's own client-registration policies — the **Trusted Hosts** list and the removal
of the **"Consent Required"** and **"Full Scope Disabled"** policies — are **historical
PoC-A state** and are **not required by this design**. Those policies existed so a harness
could register *itself against Keycloak*; here a harness registers against the **gateway**
(a client-id metadata document, or a registration the operator did out of band), and
Keycloak is reached only by the gateway's own pre-registered client. No realm security
policy is touched.

The one realm fact that still matters is the scopes: a scope that is not a client scope in
this realm cannot be requested, and `openid` is **not** one here — requesting it fails the
whole authorization leg rather than being ignored.

## Core configuration this repository requires

Both groups of changes are Core **environment variables** in the instance's
`docker-compose.yml` — there is no `aidial.settings.json` in this deployment. Apply them
with `wsl -e docker compose up -d --force-recreate core` (run in the instance folder):

1. **Advertise this gateway as the authorization server** for toolsets:
   `aidial.toolsets.security.authorizationServers` → the gateway's public origin
   (`http://localhost:8090`). The gateway is the authorization server a harness can
   complete a sign-in against; Keycloak stays the identity provider behind it.

   `aidial.toolsets.security.allowedRedirectUris` is the **shared registry of the three
   callbacks** a deployment composes — the gateway's, DIAL Chat's, and DIAL Admin's —
   and Core validates the `redirect_uri` the flow presents against it at exchange time,
   whatever the toolset's stored field says. Carry all three, in this order:

   1. **The gateway's own upstream callback, first** —
      `http://localhost:8090/dial/callback/upstream`, spelled from the deployment's
      `{GATEWAY_PUBLIC_ORIGIN}` (the callback is derived from configuration, never
      itself a setting, so this is its one spelling).
   2. **DIAL Chat's** — `{chat-origin}/auth/toolset-signin`.
   3. **DIAL Admin's** — `{admin-origin}/toolset-signin`.

   **Why the gateway's entry is first.** Core registers *every* allowlist entry with
   the upstream and then stores the **first entry of the upstream's registration
   response** back as the toolset's `auth_settings.redirect_uri`. A conforming
   dynamic-registration server echoes the registered list in order, so the allowlist's
   first entry is what that stored field becomes for a newly-registered or repaired
   toolset. While any component still reads the stored field — this gateway before the
   code that stops reading it is deployed, or any other deployment component that still
   reads it — a registration whose stored field is another component's callback breaks
   that reader, so the gateway's entry stays first until no such reader remains. Once
   the gateway stops reading the stored field, DIAL Chat's editor saves of the field
   are harmless to every party; the ordering still costs nothing to keep and is what a
   repaired or newly-registered toolset's stored field becomes.

   **Then repair every dynamically-registered toolset.** Dynamic registration ran once,
   at each toolset's creation, against the allowlist as it stood then; a toolset
   registered before all three callbacks were added carries only the callbacks the list
   carried at its creation. Re-run the registration against the current list:

   ```
   POST {core}/v1/ops/toolset/{bucket}/{path}/repair
   ```

   The repair re-runs the upstream registration so the upstream registers all three
   callbacks. Its consequence is stated rather than discovered: the toolset gets a **new
   upstream client id and its stored credentials are cleared**, so each of that
   toolset's users re-consents once.

   **A statically-registered upstream client is not reachable by the repair route.** A
   toolset whose upstream client was registered by hand in Core's own configuration —
   not through dynamic registration — needs the gateway's callback added to that
   client's redirect URIs **by hand at the upstream provider's own console**. The repair
   route re-runs dynamic registration and cannot touch a client Core did not register.
2. **Trust the gateway's tokens**: an `aidial.identityProviders.dial-mcp-proxy.*` entry —
   `jwksUrl` pointing at the **gateway's own** JWKS endpoint
   (`http://mcp-signin-gateway:8091/dial/jwks.json`), an `issuerPattern` matching the
   gateway's public origin, `rolePath`/`projectPath`, and an `audience` marker so a token
   minted for another purpose is not valid everywhere. The deployment's primary Keycloak
   entry carries an `issuerPattern` too: with more than one provider, Core selects by
   issuer match, and an entry with no pattern can never match.

Verify the trust with `PYTHONUTF8=1 python scripts/probe_gateway_trust.py`, which runs a
negative control (a token signed by a key the gateway does not publish must be refused)
before its positive one (a gateway-signed token must resolve a real identity).

## Devcontainer

`.devcontainer/` defines a development container with the Python toolchain, `uv`, Node,
Claude Code, OpenSpec, Trivy, Gitleaks and `gh`. Open the repository in VS Code and run
**Dev Containers: Reopen in Container**. `AGENTS.md` is the short guide for working in it.

**What runs where.** The container has no Docker daemon, socket or CLI. It is the
`workspace` service of the Core test stack (`tests/core/docker-compose.yml`), so opening it
starts the stack through the editor's own engine, and the stack's service names (`core`,
`keycloak`, `workspace`) resolve inside it. `.devcontainer/docker-compose.yml` overlays the
personal parts (the `dev` image target, home volume, Claude Code state mounts, the env
file); `.devcontainer/ci/devcontainer.json` names the same stack with the smaller `test`
image target for CI. The compose-boot gate needs a daemon and runs in CI. Trivy runs
directly in the container; a gate's evidence of record does not come from container tools
alone.

**Virtualenv.** The Python virtualenv is `/opt/dev-home/venv`, in the home volume and
outside the workspace. The checkout is shared with the host, and a virtualenv built for
the container's OS would overwrite the host's own. `uv sync --frozen` never rewrites
`uv.lock`. `CLAUDE.md`'s Windows/WSL toolchain lines describe a Windows host and are
unchanged.

**Environment file.** Create `~/devcontainer.env` on the host before the first open, empty
if you have nothing to set; the container will not start without it. It may hold
`GIT_USER_NAME`, `GIT_USER_EMAIL` and a repository-scoped `GH_TOKEN`, lives outside the
workspace, and is never committed.

**Rootless Podman.** Podman maps the host user to root inside a container, so the `node`
user cannot write the host-owned checkout (`.env`, for one). Open the folder with the
`ai-dial-mcp-gateway (podman)` configuration (`.devcontainer/podman/`) instead of the
default. Its overlay sets `userns_mode: keep-id` on the `workspace` service only, mapping
the host user to the same uid; the router shares the workspace's network namespace and the
other services own files in their images, and both break under a user namespace applied to
every container. Its initialize command also removes the router before a rebuild, because
Podman will not remove the workspace container while the router still depends on it. A home
volume created before the setting was added keeps its old ownership: re-own it once with
`podman unshare chown -R 0:0 <volume path>`. Docker needs none of this and rejects the
value.

**Mounts.** `~/.agents` is mounted read-only (skills are installed on the host);
`~/.claude` and `~/.claude.json` are read-write, because Claude Code keeps its sessions
and state there. The container is not a sandbox against the host: anything that runs in it
can write those two paths, and the host runs what they hold the next time Claude Code
starts there. Keep agent permission prompts on.

**Git credentials.** The editor forwards the host's git credentials into the container by
default, which lets any process in it use credentials for every git host the host store
holds. Turn that off in the editor's user settings (`dev.containers.copyGitConfig` and
`dev.containers.gitCredentialHelperConfigLocation`), and push through `gh auth login`
inside the container or a repository-scoped `GH_TOKEN`. A container-global git rule reads
the GitHub SSH remote as HTTPS; the checkout's `.git/config` is not changed.

**Recovery.** After a suspected compromise, delete the `ai-dial-mcp-gateway-home` volume
and rebuild.

**Moving a Claude Code session in.** Sessions are filed under
`~/.claude/projects/<encoded-path>`, and the container's workspace path differs from the
host's. Copy the host folder to the name encoded from `/workspaces/<repository-folder>`
once, then `claude --resume`.

## Throwaway Core stack (Core, Redis, Keycloak, upstream fixture, router)

`tests/core/docker-compose.yml` defines a throwaway DIAL Core, Redis, Keycloak, two MCP
fixtures, the `workspace` service (the devcontainer, see above) and the repository's router,
under the compose project `dial-mcp-gateway-test`. Opening the devcontainer starts all of it;
without the editor, `docker compose -f tests/core/docker-compose.yml up -d --wait` on a host
does the same.

```
scripts/core.sh up      # in the workspace: wait for health, seed .env, create the gateway's client
scripts/core.sh down    # on the host: remove containers, networks and volumes
scripts/core.sh logs    # on the host: recent logs
scripts/core.sh url     # the Core base URL
```

`up` starts no container: it bootstraps a running stack, needs no engine, and is safe to
repeat. The devcontainer runs it each time it starts.

- **Services.** Besides Core, Redis and the `dial` realm, the stack holds:
  - a second Keycloak realm, `upstream`, imported from `tests/core/realm-upstream.json`.
    It plays the third-party authorization server: discovery, dynamic client registration
    (anonymous, with the trusted-hosts policy narrowed to the `core` host and client-URI
    matching off so Core's registration is admitted; never copy that policy), authorize and token, and one seeded user;
  - `mcp-oauth-fixture`, an MCP upstream that answers 401 with resource metadata naming
    the `upstream` realm and serves `tools/list` only to a bearer token whose signature,
    issuer and expiry it verified;
  - `mcp-fixture`, the keyless application upstream;
  - Core's log, also written to a file on the `core-logs` volume, which the workspace mounts
    read-only at `/var/log/core/core.log`: the development container has no container engine,
    so read it there (`tail -n 50 /var/log/core/core.log`), not with `scripts/core.sh logs`.
    The file is recreated when Core starts;
  - `workspace`, the development container: it mounts the working tree, runs the gateway
    from source on port 8091 (the tests start it) and runs the tests; Core fetches the
    gateway's keys from it at `http://workspace:8091/dial/jwks.json`; and
  - `router`, this repository's own nginx, **unmodified**, sharing the workspace's network
    namespace as in the real deployment (it dials the gateway at `127.0.0.1:8091`) and
    publishing port 8090. Port 8091 is not published.
- **`.env`.** `up` writes the stack's values into the gitignored `.env` while they are
  missing or still placeholders, and never prints them: the identity-provider profile
  (`IDP_ISSUER`, `IDP_BACKCHANNEL_BASE_URL`), the Keycloak administrator credential, and a
  generated gateway client secret, signing key and custody key. The provisioning script sets
  the realm client's secret to the same value.
- **The router's rate limit.** The router's published port reaches the gateway from one local
  address, so its per-source limit counts one source; the tests raise the gateway's own bound
  for that reason.
- **Ports.** Core (8181), Keycloak (8900) and the router (8090) are published to the host on
  loopback (`CORE_BIND`, default `127.0.0.1`), for browsing; the tests and the gateway use
  service names and need no published port. The stack is a throwaway: the Keycloak
  administrator password is a fixed test value in the compose file, and the test user has a
  dummy password. While the stack runs, any user or process on the host can reach Keycloak's
  administration at the published port with that password, change either realm and mint
  tokens the stack's Core treats as admin; nothing outside the stack is reachable that way.
  Set `CORE_BIND` to a wider address only on a network you trust, and `down` the stack when
  you are done.
- **Core version.** `CORE_VERSION`, default `0.51.2`.
- **Issuer.** `http://keycloak:8900/realms/dial`, the same string inside the stack. The
  gateway profile sets `IDP_ISSUER` to that and `IDP_BACKCHANNEL_BASE_URL` to the same
  origin.
- **Credentials.** The realm exports hold test-only dummy values, and the Keycloak
  administrator password is a fixed fake in the compose file; `up` copies it into `.env` for
  the provisioning script.
- **Joining the gateway's compose project.** `up` prints the line
  `DIAL_COMPOSE_NETWORK=dial-mcp-gateway-test_default` to put in `.env`.
- **Tests.** In the devcontainer: `scripts/core.sh up`, then
  `CORE_URL=http://core:8080 pytest -m core`. Without `CORE_URL` the `tests/core/` directory
  is skipped. The tests start the gateway from the working tree for the session, register
  the OAuth-protected toolset in Core, and drive both logins (the `dial` realm's and the
  `upstream` realm's) over HTTP with no browser. They cover Core's trust of the gateway's
  keys, discovery and dynamic registration, and the full sign-in through to `tools/list`.
