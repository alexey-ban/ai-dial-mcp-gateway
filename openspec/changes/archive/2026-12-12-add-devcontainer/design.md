# Design — the development container

## Context

See `proposal.md`, "Why". The three files under `.devcontainer/` are committed. As
committed today:

- **`Dockerfile`** builds on `python:3.12-slim`; copies Node from `node:26-slim` and
  Trivy from `aquasec/trivy:0.77.0` (while an unused `TRIVY_VERSION` is declared);
  installs Claude Code and OpenSpec with an unversioned `npm install -g`; downloads `gh`
  with no checksum check; pins `uv` 0.11.0 through `pip`; creates `node` (uid 1000, home
  `/opt/dev-home`, passwordless `sudo`); sets `UV_PROJECT_ENVIRONMENT=.venv`, which puts
  the virtualenv in the checkout.
- **`devcontainer.json`** bind-mounts the workspace and, read-write, `~/.claude`,
  `~/.claude.json`, and `~/.agents`; a named volume covers the rest of the home; adds
  `host.docker.internal` and `keycloak` as `host-gateway` aliases; unsets
  `SSH_AUTH_SOCK`; points the editor's interpreter at the workspace virtualenv.
- **`post-create.sh`** sets an optional git identity and `gh auth setup-git` from
  environment values; rewrites a GitHub SSH `origin` to HTTPS in the checkout's
  `.git/config`; runs `uv sync --all-extras`; seeds `.env` when `[ -e .env ]` is false.

`AGENTS.md` (new, at the repository root) is the practical guide for agents and
contributors; its "Devcontainer" section describes the container.

Constraints, not choices:

- The leak check flags `/home/<name>` as a personal path, so the home is outside `/home`.
- The compose-boot gate and the Core, Redis, and Keycloak test stack need a Docker daemon.
- The editor (VS Code Dev Containers) copies the host's git configuration into the
  container home and installs a git credential helper that relays to the host's
  credential store, whatever the committed definition says. Both were observed in a
  running container. Only the editor's user settings turn them off.
- The checkout is shared with the host, which may be Windows with its own virtualenv in
  the checkout and Docker and Trivy in WSL2.

## Goals / Non-Goals

**Goals:** one-step toolchain for every gate except the Docker-dependent ones; the
container holds only what it needs (no secret in the image, four host paths, no daemon,
no SSH agent); reproducible builds (once-declared full pins, a frozen install that never
rewrites the lock); no write to host-side checkout state other than seeding an absent
`.env`; an honest record of what the boundary does and does not protect.

**Non-Goals:** the container as a sandbox against the host (it is not one: DT-EP8-6,
RES-26); Docker-dependent work inside; digest pins (RES-29); egress restriction or
resource limits (RES-30, RES-31); architectures other than amd64 (the `gh` download names
`linux_amd64`); any gateway, router, compose, or Core change.

## Decisions

**D1 — No Docker socket and no Docker CLI.** Whoever holds the socket holds host root (a
privileged container bind-mounting `/`). Rejected: mounting the socket; Docker-in-Docker
(needs `--privileged`, the same thing); rootless Docker inside (a second daemon for a gate
that runs fine on the host). Cost: the compose-boot gate and the test stack are host
steps, which the documentation states (M53).

**D2 — The home is `/opt/dev-home`.** A path outside `/home` carries no person's name in
the committed mount targets and docs, and needs no leak-check waiver.

**D3 — Four host mounts, `~/.agents` read-only.** The workspace (read-write);
`~/.claude` and `~/.claude.json` (read-write: Claude Code writes its sessions, state, and
refreshed credentials there, so a read-only mount breaks it); `~/.agents` (read-only:
Claude Code only reads skills, and a writable mount would let a process inside plant a
skill the host later runs). A named volume holds the rest of the home, so rebuilds keep
history, caches, the editor server, and the virtualenv. Why: Claude Code inside uses the
developer's sign-in with no second login. Cost: the container reads all four and writes
three (DT-EP8-4, DT-EP8-6). Installing a skill from inside the container fails by design;
it is done on the host. Rejected: a separate sign-in inside (doubles account state and
still puts a credential inside); mounting the whole home (exposes `~/.ssh`, cloud
credentials, other repositories). Claude Code keys project state by the working
directory's path, which differs between the host checkout and
`/workspaces/<repository-folder>`; a one-time copy of
`~/.claude/projects/<host-encoded-path>` carries history across (documented, M53).

**D4 — Two host aliases to `host-gateway`.** A host-run test stack is reachable under
the names its configuration carries — chiefly the identity provider's issuer, which a
token's `iss` pins — so one `.env` serves both sides. The aliases add names, not reach:
the default network already reaches the host gateway address; loopback-bound host
services stay unreachable. The container reads the developer's own `~/devcontainer.env` (git identity, `GH_TOKEN`)
through `--env-file`, as the sibling repositories do. The file must exist, even empty, or
container creation fails; that one-time preparation is documented, and the file lives
outside the workspace so it is never committed.

**D5 — Non-root `node` (uid 1000) with passwordless `sudo`.** uid 1000 keeps the
developer's ownership on bind-mounted files. Passwordless `sudo` follows the sibling
repositories' container pattern and allows ad-hoc system packages. Root inside is not
host root (D1, no privileged mode, no added capability); every credential inside is
already readable as `node`; root adds tool tampering and persistence until rebuild
(DT-EP8-9, RES-28). Dropping `sudo` is RES-28's re-open path.

**D6 — `.env` seeded from placeholders only, never overwritten.** Copy `.env.example`
only when no `.env` entry exists (`-e` and `-L` both false). Today's `-e`-only test is
false for a dangling symlink, so `cp` writes through the link to its target; the fix adds
`-L`.

**D7 — Install from the committed lock, unchanged.** `uv sync --frozen --all-extras`
from a `uv` that reads the lock as written. `uv.lock` carries every artifact's hash; it
is the Python supply-chain control only if installed as committed. Today the setup runs
without `--frozen` from `uv` 0.11.0, which rewrote the newer lock (`revision` 5 to 3, and
the project version) in the working tree. `--frozen` installs the lock's set without
re-resolving or writing. It was chosen over `--locked` because the repository's committed
lock has recorded the project as `0.1.0` while `pyproject.toml` says `0.0.0` since the
first commit, so `--locked` fails the setup on a clean checkout; the lock's drift is a
repository defect for the dependency gates, not a setup failure. The hash-checked
install, which is the control, is the same under both.

**D8 — Every version pinned in full, declared once.** Base image, copied-from images
(Node, Trivy, as named stages `FROM <image>:${VER} AS <name>`, since `COPY --from` does not
expand an `ARG`), `gh`, `uv`, and both npm CLIs, as `ARG`s before the first `FROM`; the
`gh` tarball checked against the release's `checksums.txt` before extraction. Today: the
npm CLIs install `latest` (two packages and their trees, whatever was published last);
`TRIVY_VERSION` is unused beside a hard-coded tag; the Python and Node tags float; `gh` is
unverified. Current releases at authoring time: `@anthropic-ai/claude-code` 2.1.341,
`@fission-ai/openspec` 2.3.0, Python 3.12.16, Node 26.13.1, re-checked at apply time. A
pin fixes the build, not a later self-update; the global install is root-owned, so a
self-update as `node` cannot write it without `sudo`. Digest pins are deferred (RES-29):
stronger, but a refresh chore this change does not take on.

**D9 — Identity from the environment; SSH-to-HTTPS as a container-global rule.**
`GIT_USER_NAME`, `GIT_USER_EMAIL`, and `GH_TOKEN` are read only when set; `gh auth
setup-git` reads `GH_TOKEN` from the environment, never argv, and writes its helper to
the global configuration in the home volume. The image has no SSH client, so a GitHub SSH
`origin` cannot fetch. The setup writes `git config --global
url.https://github.com/.insteadOf git@github.com:` instead of rewriting `origin`: the
rule lives in the home volume and the host checkout's `.git/config` is never modified.
Rejected: rewriting `origin` in the checkout (changes the host's remote behind its back).

**D10 — The compose-boot gate does not apply.** No compose file, service image, or
router or gateway configuration changes, and the container cannot run the gate (D1). The
image build and in-container checks (task 3.1) are this change's boot proof.

**D11 — The virtualenv lives in the home volume.** `UV_PROJECT_ENVIRONMENT=/opt/dev-home/venv`,
its `bin` on the `PATH` (both image `ENV`), and `python.defaultInterpreterPath` set to
`/opt/dev-home/venv/bin/python`. Why: a Linux virtualenv in a checkout shared with a
Windows host replaces the host's, and the host's replaces it. Rejected: keeping `.venv`
in the checkout with a "one side owns it" rule (a convention that breaks silently). The
host's own virtualenv in the checkout, and `CLAUDE.md`'s Windows/WSL toolchain lines that
describe it, are untouched.

**D12 — The documentation carries what the definition cannot enforce.** The editor's
credential forwarding and git-config copy are editor user settings; the committed
definition cannot turn them off. The documentation recommends turning forwarding off by
default, by its exact setting name, verified at apply time (task 2.2); pushes then go
through `gh auth login` inside the container (token in the home volume) or a
repository-scoped `GH_TOKEN`. The operating rules live in `docs/local-environment.md`
(reference) and `AGENTS.md` (the practical guide for agents and contributors).
`CLAUDE.md` is the maintainers' rule set for the spec-first loop and is not amended; its
Windows/WSL lines remain correct for Windows hosts.

## Risks / Trade-offs

- Host-executed configuration in the read-write mounts → not mitigated by the container;
  RES-26; documented as "not a sandbox". `~/.agents` read-only narrows it.
- Tool credentials reachable inside → bounded by the mount set and the documented
  forwarding opt-out, which is not enforceable from the definition; RES-27.
- Passwordless `sudo` → bounded by no daemon and no privileged mode; RES-28.
- Mutable tags → full pins plus the `gh` checksum; RES-29.
- Unrestricted egress and reach to all-interfaces host services → RES-30.
- No resource limits → RES-31.
- A container created before this change left a Linux `.venv` in the checkout → the
  migration removes it once.

## Migration Plan

1. Rebuild after the fix tasks land; the named home volume is kept. The first setup
   creates `/opt/dev-home/venv`.
2. Delete a `.venv` that an earlier container created in the checkout; on a Windows host,
   recreate the host's own virtualenv there afterwards. If an earlier setup rewrote
   `origin` to HTTPS, restore the host's preferred URL once with `git remote set-url`.
3. Copy `~/.claude/projects/<host-encoded-path>` to the container-encoded name once (D3).
4. **Rollback.** Revert the `.devcontainer/` and documentation edits together.

## Security impact analysis

Authored with the `security-analysis` skill against `docs/security-analysis.md`; the
taxonomy and control categories are the vendored operator's
(`docs/background/instructions/threat-modeling.md`).

### 1. Change description

**Business.** A contributor opens the repository in a development container and gets the
full toolchain in one step; Claude Code inside uses the developer's existing sign-in.

**Implementation shape.** Three committed files under `.devcontainer/` — an image from
pinned public images and releases; a definition with four host mounts (one read-only),
two host aliases, and no SSH agent; a first-run script doing optional identity setup, a
container-global SSH-to-HTTPS git rule, a frozen install into a home-volume virtualenv,
and `.env` seeding — plus the contributor documentation (`AGENTS.md`,
`docs/local-environment.md`). `AGENTS.md` is read by coding agents as guidance, so its
content reaches agents the same way any committed file does, through the review gates.
No gateway endpoint, grant, held credential, or runtime component is added.

### 2. Surface scope

The change **adds a surface**: development-time tooling, not a runtime surface of the
gateway. **EP8 — the development container**, enumerated completely. **TB10** is the
container's processes (toolchain, the editor's remote server, any coding agent) plus what
they reach through mounts, environment, editor-forwarded channels, and network. EP8's
sub-surfaces: build inputs; first-run setup; host bind mounts; editor-forwarded channels
(the git credential helper, the editor's IPC sockets); network (aliases, egress);
in-container privilege (`sudo`); the coding agent's input stream; the named home volume;
container resources.

**Untouched:** EP1–EP7 (OAuth and discovery, CIMD fetch, browser callbacks, signing-key
custody, Core and IdP calls, the router, the DCR store); no file they are built from
changes; covered by §4.

**Existing assets met.** The workspace `.env` holds the local development values of A1
(signing key), A12 (Keycloak admin and test-user credentials), A16 (custody key), and A18
(IdP client secret). A host-native setup exposes it to every process of the developer's
user; the container relocates that exposure rather than widening it (DT-EP8-7).

**New assets.**

- **A19 — Claude Code credentials and state** (OAuth credentials, settings, hooks, MCP
  server definitions, plugins, transcripts, skills). C high, I high, A low. Footprints:
  `~/.claude` and `~/.claude.json` read-write and `~/.agents` read-only in TB10.
- **A20 — git-host credentials** (the host credential store reachable through the
  editor's forwarded helper; `GH_TOKEN`; the container's `gh` configuration). C high,
  I high (they can push to the public repository), A low. Footprints: the host store on
  request from TB10; the container environment; the home volume.
- **A21 — integrity of the checkout's host-executed configuration** (`.git/config`,
  `.git/hooks`, the repository's `.claude/`, what is committed and pushed). C low, I high,
  A low. Footprint: the workspace mount, shared by host and TB10.

**New attacker class — 9: supply-chain code and a prompt-injected coding agent inside
the developer's tooling** (a malicious or compromised npm, PyPI, or image publisher; an
agent steered by hostile content it read), running with the developer's in-container
permissions.

### 3. Impact level — Medium (decided)

**Not high:** no gateway runtime surface changes; no production secret is in reach; the
`.env` values are local-instance values; the container keeps `~/.ssh`, the rest of the
home, and other repositories out; there is no route to the daemon.

**More than low:** TB10 holds A19 read-write and can obtain A20 through a channel the
editor installs on its own, which reaches a public repository; root is one passwordless
`sudo` away; the read-write mounts carry host-executed configuration, so a compromise
inside reaches the host user on the next host-side Claude Code or git command — and
running agents with prompts bypassed "because it's a container" is a realistic mis-use;
the build today installs two unpinned npm packages.

**Security review depth: medium.** Claims to falsify: (1) no route to a daemon or host
root other than RES-26's host-executed configuration; (2) the image carries no
credential; (3) the setup writes no credential into the workspace, never rewrites `.env`,
`uv.lock`, or `.git/config`, and creates no virtualenv in the workspace.

### 4. Invariant ruling table

| # | Invariant | Ruling | Reason |
| --- | --- | --- | --- |
| 1 | The upstream credential never leaves Core | Preserved | No flow, Core call, or runtime component changes; the container holds no upstream credential, and its reach to a host-run Core is any host process's. |
| 2 | The upstream PKCE verifier never leaves Core | Preserved | Untouched; nothing reads Core state. |
| 3 | Per-user credential isolation | Preserved | No per-user runtime surface touched; the container is one developer's tooling. |
| 4 | DIAL authorization applies to every toolset call | Preserved | Data path, router, and Core configuration unchanged. |
| 5 | No credential in logs, argv, or error messages | Preserved | No credential on a command line (`gh auth setup-git` reads the environment); no gateway log line added. Agent transcripts are a development-tool record outside the gateway's logs, priced as DT-EP8-12. |
| 6 | No hardcoded credentials in the repository | Preserved | The image carries none; `.env` is seeded from placeholders, stays gitignored, and the leak check's tracked-env rule blocks a forced add; host paths are named only through `${localEnv:HOME}`. |
| 7 | The signing key is treated as IdP-grade secret material | Preserved with a disclosed bound | The local key in the workspace `.env` is readable in TB10, as by every host process of the developer's user. Bound: the local key only, never a deployment's (RES-27). Still never committed, never logged, rotatable. |

### 5. Threat table — EP8

Every leaf was considered (Spoofing of caller's identity, Bypass Authorization, Resource
Consumption, Crashing, Injection, Eavesdropping, Spoofing of the target); each has at
least one row. Exfiltration over egress has no leaf; it is filed by gain under DT-EP8-4,
-5, and -7 (§9.2).

| Attack surface entry point | Attack type category (full path) | Attack type name | Target sensitive footprint | Compromised | Attack type description |
| --- | --- | --- | --- | --- | --- |
| EP8 build inputs — **DT-EP8-1** | Injection | Build-time supply-chain substitution | Every TB10 process; through it A19, A20, A21 | C, I | A compromised publisher, malicious release, or re-pushed tag among the build's inputs (npm CLIs, base and copied-from images, `gh`, `uv`) puts attacker code into the image, which runs in every container with the mounted credentials in reach. Today two npm packages install `latest`, two tags float, and `gh` is unverified. |
| EP8 first-run setup — **DT-EP8-2** | Injection | Setup-time Python dependency substitution | TB10 processes; A21 (`uv.lock`) | I | An install that re-resolves (no `--frozen`) may re-resolve, installing a newly published malicious version that satisfies a `pyproject.toml` range; the rewritten lock may be committed unnoticed. |
| EP8 coding agent's input — **DT-EP8-3** [mis-use] | Injection | Prompt-injected agent runs attacker commands | TB10 processes; A19, A20, A21, `.env` values | C, I | An agent reads hostile content (a page, an issue, a dependency's files, a fixture) and runs what it is steered to, with exactly the permissions granted. Developers commonly bypass prompts in a container believing it isolates the host; it isolates only as far as DT-EP8-6 allows. |
| EP8 Claude Code state mount — **DT-EP8-4** | Use Control Misconfiguration → Elevation of Privilege → Spoofing of caller's identity | Claude Code credential theft from the mounted state | A19 (`~/.claude`, `~/.claude.json`) | C | Any TB10 process (DT-EP8-1, -2, -3) reads the Claude Code credentials and sends them out over open egress; the attacker uses the account's quota, organization access, and transcripts. |
| EP8 editor-forwarded channel — **DT-EP8-5** | Use Control Misconfiguration → Elevation of Privilege → Spoofing of caller's identity | Git-host credential harvest through the forwarded helper | A20 (host credential store; the container's `gh` configuration) | C, I | The editor's own credential helper relays to the host store; any TB10 process runs `git credential fill` for any git host the store holds and pushes as the developer, to the public repository or anywhere the credential reaches. A `gh auth login` token in the home volume is readable the same way. (`GH_TOKEN` in the environment is DT-EP8-12.) |
| EP8 read-write mounts of host-executed configuration — **DT-EP8-6** | Injection | Host code execution through host-executed configuration | The host user's environment (TB5/TB1); A19; A21 | I | A TB10 process writes a `~/.claude` settings hook or plugin, a `~/.claude.json` MCP server command, a `.git/hooks` file, a `.git/config` key that names a command (`core.hooksPath`, `core.fsmonitor`), or the repository's `.claude/` settings; the host runs it as the developer on the next host-side Claude Code session or git command. Needs no root and no breakout. `~/.agents` is read-only, so skills are not a vector. |
| EP8 workspace mount (`.env`) — **DT-EP8-7** | Use Control Misconfiguration → Elevation of Privilege → Spoofing of caller's identity | Local development secrets read from `.env` | Local values of A1, A12, A16, A18 | C | A TB10 process reads `.env`: the local signing key mints any identity the local Core trusts; the Keycloak admin credential administers the local realm. A reused shared or deployment value turns this into a real leak. |
| EP8 `.env` seeding and workspace — **DT-EP8-8** [mis-use] | Use Control Misconfiguration → Elevation of Privilege → Spoofing of caller's identity | `.env` committed and published | `.env` values, made public | C | A developer or agent force-adds `.env` or edits `.gitignore` and pushes to the public repository, whose history is permanent. The setup behaves correctly; the misuse uses the workspace as permitted. |
| EP8 in-container privilege — **DT-EP8-9** [mis-use] | Use Control Misconfiguration → Elevation of Privilege → Bypass Authorization | Passwordless `sudo` to root inside | The image's tools and system libraries; gate-result integrity | I | Any `node` process becomes root and replaces `trivy`, `gh`, Node, or libraries the virtualenv tools load, so gates report green on code they did not scan, until rebuild. Mis-use shape: ad-hoc unpinned `sudo` installs drifting the container from the pinned image. |
| EP8 network (host gateway) — **DT-EP8-10** | Use Control Misconfiguration → Elevation of Privilege → Bypass Authorization | Reach into host-local services | Host services on the bridge address or all interfaces (the test stack's Keycloak admin console, Core, a local database) | C, I | Services assuming only the developer reaches them — published compose ports bind all interfaces by default — answer TB10 at the gateway address the aliases name; a compromised process uses `.env` credentials (DT-EP8-7) against their admin surfaces. |
| EP8 network (`keycloak` alias) — **DT-EP8-11** | Interception → Spoofing of the target (Man in the middle) | Host-port impersonation behind the `keycloak` alias | Identity-leg traffic of container-run scripts and tests (A2-shaped tokens, local admin calls) | I | Whatever holds the expected host port — the real stack or a process that took it while the stack was down — answers as the identity provider; plain-http helper scripts send it admin credentials and trust its answers. |
| EP8 environment and transcript store — **DT-EP8-12** | Interception → Eavesdropping | Credential capture from the environment and agent transcripts | `GH_TOKEN` and remote-environment values; secrets an agent read (A19 transcripts) | C | A set `GH_TOKEN` is in every TB10 process's environment and in `docker inspect` on the host; an agent that reads `.env` or a token file records it in a transcript that persists on the host through `~/.claude`; plain-http calls to the host-run stack cross the bridge network. |
| EP8 named home volume — **DT-EP8-13** | Injection | Persistence in the home volume across rebuilds | Every future container's processes | I | Code that once ran in TB10 writes `~/.bashrc`, a `~/.local/bin` shim, a cache entry, the editor server's extensions, the global git configuration, or the virtualenv; a rebuild keeps the volume, so the implant runs again in the clean image. |
| EP8 container resources — **DT-EP8-14** | Use Control Misconfiguration → Denial of Service → Resource Consumption | Unbounded container resource use | Host and host-run test stack availability | A | No memory, CPU, or PID limit: a runaway test, fork loop, or hostile dependency exhausts the host. |
| EP8 setup writes to shared checkout state — **DT-EP8-15** | Use Control Misconfiguration → Denial of Service → Crashing | Setup breaks the host side's toolchain and remote | A21 (`.git/config` `origin`, `uv.lock`); the host's virtualenv in the checkout | A, I | The checkout is the host's. A setup that builds a Linux virtualenv in it replaces a host virtualenv of another platform; one that rewrites `origin` changes the host's remote; one that rewrites the lock changes a committed file (DT-EP8-2). Each is correct inside the container and breaks the host side. |

### 6. Mitigations per threat — the eight categories

Homes: **spec** = `specs/devcontainer/spec.md` (the named requirement); **files** = the
committed `.devcontainer/` files; **docs** = `docs/local-environment.md` and `AGENTS.md`
(M53, itself a spec requirement); **ext** = outside the repository (provider, forge,
editor, host), owner named. Repo-side owner: the repository; editor- and host-side owner:
the developer. "n/a" names the threat-specific property that defeats the category.

| Threat | 1 Reduce Attack Surface | 2 Isolation | 3 Authentication | 4 Authorization | 5 Data Protection | 6 Anti-Injection | 7 Anti-DoS | 8 Detective |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| DT-EP8-1 | Only the tools the gates use; no Docker CLI, no SSH client (spec: pinning, daemon) | Bounding: runs in TB10, which sees four host paths (spec: mounts); the way out is DT-EP8-6 | `gh` checksum (spec: pinning); TLS to the registries; content authentication by digest is RES-29 | n/a: the build has no principal; a publisher's right to publish is the registry's (ext) | Image holds no credential or project file (spec: image), so build-time code finds nothing | Full pins replace `latest`; a pin moves only by a reviewed edit (spec: pinning) | n/a: the axis is execution; a failed download fails the build, the safe outcome | Version check against pins (task 3.1); review gates read pin changes; CI's SCA scan (M54) |
| DT-EP8-2 | Install exactly the lock's set (spec: lock) | Bounding, as DT-EP8-1 | Lock hashes checked per artifact by a frozen install | n/a: the install runs as `node` into its own virtualenv; no authority decision in the path | n/a: integrity of installed code; nothing confidential at install time | `--frozen` never re-resolves; `uv` reads the lock as written (spec: lock) | n/a: a drifted lock is reported by the dependency gates, not refused at setup | `git diff --exit-code uv.lock` (spec scenario); `pip-audit`; review sees lock changes |
| DT-EP8-3 | Docs: not a sandbox, prompts stay on (spec: documentation) | Bounding: the agent's reach is TB10's, not the whole home (RES-26 states the limit) | n/a: the agent acts under the developer's valid identity; it forges nothing | Agent harness permissions, kept on (ext: the developer's Claude Code settings; docs) | Bounding: no production secret mounted; `.env` is local (RES-27) | n/a at repository level: injection is a property of the agent and its inputs; the operating rule is the control | n/a: harm is what it runs, not volume (volume is DT-EP8-14) | Transcripts record every command; review gates read committed changes |
| DT-EP8-4 | Only the Claude Code paths, not the home (spec: mounts) | n/a: Claude Code inside must read and refresh them (D3); accepted, RES-27 | Bounding: sessions revocable at the provider (ext) | n/a: what the account may do is its own settings (ext) | n/a: Claude Code stores the credential in the mounted file; the repository cannot encrypt it | n/a: a file read, no interpreter crossing; the preceding execution is DT-EP8-1/-2/-3 | n/a: one read takes it | Provider's session and usage records (ext); nothing in TB10 records a read. RES-27 |
| DT-EP8-5 | No SSH agent, no SSH client, `GH_TOKEN` unset by default (spec: mounts, identity); docs recommend forwarding off by its verified setting name (spec: documentation; check: task 2.2) | n/a from the definition: the editor installs the helper; turning it off is an editor user setting, not enforceable from committed files (ext: the developer) | Bounding: a repository-scoped token limits a harvest (docs) | Bounding: branch protection and review on the public repository (ext: maintainers) | Setup writes no token into the workspace, none on argv (spec: identity) | n/a: the helper is used as designed; no interpreter crossing | n/a: one request yields the credential | Forge audit log (ext); review gate on every change. RES-27 |
| DT-EP8-6 | `~/.agents` read-only takes skills out (spec: mount modes); the rest is the minimum Claude Code needs (spec: mounts) | n/a for `~/.claude`, `~/.claude.json`, workspace: Claude Code and development must write them; with no daemon or privileged mode this is the only way out (spec: daemon) | n/a: the host runs its own configuration with no credential check | n/a: the host applies no authority check to its own configuration | n/a: integrity of executed configuration, not disclosure | n/a at repository level: neither Claude Code's settings nor git verify origin; docs: treat the container agent as a host agent, review hooks and server definitions after an incident | n/a: execution, not volume | `git status`/review surface committed `.claude/` changes; `.git/hooks`, `.git/config`, `~/.claude` hooks are untracked and undetected. RES-26 |
| DT-EP8-7 | Setup seeds placeholders only; image has no `.env` (spec: seeding, image) | n/a: `.env` sits at the checkout root because the stack and scripts read it there | n/a: reading needs only the container user, who owns the workspace | n/a: file permissions cannot exclude the user from its own workspace | Bounding: local values only; repo rules keep deployment values out (§4 row 7) | n/a: a read | n/a: one read | Local instance's logs of admin use (ext). RES-27 |
| DT-EP8-8 | `.env` gitignored; setup never writes a real `.env` (spec: seeding) | n/a: the commit is made in the developer's own checkout, the boundary the misuse uses | n/a: the push is the developer's own, authenticated as designed | Bounding: branch protection and review (ext: maintainers) | A just-seeded `.env` holds only the committed placeholders | n/a: no interpreter in the path | n/a: a single commit, not volume | Leak check's tracked-env and secret-shape rules in the static tier and CI (spec: leak check). Mitigated |
| DT-EP8-9 | No socket, privileged mode, or added capability, so root is bounded to the container (spec: daemon) | Root's writes land in the container layer, discarded on rebuild | n/a by choice: `sudo` is passwordless (D5) | n/a while passwordless; re-open path: drop `sudo` (RES-28) | n/a: root reads nothing `node` cannot | n/a: a privilege grant used as permitted | n/a beyond DT-EP8-14 | Gates of record outside the container (M54); version check on a fresh image (task 3.1). RES-28 |
| DT-EP8-10 | Two aliases, no others (spec: aliases); docs: bind host services to loopback | Bounding: loopback-bound services unreachable; no compose network joined | The test stack's own authentication still applies; reachable credentials are local | The test stack's own authorization, unchanged | n/a: the reachable services hold local test data | n/a: reach is not an interpreter crossing | n/a beyond DT-EP8-14 | Host services' access logs (ext). RES-30 |
| DT-EP8-11 | One alias, mapped only to the host gateway (spec: aliases) | n/a: the alias exists to cross into the host | The gateway pins the issuer and validates against the published key set, so no forged token is accepted; plain-http admin scripts do not authenticate the target, within the local shape's existing interception residuals | n/a: the gain is what the client sends, not an authority decision | Bounding: credentials sent are local values | n/a: no interpreter crossing | n/a: impersonation, not volume | Scripts fail when the answer is not the expected realm. RES-30 |
| DT-EP8-12 | No credential in the definition's environment; `GH_TOKEN` optional; docs prefer `gh auth login` inside (spec: identity, documentation) | n/a for transcripts: part of the mounted `~/.claude` by design | n/a: reading one's own environment needs no credential | n/a: every TB10 process is the one user | Setup writes no token into the workspace (spec: identity); docs: do not have an agent print `.env` or token files | n/a: no interpreter crossing | n/a: capture, not volume | None automated. RES-27 |
| DT-EP8-13 | The volume holds only the home's non-mounted remainder | Per repository (`ai-dial-mcp-gateway-home`), not shared with other containers | n/a: the user writes its own home; no credential check exists to apply | n/a: `node` owns its home | n/a: integrity of startup files | Recovery: delete the volume with the rebuild (docs) | n/a: persistence, not volume | None automated. Bounded by the documented recovery; RES-26's class |
| DT-EP8-14 | n/a: the threat is a missing limit, not added surface | Not applied: no `--memory`, `--cpus`, `--pids-limit` (RES-31) | n/a: exhaustion needs no identity | n/a: no authority decision governs resource use | n/a: availability only | n/a: no interpreter crossing | Developer stops the container; host controls apply (RES-31) | Host resource monitoring (ext) |
| DT-EP8-15 | Setup writes only an absent `.env` in the checkout: lock never rewritten (spec: lock); virtualenv in the home volume (spec: virtualenv); SSH-to-HTTPS as a global rule (spec: git configuration) | The setup's state is in the home volume, not the shared checkout (spec: virtualenv, git configuration) | n/a: the setup's writes need no credential | n/a: one user owns both sides' files | n/a: availability and integrity of host state, not disclosure | n/a: no interpreter crossing | `--locked` fails instead of rewriting (spec: lock) | Spec scenarios: lock diff, `.git/config` byte-identical, no `pyvenv.cfg` in the checkout, host `.venv` unchanged (task 3.1). Mitigated |

### 7. Grouped mitigations (the analysis's result)

1. **M46 — Image hygiene and pinning.** No credential or project file in the image; the
   `.devcontainer/` directory as the only build context; every image and tool at its full
   version, declared once (both npm CLIs included); the `gh` archive checksum-checked.
   Home: spec (image, pinning requirements); files (`Dockerfile`). Addresses DT-EP8-1;
   DT-EP8-9 as bounding (a rebuild restores the tools).
2. **M47 — No daemon reach.** No runtime socket, no Docker CLI, no privileged mode, no
   added capability. Home: spec (daemon requirement). Addresses DT-EP8-6 and DT-EP8-9 as
   bounding: root inside is not host root, and the only way out is RES-26's.
3. **M48 — The minimal reach set.** Exactly four host bind sources, `~/.agents` read-only;
   the named home volume; no SSH agent; the one developer-owned env-file outside the workspace; exactly two host aliases.
   Home: spec (mounts, mount-modes, aliases requirements). Addresses DT-EP8-6 (skills removed),
   and DT-EP8-4, -5, -7, -10, -11 as bounding.
4. **M49 — The frozen install.** `uv sync --frozen --all-extras` against the hashed lock,
   from a `uv` that reads it as written. Home: spec (lock requirement). Addresses DT-EP8-2;
   DT-EP8-15 for the lock.
5. **M50 — `.env` seeding discipline.** Placeholders only, never overwritten, never
   through a symlink; with the existing `.gitignore` entry and the leak check's
   tracked-env rule. Home: spec (seeding, leak-check requirements); existing repo
   controls. Addresses DT-EP8-8; DT-EP8-7 as bounding.
6. **M51 — Non-root default user.** `node`, uid 1000, home `/opt/dev-home`, `sudo`
   disclosed. Home: spec (non-root requirement). Precondition for DT-EP8-9 being a mis-use
   rather than the default.
7. **M52 — Identity from the environment only.** No token in the workspace or on argv;
   nothing configured when unset. Home: spec (identity requirement). Addresses DT-EP8-5,
   DT-EP8-12.
8. **M53 — The devcontainer operating rules.** What runs inside and on the host; not a
   sandbox, prompts stay on; the virtualenv outside the workspace; the mount modes; the
   two aliases; editor credential forwarding recommended off by default, by its verified
   setting name, with `gh auth login` or a scoped `GH_TOKEN` to push; binding host
   services to loopback; the volume-delete recovery; the one-time project-state copy;
   gate evidence of record not from container tools alone; `CLAUDE.md`'s Windows/WSL lines
   unchanged and correct for Windows hosts. Home: spec (documentation requirement); docs
   (`docs/local-environment.md`, `AGENTS.md`); the editor-setting part is an apply-time
   check (task 2.2) and is not enforceable from the definition (ext: the developer).
   Addresses DT-EP8-3, -5, -6, -10, -12, -13.
9. **M54 — Gates of record run outside the container.** CI (the leak check, the SCA scan)
   and the independent review gates read the diff, not container tool output. Home:
   existing repo and CI controls. Addresses DT-EP8-9; DT-EP8-1 and -2 as detective.
10. **M55 — Shared-checkout non-interference.** The setup's state lives in the home
    volume: the virtualenv at `/opt/dev-home/venv`, the SSH-to-HTTPS rule in the global
    git configuration; the checkout's `.git/config` and any host virtualenv are never
    modified. Home: spec (virtualenv, git-configuration requirements); files. Addresses
    DT-EP8-15.

**Dispositions.** Mitigated: DT-EP8-2 (M49), DT-EP8-8 (M50), DT-EP8-15 (M49, M55);
DT-EP8-1 mitigated by M46 with its digest remainder accepted as RES-29. Accepted as
disclosed residuals: DT-EP8-6 and DT-EP8-13 → RES-26; DT-EP8-4, -5, -7, -12 → RES-27
(DT-EP8-3 bounded by RES-26 and RES-27); DT-EP8-9 → RES-28; DT-EP8-10, -11 → RES-30;
DT-EP8-14 → RES-31.

### 8. Threat-model delta

Landing in `docs/threat-model.md` waits on gap-list item (b) (§9.2); if development
tooling is ruled out of that document, the same entries land in the document the ruling
names.

- **Scope.** One sentence: the model also records the project's development container as
  a development-time trust boundary (TB10, EP8), judged on the developer's workstation,
  not in any deployment.
- **§4 Assets.** New A19, A20, A21 (§2). A1, A12, A16, A18 gain the footprint "the
  workspace `.env`, readable in the development container (TB10)".
- **§5 Trust boundaries.** New TB10. TB1 and TB5 gain a cross-reference: on a workstation,
  TB10 sits inside them and shares the four mounted paths.
- **§6 Attackers.** New attacker 9 (§2).
- **§7 Entry points.** New EP8 with its sub-surfaces (§2).
- **§8 Threat tables.** New "EP8 — the development container", DT-EP8-1 to DT-EP8-15.
- **§9 Mitigations.** The per-threat grid for those fifteen (§6).
- **§3 Residual register.** New entries, each in three parts:
  - **RES-26 — The container is not an isolation boundary against host-executed
    configuration** (DT-EP8-6; DT-EP8-13's class). (a) Claude Code must write its
    sessions, state, and refreshed credentials in `~/.claude` and `~/.claude.json`, and
    development must write the checkout; both carry configuration the host executes.
    `~/.agents` is read-only, so skills are excluded. (b) No daemon socket or privileged
    mode, so this is the only way out; minimal mount set (M48); operating rules say it is
    not a sandbox (M53). (c) Re-opened by any further writable host path, including
    `~/.agents` made writable; by host-side automation that runs checkout or Claude Code
    configuration without the developer starting it; by relying on the container as a
    sandbox (e.g. agents with prompts bypassed on that premise).
  - **RES-27 — The developer's tool credentials are reachable from the container**
    (DT-EP8-4, -5, -7, -12; invariant 7's bound). (a) The tools do not work without them;
    a host-native setup exposes the same set to every process of the user; `.env` holds
    local values only. (b) Only the Claude Code paths are mounted; no SSH agent; the docs
    recommend editor credential forwarding off by default, checked at apply time but not
    enforceable from the committed definition, so with the editor's default left on the
    host store stays reachable; `GH_TOKEN` optional and scopable; credentials revocable
    at their providers. (c) Re-opened by a shared or deployment credential in `.env` or a
    mounted path; by use on a shared host; by a new mounted credential path; by the
    committed definition enabling credential forwarding.
  - **RES-28 — Passwordless `sudo` in the container** (DT-EP8-9). (a) Follows the sibling
    repositories' pattern and allows ad-hoc packages; root adds tool tampering and
    persistence until rebuild, and no credential `node` lacks. (b) No socket, privileged
    mode, or added capability (M47); rebuild discards root's writes; gates of record
    outside (M54). (c) Re-opened by a privileged, socket, or capability change; by a
    root-only credential mounted; by container-only gate output taken as evidence of
    record.
  - **RES-29 — Image pins are tags, not digests** (DT-EP8-1's remainder). (a) Full tags
    plus the `gh` checksum bound the exposure to a registry-side tag mutation; a digest
    pin adds a refresh chore. (b) Once-declared full pins; review of every pin change
    (M46, M54). (c) Re-opened by a tag-mutation incident at a source registry, or by the
    image becoming a CI or release-build input.
  - **RES-30 — The container's network is unrestricted** (DT-EP8-10, -11; the egress
    DT-EP8-4, -5, -7 exfiltrate over). (a) The toolchain needs the internet (registries,
    the Claude API, the forge) and the host-run stack. (b) Aliases are names, not reach;
    loopback-bound services unreachable; the identity leg pins issuer and key set;
    plain-http test traffic stays within the local shape's interception residuals.
    (c) Re-opened by a sensitive host service bound to all interfaces, or use on a network
    exposing internal services.
  - **RES-31 — No resource limits** (DT-EP8-14). (a) Single-developer use; the developer
    is the only one affected. (b) Stopping the container; host controls. (c) Re-opened by
    use on a shared host or in an automated pipeline.
- **§10 Compromise points.** New row, the development container: gains A19 (write except
  `~/.agents`), the forwarded A20 when the editor's forwarding is on, the local values of
  A1, A12, A16, A18, write access to A21, and on the developer's next host-side command
  the host user (RES-26); not host root through a daemon, the rest of the home, or any
  deployment secret.
- **§11 Invariants.** Row 7's reason gains the workspace-`.env` bound (§4).
- **§12 Grouped mitigations.** New M46 to M55 (§7).
- **§13 Dispositions.** Fifteen new rows, as §7's disposition paragraph.
- **§14 Open questions.** None added.
- **Counts.** Threats 110 → 125 (EP8 15); entry points 7 → 8; trust boundaries 9 → 10;
  assets 18 → 21; attacker classes 8 → 9; residual records 25 → 31; grouped mitigations
  44 → 54. The at-a-glance paragraph is updated to match.

### 9. Open questions and the strict gap list

#### 9.1 Decided

1. `~/.agents` is mounted read-only (D3; spec: mount modes; narrows DT-EP8-6 and RES-26).
2. The docs recommend the editor's git credential forwarding off by default; the setting
   name is verified at apply time (D12; spec: documentation; task 2.2; RES-27).
3. SSH-to-HTTPS is a container-global `insteadOf` rule; the checkout's `.git/config` is
   never modified (D9; spec: git configuration; M55).
4. The virtualenv lives at `/opt/dev-home/venv`, outside the workspace (D11; spec:
   virtualenv; M55).
5. Impact level Medium (§3).

No design question remains open. Item (b) below needs a ruling before task 2.4.

#### 9.2 Strict gap list

- **(a) Major — the per-change input list omits the change's own files.**
  `docs/security-analysis.md` §7's per-change allowlist names the change folder but not
  the files the change adds or modifies. This change's subject (`.devcontainer/*`,
  `AGENTS.md`) is outside it and was read because the analysis cannot be done without
  it. Proposed: add "the files the change adds or modifies" to §7 and the skill, by its
  own change.
- **(b) Major — the threat model is scoped to the gateway runtime.**
  `docs/threat-model.md`'s scope and entry-point inventory describe the deployed system;
  development tooling has no place there. Proposed: the one-sentence scope extension in
  §8. Needs a ruling: that, or a separate development-environment section or document.
  Task 2.4 waits on it.
- **Minor — third-party tool facts.** The editor's git-config copy, forwarding helper,
  and IPC sockets were observed, not documented in the repository (DT-EP8-5 rests on the
  observation; task 2.2 verifies the setting). Claude Code's credential location, hook
  and MCP-command semantics, project-path encoding, and that it only reads `~/.agents`
  are facts of the tool (task 3.1 checks the last in practice).
- **Minor — default capability sets vary by engine version.** The analysis relies only on
  "no capability added".
- **Minor — CI as a detective control (M54)** was taken from the CI configuration,
  outside the allowlist.
- **Minor — taxonomy fit.** Exfiltration has no leaf (filed by gain); DT-EP8-15 sits
  under Crashing by its availability gain, loosely.

No Blocking gap.
