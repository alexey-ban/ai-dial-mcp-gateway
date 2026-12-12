# Proposal

## Why

A contributor today assembles the toolchain by hand on the host — Python and its
virtualenv, the static-gate tools, Trivy, the OpenSpec and Claude Code CLIs — and the
repo rules describe one host shape only (Windows paths, Trivy and Docker reached through
WSL). A development container gives every contributor the same toolchain in one step. It
is also the first piece of developer tooling that holds the developer's credentials
inside a container, so it adds a trust boundary the threat model must record.

The container's files are already committed under `.devcontainer/`. This change brings
them under a spec retroactively, so the spec fixes their behavior rather than drift.
Writing that spec surfaced places where the files do not meet it. The change fixes them
in the same pass.

## What Changes

- A new `devcontainer` capability spec. It fixes what the container is allowed to be:
  - The image carries no credential and no project configuration.
  - The container has no route to a Docker daemon: no socket mount, no Docker CLI, no
    privileged mode, no added capabilities.
  - The only host paths it mounts are the workspace and the three Claude Code state
    paths; `~/.agents` is read-only, and `~/.claude` and `~/.claude.json` are read-write
    because Claude Code writes its state there. The container user's home is outside
    `/home`.
  - Processes run as a non-root user.
  - Two host aliases are added, no SSH agent is forwarded, and `.env` is seeded only
    from the committed placeholders and never overwritten.
  - Python dependencies are installed from the committed lock without rewriting it, into
    a virtualenv at `/opt/dev-home/venv`, outside the workspace the host shares.
  - The setup never modifies the checkout's `.git/config`; GitHub's SSH remote form
    reaches GitHub over HTTPS through a container-global git rule.
  - Every tool version is pinned explicitly.
  - The operating rules the definition cannot enforce — chiefly turning the editor's git
    credential forwarding off — are documented in `AGENTS.md` and
    `docs/local-environment.md`.
- Fixes to the committed `.devcontainer/` files so that they meet the spec:
  - Pin the two npm-installed CLIs (Claude Code and OpenSpec) to exact versions.
    Today they install the unpinned `latest`.
  - Give each image and tool version one declaration. Today `TRIVY_VERSION` is declared
    but unused, and the Trivy and Node image tags are hard-coded.
  - Verify the `gh` release tarball against its published checksum.
  - Install Python dependencies with `uv sync --frozen` from a `uv` version that reads
    the committed lock as written. Today `postCreate` rewrites `uv.lock`.
  - Move the virtualenv from the checkout to `/opt/dev-home/venv`, on the `PATH`, with
    the editor's interpreter setting to match.
  - Replace the `origin` rewrite in the checkout with
    `git config --global url.https://github.com/.insteadOf git@github.com:`.
  - Mount `~/.agents` read-only.
  - Never seed `.env` through a symlink.
- Documentation, as tasks of this change:
  - `docs/local-environment.md` gains a "Devcontainer" section.
  - `AGENTS.md` (new at the repository root: the practical guide for agents and
    contributors) has its "Devcontainer" section kept accurate against the final files.
  - `CLAUDE.md` is not amended. It stays the maintainers' rule set for the spec-first
    loop, and its Windows/WSL toolchain lines remain correct for Windows hosts.
- Threat model: the devcontainer is recorded as a new trust boundary, a new
  development-time attack-surface entry point (EP8), the assets and the attacker class it
  involves, its threat rows, its grouped mitigations, and its disclosed residuals. Whether
  that record goes into `docs/threat-model.md`, which is scoped to the gateway runtime,
  awaits a ruling (`design.md` §9.2, item (b)).
- No change to the gateway, the router, the compose file, or any runtime surface.

## Capabilities

### New Capabilities

- `devcontainer`: the project's development container. This covers what the image
  contains and excludes, what the running container may reach on the host (mounts and
  their modes, host aliases, daemon access, forwarded agents), the identity it runs as,
  how its first-run setup treats the repository's local configuration, lock file, git
  configuration, and virtualenv, how its tool versions are fixed, and where its operating
  rules are documented.

### Modified Capabilities

None. `mcp-signin` is unchanged: the devcontainer is development-time tooling, not a
gateway behavior.

## Impact

- **Files:**
  - `.devcontainer/Dockerfile`, `.devcontainer/devcontainer.json`, and
    `.devcontainer/post-create.sh` get the fixes.
  - `AGENTS.md` is added, with its "Devcontainer" section corrected.
  - `docs/local-environment.md` gets a new section.
  - `docs/threat-model.md` (or the document the scope ruling names) gets the new entries.
- **Dependencies:** none added to the project. The image's tool versions become explicit
  pins, and moving them later is a deliberate edit.
- **Systems:** the developer workstation. The compose stack, Core, Keycloak, and the
  gateway's runtime are untouched. The compose-boot gate is not affected, because the
  compose file does not change and the container cannot run it. A container created
  before this change may have left a Linux virtualenv in the checkout; the migration
  removes it once.
- **Security:** a new trust boundary that holds the developer's Claude Code credentials
  and can reach the editor's forwarded git credential channel, with passwordless `sudo`
  inside. See the security impact analysis in `design.md`. Its impact level is
  **Medium**.
