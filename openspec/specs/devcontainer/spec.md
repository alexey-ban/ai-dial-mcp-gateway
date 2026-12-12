# devcontainer Specification

## Purpose
The project's development container gives every contributor the same toolchain: the
Python environment, the static-gate tools, Trivy, and the OpenSpec and Claude Code CLIs.
The requirements below bound what the container may hold and what it may reach on the
developer's host. The container holds the developer's tool credentials, so that reach is
a trust boundary.

## Requirements
### Requirement: The image carries no credential and no project configuration

The development image MUST NOT contain any credential, token, password, key, or local
configuration value, in a file, an environment variable, or a build argument. It MUST
NOT contain the repository's `.env` or any other project file. The image is built from
the `.devcontainer/` directory as its only build context, so no repository file outside
that directory can enter a layer.

#### Scenario: No secret-named variable carries a value in the image

- **WHEN** the built image's configured environment and build history are listed
- **THEN** no variable or build argument whose name contains `TOKEN`, `SECRET`, or `PASSWORD` carries a value, and the only `KEY`-named variable is the Python base image's `GPG_KEY`, which is the public fingerprint of the Python release-signing key and not a credential

#### Scenario: The repository's local configuration is not in the image

- **WHEN** a container is started from the built image with no workspace mount
- **THEN** no `.env` file and no repository file exists anywhere in its filesystem

### Requirement: The container has no route to a Docker daemon

The container MUST NOT mount the host's Docker socket or any other container-runtime
socket. The image MUST NOT ship a Docker or compose CLI. The container MUST NOT run
privileged or with any capability added beyond the runtime's defaults. A daemon socket
is equivalent to root on the host, so anything that needs a daemon runs on the host.

#### Scenario: No daemon socket and no Docker CLI inside

- **WHEN** a shell in the running container checks for `docker` on the `PATH` and for a socket at `/var/run/docker.sock`
- **THEN** neither exists

#### Scenario: The container definition requests no elevated runtime mode

- **WHEN** the committed `.devcontainer/devcontainer.json` and the compose files it names are read
- **THEN** none carries a socket mount, `--privileged`, `--cap-add`, or a `privileged`, `capAdd` or `cap_add` property for the workspace service

### Requirement: The container mounts only the workspace and the Claude Code state paths

The only host paths the container mounts MUST be the workspace and the developer's
`~/.claude` directory, `~/.claude.json` file, and `~/.agents` directory. Each Claude Code
path lands at the same name under the container user's home. The rest of that home MUST
be a named container volume. The only other mount MAY be a named volume holding Core's log
file, mounted read-only, so the log can be read without a container engine. It MUST NOT
forward the host's SSH agent.

#### Scenario: The mount list is exactly the allowed set

- **WHEN** the mounts the committed definition declares are listed together with the workspace mount
- **THEN** the host bind sources are exactly the workspace, `~/.claude`, `~/.claude.json`, and `~/.agents`, and the only other mounts are the named home volume and the read-only named volume holding Core's log

#### Scenario: No SSH agent reaches the container

- **WHEN** a shell in the running container reads `SSH_AUTH_SOCK`
- **THEN** the variable is unset

### Requirement: The skills mount is read-only and only the Claude Code state is writable

The `~/.agents` mount MUST be read-only: Claude Code only reads the skills it holds, and
a read-only mount keeps a process in the container from planting a skill the host later
runs. The `~/.claude` and `~/.claude.json` mounts MUST be read-write, because Claude Code
writes its sessions, state, and refreshed credentials there. The workspace mount is
read-write, because development writes the checkout.

#### Scenario: The skills mount is read-only

- **WHEN** the committed definition's `~/.agents` mount is read, and a shell in the running container tries to create a file under `~/.agents`
- **THEN** the mount carries the `readonly` option, and the write fails with a read-only file system error

#### Scenario: The Claude Code state stays writable

- **WHEN** a shell in the running container creates and removes a file under `~/.claude`
- **THEN** both succeed

### Requirement: The container's processes run as a non-root user

The container's processes MUST run as the non-root user `node` (uid 1000), whose home
is `/opt/dev-home`. Root MUST be reachable only through `sudo`. That `sudo` is
passwordless, and the threat model records it as a disclosed residual.

#### Scenario: The default user is not root

- **WHEN** a shell in the running container runs `id -u`
- **THEN** it prints `1000`, and `echo $HOME` prints `/opt/dev-home`

### Requirement: The committed devcontainer files carry no personal path

The committed `.devcontainer/` files MUST NOT carry a user-profile path. The
container user's home is outside `/home` for this reason, and host paths are named only
through the host's `HOME` variable, never as a literal. The publication leak check MUST
pass on these files with no waiver.

#### Scenario: The leak check passes with no waiver for the devcontainer files

- **WHEN** `python scripts/check_publication_leaks.py` runs on the tracked tree
- **THEN** it exits 0, and `scripts/leak-baseline.json` has no entry for any `.devcontainer/` file

### Requirement: First-run setup seeds `.env` only from the committed placeholders

On creation, the container's setup MUST create `.env` only when no `.env` entry exists
at all: no file, no directory, and no symlink, dangling ones included. It MUST create
`.env` only by copying the committed `.env.example`. It MUST NOT overwrite, edit, or
write through an existing `.env`.

#### Scenario: An absent `.env` is seeded from the example

- **WHEN** the setup runs in a workspace with no `.env`
- **THEN** a `.env` exists afterwards and is byte-identical to `.env.example`

#### Scenario: An existing `.env` is left untouched

- **WHEN** the setup runs in a workspace whose `.env` holds local values
- **THEN** the `.env` is byte-identical before and after

#### Scenario: A dangling `.env` symlink is not written through

- **WHEN** the setup runs in a workspace whose `.env` is a symlink to a path that does not exist
- **THEN** the symlink's target is not created, and the symlink is unchanged

### Requirement: First-run setup installs Python dependencies from the committed lock without rewriting it

The setup MUST install the project and all its extras exactly as the committed `uv.lock`
records them, never re-resolving a dependency range. It MUST NOT modify `uv.lock`. The
image's `uv` MUST read the committed lock format without rewriting it. A lock that has
drifted from `pyproject.toml` (a changed project version or an added dependency) is a
repository defect that the dependency gates report; the setup does not fail on it and does
not repair it.

#### Scenario: Setup leaves the lock unchanged

- **WHEN** the setup completes on a clean checkout
- **THEN** `git diff --exit-code uv.lock` exits 0

#### Scenario: A drifted lock is installed as written

- **WHEN** `pyproject.toml` declares a dependency or version the committed lock does not record
- **THEN** the setup installs the lock's set unchanged and exits 0, and `uv.lock` is unchanged

### Requirement: First-run setup leaves the checkout's git configuration unchanged

The workspace is the host's own checkout, so its `.git/config` is shared with the host.
The setup MUST NOT modify that file. The image has no SSH client, so the setup MUST make
GitHub's SSH remote form reach GitHub over HTTPS through a container-global git rule
instead: `url.https://github.com/.insteadOf git@github.com:`, written with
`git config --global`. That rule lives in the container home's named volume and never in
the checkout. The one exception is the CI configuration, which sets the environment
variable `CI`: CI neither pushes nor pulls over SSH, so the setup MUST then write no git
configuration at all, global or local, and no identity or credential helper.

#### Scenario: The checkout's git configuration is byte-identical after setup

- **WHEN** the setup runs on a checkout whose `origin` is `git@github.com:<org>/<repository>.git`
- **THEN** `.git/config` is byte-identical before and after, and `git remote get-url origin` still prints the SSH form

#### Scenario: The SSH remote resolves to HTTPS inside the container

- **WHEN** a shell in the set-up container runs `git ls-remote --get-url origin` on that checkout, and `git config --global --get url.https://github.com/.insteadOf`
- **THEN** the first prints `https://github.com/<org>/<repository>.git`, and the second prints `git@github.com:`

#### Scenario: CI setup writes no git configuration

- **WHEN** the setup runs with `CI` set and the global git configuration is compared before and after it
- **THEN** the global git configuration is unchanged, and `.git/config` is byte-identical

### Requirement: Optional developer identity comes from the container environment only

The setup MUST configure a git identity or GitHub access only from container environment
values the developer chose to set. It MUST NOT write a credential into the workspace.
It MUST NOT pass a token on any command line. When those values are unset, it MUST
configure no identity and no credential helper. A credential helper the editor installs
on its own is outside the committed definition; the documentation requirement below
covers it.

#### Scenario: No identity values set, none configured

- **WHEN** the setup runs with `GIT_USER_NAME`, `GIT_USER_EMAIL`, and `GH_TOKEN` unset, and the global git configuration is compared before and after it
- **THEN** the only entry the setup added is the SSH-to-HTTPS rule, so it added no `user.name`, no `user.email`, and no `credential.helper`

#### Scenario: A provided token never lands in the workspace

- **WHEN** the setup runs with `GH_TOKEN` set
- **THEN** no file under the workspace contains the token's value

### Requirement: Every image and tool version is pinned explicitly, once

Each base image, copied-from image, downloaded tool, and globally installed package MUST
be pinned to its full release version, never `latest`, a major-only or minor-only tag, or
an unversioned name. That includes the two npm-installed CLIs. Each version MUST be
declared once in the Dockerfile and used from there. Each downloaded release archive MUST
be checked against its publisher's checksum before use.

#### Scenario: No unpinned install in the Dockerfile

- **WHEN** the committed Dockerfile is read
- **THEN** every `FROM`, every `COPY --from`, and every `npm install`, `pip install`, and download names a full release version, and no `latest`, no floating tag such as `3.12-slim` or `26-slim`, and no bare package name appears

#### Scenario: Installed versions match the declared pins

- **WHEN** the built image's `claude --version`, `openspec --version`, `trivy --version`, `gitleaks version`, `gh --version`, `uv --version`, and `node --version` are run
- **THEN** each version equals the one the Dockerfile declares

#### Scenario: A checksum mismatch fails the build

- **WHEN** a downloaded release archive does not match its published checksum
- **THEN** the image build fails at that step

### Requirement: The container's virtualenv lives outside the workspace

The container's project virtualenv MUST live at `/opt/dev-home/venv`, in the home
volume, because the workspace is shared with a host that may keep its own virtualenv of
another platform in the checkout. The image MUST set `UV_PROJECT_ENVIRONMENT` to that
path and put its `bin` on the `PATH`; the editor's interpreter setting MUST name it.
Setup MUST NOT create a virtualenv in the workspace or modify the host's.

#### Scenario: The interpreter setting matches the virtualenv

- **WHEN** the committed definition's editor settings and the image's environment are read
- **THEN** `python.defaultInterpreterPath` is `/opt/dev-home/venv/bin/python`, and `UV_PROJECT_ENVIRONMENT` is `/opt/dev-home/venv`

#### Scenario: No virtualenv is created in the workspace

- **WHEN** the setup completes on a checkout that has no virtualenv directory
- **THEN** no `pyvenv.cfg` exists anywhere under the workspace

#### Scenario: A host virtualenv in the checkout is left alone

- **WHEN** the setup completes on a checkout that already holds the host's `.venv`
- **THEN** every file under that `.venv` is byte-identical before and after

### Requirement: The container provides the repository's toolchain

After setup, the container MUST provide the static-gate tools `ruff`, `mypy`, `bandit`,
and `pip-audit`, and the test runner `pytest`, from the home-volume virtualenv. It MUST
provide `trivy`, `gitleaks`, `openspec`, `claude`, and `gh` on the `PATH`. Every gate except those
that need a Docker daemon runs inside the container.

#### Scenario: The gate tools resolve from the home-volume virtualenv

- **WHEN** a shell in the set-up container runs `command -v` and then `--version` on each of `ruff`, `mypy`, `bandit`, `pip-audit`, and `pytest`
- **THEN** each resolves to a path under `/opt/dev-home/venv/bin`, and each `--version` exits 0

#### Scenario: The other tools answer on the PATH

- **WHEN** a shell in the set-up container runs `--version` on each of `trivy`, `openspec`, `claude`, and `gh`, and `gitleaks version`
- **THEN** each exits 0

### Requirement: The devcontainer's operating rules are documented in two places

The editor forwards a git credential channel on its own, and the container is not a
sandbox, so the repository MUST document the operating rules in a "Devcontainer"
section of `AGENTS.md` (the guide for agents and contributors) and of
`docs/local-environment.md` (the local environment's reference). `CLAUDE.md` stays the
maintainers' rule set; its host-toolchain lines describe a Windows host and stay correct.

#### Scenario: Both files carry a Devcontainer section

- **WHEN** `AGENTS.md` and `docs/local-environment.md` are read
- **THEN** each has a "Devcontainer" section

### Requirement: Each Devcontainer section names the operating rules

Each "Devcontainer" section MUST name: the virtualenv at `/opt/dev-home/venv`, outside
the workspace; no Docker daemon, socket, or CLI, so Docker-dependent gates run on the
host; the test stack's service names (`core`, `keycloak`, `workspace`) that resolve on the stack's network; turning the editor's git
credential forwarding off by default; read-only `~/.agents` and read-write `~/.claude`
and `~/.claude.json`; and that the container is not a sandbox, so prompts stay on.

#### Scenario: Each section names every operating rule

- **WHEN** each "Devcontainer" section is read against the committed `.devcontainer/` files
- **THEN** it names every item above, each claim matches the files, and it names no virtualenv path inside the workspace for the container

#### Scenario: The credential-forwarding advice names a way to push

- **WHEN** a section's credential-forwarding recommendation is read
- **THEN** it names the editor setting by its exact identifier, and names `gh auth login` inside the container or a repository-scoped `GH_TOKEN` as the way to push with forwarding off

### Requirement: The only host env-file is the developer's own, outside the workspace

The container MAY read exactly one host env-file, the developer's `~/devcontainer.env`,
named as the workspace service's `env_file`. It carries the optional git identity and `GH_TOKEN`, and MUST NOT
be committed, copied into the workspace, or baked into the image.

#### Scenario: The env-file is the developer's own, outside the workspace

- **WHEN** the committed definition's `env_file` entry is read
- **THEN** it names `~/devcontainer.env` outside the workspace, and no env-file is tracked in the repository

#### Scenario: The env-file must exist

- **WHEN** the container is created on a host with no `~/devcontainer.env`
- **THEN** creation fails with the compose engine's missing-file error, and the documentation tells the developer to create the file, empty if there is nothing to set

### Requirement: The container is the stack's workspace service

The devcontainer MUST be the `workspace` service of the test stack's compose file, started
together with that stack by the editor, so the stack's service names resolve inside it and
no host alias is needed. The image MUST have two build targets: `test`, holding only what
running the tests needs, and `dev`, built on `test` and adding the developer tools. The
developer's devcontainer MUST build `dev`; a CI configuration naming the same compose file
MUST build `test`.

#### Scenario: Service names resolve

- **WHEN** a shell in the running devcontainer resolves `core` and `keycloak`
- **THEN** both resolve to the stack's containers on its network

#### Scenario: CI builds the smaller target

- **WHEN** the CI devcontainer configuration is read
- **THEN** it names the same compose file and the `workspace` service, and builds the `test` target, which carries none of Claude Code, OpenSpec, Trivy, Gitleaks or `gh`

### Requirement: Rootless Podman maps the host user into the workspace service only

The workspace service's user namespace MUST come from the optional host environment
variable `DEVCONTAINER_USERNS`, and MUST be left at the runtime's default when the variable
is unset or empty. The setting MUST apply to the `workspace` service alone: the router
shares the workspace's network namespace and the other services own files in their images,
so a user namespace applied to every service breaks them. The documentation MUST name the
variable, the value Podman users set (`keep-id`) and that Docker users leave it unset.

#### Scenario: Unset leaves Docker unchanged

- **WHEN** the compose configuration is rendered with `DEVCONTAINER_USERNS` unset
- **THEN** the `workspace` service carries no user namespace setting beyond the default, and no other service carries one

#### Scenario: The setting reaches only the workspace service

- **WHEN** the compose configuration is rendered with `DEVCONTAINER_USERNS=keep-id`
- **THEN** the `workspace` service's `userns_mode` is `keep-id`, and no other service has a `userns_mode`

### Requirement: A Podman rebuild removes the router first

Podman refuses to remove the workspace container while the router, which shares its network
namespace, still exists. The developer's devcontainer MUST therefore run a host-side
`initializeCommand` that removes the router container when `podman` is on the host's
`PATH`, and MUST do nothing, and succeed, otherwise. The command MUST name the router by
the name Compose derives from the stack's project name and the router's service name, and
the compose file MUST keep that project name fixed so the derived name stays valid. The
command MUST NOT remove any other container, and MUST NOT fail the container start.
Compose recreates the router on start.

#### Scenario: Docker host

- **WHEN** the initialize command runs on a host with no `podman` on the `PATH`
- **THEN** it removes nothing and exits 0

#### Scenario: Podman host with an existing router

- **WHEN** the initialize command runs on a Podman host where the router container exists
- **THEN** the router is removed, no other container is touched, and the command exits 0

#### Scenario: The named container matches the stack

- **WHEN** the initialize command's container name is compared with the compose file's project `name` and the router service's name
- **THEN** the container name is `<project name>-<router service name>-1`
