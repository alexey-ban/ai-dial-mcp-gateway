# Spec Delta

## ADDED Requirements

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

## MODIFIED Requirements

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

## REMOVED Requirements

### Requirement: The container resolves two host aliases and no others

**Reason**: The container now joins the test stack's compose network, where `core`, `keycloak` and `workspace` are real service names, so the added host aliases and the host-run stack they served no longer exist.
**Migration**: Start the stack by opening the devcontainer; use the service names. The definition adds no host alias.
