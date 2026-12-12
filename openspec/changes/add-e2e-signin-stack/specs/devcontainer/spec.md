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
