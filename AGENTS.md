# AGENTS.md

Guide for coding agents working in this repository. This file is the single source of
rules; `CLAUDE.md` only imports it.

## What this is

An MCP sign-in gateway for DIAL: an OAuth2 authorization server (FastAPI) that
establishes a harness user's DIAL MCP toolset credential, fronted by an nginx router.

| Path | Contents |
|---|---|
| `gateway/` | The FastAPI service |
| `router/` | The nginx front door |
| `tests/` | pytest suite (outbound calls mocked with respx); `tests/core/` runs against a real DIAL Core and Keycloak |
| `scripts/` | Probes, provisioning and the publication leak check |
| `openspec/` | Normative specs (`specs/`) and in-flight changes (`changes/`) |
| `docs/` | Method, threat model, local environment, configuration reference |

## Commands

```
make install      # uv sync --all-extras
make lint         # ruff check + ruff format --check
make test         # pytest -q
make audit        # pip-audit
make leak-check   # publication leak check (must exit 0)
make all          # all of the above
```

Also run `uv run mypy` and `uv run bandit -r gateway` before calling work done.

## Skills

Repo-specific skills live in `.agents/skills/`: `security-analysis` for a single change,
`threat-model-baseline` for a whole-system run. The OpenSpec skills are not committed:
install them locally with the OpenSpec CLI (`openspec init` / `openspec update`) so they
match your installed version.

## Rules

### Specs

- Read the relevant spec under `openspec/specs/` before writing code.
- A change to behavior a spec describes goes through an OpenSpec change
  (`openspec/changes/<name>/`) before the code; never let code drift from the spec. If a
  spec looks wrong, stop and flag it.
- Small fixes that do not alter specified behavior (typos, refactors, bug fixes that
  restore what the spec already says) do not need a spec change.

### Comments

Comments explain what the code does and why, in terms an outside reader understands. They
do not cite who decided or when: no "the owner", no change-folder paths, no "per the
review". That history belongs in commit messages and git.

### Tests and CI

- Run the mocked suite (`make test`) locally.
- Behavior that depends on real DIAL Core or Keycloak (token exchange, the toolset
  credential flow, federation) belongs in `tests/core/` with `@pytest.mark.core`. Mocked
  tests stay for pure logic.
- CI runs the core tests in the same compose stack as the devcontainer (through
  `.devcontainer/ci/devcontainer.json`) and the compose-boot check (the stack comes up and
  every service passes its health probe). In the devcontainer, `scripts/core.sh up` then
  `CORE_URL=http://core:8080 pytest -m core` runs the core tests; the compose-boot check
  needs Docker on the host and is left to CI.

### Reviews

When a feature is fully complete, propose a security review and a security impact
analysis (method: `docs/security-analysis.md`) to the developer. Do not run either
unprompted. If the developer accepts, a separate agent from the implementer does the
review, ideally on a different model from the one that wrote the code.

### Git

Commit on a feature branch. Push or open a PR only when the developer asks. Never
force-push.

### Credentials

- Never commit a real credential, token, secret or password. Local configuration goes in
  `.env` (gitignored) with placeholders in the committed `.env.example`.
- Obviously fake credentials are allowed only in tests, fixtures and the throwaway test
  stack, never in `gateway/` or `router/`. Each carries the comment
  `# FAKE TEST CREDENTIAL - not a real secret`, and must still pass
  `scripts/check_publication_leaks.py` (use a placeholder-shaped value or a baseline
  waiver keyed by file and rule).
- Run `gitleaks detect` (installed in the devcontainer) before committing. A fake test
  credential also carries `# gitleaks:allow`; never use that marker outside tests.

### Publication

This repo is public. Add no internal hostnames, cluster or tenant names, personal paths,
or real issuer or org values to files, docs or commit messages. Use `<>` placeholders in
prose and `.env.example` for config. Run `python3 scripts/check_publication_leaks.py`
(must exit 0) before committing. Known old exposures are waived in
`scripts/leak-baseline.json`; never add new ones.

### References

DIAL Core (<https://github.com/epam/ai-dial-core>, <https://docs.dialx.ai>), the MCP
specification (<https://modelcontextprotocol.io>), and IETF RFCs.

## Devcontainer

`.devcontainer/` provides Python 3.12, uv, Node, Claude Code, OpenSpec, Trivy, Gitleaks
and `gh`.
Details: `docs/local-environment.md`, "Devcontainer".

- The Python virtualenv is `/opt/dev-home/venv`, outside the workspace, already on
  `PATH`. `uv sync --frozen` never rewrites `uv.lock`.
- The container has no Docker daemon, socket or CLI. It is the `workspace` service of the
  Core test stack (`tests/core/docker-compose.yml`): the editor starts the stack with the
  container, and `core`, `keycloak` and `workspace` resolve on the stack's network. The
  compose-boot check needs a daemon and runs in CI.
- `~/.agents` is mounted read-only; `~/.claude` and `~/.claude.json` are read-write. The
  container is not a sandbox against the host, so keep permission prompts on.
- Turn the editor's git credential forwarding off (`dev.containers.copyGitConfig`,
  `dev.containers.gitCredentialHelperConfigLocation`); push with `gh auth login` or a
  repository-scoped `GH_TOKEN`.
- The host file `~/devcontainer.env` must exist (empty is fine); it may set `GIT_USER_NAME`,
  `GIT_USER_EMAIL` and a repository-scoped `GH_TOKEN`.
- `.env` is seeded from `.env.example` on first create only; it is gitignored.
