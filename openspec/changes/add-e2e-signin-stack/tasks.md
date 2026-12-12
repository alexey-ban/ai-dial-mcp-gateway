# Tasks

## 1. Upstream realm and protected MCP fixture

- [x] 1.1 Add `tests/core/realm-upstream.json` (realm `upstream`, one seeded user, anonymous dynamic registration admitted for Core only, fake `TEST-ONLY` values), mount it beside `realm-dial.json`; verify `python3 scripts/check_publication_leaks.py` exits 0 and the JSON parses.
- [ ] 1.2 Add the dependency-free OAuth-protected MCP fixture source under `tests/core/` and a `mcp-oauth-fixture` service in `tests/core/docker-compose.yml` with a health probe; verify the Node token checks pass without Docker and the service reports healthy once the stack is up.
- [x] 1.3 Document the new services and the test-only registration policy in `docs/local-environment.md`; verify the section lists the realm, the fixture and their ports.

## 2. Image targets and the workspace service

- [x] 2.1 Split `.devcontainer/Dockerfile` into `test` and `dev` targets with every version still pinned once; verify `dev` carries every tool the devcontainer spec lists and `test` carries none of Claude Code, OpenSpec, Trivy, Gitleaks or `gh` (a `docker build --target` by the user, or a static read of the file).
- [x] 2.2 Add the `workspace` service and the unmodified-router service sharing its namespace to `tests/core/docker-compose.yml`, point Core's JWKS at `workspace`, default `CORE_BIND` to loopback, and use a fixed fake Keycloak administrator password; verify the file parses and `git diff` shows only the one `aidial.*` value changed.
- [x] 2.3 Add `.devcontainer/docker-compose.yml` (the `dev` target, home volume, Claude Code state mounts, the developer's env-file) and rewrite `.devcontainer/devcontainer.json` to name both compose files and the `workspace` service, dropping the host aliases; verify the JSON parses and the mount list is exactly the allowed set.
- [x] 2.4 Add `.devcontainer/ci/devcontainer.json` naming the same compose file and the `test` target; verify its compose path and service match the developer configuration.

## 3. Bootstrap and tests

- [x] 3.1 Rewrite `core.sh up` as an idempotent bootstrap (wait for Core and Keycloak, seed `.env`, provision) and keep `down`, `logs` and `url`; verify `bash -n` and a scripted run against a scratch `.env` that placeholders are filled, an operator value is kept, and a second run changes nothing.
- [x] 3.2 Add the idempotent toolset-registration fixture and the headless-login helper (reused for both realms); verify the helper against a mocked login page in a unit test that runs without the stack (`make test`).
- [ ] 3.3 Make the gateway session fixture start the gateway from the working tree, wait for it through the router and stop it at session end; verify the fixture's startup-failure message with the stack down.
- [ ] 3.4 Add the gateway-trust, discovery and dynamic-registration, and full sign-in tests; verify they pass under `CORE_URL=http://core:8080 pytest -m core` in the devcontainer.

## 4. CI and documentation

- [ ] 4.1 Replace the `core_integration` job with the `devcontainers/ci` action (pinned by commit SHA) running the CI configuration, `core.sh up` and `pytest -m core`, with failure logs and an always-run teardown; verify the workflow parses and the job is green on a pull request.
- [x] 4.2 Update `docs/local-environment.md` and `AGENTS.md` (the Devcontainer section, the CI rule, the throwaway-stack section) for the workspace service, the bootstrap and the loopback default; verify each claim matches the committed files.

## 5. Integration checks

- [x] 5.1 Run `make lint`, `make test`, `uv run mypy`, `uv run bandit -r gateway`, the publication leak check and `gitleaks detect`; verify all exit 0.
- [ ] 5.2 After the developer rebuilds the devcontainer once, run `CORE_URL=http://core:8080 pytest -m core -v` in it; verify the sign-in test is among the passes.

## Workflow follow-up

- Propose a security review and impact analysis to the developer before archive.
- Archive the change and sync the `dial-core-test-stack` and `devcontainer` specs after review.
