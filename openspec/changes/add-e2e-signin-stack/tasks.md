# Tasks

## 1. Upstream realm and protected MCP fixture

- [x] 1.1 Add `tests/core/realm-upstream.json` (realm `upstream`, one seeded user, anonymous dynamic registration admitted for Core only, fake `TEST-ONLY` values), mount it beside `realm-dial.json`; verify `python3 scripts/check_publication_leaks.py` exits 0 and the JSON parses.
- [x] 1.2 Add the OAuth-protected MCP fixture as a standard-library Python script under `tests/core/fixtures/oauth-mcp/` (RS256 check by whole-encoding comparison, issuer and expiry checks, `alg` allow-list), run on `python:<release>-slim` by a `mcp-oauth-fixture` service in `tests/core/docker-compose.yml` with a health probe; replace the Node sources and `tests/test_oauth_fixture_token.py` with a pytest module that imports the verifier and cross-checks it against PyJWT-signed valid, tampered, wrong-issuer, expired and `alg: none` tokens; verify the module passes under `make test` and the service reports healthy once the stack is up.
- [x] 1.3 Document the new services and the test-only registration policy in `docs/local-environment.md`; verify the section lists the realm, the fixture and their ports.
- [x] 1.4 Make the `upstream` realm admit the gateway's sign-in end to end: give the seeded user the `offline_access` realm role in `tests/core/realm-upstream.json`; add the idempotent `scripts/provision_upstream_realm.py`, run by `core.sh up` after the `dial` provisioning, assigning `service_account` and `kc-admin-api` as default-optional realm scopes (the import's own default-optional list does not take them); register and address the test toolset in the `public` bucket; verify `bash -n scripts/core.sh`, a second `core.sh up` reporting both scopes already assigned, and on a freshly created stack that `CORE_URL=http://core:8080 pytest -m core -v` passes with no manual realm change (by the user).

## 2. Image targets and the workspace service

- [x] 2.1 Split `.devcontainer/Dockerfile` into `test` and `dev` targets with every version still pinned once; verify `dev` carries every tool the devcontainer spec lists and `test` carries none of Claude Code, OpenSpec, Trivy, Gitleaks or `gh` (a `docker build --target` by the user, or a static read of the file).
- [x] 2.2 Add the `workspace` service and the unmodified-router service sharing its namespace to `tests/core/docker-compose.yml`, point Core's JWKS at `workspace`, default `CORE_BIND` to loopback, and use a fixed fake Keycloak administrator password; verify the file parses and `git diff` shows only the one `aidial.*` value changed.
- [x] 2.3 Add `.devcontainer/docker-compose.yml` (the `dev` target, home volume, Claude Code state mounts, the developer's env-file) and rewrite `.devcontainer/devcontainer.json` to name both compose files and the `workspace` service, dropping the host aliases; verify the JSON parses and the mount list is exactly the allowed set.
- [x] 2.4 Add `.devcontainer/ci/devcontainer.json` naming the same compose file and the `test` target; verify its compose path and service match the developer configuration.
- [x] 2.5 Document and verify the Podman support: render the compose configuration with `DEVCONTAINER_USERNS` unset and set to `keep-id` (only `workspace` gains `userns_mode`), check the `initializeCommand` container name against the compose project `name` and the router service, and check `post-create.sh` writes no git configuration when `CI` is set; verify a rebuild succeeds under Podman with `keep-id` and under Docker with it unset (by the user).
- [x] 2.6 Rewrite the keyless `mcp-fixture` as a standard-library Python script on the same pinned image, run both fixtures from `python:${PYTHON_VERSION:-<release>}-slim` with the default equal to the Dockerfile's `PYTHON_VERSION`, and move Node (and `libatomic1`) from the `test` target to `dev`; leave the root `docker-compose.yml` unchanged; verify the compose file names no Node image, `test` installs no Node, `dev` still answers `node --version`, `claude --version` and `openspec --version`, and both fixtures report healthy once the stack is up (by the user).
- [x] 2.7 Write Core's log to a file on a named volume the workspace mounts read-only: a logback configuration mounted into Core (the image's own layout plus a file appender), `JAVA_OPTS` pointing at it, the volume mounted at Core's log directory, mounted at `/var/log/core` read-only in `workspace`, and the volume declared; verify the compose file parses, and on a recreated stack that `/var/log/core/core.log` in the workspace holds a log line for a request made to Core and rejects a write (by the user).

## 3. Bootstrap and tests

- [x] 3.1 Rewrite `core.sh up` as an idempotent bootstrap (wait for Core and Keycloak, seed `.env`, provision) and keep `down`, `logs` and `url`; verify `bash -n` and a scripted run against a scratch `.env` that placeholders are filled, an operator value is kept, and a second run changes nothing.
- [x] 3.2 Add the idempotent toolset-registration fixture and the headless-login helper (reused for both realms); verify the helper against a mocked login page in a unit test that runs without the stack (`make test`).
- [x] 3.3 Make the gateway session fixture start the gateway from the working tree, wait for it through the router and stop it at session end; verify the fixture's startup-failure message with the stack down.
- [x] 3.4 Add the gateway-trust, discovery and dynamic-registration, and full sign-in tests; verify they pass under `CORE_URL=http://core:8080 pytest -m core` in the devcontainer.
- [x] 3.5 Apply the security review's low findings: make `core.sh up` provision the `dial` realm only when `.env` names this stack's Keycloak, make the fixture accept only an access token (`typ` `Bearer`) with unit tests for ID, refresh, offline and missing types, and state in `docs/local-environment.md` that any host user can administer the running stack's Keycloak; verify lint, mypy and the verifier tests, a `core.sh up` run that does not skip, and, after the fixture container restarts, `pytest -m core` still passing (by the user for the restart).

## 4. CI and documentation

- [x] 4.1 Replace the `core_integration` job with the `devcontainers/ci` action (pinned by commit SHA) running the CI configuration, `core.sh up` and `pytest -m core`, with failure logs and an always-run teardown; verify the workflow parses and the job is green on a pull request.
- [x] 4.2 Update `docs/local-environment.md` and `AGENTS.md` (the Devcontainer section, the CI rule, the throwaway-stack section) for the workspace service, the bootstrap and the loopback default; verify each claim matches the committed files.

## 5. Integration checks

- [x] 5.1 Run `make lint`, `make test`, `uv run mypy`, `uv run bandit -r gateway`, the publication leak check and `gitleaks detect`; verify all exit 0.
- [x] 5.2 After the developer rebuilds the devcontainer once, run `CORE_URL=http://core:8080 pytest -m core -v` in it; verify the sign-in test is among the passes.

## Workflow follow-up

- Propose a security review and impact analysis to the developer before archive.
- Archive the change and sync the `dial-core-test-stack` and `devcontainer` specs after review.
