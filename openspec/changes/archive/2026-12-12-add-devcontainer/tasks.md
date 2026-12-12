# Tasks

The design questions are decided (`design.md` §9.1) and folded into
`specs/devcontainer/spec.md`. Task 2.4 waits on the ruling that gap-list item (b) needs
(`design.md` §9.2).

## 1. Bring the committed `.devcontainer/` files to the spec

- [x] 1.1 Pin every version in `.devcontainer/Dockerfile`, declared once, as `ARG`s
  before the first `FROM`:
  - the Python base at its full release tag (currently 3.12.16);
  - Node as a named stage at its full release tag (currently 26.13.1);
  - Trivy as a named stage from `TRIVY_VERSION`, so the hard-coded `0.77.0` is removed;
  - `@anthropic-ai/claude-code@2.1.341` and `@fission-ai/openspec@2.3.0`, re-checked
    with `npm view <pkg> version` at apply time;
  - `gh` from `GH_VERSION`, with its tarball checked against the release's
    `checksums.txt` (`sha256sum -c`) before extraction.

  Verify: `grep -nE 'latest|:[0-9]+-slim|npm install -g [^@]*$'
  .devcontainer/Dockerfile` finds nothing, and every version string appears once.
- [x] 1.2 Show that a checksum mismatch fails the build. Build once with a deliberately
  wrong expected `gh` checksum: this is the negative control, and it must fail at the
  verification step. Then restore the correct checksum. Verify: both outcomes are in
  `evidence/build-run.md`.
- [x] 1.3 In `.devcontainer/Dockerfile`, raise `UV_VERSION` to a release that reads the
  committed `uv.lock` without rewriting it. In `.devcontainer/post-create.sh`, change the
  install to `uv sync --frozen --all-extras` (`--locked` fails on the committed lock's
  recorded project version, which has differed from `pyproject.toml` since the first
  commit). First restore `uv.lock` with
  `git checkout uv.lock`: the working-tree modification is the old setup's rewrite and is
  not committed. Verify, on a freshly created container:
  - `git diff --exit-code uv.lock` exits 0;
  - with a dependency temporarily added to `pyproject.toml` and not locked, the step
    still exits 0, installs the lock's set, and the lock is unchanged.

  Then revert the temporary edit.
- [x] 1.4 In `.devcontainer/post-create.sh`, seed `.env` only when neither `[ -e .env ]`
  nor `[ -L .env ]` holds. Verify the three seeding scenarios in a scratch copy of the
  workspace:
  - absent: the result is byte-identical to `.env.example`;
  - existing: unchanged;
  - dangling symlink: the target is not created and the link is unchanged.
- [x] 1.5 In `.devcontainer/devcontainer.json`, add `readonly` to the `~/.agents` bind
  mount; leave `~/.claude` and `~/.claude.json` read-write. Verify: in a freshly created
  container, `touch ~/.agents/probe` fails with a read-only file system error, and
  Claude Code still starts and lists the host's skills.
- [ ] 1.6 In `.devcontainer/post-create.sh`, replace the `origin` rewrite with
  `git config --global url.https://github.com/.insteadOf git@github.com:`. Verify, on a
  checkout whose `origin` is the GitHub SSH form:
  - `sha256sum .git/config` is identical before and after setup, and
    `git remote get-url origin` still prints the SSH form;
  - `git ls-remote --get-url origin` prints the HTTPS form, and
    `git config --global --get url.https://github.com/.insteadOf` prints
    `git@github.com:`;
  - the rule is still present after the editor reconnects (it copies the host's git
    configuration into the home). If the editor's copy drops the rule, stop and flag: the
    spec's git-configuration requirement needs a change.
- [x] 1.7 Move the container's virtualenv out of the workspace:
  - `.devcontainer/Dockerfile`: `ENV UV_PROJECT_ENVIRONMENT=/opt/dev-home/venv` and
    `/opt/dev-home/venv/bin` prepended to `PATH`;
  - `.devcontainer/devcontainer.json`: `python.defaultInterpreterPath` set to
    `/opt/dev-home/venv/bin/python`;
  - `.devcontainer/post-create.sh`: the install relies on `UV_PROJECT_ENVIRONMENT` and
    names no workspace path.

  Verify, on a freshly created container: `command -v ruff mypy bandit pip-audit pytest`
  prints paths under `/opt/dev-home/venv/bin`; `find . -name pyvenv.cfg` in a checkout
  with no virtualenv finds nothing; on a checkout holding a host `.venv`, a checksum
  listing of its files is identical before and after setup.
- [x] 1.8 Make sure every comment in the edited files carries behavior and its reason,
  never provenance. Verify: no comment cites a ruling, a review, or a change folder.

## 2. Documentation and the threat model

- [ ] 2.1 Add a "Devcontainer" section to `docs/local-environment.md` that meets the spec's
  documentation requirement (M53):
  - what the container is, and how to open it ("Reopen in Container");
  - what runs inside and what runs on the host: the compose-boot gate and the Core,
    Redis, and Keycloak stack run on the host, because the container has no Docker
    daemon, socket, or CLI;
  - the host aliases `host.docker.internal` and `keycloak`, and binding host-run services
    that containers should not reach to loopback;
  - the virtualenv at `/opt/dev-home/venv`, outside the workspace, and why;
  - the mounts: `~/.agents` read-only (skills are installed on the host),
    `~/.claude` and `~/.claude.json` read-write; the container is not a sandbox against
    the host (RES-26), so agent permission prompts stay on;
  - the recommendation to turn the editor's git credential forwarding off by default, by
    the setting name task 2.2 verified, and pushing through `gh auth login` inside the
    container or a repository-scoped `GH_TOKEN`;
  - Trivy runs directly inside the container; a gate's evidence of record does not come
    from container tools alone (M54);
  - `CLAUDE.md`'s Windows/WSL toolchain lines remain correct for Windows hosts and are
    intentionally unchanged;
  - the home-volume delete as the recovery after a suspected compromise;
  - the one-time copy of `~/.claude/projects/<host-encoded-path>` to the name encoded
    from `/workspaces/<repository-folder>`, and the one-time migration steps
    (`design.md`, Migration Plan).

  Verify: the spec's documentation scenario holds for this file; placeholders only (no
  personal path, no real hostname); the leak check passes.
- [ ] 2.2 Verify the editor's setting names at apply time. Identify the VS Code Dev
  Containers user settings that stop the git credential helper forwarding and the host
  git-configuration copy, from the editor's own documentation. Create a container with
  forwarding turned off and check that `git config --show-origin --get-all
  credential.helper` lists no editor-installed helper. Verify: the setting names, the
  documentation reference, and the check's output are in `evidence/build-run.md`. If no
  such setting exists, stop and flag: RES-27's bounding control and the spec's
  documentation requirement need a change.
- [ ] 2.3 Correct `AGENTS.md`'s "Devcontainer" section against the final `.devcontainer/`
  files so it meets the spec's documentation requirement:
  - the virtualenv is `/opt/dev-home/venv`, outside the workspace, replacing the current
    workspace-virtualenv wording;
  - no Docker daemon, socket, or CLI in the container; the Docker-dependent gates run on
    the host;
  - the two host aliases;
  - the editor's git credential forwarding recommended off, by the name task 2.2
    verified;
  - `~/.agents` read-only, `~/.claude` and `~/.claude.json` read-write, and the container
    is not a sandbox;
  - `CLAUDE.md`'s Windows/WSL lines describe a Windows host and are unchanged.

  `CLAUDE.md` itself is not edited. Verify: read the section line by line against the
  final `Dockerfile`, `devcontainer.json`, and `post-create.sh`; every claim matches, no
  workspace virtualenv path remains, and the leak check passes.
- [ ] 2.4 **Waits on gap-list item (b).** Once ruled, update `docs/threat-model.md` (or
  the document the ruling names) with every entry in `design.md` §8:
  - the scope sentence;
  - A19 to A21, and the new footprint on A1, A12, A16, and A18;
  - TB10, and the TB1 and TB5 cross-references;
  - attacker 9;
  - EP8;
  - the EP8 threat table and its per-threat grid;
  - RES-26 to RES-31;
  - the compromise-point row;
  - invariant row 7;
  - M46 to M55;
  - the fifteen dispositions;
  - the at-a-glance counts.

  Verify: the counts in the opening equal the rows in the body (threats 125, EP8 15,
  residual records 31, grouped mitigations 54), and every M46 to M55 home names a
  requirement that exists in `specs/devcontainer/spec.md`.

## 3. Verification run

- [x] 3.1 On the host, build the image with
  `docker build -f .devcontainer/Dockerfile .devcontainer`, the definition's own build
  context. Create a container from the definition, then check:
  - each pinned tool's `--version` equals its pin (`claude`, `openspec`, `trivy`, `gh`,
    `uv`, `node`, `python3`);
  - each gate tool resolves under `/opt/dev-home/venv/bin` and answers `--version`, and
    no `pyvenv.cfg` exists under the workspace;
  - `command -v docker` fails, and `/var/run/docker.sock` is absent;
  - `id -u` prints `1000` and `$HOME` is `/opt/dev-home`;
  - `SSH_AUTH_SOCK` is unset;
  - `~/.agents` rejects a write, and Claude Code lists the skills;
  - `host.docker.internal` and `keycloak` resolve to the same host-gateway address;
  - `docker image inspect` shows no `TOKEN`, `SECRET`, or `PASSWORD`-named variable
    with a value, and only the base image's `GPG_KEY`;
  - a container started with no workspace mount has no `.env`;
  - after setup, `git diff --exit-code uv.lock` exits 0, `.git/config` is byte-identical,
    and the global git configuration gained only the SSH-to-HTTPS rule when the identity
    values are unset.

  Verify: each command and its output are in `evidence/build-run.md`, with no token
  value and no personal path.
- [x] 3.2 Run `python3 scripts/check_publication_leaks.py` on the tracked tree,
  including this change folder and `AGENTS.md` once staged. Verify: exit 0, and no
  `scripts/leak-baseline.json` entry for any `.devcontainer/` file.

## 4. Gates

- [ ] 4.1 Run the static gates in order, inside the container, and record the triaged
  results in `evidence/gate-run.md`:
  - `ruff check`;
  - `ruff format --check`;
  - `mypy`;
  - `bandit`;
  - `pip-audit`, BLOCKING;
  - Trivy (`trivy fs` with the repo's `trivy.yaml`, plus `trivy config .devcontainer`);
  - the leak check.

  No Python source changes, so the Python gates are expected unchanged. They run
  anyway. Verify: every gate is green, and each finding is triaged.
- [ ] 4.2 Record that the compose-boot gate does not apply to this change. The change
  touches no compose file, service image, or router or gateway configuration, and the
  container cannot run the gate (`design.md` D10). Verify: the statement is in
  `evidence/gate-run.md`, and task 3.1's build-and-boot run stands as the change's boot
  proof.
- [ ] 4.3 Security review gate. An independent reviewer subagent reviews the diff against
  `design.md`'s SIA and the threat-model delta (§8). The reviewer is different from the
  implementer, and ideally from this spec's author. The review runs at medium depth. Its
  job is to falsify three claims:
  - there is no route to the Docker daemon or to host root other than RES-26's;
  - the image carries no credential;
  - the setup writes no credential into the workspace, never rewrites `.env`, `uv.lock`,
    or `.git/config`, and creates no virtualenv in the workspace.

  It also checks that every "n/a" in §6 names the threat-specific property. Verify: the
  findings and their dispositions are in `evidence/security-review.md`, and the
  dispositions are recorded in `design.md`.
- [ ] 4.4 General review gate. An independent reviewer subagent reviews the diff for
  correctness, spec conformance, and the repo rules: comments carry behavior and reason,
  and there are no personal paths or real hostnames. Verify: the findings and their
  dispositions are in `evidence/general-review.md`.
- [ ] 4.5 Commit locally once 4.1 to 4.4 are green. Push only after the change's gates
  pass, and never force-push. Verify: `git log` shows the commit, and the working tree is
  clean, with `uv.lock` unmodified.

## Workflow follow-up

- Sync `specs/devcontainer/spec.md` to `openspec/specs/devcontainer/spec.md`, and archive
  the change after the review gates pass and task 2.4 has landed.
- Raise gap-list item (a) as its own method change: `docs/security-analysis.md` §7's
  per-change input list, and the skill's, should include the files a change adds or
  modifies.
- Put gap-list item (b) up for its ruling: whether development tooling belongs in
  `docs/threat-model.md` (proposed: the one-sentence scope extension).
