# Build and verification run

## Checks made inside the rebuilt devcontainer

The container was rebuilt from the committed `.devcontainer/Dockerfile`, and these were
read from inside it:

| Check | Result |
|---|---|
| `claude --version` | 2.1.341 |
| `openspec --version` | 2.3.0 |
| `trivy --version` | 0.77.0 |
| `gh --version` | 2.106.1 |
| `uv --version` | 0.13.14 |
| `node --version` | v26.13.1 |
| `python3 --version` | 3.12.16 |
| `id -u`, `$HOME` | 1000, `/opt/dev-home` |
| `command -v docker`, `/var/run/docker.sock` | absent |
| `SSH_AUTH_SOCK` | unset |
| write under `~/.agents` | rejected, read-only file system |
| `host.docker.internal`, `keycloak` | both resolve, to the same address |
| `ruff`, `mypy`, `bandit`, `pip-audit`, `pytest` | all resolve under `/opt/dev-home/venv/bin` |
| `git diff --exit-code uv.lock` after setup | exit 0 |
| `post-create.sh` run | exit 0, `uv.lock` unchanged |

## Checksum guard (task 1.2)

The `gh` tarball is checked with `grep " <asset>$" checksums.txt | sha256sum -c -` before it
is extracted. Run outside Docker against the published release files:

- the correct checksum: `<asset>: OK`
- the same line with its first character replaced: `FAILED`, `WARNING: 1 computed
  checksum did NOT match`, exit status 1

**Not observed:** a `docker build` stopping at that step with a wrong checksum. The step
runs under `set -eu`, and `sha256sum` is the last command of the pipe, so its failure
status is the step's. That reasoning stands in for the observation.
