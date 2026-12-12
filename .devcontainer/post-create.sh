#!/usr/bin/env bash
set -euo pipefail

# The CI configuration sets CI: it needs neither a git identity nor GitHub access.
if [ -z "${CI:-}" ]; then
  # Git identity and GitHub access are optional: set GIT_USER_NAME / GIT_USER_EMAIL / GH_TOKEN
  # in the container environment (for example through the devcontainer's remoteEnv) to use them.
  if [ -n "${GIT_USER_NAME:-}" ]; then git config --global user.name "$GIT_USER_NAME"; fi
  if [ -n "${GIT_USER_EMAIL:-}" ]; then git config --global user.email "$GIT_USER_EMAIL"; fi
  if [ -n "${GH_TOKEN:-}" ]; then gh auth setup-git; fi

  # The image has no ssh client, so an SSH GitHub remote makes `git pull` fail. This
  # container-global rule reads such a remote as HTTPS without rewriting the checkout's own
  # `.git/config`, which the host shares.
  git config --global url.https://github.com/.insteadOf git@github.com:
fi

# `--frozen` installs exactly what `uv.lock` records, hashes included, and never
# re-resolves or rewrites it; the virtualenv location comes from UV_PROJECT_ENVIRONMENT,
# outside the workspace.
uv sync --frozen --all-extras

# Seed `.env` from the committed placeholders only when nothing is there, a dangling
# symlink included, so an existing file is never replaced and no link is written through.
if [ ! -e .env ] && [ ! -L .env ]; then cp .env.example .env; fi
