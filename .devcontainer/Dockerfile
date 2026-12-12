# Development container, in two targets built from one base so a bump is made once:
#
#   test  what running the tests needs: Python, uv, git, make and openssl. CI builds it.
#   dev   test plus the developer tools: Node (Claude Code and OpenSpec are npm packages),
#         Claude Code, OpenSpec, Trivy, Gitleaks and gh.
#
# The image carries no credential and no project configuration; local values come from the
# gitignored `.env`.
#
# Every version is declared once, here, so a rebuild is reproducible and a bump is a
# one-line, reviewable change.
ARG PYTHON_VERSION=3.12.16
ARG NODE_VERSION=26.13.1
ARG TRIVY_VERSION=0.77.0
ARG GH_VERSION=2.106.1
ARG GITLEAKS_VERSION=8.28.0
ARG UV_VERSION=0.13.14
ARG CLAUDE_CODE_VERSION=2.1.341
ARG OPENSPEC_VERSION=2.3.0

# Node is copied from the official image, so the toolchain needs no Node package repo. Only
# the `dev` target uses it.
FROM node:${NODE_VERSION}-slim AS node

# Trivy runs directly for the filesystem and config scan gates. The container mounts no
# Docker socket and has no Docker CLI: the editor (or CI) starts the test stack with the
# host's engine, and anything else that needs a daemon (the compose-boot gate) runs there.
FROM aquasec/trivy:${TRIVY_VERSION} AS trivy

FROM python:${PYTHON_VERSION}-slim AS test

ARG UV_VERSION

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git jq make openssl \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir "uv==${UV_VERSION}"

RUN useradd -m -d /opt/dev-home -s /bin/bash -u 1000 node

# The virtualenv lives in the home volume, outside the workspace: the checkout is shared
# with the host, and a virtualenv built for this OS must not overwrite the host's own.
ENV UV_PROJECT_ENVIRONMENT=/opt/dev-home/venv
ENV PATH="/opt/dev-home/venv/bin:${PATH}"

USER node
WORKDIR /workspaces

FROM test AS dev

ARG GH_VERSION
ARG GITLEAKS_VERSION
ARG CLAUDE_CODE_VERSION
ARG OPENSPEC_VERSION

USER root

RUN apt-get update && apt-get install -y --no-install-recommends \
    gnupg unzip sudo less libatomic1 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

RUN npm install -g \
    "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
    "@fission-ai/openspec@${OPENSPEC_VERSION}"

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

# The release tarball is checked against the release's published checksum list before it
# is extracted, so a tampered or truncated download fails the build.
RUN set -eu; \
    asset="gh_${GH_VERSION}_linux_amd64.tar.gz"; \
    base="https://github.com/cli/cli/releases/download/v${GH_VERSION}"; \
    cd /tmp; \
    curl -fsSLO "${base}/${asset}"; \
    curl -fsSL "${base}/gh_${GH_VERSION}_checksums.txt" -o checksums.txt; \
    grep " ${asset}\$" checksums.txt | sha256sum -c -; \
    tar -xz --strip-components=2 -C /usr/local/bin -f "${asset}" "gh_${GH_VERSION}_linux_amd64/bin/gh"; \
    rm -f "${asset}" checksums.txt

# Gitleaks scans the working tree and git history for committed credentials. Verified
# against the release's published checksum list, like the gh download above.
RUN set -eu; \
    asset="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; \
    base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"; \
    cd /tmp; \
    curl -fsSLO "${base}/${asset}"; \
    curl -fsSL "${base}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" -o checksums.txt; \
    grep " ${asset}\$" checksums.txt | sha256sum -c -; \
    tar -xz -C /usr/local/bin -f "${asset}" gitleaks; \
    rm -f "${asset}" checksums.txt

RUN echo "node ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/node

USER node
