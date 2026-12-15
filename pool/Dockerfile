# One runner image for every private repo served by the broker, on the official actions runner image
# (Ubuntu 24.04, runner 2.338.2, docker CLI and buildx). Multi-arch: builds for linux/amd64 and
# linux/arm64 (both base pins below are multi-arch index digests; Go selects its tarball and
# checksum by TARGETARCH). PostgreSQL's apt key is pinned by fingerprint.
FROM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f AS node
FROM ghcr.io/actions/actions-runner:2.338.2@sha256:6d0b2d80d80f143f77dcb676e50920100bbb547e39e883454d57f45ab8c31300

ARG GO_VERSION=1.27.5
ARG GO_SHA256_AMD64=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
ARG GO_SHA256_ARM64=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb
ARG TARGETARCH
ARG PGDG_FINGERPRINT=B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8
# The newest @playwright/test used by the served repos. Only the system libraries go in
# the image: jobs download their own browser build into the cache volume.
ARG PLAYWRIGHT_VERSION=1.65.2

USER root
# gh for dispatch workflows; PostgreSQL 17's initdb/pg_ctl for fixture databases served on
# 127.0.0.1, plus the pgvector extension (some repos' migrations create it and fail
# without its control file); build tools for native modules; procps/xz/zip for scripts.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       build-essential ca-certificates curl gh git gnupg jq procps python3 unzip xz-utils zip \
    && curl --fail --location --silent --show-error \
       https://www.postgresql.org/media/keys/ACCC4CF8.asc --output /usr/share/keyrings/pgdg.asc \
    && gpg --show-keys --with-colons /usr/share/keyrings/pgdg.asc | grep -qx "fpr:::::::::${PGDG_FINGERPRINT}:" \
    && echo "deb [signed-by=/usr/share/keyrings/pgdg.asc] https://apt.postgresql.org/pub/repos/apt noble-pgdg main" \
       > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends postgresql-17 postgresql-17-pgvector \
    && rm -rf /var/lib/apt/lists/*
# Node 24 and Corepack for anything run before setup-node (the jobs still set up their own Node
# and pnpm versions), then Chromium's and WebKit's system libraries.
COPY --from=node /usr/local/ /usr/local/
RUN corepack enable pnpm \
    && npx --yes "playwright@${PLAYWRIGHT_VERSION}" install-deps chromium webkit \
    && rm -rf /var/lib/apt/lists/* /root/.npm /root/.cache
# Go for `go run .../actionlint` in workflows.
RUN arch="${TARGETARCH:-amd64}" \
    && case "$arch" in \
         amd64) go_sha="$GO_SHA256_AMD64" ;; \
         arm64) go_sha="$GO_SHA256_ARM64" ;; \
         *) echo "unsupported TARGETARCH: $arch" >&2; exit 1 ;; \
       esac \
    && curl --fail --location --silent --show-error \
       "https://go.dev/dl/go${GO_VERSION}.linux-${arch}.tar.gz" --output /tmp/go.tar.gz \
    && echo "${go_sha}  /tmp/go.tar.gz" | sha256sum --check --strict \
    && tar -xzf /tmp/go.tar.gz -C /usr/local \
    && rm /tmp/go.tar.gz

COPY --chmod=755 entrypoint.sh /usr/local/bin/runner-entrypoint
COPY --chmod=755 job-started.sh /usr/local/bin/runner-job-started.sh
RUN install -d -o runner -g runner /srv/runner

# Everything a job keeps between runs lives in the /srv/runner volume: the registration, the
# per-repo workspaces (work/<repo>), the tool cache (Node versions, pnpm store), the
# pnpm store, Playwright's browsers, and Go's module and build caches.
ENV PATH=/usr/lib/postgresql/17/bin:/usr/local/go/bin:/srv/runner/go/bin:$PATH \
    XDG_CACHE_HOME=/srv/runner/cache \
    XDG_DATA_HOME=/srv/runner/data \
    npm_config_cache=/srv/runner/cache/npm \
    GOPATH=/srv/runner/go \
    ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/bin/runner-job-started.sh

USER runner
WORKDIR /home/runner
ENTRYPOINT ["/usr/local/bin/runner-entrypoint"]
