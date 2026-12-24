# Runner pool image

One Docker image for every job the broker runs, built on the official
`ghcr.io/actions/actions-runner` image (Ubuntu 24.04, runner 2.338.2, with
the Docker CLI and buildx). The broker's JIT variant is this image plus a
different entrypoint (`../broker/pool-jit.Dockerfile`); everything else —
tooling, caches, and the job-started hook — comes from here.

The image is **multi-arch**: it builds for `linux/amd64` (x86_64 Windows/
Linux hosts) and `linux/arm64` (Apple Silicon and other ARM64 hosts). Both
base images are pinned by multi-arch index digest, so a build automatically
selects the right variant per platform; the one architecture-sensitive
download (Go) picks its tarball and checksum by `TARGETARCH`.

## Build

```sh
# native platform
docker build -t ci-runner-pool-runner:local .
# explicit platforms (buildx):
docker buildx build --platform linux/amd64 --load -t ci-runner-pool-runner:local .
docker buildx build --platform linux/arm64 --load -t ci-runner-pool-runner:local .
```

On Apple Silicon the arm64 build is native and takes a few minutes; the
result is about 4.1 GB compressed on disk (~4.5 GB for amd64). This repo's
CI builds both architectures (arm64 via emulation) without pushing.

## What's inside

| Content | Why |
| --- | --- |
| git, gh, jq, curl, unzip, zip, xz, procps, python3, build-essential | Job scripts, native modules, and dispatch workflows that shell out to `gh`. |
| PostgreSQL 17 (apt.postgresql.org, key pinned by fingerprint; `initdb`/`pg_ctl`/`psql` on PATH) | Fixture databases served on `127.0.0.1` by workflows (the DinD sidecar makes service-style Postgres work too). |
| Node 24 + Corepack/pnpm (copied from the pinned node image) | Anything a job runs before its own `setup-node`; jobs still pin their exact Node/pnpm versions. |
| Playwright system libraries for Chromium and WebKit (`playwright install-deps`) | Browser test suites; jobs download their own browser builds into the cache volume. |
| Go (checksum-pinned per architecture) | Workflows that run e.g. `go run …/actionlint`. |
| Docker CLI + buildx (from the base) | Jobs that build/run containers against their slot's DinD sidecar. |

The `/srv/runner` volume holds workspaces per repo, the tool cache, the pnpm
store, Playwright browsers, and Go caches. The job-started hook
(`ACTIONS_RUNNER_HOOK_JOB_STARTED`) empties the sidecar daemon before each
job (containers, networks, anonymous volumes) while keeping pulled images.
Under the broker, workspaces and `/tmp` are emptied just before the slot's
next job, and pulled images are normally deleted after each job; see
[What stays between jobs](../docs/security.md#what-stays-between-jobs).

For memory and CPU per slot, see
[Prepare the host](../broker/README.md#prepare-the-host).

## Persistent mode (optional)

Without the broker, the same image can run as classic persistent
self-hosted runners registered to an organization or repo: `entrypoint.sh`
registers on first start (`RUNNER_TOKEN`, `RUNNER_ORG`, `RUNNER_NAME`,
`RUNNER_LABELS`), keeps the registration in the `/srv/runner` volume, and
exits if DNS or the DinD sidecar is gone for two minutes so the restart
policy brings it back in a fresh network. On stop it ends the listener
cleanly, so the runner doesn't show as offline for minutes. `compose.yaml` shows the
per-runner DinD sidecar pattern with caps (runner 4 CPU / 6 GB, sidecar
1 CPU / 1 GB, `shm_size: 1g` for Chromium, all capabilities dropped except
the sidecar's own `--privileged`).

The broker does not use persistent mode: its JIT entrypoint receives an
encoded `--jitconfig` per job, so runners are ephemeral, repo-scoped, and
auto-deregister. Prefer the broker unless you specifically want always-on
runners.

## Updating the image

Rebuild and recreate the containers; registrations (persistent mode) and
caches live in volumes and survive. Under the broker, follow
[Update or restart](../broker/README.md#update-or-restart).
