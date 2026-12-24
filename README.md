# ci-runner-pool

A shared pool of ephemeral, just-in-time (JIT) GitHub Actions runners on your
own machines, for the private repositories of a personal GitHub account.

One broker per host. The broker watches your private repos for queued jobs,
and for each job it starts a **slot pair**: a JIT runner container plus its
own private Docker-in-Docker sidecar, sharing a network namespace so a job's
service containers (for example a Postgres service on `127.0.0.1:5432`) work
exactly as they do on a persistent self-hosted runner, while two jobs never
share a daemon, a port, or a workspace. When the job ends, both containers
are removed; the runner was registered for that one job only and is gone.

Two broker modes:

- **poll** (default) — the broker polls the REST API for queued jobs. Simple
  and sufficient for a single host.
- **scaleset** — each host keeps a GitHub *runner scale set* per repo and
  GitHub assigns every job to exactly one host's set. This is what makes
  several hosts (for example a Windows PC and a Mac mini) one safe pool:
  no two hosts can ever start a runner for the same job.

Hosts can be Windows (Docker Desktop/WSL2), macOS on Apple Silicon (Docker
Desktop, OrbStack, or Colima), or Linux. Images build for `linux/amd64` and
`linux/arm64`; each host advertises the architecture its Docker actually
runs, and GitHub only assigns jobs whose `runs-on` labels that architecture
satisfies (see [Architecture routing](#architecture-routing)).

## Why

A single persistent runner per repo serializes everything: measured queue
wait on a one-runner setup is 1–3 seconds when idle but minutes at the tail
(p90 of several minutes, worst case over 15) whenever anything overlaps.
Two slot pairs on one host absorb the common overlaps; a second host in
scale-set mode absorbs the rest, with no coordination server between hosts.

## Quickstart

You need: Docker on the host, a GitHub account whose private repos you
serve, and about ten minutes.

1. **Build the images** (from the repo root; add `--platform` to choose):

   ```sh
   docker build -t ci-runner-pool-runner:local pool
   cd broker && docker build -t ci-runner-pool-runner:jit -f pool-jit.Dockerfile .
   ```

   The second image layers the JIT entrypoint onto the pool image; the
   broker image itself is built by `broker/compose.yaml`.

2. **Create a GitHub App** (once per account; details in
   [broker/README.md](broker/README.md)):
   repository permissions **Administration: Read and write** (registration
   tokens and scale sets), **Actions: Read-only**, **Metadata: Read-only**.
   No webhook. Install it on exactly the private repos the pool will serve.

3. **Place the private key** at `broker/secrets/github-app-key.pem`
   (downloaded once from the App settings). Restrict it to your user only
   (`chmod 600` on macOS/Linux; on Windows remove inherited ACLs and grant
   only yourself). It is mounted read-only into the broker container and
   never copied into any image or job container.

4. **Configure**: `cp broker/broker.example.json broker/broker.json` and
   fill in `app_id`, `installation_id`, your repos, labels, caps, `host_id`
   (unique per host) and `mode`. `broker.json` and `secrets/` are
   git-ignored; keep the real ones on the host only.

5. **Run**: `mkdir broker/slots && cd broker && docker compose up -d`.
   The log should reach `serving ...` within seconds. Queue a job (for
   example `gh workflow run` on a dispatchable workflow) and watch a
   `jitpool-…` runner appear under the repo's *Settings → Actions →
   Runners* for the duration of the job.

6. **Keep the host awake while serving** and start the broker at login —
   see [Host requirements](#host-requirements).

This repo's own CI runs only on GitHub-hosted runners (unit tests, a
gitleaks secret scan, and multi-arch image builds that push nothing). It
never uses a self-hosted runner and never uses `pull_request_target`.

## How assignment works

### Poll mode

Every `poll_interval` seconds the broker lists queued/in-progress jobs per
repo and picks the oldest eligible one (priority jobs first, see "Priority
labels" and "Priority branch" below; label subset of the repo's labels, repo not public, workflow
allowlist if configured, per-repo and global caps not reached, not already
in flight here). Before starting, it re-checks the
job: if another runner (for example an older persistent runner on the same
repo) already took it, the broker backs off without starting anything.

One GitHub behavior shapes everything below: **a JIT runner, once started,
takes any queued job its labels match — often a different job than the one
the broker minted it for, and not necessarily the oldest.** GitHub does not
document an order, and newer jobs are regularly seen to go first, so a job
can be passed over many times (see "Run labels" below). When that happens
the broker counts the runner against the job it took and lets the
passed-over job have another runner within the caps. Jobs that share a
label are indistinguishable to GitHub, and a workflow allowlist only filters which
jobs the broker *requests*; it cannot control which job a started runner
picks up. The broker therefore never tears a slot pair down while GitHub
reports its runner busy, whichever job the runner took: it adopts and
monitors that job instead, and tears down only when the runner container
exits on its own, when the tracked job completes, or when GitHub confirms
the runner is idle/offline past the idle timeout. (An earlier version tore
a runner down on idle-timeout while it was executing a different, older
same-label job; that interrupted a production release and motivated this
guard.) Consequently, the only safe way to keep specific workflows off
the pool is **label separation**: give those workflows a label the pool's
runners do not carry.

#### Priority labels (release and deploy jobs first)

The broker only chooses which runner to mint; GitHub chooses which queued
job that runner gets. A runner carrying both a CI label and a release label
can therefore still take queued CI ahead of the release. To put release or
deploy jobs first, give them their own `runs-on` label and list it in the
repo's `priority_labels` (poll mode only):

- A queued job whose custom labels are all priority labels of its repo is
  a **priority job**. The broker picks priority jobs before every other
  queued job, across all repos (oldest priority job first), still within
  the per-repo and global caps.
- Its runner is minted with only `self-hosted`, `Linux`, the architecture
  label and that job's priority labels. No CI job can match it, so the
  runner can only take a priority job.
- Ordinary runners never carry a priority label (even if it is also listed
  under `labels`), so priority jobs run only on priority runners.
- A priority label with no jobs using it yet is harmless, so add it to
  `priority_labels` and redeploy the broker *before* a workflow switches
  its `runs-on` to it; a job whose label no runner offers would otherwise
  wait.
- A job that needs a priority label plus an ordinary label is not a
  priority job and matches no runner the broker mints; keep release and
  deploy jobs on the priority label alone.

#### Run labels (oldest job first)

The broker mints for the oldest job, but only a label that no other run
carries makes GitHub give the runner to that job. To get oldest-first order,
append `--` and the run ID to the repo's label in the workflow (poll mode
only):

```yaml
runs-on: [self-hosted, Linux, "app-one-ci--${{ github.run_id }}"]
```

- `broker.json` keeps the plain label (`app-one-ci`). A job whose only custom
  labels are such run labels gets a runner carrying just those, which no
  other run's job can take.
- Jobs of one run that share the label can still swap runners with each
  other. Give each its own suffix if that matters, for example
  `--${{ github.run_id }}-lint`, or `--${{ github.run_id }}-${{ strategy.job-index }}`
  in a matrix.
- Use the run label *instead of* the plain label. A job asking for both
  matches no runner the broker mints.
- Update every host's broker *before* a workflow switches; an older broker
  ignores these jobs, and so do persistent runners. Jobs on the plain label
  keep working as before, without an order guarantee.
- Priority labels take no suffix.

#### Priority branch (default-branch checks before pull request checks)

A release often waits for the checks on the default branch. To run those
before the checks of waiting pull requests (poll mode only):

1. Switch the repo's workflows to run labels (see above). Without them the
   broker still mints for the default-branch job first, but GitHub may give
   that runner to a pull request job.
2. Add `"priority_branch": "main"` (your default branch) to the repo in
   `broker.json` on every host and restart the broker when no pool job is
   running. Remove the line and restart to go back.

The order is then: jobs on a priority label, jobs of the priority branch,
everything else. Each group goes oldest first, across all repos, within the
same caps. Running jobs are never stopped, so a default-branch job still
waits for a free slot. While default-branch jobs keep arriving fast enough
to fill the caps, pull request jobs wait.

The broker takes the branch and event from GitHub's record of the run, not
from the workflow. Only `push` and `workflow_dispatch` runs on that branch
count. Scheduled runs don't, and neither do runs a pull request can cause on
the default branch, such as `workflow_run` or `issue_comment`.

What a pull request can and can't do:

- Its code, title, branch name and workflow files can't move its runs into
  the priority-branch group.
- **By changing a workflow file it can still get ahead**, because it chooses
  its own `runs-on`. It can ask for a priority label, or for the run label of
  a waiting default-branch run and so take that run's runner. Review workflow
  changes with that in mind, and only let people you trust push branches.
- Someone who can push a tag named like the priority branch can also get
  into the group.

### Scale-set mode

GitHub's scale-set API assigns each queued job to exactly one scale set.
Each host registers one scale set per served repo (named by its `host_id`,
carrying the repo's labels plus the host's real OS/architecture labels) and
long-polls with `maxCapacity` = free slots on that host (also limited by the
per-repo cap remaining there). Assignments wait in a local per-repo queue;
the oldest waiting job gets the next free slot pair, using the same
lifecycle as poll mode (workspace wipe, JIT config as the runner command),
except the JIT config is minted from the scale set.

Consequences worth knowing:

- **No duplicates across hosts**, by construction, and no shared database
  or file store between hosts.
- An assignment a host does not start within about 5 minutes is taken back
  by GitHub and reassigned — possibly to another host. A sleeping or crashed
  host therefore strands a *queued* job for minutes, not indefinitely, and
  stops receiving capacity as soon as its listener dies.
- A job already running when a host sleeps or dies fails like any
  self-hosted job; that is why hosts must not sleep while serving.
- On startup the broker deletes offline runners carrying its own prefix
  (leftovers of a crashed broker), recreates its scale set if a stale
  session blocks it, and deletes its scale sets on clean shutdown. Slot
  pairs whose runner GitHub still reports busy are never swept at startup;
  the slot is released only after GitHub shows that runner idle.

> **Public Preview risk.** GitHub's scale-set client library
> (`actions/scaleset`) describes runner scale sets as Public Preview: the
> API is stable, but client interfaces may change. This broker implements
> the protocol directly (the library's README invites integrations in other
> languages), confines it to one module, and keeps poll mode as a fully
> working fallback. If the API changes incompatibly, set `mode: "poll"` and
> restart; no other part of the pool depends on scale sets.

### Caps: per host and global

`slots` is per host (how many slot pairs this machine runs). There is no
global counter in scale-set mode: GitHub enforces the sum of the capacities
hosts report, so the global ceiling is the sum of host slots. For a hard
global bound such as "repo X at most 2 concurrent jobs", **partition** it
across hosts so the parts sum to the bound — with one host, that host's
per-repo cap is 2; when a second host joins, set 1 + 1. Giving every host
the full cap is only a soft bound and can overshoot.

### One mode per repo, everywhere

Do not mix modes for the same repo across hosts: a polling host can still
duplicate a scale-set host's assignment. Choose the mode per repo (global
`mode`, overridable per repo) and use the same choice on every host.

One deliberate limitation falls out of label-based assignment: a
**workflow-path allowlist** (`workflows` in `broker.json`, poll mode only)
is only a selection filter, never a safety boundary. It cannot be
enforced for a scale set, and in poll mode it cannot stop a started
runner from picking up a different queued job carrying the same label
(for example an older production/release job sharing the CI label) —
the busy-guard above ensures such a runner is left to finish that job,
but the pool will still have executed it. If a label must keep some
workflows off the pool, the only safe rule is **label separation**: split
the label by workflow class in the repo's `runs-on` (for example a `-ci`
label only CI jobs carry, and a different label only the persistent
production runner carries). The broker refuses to start in scale-set
mode for a repo with an allowlist, with an error saying so.

## Architecture routing

The broker advertises the architecture of the Docker host it runs on —
`X64` on an x86_64 machine, `ARM64` on Apple Silicon — detected at runtime
and used both for JIT runner labels (poll) and scale-set labels
(scale-set). GitHub assigns a job only to a runner/scale set whose labels
are a superset of the job's `runs-on`, so:

| Job `runs-on` (beyond `self-hosted`) | Arch pin | ARM64 host eligible? |
| --- | --- | --- |
| Linux + a custom label | none | Yes |
| a custom label only (no OS/arch) | none | Yes — the broker also advertises `linux` + `ARM64` |
| Linux + `X64` + a custom label | X64 | **Never** — x64 hosts only, until the pin is removed from the workflow |
| an expression that sends fork PRs to `ubuntu-latest` and same-repo runs to `self-hosted, Linux, X64, <custom>` | X64 for same-repo runs | Same as above; fork PRs never touch the pool either way |

An ARM64 Mac therefore serves every label set above except the X64-pinned
ones, and can never accidentally take an X64-pinned job. Conversely, an
x86_64 host should not be given workflows that require ARM64-only tooling.

## Host requirements

- **Docker**: Docker Desktop (Windows/macOS), OrbStack, Colima, or a Linux
  Docker Engine. Socket access from the broker container is via
  `/var/run/docker.sock` (see the note in `broker/compose.yaml` for
  OrbStack/Colima variants).
- **Sizing**: each slot pair is capped at 4 CPU / 6 GB for the runner and
  1 CPU / 1 GB for its DinD sidecar. Measured working sets are about
  3–5.3 GB per busy runner. Budget roughly **7 GB of VM RAM per slot plus
  2 GB headroom** (2 slots ≈ a 16 GB Docker VM; `slots` in `broker.json`
  must match what the VM can actually feed). On Colima, for example:
  `colima start --cpu 6 --memory 16 --disk 60` for two slots.
- **No sleep while serving.** macOS: `sudo pmset -a sleep 0` (and keep the
  machine on AC power). Windows: power settings → sleep *Never* while
  plugged in. A host that sleeps mid-job fails that job.
- **Start at login/boot.** The broker container has
  `restart: unless-stopped`. Windows: enable Docker Desktop "start at
  login" and the broker comes back with it. macOS: the example LaunchAgent
  in [`examples/launchd/`](examples/launchd/) runs `docker compose up -d`
  at login (pair it with launching your Docker provider at login too).
  Linux: enable the Docker service; Compose restarts the broker.

## Security model

- The GitHub App private key exists only as a file on the host, mounted
  read-only into the broker container. It is never an environment variable,
  never in an image, never in a job container, and never logged. App JWTs
  are signed in-process (stdlib only); installation and admin tokens live
  in memory only, for about an hour / 16 minutes respectively.
- JIT runners are repository-scoped and single-job; they auto-deregister.
  The broker additionally removes its scale-set runners at teardown.
- The broker refuses to serve public repositories, re-checks job ownership
  immediately before starting (poll mode), and — critically — never stops,
  replaces, or wipes a slot while GitHub reports its runner busy, whichever
  job that runner took (see "Poll mode" above). It wipes each slot's
  workspaces (except the `_tool` cache) plus empties the DinD daemon
  between jobs.
- Slot pairs run `no-new-privileges` with all capabilities dropped (the
  privileged DinD sidecar is the job's own namespace, not host access).
- The broker container mounts the host Docker socket, which is
  root-equivalent inside the Docker VM: run this pool only on hosts you
  trust as CI infrastructure, and never let it serve forks or
  `pull_request_target` workflows.

## Repository layout

```
pool/       runner image (multi-arch) + persistent-mode entrypoint/compose
broker/     the broker: poll + scale-set modes, slot template, tests,
            fake GitHub fixture, example config
examples/   host integration examples (launchd LaunchAgent for macOS)
```

## Operating

- Logs: `docker compose logs -f broker` (in `broker/`).
- Tests: `cd broker && python3 -m unittest test_broker` — includes App JWT
  signing against a key generated at test time, selection/caps, lifecycle,
  and a fake scale-set service proving two brokers on one hub never mint
  two runners for one job. Dry run against the fake GitHub:
  `python3 broker.py --config broker.example.json --dry-run --fixture fake-fixture.json`
  (from `broker/`).
- Update: pull, rebuild the images, then restart the broker when no pool
  job is running (the log shows starts/finishes; jobs queue harmlessly
  during the restart). Old images and slot state volumes are untouched.
- Roll back scale-set mode: set `mode: "poll"` (globally or per repo) in
  `broker.json` on every host serving that repo and restart the brokers.
  Nothing else changes; persistent per-repo runners you kept registered can
  also be started again as a manual fallback.
- Remove a host: stop its broker cleanly (scale sets are deleted), then
  delete its Docker volumes if you will not return.

## Known limitations

- Scale sets are Public Preview (see above); poll mode is the fallback.
- Priority labels are poll-mode only (a scale set advertises one label
  set); the broker refuses to start a scale-set repo with them.
- `priority_branch` is poll-mode only; the broker refuses to start a
  scale-set repo with it.
- Run labels are poll-mode only for the same reason: a scale set never
  matches them, so a job using one would wait.
- Workflow-path allowlists are poll-mode only and are a selection filter,
  not a safety boundary (see above): label separation is the only safe way
  to keep workflows off the pool.
- In poll mode, a still-registered persistent runner can win jobs from the
  pool when idle (it starts in ~1–3 s; the broker polls every ~20 s plus
  slot startup). Stop the persistent runner's container (without
  deregistering) if you want a repo pool-only.
- One broker serves one GitHub account's installations as configured; the
  App installation must cover every served repo.
- A repo whose single label must keep some workflows off the pool (for
  example a label shared by CI, production, and release where only CI may
  use the pool) stays out of scale-set mode and is served from one host
  only until its CI label is split from the production/release label — a
  deliberate workflow change in that repo, left to its owner as a later
  decision. Even in poll mode the allowlist is only a selection filter:
  a pool runner may pick up a same-label production job (the busy-guard
  then leaves it to finish), so label separation is also the only way to
  keep production strictly off the pool.

## Prior art

The scale-set protocol follows `github.com/actions/scaleset` (extracted
from actions-runner-controller); its wire behavior was cross-checked
against the measured Python client in `sebiweise/solo-runner`. The
multi-host listener pattern (per-repo scale sets on personal accounts) is
also demonstrated by `Nezhinskiy/local-ci-pool` (shuntman). This broker
exists because neither provides per-job DinD sidecar pairs (service
containers on `127.0.0.1` with per-job isolation) under a GitHub App.
