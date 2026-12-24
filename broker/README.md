# Broker operator manual

The broker is the host-side half of the pool: per host it watches the
configured private repos for queued jobs and runs each job on a fresh JIT
runner in a slot pair (runner container + private DinD sidecar). This file
covers setup and day-to-day operation; the top-level README covers design,
modes, caps, and architecture routing.

## Files

| File | Purpose |
| --- | --- |
| `broker.py` | The broker: GitHub App auth (stdlib RS256 JWT), poll mode, scale-set mode, slot lifecycle. |
| `broker.example.json` | Config template. Copy to `broker.json` (git-ignored) and edit. |
| `broker.json` | Your config: App/installation IDs (not secret), repos, labels, caps, mode, `host_id`. |
| `compose.yaml` | Runs the broker container; mounts `broker.json`, the App key, the slots dir, and the host Docker socket. Publishes no ports. |
| `Dockerfile` | Broker image: stdlib Python + Docker CLI/compose plugin copied from `docker:28-cli`. Multi-arch by virtue of its base images. |
| `slot.compose.template.yaml` | One slot pair; rendered per slot with the project's JIT config as an override. |
| `pool-jit.Dockerfile` / `pool-jit-entrypoint.sh` | `ci-runner-pool-runner:jit`: the pool image plus an entrypoint that honors `--jitconfig` with no org registration. |
| `secrets/` | Operator-only. `github-app-key.pem` goes here. Never commit, never copy into an image. |
| `slots/` | Rendered per-slot compose files (written by the broker at startup). |
| `test_broker.py` / `fake-fixture.json` | Unit tests and the fake-GitHub fixture. |

## Create the GitHub App (once per account, ~5 minutes)

1. Signed in as the account that owns the repos, open
   **https://github.com/settings/apps/new**.
2. **GitHub App name**: anything unique (for example `jit-pool-broker`).
   **Homepage URL**: `https://github.com/<owner>`.
3. **Webhook**: leave **Active** unchecked (this broker polls / long-polls;
   no webhook URL is ever called).
4. **Repository permissions**:
   - **Administration: Read and write** (registration tokens; scale sets)
   - **Actions: Read-only**
   - **Metadata: Read-only** (added automatically)
   
   No other permissions. In particular, do not grant contents, pull
   requests, secrets, or organization administration.
5. **Where can this GitHub App be installed?** Choose *Only on this
   account* unless you deliberately serve repos of another account.
6. **Create GitHub App**. On the App page, note the **App ID**.
7. **Private keys → Generate a private key** and download it **once**
   (GitHub will not show it again). Save it as `secrets/github-app-key.pem`
   beside this README and restrict it to your user only.
8. Left sidebar **Install App → Install**, choose only the private repos
   the pool will serve, and note the **installation ID** from the install
   URL or the App's install page.
9. Put both IDs in `broker.json` (next section). The IDs are not secret;
   the key file is.

Keep the key off other machines, out of shell history and chat/logs, and
out of version control (it is git-ignored here). If it ever leaks, generate
a new key in the App settings and delete the old one there.

## Configure `broker.json`

Start from `broker.example.json`:

| Key | Meaning |
| --- | --- |
| `app_id`, `installation_id` | From App creation above. Required in live mode. |
| `app_private_key_file` | Path inside the broker container (default `/run/secrets/github-app-key.pem`, matching the mount in `compose.yaml`). |
| `mode` | `poll` (default) or `scaleset` for all repos. |
| `host_id` | Unique per host, lowercase letters/digits/hyphens. Names this host's scale sets and prefixes its runner names. Must differ on every host serving the same repos. |
| `max_concurrent` | This broker's global concurrency cap (must be ≥ `slots`). In scale-set mode GitHub enforces the sum across hosts; there is no cross-host counter. |
| `slots` | Slot pairs on this host. Size the Docker VM first (see top-level README); 2 is a common starting point. |
| `poll_interval` | Seconds between poll-mode sweeps (scale-set listeners long-poll continuously). |
| `idle_timeout` | Seconds a started runner may go without its job before teardown (poll mode: lost race; scale-set: reassignment comes from GitHub at ~5 min). |
| `lost_race_grace` | Minimum age (seconds, default 60) of a runner before a `lost-race` teardown. GitHub's busy flag lags job assignment by seconds, so a runner that just took a different job can look idle. |
| `idle_cooldown` | Seconds (default 600) the broker skips a job after a runner minted for it hit `idle_timeout` without getting it (e.g. a `max-parallel: 1` matrix shard GitHub lists as queued while its sibling runs). `0` disables. |
| `job_poll_interval` | Seconds between job-status checks for a running assignment. |
| `runner_image` | Runner image tag the slots use (informational mirror of the slot template's image; keep them equal). |
| `repos[]` | Per repo: `name` (`owner/repo`), `labels` (the repo's custom `runs-on` labels), `enabled`, `max_concurrent` (**per host** — partition global bounds across hosts; see top-level README), optional `mode` override, optional `workflows` path allowlist (poll mode only; a selection filter, **not** a safety boundary — see "Mode changes" below), optional `priority_labels` (poll mode only; release/deploy `runs-on` labels whose jobs are minted first, on a runner carrying only that label — see "Priority labels" in the top-level README), optional `priority_branch` (poll mode only; the branch whose checks go before pull request checks — see "Priority branch" in the top-level README). |

Labels reminder: a job is eligible only if every label in its `runs-on` is
in the pool's advertised set (`self-hosted`, `Linux`, this host's `X64` or
`ARM64`, plus the repo's labels). Public repos are always refused.
A job carrying a priority label is eligible when all its custom labels are
priority labels; it gets a runner with only those, and ordinary runners
never carry a priority label.
A job whose label is `<repo label>--<suffix>` (for example the run ID) gets a
runner with only that label, which keeps newer jobs from taking it; see "Run
labels" in the top-level README.

## Run

```sh
# from broker/, after building the runner images (top-level README):
mkdir -p slots secrets
docker compose up -d
docker compose logs -f broker
```

Startup logs end with a `serving <repos>; slots=… max_concurrent=… mode=… host_id=… arch=…`
line. On startup the broker sweeps any leftover slot containers, removes
offline runners carrying its own prefix in scale-set repos, and (in
scale-set mode) opens one listener per repo.

Dry run (no Docker, no network): from this folder,

```sh
python3 broker.py --config broker.example.json --dry-run --fixture fake-fixture.json
```

Unit tests: `python3 -m unittest test_broker`.

Disk hygiene: the broker deletes each slot's DinD `docker-data` volume
when the pair is torn down (after every job, on reap of an external
slot, and on startup sweep), so images and layers built inside job
DinD daemons cannot accumulate unboundedly inside the volume (on
Docker Desktop that growth inflates the WSL vhdx until the host disk
fills). The runner-state volume (tool cache) is kept. Deletion is
best-effort and only ever runs after the pair's containers are down
and GitHub no longer reports the slot's runner busy.

## Mode changes and rollback

- Poll → scale-set (per repo or globally): run the fake tests, set `mode`
  (and a unique `host_id`) on **every** host serving that repo, restart the
  brokers. Expect ~1 minute of queued jobs during each restart; persistent
  runners you kept registered cover the gap if you leave them running.
- Scale-set → poll rollback: set `mode: "poll"` on every host for that
  repo and restart. Scale sets are deleted on clean broker shutdown.
- Never run poll and scale-set brokers for the same repo at the same time
  (mixed modes can duplicate assignments).
- A repo with a `workflows` allowlist cannot use scale-set mode (the
  broker refuses to start and says why). Keep it in poll mode on all hosts
  or split its labels by workflow class. Remember the allowlist is only a
  selection filter even in poll mode: a started JIT runner takes
  any queued same-label job, which may be a non-allowlisted workflow.
  The broker's busy-guard leaves such a runner to finish that job instead
  of tearing it down, but only label separation keeps workflows off the
  pool for certain.

## Security notes

- The private key is read once at startup into memory, used to sign hourly
  App JWTs, and never logged, never put in an environment variable, and
  never present in any image. Installation tokens (1 h) and scale-set admin
  tokens (~16 min) likewise live in memory only.
- Job containers run in slot DinD sidecars on a private network namespace;
  they cannot reach the host Docker daemon, the broker socket, the key, or
  other jobs. The broker container itself holds the host socket and is
  root-equivalent inside the Docker VM — trusted hosts only.
- Between jobs the broker wipes workspaces (keeping the `_tool` cache) and
  the image's job-started hook empties the sidecar daemon, so no job sees
  another job's files, containers, or ports.
- The broker never stops, replaces, or wipes a slot while GitHub reports
  its runner busy — whichever job that runner took. Teardown happens only
  after the runner exits on its own, when its job completes, or when
  GitHub shows the runner idle/offline past `idle_timeout`. Because
  GitHub's busy flag lags, a slot is also never torn down while a
  `Runner.Worker` process runs in its runner container (`docker top`), and
  a `lost-race` teardown additionally needs the runner to be older than
  `lost_race_grace` and two consecutive not-busy polls. Startup sweeps
  likewise skip slots with a still-busy runner and release them later;
  such a leftover runner counts against its repo's cap and the global cap
  until it is released.
  Restart/cutover scripts must check GitHub runner busy state, not just
  container names.
- Serve only private repos you own, never fork PRs, never
  `pull_request_target`.

## Troubleshooting

- **`app_id is not set`** — fill in `broker.json` from the App settings.
- **401s right after creating an App/registration token** — fresh tokens
  can take a few seconds to be accepted; both modes retry automatically.
- **Scale-set session conflict (409) at startup** — a previous broker on
  this host died without closing its session. The broker deletes and
  recreates *its own* named scale set automatically. If 409s persist,
  check that no second broker with the same `host_id` is running.
- **A job queues forever on an ARM64-only pool** — its `runs-on` probably
  pins `X64` (see the architecture table in the top-level README). Add an
  x64 host or remove the pin in that repo's workflow.
- **`lost-race` in the log (poll mode)** — the tracked job was taken by
  another runner and ours was confirmed not busy (no `Runner.Worker`, two
  consecutive not-busy polls, older than `lost_race_grace`), so the slot
  was torn down; normal when persistent runners share the repo. Stop the
  persistent runner (without deregistering) to make the repo pool-only.
  A `took a different job` log line means our runner picked up a different
  same-label job; the broker monitors it to completion instead of tearing
  it down.
- **Runner shows offline for minutes after a stop (persistent image)** —
  the entrypoint sends SIGTERM to the listener so it closes its session;
  see `pool/entrypoint.sh`.
- **Host disk fills up / Docker Desktop dies from a full disk (old
  persistent runners)** — a persistent runner + Docker-in-Docker sidecar
  pair accumulates per-job service volumes *inside* the sidecar (for
  example Postgres data volumes from `services:` containers): job
  containers are cleaned up when jobs end, their anonymous volumes are
  not, and the sidecar's data volume grows until the host vhdx fills the
  disk and the engine dies. Pool slots do not leak this way (the broker
  deletes each slot's DinD volume at teardown); old persistent pairs
  need a recurring prune. An hourly plain prune is enough — anonymous
  volumes only, volumes a running container uses are kept:
  `docker exec <sidecar> docker volume prune -f` plus
  `docker volume prune -f` on the host. On Windows, run it from a small
  PowerShell script under Task Scheduler:
  `schtasks /Create /SC HOURLY /TN "CI-DinD-VolumePrune"`
  with a script that execs the prune into each running sidecar (skip
  sidecars that are not running) and logs the reclaimed line; on
  macOS/Linux the equivalent is a cron line
  `0 * * * * docker exec <sidecar> docker volume prune -f`.
  Diagnose with `du -sh` on the sidecar volume's `volumes/`
  subdirectory (the `overlay2/` graph stays small). After a big prune,
  compact the vhdx (`Optimize-VHD -Mode Full`, needs an admin shell with
  Docker stopped) to return freed blocks to the host, and set Docker
  Desktop's disk limit to the compacted size plus headroom so the vhdx
  can never fill the host disk again. Note there is
  no enforced disk-size cap for the WSL 2 backend (the
  `DiskSizeMiB` setting applies to the Mac and Hyper-V backends and is
  ignored on WSL 2), so the recurring prune is the guard — pair it with
  a watchdog in the same scheduled task: when host free space drops
  below a threshold (50 GB in our setup), stop the broker container
  (it then starts no new slots; running slot pairs and busy runners
  are untouched) and write an alert file for the operator. Pool slots
  also delete their DinD volume at teardown, so a resumed pool does
  not re-fill the disk this way.
