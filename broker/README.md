# Broker manual

How to set up, run and fix a broker. [The README](../README.md#quickstart) has the short version,
[How jobs get runners](../docs/job-assignment.md) explains labels, caps and several hosts, and
[Security](../docs/security.md) lists the risks. Commands here run from `broker/`.

- [Create the GitHub App](#create-the-github-app)
- [Prepare the host](#prepare-the-host)
- [Configure](#configure)
- [Run](#run)
- [Update or restart](#update-or-restart)
- [Remove a host](#remove-a-host)
- [Disk space](#disk-space)
- [Troubleshooting](#troubleshooting)
- [Tests](#tests)

## Create the GitHub App

Once per account:

1. Signed in as the owner of the repositories, open <https://github.com/settings/apps/new>. Pick any
   unique name and use `https://github.com/<owner>` as the homepage URL.
2. Under **Webhook**, clear **Active**. The broker never receives webhooks.
3. Under **Repository permissions**, set only these:
   - **Administration: Read and write**, to register runners
   - **Actions: Read-only**
   - **Metadata: Read-only**, which GitHub adds itself
4. Allow installation on **Only on this account**, then create the App and note its **App ID**.
5. Generate a private key. GitHub offers the download once. Save it as `secrets/github-app-key.pem` and
   restrict it to your user: `chmod 600` on macOS and Linux; on Windows remove inherited permissions and
   grant only yourself access.
6. Choose **Install App**, select only the private repositories the pool will serve, and note the
   **installation ID** at the end of the installation page's URL.

The IDs aren't secret, but the key is. Keep it off other machines and out of chats, logs and shell history.
If it leaks, generate a new key in the App's settings and delete the old one there.

## Prepare the host

- **Docker.** Docker Desktop, OrbStack, Colima or Docker Engine on Linux. The broker mounts
  `/var/run/docker.sock`. The comments in [`compose.yaml`](compose.yaml) cover OrbStack and Colima.
- **Memory.** A slot pair is capped at 7 GB and 5 CPUs: 6 GB and 4 CPUs for the runner, 1 GB and 1 CPU for
  its Docker daemon. Busy runners measured 3 to 5.3 GB. Two slots need a Docker VM of about 16 GB, for
  example `colima start --cpu 6 --memory 16 --disk 60`.
- **No sleep.** A job fails if its host sleeps. On macOS run `sudo pmset -a sleep 0` and stay on mains
  power. On Windows set sleep to **Never** while plugged in.
- **Start at login.** The broker container restarts with Docker, so start Docker at login or boot. On
  macOS, the [example LaunchAgent](../examples/launchd/com.ci-runner-pool.broker.plist.example) also runs
  `docker compose up -d` at login.

## Configure

Copy `broker.example.json` to `broker.json`. Git ignores `broker.json`, `secrets/` and `slots/`. Keep the
real files on the host only.

| Setting | Default | Meaning |
| --- | --- | --- |
| `app_id` | none | The App ID. |
| `installation_id` | none | The installation ID. Leave it empty only if the App has one installation. A broker serves one installation, which must cover every repository listed. |
| `app_private_key_file` | `/run/secrets/github-app-key.pem` | Path inside the broker container. Matches the mount in `compose.yaml`. |
| `slots` | `2` | Jobs this host runs at once. Size the Docker VM first. |
| `max_concurrent` | `3` | Must be at least `slots`, so `slots` is the limit that counts. |
| `poll_interval` | `20` | Seconds between polls, at least 5. |
| `job_poll_interval` | `10` | Seconds between status checks of a started runner. |
| `idle_timeout` | `240` | Seconds a runner may go without a job before it is removed. |
| `idle_cooldown` | `600` | Seconds a job is skipped after its runner hit `idle_timeout`, and the most it is skipped after its [runner could not be started](../docs/job-assignment.md#when-a-runner-cannot-start). `0` turns both off. |
| `long_wait_hours` | none | Hours, above zero; `0.5` works too. A job that has waited longer [goes before those of every level](../docs/job-assignment.md#long-waits), one at a time. |
| `lost_race_grace` | `60` | Seconds a runner must have existed before it can be removed because another runner took its job. |
| `runner_image` | `ci-runner-pool-runner:jit` | Image used to empty workspaces and `/tmp`. Keep it equal to the runner image in `slot.compose.template.yaml`. |

Each entry in `repos`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `name` | required | `owner/repo` |
| `labels` | none | The repository's own `runs-on` labels, without a [run ID](../docs/job-assignment.md#run-labels). |
| `enabled` | `true` | Whether to serve the repository. |
| `max_concurrent` | `1` | Jobs at once for this repository. See [Caps](../docs/job-assignment.md#caps). |
| `priority_labels` | none | [Labels whose jobs go first](../docs/job-assignment.md#priority-labels). |
| `priority_branch` | none | [Branch whose checks go before other jobs](../docs/job-assignment.md#priority-branch) of the same level. While it is failing, its checks and [its fix](../docs/job-assignment.md#fix-a-failing-main-first) go before those of every level. |
| `priority_level` | none | A whole number. [Repositories with the lowest go first](../docs/job-assignment.md#priority-level), those without it last. Releases and [the fix for a failing main](../docs/job-assignment.md#fix-a-failing-main-first) still go before all others. Lower repositories can wait a long time, unless you set `long_wait_hours`. |
| `workflows` | all | Paths of the workflows to start runners for. [Not a safety boundary](../docs/job-assignment.md#keep-workflows-off-the-pool). |

## Run

```sh
docker compose up -d
docker compose logs -f broker
```

Startup is done when the log shows `serving <repos>; slots=… max_concurrent=… arch=…`.

At startup the broker removes slot containers left by an earlier one, except those whose runner is still
busy. It does this even when `repos` is empty.

## Update or restart

Restart only when no pool job is running. Go by GitHub rather than by the containers. This lists a
repository's busy runners:

```sh
gh api repos/acme/app/actions/runners --jq '.runners[] | select(.busy) | .name'
```

Jobs stay queued on GitHub during the restart.

- **After a config change:** `docker compose restart broker`
- **After a `git pull`:** build both runner images as in the [quickstart](../README.md#quickstart), then run
  `docker compose up -d --build`.

## Remove a host

When none of its runners is busy, run `docker compose down`. If the host won't come back, also delete the
volumes that `docker volume ls --filter name=jitpool-` lists.

## Disk space

After each job the broker deletes the data volume of the slot's Docker daemon, so images and layers don't
pile up. This is [best-effort](../docs/security.md#what-stays-between-jobs), so a deletion can fail
unnoticed. The slot's caches stay in its `runner-state` volume.

**Old persistent runners with a Docker sidecar do fill the disk.** Every job's service containers leave
anonymous volumes inside the sidecar, until the host's disk is full and Docker stops. Prune them every hour.
This keeps named volumes and volumes in use:

```sh
docker exec <sidecar> docker volume prune -f
docker volume prune -f
```

Use cron on macOS and Linux. On Windows, put the commands in a script and schedule it with
`schtasks /Create /SC HOURLY /TN "CI-DinD-VolumePrune" /TR "<script>"`. Skip sidecars that aren't running.

- **Find the cause** with `du -sh` on `volumes/` in the sidecar's data volume. `overlay2/` stays small.
- **Give the space back on Windows** with `Optimize-VHD -Mode Full` on Docker's virtual disk, from an
  administrator shell with Docker stopped.
- **WSL 2 has no size limit.** Docker Desktop's `DiskSizeMiB` works on Mac and Hyper-V only. In the same
  scheduled script, stop the broker container and write an alert when free space drops too low. We use
  50 GB. Running jobs finish, and no new ones start.

## Troubleshooting

| What you see | What to do |
| --- | --- |
| `app_id is not set` | Fill in `broker.json`. |
| 401 right after creating the App | New tokens can take a few seconds to work. The broker retries. |
| `mode … is not supported` | Remove `mode` from `broker.json`, and list each repository [on one host only](../docs/job-assignment.md#several-hosts). |
| A job stays queued | Compare its `runs-on` with the runner's [labels](../docs/job-assignment.md#labels). Common causes are `X64` on an ARM64 host, and a run label together with the plain label. |
| `took a different job` | Normal with shared labels. The broker follows that job to its end. |
| `done (lost-race)` | Another runner took the job, and this one was idle. Normal while a [persistent runner](../docs/job-assignment.md#which-job-goes-next) serves the same repository. |
| `got no runner within the idle timeout` | GitHub listed the job as queued but didn't hand it out, for example because of `max-parallel` in a matrix. The broker tries again after `idle_cooldown`. |
| `could not start a runner for job` | The `assignment failed` line before it has the reason. The broker serves other jobs and [tries this one again](../docs/job-assignment.md#when-a-runner-cannot-start) by itself. |
| `not private on GitHub`, `cannot confirm that it is private` | The repository gets no runner. The broker asks again every minute and logs a lasting problem once an hour. If the check keeps failing, see whether the App still covers the repository. |
| `could not remove old containers or empty the workspace and /tmp` | The slot takes no job. The broker keeps trying and logs `clean again`. The reason is in the same line. |
| The host's disk fills up | See [Disk space](#disk-space). |

## Tests

```sh
python3 -m unittest test_broker
python3 broker.py --config broker.example.json --dry-run --fixture fake-fixture.json
```

Both use a fake GitHub and need no Docker or network. One test is skipped: it empties real volumes and needs
Docker. CI runs it. To run it yourself, set `RUNNER_IMAGE=ci-runner-pool-runner:jit` for the first command.
