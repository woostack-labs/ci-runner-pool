# Broker manual

How to set up, run and fix a broker. [The README](../README.md#quickstart) has the short version,
[How jobs get runners](../docs/job-assignment.md) explains modes, labels and caps, and
[Security](../docs/security.md) lists the risks. Commands here run from `broker/`.

- [Create the GitHub App](#create-the-github-app)
- [Prepare the host](#prepare-the-host)
- [Configure](#configure)
- [Run](#run)
- [Update or restart](#update-or-restart)
- [Change modes](#change-modes)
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
   - **Administration: Read and write**, to register runners and scale sets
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
| `mode` | `poll` | `poll` or `scaleset`. See [Modes](../docs/job-assignment.md#modes). |
| `host_id` | `pool1` | Lowercase letters, digits and hyphens. Must differ on every host. Names this host's scale sets and their runners. |
| `slots` | `2` | Jobs this host runs at once. Size the Docker VM first. |
| `max_concurrent` | `3` | Must be at least `slots`, so `slots` is the limit that counts. |
| `poll_interval` | `20` | Seconds between polls, at least 5. |
| `job_poll_interval` | `10` | Seconds between status checks of a started runner. |
| `idle_timeout` | `240` | Seconds a runner may go without a job before it is removed. |
| `idle_cooldown` | `600` | Poll mode: seconds a job is skipped after its runner hit `idle_timeout`. `0` turns this off. |
| `lost_race_grace` | `60` | Seconds a runner must have existed before it can be removed because another runner took its job. |
| `runner_image` | `ci-runner-pool-runner:jit` | Image used to wipe workspaces. Keep it equal to the runner image in `slot.compose.template.yaml`. |

Each entry in `repos`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `name` | required | `owner/repo` |
| `labels` | none | The repository's own `runs-on` labels, without a [run ID](../docs/job-assignment.md#run-labels). |
| `enabled` | `true` | Whether to serve the repository. |
| `max_concurrent` | `1` | Jobs at once for this repository [on this host](../docs/job-assignment.md#caps). |
| `mode` | the broker's | Overrides `mode` for this repository. |
| `priority_labels` | none | Poll mode: [labels whose jobs go first](../docs/job-assignment.md#priority-labels). |
| `priority_branch` | none | Poll mode: [branch whose checks go before other jobs](../docs/job-assignment.md#priority-branch). |
| `workflows` | all | Poll mode: paths of the workflows to start runners for. [Not a safety boundary](../docs/job-assignment.md#keep-workflows-off-the-pool). |

## Run

```sh
docker compose up -d
docker compose logs -f broker
```

Startup is done when the log shows `serving <repos>; slots=… max_concurrent=… mode=… host_id=… arch=…`.

At startup the broker removes slot containers left by an earlier one, except those whose runner is still
busy. For scale-set repositories it also deletes this host's offline runners.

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

## Change modes

1. Set `mode` for the repository on every host that serves it. Never let one host poll while another uses
   scale sets for the same repository.
2. For `scaleset`, first remove the settings that mode
   [refuses](../docs/job-assignment.md#scale-set-mode), switch workflows from run labels to the plain
   label, and give each host its own `host_id`.
3. [Restart](#update-or-restart) every broker.

Going back to `poll` works the same way. The broker doesn't delete its scale sets when it stops, so a set
named after `host_id` can stay registered on GitHub. Whether a leftover set affects later jobs hasn't been
checked.

Persistent runners you kept registered can take jobs on the plain label in the meantime.

## Remove a host

When none of its runners is busy, run `docker compose down`. If the host won't come back, also delete the
volumes that `docker volume ls --filter name=jitpool-` lists. In scale-set mode its scale sets can stay
registered, as above.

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
| `stale scale-set session`, or a 409 at startup | An earlier broker on this host left its session open, and the broker recreates its own scale set. If it keeps happening, look for a second broker with the same `host_id`. |
| A job stays queued | Compare its `runs-on` with the runner's [labels](../docs/job-assignment.md#labels). Common causes are `X64` on an ARM64-only pool, a run label together with the plain label, and a run label in scale-set mode. |
| `took a different job` | Normal with shared labels. The broker follows that job to its end. |
| `done (lost-race)` | Another runner took the job, and this one was idle. Normal while a [persistent runner](../docs/job-assignment.md#poll-mode) serves the same repository. |
| `got no runner within the idle timeout` | GitHub listed the job as queued but didn't hand it out, for example because of `max-parallel` in a matrix. The broker tries again after `idle_cooldown`. |
| The host's disk fills up | See [Disk space](#disk-space). |

## Tests

```sh
python3 -m unittest test_broker
python3 broker.py --config broker.example.json --dry-run --fixture fake-fixture.json
```

Both use a fake GitHub and need no Docker or network. The dry run covers poll mode only.
