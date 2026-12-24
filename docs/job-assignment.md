# How jobs get runners

**The broker decides which runner to start. GitHub decides which job that runner gets:** any queued job
its labels match, in no documented order. Newer jobs often go first. Labels are the only control you have
over that choice.

- [Modes](#modes)
- [Labels](#labels): [run labels](#run-labels), [priority labels](#priority-labels), [architecture](#architecture)
- [Priority branch](#priority-branch)
- [Keep workflows off the pool](#keep-workflows-off-the-pool)
- [Caps](#caps)
- [When a slot pair is removed](#when-a-slot-pair-is-removed)

## Modes

Set `mode` for the whole broker or per repository.

| | `poll` (default) | `scaleset` |
| --- | --- | --- |
| Who picks the job | The broker, from the jobs GitHub lists as queued | GitHub assigns it to one host's runner scale set |
| Hosts per repository | One | Several |
| Run labels, priority labels, priority branch, `workflows` list | Yes | No |

**Use the same mode for a repository on every host.** A polling host can start a second runner for a job
that a scale set already has.

### Poll mode

Every `poll_interval` seconds the broker lists unfinished jobs and starts at most one runner. It takes
the first job in this order that has a matching label and fits the [caps](#caps):

1. jobs on a [priority label](#priority-labels)
2. jobs of a [priority branch](#priority-branch)
3. everything else

Each group goes oldest first, across all repositories. Just before starting, the broker checks that no
other runner has taken the job.

If the runner takes a different job, the broker counts it against that job and lets the passed-over job
have another runner.

A persistent runner still registered on the repository can win jobs from the pool. It starts in 1 to 3
seconds, while the broker polls every 20 and then starts a slot. To use only the pool, stop that runner's
container without deregistering it.

### Scale-set mode

Each host registers one [runner scale set](https://docs.github.com/en/actions/concepts/runners/runner-scale-sets)
per repository. It is named after `host_id` and carries the repository's labels plus the host's system
labels. The broker reports its free slots, GitHub assigns jobs up to that number, and the oldest assigned
job gets the next free slot. Hosts share no database or files.

- **Public preview.** GitHub's [client library](https://github.com/actions/scaleset) calls the API stable
  but says client interfaces may change. The broker implements the protocol itself. If it breaks,
  [go back to poll mode](../broker/README.md#change-modes).
- **Late starts.** GitHub takes back a job that a host hasn't started within about 5 minutes and may give
  it to another host. A host that sleeps or crashes delays its queued jobs by that long.
- **Run labels never match**, so a job that asks for one waits.
- **Refused settings.** The broker won't start if an enabled scale-set repository has `priority_labels`,
  `priority_branch` or `workflows`.

The protocol was checked against [solo-runner](https://github.com/sebiweise/solo-runner).
[local-ci-pool](https://github.com/Nezhinskiy/local-ci-pool) also runs scale sets per repository on
several hosts. This project adds a Docker daemon per job and GitHub App sign-in.

## Labels

A job matches when the runner has every label in its `runs-on`. An ordinary runner carries `self-hosted`,
`Linux`, `X64` or `ARM64`, and the repository's `labels`.

Give every self-hosted job in a pool repository a custom label. A job that asks only for `self-hosted`,
`Linux` or an architecture matches every runner of that repository, including those started for run labels
and priority labels.

### Run labels

Poll mode only. In the workflow, add `--` and the run ID to the repository's label. `broker.json` keeps
the plain label:

```yaml
runs-on: [self-hosted, Linux, "app-ci--${{ github.run_id }}"]
```

The job's runner then carries only that label and the system labels. Another run can take it only with a
job that asks only for `self-hosted`, `Linux` or an architecture, as [Labels](#labels) says. In a repository
without such jobs, this is the only way to make sure the oldest job goes first. It has been checked on
GitHub: on 2026-12-24, 73 jobs in three repositories all ran on runners started for their own run.

- Jobs of one run can still swap runners. To prevent that, give each its own suffix, for example
  `--${{ github.run_id }}-lint`, or `--${{ github.run_id }}-${{ strategy.job-index }}` in a matrix.
- Use the run label instead of the plain label. A job that asks for both matches no runner.
- The repository's own label must not contain `--`, and priority labels take no suffix.
- Update the broker on every host before a workflow switches. Older brokers and persistent runners ignore
  these jobs.

Jobs on the plain label still work, without a guaranteed order.

### Priority labels

Poll mode only. To put release or deploy jobs first, give them their own label and list it:

```json
{ "name": "acme/app", "labels": ["app-ci"], "priority_labels": ["app-release"] }
```

Their runners carry only the priority label and the system labels, and ordinary runners never carry it. A
queued CI job on `app-ci` therefore can't take a release's runner.

- Use the priority label alone. A job that also asks for `app-ci` matches no runner.
- Add the label to `broker.json` and restart the broker before a workflow uses it, or the job waits. A
  label no job uses yet does no harm.

### Architecture

The broker detects the architecture its Docker host runs and adds `X64` or `ARM64` to its runners.

| `runs-on` | x64 host | ARM64 host |
| --- | --- | --- |
| `[self-hosted, Linux, app-ci]` or `[self-hosted, app-ci]` | Yes | Yes |
| `[self-hosted, Linux, X64, app-ci]` | Yes | Never |
| `[self-hosted, Linux, ARM64, app-ci]` | Never | Yes |

If a workflow needs one architecture, put it in `runs-on`. Otherwise a host of the other kind can take
the job.

## Priority branch

Poll mode only. A release often waits for the checks on the default branch. To run those before the checks
of waiting pull requests:

1. Switch the workflows to [run labels](#run-labels). Without them GitHub may give the runner to a pull
   request job.
2. Add `"priority_branch": "main"` to the repository in `broker.json` on every host, then
   [restart the broker](../broker/README.md#update-or-restart). To undo it, remove the line and restart.
3. Check with a real run. A wrong name, or `refs/heads/main` instead of `main`, has no effect and isn't
   logged.

Only `push` and `workflow_dispatch` runs on that branch count. Scheduled runs don't, and neither do runs
that a pull request can cause on the default branch, such as `workflow_run` or `issue_comment`. The broker
reads the branch and event from GitHub's record of the run.

- **Other jobs can wait a long time.** While these jobs fill the caps, all others wait except jobs on a
  priority label. That includes scheduled runs and the jobs of repositories without this setting.
- **Running jobs are never stopped**, so these jobs still wait for a free slot.
- **It is not a security boundary.** Anyone who can push to the repository can get a run in front, for
  example by changing a workflow file.

## Keep workflows off the pool

**Separate labels are the only safe way.** Give the jobs that must stay off the pool, such as production
releases, a label the pool never lists.

`workflows` in `broker.json` (poll mode only) limits which workflows the broker starts runners for. It is
not a safety boundary: a started runner can still take a job from any other workflow with the same label.

If CI and production share one label, split it before you add the repository. Until then a pool runner may
run a production job. Such a repository also has to stay in poll mode, on one host.

## Caps

- `slots` is how many jobs a host runs at once, across all repositories.
- A repository's `max_concurrent` counts per host. To allow two jobs in total on two hosts, set 1 on each.
  If every host has the full number, the total can go over it.

Nothing counts across hosts except GitHub, which adds up the free slots each host reports in scale-set
mode.

## When a slot pair is removed

The broker removes a pair when its runner exits, when the job it took completes, or when the runner has
had no job for `idle_timeout`. In poll mode it also does so when another runner took the picked job and
this one is idle.

**It never removes a pair while GitHub reports the runner busy**, whichever job it took. An early version
did, and interrupted a production release. GitHub's busy flag lags by seconds, so two more checks apply:

- A pair stays while a `Runner.Worker` process runs in its runner container.
- After another runner took the job, the pair goes only once the runner is older than `lost_race_grace` and
  two checks in a row found it idle.

A restarted broker leaves busy runners from before the restart alone. Each keeps its slot, and counts
against the caps, until GitHub shows it idle.
