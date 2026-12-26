# How jobs get runners

**The broker decides which runner to start. GitHub decides which job that runner gets:** any queued job
its labels match, in no documented order. Newer jobs often go first. Labels are the only control you have
over that choice.

- [Which job goes next](#which-job-goes-next)
- [Labels](#labels): [run labels](#run-labels), [priority labels](#priority-labels), [architecture](#architecture)
- [Priority level](#priority-level)
- [Priority branch](#priority-branch)
- [Keep workflows off the pool](#keep-workflows-off-the-pool)
- [Caps](#caps)
- [Several hosts](#several-hosts)
- [When a slot pair is removed](#when-a-slot-pair-is-removed)

## Which job goes next

Every `poll_interval` seconds the broker lists unfinished jobs and starts at most one runner. It takes
the first job in this order that has a matching label and fits the [caps](#caps):

1. jobs on a [priority label](#priority-labels) before all others
2. then jobs of the repository with the lowest [priority level](#priority-level)
3. then jobs of a [priority branch](#priority-branch), except that the branch makes no difference between
   jobs on a priority label
4. then the oldest job

With no levels set, step 2 has no effect. Just before starting, the broker checks that no other runner has
taken the job.

If the runner takes a different job, the broker counts it against that job and lets the passed-over job
have another runner.

A persistent runner still registered on the repository can win jobs from the pool. It starts in 1 to 3
seconds, while the broker polls every 20 and then starts a slot. To use only the pool, stop that runner's
container without deregistering it.

## Labels

A job matches when the runner has every label in its `runs-on`. An ordinary runner carries `self-hosted`,
`Linux`, `X64` or `ARM64`, and the repository's `labels`.

Give every self-hosted job in a pool repository a custom label. A job that asks only for `self-hosted`,
`Linux` or an architecture matches every runner of that repository, including those started for run labels
and priority labels.

### Run labels

In the workflow, add `--` and the run ID to the repository's label. `broker.json` keeps the plain label:

```yaml
runs-on: [self-hosted, Linux, "app-ci--${{ github.run_id }}"]
```

The job's runner then carries only that label and the system labels. Another run can take it only with a
job that asks only for `self-hosted`, `Linux` or an architecture, as [Labels](#labels) says. In a repository
without such jobs, this is the only way to make sure the runner takes a job of the run it was started for. It
has been checked on GitHub: on 2026-12-24, 73 jobs in three repositories all ran on runners started for
their own run.

- Jobs of one run can still swap runners. To prevent that, give each its own suffix, for example
  `--${{ github.run_id }}-lint`, or `--${{ github.run_id }}-${{ strategy.job-index }}` in a matrix.
- Use the run label instead of the plain label. A job that asks for both matches no runner.
- The repository's own label must not contain `--`, and priority labels take no suffix.
- Update the broker before a workflow switches. Older brokers and persistent runners ignore these jobs.

Jobs on the plain label still work, without a guaranteed order.

### Priority labels

To put release or deploy jobs first, give them their own label and list it:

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

If a workflow needs one architecture, put it in `runs-on`. A repository belongs to
[one host](#several-hosts), so the pool can't run its jobs on both.

## Priority level

To put some repositories before others, give them a `priority_level` in `broker.json`. The lowest number
goes first, and repositories can share one:

```json
{ "name": "acme/app", "labels": ["app-ci"], "priority_level": 1 },
{ "name": "acme/web", "labels": ["web-ci"], "priority_level": 2 },
{ "name": "acme/api", "labels": ["api-ci"], "priority_level": 2 },
{ "name": "acme/docs", "labels": ["docs-ci"] }
```

Here `acme/app` goes first, then `acme/web` and `acme/api` together, then `acme/docs`: a repository without
a level comes after all that have one. [Restart the broker](../broker/README.md#update-or-restart) after a
change. To undo it, remove the lines and restart.

- **Lower repositories can wait a long time**, for as long as higher ones keep the slots full. A repository
  at its own `max_concurrent` doesn't hold up the others, so set it below `slots` to leave them room.
- **Priority labels still come first.** A release of `acme/docs` goes before an ordinary job of `acme/app`.
  Between two releases, the level decides.
- **Running jobs are never stopped.** The level only decides which waiting job gets the next free slot.

## Priority branch

A release often waits for the checks on the default branch. To run those before the checks of waiting pull
requests in repositories of the same [level](#priority-level):

1. Switch the workflows to [run labels](#run-labels). Without them GitHub may give the runner to a pull
   request job.
2. Add `"priority_branch": "main"` to the repository in `broker.json`, then [restart the
   broker](../broker/README.md#update-or-restart). To undo it, remove the line and restart.
3. Check with a real run. A wrong name, or `refs/heads/main` instead of `main`, has no effect and isn't
   logged.

Only `push` and `workflow_dispatch` runs on that branch count. Scheduled runs don't, and neither do runs
that a pull request can cause on the default branch, such as `workflow_run` or `issue_comment`. The broker
reads the branch and event from GitHub's record of the run.

- **Other jobs can wait a long time.** While these jobs fill the caps, all others wait except jobs on a
  priority label and jobs of repositories with a lower [level](#priority-level) number. That includes
  scheduled runs and the jobs of repositories without this setting.
- **Running jobs are never stopped**, so these jobs still wait for a free slot.
- **It is not a security boundary.** Anyone who can push to the repository can get a run in front, for
  example by changing a workflow file.

## Keep workflows off the pool

**Separate labels are the only safe way.** Give the jobs that must stay off the pool, such as production
releases, a label the pool never lists.

`workflows` in `broker.json` limits which workflows the broker starts runners for. It is not a safety
boundary: a started runner can still take a job from any other workflow with the same label.

If CI and production share one label, split it before you add the repository. Until then a pool runner may
run a production job.

## Caps

- `slots` is how many jobs a host runs at once, across all repositories.
- A repository's `max_concurrent` is how many of those jobs can be its own.

## Several hosts

**Each repository belongs to one host.** To use a second host, set up a broker there and divide the
repositories: list each one in the `broker.json` of one host only. Leave it out of the others instead of
setting `enabled` to `false`, because a broker also checks its disabled repositories for busy runners. The
hosts can use the same GitHub App.

Brokers don't know about each other. If two hosts list the same repository, both can start a runner for the
same job. While one host runs a job of that repository in its slot 1, the other also holds its own slot 1,
even for other repositories, and counts that runner against its caps. The second host can then look stuck.

To move a repository, remove it from the first host and
[restart that broker](../broker/README.md#update-or-restart). Then add it on the second host and restart
that one. Its jobs stay queued in between.

Scale-set mode, which let several hosts share a repository, was removed. The last commit that has it is
`19eeb90`. A broker whose `broker.json` still asks for it doesn't start. Scale sets stay registered on GitHub
after the broker stops, and only the old code can delete them (`ScaleSetService.delete_scale_set`). Stop the
old broker first: while it runs, it creates a deleted scale set again.

## When a slot pair is removed

The broker removes a pair when its runner exits, when the job it took completes, or when the runner has
had no job for `idle_timeout`. It also does so when another runner took the picked job and this one is idle,
or when the repository is no longer private and the runner still waits for a job.

**It never removes a pair while GitHub reports the runner busy**, whichever job it took. An early version
did, and interrupted a production release. GitHub's busy flag lags by seconds, so two more checks apply:

- A pair stays while a `Runner.Worker` process runs in its runner container.
- After another runner took the job, the pair goes only once the runner is older than `lost_race_grace` and
  two checks in a row found it idle.

If GitHub can't list a repository's runners, for example because the App was removed from it, the process
check decides alone. The other repositories are served as usual.

A restarted broker leaves busy runners from before the restart alone. Each keeps its slot, and counts
against the caps, until it is idle. If its repository can't be read at that start, it doesn't count against
the repository's own `max_concurrent`.
