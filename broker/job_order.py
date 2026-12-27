"""Job selection: which queued job gets the next runner (pure logic, unit-tested)."""

import calendar
import math
import time

# Conclusions of a finished run that say whether main is red. Others, such as
# cancelled and skipped, say nothing about it.
RED = {"success": False, "failure": True, "timed_out": True, "startup_failure": True}


def main_is_red(push_runs):
    """Whether, for any workflow, the newest of these runs that passed or
    failed is one that failed."""
    newest = {}
    for run in sorted(push_runs, key=lambda run: run["run_number"]):
        if run["conclusion"] in RED:
            newest[run["workflow_id"]] = RED[run["conclusion"]]
    return any(newest.values())


def parse_ts(value):
    return calendar.timegm(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ"))


def job_is_eligible(job, repo_cfg):
    if repo_cfg.priority_labels_for(job) or repo_cfg.run_labels_for(job):
        return True
    wanted = {str(label).lower() for label in job.get("labels", [])}
    return wanted.issubset(repo_cfg.advertised_labels())


def can_fix_main(job, repo_cfg):
    """Whether job goes first while its repo's main is red: a priority_branch
    job, or a pull request whose branch is named [<anything>/]fix-main-*."""
    if repo_cfg.on_priority_branch(job):
        return True
    return (bool(repo_cfg.priority_branch) and job.get("event") == "pull_request"
            and (job.get("branch") or "").rsplit("/", 1)[-1].startswith("fix-main-"))


def choose_job(jobs_by_repo, repo_cfgs, running_total, running_by_repo, in_flight_ids, max_concurrent,
               repo_is_red=lambda repo_cfg: False, long_wait=math.inf, went_ahead=None):
    """Next eligible queued job across enabled repos, honoring caps.

    Priority jobs (carrying one of their repo's priority_labels) go before
    every other job. Within both groups the repo with the lowest
    priority_level goes first. Within a level, ordinary jobs of their repo's
    priority_branch go first, then the oldest job.

    Between priority jobs and all others go jobs that can fix a red main, by
    level and then age. repo_is_red(repo_cfg) asks GitHub, so it is called
    only while the answer can change the choice.

    After those goes the job that has waited longest, if that is more than
    long_wait seconds. For a job that already went ahead this way, the wait
    counts from then (went_ahead: {job id: time}), so one that no runner takes
    leaves the place to the others.

    jobs_by_repo: {repo_name: {"private": bool, "jobs": [...]}}
    Returns (RepoConfig, job) or None. A job that went before the one that
    would otherwise be next has "main_is_red" or "waited" (in seconds) set.
    """
    if running_total >= max_concurrent:
        return None
    best = None
    longest = None  # the job that has waited longest, as (key, RepoConfig, job)
    fixes = {}  # repo name -> its first job that can fix main, as (key, RepoConfig, job)
    for repo_cfg in repo_cfgs:
        if not repo_cfg.enabled:
            continue
        info = jobs_by_repo.get(repo_cfg.name)
        if not info or not info["private"]:
            continue
        if running_by_repo.get(repo_cfg.name, 0) >= repo_cfg.max_concurrent:
            continue
        for job in info["jobs"]:
            if job["id"] in in_flight_ids or not job_is_eligible(job, repo_cfg):
                continue
            if repo_cfg.workflows and job.get("workflow_path") not in repo_cfg.workflows:
                continue  # same label, excluded workflow (e.g. app-two production/release)
            created = parse_ts(job["created_at"]) if job.get("created_at") else 0
            group = 0 if repo_cfg.priority_labels_for(job) else 1 if repo_cfg.on_priority_branch(job) else 2
            key = (group > 0, repo_cfg.priority_level, group, created)
            if best is None or key < best[0]:
                best = (key, repo_cfg, job)
            if created:
                key = (max(created, (went_ahead or {}).get(job["id"], 0)), key)
                if longest is None or key < longest[0]:
                    longest = (key, repo_cfg, job)
            key = (repo_cfg.priority_level, created)
            if can_fix_main(job, repo_cfg) and (repo_cfg.name not in fixes or key < fixes[repo_cfg.name][0]):
                fixes[repo_cfg.name] = (key, repo_cfg, job)
    if best is None:
        return None
    _key, best_cfg, best_job = best
    if best_cfg.priority_labels_for(best_job):
        return best_cfg, best_job
    now = time.time()
    if longest and (longest[2] is best_job or now - longest[0][0] <= long_wait):
        longest = None  # next anyway, or not long enough
    ordered = sorted(fixes.values(), key=lambda fix: fix[0])
    if longest is None and ordered and ordered[-1][2] is best_job:
        ordered.pop()  # next with either answer
    for _key, repo_cfg, job in ordered:
        if repo_is_red(repo_cfg):
            return repo_cfg, job if longest is None and job is best_job else {**job, "main_is_red": True}
    if longest:
        _key, repo_cfg, job = longest
        return repo_cfg, {**job, "waited": int(now - parse_ts(job["created_at"]))}
    return best_cfg, best_job
