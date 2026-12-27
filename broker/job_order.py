"""Job selection: which queued job gets the next runner (pure logic, unit-tested)."""

import calendar
import time


def parse_ts(value):
    return calendar.timegm(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ"))


def job_is_eligible(job, repo_cfg):
    if repo_cfg.priority_labels_for(job) or repo_cfg.run_labels_for(job):
        return True
    wanted = {str(label).lower() for label in job.get("labels", [])}
    return wanted.issubset(repo_cfg.advertised_labels())


def choose_job(jobs_by_repo, repo_cfgs, running_total, running_by_repo, in_flight_ids, max_concurrent):
    """Next eligible queued job across enabled repos, honoring caps.

    Priority jobs (carrying one of their repo's priority_labels) go before
    every other job. Within both groups the repo with the lowest
    priority_level goes first. Within a level, ordinary jobs of their repo's
    priority_branch go first, then the oldest job.

    jobs_by_repo: {repo_name: {"private": bool, "jobs": [...]}}
    Returns (RepoConfig, job) or None.
    """
    if running_total >= max_concurrent:
        return None
    best = None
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
            group = 0 if repo_cfg.priority_labels_for(job) else 1 if repo_cfg.on_priority_branch(job) else 2
            key = (group > 0, repo_cfg.priority_level, group,
                   parse_ts(job["created_at"]) if job.get("created_at") else 0)
            if best is None or key < best[0]:
                best = (key, repo_cfg, job)
    if best is None:
        return None
    return best[1], best[2]
