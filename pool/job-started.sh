#!/bin/bash
# The runner's job-started hook (ACTIONS_RUNNER_HOOK_JOB_STARTED). It runs before the job's
# service containers start, so each job gets an empty Docker daemon: nothing another repo's job
# left behind (containers, networks, anonymous volumes) is visible or holds a port. Pulled images
# stay, so postgres:17 is not downloaded again.
set -u
ids=$(docker ps --all --quiet)
[ -n "$ids" ] && docker rm --force --volumes $ids >/dev/null
docker network prune --force >/dev/null
docker volume prune --force >/dev/null
docker image prune --force >/dev/null
exit 0
