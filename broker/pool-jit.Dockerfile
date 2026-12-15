# JIT runner image: the pool image plus an entrypoint that honors
# `run.sh --jitconfig ...` without org registration. Build the base pool
# image first (../pool), then from this folder:
#   docker build -t ci-runner-pool-runner:jit -f pool-jit.Dockerfile .
# The job-started hook and all tooling/caches env come from the base image.
FROM ci-runner-pool-runner:local
COPY --chmod=755 pool-jit-entrypoint.sh /usr/local/bin/runner-entrypoint
