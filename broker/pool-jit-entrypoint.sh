#!/bin/bash
# JIT variant of pool/entrypoint.sh. The persistent branch is
# identical to the pool's (org registration kept in the state volume); the
# broker only ever uses the --jitconfig branch: GitHub registers an
# ephemeral, single-job, repo-scoped runner from the encoded config, so no
# RUNNER_TOKEN, no registration files, and no org are involved. Caches under
# /srv/runner (the slot's state volume) still persist across jobs.
set -u
state=/srv/runner
mkdir -p "$state/registration" "$state/work"
cd /home/runner

if [ "${1:-}" = "--jitconfig" ]; then
  ./run.sh "$@" &
  runner=$!
  stop_runner() { kill -TERM "$runner" 2>/dev/null; wait "$runner" 2>/dev/null; }
  trap 'stop_runner; exit 0' TERM INT
  wait "$runner"
  exit $?
fi

# Persistent mode (kept for parity with the pool image; unused by the broker).
files=(.runner .credentials .credentials_rsaparams)
for f in "${files[@]}"; do
  [ -e "$state/registration/$f" ] && ln -sfn "$state/registration/$f" "$f"
done

if [ ! -s .runner ]; then
  if [ -z "${RUNNER_TOKEN:-}" ]; then
    echo "Not registered yet: set RUNNER_TOKEN to an org registration token (see pool README)." >&2
    exit 1
  fi
  ./config.sh --unattended --replace \
    --url "https://github.com/${RUNNER_ORG:-your-org}" \
    --token "$RUNNER_TOKEN" \
    --runnergroup "${RUNNER_GROUP:-Default}" \
    --name "${RUNNER_NAME:?set RUNNER_NAME}" \
    --labels "${RUNNER_LABELS:?set RUNNER_LABELS}" \
    --work "$state/work" || exit 1
  for f in "${files[@]}"; do
    [ -f "$f" ] && [ ! -L "$f" ] && mv "$f" "$state/registration/$f" && ln -s "$state/registration/$f" "$f"
  done
fi
# Jobs never see the token.
unset RUNNER_TOKEN

./run.sh "$@" &
runner=$!
stop_runner() { pkill -TERM -x Runner.Listener; wait "$runner"; }
trap 'stop_runner; exit $?' TERM INT

failures=0
while kill -0 "$runner" 2>/dev/null; do
  sleep 30 &
  wait $!
  if getent hosts broker.actions.githubusercontent.com >/dev/null && docker info >/dev/null 2>&1; then
    failures=0
  elif ((++failures >= 4)); then
    echo "No DNS or Docker sidecar for two minutes; stopping the runner so it restarts." >&2
    stop_runner
    exit 1
  fi
done
wait "$runner"
