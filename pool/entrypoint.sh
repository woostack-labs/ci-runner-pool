#!/bin/bash
# Registers the runner to the configured org/repo on its first start, keeps the registration in the
# /srv/runner volume so later starts (and new images) reuse it, then runs it. Exits once DNS or the
# Docker sidecar has been gone for two minutes: after a Docker restart a container can keep a stale
# network and retry the broker forever, and exiting lets the restart policy start it again inside
# the sidecar's current network.
set -u
state=/srv/runner
mkdir -p "$state/registration" "$state/work"
cd /home/runner

# The runner reads and writes its registration in its own folder; point those names at the volume.
files=(.runner .credentials .credentials_rsaparams)
for f in "${files[@]}"; do
  [ -e "$state/registration/$f" ] && ln -sfn "$state/registration/$f" "$f"
done

if [ ! -s .runner ]; then
  if [ -z "${RUNNER_TOKEN:-}" ]; then
    echo "Not registered yet: set RUNNER_TOKEN to an org registration token (see README.md)." >&2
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
# A background job starts with SIGINT ignored, so run.sh can't pass a stop on; send SIGTERM to the
# listener itself, which closes its GitHub session (otherwise the runner shows offline for a few
# minutes after every restart) and lets run.sh exit.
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
