# Security

Anyone who can get a job onto the pool can run code on your host. Serve only private repositories whose
contributors you would trust with that machine.

## What never to serve

- **Public repositories.** The broker starts runners only for repositories that GitHub says are private,
  and asks again every minute. If the answer is no, it also removes that repository's runners that are still
  waiting for a job. If the check fails, it only starts no new ones. The log gives the reason, and running
  jobs finish. This works only while the broker runs.
- **Before you make a repository public**, remove it from `broker.json` and
  [restart the broker](../broker/README.md#update-or-restart), which removes its idle runners. This also
  works for the last repository in the list. Remove any other self-hosted runner yourself. Before you change
  the visibility, wait for the `serving …` line, check that the log has no `startup sweep failed`, and check
  that **Settings > Actions > Runners** shows no runner that is idle or active. An offline entry can remain
  there for a while.
- **Fork pull requests and `pull_request_target` workflows.** The broker doesn't check for either. Keep
  **Run workflows from fork pull requests** switched off in the repository's Actions settings.

GitHub also [advises against self-hosted runners for public repositories](https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners).
This repository's own CI uses only GitHub-hosted runners and never `pull_request_target`.

## What a job can reach

Slots keep well-behaved jobs apart. They don't contain hostile code.

- **The slot's Docker daemon is privileged.** Docker-in-Docker needs that, and a job controls the daemon.
  Docker says a privileged container is
  [not a securely sandboxed process](https://docs.docker.com/reference/cli/docker/container/run/#privileged)
  and can take control of its host. Here that is the Docker VM, or the machine itself on Linux.
- **The broker holds the host's Docker socket**, which is equivalent to root in the same place. It
  publishes no ports. A job that breaks out can reach the socket and the App key.
- **The runner container** has all capabilities dropped and `no-new-privileges` set. It gets its own
  daemon's socket, not the host's.

## What stays between jobs

Each job gets a new runner, registered for one repository and one job, and a new Docker daemon. The broker
empties the slot's workspace and `/tmp` before each job. If that fails, the slot takes no job until it works
again, and the log says why. The daemon's data is deleted after each job. That deletion is best-effort: if
it fails, the data stays for the slot's next job, and the log may not say so.

**The slot's caches stay**, and the next job there can come from another repository. The caches
are the tool cache, package stores, browsers and Go caches. A job can read or change what an earlier job
left, so don't write secrets there, and don't pool repositories that shouldn't affect each other.

## Keys and tokens

- The GitHub App key is a file on the host, mounted read-only into the broker container. It isn't in an
  image, an environment variable, a log or a job container.
- The broker signs its own App tokens. Installation tokens (1 hour) stay in memory.
- A runner gets only its own JIT configuration, valid for that one runner.

[Create the GitHub App](../broker/README.md#create-the-github-app) lists the permissions, how to protect
the key and what to do if it leaks.

## Which jobs the pool runs

`workflows` and `priority_branch` are not security boundaries. Only separate labels
[keep a workflow off the pool](job-assignment.md#keep-workflows-off-the-pool).
