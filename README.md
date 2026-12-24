# ci-runner-pool

Run GitHub Actions jobs for the private repositories of a personal GitHub account on your own
machines, with a fresh runner for every job.

A broker on each host watches for queued jobs. For each one it starts a slot pair: a just-in-time
(JIT) runner container and that runner's own Docker daemon in a second container. Jobs running side by
side don't share a daemon, a port or a workspace, and a job's service containers answer on `127.0.0.1`.

Hosts can run Windows, macOS or Linux, on x64 or ARM64. Jobs always run in Linux containers.

## When not to use it

- **Public repositories, fork pull requests or `pull_request_target`:** anyone could run code on your
  machine. Use GitHub-hosted runners.
- **Code you don't trust, even in a private repository:** a job can break out of its containers. See
  [Security](#security).
- **Organizations:** try the organization's shared runners first. Personal accounts can't share
  runners between repositories, which is the gap this fills.
- **Jobs that need a macOS or Windows runner.**

## How a job runs

This is poll mode, the default. In scale-set mode, GitHub first assigns the job to one host.

```mermaid
sequenceDiagram
  accTitle: A job from queued to removed in poll mode
  accDescr: GitHub queues a job. When a slot is free, the broker gets a runner configuration from GitHub and starts a slot pair. GitHub gives the runner any queued job its labels match. If that is another job, the first one stays queued and gets a new runner. When the job ends, the broker removes both containers.
  participant G as GitHub
  box transparent Your host
    participant B as Broker
    participant S as Slot pair
  end
  G->>B: Job is queued
  Note over B: Waits for a free slot
  B->>G: Requests a one-job runner with matching labels
  B->>S: Starts the runner and its own Docker daemon
  G->>S: Assigns any queued job the labels match
  Note over G,S: If it is another job, the first stays queued<br/>and gets a new runner
  S->>G: Runs the job and reports the result
  B->>S: Removes both containers
```

GitHub documents no order for the jobs it assigns. Add the run ID to the label, as below, to keep other
runs that use a custom label from taking the runner. [How jobs get runners](docs/job-assignment.md)
covers labels, order, caps and several hosts.

## Quickstart

You need Docker with about 7 GB of memory per slot plus 2 GB, on a
[host that stays awake](broker/README.md#prepare-the-host). Run everything from the repository root.

1. Build the runner images:

   ```sh
   docker build -t ci-runner-pool-runner:local pool
   docker build -t ci-runner-pool-runner:jit -f broker/pool-jit.Dockerfile broker
   ```

2. [Create a GitHub App](broker/README.md#create-the-github-app), install it on the private
   repositories to serve, and download its key.

3. Add the key and the config. On Windows, restrict the key file to your user instead of `chmod`:

   ```sh
   mkdir -p broker/secrets broker/slots
   mv <downloaded-key>.pem broker/secrets/github-app-key.pem
   chmod 600 broker/secrets/github-app-key.pem
   cp broker/broker.example.json broker/broker.json
   ```

   In `broker/broker.json`, set `app_id`, `installation_id` and `host_id`, and replace the example
   `repos` with yours:

   ```json
   "repos": [{ "name": "acme/app", "labels": ["app-ci"], "max_concurrent": 2 }]
   ```

4. Start the broker and wait for a line with `serving acme/app`:

   ```sh
   cd broker
   docker compose up -d
   docker compose logs -f broker
   ```

5. Point a job at the pool and push:

   ```yaml
   runs-on: [self-hosted, Linux, "app-ci--${{ github.run_id }}"]
   ```

   While it runs, a `jitpool-…` runner is listed under the repository's **Settings > Actions > Runners**.

## Security

- The broker holds the host's Docker socket and each slot's Docker daemon is privileged. Treat both
  as root in the Docker VM, and use a host you would trust as CI infrastructure.
- The GitHub App key is a file on the host that only the broker mounts.
- Workspaces are wiped between jobs. A slot's caches and `/tmp` are not, even between repositories.
- Only labels keep a workflow off the pool.

Read [Security](docs/security.md) before you add a repository.

## More

- [How jobs get runners](docs/job-assignment.md): labels, priorities, caps, architectures, several hosts
- [Broker manual](broker/README.md): settings, updates, troubleshooting
- [Runner image](pool/README.md): what's installed, and running it without the broker
