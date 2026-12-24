#!/usr/bin/env python3
"""jit-broker: shared self-hosted runner pool for a personal account's private repos.

Polls a fixed allowlist of private repos for queued workflow jobs, enforces a
global concurrency cap (and per-repo caps), mints a just-in-time (JIT) runner
config per job via the GitHub API, and starts one slot PAIR per job on this
host: a runner container (ci-runner-pool-runner:jit) sharing the network
namespace of its own private Docker-in-Docker sidecar, so a job's `services:`
containers answer on the runner's 127.0.0.1 and jobs never share a daemon,
a port, or the host Docker socket. The sidecar is a nested daemon with its
own data volume; job steps can never reach the host daemon or this broker.

Authentication is a GitHub App: a short-lived RS256 JWT signed with the App
private key (read from a secret file, never from the environment) is traded
for a 1-hour installation token held only in memory. The installation token
and the per-job JIT configs are never logged and never passed to job
containers (the JIT config goes to the runner as an argv, as GitHub intends;
it is valid for that one ephemeral runner only).

Standard library only. Run with:
  broker.py --config broker.json           live (needs the App key file)
  broker.py --config broker.json --dry-run --fixture fake.json --cycles 3
                                            fake GitHub + fake executor
"""

import argparse
import base64
import calendar
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

# --------------------------------------------------------------------------
# logging (timestamps, one line per event; callers must never pass secrets)
# --------------------------------------------------------------------------

def log(message):
    print(f"{time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime())} {message}", flush=True)


# --------------------------------------------------------------------------
# GitHub App JWT (RS256) with a minimal DER reader, stdlib only
# --------------------------------------------------------------------------

_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")  # RFC 8017 DigestInfo
_RSA_OID = bytes.fromhex("2a864886f70d010101")


class BrokerError(RuntimeError):
    pass


def _read_tlv(data, pos):
    if pos + 2 > len(data):
        raise BrokerError("truncated private key")
    tag, length = data[pos], data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise BrokerError("bad length in private key")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + length > len(data):
        raise BrokerError("truncated private key")
    return tag, data[pos:pos + length], pos + length


def _sequence_items(body):
    items, pos = [], 0
    while pos < len(body):
        tag, value, pos = _read_tlv(body, pos)
        items.append((tag, value))
    return items


def _pkcs1_numbers(der):
    """(n, e, d) from a PKCS#1 RSAPrivateKey."""
    tag, body, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise BrokerError("expected a DER SEQUENCE in private key")
    items = _sequence_items(body)
    if len(items) < 4 or any(t != 0x02 for t, _ in items[:4]):
        raise BrokerError("not an RSA private key")
    return (int.from_bytes(items[1][1], "big"),
            int.from_bytes(items[2][1], "big"),
            int.from_bytes(items[3][1], "big"))


def parse_private_key(pem):
    """(n, e, d) from a PEM RSA key in PKCS#1 or unencrypted PKCS#8 form."""
    lines = [ln.strip() for ln in pem.strip().splitlines()]
    if not lines or not lines[0].startswith("-----BEGIN"):
        raise BrokerError("private key file is not PEM")
    kind = lines[0]
    try:
        body = base64.b64decode("".join(ln for ln in lines if ln and not ln.startswith("-----")))
    except Exception:
        raise BrokerError("private key file is not valid base64 PEM") from None
    if "RSA PRIVATE KEY" in kind:
        return _pkcs1_numbers(body)
    if "ENCRYPTED" in kind:
        raise BrokerError("encrypted private keys are not supported; use the key GitHub generated")
    if "PRIVATE KEY" in kind:
        tag, seq, _ = _read_tlv(body, 0)
        if tag != 0x30:
            raise BrokerError("expected a DER SEQUENCE in private key")
        items = _sequence_items(seq)
        if len(items) < 3 or items[1][0] != 0x30 or items[2][0] != 0x04:
            raise BrokerError("not a PKCS#8 private key")
        oid_tag, oid, _ = _read_tlv(items[1][1], 0)
        if oid_tag != 0x06 or oid != _RSA_OID:
            raise BrokerError("private key is not RSA")
        return _pkcs1_numbers(items[2][1])
    raise BrokerError(f"unsupported private key type: {kind}")


def _sign_rs256(message, n, d):
    size = (n.bit_length() + 7) // 8
    digest_info = _SHA256_PREFIX + hashlib.sha256(message).digest()
    padding = size - len(digest_info) - 3
    if padding < 8:
        raise BrokerError("private key too small")
    encoded = b"\x00\x01" + b"\xff" * padding + b"\x00" + digest_info
    return pow(int.from_bytes(encoded, "big"), d, n).to_bytes(size, "big")


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def app_jwt(app_id, numbers, now=None):
    """JWT for the GitHub App API, valid 9 minutes (GitHub allows 10)."""
    now = int(time.time() if now is None else now)
    n, _e, d = numbers
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = {"iat": now - 60, "exp": now + 540, "iss": str(app_id)}
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode()
    return f"{header}.{payload}.{_b64url(_sign_rs256(signing_input, n, d))}"


def read_secret_file(path, what="secret"):
    """Read a secret file (the App private key). Errors never echo content."""
    try:
        with open(path, encoding="utf-8") as handle:
            content = handle.read().strip()
    except OSError as err:
        raise BrokerError(f"cannot read {what} file {path}: {err.strerror or err}") from None
    if not content:
        raise BrokerError(f"{what} file {path} is empty")
    return content


# --------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------

def arch_label(machine=None):
    """GitHub architecture label for a machine string (X64 or ARM64)."""
    value = (machine or platform.machine()).lower()
    return {"x86_64": "X64", "amd64": "X64", "arm64": "ARM64", "aarch64": "ARM64"}.get(value, value.upper())


ARCH_LABEL = arch_label()
SYSTEM_LABELS = {"self-hosted", "linux", ARCH_LABEL.lower()}
RUN_STATES = ("queued", "in_progress", "waiting", "pending")
MODES = ("poll", "scaleset")
RUN_LABEL_SEPARATOR = "--"      # "<repo label>--<run id>" binds a runner to one run
# Events whose runs count for a priority_branch. An allowlist: GitHub also
# reports that branch for events a pull request causes (workflow_run, issue_comment).
PRIORITY_BRANCH_EVENTS = ("push", "workflow_dispatch")


@dataclass
class RepoConfig:
    name: str                       # owner/repo
    labels: list = field(default_factory=list)
    enabled: bool = True
    max_concurrent: int = 1
    workflows: list = field(default_factory=list)  # path allowlist; empty = all workflows
    mode: str = ""                  # "" = Config.mode; per-repo override (poll|scaleset)
    priority_labels: list = field(default_factory=list)  # poll mode: served first, by runners carrying only them
    priority_branch: str = ""       # poll mode: this branch's checks go before pull request checks

    def effective_mode(self, config):
        return self.mode or config.mode

    def _priority_set(self):
        return {label.lower() for label in self.priority_labels}

    def advertised_labels(self):
        """Labels an ordinary (non-priority) runner of this repo carries.
        Priority labels are left off, so only a priority runner can match a
        priority job and a priority runner can match nothing else."""
        return SYSTEM_LABELS | ({label.lower() for label in self.labels} - self._priority_set())

    def priority_labels_for(self, job):
        """Configured priority labels a priority runner for job carries, or []
        when job is not a priority job (it carries no priority label, or it
        also needs a label outside the system and priority labels)."""
        wanted = {str(label).lower() for label in job.get("labels", [])}
        priority = self._priority_set()
        if not wanted & priority or not wanted.issubset(SYSTEM_LABELS | priority):
            return []
        return [label for label in self.priority_labels if label.lower() in wanted]

    def on_priority_branch(self, job):
        return (bool(self.priority_branch) and job.get("branch") == self.priority_branch
                and job.get("event") in PRIORITY_BRANCH_EVENTS)

    def run_labels_for(self, job):
        """The job's run labels ("<ordinary label>--<suffix>"), or [] when it
        has none or also needs a label that is neither one nor a system label."""
        ordinary = {label.lower() for label in self.labels} - self._priority_set()
        custom = [str(label) for label in job.get("labels", [])
                  if str(label).lower() not in SYSTEM_LABELS]
        for label in custom:
            base, _, suffix = label.lower().partition(RUN_LABEL_SEPARATOR)
            if base not in ordinary or not suffix:
                return []
        return custom


@dataclass
class Config:
    app_id: str = ""
    installation_id: str = ""
    app_private_key_file: str = "/run/secrets/github-app-key.pem"
    api_url: str = "https://api.github.com"
    repos: list = field(default_factory=list)      # list[RepoConfig]
    max_concurrent: int = 3                          # global cap
    slots: int = 2                                   # slot pairs defined on this host
    poll_interval: int = 20
    idle_timeout: int = 240                          # kill a runner that got no job
    lost_race_grace: int = 60                        # min runner age before a lost-race teardown
    idle_cooldown: int = 600                         # after an idle-timeout, skip that job this long
    job_poll_interval: int = 10
    slot_dir: str = "/app/slots"                     # rendered per-slot compose files live here
    template_file: str = "slot.compose.template.yaml"
    runner_image: str = "ci-runner-pool-runner:jit"
    mode: str = "poll"                               # poll (default) or scaleset
    host_id: str = "pool1"                           # unique per host; names scale sets/runners
    slot_project_prefix: str = "jitpool"             # compose project prefix per slot (jitpool-s1...)
                                                     # set per broker instance when two brokers share one host

    @classmethod
    def from_file(cls, path):
        try:
            with open(path, encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, ValueError) as err:
            raise BrokerError(f"cannot read config {path}: {err}") from None
        cfg = cls()
        cfg.app_id = str(raw.get("app_id", "")).strip()
        cfg.installation_id = str(raw.get("installation_id", "")).strip()
        cfg.app_private_key_file = raw.get("app_private_key_file", cfg.app_private_key_file)
        cfg.api_url = str(raw.get("api_url", cfg.api_url)).rstrip("/")
        cfg.max_concurrent = int(raw.get("max_concurrent", cfg.max_concurrent))
        cfg.slots = int(raw.get("slots", cfg.slots))
        cfg.poll_interval = max(5, int(raw.get("poll_interval", cfg.poll_interval)))
        cfg.idle_timeout = int(raw.get("idle_timeout", cfg.idle_timeout))
        cfg.lost_race_grace = max(0, int(raw.get("lost_race_grace", cfg.lost_race_grace)))
        cfg.idle_cooldown = max(0, int(raw.get("idle_cooldown", cfg.idle_cooldown)))
        cfg.job_poll_interval = int(raw.get("job_poll_interval", cfg.job_poll_interval))
        cfg.slot_dir = raw.get("slot_dir", cfg.slot_dir)
        cfg.template_file = raw.get("template_file", cfg.template_file)
        cfg.runner_image = raw.get("runner_image", cfg.runner_image)
        cfg.mode = str(raw.get("mode", cfg.mode)).strip().lower() or "poll"
        cfg.host_id = str(raw.get("host_id", cfg.host_id)).strip().lower()
        cfg.slot_project_prefix = str(raw.get("slot_project_prefix", cfg.slot_project_prefix)).strip().lower()
        for entry in raw.get("repos", []):
            cfg.repos.append(RepoConfig(
                name=entry["name"],
                labels=[str(x) for x in entry.get("labels", [])],
                enabled=bool(entry.get("enabled", True)),
                max_concurrent=int(entry.get("max_concurrent", 1)),
                workflows=[str(x) for x in entry.get("workflows", [])],
                mode=str(entry.get("mode", "")).strip().lower(),
                priority_labels=[str(x) for x in entry.get("priority_labels", [])],
                priority_branch=str(entry.get("priority_branch", "")).strip(),
            ))
        if cfg.max_concurrent < 1 or cfg.slots < 1:
            raise BrokerError("max_concurrent and slots must be at least 1")
        if cfg.slots > cfg.max_concurrent:
            raise BrokerError("slots cannot exceed max_concurrent (raise the cap first)")
        if not cfg.repos:
            raise BrokerError("config lists no repos")
        if cfg.mode not in MODES:
            raise BrokerError(f"mode must be one of {MODES}, got {cfg.mode!r}")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", cfg.host_id):
            raise BrokerError(f"host_id {cfg.host_id!r} must be lowercase letters/digits/hyphens")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", cfg.slot_project_prefix):
            raise BrokerError(f"slot_project_prefix {cfg.slot_project_prefix!r} must be lowercase letters/digits/hyphens")
        for repo_cfg in cfg.repos:
            if repo_cfg.mode and repo_cfg.mode not in MODES:
                raise BrokerError(f"{repo_cfg.name}: mode must be one of {MODES}")
            if repo_cfg.enabled and repo_cfg.effective_mode(cfg) == "scaleset" and repo_cfg.workflows:
                # GitHub assigns by label only; a workflow-path allowlist cannot
                # be enforced for a scale set (the same label may serve several
                # workflows). Keep such a repo in poll mode on every host.
                raise BrokerError(
                    f"{repo_cfg.name}: workflows allowlist cannot be enforced in scaleset mode; "
                    "set this repo's mode to poll (on all hosts) or remove the allowlist")
            if repo_cfg.enabled and repo_cfg.effective_mode(cfg) == "scaleset" and repo_cfg.priority_labels:
                # A scale set advertises one label set; a priority runner needs
                # its own, so priority labels are a poll-mode feature.
                raise BrokerError(
                    f"{repo_cfg.name}: priority_labels need poll mode; "
                    "set this repo's mode to poll or remove priority_labels")
            if repo_cfg.enabled and repo_cfg.effective_mode(cfg) == "scaleset" and repo_cfg.priority_branch:
                raise BrokerError(
                    f"{repo_cfg.name}: priority_branch needs poll mode; "
                    "set this repo's mode to poll or remove priority_branch")
            if {x.lower() for x in repo_cfg.priority_labels} & SYSTEM_LABELS:
                raise BrokerError(f"{repo_cfg.name}: priority_labels cannot include self-hosted, "
                                  "Linux or the architecture label")
        return cfg


# --------------------------------------------------------------------------
# GitHub API client (App installation token in memory, renewed an hour)
# --------------------------------------------------------------------------

class GitHubError(BrokerError):
    def __init__(self, message, status=0):
        super().__init__(message)
        self.status = status


class AppAuth:
    """Trades App JWTs for installation tokens; holds only the current one."""

    def __init__(self, app_id, key_numbers, installation_id="", opener=None):
        self.app_id = str(app_id)
        self._numbers = key_numbers
        self.installation_id = str(installation_id or "")
        self._token = ""
        self._expires = 0.0
        self._lock = threading.Lock()
        self._open = opener or urllib.request.urlopen

    def _call(self, method, url, body=None, bearer=""):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {bearer}")
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        req.add_header("User-Agent", "jit-broker/0.1")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with self._open(req, timeout=30) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as err:
            try:
                detail = err.read().decode(errors="replace")[:200].strip()
            except Exception:
                detail = ""
            raise GitHubError(f"{method} {url}: HTTP {err.code} {detail}".rstrip(), err.code) from None

    def token(self, api_url):
        with self._lock:
            if self._token and time.time() < self._expires - 300:
                return self._token
            if not self.installation_id:
                installs = self._call("GET", f"{api_url}/app/installations?per_page=100",
                                      bearer=app_jwt(self.app_id, self._numbers))
                if len(installs) != 1:
                    raise BrokerError(
                        f"App has {len(installs)} installations; set installation_id in broker.json")
                self.installation_id = str(installs[0]["id"])
            result = self._call(
                "POST", f"{api_url}/app/installations/{self.installation_id}/access_tokens",
                bearer=app_jwt(self.app_id, self._numbers))
            self._token = result["token"]
            self._expires = calendar.timegm(time.strptime(result["expires_at"], "%Y-%m-%dT%H:%M:%SZ"))
            return self._token


class GitHub:
    def __init__(self, auth, api_url="https://api.github.com", opener=None):
        self.auth = auth
        self.api_url = api_url.rstrip("/")
        self._open = opener or urllib.request.urlopen
        self._etags = {}
        self._etag_lock = threading.Lock()
        self._private_cache = {}

    def request(self, method, path, body=None, cache=False):
        url = path if path.startswith("https://") else self.api_url + path
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.auth.token(self.api_url)}")
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        req.add_header("User-Agent", "jit-broker/0.1")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        cached = None
        if cache:
            with self._etag_lock:
                cached = self._etags.get(url)
            if cached:
                req.add_header("If-None-Match", cached[0])
        try:
            with self._open(req, timeout=30) as resp:
                raw = resp.read()
                result = json.loads(raw) if raw else None
                etag = resp.headers.get("ETag") if resp.headers else None
                if cache and etag:
                    with self._etag_lock:
                        self._etags[url] = (etag, result)
                return result
        except urllib.error.HTTPError as err:
            if err.code == 304 and cached:
                return cached[1]
            try:
                detail = err.read().decode(errors="replace")[:200].strip()
            except Exception:
                detail = ""
            raise GitHubError(f"{method} {path}: HTTP {err.code} {detail}".rstrip(), err.code) from None

    def repo_is_private(self, repo):
        if repo not in self._private_cache:
            self._private_cache[repo] = bool(self.request("GET", f"/repos/{repo}", cache=True).get("private"))
        return self._private_cache[repo]

    def _active_jobs(self, repo):
        """(run, job) for every job of repo's unfinished runs. GitHub lists a
        run as queued while any of its jobs waits, even when another job of
        the run is in progress, so a job's status must come from the job."""
        found, seen_runs = [], set()
        for status in RUN_STATES:
            runs = self.request("GET", f"/repos/{repo}/actions/runs?status={status}&per_page=100", cache=True)
            for run in runs.get("workflow_runs", []):
                if run["id"] in seen_runs:
                    continue
                seen_runs.add(run["id"])
                listing = self.request(
                    "GET", f"/repos/{repo}/actions/runs/{run['id']}/jobs?filter=latest&per_page=100", cache=True)
                found += [(run, job) for job in listing.get("jobs", [])]
        return found

    def queued_jobs(self, repo):
        """Queued jobs of repo, with their run's workflow path, event and branch (caller checks labels)."""
        return [{"id": job["id"], "name": job.get("name", ""), "labels": job.get("labels", []),
                 "created_at": job.get("created_at", ""), "workflow_path": run.get("path", ""),
                 "event": run.get("event", ""), "branch": run.get("head_branch", "")}
                for run, job in self._active_jobs(repo) if job.get("status") == "queued"]

    def generate_jitconfig(self, repo, name, labels, work_folder):
        return self.request(
            "POST", f"/repos/{repo}/actions/runners/generate-jitconfig",
            {"name": name, "runner_group_id": 1, "labels": labels, "work_folder": work_folder})

    def job_status(self, repo, job_id):
        job = self.request("GET", f"/repos/{repo}/actions/jobs/{job_id}", cache=True)
        return {"status": job.get("status", ""), "runner_name": job.get("runner_name") or "",
                "started_at": job.get("started_at")}

    def runners(self, repo):
        runners, page = [], 1
        while page <= 5:
            result = self.request("GET", f"/repos/{repo}/actions/runners?per_page=100&page={page}")
            batch = result.get("runners", []) if isinstance(result, dict) else []
            runners += batch
            if len(batch) < 100:
                break
            page += 1
        return runners

    def in_progress_jobs(self, repo):
        """In-progress jobs of repo: [{id, name, runner_name, status}]."""
        return [{"id": job["id"], "name": job.get("name", ""),
                 "runner_name": job.get("runner_name") or "", "status": job["status"]}
                for _run, job in self._active_jobs(repo) if job.get("status") == "in_progress"]

    def delete_runner(self, repo, runner_id):
        try:
            self.request("DELETE", f"/repos/{repo}/actions/runners/{runner_id}")
        except GitHubError as err:
            if err.status != 404:
                raise


# --------------------------------------------------------------------------
# GitHub runner scale sets (Actions service protocol; see
# github.com/actions/scaleset, whose README invites integrations in other
# languages, and solo-runner, which measured this protocol against GitHub).
# In scaleset mode GitHub assigns each job to exactly one host's scale set,
# so any number of hosts can serve the same repos without duplicate runners.
# --------------------------------------------------------------------------

SCALESET_API_VERSION = "6.0-preview"
SCALESET_POLL_TIMEOUT = 120     # the long poll is held about 50 s by GitHub
ADMIN_TOKEN_MARGIN = 120        # renew the admin token this long before expiry
ADMIN_TOKEN_FALLBACK = 600


def _token_expiry(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return float(json.loads(base64.urlsafe_b64decode(payload))["exp"])
    except Exception:
        return None


def parse_scale_jobs(message):
    """Job dicts batched in one scale-set queue message (body is JSON text)."""
    if message.get("messageType") != "RunnerScaleSetJobMessages" or not message.get("body"):
        return []
    try:
        jobs = json.loads(message["body"])
    except ValueError:
        return []
    return [job for job in jobs if isinstance(job, dict)]


def _web_url(api_url):
    if api_url.rstrip("/") == "https://api.github.com":
        return "https://github.com"
    return api_url.rstrip("/").removesuffix("/api/v3")


class ScaleSetService:
    """Scale sets, sessions, messages and JIT configs of one repo."""

    def __init__(self, github, repo, opener=None, clock=time.time):
        self.github = github
        self.repo = repo
        self._open = opener or urllib.request.urlopen
        self._clock = clock
        self._lock = threading.Lock()
        self._base = ""
        self._admin = ""
        self._admin_expires = 0.0

    def _http(self, method, url, body=None, headers=None, timeout=30):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("User-Agent", "jit-broker/0.1")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        for name, value in (headers or {}).items():
            req.add_header(name, value)
        try:
            with self._open(req, timeout=timeout) as resp:
                status, raw = getattr(resp, "status", 200), resp.read()
        except urllib.error.HTTPError as err:
            status, raw = err.code, err.read()
        text = raw.decode("utf-8-sig", "replace") if raw else ""
        try:
            return status, (json.loads(text) if text else None)
        except ValueError:
            return status, text[:300]

    def _connect(self):
        reg = self.github.request("POST", f"/repos/{self.repo}/actions/runners/registration-token")
        api = self.github.api_url
        status, conn = 0, None
        for attempt in range(4):
            status, conn = self._http(
                "POST", f"{api}/actions/runner-registration",
                {"url": f"{_web_url(api)}/{self.repo}", "runner_event": "register"},
                {"Authorization": f"RemoteAuth {reg['token']}"})
            if status not in (401, 403) or attempt == 3:
                break
            time.sleep(2)
        if not 200 <= status < 300 or not isinstance(conn, dict) or not conn.get("url") or not conn.get("token"):
            raise GitHubError(f"{self.repo}: runner registration failed: HTTP {status}", status)
        self._base = conn["url"].rstrip("/")
        self._admin = conn["token"]
        expiry = _token_expiry(self._admin)
        self._admin_expires = expiry if expiry else self._clock() + ADMIN_TOKEN_FALLBACK

    def _admin_token(self, renew=False):
        with self._lock:
            if renew or not self._admin or self._clock() > self._admin_expires - ADMIN_TOKEN_MARGIN:
                self._connect()
            return self._admin

    def call(self, method, path, body=None, timeout=30, query=None):
        token = self._admin_token()
        params = dict(query or {}, **{"api-version": SCALESET_API_VERSION})
        url = f"{self._base}/{path.lstrip('/')}?{urllib.parse.urlencode(params)}"
        status, result = self._http(method, url, body, {"Authorization": f"Bearer {token}"}, timeout)
        if status == 401:
            token = self._admin_token(renew=True)
            url = f"{self._base}/{path.lstrip('/')}?{urllib.parse.urlencode(params)}"
            status, result = self._http(method, url, body, {"Authorization": f"Bearer {token}"}, timeout)
        return status, result

    def _expect(self, what, status, result, *ok):
        if status not in ok:
            detail = result.get("message") if isinstance(result, dict) else result
            raise GitHubError(f"{self.repo}: {what}: HTTP {status} {detail or ''}".rstrip(), status)
        return result

    def find_scale_set(self, name):
        status, result = self.call("GET", "_apis/runtime/runnerscalesets",
                                   query={"runnerGroupId": 1, "name": name})
        result = self._expect("list scale sets", status, result, 200) or {}
        return next((i for i in result.get("value", []) if i.get("name") == name), None)

    def ensure_scale_set(self, name, labels):
        wanted = [{"name": label, "type": "System"} for label in labels]
        existing = self.find_scale_set(name)
        if existing is not None:
            have = sorted(x.get("name", "").lower() for x in existing.get("labels", []))
            if have == sorted(x.lower() for x in labels):
                return existing
            status, result = self.call("PATCH", f"_apis/runtime/runnerscalesets/{existing['id']}",
                                       {"name": name, "labels": wanted})
            return self._expect("update scale set", status, result, 200)
        status, result = self.call("POST", "_apis/runtime/runnerscalesets", {
            "name": name, "runnerGroupId": 1, "labels": wanted,
            "RunnerSetting": {"disableUpdate": True}})
        return self._expect("create scale set", status, result, 200)

    def delete_scale_set(self, scale_set_id):
        status, result = self.call("DELETE", f"_apis/runtime/runnerscalesets/{scale_set_id}")
        self._expect("delete scale set", status, result, 204, 404)

    def create_session(self, scale_set_id, owner):
        status, result = self.call("POST", f"_apis/runtime/runnerscalesets/{scale_set_id}/sessions",
                                   {"ownerName": owner})
        return self._expect("create session", status, result, 200)

    def delete_session(self, scale_set_id, session):
        status, result = self.call(
            "DELETE", f"_apis/runtime/runnerscalesets/{scale_set_id}/sessions/{session['sessionId']}")
        self._expect("delete session", status, result, 204, 404)

    def refresh_session(self, scale_set_id, session):
        status, result = self.call(
            "PATCH", f"_apis/runtime/runnerscalesets/{scale_set_id}/sessions/{session['sessionId']}")
        return self._expect("refresh session", status, result, 200)

    def get_message(self, session, last_id, capacity):
        """One long poll: (message or None, session). Refreshes an expired
        queue token once, returning the fresh session for the caller to keep."""
        for attempt in range(2):
            url = session["messageQueueUrl"]
            if last_id is not None:
                url += ("&" if "?" in url else "?") + f"lastMessageId={last_id}"
            status, result = self._http("GET", url, headers={
                "Authorization": f"Bearer {session['messageQueueAccessToken']}",
                "Accept": f"application/json; api-version={SCALESET_API_VERSION}",
                "X-ScaleSetMaxCapacity": str(max(0, capacity))}, timeout=SCALESET_POLL_TIMEOUT)
            if status == 401 and attempt == 0:
                session = self.refresh_session(session["runnerScaleSet"]["id"], session)
                continue
            if status == 202:
                return None, session
            return self._expect("get message", status, result, 200), session
        raise GitHubError(f"{self.repo}: get message: queue token not accepted after refresh", 401)

    def delete_message(self, session, message_id):
        base, _, query = session["messageQueueUrl"].partition("?")
        url = f"{base}/{message_id}" + (f"?{query}" if query else "")
        status, result = self._http("DELETE", url,
                                    headers={"Authorization": f"Bearer {session['messageQueueAccessToken']}"})
        self._expect("delete message", status, result, 204, 404)

    def jit_config(self, scale_set_id, name, work_folder):
        status, result = self.call("POST", f"_apis/runtime/runnerscalesets/{scale_set_id}/generatejitconfig",
                                   {"name": name, "workFolder": work_folder})
        result = self._expect("generate JIT config", status, result, 200)
        return {"runner": result["runner"], "encoded_jit_config": result["encodedJITConfig"]}

    def remove_runner(self, runner_id):
        status, result = self.call("DELETE", f"_apis/distributedtask/pools/0/agents/{runner_id}")
        self._expect("remove runner", status, result, 200, 204, 404)


# --------------------------------------------------------------------------
# job selection (pure logic, unit-tested)
# --------------------------------------------------------------------------

def parse_ts(value):
    # Accept fractional seconds (scale-set queueTime) by dropping the fraction.
    text = (value or "").strip()
    if "." in text:
        text = text.split(".", 1)[0] + "Z"
    return calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))


def job_is_eligible(job, repo_cfg):
    if repo_cfg.priority_labels_for(job) or repo_cfg.run_labels_for(job):
        return True
    wanted = {str(label).lower() for label in job.get("labels", [])}
    return wanted.issubset(repo_cfg.advertised_labels())


def choose_job(jobs_by_repo, repo_cfgs, running_total, running_by_repo, in_flight_ids, max_concurrent):
    """Oldest eligible queued job across enabled repos, honoring caps.

    Priority jobs (carrying one of their repo's priority_labels) go before
    every other job, then come jobs of their repo's priority_branch, oldest
    first within each group; the caps still apply to them.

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
            key = (0 if repo_cfg.priority_labels_for(job) else 1 if repo_cfg.on_priority_branch(job) else 2,
                   parse_ts(job["created_at"]) if job.get("created_at") else 0)
            if best is None or key < best[0]:
                best = (key, repo_cfg, job)
    if best is None:
        return None
    return best[1], best[2]


# --------------------------------------------------------------------------
# slot pair executor (real docker compose / fake for dry-runs & tests)
# --------------------------------------------------------------------------

@dataclass
class Slot:
    index: int
    project: str                                # compose project, e.g. jitpool-s1
    compose_file: str = ""
    override_file: str = ""
    busy: bool = False
    external: bool = False  # a previous broker's runner is still busy on GitHub; do not touch this slot
    external_repo: str = ""  # repo of that busy runner; it counts against the repo's cap

    @property
    def runner_container(self):
        return f"{self.project}-runner"

    @property
    def state_volume(self):
        return f"{self.project}_runner-state"

    @property
    def dind_volume(self):
        return f"{self.project}_docker-data"


class RealExecutor:
    """Drives `docker compose` for one slot pair. Never sees any secret except
    the per-job JIT config, which it writes to the override file (deleted
    after teardown) and never prints."""

    def __init__(self, runner_image="ci-runner-pool-runner:jit", logfn=log):
        self.runner_image = runner_image
        self.log = logfn

    def _run(self, args, check=True):
        result = subprocess.run(args, capture_output=True, text=True, timeout=600)
        if check and result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip().splitlines()
            raise BrokerError(f"{args[1] if len(args) > 1 else args[0]} failed: "
                              f"{detail[-1] if detail else 'exit ' + str(result.returncode)}")
        return result

    def _compose(self, slot, *args, with_override=False):
        cmd = ["docker", "compose", "-p", slot.project, "-f", slot.compose_file]
        if with_override and slot.override_file:
            cmd += ["-f", slot.override_file]
        return self._run(cmd + list(args), check=False)

    def sweep(self, slot):
        """Remove any containers a previous broker run left for this slot."""
        self._compose(slot, "down", "--remove-orphans")

    def wipe_workspaces(self, slot):
        """Fresh workspaces for the next job; the tool cache (_tool) stays."""
        script = ("find /srv/runner/work -mindepth 1 -maxdepth 1 ! -name _tool "
                  "-exec rm -rf {} + 2>/dev/null; true")
        self._run(["docker", "run", "--rm", "--entrypoint", "sh",
                   "-v", f"{slot.state_volume}:/srv/runner", self.runner_image, "-c", script])

    def up_pair(self, slot):
        result = self._compose(slot, "up", "-d", with_override=True)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip().splitlines()
            raise BrokerError(f"compose up failed for {slot.project}: "
                              f"{detail[-1] if detail else result.returncode}")
        return result

    def down_pair(self, slot):
        self._compose(slot, "down", "--remove-orphans", with_override=True)

    def remove_volume(self, name):
        """Best-effort removal of a slot's DinD data volume. The DinD graph
        (images/layers built by jobs) otherwise grows without bound inside
        the volume across every job the slot ever runs."""
        result = self._run(["docker", "volume", "rm", name], check=False)
        if result.returncode == 0:
            self.log(f"{name}: removed DinD volume")
        return result.returncode == 0

    def runner_has_worker(self, slot):
        """True if the slot's runner container has a Runner.Worker process
        (the runner is executing a job), False if not, None if unknown.
        GitHub's runner busy flag lags job assignment by several seconds;
        the worker process exists from the moment the job starts."""
        try:
            result = self._run(["docker", "top", slot.runner_container], check=False)
        except Exception:
            return None
        if result.returncode != 0:
            return None
        return "Runner.Worker" in result.stdout

    def runner_state(self, slot):
        result = self._run(["docker", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}",
                            slot.runner_container], check=False)
        if result.returncode != 0:
            return "missing", None
        parts = result.stdout.strip().split()
        code = None
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            code = int(parts[1])
        return (parts[0] if parts else "unknown"), code


class FakeExecutor:
    """Records commands instead of running them; scripted container states."""

    def __init__(self, states=None, logfn=log, workers=None):
        self.calls = []
        self.states = list(states or ["running", "exited"])
        self.workers = list(workers or [False])  # scripted runner_has_worker answers
        self.log = logfn

    def runner_has_worker(self, slot):
        return self.workers.pop(0) if len(self.workers) > 1 else self.workers[0]

    def sweep(self, slot):
        self.calls.append(("sweep", slot.project))

    def wipe_workspaces(self, slot):
        self.calls.append(("wipe", slot.project, slot.state_volume))

    def up_pair(self, slot):
        self.calls.append(("up", slot.project, slot.override_file))
        return None

    def down_pair(self, slot):
        self.calls.append(("down", slot.project))

    def remove_volume(self, name):
        self.calls.append(("volume-rm", name))
        return True

    def runner_state(self, slot):
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        return state, (0 if state in ("exited", "dead") else None)


# --------------------------------------------------------------------------
# broker core
# --------------------------------------------------------------------------

class ScaleSetListener:
    """One repo's scale set on this host: long-polls for assignments.

    GitHub assigns each job to exactly one scale set, so listeners on any
    number of hosts never duplicate a runner for the same job. A job this
    host does not start within about 5 minutes is taken back by GitHub and
    reassigned (possibly to another host); that arrives as a JobCompleted
    with result canceled for a job still in waiting, recorded here as lost.
    """

    def __init__(self, broker, repo_cfg, service):
        self.broker = broker
        self.repo_cfg = repo_cfg
        self.service = service
        self.scale_set = None
        self.session = None
        self.last_id = None
        self.opened = False
        self.waiting = {}      # job_id -> job dict from the assignment message
        self.launched = set()  # job_ids handed to a slot but not yet started
        self.running = set()   # job_ids a runner of ours has started
        self.lost = set()      # assignments canceled before we started them
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.healthy_at = 0.0

    def open(self):
        config = self.broker.config
        name = config.host_id
        labels = self.broker._runner_labels(self.repo_cfg)
        self.scale_set = self.service.ensure_scale_set(name, labels)
        try:
            self.session = self.service.create_session(self.scale_set["id"], name)
        except GitHubError as err:
            if err.status != 409 or self.opened:
                raise
            # A session from a crashed earlier broker on this host: the set is
            # ours by name, so rebuild it.
            self.broker.log(f"{self.repo_cfg.name}: stale scale-set session, recreating set {name}")
            self.service.delete_scale_set(self.scale_set["id"])
            self.scale_set = self.service.ensure_scale_set(name, labels)
            self.session = self.service.create_session(self.scale_set["id"], name)
        self.opened = True
        self.last_id = None
        with self.lock:
            self.waiting.clear(); self.launched.clear(); self.running.clear(); self.lost.clear()
        self.broker.log(f"{self.repo_cfg.name}: scale set {name} listening (id {self.scale_set['id']})")

    def handle(self, message):
        stats = message.get("statistics") or {}
        with self.lock:
            for job in parse_scale_jobs(message):
                kind, job_id = job.get("messageType"), job.get("jobId")
                if not job_id:
                    continue
                if kind == "JobAssigned":
                    self.waiting[job_id] = job
                    self.lost.discard(job_id)
                elif kind == "JobStarted":
                    self.waiting.pop(job_id, None)
                    self.launched.discard(job_id)
                    self.running.add(job_id)
                elif kind == "JobCompleted":
                    if job_id in self.waiting or job_id in self.launched:
                        self.lost.add(job_id)
                    self.waiting.pop(job_id, None)
                    self.launched.discard(job_id)
                    self.running.discard(job_id)
            if stats.get("totalAssignedJobs", 1) == 0:
                self.waiting.clear(); self.launched.clear(); self.running.clear()

    def step(self):
        """One long poll. Returns True if a message was handled."""
        if self.session is None:
            self.open()
        message, self.session = self.service.get_message(
            self.session, self.last_id, self.broker._capacity_for(self.repo_cfg))
        self.healthy_at = time.monotonic()
        if message is None:
            return False
        self.handle(message)
        self.service.delete_message(self.session, message["messageId"])
        self.last_id = message["messageId"]
        self.broker._wake.set()
        return True

    def thread_main(self):
        while not self.stopping.is_set() and not self.broker._stopping.is_set():
            try:
                if not self.step():
                    self.stopping.wait(0.5)
            except Exception as err:  # listener must survive transient API errors
                if self.stopping.is_set() or self.broker._stopping.is_set():
                    break
                self.broker.log(f"{self.repo_cfg.name}: scale set listener: {err}; retrying")
                if getattr(err, "status", 0) == 404:
                    self.session = None
                self.stopping.wait(self.broker.config.poll_interval)

    def is_started(self, job_id):
        with self.lock:
            return job_id in self.running

    def is_lost(self, job_id):
        with self.lock:
            return job_id in self.lost

    def waiting_jobs(self):
        with self.lock:
            return [dict(job) for job in self.waiting.values()]

    def pop_waiting(self, job_id):
        """Move a job out of waiting at launch so it can never launch twice."""
        with self.lock:
            self.waiting.pop(job_id, None)
            self.launched.add(job_id)

    def close(self):
        self.stopping.set()
        try:
            if self.session is not None and self.scale_set is not None:
                self.service.delete_session(self.scale_set["id"], self.session)
            if self.scale_set is not None:
                self.service.delete_scale_set(self.scale_set["id"])
        except Exception as err:
            self.broker.log(f"{self.repo_cfg.name}: could not close scale set: {err}")


class Broker:
    def __init__(self, config, github, executor, logfn=log, scaleset_factory=None, listener_threads=True):
        self.config = config
        self.github = github
        self.executor = executor
        self.log = logfn
        self._scaleset_factory = scaleset_factory
        self._listener_threads = listener_threads
        self.listeners = {}                    # repo name -> ScaleSetListener
        self._listener_threads_list = []
        self.slots = [Slot(index=i + 1, project=f"{config.slot_project_prefix}-s{i + 1}")
                      for i in range(config.slots)]
        self.in_flight = {}                     # job_id -> (slot, repo_name)
        self._cooldown = {}                     # job_id -> monotonic time until which it is skipped
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stopping = threading.Event()
        self._threads = []

    def _remove_dind_volume(self, slot):
        """Delete the slot's DinD data volume after its pair is down, so
        job-built images/layers cannot accumulate forever inside the
        volume. Best-effort: never fail a teardown over volume cleanup.
        Only ever called after down_pair (containers gone) and never for a
        slot GitHub still reports busy."""
        try:
            self.executor.remove_volume(slot.dind_volume)
        except Exception as err:
            self.log(f"{slot.project}: could not remove DinD volume {slot.dind_volume}: {err}")

    # -- slot files ---------------------------------------------------------

    def render_slot_files(self):
        try:
            with open(self.config.template_file, encoding="utf-8") as handle:
                template = handle.read()
        except OSError as err:
            raise BrokerError(f"cannot read slot template {self.config.template_file}: {err}") from None
        os.makedirs(self.config.slot_dir, exist_ok=True)
        for slot in self.slots:
            slot.compose_file = os.path.join(self.config.slot_dir, f"{slot.project}.yaml")
            slot.override_file = os.path.join(self.config.slot_dir, f"{slot.project}.override.yaml")
            rendered = template.replace("__PROJECT__", slot.project)
            with open(slot.compose_file, "w", encoding="utf-8") as handle:
                handle.write(rendered)

    # -- assignment lifecycle ----------------------------------------------

    def _free_slot(self):
        with self._lock:
            for slot in self.slots:
                if not slot.busy:
                    return slot
            return None

    def _external_slots(self):
        """Slots held by a busy runner this broker did not start (or no
        longer tracks), not counted in in_flight. Caller holds the lock."""
        tracked = {id(s) for s, _n in self.in_flight.values()}
        return [s for s in self.slots if s.external and id(s) not in tracked]

    def _counts(self):
        """(running total, running per repo, in-flight job ids). Runners a
        previous incarnation left busy (external slots) count against the
        global cap and their repo's cap, so a restart cannot exceed caps."""
        with self._lock:
            by_repo = {}
            for _job_id, (_slot, repo_name) in self.in_flight.items():
                by_repo[repo_name] = by_repo.get(repo_name, 0) + 1
            external = self._external_slots()
            for slot in external:
                if slot.external_repo:
                    by_repo[slot.external_repo] = by_repo.get(slot.external_repo, 0) + 1
            return len(self.in_flight) + len(external), by_repo, set(self.in_flight)

    def _cooling_job_ids(self):
        """Job ids skipped after an idle-timeout (e.g. a max-parallel matrix
        shard GitHub lists as queued while its sibling runs)."""
        now = time.monotonic()
        with self._lock:
            for job_id in [j for j, until in self._cooldown.items() if until <= now]:
                del self._cooldown[job_id]
            return set(self._cooldown)

    def _runner_labels(self, repo_cfg, job=None):
        """Labels of a runner minted for job: the system labels plus either
        only the job's priority labels (a priority job), only its run
        labels, or the repo's ordinary labels. GitHub hands a runner any
        queued job its labels match, in no documented order, so labels no
        other job carries are the one way to guarantee which job it serves."""
        labels = ["self-hosted", "Linux", ARCH_LABEL]
        if job is not None:
            own = repo_cfg.priority_labels_for(job) or repo_cfg.run_labels_for(job)
            if own:
                return labels + own
        excluded = SYSTEM_LABELS | repo_cfg._priority_set()
        labels += [x for x in repo_cfg.labels if x.lower() not in excluded]
        return labels

    def _capacity_for(self, repo_cfg):
        """Capacity reported to GitHub: free slots here, capped per repo."""
        with self._lock:
            free = self.config.slots - sum(1 for s in self.slots if s.busy)
            running_repo = sum(1 for _s, name in self.in_flight.values() if name == repo_cfg.name)
            running_repo += sum(1 for s in self._external_slots() if s.external_repo == repo_cfg.name)
        return max(0, min(free, repo_cfg.max_concurrent - running_repo))

    def _launch(self, slot, repo_cfg, job, **hooks):
        with self._lock:
            if slot.busy or job["id"] in self.in_flight:
                return False
            slot.busy = True
            self.in_flight[job["id"]] = (slot, repo_cfg.name)
        thread = threading.Thread(target=self._run_assignment, args=(slot, repo_cfg, job),
                                  kwargs=hooks, daemon=True)
        self._threads.append(thread)
        thread.start()
        return True

    def _schedule_scaleset(self):
        """Start runners for scale-set jobs GitHub assigned to this host."""
        self._reap_external_slots()
        started = 0
        while True:
            slot = self._free_slot()
            if slot is None:
                return started
            total, by_repo, in_flight_ids = self._counts()
            if total >= self.config.max_concurrent:
                return started
            best = None
            for repo_cfg in self.config.repos:
                if not repo_cfg.enabled or repo_cfg.effective_mode(self.config) != "scaleset":
                    continue
                if by_repo.get(repo_cfg.name, 0) >= repo_cfg.max_concurrent:
                    continue
                listener = self.listeners.get(repo_cfg.name)
                if listener is None:
                    continue
                for job in listener.waiting_jobs():
                    if job["jobId"] in in_flight_ids:
                        continue
                    try:
                        key = parse_ts(job.get("queueTime", ""))
                    except Exception:
                        key = 0
                    if best is None or key < best[0]:
                        best = (key, repo_cfg, listener, job)
            if best is None:
                return started
            _key, repo_cfg, listener, job = best
            job_id = job["jobId"]

            def mint(runner_name, _listener=listener):
                jit = _listener.service.jit_config(_listener.scale_set["id"], runner_name, "/srv/runner/work")
                return jit["encoded_jit_config"], jit["runner"]["id"]

            def poll_job(_listener=listener, _job_id=job_id):
                return _listener.is_started(_job_id), _listener.is_lost(_job_id)

            def cleanup(_runner_id, _listener=listener):
                try:
                    _listener.service.remove_runner(_runner_id)
                except Exception as err:
                    self.log(f"{repo_cfg.name}: could not remove scale-set runner {_runner_id}: {err}")

            short = repo_cfg.name.split("/", 1)[1][:20]
            runner_name = (f"jitpool-{self.config.host_id}-s{slot.index}-{short}-"
                           f"{int(time.time())}-j{job_id}")[:64]
            job_dict = {"id": job_id, "name": job.get("name") or f"scale-set job {job_id}",
                        "created_at": job.get("queueTime", ""), "workflow_path": ""}
            if self._launch(slot, repo_cfg, job_dict, mint=mint, poll_job=poll_job,
                            cleanup_runner=cleanup, runner_name_override=runner_name):
                listener.pop_waiting(job_id)
                started += 1
            else:
                return started

    def poll_once(self):
        """Start at most one poll-mode assignment (oldest eligible job)."""
        self._reap_external_slots()
        slot = self._free_slot()
        if slot is None:
            return False
        total, by_repo, in_flight_ids = self._counts()
        jobs_by_repo = {}
        for repo_cfg in self.config.repos:
            if not repo_cfg.enabled or repo_cfg.effective_mode(self.config) != "poll":
                continue
            try:
                jobs_by_repo[repo_cfg.name] = {
                    "private": self.github.repo_is_private(repo_cfg.name),
                    "jobs": self.github.queued_jobs(repo_cfg.name),
                }
            except Exception as err:  # one repo must not stall the others
                self.log(f"{repo_cfg.name}: poll failed: {err}")
        chosen = choose_job(jobs_by_repo, self.config.repos, total, by_repo,
                            in_flight_ids | self._cooling_job_ids(), self.config.max_concurrent)
        if chosen is None:
            return False
        repo_cfg, job = chosen
        return self._launch(slot, repo_cfg, job)

    def _runner_record(self, repo_cfg, runner_name):
        """GitHub's runner record for runner_name in this repo, or None."""
        for record in self.github.runners(repo_cfg.name):
            if record.get("name") == runner_name:
                return record
        return None

    def _adopted_job(self, repo_cfg, runner_name):
        """Id of the in-progress job our runner actually took, if any.

        A JIT runner takes any queued job its labels match, which is not
        necessarily the job this broker minted it for (jobs of one repo
        sharing a label are indistinguishable to GitHub)."""
        for job in self.github.in_progress_jobs(repo_cfg.name):
            if job.get("runner_name") == runner_name:
                return job["id"]
        return None

    def _in_flight_key(self, slot):
        """Job id slot is in flight for, or None. Caller holds the lock."""
        return next((j for j, (s, _n) in self.in_flight.items() if s is slot), None)

    def _track_adopted(self, slot, adopted_id):
        """Count slot as in flight for the job its runner took, so the job it
        was minted for can get another runner now, not when this one ends.
        If another slot was minted for the adopted job, the two swap jobs."""
        with self._lock:
            minted_id = self._in_flight_key(slot)
            if minted_id is None or minted_id == adopted_id:
                return
            entry = self.in_flight.pop(minted_id)
            other = self.in_flight.pop(adopted_id, None)
            self.in_flight[adopted_id] = entry
            if other is not None:
                self.in_flight[minted_id] = other

    def _slot_busy_runner(self, slot):
        """Name of a still-busy runner belonging to this slot, or None."""
        return self._slot_busy(slot)[0]

    def _slot_busy(self, slot):
        """(name, repo) of a still-busy runner belonging to this slot, or (None, None).

        Checks every configured repo (even currently disabled ones): a
        runner from a previous broker incarnation may be mid-job there.
        Raises on API failure so callers can stay conservative."""
        if self.config.slot_project_prefix != "jitpool":
            # This instance's runners carry its host_id; other instances on
            # the same host (different project prefix) are not ours to reap.
            prefixes = (f"jitpool-{self.config.host_id}-s{slot.index}-",)
        else:
            prefixes = (f"jitpool-s{slot.index}-", f"jitpool-{self.config.host_id}-s{slot.index}-")
        for repo_cfg in self.config.repos:
            for record in self.github.runners(repo_cfg.name):
                name = record.get("name", "")
                if record.get("busy") and name.startswith(prefixes):
                    return name, repo_cfg.name
        return None, None

    def _reap_external_slots(self):
        """Release slots whose previous-incarnation runner is no longer busy."""
        for slot in self.slots:
            if not getattr(slot, "external", False):
                continue
            with self._lock:
                if any(s is slot for s, _n in self.in_flight.values()):
                    continue
            try:
                busy_runner = self._slot_busy_runner(slot)
            except Exception as err:
                self.log(f"{slot.project}: cannot verify external runner state ({err}); leaving slot untouched")
                continue
            if busy_runner:
                continue
            try:
                self.executor.down_pair(slot)
                self._remove_dind_volume(slot)
            except Exception as err:
                self.log(f"{slot.project}: could not stop released slot pair: {err}")
                continue
            slot.external = False
            slot.external_repo = ""
            with self._lock:
                slot.busy = False
            self.log(f"{slot.project}: previous runner finished; slot released")

    def _worker_running(self, slot):
        """True only when the executor positively sees a Runner.Worker."""
        try:
            return self.executor.runner_has_worker(slot) is True
        except Exception as err:
            self.log(f"{slot.project}: worker check failed: {err}")
            return False

    def _write_override(self, slot, encoded_jitconfig):
        content = ('services:\n  runner:\n    command: ["--jitconfig", '
                   + json.dumps(encoded_jitconfig) + "]\n")
        with open(slot.override_file, "w", encoding="utf-8") as handle:
            handle.write(content)

    def _run_assignment(self, slot, repo_cfg, job, mint=None, poll_job=None,
                        cleanup_runner=None, runner_name_override=""):
        started_at = time.monotonic()
        outcome = "failed"
        runner_name = ""
        cleanup_id = None
        pair_started = False  # only tear down a pair this assignment actually started
        keep_external = False  # slot held by a runner we do not track: hand it to the reaper
        try:
            if mint is None:
                # Poll mode: re-check ownership, another runner may have it already.
                current = self.github.job_status(repo_cfg.name, job["id"])
                if current["runner_name"] and current["status"] != "queued":
                    self.log(f"{repo_cfg.name}: job {job['id']} already taken by another runner; skipping")
                    return
            # Never wipe/replace a slot whose previous runner GitHub still
            # reports busy (e.g. left by a crashed or restarted broker).
            try:
                busy_runner, busy_repo = self._slot_busy(slot)
            except Exception as err:
                self.log(f"{repo_cfg.name}: cannot verify slot {slot.project} runner state ({err}); skipping")
                outcome = "slot-state-unknown"
                return
            if busy_runner:
                # Keep the slot out of rotation (and counted against its
                # repo's cap) until the reaper sees GitHub report it idle,
                # instead of re-trying it every poll.
                self.log(f"{repo_cfg.name}: slot {slot.project} runner {busy_runner} still busy on GitHub; "
                         "holding the slot until it is idle")
                slot.external = True
                slot.external_repo = busy_repo or ""
                keep_external = True
                outcome = "slot-externally-busy"
                return
            short = repo_cfg.name.split("/", 1)[1][:20]
            runner_name = runner_name_override or f"jitpool-s{slot.index}-{short}-{int(time.time())}-j{job['id']}"[:64]
            if mint is not None:
                encoded, cleanup_id = mint(runner_name)
            else:
                jit = self.github.generate_jitconfig(repo_cfg.name, runner_name,
                                                     self._runner_labels(repo_cfg, job), "/srv/runner/work")
                encoded = jit["encoded_jit_config"]
            self.executor.wipe_workspaces(slot)
            self._write_override(slot, encoded)
            self.executor.up_pair(slot)
            pair_started = True
            priority = repo_cfg.priority_labels_for(job) if mint is None else []
            self.log(f"{repo_cfg.name}: started runner {runner_name} for job '{job.get('name', '')}' "
                     f"(slot {slot.project}"
                     + (f", priority: {', '.join(priority)} only" if priority else "") + ")")
            # Teardown rule (learned from a production incident): once our
            # runner might be executing ANY job, never tear the pair down on
            # the say-so of the job we minted it for. A JIT runner takes any
            # queued same-label job, which may be a different job than the
            # tracked one. Tear down only when the runner container
            # exited on its own, when GitHub confirms our runner is not busy
            # and holds no job, or when the tracked/adopted job completed.
            got_job = False
            adopted_id = None
            announced_adopt = False
            announced_worker = False
            last_busy_at = None
            not_busy_polls = 0  # consecutive polls with the target lost and our runner not busy
            while not self._stopping.is_set():
                api_ok = True
                busy = False
                target_taken = False
                lost_flag = False
                try:
                    if poll_job is not None:
                        started_flag, lost_flag = poll_job()
                        got_job = got_job or started_flag
                    else:
                        status = self.github.job_status(repo_cfg.name, job["id"])
                        if status["runner_name"] == runner_name:
                            got_job = True
                        elif status["runner_name"] and status["status"] != "queued":
                            target_taken = True
                        if adopted_id is None:
                            adopted_id = self._adopted_job(repo_cfg, runner_name)
                            if adopted_id is not None:
                                self._track_adopted(slot, adopted_id)
                        if adopted_id is not None:
                            got_job = True
                            if self.github.job_status(repo_cfg.name, adopted_id)["status"] == "completed":
                                outcome = "finished"
                                break
                    record = self._runner_record(repo_cfg, runner_name)
                    busy = bool(record and record.get("busy"))
                    if busy:
                        got_job = True
                        last_busy_at = time.monotonic()
                except Exception as err:
                    api_ok = False
                    self.log(f"{repo_cfg.name}: runner {runner_name} status check failed (not tearing down): {err}")
                state, _code = self.executor.runner_state(slot)
                if state in ("exited", "dead", "missing"):
                    outcome = "finished" if got_job else "exited-no-job"
                    break
                if busy or adopted_id is not None:
                    if (target_taken or lost_flag) and not announced_adopt:
                        self.log(f"{repo_cfg.name}: runner {runner_name} took a different job than "
                                 f"{job['id']}; monitoring it instead of tearing down")
                        announced_adopt = True
                    got_job = True
                    not_busy_polls = 0
                elif (target_taken or lost_flag) and api_ok:
                    # GitHub's busy flag and in-progress job list lag the
                    # assignment by seconds: a runner that just took another
                    # job looks idle. Tear down only when no Runner.Worker
                    # process runs in the slot, the runner is older than the
                    # grace period, and two consecutive polls agree.
                    if self._worker_running(slot):
                        got_job = True
                        last_busy_at = time.monotonic()
                        not_busy_polls = 0
                        if not announced_worker:
                            self.log(f"{repo_cfg.name}: runner {runner_name} is running a job GitHub does "
                                     f"not report yet; monitoring it instead of tearing down")
                            announced_worker = True
                    else:
                        not_busy_polls += 1
                        if not_busy_polls >= 2 and \
                                time.monotonic() - started_at >= self.config.lost_race_grace:
                            outcome = "lost-race"
                            break
                # Idle teardown: only when GitHub currently reports the runner
                # not busy, no adopted job is tracked, the runner has been
                # idle (or never busy) for the full idle timeout, and no
                # Runner.Worker process runs in the slot.
                if api_ok and not busy and adopted_id is None \
                        and time.monotonic() - started_at > self.config.idle_timeout \
                        and (last_busy_at is None
                             or time.monotonic() - last_busy_at > self.config.idle_timeout):
                    if self._worker_running(slot):
                        got_job = True
                        last_busy_at = time.monotonic()
                    else:
                        outcome = "idle-timeout"
                        break
                if self._wake.wait(self.config.job_poll_interval):
                    self._wake.clear()
            else:
                outcome = "stopped"
        except Exception as err:
            self.log(f"{repo_cfg.name}: assignment failed: {err}")
        finally:
            if pair_started:
                try:
                    self.executor.down_pair(slot)
                    self._remove_dind_volume(slot)
                except Exception as err:
                    self.log(f"{repo_cfg.name}: could not stop slot {slot.project}: {err}")
                if cleanup_runner is not None and cleanup_id is not None:
                    cleanup_runner(cleanup_id)
            for path in (getattr(slot, "override_file", ""),):
                try:
                    if path and os.path.exists(path):
                        os.remove(path)
                except OSError:
                    pass
            with self._lock:
                self.in_flight.pop(self._in_flight_key(slot), None)
                slot.busy = keep_external
                if outcome == "idle-timeout" and mint is None and self.config.idle_cooldown > 0:
                    self._cooldown[job["id"]] = time.monotonic() + self.config.idle_cooldown
            if outcome == "idle-timeout" and mint is None and self.config.idle_cooldown > 0:
                self.log(f"{repo_cfg.name}: job {job['id']} got no runner within the idle timeout; "
                         f"not minting for it again for {self.config.idle_cooldown}s")
            self.log(f"{repo_cfg.name}: runner {runner_name or '(not started)'} done ({outcome})")
            self._wake.set()

    # -- main loop ----------------------------------------------------------

    def _remove_stale_runners(self):
        """Delete offline runners of this host left by a crashed broker."""
        prefix = f"jitpool-{self.config.host_id}-"
        active_names = set()
        with self._lock:
            active = list(self.in_flight.values())
        for repo_cfg in self.config.repos:
            if not repo_cfg.enabled or repo_cfg.effective_mode(self.config) != "scaleset":
                continue
            try:
                for runner in self.github.runners(repo_cfg.name):
                    name = runner.get("name", "")
                    if name.startswith(prefix) and runner.get("status") == "offline" \
                            and name not in active_names:
                        self.github.delete_runner(repo_cfg.name, runner["id"])
                        self.log(f"{repo_cfg.name}: removed stale runner {name}")
            except Exception as err:
                self.log(f"{repo_cfg.name}: stale-runner cleanup failed: {err}")

    def _start_listeners(self):
        for repo_cfg in self.config.repos:
            if not repo_cfg.enabled or repo_cfg.effective_mode(self.config) != "scaleset":
                continue
            if self._scaleset_factory is None:
                raise BrokerError(f"{repo_cfg.name}: scaleset mode needs a ScaleSetService factory")
            listener = ScaleSetListener(self, repo_cfg, self._scaleset_factory(repo_cfg.name))
            self.listeners[repo_cfg.name] = listener
            if self._listener_threads:
                thread = threading.Thread(target=listener.thread_main, daemon=True,
                                          name=f"listen-{repo_cfg.name}")
                thread.start()
                self._listener_threads_list.append(thread)

    def step_scaleset(self):
        """One manual listener step + scheduling (tests; live uses threads)."""
        for listener in list(self.listeners.values()):
            listener.step()
        return self._schedule_scaleset()

    def startup(self):
        self.render_slot_files()
        for slot in self.slots:
            # A previous broker incarnation may have left a runner that
            # GitHub still reports busy (mid-job). Sweeping its slot pair
            # would kill that job, so leave it untouched and release the
            # slot later via _reap_external_slots once GitHub shows idle.
            busy_repo = None
            try:
                busy_runner, busy_repo = self._slot_busy(slot)
            except Exception as err:
                busy_runner = "unknown"
                self.log(f"{slot.project}: cannot verify runner state at startup ({err}); not sweeping")
            if busy_runner:
                slot.external = True
                slot.external_repo = busy_repo or ""
                with self._lock:
                    slot.busy = True
                self.log(f"{slot.project}: runner {busy_runner} still busy on GitHub; leaving pair untouched"
                         + (f" (counts against {busy_repo}'s cap)" if busy_repo else ""))
                continue
            try:
                self.executor.sweep(slot)
                self._remove_dind_volume(slot)
            except Exception as err:
                self.log(f"{slot.project}: startup sweep failed: {err}")
        self._remove_stale_runners()
        self._start_listeners()
        enabled = [r.name for r in self.config.repos if r.enabled]
        self.log(f"serving {', '.join(enabled)}; slots={self.config.slots} "
                 f"max_concurrent={self.config.max_concurrent} mode={self.config.mode} "
                 f"host_id={self.config.host_id} arch={ARCH_LABEL}")

    def run(self, max_cycles=None):
        cycles = 0
        while not self._stopping.is_set():
            self.poll_once()
            self._schedule_scaleset()
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            self._wake.wait(self.config.poll_interval)
            self._wake.clear()
        for thread in self._threads:
            thread.join(timeout=30)
        for listener in list(self.listeners.values()):
            listener.close()

    def stop(self):
        self._stopping.set()
        self._wake.set()
        for listener in list(self.listeners.values()):
            listener.stopping.set()


# --------------------------------------------------------------------------
# fake GitHub for dry-runs
# --------------------------------------------------------------------------

class FakeGitHub:
    """In-process fake: queued jobs from a fixture, JIT configs on demand.

    Fixture: {"repos": {"owner/repo": {"private": true, "jobs": [{id, name,
    labels, created_at}]}}} — job_status reports our runner after the first
    poll, then completed, unless the fixture job says otherwise.
    """

    def __init__(self, fixture):
        self.fixture = fixture
        self.jit_calls = []
        self._status_polls = {}

    def repo_is_private(self, repo):
        return bool(self.fixture.get("repos", {}).get(repo, {}).get("private", False))

    def queued_jobs(self, repo):
        return list(self.fixture.get("repos", {}).get(repo, {}).get("jobs", []))

    def generate_jitconfig(self, repo, name, labels, work_folder):
        self.jit_calls.append({"repo": repo, "name": name, "labels": labels, "work_folder": work_folder})
        return {"runner": {"id": 999}, "encoded_jit_config": "fake-jit-config-for-one-runner"}

    def runners(self, repo):
        return list(getattr(self, "runners_by_repo", {}).get(repo, []))

    def in_progress_jobs(self, repo):
        return list(getattr(self, "in_progress_by_repo", {}).get(repo, []))

    def delete_runner(self, repo, runner_id):
        pass

    def job_status(self, repo, job_id):
        polls = self._status_polls.get(job_id, 0) + 1
        self._status_polls[job_id] = polls
        job = next((j for j in self.fixture["repos"][repo]["jobs"] if j["id"] == job_id), {})
        if job.get("taken_by_other"):
            return {"status": "in_progress", "runner_name": job["taken_by_other"], "started_at": "2026-01-01T00:00:00Z"}
        if polls == 1 or job.get("never_starts"):
            return {"status": "queued", "runner_name": "", "started_at": None}
        return {"status": "in_progress", "runner_name": self._runner_for(job_id),
                "started_at": "2026-01-01T00:00:00Z"}

    def _runner_for(self, job_id):
        for call in self.jit_calls:  # broker embeds -j<job_id> in the runner name
            if call["name"].endswith(f"-j{job_id}"):
                return call["name"]
        return self.jit_calls[-1]["name"] if self.jit_calls else "fake-runner"


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="jit-pool broker")
    parser.add_argument("--config", default="broker.json")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--fixture", default="")
    parser.add_argument("--cycles", type=int, default=3)
    args = parser.parse_args(argv)

    config = Config.from_file(args.config)
    config.template_file = args.config and os.path.join(
        os.path.dirname(os.path.abspath(args.config)), os.path.basename(config.template_file)) \
        if not os.path.isabs(config.template_file) else config.template_file

    if args.dry_run:
        if not args.fixture:
            parser.error("--dry-run needs --fixture")
        with open(args.fixture, encoding="utf-8") as handle:
            fixture = json.load(handle)
        config.poll_interval = 0
        config.job_poll_interval = 0
        config.mode = "poll"  # the fake GitHub speaks poll mode only
        for repo_cfg in config.repos:
            repo_cfg.mode = ""
        import tempfile
        config.slot_dir = tempfile.mkdtemp(prefix="jit-broker-dryrun-")
        broker = Broker(config, FakeGitHub(fixture), FakeExecutor())
        broker.startup()
        broker.run(max_cycles=args.cycles)
        # give assignment threads a moment to finish their (fake) lifecycle
        for _ in range(50):
            total, _by, _ids = broker._counts()
            if total == 0:
                break
            time.sleep(0.1)
        print("dry-run complete", flush=True)
        return 0

    if config.app_id == "REPLACE_WITH_APP_ID" or not config.app_id:
        raise BrokerError("app_id is not set in broker.json (fill it after creating the App)")
    pem = read_secret_file(config.app_private_key_file, "GitHub App private key")
    numbers = parse_private_key(pem)
    auth = AppAuth(config.app_id, numbers, config.installation_id)
    github = GitHub(auth, config.api_url)
    broker = Broker(config, github, RealExecutor(config.runner_image),
                    scaleset_factory=lambda repo: ScaleSetService(github, repo))
    broker.startup()
    try:
        broker.run()
    except KeyboardInterrupt:
        broker.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
