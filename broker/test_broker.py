"""Unit tests for jit-broker: App JWT, selection/caps, assignment lifecycle.

Run: python3 -m unittest -v test_broker
The RSA test key is generated fresh at import time (a few hundred ms);
no PEM material is committed in this repository.
"""

import base64
import hashlib
import json
import os
import subprocess
import tempfile
import time
import unittest
import urllib.parse
from unittest import mock

import broker
from broker import (AppAuth, Broker, Config, FakeExecutor, FakeGitHub, GitHub,
                    RepoConfig, app_jwt, parse_private_key, read_secret_file)
from job_order import choose_job, job_is_eligible

def _der_length(n):
    if n < 128:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der_integer(x):
    body = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return b"\x02" + _der_length(len(body)) + body


def _der_sequence(body):
    return b"\x30" + _der_length(len(body)) + body


def _is_probable_prime(n):
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % small == 0:
            return n == small
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for base in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(base, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_test_key_pem():
    import secrets as _secrets

    def prime():
        while True:
            candidate = _secrets.randbits(1024) | (1 << 1023) | (1 << 1022) | 1
            if _is_probable_prime(candidate):
                return candidate

    p, q = prime(), prime()
    n, e = p * q, 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    pkcs1 = _der_sequence(b"".join(_der_integer(x) for x in
                                    (0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))))
    alg = _der_sequence(bytes.fromhex("06092a864886f70d010101") + b"\x05\x00")
    octet = b"\x04" + _der_length(len(pkcs1)) + pkcs1
    der = _der_sequence(_der_integer(0) + alg + octet)
    encoded = base64.b64encode(der).decode()
    lines = "\n".join(encoded[i:i + 64] for i in range(0, len(encoded), 64))
    return f"-----BEGIN PRIVATE KEY-----\n{lines}\n-----END PRIVATE KEY-----\n"


TEST_KEY_PEM = _generate_test_key_pem()

JIT_SECRET = "fake-jit-config-for-one-runner"


def job(job_id, labels, created):
    return {"id": job_id, "name": f"job-{job_id}", "labels": labels, "created_at": created}


LT = RepoConfig("example-owner/app-one", ["app-one-ci", "app-one-release"], True, 2)
APP_TWO = RepoConfig("example-owner/app-two", ["app-two-local"], True, 2)
APP_TWO_OFF = RepoConfig("example-owner/app-two", ["app-two-local"], False, 2)


class TestAppJwt(unittest.TestCase):
    def test_signature_verifies(self):
        numbers = parse_private_key(TEST_KEY_PEM)
        n, e, _d = numbers
        token = app_jwt("12345", numbers, now=1700000000)
        header_b64, payload_b64, sig_b64 = token.split(".")
        payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=="))
        self.assertEqual(payload["iss"], "12345")
        self.assertEqual(payload["exp"] - payload["iat"], 600)
        sig = int.from_bytes(base64.urlsafe_b64decode(sig_b64 + "=="), "big")
        size = (n.bit_length() + 7) // 8
        encoded = pow(sig, e, n).to_bytes(size, "big")
        digest_info = broker._SHA256_PREFIX + hashlib.sha256(
            f"{header_b64}.{payload_b64}".encode()).digest()
        self.assertTrue(encoded.startswith(b"\x00\x01\xff"))
        self.assertTrue(encoded.endswith(digest_info))

    def test_pkcs8_and_pkcs1_headers(self):
        # openssl genrsa writes PKCS#8 on modern systems; both must parse.
        n, e, d = parse_private_key(TEST_KEY_PEM)
        self.assertGreater(n, 0)
        self.assertEqual(e, 65537)

    def test_bad_key_rejected_without_echoing_content(self):
        with self.assertRaises(broker.BrokerError) as ctx:
            parse_private_key("-----BEGIN PRIVATE KEY-----\naGVsbG8=\n-----END PRIVATE KEY-----")
        self.assertNotIn("aGVsbG8", str(ctx.exception))


class FakeResponse:
    def __init__(self, payload, headers=None):
        self._payload = payload
        self.headers = headers or {}

    def read(self):
        return json.dumps(self._payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TestAppAuth(unittest.TestCase):
    def test_installation_token_cached_until_near_expiry(self):
        calls = []

        def opener(req, timeout=None):
            calls.append(req.full_url)
            auth = req.get_header("Authorization")
            self.assertTrue(auth.startswith("Bearer "))
            self.assertNotEqual(auth, "Bearer installation-token-1")
            return FakeResponse({"token": "installation-token-1",
                                 "expires_at": "2099-01-01T00:00:00Z"})

        auth = AppAuth("42", parse_private_key(TEST_KEY_PEM), "777", opener=opener)
        self.assertEqual(auth.token("https://api.github.com"), "installation-token-1")
        self.assertEqual(auth.token("https://api.github.com"), "installation-token-1")
        self.assertEqual(len(calls), 1)  # second call served from memory

    def test_missing_key_file_error_names_path_not_content(self):
        with self.assertRaises(broker.BrokerError) as ctx:
            read_secret_file("/nonexistent/github-app-key.pem", "GitHub App private key")
        self.assertIn("/nonexistent/github-app-key.pem", str(ctx.exception))


class TestSelection(unittest.TestCase):
    def setUp(self):
        self.repos = [LT, APP_TWO]

    def choose(self, by_repo, total=0, by_repo_running=None, in_flight=(), cap=3):
        return choose_job(by_repo, self.repos, total, by_repo_running or {},
                          set(in_flight), cap)

    def test_oldest_eligible_wins_across_repos(self):
        by_repo = {
            "example-owner/app-one": {"private": True, "jobs": [
                job(1, ["self-hosted", "app-one-ci"], "2026-12-14T15:05:00Z")]},
            "example-owner/app-two": {"private": True, "jobs": [
                job(2, ["self-hosted", "Linux", "app-two-local"], "2026-12-14T15:00:00Z")]},
        }
        repo_cfg, picked = self.choose(by_repo)
        self.assertEqual((repo_cfg.name, picked["id"]), ("example-owner/app-two", 2))

    def test_label_mismatch_skipped(self):
        by_repo = {"example-owner/app-one": {"private": True, "jobs": [
            job(1, ["self-hosted", "app-one-ci", "gpu"], "2026-12-14T15:00:00Z"),
            job(2, ["self-hosted", "app-one-release"], "2026-12-14T15:10:00Z")]}}
        _cfg, picked = self.choose(by_repo)
        self.assertEqual(picked["id"], 2)

    def test_public_repo_never_served(self):
        by_repo = {"example-owner/app-one": {"private": False, "jobs": [
            job(1, ["self-hosted", "app-one-ci"], "2026-12-14T15:00:00Z")]}}
        self.assertIsNone(self.choose(by_repo))

    def test_disabled_repo_ignored(self):
        # The app-one trial config: app-two present but disabled.
        self.repos = [LT, APP_TWO_OFF]
        by_repo = {
            "example-owner/app-two": {"private": True, "jobs": [
                job(9, ["self-hosted", "Linux", "app-two-local"], "2026-12-14T14:00:00Z")]},
            "example-owner/app-one": {"private": True, "jobs": [
                job(1, ["self-hosted", "app-one-ci"], "2026-12-14T15:00:00Z")]},
        }
        _cfg, picked = self.choose(by_repo)
        self.assertEqual(picked["id"], 1)

    def test_per_repo_cap(self):
        by_repo = {"example-owner/app-two": {"private": True, "jobs": [
            job(2, ["self-hosted", "Linux", "app-two-local"], "2026-12-14T15:00:00Z")]},
            "example-owner/app-one": {"private": True, "jobs": [
                job(1, ["self-hosted", "app-one-ci"], "2026-12-14T15:05:00Z")]}}
        _cfg, picked = self.choose(by_repo, by_repo_running={"example-owner/app-two": 2})
        self.assertEqual(picked["id"], 1)

    def test_global_cap_and_in_flight_dedupe(self):
        by_repo = {"example-owner/app-one": {"private": True, "jobs": [
            job(1, ["self-hosted", "app-one-ci"], "2026-12-14T15:00:00Z")]}}
        self.assertIsNone(self.choose(by_repo, total=3))
        self.assertIsNone(self.choose(by_repo, in_flight={1}))


def make_broker(tmp, fixture, states=None, logs=None):
    config = Config(app_id="42", slots=2, max_concurrent=3, poll_interval=1, lost_race_grace=0,
                    job_poll_interval=0, slot_dir=tmp,
                    template_file=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                               "slot.compose.template.yaml"),
                    repos=[RepoConfig("example-owner/app-one",
                                       ["app-one-ci", "app-one-release"], True, 2),
                           RepoConfig("example-owner/app-two", ["app-two-local"], False, 2)])
    github = FakeGitHub(fixture)
    logfn = logs.append if logs is not None else (lambda msg: None)
    executor = FakeExecutor(states=states, logfn=logfn)
    return Broker(config, github, executor, logfn=logfn), github, executor


def fixture_with(jobs, private=True):
    return {"repos": {"example-owner/app-one": {"private": private, "jobs": jobs}}}


def wait_idle(broker, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        total, _by, _ids = broker._counts()
        if total == 0 and all(not s.busy for s in broker.slots):
            return
        time.sleep(0.05)
    raise AssertionError("broker never went idle")


def downs_after_up(executor):
    """Projects torn down since a pair was started (every start begins with a down)."""
    kinds = [c[0] for c in executor.calls]
    return [c[1] for c in executor.calls[kinds.index("up"):] if c[0] == "down"]


class TestAssignmentLifecycle(unittest.TestCase):
    def test_happy_path_wipe_up_down_and_no_secret_in_logs(self):
        logs = []
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-12-14T15:00:00Z")]
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github, executor = make_broker(tmp, fixture_with(jobs), logs=logs)
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
            kinds = [c[0] for c in executor.calls]
            self.assertEqual(kinds[:4], ["sweep", "volume-rm", "sweep", "volume-rm"])  # startup, both slots
            self.assertEqual(kinds[4:], ["down", "wipe", "up", "down", "volume-rm"])  # one assignment
            self.assertEqual([c[1] for c in executor.calls if c[0] == "volume-rm"],
                             ["jitpool-s1_docker-data", "jitpool-s2_docker-data", "jitpool-s1_docker-data"])
            self.assertEqual(len(github.jit_calls), 1)
            call = github.jit_calls[0]
            self.assertEqual(call["labels"], ["self-hosted", "Linux", broker.ARCH_LABEL, "app-one-ci", "app-one-release"])
            self.assertEqual(call["work_folder"], "/srv/runner/work")
            # override file (which held the JIT config) is gone after teardown
            slot = broker_obj.slots[0]
            self.assertFalse(os.path.exists(slot.override_file))
            for line in logs:
                self.assertNotIn(JIT_SECRET, line)
            self.assertTrue(any("started runner" in ln for ln in logs))
            self.assertTrue(any("done (finished)" in ln for ln in logs))

    def test_taken_by_other_runner_skips_without_starting(self):
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-12-14T15:00:00Z")]
        jobs[0]["taken_by_other"] = "app-one-ci-x64"
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github, executor = make_broker(tmp, fixture_with(jobs))
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
            self.assertEqual(github.jit_calls, [])
            self.assertNotIn("up", [c[0] for c in executor.calls])

    def test_idle_timeout_teardown(self):
        logs = []
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-12-14T15:00:00Z")]
        with tempfile.TemporaryDirectory() as tmp:
            jobs[0]["never_starts"] = True  # job never lands on our runner
            broker_obj, github, executor = make_broker(tmp, fixture_with(jobs),
                                                       states=["running"], logs=logs)  # container never exits
            broker_obj.config.idle_timeout = 0
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
            self.assertTrue(any("idle-timeout" in ln for ln in logs))

    def test_disabled_repo_job_not_taken_in_trial_config(self):
        fixture = {"repos": {
            "example-owner/app-two": {"private": True, "jobs": [
                job(2001, ["self-hosted", "Linux", "app-two-local"], "2026-12-14T14:00:00Z")]},
            "example-owner/app-one": {"private": True, "jobs": []},
        }}
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github, _executor = make_broker(tmp, fixture)
            broker_obj.startup()
            self.assertFalse(broker_obj.poll_once())
            self.assertEqual(github.jit_calls, [])


class BusyScriptGitHub(FakeGitHub):
    """Runner stays busy on GitHub (with some other job) for N runner polls."""

    def __init__(self, fixture, busy_until=25, adopted_id=555):
        super().__init__(fixture)
        self.busy_until = busy_until
        self.adopted_id = adopted_id  # None = our runner holds no job at all
        self.status_calls = 0
        self.runner_calls = 0

    def _ours(self):
        return self.jit_calls[-1]["name"] if self.jit_calls else None

    def runners(self, repo):
        self.runner_calls += 1
        ours = self._ours()
        if ours is None:
            return []
        busy = self.runner_calls <= self.busy_until
        return [{"id": 7, "name": ours, "status": "online" if busy else "offline", "busy": busy}]

    def in_progress_jobs(self, repo):
        ours = self._ours()
        if ours is None or self.adopted_id is None:
            return []
        return [{"id": self.adopted_id, "runner_name": ours, "status": "in_progress"}]

    def job_status(self, repo, job_id):
        self.status_calls += 1
        ours = self._ours()
        if self.adopted_id is not None and job_id == self.adopted_id:
            done = self.runner_calls > self.busy_until
            return {"status": "completed" if done else "in_progress",
                    "runner_name": ours or "", "started_at": "2026-01-01T00:00:00Z"}
        if self.status_calls == 1 or self.adopted_id is None:
            return {"status": "queued", "runner_name": "", "started_at": None}
        return {"status": "in_progress", "runner_name": "old-persistent-runner",
                "started_at": "2026-01-01T00:00:00Z"}


class RecordingExecutor(FakeExecutor):
    def __init__(self, github, **kw):
        super().__init__(**kw)
        self.github = github
        self.down_runner_calls = []

    def down_pair(self, slot):
        if any(c[0] == "up" for c in self.calls):  # not the cleanup before the job
            self.down_runner_calls.append(self.github.runner_calls)
        super().down_pair(slot)


def make_busy_broker(tmp, github, logs):
    config = Config(app_id="42", slots=2, max_concurrent=3, poll_interval=1, lost_race_grace=0,
                    job_poll_interval=0, idle_timeout=0, slot_dir=tmp,
                    template_file=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                               "slot.compose.template.yaml"),
                    repos=[RepoConfig("example-owner/app-one", ["app-one-ci"], True, 2)])
    executor = RecordingExecutor(github, states=["running"] * 5000, logfn=logs.append)
    return Broker(config, github, executor, logfn=logs.append), executor


class TestBusyGuard(unittest.TestCase):
    """A runner GitHub reports busy must never be torn down mid-job.

    Incident regression shapes: the runner took a different (older) job
    than the tracked one; the old code tore it down on idle-timeout /
    lost-race while it was executing that other job."""

    def test_runner_busy_with_other_job_never_torn_down_early(self):
        logs = []
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")]
        github = BusyScriptGitHub(fixture_with(jobs), busy_until=25)
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, executor = make_busy_broker(tmp, github, logs)
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
            self.assertTrue(any("took a different job" in ln for ln in logs))
            self.assertTrue(any("done (finished)" in ln for ln in logs))
            self.assertEqual(len(executor.down_runner_calls), 1)
            self.assertGreater(executor.down_runner_calls[0], github.busy_until)

    def test_idle_timeout_waits_until_runner_not_busy(self):
        logs = []
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")]
        github = BusyScriptGitHub(fixture_with(jobs), busy_until=25, adopted_id=None)
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, executor = make_busy_broker(tmp, github, logs)
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
            self.assertTrue(any("done (idle-timeout)" in ln for ln in logs))
            self.assertEqual(len(executor.down_runner_calls), 1)
            self.assertGreater(executor.down_runner_calls[0], github.busy_until)

    def test_startup_sweep_skips_busy_slot_and_reaps_later(self):
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")]
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github, executor = make_broker(tmp, fixture_with(jobs))
            github.runners_by_repo = {"example-owner/app-one": [
                {"id": 3, "name": "jitpool-s1-app-one-123-j999", "status": "online", "busy": True}]}
            broker_obj.startup()
            kinds = [c[0] for c in executor.calls]
            self.assertEqual(kinds.count("sweep"), 1)  # only the free slot swept
            self.assertTrue(broker_obj.slots[0].external)
            self.assertTrue(broker_obj.slots[0].busy)
            github.runners_by_repo = {}
            broker_obj._reap_external_slots()
            self.assertFalse(broker_obj.slots[0].external)
            self.assertFalse(broker_obj.slots[0].busy)
            self.assertIn("down", [c[0] for c in executor.calls])
            self.assertIn(("volume-rm", "jitpool-s1_docker-data"), executor.calls)


class LaggingBusyGitHub(BusyScriptGitHub):
    """Our runner took a different job than the tracked one, but GitHub
    reports it busy (and lists the adopted job) only after `lag` runner
    polls: the 2026-12-16 21:39Z incident shape, where the old lost-race
    path tore the pair down 3s into the adopted job."""

    def __init__(self, fixture, lag=3, busy_until=25, adopted_id=555):
        super().__init__(fixture, busy_until=busy_until, adopted_id=adopted_id)
        self.lag = lag

    def runners(self, repo):
        self.runner_calls += 1
        ours = self._ours()
        if ours is None:
            return []
        busy = self.lag < self.runner_calls <= self.busy_until
        return [{"id": 7, "name": ours, "status": "online", "busy": busy}]

    def in_progress_jobs(self, repo):
        if self.runner_calls <= self.lag:
            return []
        return super().in_progress_jobs(repo)

    def job_status(self, repo, job_id):
        self.status_calls += 1
        ours = self._ours()
        if job_id == self.adopted_id:
            done = self.runner_calls > self.busy_until
            return {"status": "completed" if done else "in_progress",
                    "runner_name": ours or "", "started_at": "2026-01-01T00:00:00Z"}
        if self.status_calls == 1:
            return {"status": "queued", "runner_name": "", "started_at": None}
        return {"status": "in_progress", "runner_name": "old-persistent-runner",
                "started_at": "2026-01-01T00:00:00Z"}


class TakenElsewhereGitHub(BusyScriptGitHub):
    """Another runner takes the tracked job; ours never gets one."""

    def __init__(self, fixture):
        super().__init__(fixture, busy_until=0, adopted_id=None)

    def job_status(self, repo, job_id):
        self.status_calls += 1
        if self.status_calls == 1:
            return {"status": "queued", "runner_name": "", "started_at": None}
        return {"status": "in_progress", "runner_name": "old-persistent-runner",
                "started_at": "2026-01-01T00:00:00Z"}


class TimedExecutor(RecordingExecutor):
    def __init__(self, github, **kw):
        super().__init__(github, **kw)
        self.up_at = None
        self.down_at = None
        self.worker_calls = 0

    def up_pair(self, slot):
        self.up_at = time.monotonic()
        return super().up_pair(slot)

    def down_pair(self, slot):
        self.down_at = time.monotonic()
        super().down_pair(slot)

    def runner_has_worker(self, slot):
        if self.up_at is None:
            return False
        self.worker_calls += 1
        return super().runner_has_worker(slot)


class TestLostRaceGrace(unittest.TestCase):
    def _broker(self, tmp, github, logs, grace, workers=None):
        config = Config(app_id="42", slots=2, max_concurrent=3, poll_interval=1,
                        job_poll_interval=0, idle_timeout=3600, lost_race_grace=grace, slot_dir=tmp,
                        template_file=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                   "slot.compose.template.yaml"),
                        repos=[RepoConfig("example-owner/app-one", ["app-one-ci"], True, 2)])
        executor = TimedExecutor(github, states=["running"] * 50000, logfn=logs.append, workers=workers)
        return Broker(config, github, executor, logfn=logs.append), executor

    def test_runner_that_took_other_job_not_torn_down_while_github_lags(self):
        logs = []
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")]
        github = LaggingBusyGitHub(fixture_with(jobs), lag=8, busy_until=25)  # 3 calls before the loop, then 5 lagging polls
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, executor = self._broker(tmp, github, logs, grace=60)
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
            self.assertFalse(any("lost-race" in ln for ln in logs))
            self.assertTrue(any("done (finished)" in ln for ln in logs))
            self.assertEqual(len(executor.down_runner_calls), 1)
            self.assertGreater(executor.down_runner_calls[0], github.busy_until)

    def test_lost_race_needs_grace_period_and_two_not_busy_polls(self):
        logs = []
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")]
        github = TakenElsewhereGitHub(fixture_with(jobs))
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, executor = self._broker(tmp, github, logs, grace=0.4)
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
            self.assertTrue(any("done (lost-race)" in ln for ln in logs))
            self.assertGreaterEqual(executor.down_at - executor.up_at, 0.35)  # grace measured from assignment start
            self.assertGreaterEqual(github.runner_calls, 2)

    def test_lost_race_never_while_runner_worker_process_exists(self):
        logs = []
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")]
        github = TakenElsewhereGitHub(fixture_with(jobs))
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, executor = self._broker(tmp, github, logs, grace=0, workers=[True] * 30 + [False])
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
            self.assertTrue(any("running a job GitHub does not report yet" in ln for ln in logs))
            self.assertTrue(any("done (lost-race)" in ln for ln in logs))
            self.assertGreaterEqual(executor.worker_calls, 31)  # torn down only after the worker was gone


class TestIdleCooldown(unittest.TestCase):
    def test_job_skipped_after_idle_timeout_until_cooldown_expires(self):
        logs = []
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-12-14T15:00:00Z")]
        jobs[0]["never_starts"] = True  # e.g. a max-parallel matrix shard held by GitHub
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github, _executor = make_broker(tmp, fixture_with(jobs), states=["running"], logs=logs)
            broker_obj.config.idle_timeout = 0
            broker_obj.config.idle_cooldown = 600
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
            self.assertTrue(any("done (idle-timeout)" in ln for ln in logs))
            self.assertTrue(any("not minting for it again for 600s" in ln for ln in logs))
            self.assertFalse(broker_obj.poll_once())          # cooling down: no new runner
            self.assertEqual(len(github.jit_calls), 1)
            broker_obj._cooldown[1001] = time.monotonic() - 1  # cooldown over
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
            self.assertEqual(len(github.jit_calls), 2)


class TestFailedStart(unittest.TestCase):
    """A job whose runner can't be started is skipped, so the others get their turn."""

    def setUp(self):
        self.logs, self.now = [], 1000.0
        patch = mock.patch("broker.time.monotonic", lambda: self.now)
        patch.start()
        self.addCleanup(patch.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        jobs = [dict(job(number, ["self-hosted", "app-ci"], f"2026-12-27T10:0{number}:00Z"), never_starts=True)
                for number in (1, 2, 3)]
        self.broker, self.github, _executor = make_broker(
            tmp.name, {"repos": {"acme/app": {"private": True, "jobs": jobs}}}, logs=self.logs)
        self.broker.config.repos = [RepoConfig("acme/app", ["app-ci"], True, 2)]
        self.broker.config.poll_interval = 20
        self.refused = {1}  # jobs GitHub refuses the runner configuration for
        answer = self.github.generate_jitconfig

        def generate_jitconfig(repo, name, *args):
            self.tried = int(name.rpartition("-j")[2])
            if self.tried in self.refused:
                raise broker.GitHubError("HTTP 422", 422)
            queue = self.github.fixture["repos"][repo]
            queue["jobs"] = [j for j in queue["jobs"] if j["id"] != self.tried]
            return answer(repo, name, *args)
        self.github.generate_jitconfig = generate_jitconfig
        self.broker.startup()

    def poll(self):
        """Id of the job this poll tries to start a runner for, or None."""
        if not self.broker.poll_once():
            return None
        wait_idle(self.broker)
        return self.tried

    def test_does_not_hold_up_the_others(self):
        self.assertEqual([self.poll() for _ in range(4)], [1, 2, 3, None])
        self.assertIn("acme/app: could not start a runner for job 1; skipping it for 20s", self.logs)

    def test_skipped_longer_each_time_up_to_idle_cooldown(self):
        tries = []
        for self.now in range(0, 2400, 20):
            if self.poll() == 1:
                tries.append(self.now)
        self.assertEqual(tries, [0, 20, 60, 140, 300, 620, 1220, 1820])

    def test_one_failed_request_costs_one_poll_interval(self):
        self.assertEqual(self.poll(), 1)
        self.refused = set()
        self.now += 20
        self.assertEqual(self.poll(), 1)

    def test_pool_recovers_when_every_start_failed(self):
        self.refused = {1, 2, 3}
        for _ in range(180):  # an hour in which nothing starts
            self.poll()
            self.now += 20
        self.refused = set()
        served = []
        for _ in range(30):  # idle_cooldown
            served.append(self.poll())
            self.now += 20
        self.assertEqual({1, 2, 3} - set(served), set())


class TestExternalCapAccounting(unittest.TestCase):
    def test_restart_counts_busy_leftover_runner_against_repo_cap(self):
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")]
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github, _executor = make_broker(tmp, fixture_with(jobs))
            broker_obj.config.repos[0].max_concurrent = 1
            github.runners_by_repo = {"example-owner/app-one": [
                {"id": 3, "name": "jitpool-s1-app-one-123-j999", "status": "online", "busy": True}]}
            broker_obj.startup()
            self.assertEqual(broker_obj.slots[0].external_repo, "example-owner/app-one")
            total, by_repo, _ids = broker_obj._counts()
            self.assertEqual((total, by_repo), (1, {"example-owner/app-one": 1}))
            self.assertFalse(broker_obj.poll_once())  # cap 1 already used by the leftover runner
            self.assertEqual(github.jit_calls, [])
            github.runners_by_repo = {}
            self.assertTrue(broker_obj.poll_once())   # reaped, now within cap
            wait_idle(broker_obj)
            self.assertEqual(len(github.jit_calls), 1)

    def test_slot_found_busy_mid_run_is_held_not_retried(self):
        logs = []
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")]
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github, _executor = make_broker(tmp, fixture_with(jobs), logs=logs)
            broker_obj.startup()
            github.runners_by_repo = {"example-owner/app-one": [
                {"id": 3, "name": "jitpool-s1-app-one-123-j999", "status": "online", "busy": True}]}
            self.assertTrue(broker_obj.poll_once())
            for _ in range(100):
                if not broker_obj.in_flight:
                    break
                time.sleep(0.02)
            slot = broker_obj.slots[0]
            self.assertTrue(slot.external and slot.busy)
            self.assertEqual(slot.external_repo, "example-owner/app-one")
            self.assertTrue(any("holding the slot until it is idle" in ln for ln in logs))
            github.runners_by_repo = {}
            broker_obj._reap_external_slots()
            self.assertFalse(slot.external or slot.busy)


class TestSlotProjectPrefix(unittest.TestCase):
    def _broker(self, tmp, prefix):
        config = Config(app_id="42", slots=1, max_concurrent=1, poll_interval=1,
                        job_poll_interval=0, slot_dir=tmp, slot_project_prefix=prefix,
                        template_file=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                   "slot.compose.template.yaml"),
                        repos=[RepoConfig("example-owner/app-one", ["app-one-ci"], True, 1)])
        github = FakeGitHub({"repos": {"example-owner/app-one": {"private": True, "jobs": []}}})
        return Broker(config, github, FakeExecutor()), github

    def test_custom_prefix_changes_project_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, _gh = self._broker(tmp, "jitpool-pc-a")
            self.assertEqual(broker_obj.slots[0].project, "jitpool-pc-a-s1")

    def test_custom_prefix_still_sees_its_busy_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github = self._broker(tmp, "jitpool-pc-a")
            github.runners_by_repo = {"example-owner/app-one": [
                {"name": "jitpool-s1-app-one-1-j9", "busy": True}]}
            self.assertEqual(broker_obj._slot_busy_runner(broker_obj.slots[0]), "jitpool-s1-app-one-1-j9")


class TestWorkflowRestriction(unittest.TestCase):
    def test_same_label_excluded_workflow_skipped(self):
        # app-two production/release/CI all carry app-two-local; the broker is
        # restricted to the CI workflow path for app-two.
        app_two_ci_only = RepoConfig("example-owner/app-two", ["app-two-local"], True, 2,
                                    workflows=[".github/workflows/ci.yml"])
        prod = job(2002, ["self-hosted", "Linux", "app-two-local"], "2026-12-14T14:00:00Z")
        prod["workflow_path"] = ".github/workflows/production.yml"
        ci = job(2001, ["self-hosted", "Linux", "app-two-local"], "2026-12-14T15:00:00Z")
        ci["workflow_path"] = ".github/workflows/ci.yml"
        by_repo = {"example-owner/app-two": {"private": True, "jobs": [prod, ci]}}
        _cfg, picked = choose_job(by_repo, [app_two_ci_only], 0, {}, set(), 3)
        self.assertEqual(picked["id"], 2001)

    def test_only_excluded_workflow_means_no_pick(self):
        app_two_ci_only = RepoConfig("example-owner/app-two", ["app-two-local"], True, 2,
                                    workflows=[".github/workflows/ci.yml"])
        rel = job(2003, ["self-hosted", "Linux", "app-two-local"], "2026-12-14T14:00:00Z")
        rel["workflow_path"] = ".github/workflows/release.yml"
        by_repo = {"example-owner/app-two": {"private": True, "jobs": [rel]}}
        self.assertIsNone(choose_job(by_repo, [app_two_ci_only], 0, {}, set(), 3))


class TestPriorityLabels(unittest.TestCase):
    """Release/deploy jobs carrying a priority label go first, on a runner
    that carries only that label, so queued CI can never take that runner."""

    def repos(self, cap=2):
        return [RepoConfig("example-owner/app-one", ["app-one-ci"], True, cap,
                           priority_labels=["app-one-release"]),
                RepoConfig("example-owner/app-two", ["app-two-local"], True, 2,
                           priority_labels=["app-two-deploy"])]

    def queue(self):
        return {
            "example-owner/app-one": {"private": True, "jobs": [
                job(1, ["self-hosted", "app-one-ci"], "2026-12-14T15:00:00Z"),
                job(2, ["self-hosted", "app-one-ci"], "2026-12-14T15:01:00Z"),
                job(3, ["self-hosted", "app-one-release"], "2026-12-14T15:30:00Z")]},
            "example-owner/app-two": {"private": True, "jobs": [
                job(4, ["self-hosted", "app-two-local"], "2026-12-14T14:00:00Z"),
                job(5, ["self-hosted", "app-two-deploy"], "2026-12-14T15:20:00Z")]},
        }

    def test_priority_jobs_first_oldest_first_across_repos(self):
        repos = self.repos()
        by_repo = self.queue()
        picks = []
        for _ in range(5):
            cfg, picked = choose_job(by_repo, repos, 0, {}, set(picks), 9)
            picks.append(picked["id"])
        # both priority jobs (older one first), then the rest oldest first
        self.assertEqual(picks, [5, 3, 4, 1, 2])

    def test_priority_job_still_within_caps(self):
        repos = self.repos()
        by_repo = self.queue()
        # app-one at its cap: its release waits; app-two's deploy goes first
        _cfg, picked = choose_job(by_repo, repos, 2, {"example-owner/app-one": 2}, {5}, 3)
        self.assertEqual(picked["id"], 4)
        self.assertIsNone(choose_job(by_repo, repos, 3, {}, set(), 3))

    def test_runner_labels_never_mix_priority_and_ordinary(self):
        app_one = self.repos()[0]
        release = job(3, ["self-hosted", "app-one-release"], "2026-12-14T15:30:00Z")
        ci = job(1, ["self-hosted", "app-one-ci"], "2026-12-14T15:00:00Z")
        b = Broker(Config(app_id="1", repos=[app_one]), FakeGitHub({}), FakeExecutor())
        sys_labels = ["self-hosted", "Linux", broker.ARCH_LABEL]
        self.assertEqual(b._runner_labels(app_one, release), sys_labels + ["app-one-release"])
        self.assertEqual(b._runner_labels(app_one, ci), sys_labels + ["app-one-ci"])
        # even if the priority label is also listed under labels
        both = RepoConfig("example-owner/app-one", ["app-one-ci", "app-one-release"], True, 2,
                          priority_labels=["app-one-release"])
        self.assertEqual(b._runner_labels(both, ci), sys_labels + ["app-one-ci"])
        self.assertNotIn("app-one-release", both.advertised_labels())
        # a job needing a priority label plus an ordinary one is not a priority job
        # and matches no runner this broker mints
        mixed = job(6, ["self-hosted", "app-one-release", "app-one-ci"], "2026-12-14T15:00:00Z")
        self.assertEqual(both.priority_labels_for(mixed), [])
        self.assertFalse(job_is_eligible(mixed, both))

    def test_release_minted_ahead_of_older_queued_ci(self):
        logs = []
        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-12-14T15:00:00Z"),
                job(1002, ["self-hosted", "app-one-ci"], "2026-12-14T15:01:00Z"),
                job(1003, ["self-hosted", "app-one-release"], "2026-12-14T15:30:00Z")]
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github, _executor = make_broker(tmp, fixture_with(jobs), logs=logs)
            broker_obj.config.repos[0].labels = ["app-one-ci"]
            broker_obj.config.repos[0].priority_labels = ["app-one-release"]
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
            first = github.jit_calls[0]
            self.assertTrue(first["name"].endswith("-j1003"))
            self.assertEqual(first["labels"], ["self-hosted", "Linux", broker.ARCH_LABEL, "app-one-release"])
            self.assertTrue(any("priority: app-one-release only" in ln for ln in logs))

    def test_config_parses(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broker.json")
            repo = {"name": "example-owner/app", "labels": ["app-ci"], "priority_labels": ["app-release"]}
            with open(path, "w") as fh:
                json.dump({"app_id": "1", "repos": [repo]}, fh)
            self.assertEqual(Config.from_file(path).repos[0].priority_labels, ["app-release"])
            with open(path, "w") as fh:
                json.dump({"app_id": "1", "repos": [dict(repo, priority_labels=["Linux"])]}, fh)
            with self.assertRaises(broker.BrokerError):
                Config.from_file(path)


class NewestFirstGitHub(FakeGitHub, GitHub):
    """Worst case of GitHub's undocumented order: a new runner takes the
    newest queued job its labels match. Jobs run until finish().

    Only request() is faked for listing jobs, so the broker's own queries run
    against run statuses. A job is its own run unless it has a run_id."""

    queued_jobs = GitHub.queued_jobs
    in_progress_jobs = GitHub.in_progress_jobs

    def __init__(self, jobs):
        super().__init__(fixture_with([]))
        self.jobs = {j["id"]: dict(j, status="queued", runner_name="") for j in jobs}
        self.took = []  # job ids in the order runners took them

    def push(self, new_job):
        self.jobs[new_job["id"]] = dict(new_job, status="queued", runner_name="")

    def finish(self, job_id):
        self.jobs[job_id]["status"] = "completed"

    def request(self, method, path, body=None, cache=False):
        runs = {}
        for found in list(self.jobs.values()):
            runs.setdefault(found.get("run_id", found["id"]), []).append(dict(found))
        url = urllib.parse.urlsplit(path)
        if url.path.endswith("/actions/runs"):
            wanted = urllib.parse.parse_qs(url.query)["status"][0]
            return {"workflow_runs": [{"id": run_id, "status": wanted, "event": jobs[0].get("event", ""),
                                       "head_branch": jobs[0].get("branch", "")}
                                      for run_id, jobs in runs.items() if self.run_status(jobs) == wanted]}
        return {"jobs": runs[int(url.path.split("/")[-2])]}

    @staticmethod
    def run_status(jobs):
        """As GitHub lists it: queued while any job waits, even if another runs."""
        statuses = {j["status"] for j in jobs}
        return next((s for s in ("queued", "in_progress") if s in statuses), "completed")

    def job_status(self, repo, job_id):
        found = self.jobs[job_id]
        return {"status": found["status"], "runner_name": found["runner_name"], "started_at": None}

    def generate_jitconfig(self, repo, name, labels, work_folder):
        have = {x.lower() for x in labels}
        matching = [j for j in self.queued_jobs(repo) if {x.lower() for x in j["labels"]} <= have]
        taken = max(matching, key=lambda j: j["created_at"])["id"]
        self.jobs[taken].update(runner_name=name, status="in_progress")
        self.took.append(taken)
        return super().generate_jitconfig(repo, name, labels, work_folder)


class JobBoundExecutor(FakeExecutor):
    """The slot's runner container exits when the job it took completes."""

    def __init__(self, github):
        super().__init__(logfn=lambda msg: None)
        self.github = github

    def runner_state(self, slot):
        mine = [self.github.jobs[i] for i in self.github.took
                if self.github.jobs[i]["runner_name"].startswith(f"{slot.project}-")]
        if mine and mine[-1]["status"] == "completed":
            return "exited", 0
        return "running", None


def wait_for(condition, timeout=10):
    deadline = time.time() + timeout
    while not condition():
        if time.time() > deadline:
            raise AssertionError("condition never became true")
        time.sleep(0.01)


class TestOldestJobNotStarved(unittest.TestCase):
    """GitHub may give a runner any queued job its labels match."""

    def ci_job(self, number, bound):
        label = f"app-one-ci--{9000 + number}" if bound else "app-one-ci"
        return job(number, ["self-hosted", "Linux", label], f"2026-01-01T00:{number:02d}:00Z")

    def start_order(self, bound):
        """Job ids in start order on one slot, a newer job arriving each time."""
        github = NewestFirstGitHub([self.ci_job(1, bound), self.ci_job(2, bound)])
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, _github, _executor = make_broker(tmp, fixture_with([]))
            broker_obj.github, broker_obj.executor = github, JobBoundExecutor(github)
            broker_obj.slots = broker_obj.slots[:1]
            broker_obj.startup()
            for number in range(3, 7):
                self.assertTrue(broker_obj.poll_once())
                wait_for(lambda: len(github.took) == number - 2)
                github.push(self.ci_job(number, bound))
                github.finish(github.took[-1])
                wait_idle(broker_obj)
        return github.took

    def test_run_label_serves_oldest_first(self):
        self.assertEqual(self.start_order(bound=True), [1, 2, 3, 4])

    def test_shared_label_alone_cannot_prevent_starvation(self):
        self.assertNotIn(1, self.start_order(bound=False))

    def test_run_label_runner_carries_only_that_label(self):
        repo = RepoConfig("example-owner/app-one", ["app-one-ci"], True, 2,
                          priority_labels=["app-one-release"])
        b = Broker(Config(app_id="1", repos=[repo]), FakeGitHub({}), FakeExecutor())
        sys_labels = ["self-hosted", "Linux", broker.ARCH_LABEL]

        def with_labels(*labels):
            return job(1, ["self-hosted", *labels], "2026-01-01T00:00:00Z")

        bound = with_labels("app-one-ci--9001")
        self.assertTrue(job_is_eligible(bound, repo))
        self.assertEqual(b._runner_labels(repo, bound), sys_labels + ["app-one-ci--9001"])
        # ordinary and priority jobs keep their runners
        self.assertEqual(b._runner_labels(repo, with_labels("app-one-ci")), sys_labels + ["app-one-ci"])
        self.assertEqual(b._runner_labels(repo, with_labels("app-one-release")),
                         sys_labels + ["app-one-release"])
        # another repo's label, no suffix, a priority label, or a run label
        # beside the shared one (whose runner a plain job could take)
        for labels in (["other-ci--9001"], ["app-one-ci--"], ["app-one-release--9001"],
                       ["app-one-ci", "app-one-ci--9001"]):
            self.assertFalse(job_is_eligible(with_labels(*labels), repo), labels)

    def test_passed_over_job_gets_another_runner_at_once(self):
        self.check_passed_over([self.ci_job(1, False), self.ci_job(2, False)])

    def test_passed_over_job_gets_another_runner_when_the_run_is_listed_as_queued(self):
        jobs = [dict(self.ci_job(number, False), run_id=70) for number in (1, 2)]
        self.check_passed_over(jobs)

    def check_passed_over(self, jobs):
        github = NewestFirstGitHub(jobs)
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, _github, _executor = make_broker(tmp, fixture_with([]))
            broker_obj.github, broker_obj.executor = github, JobBoundExecutor(github)
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())  # minted for 1, takes 2
            wait_for(lambda: broker_obj._counts()[2] == {2})
            self.assertTrue(broker_obj.poll_once())  # 2 still runs
            wait_for(lambda: github.took == [2, 1])
            self.assertEqual(broker_obj._counts()[0], 2)
            github.finish(1)
            github.finish(2)
            wait_idle(broker_obj)

    def test_runners_that_took_each_others_jobs_both_count(self):
        broker_obj = Broker(Config(app_id="1", repos=[LT]), FakeGitHub({}), FakeExecutor())
        one, two = broker_obj.slots
        broker_obj.in_flight = {1: (one, LT.name), 2: (two, LT.name)}
        broker_obj._track_adopted(one, 2)
        self.assertEqual(broker_obj.in_flight, {2: (one, LT.name), 1: (two, LT.name)})
        broker_obj._track_adopted(two, 1)
        self.assertEqual(broker_obj.in_flight, {2: (one, LT.name), 1: (two, LT.name)})
        broker_obj._track_adopted(two, 3)
        self.assertEqual(broker_obj.in_flight, {2: (one, LT.name), 3: (two, LT.name)})


class TestPriorityBranch(unittest.TestCase):
    """Checks of the priority branch go before pull request checks."""

    def check(self, number, event="pull_request", branch="some-change"):
        return dict(job(number, ["self-hosted", "Linux", f"app-one-ci--{9000 + number}"],
                        f"2026-01-01T00:{number:02d}:00Z"), event=event, branch=branch)

    def broker(self, tmp, github, slots, cap):
        broker_obj, _github, _executor = make_broker(tmp, fixture_with([]))
        broker_obj.github, broker_obj.executor = github, JobBoundExecutor(github)
        broker_obj.slots = broker_obj.slots[:slots]
        broker_obj.config.repos[0].priority_branch = "main"
        broker_obj.config.repos[0].max_concurrent = cap
        broker_obj.startup()
        return broker_obj

    def test_default_branch_check_gets_the_next_runner(self):
        github = NewestFirstGitHub([self.check(1), self.check(2), self.check(3),
                                    self.check(4, "push", "main")])
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj = self.broker(tmp, github, slots=1, cap=2)
            for started in range(1, 6):
                self.assertTrue(broker_obj.poll_once())
                wait_for(lambda: len(github.took) == started)
                if started == 1:  # newer runs of both kinds arrive
                    github.push(self.check(5, "push", "main"))
                    github.push(self.check(6))
                github.finish(github.took[-1])
                wait_idle(broker_obj)
        self.assertEqual(github.took, [4, 5, 1, 2, 3])

    def test_steady_stream_of_default_branch_checks_stays_within_caps(self):
        for repo_cap, global_cap in ((1, 3), (2, 1)):
            github = NewestFirstGitHub([self.check(1), self.check(2, "push", "main"),
                                        self.check(3, "push", "main")])
            with tempfile.TemporaryDirectory() as tmp:
                broker_obj = self.broker(tmp, github, slots=2, cap=repo_cap)
                broker_obj.config.max_concurrent = global_cap
                for number in range(4, 9):
                    self.assertTrue(broker_obj.poll_once())
                    wait_for(lambda: len(github.took) == number - 3)
                    github.push(self.check(number, "push", "main"))
                    self.assertFalse(broker_obj.poll_once())  # a slot is free, the cap is not
                    self.assertEqual(broker_obj._counts()[0], 1)
                    github.finish(github.took[-1])
                    wait_idle(broker_obj)
            self.assertEqual(github.took, [2, 3, 4, 5, 6])

    def test_only_pushes_and_manual_runs_on_that_branch_go_first(self):
        repo = RepoConfig("example-owner/app-one", ["app-one-ci"], True, 2, priority_branch="main")

        def first(newer, repo_cfg=repo):
            jobs = {"example-owner/app-one": {"private": True, "jobs": [self.check(1), newer]}}
            return choose_job(jobs, [repo_cfg], 0, {}, set(), 3)[1]["id"]

        for event in ("push", "workflow_dispatch"):
            self.assertEqual(first(self.check(2, event, "main")), 2, event)
            self.assertEqual(first(self.check(2, event, "some-change")), 1, event)
        # a pull request from a branch (or fork branch) called main, and events
        # a pull request can cause that GitHub runs on the default branch
        for event in ("pull_request", "pull_request_target", "workflow_run", "issue_comment"):
            self.assertEqual(first(self.check(2, event, "main")), 1, event)
        # off unless configured
        self.assertEqual(first(self.check(2, "push", "main"), LT), 1)

    def test_priority_label_still_goes_before_the_priority_branch(self):
        repo = RepoConfig("example-owner/app-one", ["app-one-ci"], True, 2,
                          priority_labels=["app-one-release"], priority_branch="main")
        jobs = [self.check(1), self.check(2, "push", "main"),
                job(3, ["self-hosted", "app-one-release"], "2026-01-01T00:03:00Z")]
        _cfg, picked = choose_job({repo.name: {"private": True, "jobs": jobs}}, [repo], 0, {}, set(), 3)
        self.assertEqual(picked["id"], 3)

    def test_config_parses(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broker.json")
            repo = {"name": "example-owner/app", "labels": ["app-ci"], "priority_branch": "main"}
            with open(path, "w") as fh:
                json.dump({"app_id": "1", "repos": [repo]}, fh)
            self.assertEqual(Config.from_file(path).repos[0].priority_branch, "main")


class TestPriorityLevel(unittest.TestCase):
    """Repositories with a lower priority_level go first."""

    def repo(self, name, **settings):
        return RepoConfig(f"acme/{name}", [f"{name}-ci"], True, 2, priority_labels=[f"{name}-release"],
                          priority_branch="main", **settings)

    def order(self, repos, *queue, running=None):
        """Job ids in the order they are picked. queue: (repo name, label
        suffix, branch) of each job, oldest first; ids count from 1."""
        by_repo = {repo.name: {"private": True, "jobs": []} for repo in repos}
        for number, (name, suffix, branch) in enumerate(queue, 1):
            by_repo[f"acme/{name}"]["jobs"].append(
                dict(job(number, ["self-hosted", f"{name}-{suffix}"], f"2026-01-01T00:{number:02d}:00Z"),
                     event="push", branch=branch))
        picks = []
        while chosen := choose_job(by_repo, repos, 1, running or {}, set(picks), 2):
            picks.append(chosen[1]["id"])
        return picks

    def test_three_levels(self):
        repos = [self.repo("unset"), self.repo("second", priority_level=2), self.repo("app", priority_level=1)]
        self.assertEqual(self.order(repos, ("unset", "ci", "main"), ("unset", "ci", "x"),
                                    ("second", "ci", "main"), ("second", "ci", "x"),
                                    ("app", "ci", "x"), ("app", "ci", "main")), [6, 5, 3, 4, 1, 2])

    def test_shared_level_branch_first_then_oldest(self):
        repos = [self.repo("web", priority_level=2), self.repo("api", priority_level=2),
                 self.repo("unset")]
        self.assertEqual(self.order(repos, ("unset", "ci", "main"), ("web", "ci", "x"), ("api", "ci", "x"),
                                    ("web", "ci", "x"), ("api", "ci", "main"), ("web", "ci", "main")),
                         [5, 6, 2, 3, 4, 1])

    def test_without_levels_the_order_is_as_before(self):
        # priority labels (their branch doesn't matter), priority branch, the
        # rest, each oldest first across repositories
        self.assertEqual(self.order([self.repo("app"), self.repo("web")],
                                    ("web", "ci", "x"), ("app", "ci", "x"), ("web", "ci", "main"),
                                    ("app", "ci", "main"), ("app", "release", "x"), ("web", "release", "main")),
                         [5, 6, 3, 4, 1, 2])

    def test_priority_labels_go_first_then_by_level(self):
        repos = [self.repo("app", priority_level=1), self.repo("web", priority_level=2), self.repo("unset")]
        self.assertEqual(self.order(repos, ("app", "ci", "main"), ("unset", "release", "x"),
                                    ("web", "release", "x"), ("app", "release", "x")), [4, 3, 2, 1])

    def test_repo_at_its_cap_does_not_hold_up_a_lower_one(self):
        repos = [self.repo("app", priority_level=1), self.repo("web", priority_level=2)]
        repos[0].max_concurrent = 1
        queue = ("app", "ci", "main"), ("web", "ci", "x")
        self.assertEqual(self.order(repos, *queue), [1, 2])
        self.assertEqual(self.order(repos, *queue, running={"acme/app": 1}), [2])


class TestRedMain(unittest.TestCase):
    """While a repository's main fails, its fix and its next run on main go first."""

    FAILED, PASSED = [(1, "failure")], [(1, "failure"), (1, "success")]

    def job(self, number, name, event="pull_request", branch="some-change", label="ci"):
        return dict(job(number, ["self-hosted", f"{name}-{label}"], f"2026-01-01T00:{number:02d}:00Z"),
                    event=event, branch=branch)

    def fix(self, number, name="docs", branch="someone/fix-main-login-test"):
        return self.job(number, name, branch=branch)

    def on_main(self, number, name="docs", event="push"):
        return self.job(number, name, event, "main")

    def first(self, *jobs, docs=FAILED, web=(), docs_branch="main", fail=False):
        """Id of the job that gets the next runner. docs, web: the finished
        push runs on that repository's main, oldest first, as (workflow, conclusion)."""
        runs = {"acme/app": (), "acme/docs": docs, "acme/web": web}

        class RunsGitHub(FakeGitHub):
            finished_push_runs = GitHub.finished_push_runs

            def request(self, method, path, body=None, cache=False):
                asked.append(path)
                if fail:
                    raise broker.GitHubError("HTTP 502 Bad Gateway", 502)
                return {"workflow_runs": [
                    {"run_number": number, "workflow_id": workflow, "conclusion": conclusion}
                    for number, (workflow, conclusion) in enumerate(runs[path[len("/repos/"):].split("/actions")[0]])
                ][::-1]}

        asked = self.asked = []
        self.logs = []
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, _github, _executor = make_broker(tmp, {}, logs=self.logs)
            broker_obj.github = github = RunsGitHub({"repos": {
                f"acme/{name}": {"private": True, "jobs": [j for j in jobs if j["labels"][1].startswith(name)]}
                for name in ("app", "web", "docs")}})
            broker_obj.config.repos = [
                RepoConfig(f"acme/{name}", [f"{name}-ci"], priority_labels=[f"{name}-release"], **settings)
                for name, settings in (("docs", {"priority_branch": docs_branch}),
                                       ("web", {"priority_branch": "main", "priority_level": 2}),
                                       ("app", {"priority_branch": "main", "priority_level": 1}))]
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            wait_idle(broker_obj)
        return int(github.jit_calls[0]["name"].rsplit("-j", 1)[1])

    def went_first(self):
        return any("started runner" in ln and "went first: main is failing" in ln for ln in self.logs)

    def test_fix_and_run_on_main_go_first_only_while_main_is_red(self):
        for newer in (self.fix(2), self.fix(2, branch="fix-main-x"), self.on_main(2),
                      self.on_main(2, event="workflow_dispatch")):
            self.assertEqual(self.first(self.job(1, "app"), newer), 2, newer)
            self.assertTrue(self.went_first())
            for green in (self.PASSED, []):
                self.assertEqual(self.first(self.job(1, "app"), newer, docs=green), 1, newer)
                self.assertFalse(self.went_first())

    def test_other_jobs_never_go_first(self):
        for newer in (self.job(2, "docs"), self.fix(2, branch="fix-main"), self.fix(2, branch="fix-main-x/y"),
                      self.fix(2, branch="my-fix-main-x"), self.job(2, "docs", "push", "fix-main-x"),
                      self.job(2, "docs", "pull_request", "main")):
            self.assertEqual(self.first(self.job(1, "app"), newer), 1, newer)
            self.assertEqual(self.asked, [])
        # nor in a repository without priority_branch
        self.assertEqual(self.first(self.job(1, "app"), self.fix(2), docs_branch=""), 1)
        self.assertEqual(self.asked, [])

    def test_what_makes_main_red(self):
        for runs, red in (([(1, "timed_out")], True),
                          ([(1, "failure"), (1, "cancelled"), (1, "skipped")], True),
                          ([(1, "success"), (1, "cancelled")], False),
                          ([(1, "failure"), (2, "success")], True),
                          ([(1, "failure"), (2, "failure"), (1, "success"), (2, "success")], False)):
            self.assertEqual(self.first(self.job(1, "app"), self.fix(2), docs=runs), 2 if red else 1, runs)

    def test_priority_label_goes_before_both(self):
        self.assertEqual(self.first(self.fix(1), self.on_main(2), self.job(3, "docs", label="release")), 3)
        self.assertEqual(self.asked, [])

    def test_between_two_of_them_the_level_decides_then_the_oldest(self):
        app = self.job(1, "app")
        self.assertEqual(self.first(app, self.fix(2), self.fix(3, "web"), web=self.FAILED), 3)
        self.assertEqual(self.first(app, self.fix(2), self.on_main(3)), 2)
        self.assertEqual(self.first(app, self.on_main(2), self.fix(3)), 2)
        # only the lower one's main is red
        self.assertEqual(self.first(self.on_main(1, "web"), self.fix(2)), 2)

    def test_github_is_asked_only_when_the_answer_matters(self):
        self.first(self.job(1, "app"), self.fix(2), self.on_main(3))
        self.assertEqual(self.asked, ["/repos/acme/docs/actions/runs?branch=main&event=push"
                                      "&status=completed&per_page=100"])
        self.assertEqual(self.first(self.fix(1), self.job(2, "docs")), 1)  # next in any case
        self.assertEqual(self.asked, [])

    def test_failed_request_leaves_the_ordinary_order(self):
        self.assertEqual(self.first(self.job(1, "app"), self.fix(2), fail=True), 1)
        self.assertEqual([ln for ln in self.logs if "502" in ln],
                         ["acme/docs: cannot tell whether main is failing: HTTP 502 Bad Gateway"])


class TestLongWait(unittest.TestCase):
    """With long_wait_hours, a job that waited longer goes first, one at a time."""

    def job(self, number, name, hours, label="ci", branch="some-change"):
        """A pull request's job that was created so many hours ago."""
        created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - hours * 3600))
        return dict(job(number, ["self-hosted", f"{name}-{label}"], created),
                    event="pull_request", branch=branch, never_starts=True)

    def serve(self, *jobs, hours=2, docs_cap=3, red=False):
        """A broker with three slots for app (level 1), web (level 2) and docs
        (no level). Its runners get no job and stay until done() or idle_timeout."""
        self.logs, self.gone = [], set()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.broker, self.github, executor = make_broker(tmp.name, {"repos": {
            f"acme/{name}": {"private": True, "jobs": [j for j in jobs if j["labels"][1].startswith(name)],
                             "push_runs": [{"run_number": 1, "workflow_id": 1, "conclusion": "failure"}] * red}
            for name in ("app", "web", "docs")}}, logs=self.logs)
        executor.runner_state = lambda slot: ("exited" if slot.index in self.gone else "running", 0)
        self.broker.config.long_wait_hours = hours
        self.broker.config.repos = [
            RepoConfig(f"acme/{name}", [f"{name}-ci"], True, cap, priority_labels=[f"{name}-release"],
                       priority_branch="main", priority_level=level)
            for name, cap, level in (("docs", docs_cap, float("inf")), ("web", 3, 2), ("app", 3, 1))]
        self.broker.slots.append(broker.Slot(index=3, project="jitpool-s3"))
        self.broker.startup()
        self.addCleanup(self.broker.stop)

    def started(self):
        """Id of the job that gets the next runner, or None."""
        known = len(self.logs)
        if not self.broker.poll_once():
            return None
        wait_for(lambda: any("started runner" in ln or "done (" in ln for ln in self.logs[known:]))
        line = next(ln for ln in self.logs[known:] if "started runner" in ln or "done (" in ln)
        self.went_first = line.partition("went first: ")[2].rstrip(")")
        return int(line.partition("-j")[2].split()[0])

    def done(self, job_id):
        """The runner started for job_id goes, and the job with it."""
        slot = self.broker.in_flight[job_id][0]
        for repo in self.github.fixture["repos"].values():
            repo["jobs"] = [j for j in repo["jobs"] if j["id"] != job_id]
        self.gone.add(slot.index)
        wait_for(lambda: not slot.busy)
        self.gone.clear()

    def test_goes_first_only_after_the_set_time(self):
        for hours, waited, first, why in ((2, 2 - 1 / 60, 1, ""), (2, 2 + 1 / 60, 2, "waited 2h 1m"),
                                          (0.5, 0.45, 1, ""), (0.5, 0.55, 2, "waited 0h 33m")):
            self.serve(self.job(1, "app", 0.1), self.job(2, "docs", waited), hours=hours)
            self.assertEqual((self.started(), self.went_first), (first, why))

    def test_without_the_setting_the_level_decides(self):
        self.serve(self.job(1, "docs", 90), self.job(2, "web", 50), self.job(3, "app", 0),
                   hours=Config().long_wait_hours)
        self.assertEqual([self.started() for _ in range(3)], [3, 2, 1])
        self.assertFalse(any("went first" in ln for ln in self.logs))

    def test_longest_wait_goes_first_and_the_next_one_when_its_runner_is_gone(self):
        self.serve(self.job(1, "app", 0.2), self.job(2, "app", 0.1), self.job(3, "app", 0),
                   self.job(4, "docs", 3), self.job(5, "docs", 5), self.job(6, "web", 4))
        self.assertEqual([self.started() for _ in range(3)], [5, 1, 2])
        self.done(1)
        self.assertEqual(self.started(), 3)  # 5 still has its runner
        self.done(5)
        self.assertEqual(self.started(), 6)
        self.done(6)
        self.assertEqual(self.started(), 4)

    def test_place_stays_taken_while_the_runner_has_another_job(self):
        self.serve(self.job(1, "app", 0.1), self.job(2, "docs", 5), self.job(3, "docs", 0),
                   self.job(4, "web", 3))
        self.assertEqual(self.started(), 2)
        self.broker._track_adopted(self.broker.in_flight[2][0], 3)
        self.assertEqual(self.started(), 1)
        self.done(3)
        self.assertEqual(self.started(), 4)

    def test_job_that_is_next_anyway_leaves_the_place_free(self):
        self.serve(self.job(1, "app", 5), self.job(2, "app", 0), self.job(3, "docs", 3))
        self.assertEqual((self.started(), self.went_first), (1, ""))
        self.assertEqual((self.started(), self.went_first), (3, "waited 3h 0m"))

    def test_priority_labels_and_the_fix_for_a_red_main_go_before_it(self):
        fix, long_wait = self.job(2, "app", 0, branch="fix-main-x"), self.job(3, "docs", 5)
        self.serve(self.job(1, "docs", 0, label="release"), fix, long_wait, self.job(4, "app", 0), red=True)
        self.assertEqual((self.started(), self.went_first), (1, ""))
        self.assertEqual((self.started(), self.went_first), (2, "main is failing"))
        self.assertEqual((self.started(), self.went_first), (3, "waited 5h 0m"))
        self.serve(fix, long_wait)  # main is green
        self.assertEqual([self.started(), self.started()], [3, 2])

    def test_fix_for_a_red_main_leaves_the_place_free(self):
        self.serve(self.job(1, "app", 0), self.job(2, "docs", 5, branch="fix-main-x"), self.job(3, "web", 3),
                   red=True)
        self.assertEqual((self.started(), self.went_first), (2, "main is failing"))
        self.assertEqual((self.started(), self.went_first), (3, "waited 3h 0m"))

    def test_repo_at_its_cap_is_passed_over(self):
        self.serve(self.job(1, "docs", 6, label="release"), self.job(2, "docs", 5), self.job(3, "web", 3),
                   self.job(4, "app", 0), docs_cap=1)
        self.assertEqual([self.started() for _ in range(3)], [1, 3, 4])

    def test_job_that_no_runner_takes_leaves_the_place_to_the_others(self):
        stuck = [self.job(number, "docs", 9) for number in (1, 2)]
        self.serve(*stuck, self.job(3, "web", 3), self.job(4, "app", 0))
        self.broker.config.idle_timeout = self.broker.config.idle_cooldown = 0
        order = []
        for _ in range(5):
            order.append(self.started())
            wait_idle(self.broker)
        self.assertEqual(order, [1, 2, 3, 4, 4])
        self.broker._went_ahead[1] -= 2 * 3600  # it has waited two more hours
        self.assertEqual(self.started(), 1)

    def test_job_whose_runner_cannot_start_does_not_hold_up_the_others(self):
        self.serve(self.job(1, "docs", 5), self.job(2, "app", 0))
        with mock.patch.object(self.github, "generate_jitconfig", side_effect=broker.GitHubError("HTTP 403", 403)):
            self.assertEqual(self.started(), 1)
            wait_idle(self.broker)
        self.assertEqual(self.started(), 2)


class TestArchLabel(unittest.TestCase):
    def test_arch_label_mapping(self):
        self.assertEqual(broker.arch_label("x86_64"), "X64")
        self.assertEqual(broker.arch_label("amd64"), "X64")
        self.assertEqual(broker.arch_label("arm64"), "ARM64")
        self.assertEqual(broker.arch_label("aarch64"), "ARM64")
        self.assertIn(broker.ARCH_LABEL.lower(), broker.SYSTEM_LABELS)


APP = "example-owner/app-one"


class WaitingRunnerGitHub(FakeGitHub):
    """Our runner stays registered and idle until it is removed or gets a job."""

    def __init__(self, jobs):
        super().__init__(fixture_with(jobs))
        self.private_checks = 0
        self.check_error = None
        self.runner_calls = 0
        self.busy = False
        self.refuse_delete = False

    def set_private(self, private):
        self.fixture["repos"][APP]["private"] = private

    def repo_is_private(self, repo):
        self.private_checks += 1
        if self.check_error:
            raise broker.BrokerError(self.check_error)
        return super().repo_is_private(repo)

    def runners(self, repo):
        self.runner_calls += 1
        if not self.jit_calls or self.deleted_runners:
            return []
        return [{"id": 7, "name": self.jit_calls[-1]["name"], "busy": self.busy}]

    def delete_runner(self, repo, runner_id):
        if self.refuse_delete:
            raise broker.BrokerError("HTTP 422 still running a job")
        super().delete_runner(repo, runner_id)


class TestPrivateOnly(unittest.TestCase):
    def setUp(self):
        self.logs = []
        waiting = job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")
        waiting["never_starts"] = True
        self.github = WaitingRunnerGitHub([waiting])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.broker, _github, self.executor = make_broker(tmp.name, {}, states=["running"], logs=self.logs)
        self.broker.github = self.github
        self.broker.config.job_poll_interval = 0.01

    def always_recheck(self):
        patcher = mock.patch.object(broker, "PRIVATE_RECHECK", 0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def logged(self, text):
        return any(text in line for line in self.logs)

    def wait_for(self, condition):
        deadline = time.time() + 10
        while not condition():
            self.assertLess(time.time(), deadline, "timed out")
            time.sleep(0.01)

    def start_waiting_runner(self):
        self.broker.startup()
        self.assertTrue(self.broker.poll_once())
        self.wait_for(lambda: self.logged("started runner"))

    def assert_runner_stays(self):
        time.sleep(0.2)
        self.assertEqual(downs_after_up(self.executor), [])

    def finish_runner(self):
        self.executor.states = ["exited"]
        wait_idle(self.broker)

    def test_not_private_at_start_then_private(self):
        self.always_recheck()
        self.github.set_private(False)
        self.broker.startup()
        self.assertFalse(self.broker.poll_once())
        self.assertEqual(self.github.jit_calls, [])
        self.assertTrue(self.logged("not private on GitHub"))
        self.github.set_private(True)  # served again without a restart
        self.assertTrue(self.broker.poll_once())
        self.finish_runner()

    def test_failed_check_starts_nothing_until_it_works_again(self):
        self.always_recheck()
        self.github.check_error = "HTTP 500"
        self.broker.startup()
        self.assertFalse(self.broker.poll_once())
        self.assertEqual(self.github.jit_calls, [])
        self.assertTrue(self.logged("cannot confirm that it is private (HTTP 500)"))
        self.github.check_error = None
        self.assertTrue(self.broker.poll_once())
        self.finish_runner()

    def test_recent_answer_is_reused_then_checked_again(self):
        self.github.set_private(False)
        self.broker.startup()
        self.broker.poll_once()
        self.broker.poll_once()
        self.assertEqual(self.github.private_checks, 1)
        self.always_recheck()
        self.broker.poll_once()
        self.assertEqual(self.github.private_checks, 2)

    def test_client_does_not_remember_the_answer(self):
        client = GitHub(None)
        answers = [{"private": True}, {"private": False}]
        client.request = lambda *args, **kwargs: answers.pop(0)
        self.assertEqual([client.repo_is_private(APP), client.repo_is_private(APP)], [True, False])

    def test_waiting_runner_removed_when_repo_turns_public(self):
        self.always_recheck()
        self.start_waiting_runner()
        self.github.set_private(False)
        wait_idle(self.broker)
        self.assertEqual(self.github.deleted_runners, [7])
        self.assertTrue(self.logged("done (not-private)"))
        self.assertEqual(downs_after_up(self.executor), ["jitpool-s1"])
        self.assertFalse(self.broker.poll_once())

    def test_runner_with_a_job_finishes_when_repo_turns_public(self):
        self.always_recheck()
        self.start_waiting_runner()
        self.github.busy = True
        seen = self.github.runner_calls
        self.wait_for(lambda: self.github.runner_calls >= seen + 2)  # the broker has seen it busy
        self.github.set_private(False)
        self.assert_runner_stays()
        self.assertEqual(self.github.deleted_runners, [])
        self.finish_runner()

    def test_runner_github_refuses_to_remove_is_kept(self):
        self.always_recheck()
        self.start_waiting_runner()
        self.github.refuse_delete = True
        self.github.set_private(False)
        self.wait_for(lambda: self.logged("could not remove waiting runner"))
        self.assert_runner_stays()
        self.finish_runner()

    def test_failed_check_leaves_the_waiting_runner_alone(self):
        self.always_recheck()
        self.start_waiting_runner()
        self.github.check_error = "HTTP 500"
        self.wait_for(lambda: self.logged("cannot confirm"))
        self.assert_runner_stays()
        self.assertEqual(self.github.deleted_runners, [])
        self.finish_runner()


class TestNothingToServe(unittest.TestCase):
    """Without repositories the broker still starts and removes its idle runners."""

    def broker(self, repos):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broker.json")
            with open(path, "w") as fh:
                json.dump({"repos": repos}, fh)
            config = Config.from_file(path)
        config.slot_dir = tempfile.mkdtemp()
        config.template_file = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                            "slot.compose.template.yaml")
        self.logs = []
        self.executor = FakeExecutor()
        return Broker(config, FakeGitHub({"repos": {}}), self.executor, logfn=self.logs.append)

    def test_idle_runners_are_removed(self):
        for repos in ([], [{"name": APP, "enabled": False}]):
            with self.subTest(repos):
                broker_obj = self.broker(repos)
                broker_obj.startup()
                broker_obj.run(max_cycles=1)
                self.assertEqual([c for c in self.executor.calls if c[0] == "sweep"],
                                 [("sweep", "jitpool-s1"), ("sweep", "jitpool-s2")])
                self.assertTrue(any("serving no repositories" in ln for ln in self.logs))

    def test_runner_with_a_job_is_kept_until_it_is_done(self):
        broker_obj = self.broker([])
        self.executor.workers = [True, False]  # slot 1 runs a job of a repo that was taken off the list
        broker_obj.startup()
        self.assertEqual([c for c in self.executor.calls if c[0] == "sweep"], [("sweep", "jitpool-s2")])
        self.executor.workers = [True, False]
        broker_obj.poll_once()
        self.assertNotIn("down", [c[0] for c in self.executor.calls])
        broker_obj.poll_once()
        self.assertIn(("down", "jitpool-s1"), self.executor.calls)
        self.assertFalse(broker_obj.slots[0].busy)

    def test_running_runner_is_kept_while_its_worker_check_fails(self):
        broker_obj = self.broker([])
        self.executor.workers = [None]
        self.executor.states = ["running", "exited"]  # slot 1, slot 2
        broker_obj.startup()
        self.assertEqual([c for c in self.executor.calls if c[0] == "sweep"], [("sweep", "jitpool-s2")])
        self.executor.states = ["running", "exited"]
        broker_obj.poll_once()
        self.assertNotIn("down", [c[0] for c in self.executor.calls])
        broker_obj.poll_once()
        self.assertIn(("down", "jitpool-s1"), self.executor.calls)


class TestSlotCleanup(unittest.TestCase):
    """docker compose down removes the pair without the override file, and a failure is seen."""

    def test_down_works_without_the_override_file(self):
        def compose(args, **_kwargs):
            files = [args[i + 1] for i, arg in enumerate(args) if arg == "-f"]
            missing = [name for name in files if not os.path.exists(name)]
            return subprocess.CompletedProcess(args, 1 if missing else 0, "", f"open {missing}: no such file")

        with tempfile.TemporaryDirectory() as tmp:
            slot = broker.Slot(1, "jitpool-s1", os.path.join(tmp, "s1.yaml"), os.path.join(tmp, "gone.yaml"))
            open(slot.compose_file, "w").close()
            with mock.patch.object(broker.subprocess, "run", side_effect=compose) as run:
                broker.RealExecutor().down_pair(slot)
            self.assertIn("down", run.call_args.args[0])
            self.assertNotIn(slot.override_file, run.call_args.args[0])

    def test_failed_down_raises(self):
        failed = subprocess.CompletedProcess([], 1, "", "daemon is not running")
        with mock.patch.object(broker.subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(broker.BrokerError, "daemon is not running"):
                broker.RealExecutor().down_pair(broker.Slot(1, "jitpool-s1", "s1.yaml", "gone.yaml"))

    def test_failed_down_is_logged_and_other_slots_work(self):
        class StuckSlotExecutor(FakeExecutor):
            def down_pair(self, slot):
                if slot.index == 1:
                    raise broker.BrokerError("daemon error")
                super().down_pair(slot)

        logs = []
        waiting = job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github, _executor = make_broker(tmp, fixture_with([waiting]), logs=logs)
            executor = broker_obj.executor = StuckSlotExecutor(logfn=logs.append)
            github.runners_by_repo = {APP: [{"name": "jitpool-s1-app-one-1-j9", "busy": True}]}
            broker_obj.startup()
            github.runners_by_repo = {}
            self.assertTrue(broker_obj.poll_once())
            for thread in broker_obj._threads:
                thread.join(10)
            broker_obj.poll_once()
        self.assertEqual([c[1] for c in executor.calls if c[0] == "up"], ["jitpool-s2"])
        self.assertEqual(sum("jitpool-s1: could not stop released slot pair: daemon error" in ln for ln in logs), 1)
        self.assertTrue(broker_obj.slots[0].busy)


    def test_slot_is_not_reused_until_its_old_pair_is_gone(self):
        class StuckPairExecutor(FakeExecutor):
            stuck = False

            def up_pair(self, slot):
                super().up_pair(slot)
                self.stuck = self.stuck or slot.index == 1

            def down_pair(self, slot):
                if self.stuck and slot.index == 1:
                    raise broker.BrokerError("daemon error")
                super().down_pair(slot)

        logs = []
        waiting = job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")
        waiting["never_starts"] = True
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github, _executor = make_broker(tmp, fixture_with([waiting]), logs=logs)
            executor = broker_obj.executor = StuckPairExecutor(states=["exited"], logfn=logs.append)
            broker_obj.startup()
            for _ in range(3):  # runs in slot 1, finds it stuck, runs in slot 2
                self.assertTrue(broker_obj.poll_once())
                for thread in broker_obj._threads:
                    thread.join(10)
            self.assertEqual([c[1] for c in executor.calls if c[0] == "up"], ["jitpool-s1", "jitpool-s2"])
            self.assertTrue(any("jitpool-s1: could not remove old containers" in ln and "daemon error" in ln
                                for ln in logs))
            github.fixture["repos"][APP]["jobs"] = []
            executor.stuck = False
            executor.calls.clear()
            github.runners_by_repo = {APP: [{"name": "jitpool-s1-app-one-1-j9", "busy": True}]}
            broker_obj.poll_once()  # the old runner got a job in the meantime
            self.assertEqual(executor.calls, [])
            github.runners_by_repo = {}
            broker_obj.poll_once()
            self.assertEqual([c[:2] for c in executor.calls], [("down", "jitpool-s1"), ("wipe", "jitpool-s1")])
            self.assertFalse(broker_obj.slots[0].busy)


class TestDockerFault(unittest.TestCase):
    """Docker gives no clear answer about a runner: that never counts as gone or idle."""

    FAULTS = (subprocess.CompletedProcess([], 1, "", "Cannot connect to the Docker daemon at unix:///x"),
              subprocess.TimeoutExpired("docker", 600))

    def setUp(self):
        self.start()

    def start(self):
        """A broker with the real executor and a scripted docker command."""
        self.logs, self.containers, self.downs = [], {}, []
        self.worker = True      # whether a running runner has a Runner.Worker
        self.fault = None       # what the subcommands in self.failing do
        self.failing = ("top", "inspect", "compose", "run", "volume")
        waiting = job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")
        waiting["never_starts"] = True
        self.job = waiting
        self.github = WaitingRunnerGitHub([waiting])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.broker, _github, _executor = make_broker(tmp.name, {}, logs=self.logs)
        self.broker.github = self.github
        self.broker.executor = broker.RealExecutor(logfn=self.logs.append)
        self.broker.config.job_poll_interval = 0.01
        self.broker.config.lost_race_grace = 0
        patcher = mock.patch.object(broker.subprocess, "run", side_effect=self.docker)
        patcher.start()
        self.addCleanup(patcher.stop)

    def docker(self, args, **_kwargs):
        command = args[1]
        if "down" in args:
            self.downs.append(args[3])
        if self.fault and command in self.failing:
            if isinstance(self.fault, Exception):
                raise self.fault
            return self.fault
        code, out, err = 0, "", ""
        if command == "compose":
            self.containers[f"{args[3]}-runner"] = "running" if "up" in args else None
        elif command in ("top", "inspect"):
            state = self.containers.get(args[-1])
            if state is None:
                code, err = 1, f"Error response from daemon: No such container: {args[-1]}"
            elif command == "inspect":
                out = f"{state} 0\n"
            elif state == "running":
                out = "Runner.Listener\n" + "Runner.Worker\n" * self.worker
            else:
                code, err = 1, f"Error response from daemon: container {args[-1]} is not running"
        return subprocess.CompletedProcess(args, code, out, err)

    def wait_for(self, condition):
        deadline = time.time() + 10
        while not condition():
            self.assertLess(time.time(), deadline, "timed out")
            time.sleep(0.01)

    def start_runner(self):
        self.broker.startup()
        self.assertTrue(self.broker.poll_once())
        self.wait_for(lambda: any("started runner" in ln for ln in self.logs))
        self.downs.clear()

    def assert_runner_stays(self):
        polls = self.github.runner_calls
        self.wait_for(lambda: self.github.runner_calls > polls + 5 or self.downs)
        self.assertEqual(self.downs, [])

    def about_docker(self):
        return [ln for ln in self.logs if "Docker gives no answer" in ln]

    def test_busy_runner_is_kept_until_docker_answers(self):
        for fault in self.FAULTS:
            with self.subTest(fault):
                self.start()
                self.github.busy = True
                self.start_runner()
                self.fault = fault
                self.assert_runner_stays()
                self.assertEqual(len(self.about_docker()), 1)
                self.fault = None
                self.assert_runner_stays()
                self.containers["jitpool-s1-runner"] = "exited"
                wait_idle(self.broker)
                self.assertEqual(self.downs, ["jitpool-s1"])
                self.assertFalse(self.broker.slots[0].busy)

    def test_container_that_is_gone_frees_its_slot(self):
        self.github.busy = True
        self.start_runner()
        self.containers.clear()
        wait_idle(self.broker)
        self.assertFalse(self.broker.slots[0].busy)
        self.assertEqual(self.about_docker(), [])

    def test_failed_worker_check_is_not_an_idle_runner(self):
        self.start_runner()
        self.fault, self.failing = self.FAULTS[0], ("top",)
        self.job["taken_by_other"] = "another-runner"  # ours has a job GitHub doesn't report yet
        self.assert_runner_stays()
        self.fault, self.worker = None, False
        wait_idle(self.broker)
        self.assertTrue(any("done (lost-race)" in ln for ln in self.logs))

    def test_failed_worker_check_does_not_remove_a_runner_of_a_public_repo(self):
        self.start_runner()
        self.fault, self.failing = self.FAULTS[0], ("top",)
        with mock.patch.object(broker, "PRIVATE_RECHECK", 0):
            self.github.set_private(False)
            self.assert_runner_stays()
            self.assertEqual(self.github.deleted_runners, [])
            self.fault, self.worker = None, False
            wait_idle(self.broker)
        self.assertEqual(self.github.deleted_runners, [7])

    def test_restarted_broker_keeps_runners_until_docker_answers(self):
        for fault in self.FAULTS:
            with self.subTest(fault):
                self.start()
                self.containers["jitpool-s1-runner"] = "running"  # slot 2 has no container
                self.fault = fault
                self.broker.startup()
                for _ in range(3):
                    self.broker.poll_once()
                self.assertEqual(self.downs, [])
                self.assertEqual(len(self.about_docker()), 2)  # one for each slot
                self.fault = None
                self.broker._reap_external_slots()
                self.assertEqual(self.downs, ["jitpool-s2"])
                self.worker = False
                self.broker._reap_external_slots()
                self.assertEqual(self.downs, ["jitpool-s2", "jitpool-s1"])
                self.assertFalse(any(slot.busy for slot in self.broker.slots))


class TestUnreadableRepo(unittest.TestCase):
    """One listed repository answers 404; the others are still served."""

    def setUp(self):
        class GitHubWithout(FakeGitHub):
            def answer(self, method, repo):
                if repo == "example-owner/gone":
                    raise broker.GitHubError(f"GET /repos/{repo}: HTTP 404 Not Found")
                return method(repo)

            def repo_is_private(self, repo):
                return self.answer(super().repo_is_private, repo)

            def queued_jobs(self, repo):
                return self.answer(super().queued_jobs, repo)

            def runners(self, repo):
                return self.answer(super().runners, repo)

        self.logs = []
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        waiting = job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")
        self.broker, _github, self.executor = make_broker(tmp.name, {}, logs=self.logs)
        self.broker.github = GitHubWithout(fixture_with([waiting]))
        self.broker.config.repos.insert(0, RepoConfig("example-owner/gone", ["gone-ci"]))

    def calls(self, kind):
        return [c[1] for c in self.executor.calls if c[0] == kind]

    def test_other_repos_are_served_and_the_reason_is_logged_once(self):
        self.broker.startup()
        self.assertEqual(self.calls("sweep"), ["jitpool-s1", "jitpool-s2"])
        self.assertTrue(self.broker.poll_once())
        wait_idle(self.broker)
        self.assertEqual(self.calls("up"), ["jitpool-s1"])
        with mock.patch.object(broker, "PRIVATE_RECHECK", 0):
            for _ in range(3):
                self.broker.poll_once()
                wait_idle(self.broker)
        about_it = [ln for ln in self.logs if ln.startswith("example-owner/gone: ")]
        self.assertEqual(len(about_it), 2)  # its runners, and whether it is private
        for line in about_it:
            self.assertIn("HTTP 404", line)

    def test_new_http_status_is_logged_at_once(self):
        with mock.patch.object(broker, "PRIVATE_RECHECK", 0):
            for status in (500, 500, 404, 404):
                error = broker.GitHubError(f"HTTP {status} request {time.monotonic()}", status)
                with mock.patch.object(self.broker.github, "repo_is_private", side_effect=error):
                    self.broker._is_private("example-owner/gone")
        self.assertEqual([ln.split("HTTP ")[1][:3] for ln in self.logs], ["500", "404"])

    def test_its_running_job_is_kept(self):
        self.executor.workers = [True, False]  # slot 1 has a job
        self.broker.startup()
        self.assertEqual(self.calls("sweep"), ["jitpool-s2"])
        self.executor.workers = [True, False]
        self.assertTrue(self.broker.poll_once())
        for thread in self.broker._threads:
            thread.join(10)
        self.assertEqual(self.calls("up"), ["jitpool-s2"])
        self.assertNotIn("jitpool-s1", self.calls("down"))
        self.broker.poll_once()
        self.assertIn("jitpool-s1", self.calls("down"))  # released once the job is done

    def test_waiting_runner_of_a_repo_that_is_gone_frees_its_slot(self):
        github = self.broker.github
        self.broker.config.repos = [RepoConfig("example-owner/app-one", ["app-one-ci"])]
        self.broker.config.job_poll_interval = 0.01
        self.executor.states = ["running"]
        self.broker.startup()
        self.assertTrue(self.broker.poll_once())

        def gone(*_args):
            raise broker.GitHubError("HTTP 404 Not Found")
        github.runners = gone
        self.executor.workers = [True]  # it has a job, whatever GitHub says
        self.broker.config.idle_timeout = 0
        time.sleep(0.2)
        self.assertEqual(downs_after_up(self.executor), [])
        self.executor.workers = [False]
        wait_idle(self.broker)
        self.assertEqual(downs_after_up(self.executor), ["jitpool-s1"])
        self.assertEqual(sum("status check failed" in ln for ln in self.logs), 1)


class TestWipe(unittest.TestCase):
    def test_failed_wipe_takes_the_slot_out_of_use_until_it_works(self):
        logs = []
        broken = {"jitpool-s1"}

        class BrokenWipeExecutor(FakeExecutor):
            def wipe_workspaces(self, slot):
                if slot.project in broken:
                    raise broker.BrokerError("rm: cannot remove 'x'")
                super().wipe_workspaces(slot)

        jobs = [job(1001, ["self-hosted", "app-one-ci"], "2026-01-01T00:00:00Z")]
        jobs[0]["never_starts"] = True
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github, _executor = make_broker(tmp, fixture_with(jobs), logs=logs)
            executor = broker_obj.executor = BrokenWipeExecutor(logfn=logs.append)
            broker_obj.startup()
            self.assertTrue(broker_obj.poll_once())
            for thread in broker_obj._threads:
                thread.join(10)
            self.assertTrue(any("jitpool-s1: could not remove old containers or empty the workspace and /tmp (rm: cannot remove 'x')" in ln
                                for ln in logs))
            self.assertEqual(github.jit_calls, [])  # no runner registered for the failed slot
            self.assertTrue(broker_obj.poll_once())
            for thread in broker_obj._threads:
                thread.join(10)
            self.assertEqual([c[1] for c in executor.calls if c[0] == "up"], ["jitpool-s2"])
            self.assertTrue(broker_obj.slots[0].busy)
            broken.clear()
            broker_obj.poll_once()
            wait_idle(broker_obj)
            self.assertTrue(any("jitpool-s1: clean again" in ln for ln in logs))

    @unittest.skipUnless(os.environ.get("RUNNER_IMAGE"), "needs Docker and RUNNER_IMAGE")
    def test_real_wipe_leaves_only_the_tool_cache(self):
        image = os.environ["RUNNER_IMAGE"]
        slot = broker.Slot(index=1, project=f"wipetest-{os.getpid()}")

        def sh(script, tmp_mount="/tmp", user="runner"):
            return subprocess.run(["docker", "run", "--rm", "--user", user, "--entrypoint", "sh",
                                   "-v", f"{slot.project}_runner-state:/srv/runner",
                                   "-v", f"{slot.project}_pool-tmp:{tmp_mount}", image, "-c", script],
                                  check=True, capture_output=True, text=True).stdout

        self.addCleanup(subprocess.run, ["docker", "volume", "rm", f"{slot.project}_runner-state",
                                         f"{slot.project}_pool-tmp"], capture_output=True)
        sh("mkdir -p /srv/runner/work/_tool/node /srv/runner/work/app/locked && touch /tmp/left "
           "/srv/runner/work/app/locked/file && chmod 555 /srv/runner/work/app/locked")
        sh("touch /tmp/left-by-root", user="0")
        broker.RealExecutor(image).wipe_workspaces(slot)
        next_job = "/tmp:nocopy"  # mounted as in the slot template
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "slot.compose.template.yaml")) as fh:
            self.assertIn(f"- pool-tmp:{next_job}\n", fh.read())
        self.assertEqual(sh("cd /srv/runner/work && find . /tmp -mindepth 1", next_job), "./_tool\n./_tool/node\n")
        sh("touch /tmp/new /srv/runner/work/new", next_job)  # the next job can write to both


class TestConfig(unittest.TestCase):
    def test_slots_above_global_cap_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broker.json")
            with open(path, "w") as fh:
                json.dump({"max_concurrent": 2, "slots": 3,
                           "repos": [{"name": "example-owner/app-two"}]}, fh)
            with self.assertRaises(broker.BrokerError):
                Config.from_file(path)

    def load(self, **settings):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broker.json")
            with open(path, "w") as fh:
                json.dump(settings, fh)
            return Config.from_file(path)

    def test_priority_level_must_be_a_whole_number(self):
        repos = [{"name": "acme/app", "priority_level": 1}, {"name": "acme/web", "priority_level": 0},
                 {"name": "acme/docs"}]
        self.assertEqual([repo.priority_level for repo in self.load(repos=repos).repos], [1, 0, float("inf")])
        for value in ("1", "high", 1.5, True, None, [1]):
            with self.subTest(value), self.assertRaisesRegex(
                    broker.BrokerError, "acme/app: priority_level must be a whole number"):
                self.load(repos=[{"name": "acme/app", "priority_level": value}])

    def test_long_wait_hours_must_be_a_number_above_zero(self):
        self.assertEqual([self.load(**settings).long_wait_hours for settings in
                          ({}, {"long_wait_hours": 2}, {"long_wait_hours": 0.5})], [float("inf"), 2, 0.5])
        for value in (0, -1, "2", True, None, [2], float("inf"), float("nan")):
            with self.subTest(value), self.assertRaisesRegex(
                    broker.BrokerError, "long_wait_hours must be a number above zero such as 2, not "):
                self.load(long_wait_hours=value)

    def test_removed_scale_set_mode_stops_the_broker(self):
        repo = {"name": "example-owner/app"}
        for settings in ({"mode": "scaleset", "repos": [repo]},
                         {"mode": "scaleset", "repos": [dict(repo, mode="poll")]},
                         {"repos": [dict(repo, mode="ScaleSet")]},
                         {"mode": "poll", "repos": [dict(repo, mode="scaleset", enabled=False)]}):
            with self.subTest(settings), self.assertRaisesRegex(
                    broker.BrokerError, 'Scale-set mode was removed.*Remove "mode".*one host only'):
                self.load(**settings)

    def test_poll_mode_no_mode_and_dropped_settings_still_start(self):
        repo = {"name": "example-owner/app"}
        for settings in ({"repos": [repo]},
                         {"mode": "poll", "host_id": "Not Valid", "repos": [dict(repo, mode="poll")]}):
            with self.subTest(settings):
                self.assertEqual(self.load(**settings).repos[0].name, "example-owner/app")


if __name__ == "__main__":
    unittest.main()
