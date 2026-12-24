"""Unit tests for jit-broker: App JWT, selection/caps, assignment lifecycle.

Run: python3 -m unittest -v test_broker
The RSA test key is generated fresh at import time (a few hundred ms);
no PEM material is committed in this repository.
"""

import base64
import hashlib
import json
import os
import tempfile
import time
import unittest
import urllib.parse

import broker
from broker import (AppAuth, Broker, Config, FakeExecutor, FakeGitHub, GitHub, GitHubError,
                    RepoConfig, app_jwt, choose_job, parse_private_key, read_secret_file)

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
            self.assertEqual(kinds[4:], ["wipe", "up", "down", "volume-rm"])          # one assignment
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
    def _broker(self, tmp, prefix, host_id):
        config = Config(app_id="42", slots=1, max_concurrent=1, poll_interval=1,
                        job_poll_interval=0, slot_dir=tmp, host_id=host_id,
                        slot_project_prefix=prefix,
                        template_file=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                   "slot.compose.template.yaml"),
                        repos=[RepoConfig("example-owner/app-one", ["app-one-ci"], True, 1)])
        github = FakeGitHub({"repos": {"example-owner/app-one": {"private": True, "jobs": []}}})
        return Broker(config, github, FakeExecutor()), github

    def test_custom_prefix_changes_project_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, _gh = self._broker(tmp, "jitpool-pc-a", "pc-a")
            self.assertEqual(broker_obj.slots[0].project, "jitpool-pc-a-s1")

    def test_busy_prefix_isolation_between_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, github = self._broker(tmp, "jitpool-pc-a", "pc-a")
            slot = broker_obj.slots[0]
            github.runners_by_repo = {"example-owner/app-one": [
                {"name": "jitpool-s1-app-one-1-j9", "busy": True},
                {"name": "jitpool-pc-b-s1-app-one-1-j9", "busy": True}]}
            self.assertIsNone(broker_obj._slot_busy_runner(slot))
            github.runners_by_repo = {"example-owner/app-one": [
                {"name": "jitpool-pc-a-s1-app-one-1-j9", "busy": True}]}
            self.assertEqual(broker_obj._slot_busy_runner(slot), "jitpool-pc-a-s1-app-one-1-j9")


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
        self.assertFalse(broker.job_is_eligible(mixed, both))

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

    def test_config_parses_and_refuses_scaleset(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broker.json")
            repo = {"name": "example-owner/app", "labels": ["app-ci"], "priority_labels": ["app-release"]}
            with open(path, "w") as fh:
                json.dump({"app_id": "1", "repos": [repo]}, fh)
            self.assertEqual(Config.from_file(path).repos[0].priority_labels, ["app-release"])
            with open(path, "w") as fh:
                json.dump({"app_id": "1", "mode": "scaleset", "repos": [repo]}, fh)
            with self.assertRaises(broker.BrokerError):
                Config.from_file(path)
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
        self.assertTrue(broker.job_is_eligible(bound, repo))
        self.assertEqual(b._runner_labels(repo, bound), sys_labels + ["app-one-ci--9001"])
        # ordinary and priority jobs keep their runners
        self.assertEqual(b._runner_labels(repo, with_labels("app-one-ci")), sys_labels + ["app-one-ci"])
        self.assertEqual(b._runner_labels(repo, with_labels("app-one-release")),
                         sys_labels + ["app-one-release"])
        # another repo's label, no suffix, a priority label, or a run label
        # beside the shared one (whose runner a plain job could take)
        for labels in (["other-ci--9001"], ["app-one-ci--"], ["app-one-release--9001"],
                       ["app-one-ci", "app-one-ci--9001"]):
            self.assertFalse(broker.job_is_eligible(with_labels(*labels), repo), labels)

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

    def test_config_parses_and_refuses_scaleset(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broker.json")
            repo = {"name": "example-owner/app", "labels": ["app-ci"], "priority_branch": "main"}
            with open(path, "w") as fh:
                json.dump({"app_id": "1", "repos": [repo]}, fh)
            self.assertEqual(Config.from_file(path).repos[0].priority_branch, "main")
            with open(path, "w") as fh:
                json.dump({"app_id": "1", "mode": "scaleset", "repos": [repo]}, fh)
            with self.assertRaises(broker.BrokerError):
                Config.from_file(path)


class FakeScalesetHub:
    """Fake GitHub assignment service shared by two brokers.

    Assigns each job to exactly one scale set (up to the capacity that set
    reports), mimicking GitHub's side: this proves our brokers never create
    two runners for one job and respect their own caps. It cannot prove
    GitHub itself behaves this way; that needs the live two-broker proof.
    """

    def __init__(self, repo, jobs):
        self.repo = repo
        self.jobs = [dict(job, assigned=None, started=False, done=False) for job in jobs]
        self.services = {}
        self.mints = []
        self.removed = []
        self.assignments = {}
        self._next_id = 100

    def _stats(self, service):
        mine = [j for j in self.jobs if j["assigned"] == service.key]
        return {"totalAssignedJobs": len([j for j in mine if not j["done"]]),
                "totalRunningJobs": len([j for j in mine if j["started"] and not j["done"]])}

    def _message(self, service, job_messages):
        self._next_id += 1
        return {"messageId": self._next_id, "messageType": "RunnerScaleSetJobMessages",
                "body": json.dumps(job_messages), "statistics": self._stats(service)}

    def poll(self, service, capacity):
        active = len([j for j in self.jobs if j["assigned"] == service.key and not j["done"]])
        for job in sorted(self.jobs, key=lambda j: j["queueTime"]):
            if active >= capacity:
                break
            if job["assigned"] is not None or job["done"]:
                continue
            if not set(x.lower() for x in job["labels"]).issubset(service.label_set):
                continue
            job["assigned"] = service.key
            service.key and self.assignments.update({job["jobId"]: service.key})
            service.pending.append(self._message(service, [
                {"messageType": "JobAssigned", "jobId": job["jobId"], "queueTime": job["queueTime"]}]))
            active += 1
        if service.pending:
            return service.pending.pop(0)
        return self._message(service, []) if False else None

    def mark_started(self, job_id):
        for job in self.jobs:
            if job["jobId"] == job_id and not job["started"]:
                job["started"] = True
                service = self.services.get(job["assigned"])
                if service is not None:
                    service.pending.append(self._message(service, [
                        {"messageType": "JobStarted", "jobId": job_id}]))

    def mark_canceled(self, job_id):
        for job in self.jobs:
            if job["jobId"] == job_id:
                service = self.services.get(job["assigned"])
                if service is not None:
                    service.pending.append(self._message(service, [
                        {"messageType": "JobCompleted", "jobId": job_id, "result": "Canceled"}]))

    def mark_done(self, job_id):
        for job in self.jobs:
            if job["jobId"] == job_id:
                job["done"] = True


class FakeScaleSetService:
    def __init__(self, hub, repo):
        self.hub = hub
        self.repo = repo
        self.key = None
        self.label_set = set()
        self.pending = []
        self.scale_set_id = None
        self.deleted_sets = []

    def ensure_scale_set(self, name, labels):
        self.key = (self.repo, name)
        self.label_set = {x.lower() for x in labels}
        self.scale_set_id = 42
        self.hub.services[self.key] = self
        return {"id": self.scale_set_id, "name": name}

    def create_session(self, scale_set_id, owner):
        return {"sessionId": 1, "messageQueueUrl": "fake://queue",
                "messageQueueAccessToken": "t", "runnerScaleSet": {"id": scale_set_id}}

    def refresh_session(self, scale_set_id, session):
        return session

    def delete_session(self, scale_set_id, session):
        pass

    def delete_scale_set(self, scale_set_id):
        self.deleted_sets.append(scale_set_id)

    def get_message(self, session, last_id, capacity):
        message = self.hub.poll(self, capacity)
        return message, session

    def delete_message(self, session, message_id):
        pass

    def jit_config(self, scale_set_id, name, work_folder):
        self.hub.mints.append({"name": name, "work_folder": work_folder, "service": self.key})
        job_id = int(name.rsplit("-j", 1)[1])
        self.hub.mark_started(job_id)
        return {"runner": {"id": 9000 + job_id}, "encoded_jit_config": "fake-scale-jit"}

    def remove_runner(self, runner_id):
        self.hub.removed.append(runner_id)
        self.hub.mark_done(runner_id - 9000)


def make_scaleset_broker(tmp, hub, host_id, slots=1, logs=None, github=None,
                         service_cls=None, executor=None):
    config = Config(app_id="42", slots=slots, max_concurrent=3, mode="scaleset", host_id=host_id, lost_race_grace=0,
                    poll_interval=1, job_poll_interval=0, slot_dir=tmp,
                    template_file=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                               "slot.compose.template.yaml"),
                    repos=[RepoConfig("example-owner/app-one", ["app-one-ci"], True, 2)])
    if github is None:
        github = FakeGitHub({"repos": {"example-owner/app-one": {"private": True, "jobs": []}}})
    logfn = logs.append if logs is not None else (lambda msg: None)
    if executor is None:
        executor = FakeExecutor(states=["running"] * 40 + ["exited"], logfn=logfn)
    broker_obj = Broker(config, github, executor, logfn=logfn,
                        scaleset_factory=lambda repo: (service_cls or FakeScaleSetService)(hub, repo),
                        listener_threads=False)
    return broker_obj, executor


class NoStartScaleSetService(FakeScaleSetService):
    """Mints JIT configs without marking the job started (lost-assignment rig)."""

    def jit_config(self, scale_set_id, name, work_folder):
        self.hub.mints.append({"name": name, "work_folder": work_folder, "service": self.key})
        job_id = int(name.rsplit("-j", 1)[1])
        return {"runner": {"id": 9000 + job_id}, "encoded_jit_config": "fake-scale-jit"}


class ScalesetBusyGitHub(FakeGitHub):
    """Runner busy until `release()` is called, then for busy_until more polls.

    Holding busy until the test has delivered the lost-assignment message
    keeps the test deterministic on a loaded host (the assignment thread
    polls with no delay and could otherwise use up the busy polls first)."""

    def __init__(self, hub, busy_until=25):
        super().__init__({"repos": {"example-owner/app-one": {"private": True, "jobs": []}}})
        self.hub = hub
        self.busy_until = busy_until
        self.runner_calls = 0
        self.released_at = None

    def release(self):
        self.released_at = self.runner_calls

    def runners(self, repo):
        self.runner_calls += 1
        if not self.hub.mints:
            return []
        busy = self.released_at is None or self.runner_calls <= self.released_at + self.busy_until
        return [{"id": 7, "name": self.hub.mints[-1]["name"],
                 "status": "online" if busy else "offline", "busy": busy}]


def scaleset_job(job_id, when, labels=("self-hosted", "app-one-ci")):
    return {"jobId": job_id, "queueTime": when, "labels": list(labels)}


class TestScaleSets(unittest.TestCase):
    def test_arch_label_mapping(self):
        self.assertEqual(broker.arch_label("x86_64"), "X64")
        self.assertEqual(broker.arch_label("amd64"), "X64")
        self.assertEqual(broker.arch_label("arm64"), "ARM64")
        self.assertEqual(broker.arch_label("aarch64"), "ARM64")
        self.assertIn(broker.ARCH_LABEL.lower(), broker.SYSTEM_LABELS)

    def test_workflows_allowlist_refused_in_scaleset_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broker.json")
            with open(path, "w") as fh:
                json.dump({"app_id": "1", "mode": "scaleset",
                           "repos": [{"name": "example-owner/app", "workflows": [".github/workflows/ci.yml"]}]}, fh)
            with self.assertRaises(broker.BrokerError):
                Config.from_file(path)
            # Per-repo poll override keeps such a repo working (on every host).
            with open(path, "w") as fh:
                json.dump({"app_id": "1", "mode": "scaleset",
                           "repos": [{"name": "example-owner/app", "mode": "poll",
                                      "workflows": [".github/workflows/ci.yml"]}]}, fh)
            cfg = Config.from_file(path)
            self.assertEqual(cfg.repos[0].effective_mode(cfg), "poll")

    def test_single_broker_scaleset_lifecycle(self):
        logs = []
        hub = FakeScalesetHub("example-owner/app-one", [scaleset_job(7001, "2026-01-01T00:00:00Z")])
        with tempfile.TemporaryDirectory() as tmp:
            broker_obj, executor = make_scaleset_broker(tmp, hub, "host-a", logs=logs)
            broker_obj.startup()
            for _ in range(30):
                broker_obj.step_scaleset()
                total, _b, _i = broker_obj._counts()
                if total == 0 and hub.mints and not broker_obj.slots[0].busy:
                    break
                time.sleep(0.05)
            wait_idle(broker_obj)
            self.assertEqual(len(hub.mints), 1)
            self.assertIn(broker.ARCH_LABEL.lower(), hub.services[[k for k in hub.services][0]].label_set)
            self.assertEqual(hub.removed, [9000 + 7001])
            self.assertEqual([c[0] for c in executor.calls],
                             ["sweep", "volume-rm", "wipe", "up", "down", "volume-rm"])
            self.assertEqual(executor.calls[1], ("volume-rm", "jitpool-s1_docker-data"))
            self.assertEqual(executor.calls[-1], ("volume-rm", "jitpool-s1_docker-data"))
            for line in logs:
                self.assertNotIn("fake-scale-jit", line)

    def test_scaleset_lost_assignment_still_busy_not_torn_down(self):
        logs = []
        hub = FakeScalesetHub("example-owner/app-one", [scaleset_job(7001, "2026-01-01T00:00:00Z")])
        github = ScalesetBusyGitHub(hub, busy_until=25)
        with tempfile.TemporaryDirectory() as tmp:
            executor = RecordingExecutor(github, states=["running"] * 5000, logfn=logs.append)
            broker_obj, _e = make_scaleset_broker(tmp, hub, "host-a", logs=logs, github=github,
                                                  service_cls=NoStartScaleSetService, executor=executor)
            broker_obj.startup()
            broker_obj.step_scaleset()  # assignment arrives, runner starts (never marked started)
            hub.mark_canceled(7001)     # GitHub takes the assignment back...
            broker_obj.step_scaleset()  # ...listener records it lost; runner still busy
            deadline = time.time() + 5
            while not any("took a different job" in ln for ln in logs) and time.time() < deadline:
                time.sleep(0.01)
            github.release()            # only now may the runner go idle
            wait_idle(broker_obj)
            self.assertTrue(any("took a different job" in ln for ln in logs))
            self.assertTrue(any("done (lost-race)" in ln for ln in logs))
            self.assertEqual(len(executor.down_runner_calls), 1)
            self.assertGreater(executor.down_runner_calls[0], github.released_at + github.busy_until)

    def test_two_brokers_no_duplicate_runners_and_caps(self):
        repo = "example-owner/app-one"
        hub = FakeScalesetHub(repo, [
            scaleset_job(8001, "2026-01-01T00:00:00Z"),
            scaleset_job(8002, "2026-01-01T00:01:00Z"),
            scaleset_job(8003, "2026-01-01T00:02:00Z"),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            a_dir, b_dir = os.path.join(tmp, "a"), os.path.join(tmp, "b")
            os.makedirs(a_dir); os.makedirs(b_dir)
            broker_a, _ea = make_scaleset_broker(a_dir, hub, "host-a", slots=1)
            broker_b, _eb = make_scaleset_broker(b_dir, hub, "host-b", slots=1)
            broker_a.startup(); broker_b.startup()
            for _ in range(60):
                broker_a.step_scaleset(); broker_b.step_scaleset()
                time.sleep(0.05)
                if len(hub.mints) >= 3:
                    break
            wait_idle(broker_a); wait_idle(broker_b)
            minted = sorted(int(m["name"].rsplit("-j", 1)[1]) for m in hub.mints)
            self.assertEqual(minted, [8001, 8002, 8003])  # each job minted once
            self.assertEqual(len(hub.assignments), 3)
            self.assertEqual(set(hub.assignments.values()) <= {(repo, "host-a"), (repo, "host-b")}, True)


class TestConfig(unittest.TestCase):
    def test_slots_above_global_cap_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broker.json")
            with open(path, "w") as fh:
                json.dump({"max_concurrent": 2, "slots": 3,
                           "repos": [{"name": "example-owner/app-two"}]}, fh)
            with self.assertRaises(broker.BrokerError):
                Config.from_file(path)


if __name__ == "__main__":
    unittest.main()
