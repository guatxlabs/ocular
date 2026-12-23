# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Un job vu du broker : ce qu'il demande au service `sandbox`, ce qu'il fait de la
sortie. Les commandes Docker : `test_sandbox_containers.py`."""
import base64
import hashlib
import json
import os

import pytest

import broker.launcher as launcher
from bus.queue import Job
from engine.egress_relay import EXIT_FILTER_UNREACHABLE, FilterUnreachable
from engine.wrapper import EXIT_BROWSER_FAILED, BrowserFailed

_STEPS = [{"click": "#a"}, {"capture": "final"}]


@pytest.fixture
def container(monkeypatch, tmp_path):
    """Service `sandbox` simulé : `asked` garde la demande, `reply` règle la réponse."""
    class Container:
        asked, output, errors, returncode = None, json.dumps({"result": {"ok": True}, "blobs": {}}), b"", 0

        def run_job(self, kind, job_id, url, stdin, stdout, stderr):
            self.asked = (kind, job_id, url, os.read(stdin, 1 << 16))
            os.write(stdout, self.output.encode())
            os.write(stderr, self.errors)
            return self.returncode
    fake = Container()
    monkeypatch.setattr(launcher, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setattr(launcher.sandbox, "run_job", fake.run_job)
    monkeypatch.setenv("OCULAR_DOMAIN_INTEL", "0")
    return fake


@pytest.mark.parametrize("job,asked", [
    (Job(job_id="h", profile="analysis", html="<p>é</p>"), ("analysis", "h", "", "<p>é</p>".encode())),
    (Job(job_id="c", profile="capture", url="https://a.test/"), ("capture", "c", "https://a.test/", b"")),
    (Job(job_id="c", profile="capture", url="https://a.test/", steps=[]), ("capture", "c", "https://a.test/", b"")),
    (Job(job_id="s", profile="capture", url="https://a.test/", steps=_STEPS),
     ("scripted", "s", "https://a.test/", json.dumps({"url": "https://a.test/", "steps": _STEPS}).encode())),
], ids=["analyse", "capture", "script-vide", "script"])
def test_a_job_becomes_the_right_request(container, job, asked):
    """HTML et étapes passent par l'entrée standard, jamais par les arguments."""
    assert json.loads(launcher.run_job(job)) == {"ok": True}
    assert container.asked == asked


def test_an_unknown_profile_asks_for_nothing(container):
    with pytest.raises(ValueError):
        launcher.run_job(Job(job_id="x", profile="autre", url="https://a.test/"))
    assert container.asked is None


@pytest.mark.parametrize("change,message", [
    ({"returncode": 1, "errors": b"boum"}, "boum"),
    ({"returncode": None}, "timeout"),
    ({"output": "pas du json"}, "illisible"),
    ({"output": ""}, "illisible"),
    ({"output": '{"blobs": {}}'}, "illisible"),
])
def test_a_failed_container_fails_the_job(container, change, message):
    for name, value in change.items():
        setattr(container, name, value)
    with pytest.raises(RuntimeError, match=message):
        launcher.run_job(Job(job_id="c", profile="capture", url="https://a.test/"))


def test_a_container_without_its_filter_says_why(container):
    container.returncode, container.output = EXIT_FILTER_UNREACHABLE, ""
    with pytest.raises(FilterUnreachable, match="egress"):
        launcher.run_job(Job(job_id="c", profile="capture", url="https://a.test/"))


def test_a_container_whose_browser_failed_says_so(container):
    container.returncode, container.output = EXIT_BROWSER_FAILED, ""
    with pytest.raises(BrowserFailed, match="navigateur"):
        launcher.run_job(Job(job_id="c", profile="capture", url="https://a.test/"))


@pytest.mark.parametrize("given,told", [("browser_failed", "browser_failed"), (None, None), (["x"], None)])
def test_an_event_says_what_a_result_lacks(given, told):
    outcome = launcher.read_outcome(json.dumps({"verdict": "unknown", "incomplete": given}))
    assert outcome["incomplete"] == told


def test_what_a_job_reads_never_touches_the_disk(container, monkeypatch):
    """HTML suspect, mots de passe d'un script : en mémoire seulement."""
    seen = []

    def run_job(kind, job_id, url, stdin, stdout, stderr):
        seen.append(os.readlink(f"/proc/self/fd/{stdin}"))
        os.write(stdout, b'{"result": {}, "blobs": {}}')
        return 0
    monkeypatch.setattr(launcher.sandbox, "run_job", run_job)
    launcher.run_job(Job(job_id="h", profile="analysis", html="<p>"))
    assert seen[0].startswith("/memfd:")


def test_artifacts_land_where_the_broker_runs(container, monkeypatch, tmp_path):
    """Chemin relatif (hors compose) : le lecteur, lui, tourne à la racine du projet."""
    data = b"image"
    ref = "sha256:" + hashlib.sha256(data).hexdigest()
    monkeypatch.syspath_prepend(str(launcher._ROOT))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(launcher, "_ARTIFACTS_DIR", "ici")
    container.output = json.dumps({"result": {}, "blobs": {ref: base64.b64encode(data).decode()}})
    launcher.run_job(Job(job_id="c", profile="capture", url="https://a.test/"))
    assert (tmp_path / "ici" / ref.replace(":", "_")).read_bytes() == data


def test_the_reader_never_sees_the_secrets(container, monkeypatch):
    seen = {}
    run = launcher.subprocess.run

    def spy(args, **kwargs):
        seen.update(kwargs["env"])
        return run(args, **kwargs)
    monkeypatch.setenv("OCULAR_WEBHOOK_SECRET", "s3cret")
    monkeypatch.setenv("REDIS_URL", "redis://:mdp@redis:6379")
    monkeypatch.setattr(launcher.subprocess, "run", spy)
    launcher.run_job(Job(job_id="c", profile="capture", url="https://a.test/"))
    assert seen and not {"OCULAR_WEBHOOK_SECRET", "REDIS_URL"} & set(seen)


def test_a_reader_that_hangs_is_stopped(container, monkeypatch):
    def hang(args, timeout, **kwargs):
        raise launcher.subprocess.TimeoutExpired(args, timeout)
    monkeypatch.setattr(launcher.subprocess, "run", hang)
    with pytest.raises(RuntimeError, match="illisible"):
        launcher.run_job(Job(job_id="c", profile="capture", url="https://a.test/"))
