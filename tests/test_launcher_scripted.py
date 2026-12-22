# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
import json

from broker.launcher import build_docker_args, scripted_stdin
from bus.queue import Job


def test_scripted_capture_job_uses_dash_i_and_stdin_payload():
    job = Job(job_id="j", profile="capture", url="https://example.com",
              steps=[{"click": "#a"}, {"capture": "final"}])
    args = build_docker_args(job)
    assert "-i" in args

    joined = " ".join(args)
    # les steps/sélecteurs ne fuitent JAMAIS dans les args docker (donc
    # absents de `docker inspect`) : ils passent uniquement par stdin.
    assert "#a" not in joined
    assert "click" not in joined

    payload = scripted_stdin(job)
    assert json.loads(payload) == {
        "url": "https://example.com",
        "steps": [{"click": "#a"}, {"capture": "final"}],
    }

    # durcissement 3a préservé (réutilisé, pas dupliqué)
    assert "--rm" in args
    assert "--cap-drop" in args and "ALL" in args
    assert "--security-opt" in args
    assert "no-new-privileges:true" in args


def test_capture_job_without_steps_has_no_dash_i_and_unchanged_args():
    job = Job(job_id="j", profile="capture", url="https://example.com")
    args = build_docker_args(job)
    assert "-i" not in args
    # chemin 3a strictement inchangé : url reste passée en argument (fallback)
    assert "--url" in args and "https://example.com" in args


def test_capture_job_with_empty_steps_list_is_treated_as_no_steps():
    job = Job(job_id="j", profile="capture", url="https://example.com", steps=[])
    args = build_docker_args(job)
    assert "-i" not in args


def test_analysis_job_unchanged_still_has_dash_i_and_no_scripted_payload():
    args = build_docker_args(Job(job_id="j", profile="analysis", html="<h1>x</h1>"))
    assert "-i" in args
    assert "--network" in args and "none" in args


def test_run_job_capture_scripted_passes_stdin_and_no_url_arg_leak(monkeypatch, tmp_path):
    import broker.launcher as launcher_mod

    calls = {}

    class _FakeCompletedProcess:
        def __init__(self, returncode=0, stdout=b"", stderr=b""):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    def fake_run(args, input=None, stdout=None, stderr=None, timeout=None):
        calls["args"] = args
        calls["input"] = input
        calls["timeout"] = timeout
        wrapper = json.dumps({"result": {"ok": True}, "blobs": {}})
        stdout.write(wrapper.encode())
        return _FakeCompletedProcess()

    monkeypatch.setattr(launcher_mod, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setattr(launcher_mod.subprocess, "run", fake_run)

    job = Job(job_id="j4", profile="capture", url="https://example.com",
              steps=[{"click": "#a"}, {"capture": "final"}])
    launcher_mod.run_job(job)

    assert calls["input"] is not None
    payload = json.loads(calls["input"])
    assert payload == {"url": "https://example.com",
                        "steps": [{"click": "#a"}, {"capture": "final"}]}
    # Budget wall-clock du runner (3c) = 120s -> le timeout conteneur pour un
    # job scripté doit être STRICTEMENT supérieur à 120s (marge de démarrage
    # Camoufox), pas 90s (hérité de 3a, insuffisant pour laisser le runner
    # émettre son résultat partiel avant `docker kill`).
    assert calls["timeout"] == launcher_mod._SCRIPTED_TIMEOUT
    assert calls["timeout"] >= 120
    assert calls["timeout"] != 90
    assert "-i" in calls["args"]


def test_run_job_capture_without_steps_still_no_stdin(monkeypatch, tmp_path):
    import broker.launcher as launcher_mod

    calls = {}

    class _FakeCompletedProcess:
        def __init__(self, returncode=0, stdout=b"", stderr=b""):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    def fake_run(args, input=None, stdout=None, stderr=None, timeout=None):
        calls["input"] = input
        wrapper = json.dumps({"result": {"ok": True}, "blobs": {}})
        stdout.write(wrapper.encode())
        return _FakeCompletedProcess()

    monkeypatch.setattr(launcher_mod, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setattr(launcher_mod.subprocess, "run", fake_run)

    launcher_mod.run_job(Job(job_id="j5", profile="capture", url="https://example.com"))
    assert calls["input"] is None


def test_run_job_capture_without_steps_keeps_90s_timeout(monkeypatch, tmp_path):
    # Le chemin capture 3a (sans steps) garde STRICTEMENT le timeout hérité :
    # cette régression ne doit pas se propager au-delà du chemin scripté.
    import broker.launcher as launcher_mod

    calls = {}

    class _FakeCompletedProcess:
        def __init__(self, returncode=0, stdout=b"", stderr=b""):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    def fake_run(args, input=None, stdout=None, stderr=None, timeout=None):
        calls["timeout"] = timeout
        wrapper = json.dumps({"result": {"ok": True}, "blobs": {}})
        stdout.write(wrapper.encode())
        return _FakeCompletedProcess()

    monkeypatch.setattr(launcher_mod, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setattr(launcher_mod.subprocess, "run", fake_run)

    launcher_mod.run_job(Job(job_id="j5b", profile="capture", url="https://example.com"))
    assert calls["timeout"] == 90
    assert calls["timeout"] == launcher_mod._CAPTURE_TIMEOUT


def test_run_job_capture_with_empty_steps_list_keeps_90s_timeout(monkeypatch, tmp_path):
    import broker.launcher as launcher_mod

    calls = {}

    class _FakeCompletedProcess:
        def __init__(self, returncode=0, stdout=b"", stderr=b""):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    def fake_run(args, input=None, stdout=None, stderr=None, timeout=None):
        calls["timeout"] = timeout
        wrapper = json.dumps({"result": {"ok": True}, "blobs": {}})
        stdout.write(wrapper.encode())
        return _FakeCompletedProcess()

    monkeypatch.setattr(launcher_mod, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setattr(launcher_mod.subprocess, "run", fake_run)

    launcher_mod.run_job(
        Job(job_id="j5c", profile="capture", url="https://example.com", steps=[])
    )
    assert calls["timeout"] == 90


def test_run_job_analysis_stdin_unchanged(monkeypatch, tmp_path):
    import broker.launcher as launcher_mod

    calls = {}

    class _FakeCompletedProcess:
        def __init__(self, returncode=0, stdout=b"", stderr=b""):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    def fake_run(args, input=None, stdout=None, stderr=None, timeout=None):
        calls["input"] = input
        calls["timeout"] = timeout
        wrapper = json.dumps({"result": {"ok": True}, "blobs": {}})
        stdout.write(wrapper.encode())
        return _FakeCompletedProcess()

    monkeypatch.setattr(launcher_mod, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setattr(launcher_mod.subprocess, "run", fake_run)

    launcher_mod.run_job(Job(job_id="j6", profile="analysis", html="<html></html>"))
    assert calls["input"] == b"<html></html>"
    assert calls["timeout"] == launcher_mod._ANALYSIS_TIMEOUT == 60
