# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Conteneurs de job : commandes composées, exécution, ménage."""
import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

import sandbox.containers as containers
from sandbox.containers import job_args

_KINDS = ["analysis", "capture", "scripted", "batch"]
_URL = "https://a.test/"


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch):
    for name in ("OCULAR_EGRESS_VOLUME", "OCULAR_EGRESS_GUARD", "OCULAR_RUNNER_RUNTIME", "OCULAR_YARA_VOLUME",
                 "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def isolated(monkeypatch):
    monkeypatch.setenv("OCULAR_EGRESS_VOLUME", "ocular-egress")


def test_the_light_browser_runs_only_behind_the_outside_filter(isolated, monkeypatch):
    """Chromium n'a pas ici son propre bac à sable : sans filtre extérieur, une page qui le
    compromet serait sur le réseau de l'hôte."""
    args = job_args("light", "j", _URL)
    assert _after(args, "--network") == ["none"] and _after(args, "--user")[0].startswith("10001:")
    assert _after(args, "--cap-drop") == ["ALL"] and "--read-only" in args and "--rm" in args and "-i" in args
    assert "seccomp=schemas/seccomp-recon.json" in _after(args, "--security-opt")
    assert _after(args, "--memory") == _after(args, "--memory-swap") == ["2g"]
    image = args.index("ocular-runner-analysis:latest")
    assert _after(args, "--entrypoint") == ["python"] and args[image + 1:] == ["-m", "runner_recon.light"]
    assert _URL not in args
    for name, value in (("OCULAR_EGRESS_GUARD", "0"), ("OCULAR_EGRESS_VOLUME", "")):
        with monkeypatch.context() as m:
            m.setenv(name, value)
            with pytest.raises(ValueError, match="filtre"):
                job_args("light", "j", _URL)


def _after(args, flag):
    return [args[i + 1] for i, a in enumerate(args) if a == flag]


@pytest.mark.parametrize("kind", _KINDS)
def test_every_job_is_fully_hardened(kind):
    args = job_args(kind, "j1", _URL)
    assert args[:2] == ["docker", "run"] and "--rm" in args and "--read-only" in args
    assert _after(args, "--name") == ["ocular-job-j1"]
    assert _after(args, "--cap-drop") == ["ALL"]
    assert _after(args, "--user") == ["10001:10001"]
    security = _after(args, "--security-opt")
    assert "no-new-privileges:true" in security
    assert [s for s in security if s.startswith("seccomp=schemas/seccomp-")]
    assert _after(args, "--memory") == _after(args, "--memory-swap") != []      # pas doublé par le swap
    assert _after(args, "--pids-limit") and _after(args, "--cpus")
    joined = " ".join(args)
    for forbidden in ("docker.sock", "--privileged", "unconfined", "--network host", "--publish", " -p ", " -v "):
        assert forbidden not in joined


def test_what_a_job_reads_goes_through_stdin_only_when_there_is_something():
    assert "-i" not in job_args("capture", "j", _URL)
    for kind in ("analysis", "scripted", "batch"):
        assert "-i" in job_args(kind, "j", _URL)
    assert _URL not in job_args("batch", "j", _URL) + job_args("analysis", "j", _URL)


@pytest.mark.parametrize("kind", ["capture", "scripted", "batch"])
def test_with_the_outside_filter_a_capture_has_no_network(isolated, kind):
    args = job_args(kind, "j", _URL)
    assert _after(args, "--network") == ["none"]
    assert _after(args, "--mount") == [
        "type=volume,src=ocular-egress,dst=/run/ocular-egress,readonly,volume-nocopy"]
    assert "OCULAR_EGRESS_SOCKET=/run/ocular-egress/proxy.sock" in _after(args, "-e")


def test_the_analysis_never_gets_the_filter(isolated):
    args = job_args("analysis", "j")
    assert _after(args, "--network") == ["none"] and "--mount" not in args


def test_turning_the_filter_off_is_still_possible(isolated, monkeypatch):
    """Labo : l'exploitant demande l'accès direct. Le mode strict, transmis, fait refuser
    le navigateur."""
    monkeypatch.setenv("OCULAR_EGRESS_GUARD", "0")
    monkeypatch.setenv("OCULAR_REQUIRE_EGRESS_GUARD", "1")
    args = job_args("capture", "j", _URL)
    assert "--network" not in args and "--mount" not in args
    assert {"OCULAR_EGRESS_GUARD=0", "OCULAR_REQUIRE_EGRESS_GUARD=1"} <= set(_after(args, "-e"))


def test_each_container_has_its_own_group_for_the_shared_filter(isolated):
    """C'est par lui que le filtre distingue qui l'appelle (`engine.egress_guard`)."""
    users = [_after(job_args("capture", j, _URL), "--user")[0] for j in ("a", "b", "a")]
    assert users[0] == users[2] != users[1]
    assert all(u.startswith("10001:") and 20000 <= int(u.split(":")[1]) < 60000 for u in users)


def test_settings_read_inside_the_runner_are_forwarded(monkeypatch):
    monkeypatch.setenv("OCULAR_CAPTURE_OBSERVE_S", "3")
    monkeypatch.delenv("OCULAR_CAPTURE_OBSERVE_MAX_S", raising=False)
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.test:8080")
    monkeypatch.setenv("HTTPS_PROXY", "")
    env = _after(job_args("capture", "j", _URL), "-e")
    assert "OCULAR_CAPTURE_OBSERVE_S=3" in env and "HTTP_PROXY=http://proxy.test:8080" in env
    assert not [e for e in env if e.startswith(("OCULAR_CAPTURE_OBSERVE_MAX_S", "HTTPS_PROXY"))]


def test_another_runtime_can_be_chosen(monkeypatch):
    assert "--runtime" not in job_args("capture", "j", _URL)
    monkeypatch.setenv("OCULAR_RUNNER_RUNTIME", "runsc")
    assert all(_after(job_args(k, "j", _URL), "--runtime") == ["runsc"] for k in _KINDS)


@pytest.mark.parametrize("name", ["OCULAR_EGRESS_VOLUME", "OCULAR_RUNNER_RUNTIME"])
def test_a_malformed_docker_name_is_an_error_not_a_lost_protection(monkeypatch, name):
    monkeypatch.setenv(name, "x,dst=/,readonly=false")
    with pytest.raises(ValueError, match=name):
        job_args("capture", "j", _URL)


def test_a_scripted_job_outlives_the_budget_of_its_runner():
    """Le runner rend un résultat partiel à 120 s ; tué avant, il ne rendrait rien."""
    assert containers.TIMEOUTS["scripted"] > 120 > containers.TIMEOUTS["capture"]


# --- exécution ----------------------------------------------------------------------------

@pytest.fixture
def fds():
    pair = os.open(os.devnull, os.O_RDWR)
    yield (pair, pair, pair)
    os.close(pair)


@pytest.fixture
def removed(monkeypatch):
    calls = []
    monkeypatch.setattr(containers, "_remove", calls.append)
    return calls


def _runs(monkeypatch, *command):
    monkeypatch.setattr(containers, "job_args", lambda *_: list(command))


def test_the_exit_code_comes_back(monkeypatch, fds, removed):
    _runs(monkeypatch, "sh", "-c", "exit 7")
    assert containers.run_job("capture", "j", _URL, *fds) == 7
    assert removed == []


def test_past_its_deadline_the_container_is_removed(monkeypatch, fds, removed):
    """`docker run` tué ne tue pas le conteneur."""
    _runs(monkeypatch, "sleep", "30")
    monkeypatch.setitem(containers.TIMEOUTS, "capture", 0.2)
    assert containers.run_job("capture", "j", _URL, *fds) is None
    assert removed == [["ocular-job-j"]]


def test_when_the_broker_dies_its_container_goes_too(monkeypatch, fds, removed):
    _runs(monkeypatch, "sleep", "30")
    broker, ours = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    broker.close()
    started = time.monotonic()
    with ours:
        assert containers.run_job("capture", "j", _URL, *fds, requester=ours) is None
    assert time.monotonic() - started < 5 and removed == [["ocular-job-j"]]


def test_a_killed_docker_client_does_not_leave_its_container(monkeypatch, fds, removed):
    _runs(monkeypatch, "sh", "-c", "kill -9 $$")
    assert containers.run_job("capture", "j", _URL, *fds) == -9
    assert removed == [["ocular-job-j"]]


def test_a_broker_cannot_start_jobs_without_end(monkeypatch, fds, removed):
    monkeypatch.setattr(containers, "_JOB_SLOTS", threading.BoundedSemaphore(1))
    monkeypatch.setattr(containers, "_SLOT_WAIT", 0.1)
    _runs(monkeypatch, "sleep", "1")
    first = threading.Thread(target=containers.run_job, args=("capture", "a", _URL, *fds))
    first.start()
    time.sleep(0.2)
    with pytest.raises(containers.Full):
        containers.run_job("capture", "b", _URL, *fds)
    first.join()
    assert containers.run_job("capture", "c", _URL, *fds) == 0          # place rendue


def test_stale_job_containers_are_removed(monkeypatch):
    calls = []

    def run(args, **kwargs):
        assert kwargs["timeout"] > 0
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "id1\nid2\n", "")
    monkeypatch.setattr(containers.subprocess, "run", run)
    assert containers.sweep_jobs() == 2
    assert calls[0][-1] == "name=^/?ocular-job-" and calls[1] == ["docker", "rm", "-f", "id1", "id2"]


# --- seccomp ------------------------------------------------------------------------------

@pytest.mark.parametrize("profile", ["recon", "analysis"])
def test_seccomp_closes_namespaces_and_exotic_sockets(profile):
    """`clone` sans filtre donnait un espace de noms utilisateur, donc toutes les
    capacités dedans, alors même qu'`unshare` était bloqué. Et `AF_ALG` ou `AF_VSOCK`
    ouvrent du code noyau, ou l'hyperviseur, qu'aucun navigateur n'utilise."""
    spec = json.loads(Path(f"schemas/seccomp-{profile}.json").read_text())
    assert spec["defaultAction"] == "SCMP_ACT_ERRNO"
    # Un appel 32 bits passerait par `socketcall`, qui ne se filtre pas.
    assert spec["archMap"] == [{"architecture": "SCMP_ARCH_X86_64", "subArchitectures": []}]
    rules = {}
    for rule in spec["syscalls"]:
        for name in rule["names"]:
            rules.setdefault(name, []).append(rule)
    assert "socketcall" not in rules and "unshare" not in rules and "setns" not in rules
    assert [(r["action"], r["errnoRet"]) for r in rules["clone3"]] == [("SCMP_ACT_ERRNO", 38)]
    (clone,) = rules["clone"]
    assert clone["args"] == [{"index": 0, "value": 0x7E020000, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}]
    assert sorted(r["args"][0]["value"] for r in rules["socket"]) == [1, 2, 10, 16]
    assert [r["args"][0]["value"] for r in rules["socketpair"]] == [1]
    assert all(r["args"][0]["op"] == "SCMP_CMP_EQ" for r in rules["socket"])


def test_the_analysis_is_observed_as_long_as_a_capture(monkeypatch):
    monkeypatch.setenv("OCULAR_CAPTURE_OBSERVE_S", "3")
    monkeypatch.setenv("OCULAR_CAPTURE_OBSERVE_MAX_S", "6")
    assert {"OCULAR_CAPTURE_OBSERVE_S=3", "OCULAR_CAPTURE_OBSERVE_MAX_S=6"} <= set(_after(job_args("analysis", "j"), "-e"))
