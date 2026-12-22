# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Conteneurs et réseaux de session : commandes, ordre, tolérance aux échecs."""
import subprocess

import pytest

import sandbox.sessions as sessions

_INTERNAL = ["--internal", "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated"]


@pytest.fixture
def docker(monkeypatch):
    """Docker simulé : `calls` garde les commandes, `answers` règle les réponses par
    début de commande."""
    class Docker:
        def __init__(self):
            self.calls, self.answers = [], {}

        def run(self, args, *, timeout, **_):
            assert timeout > 0, "commande sans échéance"
            self.calls.append(args[1:])
            for start, answer in self.answers.items():
                if " ".join(args[1:]).startswith(start):
                    if isinstance(answer, Exception):
                        raise answer
                    return subprocess.CompletedProcess(args, *answer)
            return subprocess.CompletedProcess(args, 0, "", "")
    fake = Docker()
    monkeypatch.setattr(sessions.subprocess, "run", fake.run)
    monkeypatch.setenv("OCULAR_WEB_CONTAINER", "web-essai")
    monkeypatch.delenv("OCULAR_EGRESS_VOLUME", raising=False)
    monkeypatch.delenv("OCULAR_EGRESS_GUARD", raising=False)
    return fake


@pytest.fixture
def warnings(monkeypatch):
    seen = []
    monkeypatch.setattr(sessions.log, "warning", lambda message, *args: seen.append(message % args))
    return seen


def _after(args, flag):
    return [args[i + 1] for i, a in enumerate(args) if a == flag]


def _done(docker):
    """Commandes qui changent quelque chose."""
    return [c for c in docker.calls if c[0] != "ps" and c[:2] != ["network", "ls"]]


def test_a_session_is_detached_hardened_and_on_its_own_network(docker, monkeypatch):
    monkeypatch.setenv("OCULAR_SESSION_SCREEN", "1600x900")
    monkeypatch.setenv("OCULAR_MAX_INTERNAL_JSON_BYTES", "1234")
    args = sessions.session_args("s1", secret="mon-secret")
    assert args[:3] == ["docker", "run", "-d"] and args[-1] == "ocular-runner-recon-vnc:latest"
    assert "--rm" not in args and "--read-only" in args
    assert _after(args, "--name") == ["ocular-sess-s1"] and _after(args, "--network") == ["ocular-sess-net-s1"]
    assert _after(args, "--cap-drop") == ["ALL"] and _after(args, "--user") == ["10001:10001"]
    assert set(_after(args, "--security-opt")) == {"no-new-privileges:true", "seccomp=schemas/seccomp-recon.json"}
    assert _after(args, "--memory") == _after(args, "--memory-swap") == ["4g"]
    assert _after(args, "--pids-limit") == ["512"] and len(_after(args, "--tmpfs")) == 2
    assert {"OCULAR_SESSION_SECRET=mon-secret", "OCULAR_SESSION_SCREEN=1600x900",
            "OCULAR_MAX_INTERNAL_JSON_BYTES=1234"} <= set(_after(args, "-e"))
    joined = " ".join(args)
    for forbidden in ("docker.sock", "--privileged", "--publish", " -p ", " -v ", "--mount"):
        assert forbidden not in joined


def test_with_the_outside_filter_a_session_only_reaches_the_web(docker, monkeypatch):
    monkeypatch.setenv("OCULAR_EGRESS_VOLUME", "ocular-egress")
    assert len(_after(sessions.session_args("s1"), "--mount")) == 1
    sessions.launch("s1")
    assert _done(docker)[0] == ["network", "create", *_INTERNAL, "ocular-sess-net-s1"]


def test_launch_attaches_the_web_last(docker):
    """Publiée avant l'attache, la session serait interrogée par un web qui ne la voit
    pas."""
    assert sessions.launch("s1", secret="x") == "ocular-sess-s1"
    created, run, attached = _done(docker)
    assert created == ["network", "create", "ocular-sess-net-s1"]
    assert run[:2] == ["run", "-d"] and "OCULAR_SESSION_SECRET=x" in run
    assert attached == ["network", "connect", "ocular-sess-net-s1", "web-essai"]


@pytest.mark.parametrize("failing", ["network create", "run", "network connect"])
@pytest.mark.parametrize("answer", [(1, "", "boum"), subprocess.TimeoutExpired("docker", 1)], ids=["echec", "bloque"])
def test_launch_survives_any_failure_and_says_so(docker, warnings, failing, answer):
    docker.answers[failing] = answer
    assert sessions.launch("s1") == "ocular-sess-s1"
    assert warnings


def test_an_older_docker_falls_back_to_a_plain_internal_network(docker, warnings, monkeypatch):
    monkeypatch.setenv("OCULAR_EGRESS_VOLUME", "ocular-egress")
    docker.answers["network create --internal -o"] = (1, "", "invalid gateway mode: isolated")
    sessions.launch("s1")
    assert _done(docker)[1] == ["network", "create", "--internal", "ocular-sess-net-s1"]
    assert len(warnings) == 1 and "Docker 28" in warnings[0]


def test_a_passing_failure_never_weakens_the_isolation(docker, warnings, monkeypatch):
    monkeypatch.setenv("OCULAR_EGRESS_VOLUME", "ocular-egress")
    docker.answers["network create"] = (1, "", "context deadline exceeded")
    sessions.launch("s1")
    assert [c for c in _done(docker) if c[1] == "create"] == [["network", "create", *_INTERNAL, "ocular-sess-net-s1"]]


@pytest.mark.parametrize("version,isolated,expected", [("27.5.1", "ocular-egress", 1), ("28.0.0", "ocular-egress", 0),
                                                       ("29.1.2", "ocular-egress", 0), ("20.10", "", 0), ("", "ocular-egress", 0)])
def test_an_old_docker_is_announced_at_startup(docker, warnings, monkeypatch, version, isolated, expected):
    """Les plus anciens ignorent l'option sans erreur : rien d'autre ne le dirait."""
    monkeypatch.setenv("OCULAR_EGRESS_VOLUME", isolated)
    docker.answers["version"] = (0, version + "\n", "")
    sessions.warn_if_host_reachable()
    assert len(warnings) == expected


def test_a_broker_cannot_start_sessions_without_end(docker, monkeypatch):
    """Conteneur, réseau seul ou lancement en cours : tout compte."""
    monkeypatch.setenv("OCULAR_MAX_SESSIONS", "3")
    docker.answers["ps -a"] = (0, "ocular-sess-a\n", "")
    docker.answers["network ls"] = (0, "ocular-sess-net-a\nocular-sess-net-b\n", "")
    assert sessions.launch("c")
    monkeypatch.setattr(sessions, "_LAUNCHING", {"d"})
    with pytest.raises(sessions.Full):
        sessions.launch("c")
    assert sessions.launch("a") and sessions._LAUNCHING == {"d"}      # relancer l'une d'elles n'ajoute rien
    monkeypatch.setenv("OCULAR_MAX_SESSIONS", "0")
    assert sessions.launch("c")


def test_an_exhausted_address_pool_is_named_but_an_existing_network_is_not_an_error(docker, warnings):
    docker.answers["network create"] = (1, "", "network ocular-sess-net-s1 already exists")
    sessions.launch("s1")
    assert warnings == []
    docker.answers["network create"] = (1, "", "could not find an available predefined subnet")
    sessions.launch("s1")
    assert len(warnings) == 1 and "default-address-pools" in warnings[0]


@pytest.mark.parametrize("answer", [(0, "", ""), (1, "", "absent"), subprocess.TimeoutExpired("docker", 1)])
def test_stop_frees_the_container_then_its_network(docker, answer):
    """Dans cet ordre : Docker refuse de supprimer un réseau occupé."""
    docker.answers[""] = answer
    sessions.stop("s1")
    assert docker.calls == [
        ["rm", "-f", "ocular-sess-s1"],
        ["network", "disconnect", "-f", "ocular-sess-net-s1", "web-essai"],
        ["network", "rm", "ocular-sess-net-s1"]]


def test_the_list_never_names_what_belongs_to_others(docker):
    """Le filtre de Docker cherche une sous-chaîne."""
    docker.answers["ps -a"] = (0, "ocular-sess-a\nautre-ocular-sess-b\n", "")
    docker.answers["network ls"] = (0, "ocular-sess-net-c\nautre-ocular-sess-net-d\n", "")
    assert sessions.existing() == {"containers": ["a"], "networks": ["c"]}
    assert docker.calls[0][-2:] == ["--filter", "name=ocular-sess-"]
    assert docker.calls[1][-2:] == ["--filter", "name=ocular-sess-net-"]


@pytest.mark.parametrize("failing,left", [("ps -a", {"containers": [], "networks": ["c"]}),
                                          ("network ls", {"containers": ["a"], "networks": []})])
def test_one_list_failing_does_not_lose_the_other(docker, failing, left):
    docker.answers["ps -a"] = (0, "ocular-sess-a\n", "")
    docker.answers["network ls"] = (0, "ocular-sess-net-c\n", "")
    docker.answers[failing] = subprocess.TimeoutExpired("docker", 1)
    assert sessions.existing() == left
