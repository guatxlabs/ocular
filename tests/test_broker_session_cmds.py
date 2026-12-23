# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
import fakeredis
import pytest

import broker.main as main_mod
import broker.sessions as sessions_mod
from broker.main import process_session_cmd
from broker.sessions import sweep_orphans
from bus.sessions import SessionRegistry


def _reserved(session_id="s1", **fields):
    """Un registre où le web a inscrit la session, comme `POST /sessions` le fait."""
    registry = SessionRegistry(fakeredis.FakeStrictRedis())
    registry.create(session_id, **{
        "container": "", "kind": "recon-vnc", "target": "https://example.com", "token": "tok",
        "secret": "sek", "owner": "alice", "now_iso": "2026-07-13T10:00:00+00:00", **fields})
    return registry


def test_launch_cmd_launches_the_reserved_session_and_notes_its_container(monkeypatch):
    launched = []

    def fake_launch(sid, secret=""):
        launched.append((sid, secret))
        return f"ocular-sess-{sid}"

    monkeypatch.setattr(main_mod, "launch_session", fake_launch)
    registry = _reserved()
    before = registry.get("s1")

    process_session_cmd({"action": "launch", "session_id": "s1"}, registry)

    assert launched == [("s1", "sek")]
    # tout le reste, propriétaire et horodatage compris, est laissé tel que le web l'a écrit
    assert registry.get("s1") == {**before, "container": "ocular-sess-s1"}


def test_launch_cmd_for_a_session_nobody_reserved_launches_nothing(monkeypatch):
    launched = []
    monkeypatch.setattr(main_mod, "launch_session", lambda sid, secret="": launched.append(sid))
    registry = SessionRegistry(fakeredis.FakeStrictRedis())

    process_session_cmd({"action": "launch", "session_id": "s1"}, registry)

    assert launched == []
    assert registry.get("s1") is None


def test_stop_cmd_stops_container_by_deterministic_name_and_deletes(monkeypatch):
    stopped = []
    monkeypatch.setattr(main_mod, "stop_session", lambda c: stopped.append(c))
    registry = _reserved(container="ocular-sess-s1")
    for key in ("ocular:result:sesscap-s1-aa", "ocular:result:sesscap-s2-bb"):
        registry.client.set(key, b"1")

    process_session_cmd({"action": "stop", "session_id": "s1"}, registry)

    assert stopped == ["s1"]
    # la session et ses captures éphémères ont disparu ; celles de s2 sont intactes
    assert registry.client.keys() == [b"ocular:result:sesscap-s2-bb"]


def test_unknown_action_is_noop(monkeypatch):
    launched = []
    stopped = []
    monkeypatch.setattr(main_mod, "launch_session", lambda sid: launched.append(sid))
    monkeypatch.setattr(main_mod, "stop_session", lambda c: stopped.append(c))
    registry = _reserved()

    process_session_cmd({"action": "wat", "session_id": "s1"}, registry)

    assert launched == [] and stopped == []
    assert registry.get("s1")["container"] == ""


def test_missing_session_id_is_noop(monkeypatch):
    launched = []
    monkeypatch.setattr(main_mod, "launch_session", lambda sid: launched.append(sid))

    process_session_cmd({"action": "launch"}, SessionRegistry(fakeredis.FakeStrictRedis()))

    assert launched == []


# --- Défaut A : le sweeper tuait une session EN COURS DE NAISSANCE -----------
# `process_session_cmd` faisait `launch_session()` PUIS `registry.create()`.
# Pendant `launch_session` (~0,6-3 s : network create + docker run + network
# connect) le conteneur existe pour `docker ps -a` mais n'est PAS au registre :
# le `_sweeper_loop` concurrent applique « pas au registre => résidu » et
# appelle `stop_session` -> il DÉTRUIT une session saine qui vient de démarrer
# (registre disant « vivante », conteneur et réseau supprimés). Pire variante :
# un sweep entre `network create` et `docker run` supprime le réseau et le
# `docker run --network …` échoue en « network not found ».
# Correctif : l'entrée est au registre AVANT le lancement (*pending*, container="",
# posée par le web) puis complétée -> le sweeper ne voit jamais de trou.


def test_sweeper_concurrent_with_launch_does_not_kill_the_new_session(monkeypatch):
    """Fenêtre de course reproduite : le sweep tourne PENDANT `launch_session`,
    alors que le conteneur est déjà visible de `docker ps -a`. Il ne doit NI
    supprimer le conteneur NI supprimer son réseau dédié."""
    registry = _reserved()
    stopped = []
    monkeypatch.setattr(sessions_mod.sandbox, "list_sessions",
                        lambda: {"containers": ["s1"], "networks": ["s1"]})
    monkeypatch.setattr(sessions_mod.sandbox, "stop_session", stopped.append)

    def fake_launch(sid, secret=""):
        # le _sweeper_loop tourne en parallèle du docker run
        sweep_orphans(registry)
        return f"ocular-sess-{sid}"

    monkeypatch.setattr(main_mod, "launch_session", fake_launch)

    process_session_cmd({"action": "launch", "session_id": "s1"}, registry)

    assert stopped == [], "le balayage a détruit une session en cours de naissance, ou son réseau"
    sess = registry.get("s1")
    assert sess is not None and sess["container"] == "ocular-sess-s1"
    assert sess["token"] == "tok" and sess["secret"] == "sek"


def test_a_session_being_launched_does_not_look_ready(monkeypatch):
    """`web._wait_session_ready` attend un `container` non vide : il ne doit apparaître
    qu'une fois le conteneur lancé."""
    registry = _reserved()
    seen = []

    def fake_launch(sid, secret=""):
        seen.append(registry.get(sid)["container"])
        return f"ocular-sess-{sid}"

    monkeypatch.setattr(main_mod, "launch_session", fake_launch)

    process_session_cmd({"action": "launch", "session_id": "s1"}, registry)

    assert seen == [""]
    assert registry.get("s1")["container"] == "ocular-sess-s1"


def test_launch_failure_does_not_leave_a_pending_ghost(monkeypatch):
    """Si `launch_session` lève, l'entrée réservée doit être retirée : sinon un
    fantôme sans conteneur resterait au registre (et protégerait indéfiniment
    un réseau orphelin du balayage)."""
    registry = _reserved()

    def boom(sid, secret=""):
        raise RuntimeError("docker down")

    monkeypatch.setattr(main_mod, "launch_session", boom)

    with pytest.raises(RuntimeError):
        process_session_cmd({"action": "launch", "session_id": "s1"}, registry)

    assert registry.get("s1") is None
    assert registry.failure("s1") == {"owner": "alice", "code": "launch_failed"}
