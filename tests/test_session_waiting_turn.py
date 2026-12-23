# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Une session qui attend son tour existe déjà.

Le broker lance les sessions une par une. Tant qu'il était seul à les inscrire, celle du
deuxième analyste n'existait nulle part pendant qu'il lançait la première : 404 à la première
sonde, 404 à la suppression, puis un conteneur lancé que plus personne ne pouvait voir. Le
plafond de sessions ne la comptait pas non plus.
"""
import threading
import time

import fakeredis
import pytest
from fastapi.testclient import TestClient

import broker.main as broker_mod
import web.app as app_mod
from bus.sessions import SessionCmdQueue, SessionRegistry
from web.app import app, get_cmd_queue, get_session_registry


@pytest.fixture
def stack(monkeypatch):
    """Le web et le broker autour du même Redis. Les lancements demandés à Docker sont notés."""
    monkeypatch.setenv("OCULAR_TOKEN", "t")
    monkeypatch.setattr(app_mod, "_spawn_session_bootstrap", lambda *a: None)
    redis_client = fakeredis.FakeStrictRedis()
    registry, queue = SessionRegistry(redis_client), SessionCmdQueue(redis_client)
    app.dependency_overrides[get_session_registry] = lambda: registry
    app.dependency_overrides[get_cmd_queue] = lambda: queue
    launched, stopped = [], []

    def launch(session_id, secret=""):
        launched.append((session_id, secret))
        return f"ocular-sess-{session_id}"

    monkeypatch.setattr(broker_mod, "launch_session", launch)
    monkeypatch.setattr(broker_mod, "stop_session", stopped.append)

    def run_broker():
        while (cmd := queue.dequeue_cmd(timeout=1)) is not None:
            broker_mod.process_session_cmd(cmd, registry)

    client = TestClient(app)
    client.headers["Authorization"] = "Bearer t"
    client.registry, client.queue = registry, queue
    client.launched, client.stopped, client.run_broker = launched, stopped, run_broker
    yield client
    app.dependency_overrides.clear()


def _open(client):
    r = client.post("/sessions", json={"url": "https://example.com"})
    assert r.status_code == 202, r.text
    return r.json()


def test_a_session_is_known_as_soon_as_it_is_accepted(stack):
    first, second = _open(stack), _open(stack)

    for opened in (first, second):
        r = stack.get(f"/sessions/{opened['session_id']}")
        assert (r.status_code, r.json().get("state")) == (200, "pending")
    assert {s["session_id"] for s in stack.get("/sessions").json()} == {
        first["session_id"], second["session_id"]}

    stack.run_broker()
    assert [sid for sid, _ in stack.launched] == [first["session_id"], second["session_id"]]
    for opened in (first, second):
        sess = stack.registry.get(opened["session_id"])
        assert sess["container"] == f"ocular-sess-{opened['session_id']}"
        assert sess["token"] == opened["token"]


def test_the_launch_is_requested_only_once_the_session_is_registered(stack, monkeypatch):
    """Dans l'autre ordre, un broker rapide ne la trouverait pas et ne la lancerait jamais."""
    registered = []
    monkeypatch.setattr(stack.queue, "enqueue_cmd", lambda action, session_id: registered.append(
        stack.registry.get(session_id) is not None))
    _open(stack)

    assert registered == [True]


def test_a_session_given_up_before_its_turn_is_never_launched(stack):
    kept, given_up = _open(stack), _open(stack)

    assert stack.delete(f"/sessions/{given_up['session_id']}").status_code == 200
    stack.run_broker()

    assert [sid for sid, _ in stack.launched] == [kept["session_id"]]
    assert stack.registry.get(given_up["session_id"]) is None


def test_a_session_deleted_during_its_launch_is_stopped(stack, monkeypatch):
    opened = _open(stack)

    def launch(session_id, secret=""):
        assert stack.delete(f"/sessions/{session_id}").status_code == 200
        return f"ocular-sess-{session_id}"

    monkeypatch.setattr(broker_mod, "launch_session", launch)
    stack.run_broker()

    assert stack.stopped == [opened["session_id"]]
    assert stack.registry.get(opened["session_id"]) is None


def test_a_session_that_timed_out_before_its_turn_is_never_launched(stack):
    opened = _open(stack)
    stack.registry.fail(opened["session_id"], "start_timeout")
    stack.queue.enqueue_cmd("stop", opened["session_id"])

    stack.run_broker()

    assert stack.launched == []
    assert stack.registry.get(opened["session_id"]) is None
    assert stack.get(f"/sessions/{opened['session_id']}").json()["code"] == "start_timeout"


def test_the_container_receives_the_secret_kept_in_the_registry(stack):
    opened = _open(stack)
    secret = stack.registry.get_secret(opened["session_id"])
    stack.run_broker()

    assert secret and secret != opened["token"]
    assert stack.launched == [(opened["session_id"], secret)]


def test_the_launch_command_carries_no_secret(stack):
    opened = _open(stack)

    assert stack.queue.dequeue_cmd(timeout=1) == {
        "action": "launch", "session_id": opened["session_id"]}


def test_waiting_sessions_count_towards_the_limit(stack, monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_SESSIONS", "2")
    _open(stack), _open(stack)

    assert stack.post("/sessions", json={"url": "https://example.com"}).status_code == 429
    stack.run_broker()
    assert len(stack.launched) == 2


def test_simultaneous_requests_do_not_exceed_the_limit(stack, monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_SESSIONS", "2")
    count = stack.registry.list_active

    def slow_count():
        active = count()
        time.sleep(0.05)      # laisse aux autres demandes le temps de compter aussi
        return active

    monkeypatch.setattr(stack.registry, "list_active", slow_count)
    codes = []
    threads = [threading.Thread(target=lambda: codes.append(
        stack.post("/sessions", json={"url": "https://example.com"}).status_code))
        for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sorted(codes) == [202, 202, 429, 429, 429]
