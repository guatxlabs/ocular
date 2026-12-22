# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""API vue d'un SIEM : lots, réutilisation, limites, événements, résumé."""
import json
import time
from concurrent.futures import ThreadPoolExecutor

import fakeredis
import pytest
from fastapi.testclient import TestClient

import web.app as web_app
import web.submissions as submissions
from broker.completion import finish
from bus.events import EventLog
from bus.queue import RedisJobQueue
from engine.ssrf import DnsResolutionError

ADMIN = {"X-Admin-Token": "admin"}


@pytest.fixture
def api(monkeypatch):
    queue = RedisJobQueue(fakeredis.FakeStrictRedis())
    web_app.app.dependency_overrides[web_app.get_queue] = lambda: queue
    monkeypatch.setenv("OCULAR_TOKEN", "jeton")
    monkeypatch.setenv("OCULAR_ADMIN_TOKEN", "admin")
    monkeypatch.setenv("OCULAR_TRUST_FORWARD_AUTH", "1")

    def validate(url):
        if "interne" in url:
            raise ValueError("interne")
        if "inconnu" in url:
            raise DnsResolutionError("nxdomain")
    monkeypatch.setattr(web_app, "validate_capture_url", validate)
    client = TestClient(web_app.app)

    def call(method, path, user="alice", headers=None, **kw):
        return client.request(method, path, headers={"X-Forwarded-User": user, **(headers or {})}, **kw)
    call.queue = queue
    return call


def _capture(api, url="https://kit.test/a?id=1", user="alice", **kw):
    return api("POST", "/jobs", user, json={"profile": "capture", "url": url, **kw})


def _batch(api, *urls, user="alice", **kw):
    response = api("POST", "/jobs/batch", user, json={"urls": list(urls), **kw})
    assert response.status_code == 200, response.text
    return response.json()["items"]


def _finish_next(api, verdict="benign"):
    job = api.queue.dequeue(timeout=1)
    finish(api.queue, job, json.dumps({"job_id": job.job_id, "verdict": verdict, "target": job.url}))
    return job


# --- unitaire --------------------------------------------------------------------------

def test_a_click_always_captures_unless_it_says_otherwise(api):
    first = _capture(api).json()
    assert first["status"] == "queued" and first["reused"] is None
    assert _capture(api).json()["job_id"] != first["job_id"]


def test_bob_joins_the_capture_alice_started_then_gets_her_result(api):
    job_id = _capture(api).json()["job_id"]
    assert _capture(api, user="bob", max_age=60).json() == {"job_id": job_id, "status": "pending", "reused": "same_url"}
    assert api.queue.depth() == 1
    _finish_next(api)
    assert _capture(api, user="eve", max_age=60).json()["status"] == "done"
    [event] = api("GET", "/jobs/events", "bob").json()["events"]
    assert event["job_id"] == job_id and "requested_by" not in event


def test_a_scripted_capture_is_never_replaced(api):
    _capture(api)
    scripted = _capture(api, max_age=60, steps=[{"sleep": 1}]).json()
    assert scripted["status"] == "queued" and scripted["reused"] is None
    api.queue.dequeue(timeout=1)
    assert api.queue.dequeue(timeout=1).steps
    _capture(api, "https://autre.test/", steps=[{"sleep": 1}])
    assert _capture(api, "https://autre.test/", max_age=60).json()["status"] == "queued"      # ni ne remplace


def test_a_job_that_fails_while_being_joined_is_captured_again(api, monkeypatch):
    first = _capture(api).json()["job_id"]
    job = api.queue.dequeue(timeout=1)
    watch = submissions.Intake.watch

    def fails_meanwhile(self, job_id, owner, ttl):
        finish(api.queue, job, json.dumps({"job_id": first, "status": "error"}))
        watch(self, job_id, owner, ttl)
    monkeypatch.setattr(submissions.Intake, "watch", fails_meanwhile)
    again = _capture(api, user="bob", max_age=60).json()
    assert again["status"] == "queued" and again["job_id"] != first


def test_joining_a_job_moves_it_up(api):
    for i in range(20):
        _capture(api, f"https://a.test/{i}", priority="low")
    _capture(api, "https://cible.test/", priority="low")
    assert _capture(api, "https://cible.test/", user="bob", max_age=60, priority="high").json()["status"] == "pending"
    assert api.queue.dequeue(timeout=1).url == "https://cible.test/"


def test_a_forbidden_url_is_refused_even_when_a_result_exists(api, monkeypatch):
    _capture(api, "https://rebond.test/")
    _finish_next(api)

    def now_internal(url):
        raise ValueError("interne")
    monkeypatch.setattr(web_app, "validate_capture_url", now_internal)
    assert _capture(api, "https://rebond.test/", max_age=60).status_code == 400


def test_the_job_carries_who_asked_and_how_urgently(api):
    _capture(api, priority="high")
    job = api.queue.dequeue(timeout=1)
    assert (job.owner, job.priority) == ("alice", "high")
    assert _capture(api, priority="urgent").status_code == 422
    assert _capture(api, max_age=-1).status_code == 422


def test_the_fragment_reaches_the_browser(api):
    """Des kits de phishing n'affichent rien sans l'adresse placée après le `#`."""
    _capture(api, "Kit.test/a#victime@corp.test")
    assert api.queue.dequeue(timeout=1).url == "https://kit.test/a#victime@corp.test"


def test_a_waiting_job_stays_pending_past_the_run_window(api):
    job_id = _capture(api).json()["job_id"]
    assert api.queue.client.ttl("ocular:accepted:" + job_id) > 80_000


# --- limites -----------------------------------------------------------------------------

def test_one_analyst_is_stopped_before_the_others(api, monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_PENDING_PER_ANALYST", "2")
    monkeypatch.setenv("OCULAR_MAX_PENDING_JOBS", "3")
    assert [_capture(api, f"https://a.test/{i}").status_code for i in range(3)] == [200, 200, 429]
    assert _capture(api, user="bob").status_code == 200
    refused = _capture(api, user="bob")
    assert refused.status_code == 429 and refused.headers["retry-after"] == "30" and "pleine" in refused.text
    state = api("GET", "/jobs/queue").json()
    assert state == {"waiting": 3, "pending": 3, "limit": 3, "mine": 2, "mine_limit": 2}
    assert api("POST", "/jobs", "bob", json={"html": "<p>"}).status_code == 429
    _finish_next(api)
    _finish_next(api)
    assert _capture(api).status_code == 200


# --- lot ------------------------------------------------------------------------------------

def test_a_batch_answers_for_every_url_in_order(api):
    items = _batch(api, "https://a.test/", "https://interne.test/", "a.test", "https://inconnu.test/",
                   "https://a.test:port/", "https://b.test/")
    assert [i["status"] for i in items] == ["queued", "rejected", "queued", "rejected", "rejected", "queued"]
    assert items[0]["job_id"] == items[2]["job_id"] != items[5]["job_id"]
    assert items[2]["url"] == "a.test" and items[1]["error"] == "url interdite"
    assert items[3]["error"] == "résolution DNS impossible"
    assert api.queue.depth() == 2 and api.queue.dequeue(timeout=1).priority == "low"


def test_a_batch_reuses_by_default_and_the_age_can_be_refused(api, monkeypatch):
    _batch(api, "https://a.test/")
    _finish_next(api)
    assert _batch(api, "https://a.test/")[0]["status"] == "done"
    assert _batch(api, "https://a.test/", max_age=0)[0]["status"] == "queued"
    _finish_next(api)
    monkeypatch.setenv("OCULAR_REUSE_SECONDS", "0")
    assert _batch(api, "https://a.test/")[0]["status"] == "queued"


def test_one_capture_for_a_whole_campaign_when_asked(api):
    _batch(api, "https://kit.test/a?id=1")
    _finish_next(api, "malicious")
    links = [f"https://kit.test/a?id={i}" for i in range(2, 12)]
    assert {i["reused"] for i in _batch(api, *links, same_page=True)} == {"same_page"}
    assert api.queue.depth() == 0
    assert {i["status"] for i in _batch(api, *links)} == {"queued"}


def test_a_full_queue_refuses_the_rest_of_the_batch_and_says_to_retry(api, monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_PENDING_JOBS", "2")
    items = _batch(api, *(f"https://a.test/{i}" for i in range(4)))
    assert [i["status"] for i in items] == ["queued", "queued", "rejected", "rejected"]
    assert items[3]["retry"] is True and api.queue.depth() == 2


def test_slow_names_do_not_hold_the_request(api, monkeypatch):
    monkeypatch.setattr(submissions, "_BATCH_DNS_S", 0.2)
    monkeypatch.setattr(web_app, "validate_capture_url", lambda url: time.sleep(1.0 if "lent" in url else 0))
    started = time.monotonic()
    items = _batch(api, "https://lent.test/", "https://vif.test/")
    assert time.monotonic() - started < 0.9
    assert items[0]["retry"] is True and [i["status"] for i in items] == ["rejected", "queued"]


def test_one_long_link_does_not_reject_the_others(api):
    items = _batch(api, "https://a.test/" + "x" * 2048, "https://b.test/")
    assert [(i["status"], i["error"]) for i in items] == [("rejected", "url trop longue"), ("queued", None)]


def test_a_repeated_link_is_checked_once(api, monkeypatch):
    checked = []
    monkeypatch.setattr(web_app, "validate_capture_url", checked.append)
    _batch(api, *["https://a.test/"] * 5)
    assert checked == ["https://a.test/"]


def test_an_analyst_with_dead_names_does_not_slow_the_others(api, monkeypatch):
    monkeypatch.setattr(submissions, "_BATCH_DNS_S", 1.0)
    monkeypatch.setattr(submissions, "_MAX_BATCHES_PER_OWNER", 2)
    monkeypatch.setattr(web_app, "validate_capture_url", lambda url: time.sleep(2.0 if "mort" in url else 0))
    dead = {"urls": [f"https://mort{i}.test/" for i in range(40)]}
    with ThreadPoolExecutor(2) as pool:
        slow = [pool.submit(api, "POST", "/jobs/batch", "eve", json=dead) for _ in range(2)]
        time.sleep(0.3)
        refused = api("POST", "/jobs/batch", "eve", json=dead)
        assert refused.status_code == 429 and refused.headers["retry-after"] == "30"
        assert _batch(api, "https://vif.test/", user="siem")[0]["status"] == "queued"
        assert {i["retry"] for f in slow for i in f.result().json()["items"]} == {True}
    assert not submissions._running_batches


@pytest.mark.parametrize("body", [
    {"urls": []}, {"urls": ["https://a.test/"] * 101}, {"urls": [3]}, {},
])
def test_a_batch_is_bounded(api, body):
    assert api("POST", "/jobs/batch", json=body).status_code == 422


@pytest.mark.parametrize("body", [
    b'{"profile": "capture", "url": "https://a.test/", "steps": [{"fill": {"sel": "#a", "value": "\\ud800"}}]}',
    b'{"html": "\\ud800"}'])
def test_what_cannot_be_queued_takes_no_place(api, body):
    refused = api("POST", "/jobs", content=body, headers={"Content-Type": "application/json"})
    assert refused.status_code == 422 and refused.json()["detail"] == "contenu impossible à encoder"
    assert api("GET", "/jobs/queue").json()["pending"] == 0


def test_a_failure_while_queueing_leaves_nothing_behind(api, monkeypatch):
    def down(_job):
        raise ConnectionError("redis")
    monkeypatch.setattr(api.queue, "enqueue", down)
    with pytest.raises(ConnectionError):
        _capture(api)
    monkeypatch.undo()
    assert not [key for key in api.queue.client.scan_iter() if b"accepted" in key or b"recent" in key]
    assert submissions.Intake(api.queue).usage("alice") == (0, 0)


def test_half_a_character_is_refused_not_a_server_error(api):
    send = {"headers": {"Content-Type": "application/json"}}
    refused = api("POST", "/jobs", content=b'{"profile": "capture", "url": "\\ud800"}', **send)
    assert refused.status_code == 422 and "input" not in refused.json()["detail"][0]
    batch = api("POST", "/jobs/batch", content=b'{"urls": ["https://a.test/\\ud800", "https://b.test/"]}', **send)
    assert [(i["url"], i["status"]) for i in batch.json()["items"]] == [
        ("https://a.test/?", "rejected"), ("https://b.test/", "queued")]


# --- événements ------------------------------------------------------------------------------

def test_everyone_sees_their_own_events_and_the_admin_sees_all(api):
    _capture(api, "https://a.test/")
    _capture(api, "https://b.test/", user="bob")
    _finish_next(api)
    _finish_next(api)
    mine = api("GET", "/jobs/events").json()
    assert [e["target"] for e in mine["events"]] == ["https://a.test/"] and mine["gap"] is False
    everything = api("GET", "/jobs/events", headers=ADMIN).json()
    assert [e["requested_by"] for e in everything["events"]] == [["alice"], ["bob"]]
    assert mine["next"] == everything["next"]                            # ceux des autres sont dépassés aussi
    assert api("GET", "/jobs/events?after=" + mine["next"]).json()["events"] == []


def test_one_unreadable_event_does_not_close_the_journal(api):
    _capture(api, "https://a.test/")
    job = api.queue.dequeue(timeout=1)
    finish(api.queue, job, '{"verdict": "benign", "triage": {"score": Infinity}, "dom": {"final_url": "https://a.test/\\ud800"}}')
    _capture(api, "https://b.test/")
    _finish_next(api)
    first, second = api("GET", "/jobs/events").json()["events"]
    assert (first["final_url"], first["score"]) == ("https://a.test/?", None) and second["target"] == "https://b.test/"
    # Le webhook envoie l'événement tel quel : `Infinity` n'est pas du JSON.
    assert EventLog(api.queue.client).after("0", 1)[0].data["score"] is None


def test_the_cursor_pages_through(api):
    for i in range(3):
        _capture(api, f"https://a.test/{i}")
        _finish_next(api)
    page = api("GET", "/jobs/events?limit=2").json()
    assert len(page["events"]) == 2
    rest = api("GET", "/jobs/events?after=" + page["next"]).json()
    assert [e["target"] for e in rest["events"]] == ["https://a.test/2"]


def test_a_reader_left_behind_is_told_so(api):
    _capture(api)
    _finish_next(api)
    assert api("GET", "/jobs/events?after=5-0").json()["gap"] is True


@pytest.mark.parametrize("query", ["after=*", "after=-", "after=1-", "after=%2B", "wait=31", "wait=nan", "limit=0", "limit=501"])
def test_odd_cursors_are_refused(api, query):
    assert api("GET", "/jobs/events?" + query).status_code == 422


def test_waiting_ends_empty_when_nothing_happens(api):
    started = time.monotonic()
    assert api("GET", "/jobs/events?wait=0.5").json()["events"] == []
    assert 0.4 < time.monotonic() - started < 4


# --- résumé -----------------------------------------------------------------------------------

def test_summary_of_a_job_in_every_state(api):
    job_id = _capture(api).json()["job_id"]
    assert api("GET", f"/jobs/{job_id}/summary").json() == {"status": "pending"}
    _finish_next(api, "malicious")
    out = api("GET", f"/jobs/{job_id}/summary").json()
    assert out["verdict"] == "malicious" and "network" not in out
    assert api("GET", "/jobs/job-absent/summary").json() == {"status": "unknown"}


@pytest.mark.parametrize("method,path", [
    ("POST", "/jobs/batch"), ("GET", "/jobs/events"), ("GET", "/jobs/queue"), ("GET", "/jobs/x/summary")])
def test_nothing_is_open_without_authentication(api, method, path):
    assert api(method, path, user="").status_code == 401
