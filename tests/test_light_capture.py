# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mode léger : un premier regard sous Chromium, moins cher et plus reconnaissable. Il peut
accuser, jamais blanchir."""
import json

import fakeredis
import pytest

import broker.main as main
from broker.completion import finish
from broker.light import judge
from bus.events import EventLog
from bus.intake import Intake
from bus.queue import Job, RedisJobQueue
from engine.result import (
    DomInfo, Download, FirstLook, NetworkEntry, OcularResult, StaticFinding, StealthInfo, Triage, Truncation, YaraReport,
)
from runner_recon.light import has_text
from sandbox.client import SandboxUnavailable

URL = "https://shop.example/offre?id=1"


@pytest.fixture
def queue():
    return RedisJobQueue(fakeredis.FakeStrictRedis())


def _job(job_id="j1", **kw):
    return Job(**{"job_id": job_id, "profile": "capture", "url": URL, "light": True, **kw})


def _seen(verdict="benign", **kw):
    """Résultat tel que le rend le conteneur léger."""
    fields = {"job_id": "j1", "profile": "capture", "target": URL, "timestamp": "2026-01-01T00:00:00+00:00",
              "verdict": verdict, "stealth": StealthInfo(engine="chromium"),
              "network": [_document(URL)], "dom": DomInfo(title="Offre", final_url=URL), **kw}
    return OcularResult(**fields).model_dump_json()


def _document(url, status=200):
    return NetworkEntry(url=url, method="GET", status=status, resource_type="document")


def _finding(rule, severity="low"):
    return StaticFinding(rule=rule, severity=severity, match="x", line=1, context="x")


# --- ce qu'un premier regard a le droit de conclure --------------------------------

def test_nothing_found_is_never_benign():
    final, look = judge(_seen())
    result = json.loads(final)
    assert (result["verdict"], result["incomplete"]) == ("unknown", "unconfirmed")
    assert result["triage"]["agrees_with_rules"] is None      # recalculé pour « unknown »
    assert look.verdict == "benign" and look.doubts == []


def test_a_malicious_page_is_settled_at_once():
    final, _ = judge(_seen("malicious", network=[_document(URL, 404)]))
    result = json.loads(final)
    assert (result["verdict"], result["incomplete"]) == ("malicious", None)


_SUSPECT = {"static_findings": [_finding("Password input field")]}


def test_a_suspicious_page_read_whole_is_settled_at_once():
    """La capture complète ne pourrait plus l'innocenter : elle ne ferait que coûter."""
    final, look = judge(_seen("suspicious", **_SUSPECT))
    result = json.loads(final)
    assert (result["verdict"], result["incomplete"]) == ("suspicious", None)
    assert result["first_look"]["doubts"] == look.doubts == ["suspicious", "password_field"]


@pytest.mark.parametrize("seen", [
    {"network": [_document(URL, 403)]},                                 # il a pu écarter ce navigateur
    {"network": [_document(URL, None)]}, {"network": []},               # arrivée sans réponse
    {"dom": DomInfo(final_url="https://www.wikipedia.org/"), "network": [_document("https://www.wikipedia.org/")]},
    {"incomplete": "page_unreadable"},
    {"yara": YaraReport(rules=1, exhausted=True)},                      # une iframe muette, un fichier retenu
    {"truncation": Truncation(html_chars_dropped=1)},
    {"downloads": [Download(url=URL, filename="a.zip")]},
    {"first_look": FirstLook(verdict="suspicious", doubts=["no_text"])},
], ids=["refus", "sans-statut", "sans-document", "autre-site", "figee", "non-lu", "coupee", "fichier", "sans-texte"])
def test_a_suspicious_page_that_may_hide_worse_is_captured_again(seen):
    final, look = judge(_seen("suspicious", **{**_SUSPECT, **seen}))
    assert final is None and look.verdict == "suspicious"


def test_a_suspicious_first_look_only_answers_light_requests(queue):
    _ask(queue, _job())
    finish(queue, _job(), judge(_seen("suspicious"))[0])
    assert _find(queue, light=True) == "j1" and _find(queue, light=False) is None


_TRIAGE = Triage(score=50, band="medium", second_opinion="suspicious", agrees_with_rules=False, weights_version="x")


@pytest.mark.parametrize("doubt,seen", [
    ("suspicious", _seen("suspicious", network=[])),
    ("unreadable", _seen("unknown")),
    ("unreadable", _seen(incomplete="page_unreadable")),
    ("http_error", _seen(network=[_document(URL, 403)])),
    ("http_error", _seen(network=[_document(URL, 202)])),       # défi d'un filtre anti-robot
    ("http_error", _seen(network=[_document(URL, 404), _document("https://ads.example/cadre")])),
    ("password_field", _seen(static_findings=[_finding("Password input field")])),
    ("password_field", _seen(static_findings=[_finding("Password field (name)")])),
    ("download", _seen(downloads=[Download(url=URL, filename="a.zip")])),
    ("other_site", _seen(dom=DomInfo(final_url="https://www.wikipedia.org/"),
                         network=[_document("https://www.wikipedia.org/")])),
    ("other_site", _seen(target="http://192.0.2.1/", dom=DomInfo(final_url="http://192.0.2.2/"))),
    ("high_score", _seen(triage=_TRIAGE)),
    ("no_text", _seen(first_look=FirstLook(verdict="benign", doubts=["no_text"]))),
    ("unread_body", _seen(network=[_document(URL), NetworkEntry(url="https://a.example/x", method="POST",
                                                                truncated_fields=["post_data"])])),
    ("no_result", None),
], ids=lambda v: v if isinstance(v, str) and len(v) < 20 else "")
def test_any_doubt_calls_for_a_full_capture(doubt, seen):
    final, look = judge(seen)
    assert final is None and look.doubts == [doubt]


@pytest.mark.parametrize("seen", [
    _seen(dom=DomInfo(final_url="https://www.shop.example/accueil"), network=[_document("https://www.shop.example/accueil")]),
    _seen(network=[_document(URL), _document("https://ads.example/cadre", 404)]),    # cadre d'un tiers
    _seen(network=[_document("https://shop.example/", 301), _document(URL)]),
    _seen(network=[_document(URL), NetworkEntry(url="https://a.example/x", method="POST", post_data="début",
                                                truncated_fields=["post_data"])]),       # lu, seulement trop long
])
def test_ordinary_pages_raise_no_doubt(seen):
    assert judge(seen)[1].doubts == []


def test_an_unreadable_light_result_is_no_result():
    assert judge("{}")[1].doubts == ["no_result"]


def test_what_was_seen_is_told_by_rule():
    look = judge(_seen("suspicious", static_findings=[
        _finding("Account verification text", "medium"), _finding("Account verification text", "medium"),
        _finding("Event listener")]))[1]
    assert look.rules == ["Account verification text"]


@pytest.mark.parametrize("html,text", [
    ("", False), ("<html><head><title>Un titre assez long pour compter</title></head><body></body></html>", False),
    ("<div id=root></div><script>" + "var a = 1;" * 50 + "</script>", False),
    ("<style>" + "p{color:red}" * 9 + "</style><!-- " + "commentaire " * 9 + "--><p>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;</p>", False),
    ("<SCRIPT>" + "x" * 99, False), ("<p", False),
    ("<p>Bienvenue sur le site de la boutique</p>", True),
    ("<script>a</script><b>Bien</b><i>venue sur</i> notre boutique", True),
])
def test_a_page_without_words_is_recognised(html, text):
    assert has_text(html) is text


def test_a_hostile_document_does_not_slow_the_text_search():
    import time
    started = time.process_time()
    for html in ("<" * 2_000_000, "<script>" * 250_000, "<!--" * 500_000, "<p>" * 700_000):
        assert not has_text(html)
    assert time.process_time() - started < 3


# --- ce que devient le job -----------------------------------------------------------

def _light_batch(monkeypatch, results):
    monkeypatch.setattr(main, "run_batch", lambda jobs, light=False: results if light else pytest.fail("mode complet"))


def test_a_doubtful_page_is_captured_again_in_full(queue, monkeypatch):
    _light_batch(monkeypatch, {"clair": _seen(), "douteux": _seen(network=[_document(URL, 403)])})
    main.process_light(queue, [_job("clair"), _job("douteux"), _job("perdu")])
    assert json.loads(queue.get_result("clair"))["incomplete"] == "unconfirmed"
    again = [queue.dequeue(timeout=1) for _ in range(queue.depth())]
    assert [(j.job_id, j.light, j.alone, j.first_look.doubts) for j in again] == [
        ("douteux", False, False, ["http_error"]), ("perdu", False, False, ["no_result"])]
    assert queue.get_result("douteux") is None      # rien de conclu entre-temps


def test_a_failing_light_browser_does_not_lose_the_jobs(queue, monkeypatch):
    def boom(jobs, light=False):
        raise RuntimeError("image absente")
    monkeypatch.setattr(main, "run_batch", boom)
    main.process_light(queue, [_job("a"), _job("b")])
    assert [queue.dequeue(timeout=1).light for _ in range(2)] == [False, False]


def test_a_missing_sandbox_does_not_make_the_queue_heavier(queue, monkeypatch):
    def away(jobs, light=False):
        raise SandboxUnavailable("redémarrage")
    monkeypatch.setattr(main, "run_batch", away)
    main.process_light(queue, [_job("a")])
    again = queue.dequeue(timeout=1)
    assert again.light and again.first_look is None


@pytest.mark.parametrize("first,then,final", [
    ("suspicious", "benign", "suspicious"),      # le site ne s'est montré qu'une fois
    ("suspicious", "unknown", "suspicious"),
    ("suspicious", "malicious", "malicious"),
    ("benign", "benign", "benign"),              # Camoufox a tranché
    ("unknown", "benign", "benign"),
])
def test_the_full_capture_never_says_less_than_the_first_look(queue, first, then, final):
    look = FirstLook(verdict=first, doubts=["suspicious"], rules=["Account verification text"])
    finish(queue, _job(light=False, first_look=look), _seen(then))
    result = json.loads(queue.get_result("j1"))
    assert result["verdict"] == final and result["first_look"] == look.model_dump()
    event = EventLog(queue.client).after("0", 10)[0].data
    assert event["verdict"] == final


def test_a_failed_full_capture_stays_a_failure(queue):
    look = FirstLook(verdict="suspicious", doubts=["suspicious"])
    finish(queue, _job(light=False, first_look=look), main.error_result("j1", RuntimeError("x")))
    assert json.loads(queue.get_result("j1"))["status"] == "error"


# --- redonner une capture --------------------------------------------------------------

def _find(queue, light):
    known = Intake(queue).find(URL, 600, False, keep=60, light=light)
    return known and known.job_id


def _ask(queue, job):
    queue.mark_accepted(job.job_id, 600)
    Intake(queue).remember(job, 600)


def test_an_unconfirmed_capture_only_answers_light_requests(queue):
    _ask(queue, _job())
    assert _find(queue, light=True) == "j1" and _find(queue, light=False) is None      # en cours
    finish(queue, _job(), judge(_seen())[0])
    assert _find(queue, light=True) == "j1" and _find(queue, light=False) is None      # finie


def test_a_full_capture_answers_everyone(queue):
    _ask(queue, _job(light=False))
    finish(queue, _job(light=False), _seen())
    assert _find(queue, light=True) == _find(queue, light=False) == "j1"


def test_a_job_that_becomes_full_can_be_joined_by_full_requests(queue, monkeypatch):
    _ask(queue, _job())
    _light_batch(monkeypatch, {"j1": _seen(network=[_document(URL, 403)])})
    main.process_light(queue, [_job()])
    assert _find(queue, light=False) == "j1"


def test_a_failed_light_job_is_given_to_nobody(queue):
    _ask(queue, _job())
    finish(queue, _job(), main.error_result("j1", RuntimeError("x")))
    assert _find(queue, light=True) is None


def test_a_malicious_light_capture_answers_everyone(queue):
    finish(queue, _job(), judge(_seen("malicious"))[0])
    assert _find(queue, light=False) == "j1"


# --- file -------------------------------------------------------------------------------

def test_a_browser_takes_only_jobs_of_its_own_kind(queue):
    for i, light in enumerate([True, False, True, False, True]):
        queue.enqueue(_job(f"j{i}", light=light))
    first = queue.dequeue(timeout=1)
    assert first.light
    assert [j.job_id for j in queue.dequeue_shareable(8, light=True)] == ["j2", "j4"]
    assert [j.job_id for j in queue.dequeue_shareable(8, light=False)] == ["j1", "j3"]
    assert queue.depth() == 0 and len(queue.interrupted()) == 5


def test_the_loop_sends_each_job_to_its_browser(queue, monkeypatch):
    went = []

    class Stop(Exception):
        pass
    jobs = iter([_job("l"), _job("f", light=False)])
    monkeypatch.setattr(main, "process_light", lambda q, js: went.append(("light", len(js))))
    monkeypatch.setattr(main, "process_one", lambda q, j: went.append(("full", 1)))

    class Queue:
        client = queue.client

        def dequeue(self, timeout):
            try:
                return next(jobs)
            except StopIteration:
                raise SystemExit from None

    class Preflight:
        def dead_jobs(self, jobs):
            return set()
    slots = []

    class Admission:
        def slot(self, pages, light):
            import contextlib
            slots.append((pages, light))
            return contextlib.nullcontext()
    with pytest.raises(SystemExit):
        main._job_loop(Queue(), Admission(), Preflight())
    assert went == [("light", 1), ("full", 1)] and slots == [(1, True), (1, False)]


def test_light_jobs_share_a_browser_when_the_operator_allows_it(queue, monkeypatch):
    monkeypatch.setenv("OCULAR_PAGES_PER_BROWSER", "1")
    monkeypatch.setenv("OCULAR_LIGHT_PAGES_PER_BROWSER", "4")
    for name, light in (("a", True), ("b", False), ("c", True), ("d", False)):
        queue.enqueue(_job(name, light=light))
    went = []

    def record(q, jobs):
        went.append([j.job_id for j in jobs])
        if not q.depth():
            raise SystemExit
    monkeypatch.setattr(main, "process_light", record)
    monkeypatch.setattr(main, "process_one", lambda q, job: record(q, [job]))
    from broker.capacity import Admission
    from broker.preflight import Preflight
    with pytest.raises(SystemExit):
        main._job_loop(queue, Admission(available=lambda: 100_000), Preflight())
    assert went == [["a", "c"], ["b"], ["d"]]


# --- API ----------------------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    {"profile": "analysis", "html": "<p>x", "mode": "light"},
    {"profile": "capture", "url": "https://example.com/", "steps": [{"wait": "p"}], "mode": "light"},
])
def test_light_mode_is_for_plain_url_captures(api, body):
    client, queue = api
    assert client.post("/jobs", json=body).status_code == 422
    assert queue.depth() == 0


@pytest.fixture
def api(monkeypatch, queue):
    from fastapi.testclient import TestClient

    import web.app as web_app
    monkeypatch.setattr(web_app, "validate_capture_url", lambda url: None)
    web_app.app.dependency_overrides[web_app.get_queue] = lambda: queue
    monkeypatch.setenv("OCULAR_TOKEN", "jeton-de-test")
    client = TestClient(web_app.app, headers={"Authorization": "Bearer jeton-de-test"})
    yield client, queue
    web_app.app.dependency_overrides.clear()


def test_the_mode_reaches_the_queue(api):
    client, queue = api
    client.post("/jobs", json={"profile": "capture", "url": "https://a.example/", "mode": "light"})
    client.post("/jobs/batch", json={"urls": ["https://b.example/"], "mode": "light"})
    client.post("/jobs/batch", json={"urls": ["https://c.example/"]})
    client.post("/jobs", json={"profile": "capture", "url": "https://d.example/"})
    jobs = {j.url: j.light for j in (queue.dequeue(timeout=1) for _ in range(queue.depth()))}
    assert jobs == {"https://a.example/": True, "https://b.example/": True,
                    "https://c.example/": False, "https://d.example/": False}
