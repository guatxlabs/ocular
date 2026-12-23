# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""File équitable, places, réutilisation des captures, fin de job."""
import json
import os
import time

import fakeredis
import pytest
from pydantic import BaseModel

import broker.main as main
import engine.result as result_schema
from broker import gc
from broker.completion import finish
from bus.events import EventLog, is_before
from bus.intake import Intake, page_of
from bus.queue import REF_FIELDS, REFS_PREFIX, RESULT_PREFIX, Job, RedisJobQueue

KIT = "https://kit.test/login?id=1"


def _job(job_id, url=KIT, **kw):
    return Job(job_id=job_id, profile="capture", url=url, **kw)


def _result(job_id, verdict="benign", **kw):
    return json.dumps({"job_id": job_id, "verdict": verdict, "triage": {"score": 7, "band": "low"}, **kw})


@pytest.fixture
def queue():
    return RedisJobQueue(fakeredis.FakeStrictRedis())


def _drain(queue):
    return [queue.dequeue(timeout=1).job_id for _ in range(queue.depth())]


# --- ordre de service -------------------------------------------------------------

def test_one_analyst_does_not_wait_behind_a_mass_submission(queue):
    for i in range(50):
        queue.enqueue(_job(f"siem{i}", owner="siem"))
    queue.enqueue(_job("clic", owner="alice"))
    assert _drain(queue).index("clic") <= 1


def test_two_analysts_are_served_in_turn(queue):
    for i in range(3):
        queue.enqueue(_job(f"a{i}", owner="a"))
    for i in range(3):
        queue.enqueue(_job(f"b{i}", owner="b"))
    order = _drain(queue)
    assert [name[1] for name in order] == ["0", "0", "1", "1", "2", "2"]


def test_the_share_starts_from_now_not_from_the_past(queue):
    """Un analyste qui a beaucoup reçu ne paie pas sa dette quand un nouveau venu
    arrive, et le nouveau venu ne rafle pas tout pour rattraper son absence."""
    for i in range(20):
        queue.enqueue(_job(f"x{i}", owner="ancien"))
    _drain(queue)
    for i in range(3):
        queue.enqueue(_job(f"n{i}", owner="nouveau"))
        queue.enqueue(_job(f"o{i}", owner="ancien"))
    assert {name[1] for name in _drain(queue)[:2]} == {"0"}


def test_priority_goes_first_without_starving_the_rest(queue):
    for i in range(40):
        queue.enqueue(_job(f"h{i}", owner="a", priority="high"))
    queue.enqueue(_job("bas", owner="b", priority="low"))
    queue.enqueue(_job("normal", owner="b"))
    order = _drain(queue)
    assert order[0] == "h0" and order.index("normal") < order.index("bas") < 20


def test_same_owner_and_priority_stay_in_order(queue):
    for i in range(12):
        queue.enqueue(_job(f"j{i}"))
    assert _drain(queue) == [f"j{i}" for i in range(12)]


def test_a_job_sent_back_goes_first(queue):
    queue.enqueue(_job("attend", priority="high"))
    queue.requeue_alone(_job("rejoué", owner="a", priority="low"))
    first = queue.dequeue(timeout=1)
    assert (first.job_id, first.alone, first.owner, first.priority) == ("rejoué", True, "a", "low")


def test_someone_who_joins_a_job_gives_it_their_own_turn(queue):
    """Déposer une URL en dernier derrière ses propres jobs ne la retarde pour personne."""
    for i in range(30):
        queue.enqueue(_job(f"a{i}", owner="a", priority="low"))
    for name in ("cible", "cible-2"):
        queue.enqueue(_job(name, owner="a", priority="low"))
        queue.hasten(name, "a", "low")                                   # rien à gagner sur soi-même
    for name in ("cible", "cible-2"):
        queue.hasten(name, "b", "high")
    queue.enqueue(_job("autre", owner="c", priority="high"))
    order = _drain(queue)
    assert order[:3] == ["cible", "autre", "cible-2"] and len(order) == 33        # chaque tour est dépensé
    queue.hasten("cible", "b", "high")
    assert queue.depth() == 0                                            # déjà parti : pas ressuscité


# --- places -----------------------------------------------------------------------

def test_limits_per_analyst_and_overall(queue):
    intake = Intake(queue)
    ask = lambda name, owner: intake.reserve(_job(name, owner=owner), 60, max_total=3, max_owner=2)  # noqa: E731
    assert ask("1", "a") is None and ask("2", "a") is None
    assert "ce compte" in ask("3", "a")
    assert ask("4", "b") is None
    assert "file pleine" in ask("5", "b")
    assert intake.usage("a") == (3, 2) and intake.usage("b") == (3, 1)      # un refus ne garde rien
    intake.release(_job("1", owner="a"))
    assert ask("5", "b") is None


def test_zero_means_no_limit(queue):
    assert all(Intake(queue).reserve(_job(str(i)), 60, 0, 0) is None for i in range(20))


def test_places_of_a_lost_job_come_back(queue):
    now = [1000.0]
    intake = Intake(queue, clock=lambda: now[0])
    intake.reserve(_job("perdu", owner="a"), 60, 1, 1)
    now[0] += 61
    assert intake.usage("a") == (0, 0)


def test_a_heavy_document_takes_the_place_it_weighs(queue):
    heavy = Job(job_id="h", profile="analysis", html="x" * (5 * 1024 * 1024))
    assert heavy.slots == 21 and _job("léger").slots == 1
    intake = Intake(queue)
    assert intake.reserve(heavy, 60, 20, 0) and intake.usage("") == (0, 0)
    assert intake.reserve(heavy, 60, 21, 0) is None
    intake.release(heavy)
    assert intake.usage("") == (0, 0)
    escaped = Job(job_id="e", profile="analysis", html="\x01" * (256 * 1024))
    assert escaped.slots == 7 and len(escaped.model_dump_json()) > 6 * 256 * 1024


# --- réutilisation ------------------------------------------------------------------

def _done(queue, job, verdict="benign"):
    Intake(queue).remember(job, 3600)
    finish(queue, job, _result(job.job_id, verdict))


def _find(queue, url=KIT, max_age=600, same_page=False, clock=time.time):
    return Intake(queue, clock=clock).find(url, max_age, same_page, keep=3600)


def test_a_finished_capture_is_given_again(queue):
    _done(queue, _job("j1"))
    assert _find(queue) == ("j1", True, False)
    assert _find(queue, max_age=0) is None                               # demandé neuf
    assert _find(queue, url=KIT + "2") is None
    assert _find(queue, clock=lambda: time.time() + 601) is None         # trop vieux


def test_a_running_capture_is_joined(queue):
    job = _job("j1")
    Intake(queue).remember(job, 3600)
    assert _find(queue) is None                                          # ni en cours, ni finie : perdue
    queue.mark_accepted("j1", 60)
    assert _find(queue) == ("j1", False, False)


@pytest.mark.parametrize("result", [
    json.dumps({"job_id": "j1", "status": "error", "error": "x"}), _result("j1", "unknown"), "{}", "[]", "pas du json",
])
def test_a_capture_that_proves_nothing_is_not_given_again(queue, result):
    Intake(queue).remember(_job("j1"), 3600)
    finish(queue, _job("j1"), result)
    assert queue.get_result("j1") == result and _find(queue) is None


@pytest.mark.parametrize("verdict,given", [("benign", False), ("suspicious", False), ("malicious", True)])
def test_an_incomplete_capture_is_given_again_only_if_malicious(queue, verdict, given):
    """Redemandée, la page aura peut-être le temps d'en montrer plus."""
    Intake(queue).remember(_job("j1"), 3600)
    finish(queue, _job("j1"), json.dumps({**json.loads(_result("j1", verdict)), "incomplete": "browser_failed"}))
    assert (_find(queue) is not None) is given


def test_a_failure_does_not_erase_a_newer_capture(queue):
    Intake(queue).remember(_job("vieux"), 3600)
    _done(queue, _job("neuf"))
    finish(queue, _job("vieux"), json.dumps({"job_id": "vieux", "status": "error"}))
    assert _find(queue).job_id == "neuf"


def test_a_decoy_does_not_hide_the_malicious_capture_before_it(queue):
    """Un kit à visite unique ne montre plus qu'un leurre ensuite."""
    _done(queue, _job("vu"), "malicious")
    _done(queue, _job("leurre"), "benign")
    assert _find(queue).job_id == "vu"
    _done(queue, _job("autre-lien", url=KIT + "2"), "benign")
    assert _find(queue, KIT + "2").job_id == "autre-lien"
    assert _find(queue, KIT + "2", same_page=True).job_id == "vu"
    # Le lien sans paramètre EST l'adresse de la page : pas de confusion des deux.
    assert _find(queue, "https://kit.test/login") is None


def test_a_failure_during_the_search_is_not_given(queue, monkeypatch):
    job = _job("j1")
    Intake(queue).remember(job, 3600)
    queue.mark_accepted("j1", 60)
    accepted = queue.is_accepted

    def fails_meanwhile(job_id):
        answer = accepted(job_id)
        finish(queue, job, json.dumps({"job_id": "j1", "status": "error"}))
        return answer
    monkeypatch.setattr(queue, "is_accepted", fails_meanwhile)
    assert _find(queue) is None


def test_only_a_malicious_page_speaks_for_its_other_links(queue):
    """Sinon il suffirait de faire capturer d'abord un lien anodin."""
    other = "https://kit.test/login?id=victime#v@corp.test"
    _done(queue, _job("j1"), "benign")
    assert _find(queue, other, same_page=True) is None
    _done(queue, _job("j2"), "suspicious")
    assert _find(queue, other, same_page=True) is None
    _done(queue, _job("j3"), "malicious")
    assert _find(queue, other) is None                                   # jamais sans l'avoir demandé
    assert _find(queue, other, same_page=True) == ("j3", True, True)
    assert _find(queue, "https://kit.test/autre", same_page=True) is None
    assert _find(queue, "http://kit.test/login", same_page=True) is None


def test_a_scripted_capture_does_not_speak_for_the_page(queue):
    finish(queue, _job("j", steps=[{"wait": 1}]), _result("j", "malicious"))
    assert _find(queue, KIT + "2", same_page=True) is None


def test_page_of_drops_what_identifies_the_recipient():
    assert page_of("https://kit.test:8443/a/b?x=1#y") == "https://kit.test:8443/a/b"


def test_a_reused_result_is_kept_long_enough_to_be_read(queue):
    _done(queue, _job("j1"))
    for prefix in (RESULT_PREFIX, REFS_PREFIX):
        queue.client.expire(prefix + "j1", 5)
    assert _find(queue).done
    assert all(queue.client.ttl(prefix + "j1") > 3000 for prefix in (RESULT_PREFIX, REFS_PREFIX))


# --- fin de job ------------------------------------------------------------------------

def test_finish_frees_the_place_and_tells_everyone_waiting(queue):
    intake, job = Intake(queue), _job("j1", owner="alice")
    intake.reserve(job, 60, 0, 0)
    intake.watch("j1", "bob", 60)
    finish(queue, job, _result("j1", "malicious"))
    assert intake.usage("alice") == (0, 0)
    [event] = EventLog(queue.client).after("0", 10)
    assert event.data.pop("finished_at").endswith("+00:00")
    assert event.data == {"job_id": "j1", "profile": "capture", "target": KIT, "status": "done",
                          "verdict": "malicious", "incomplete": None, "score": 7, "band": "low", "final_url": None, "yara": [],
                          "scripted": False, "requested_by": ["alice", "bob"]}


def test_an_event_never_lends_a_verdict_to_a_url_that_was_not_opened(queue):
    """Du HTML anodin déposé avec l'URL d'un kit, ou un script qui part ailleurs."""
    finish(queue, Job(job_id="a", profile="analysis", html="<p>", url=KIT), _result("a"))
    finish(queue, _job("b", steps=[{"goto": "https://sain.test/"}]),
           _result("b", dom={"final_url": "https://sain.test/"}))
    pasted, scripted = (event.data for event in EventLog(queue.client).after("0", 10))
    assert pasted["target"] is None
    assert scripted["scripted"] is True and scripted["final_url"] == "https://sain.test/"


def test_the_result_survives_a_failure_around_it(queue, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("redis")
    for name in ("forget", "release", "remember_hostile"):
        monkeypatch.setattr(Intake, name, boom)
    finish(queue, _job("j1"), _result("j1", "malicious"))
    assert queue.get_result("j1")


def test_a_stopped_broker_leaves_no_job_waiting_forever(queue):
    intake = Intake(queue)
    for name in ("coupé", "prévenu", "en-file"):
        job = _job(name, url=f"https://{name}.test/", owner="a")
        intake.reserve(job, 60, 0, 0)
        intake.remember(job, 3600)
        queue.mark_accepted(name, 60)
        queue.enqueue(job)
    queue.dequeue(timeout=1)
    queue.dequeue(timeout=1)
    queue.client.hset("ocular:inflight", "illisible", "{")
    queue.set_result("prévenu", _result("prévenu"))                      # arrêté juste avant l'événement
    main.conclude_interrupted(queue)
    assert {e.data["job_id"]: (e.data["status"], e.data.get("code")) for e in EventLog(queue.client).after("0", 9)} == {
        "coupé": ("error", "interrupted"), "prévenu": ("done", None)}
    assert _find(queue, "https://coupé.test/") is None and intake.usage("a") == (1, 1)
    assert queue.interrupted() == [] and queue.depth() == 1
    assert queue.client.hlen("ocular:inflight") == 0


def test_a_finished_or_requeued_job_is_not_interrupted(queue):
    for name in ("fini", "rejoué"):
        queue.enqueue(_job(name))
    done, again = queue.dequeue_shareable(2)
    assert len(queue.interrupted()) == 2
    finish(queue, done, _result("fini"))
    queue.requeue_alone(again)
    assert queue.interrupted() == [] and queue.dequeue(timeout=1).alone


def test_events_resume_where_the_reader_stopped(queue):
    log = EventLog(queue.client)
    assert log.last() == "0" and log.oldest() is None
    for i in range(3):
        log.append({"n": i})
    first, second, third = log.after("0", 10)
    assert [e.data["n"] for e in log.after(first.id, 1)] == [1]
    assert log.after(third.id, 10) == [] and log.last() == third.id and log.oldest() == first.id


def test_a_page_cannot_inflate_the_journal(queue):
    """Le journal est borné en NOMBRE d'événements : chacun doit l'être en taille."""
    finish(queue, _job("j"), _result("j", dom={"final_url": "https://a.test/" + "x" * 30_000}))
    [event] = EventLog(queue.client).after("0", 1)
    assert len(event.data["final_url"]) == 2048 and event.data["requested_by"] == [""]
    big = ["x" * 30_000]
    finish(queue, _job("k"), json.dumps({"verdict": big, "triage": {"score": big, "band": big}, "dom": {"final_url": big}}))
    finish(queue, _job("l"), json.dumps({"status": "error", "error": big, "code": big}))
    assert all(len(json.dumps(e.data)) < 500 for e in EventLog(queue.client).after(event.id, 9))


def test_cursor_order_is_numeric():
    assert is_before("9-1", "10-0") and is_before("5-2", "5-10") and is_before("5", "5-1")
    assert not is_before("5-1", "5-1")


# --- place occupée par les résultats --------------------------------------------------

def test_results_are_compressed_and_older_ones_still_read(queue):
    text = json.dumps({"network": [{"url": "https://exemple.test/é"}] * 1000}, ensure_ascii=False)
    queue.set_result("j", text)
    assert queue.get_result("j") == text and queue.client.strlen(RESULT_PREFIX + "j") < len(text) / 10
    queue.client.set(RESULT_PREFIX + "ancien", '{"a": 1}')
    assert queue.get_result("ancien") == '{"a": 1}'


def _artifact(tmp_path, char, size):
    path = tmp_path / ("sha256_" + char * 64)
    path.write_bytes(b"x" * size)
    os.utime(path, (time.time() - 10_000,) * 2)
    return "sha256:" + char * 64


def test_the_first_to_expire_leave_when_the_disk_budget_is_spent(queue, tmp_path, monkeypatch):
    monkeypatch.setattr(gc, "max_artifacts_mib", lambda: 2)
    shared, a, b, c = (_artifact(tmp_path, char, 900 * 1024) for char in "0abc")
    queue.set_result("sans-fin", json.dumps({"screenshots": [{"image_ref": shared}]}))
    for name, ref, ttl in (("tard", c, 900), ("tôt", a, 100), ("milieu", b, 500)):
        queue.set_result(name, json.dumps({"screenshots": [{"image_ref": shared}], "artifacts": {"dom_html_ref": ref}}), ttl=ttl)
    assert gc.collect(str(tmp_path), queue.client) == 2
    assert [name for name in ("tôt", "milieu", "tard", "sans-fin") if queue.get_result(name)] == ["tard", "sans-fin"]
    assert len(list(tmp_path.iterdir())) == 2                            # l'image partagée reste


def test_every_field_that_cites_an_artifact_is_known():
    """Un champ oublié ici, et le ramasse-miettes effacerait ses artefacts."""
    fields = {name for model in vars(result_schema).values() if isinstance(model, type) and issubclass(model, BaseModel)
              for name in model.model_fields if name.endswith("_ref")}
    assert fields == set(REF_FIELDS)


def test_a_page_cannot_cite_artifacts(queue):
    real, fake = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    queue.set_result("j", json.dumps({"screenshots": [{"image_ref": real}], "network": [
        {"url": f"https://a.test/{fake}"}, {"url": f'","image_ref":"{fake}"'}]}))
    assert queue.client.get(REFS_PREFIX + "j") == real.encode()


def test_the_citations_count_in_the_memory_budget(queue, tmp_path, monkeypatch):
    monkeypatch.setattr(gc, "max_results_mib", lambda: 1)
    for name, ttl in (("tôt", 100), ("tard", 200)):
        queue.set_result(name, "{}", ttl=ttl)
        queue.client.set(REFS_PREFIX + name, "x" * 700_000, ex=ttl)
    gc.collect(str(tmp_path), queue.client)
    assert [n for n in ("tôt", "tard") if queue.get_result(n)] == ["tard"]


def test_the_memory_budget_counts_too(queue, tmp_path, monkeypatch):
    monkeypatch.setattr(gc, "max_results_mib", lambda: 1)
    for i in range(3):
        queue.set_result(f"j{i}", json.dumps(os.urandom(400_000).hex()), ttl=100 + i)
    gc.collect(str(tmp_path), queue.client)
    assert [i for i in range(3) if queue.get_result(f"j{i}")] == [1, 2]


@pytest.mark.parametrize("result", ['{"dom": 1}', '{"triage": [1]}', '{"dom": "x", "verdict": "benign"}', "[]"])
def test_an_unreadable_result_is_not_handed_to_the_next_request(queue, monkeypatch, result):
    forgotten = []
    monkeypatch.setattr(Intake, "forget", lambda self, job: forgotten.append(job.job_id))
    finish(queue, Job(job_id="j1", profile="capture", url=KIT), result)
    assert forgotten == ["j1"]


def test_any_reading_error_counts_as_a_failure(queue, monkeypatch):
    import broker.completion as completion
    forgotten = []
    monkeypatch.setattr(Intake, "forget", lambda self, job: forgotten.append(job.job_id))
    for error in (KeyError, TypeError):
        def fail(_, error=error):
            raise error("x")
        monkeypatch.setattr(completion, "read_outcome", fail)
        finish(queue, Job(job_id="j1", profile="capture", url=KIT), "{}")
    assert forgotten == ["j1", "j1"]
