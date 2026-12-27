# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parallélisme du broker : admission selon la mémoire, travailleurs, mode lot."""
import json
import os
import threading
import time

import fakeredis
import pytest

import broker.capacity as capacity
import broker.launcher as launcher
import broker.main as main
from broker.capacity import Admission, batch_size, parallel_jobs, workers
from broker.preflight import Preflight
from bus.queue import Job, RedisJobQueue
from engine.result import OcularResult


@pytest.fixture(autouse=True)
def _several_captures(monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_PARALLEL_JOBS", "16")


def _job(job_id, **kw):
    return Job(**{"job_id": job_id, "profile": "capture", "url": f"https://{job_id}.test/", **kw})


def _result(job_id, target=None, verdict="benign"):
    return OcularResult(job_id="", profile="capture", target=target or f"https://{job_id}.test/",
                        timestamp="t", verdict=verdict).model_dump(mode="json")


# --- combien de travailleurs ----------------------------------------------------

@pytest.mark.parametrize("cores,total_gib,expected", [
    (4, 8, 6), (2, 32, 4), (1, 2, 1), (1, 1, 1), (64, 512, 32), (4, None, 1),
])
def test_workers_are_derived_from_the_host(monkeypatch, cores, total_gib, expected):
    monkeypatch.setenv("OCULAR_MAX_PARALLEL_JOBS", "0")
    monkeypatch.setattr(capacity.os, "cpu_count", lambda: cores)
    monkeypatch.setattr(capacity, "_meminfo", lambda f: total_gib and total_gib * 1024)
    assert parallel_jobs() == expected


def test_configured_workers_win(monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_PARALLEL_JOBS", "3")
    assert parallel_jobs() == 3


@pytest.mark.parametrize("cores,total_gib,expected", [
    (4, 8, 16), (2, 32, 8), (2, 4, 5), (1, 2, 1), (64, 512, 32), (4, None, 1),
])
def test_light_captures_get_workers_of_their_own(monkeypatch, cores, total_gib, expected):
    """Ils attendent plus qu'ils ne calculent : 14 s par page, dont 3 à 5 de processeur."""
    monkeypatch.setenv("OCULAR_MAX_PARALLEL_JOBS", "0")
    monkeypatch.setattr(capacity.os, "cpu_count", lambda: cores)
    monkeypatch.setattr(capacity, "_meminfo", lambda f: total_gib and total_gib * 1024)
    assert workers() == expected
    monkeypatch.setenv("OCULAR_MAX_PARALLEL_JOBS", "3")
    assert workers() == 3


def test_extra_workers_never_mean_more_full_captures(monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_PARALLEL_JOBS", "2")
    adm = _Host(free=100_000).admission()
    assert [adm._admit(i, 1024) for i in range(3)] == [True, True, False]
    assert adm._admit("léger", 350, light=True)
    del adm._running[0]
    assert adm._admit(2, 1024)


@pytest.mark.parametrize("configured,cores,expected", [("8", 4, 8), ("8", 1, 4), ("50", 16, 8), ("0", 4, 1)])
def test_batch_size_is_bounded_by_cores(monkeypatch, configured, cores, expected):
    monkeypatch.setenv("OCULAR_PAGES_PER_BROWSER", configured)
    monkeypatch.setattr(capacity.os, "cpu_count", lambda: cores)
    assert batch_size() == expected


def test_isolation_is_the_default(monkeypatch):
    for name in ("OCULAR_PAGES_PER_BROWSER", "OCULAR_LIGHT_PAGES_PER_BROWSER"):
        monkeypatch.delenv(name, raising=False)
    assert batch_size() == batch_size(light=True) == 1


@pytest.mark.parametrize("every,light,expected", [
    ("1", "8", (1, 8)),             # trier par lots, confirmer chaque page seule
    ("4", "1", (4, 1)),
    ("4", None, (4, 4)), ("4", "", (4, 4)),     # non réglé : comme les captures complètes
])
def test_light_pages_can_share_a_browser_while_full_captures_stay_alone(monkeypatch, every, light, expected):
    monkeypatch.setenv("OCULAR_PAGES_PER_BROWSER", every)
    monkeypatch.delenv("OCULAR_LIGHT_PAGES_PER_BROWSER", raising=False)
    if light is not None:
        monkeypatch.setenv("OCULAR_LIGHT_PAGES_PER_BROWSER", light)
    monkeypatch.setattr(capacity.os, "cpu_count", lambda: 4)
    assert (batch_size(), batch_size(light=True)) == expected


def test_light_batches_do_not_outgrow_the_cores(monkeypatch):
    """Beaucoup de mémoire, peu de cœurs : la mémoire laisserait passer des dizaines de pages,
    toutes trop lentes pour finir avant l'échéance."""
    monkeypatch.setattr(capacity.os, "cpu_count", lambda: 2)
    adm = _Host(free=100_000).admission()
    assert [adm._admit(i, 1330, light=True, pages=8) for i in range(3)] == [True, True, False]
    assert adm._admit("complète", 1024)             # n'est pas une page légère
    assert adm._admit("reste", 770, light=True, pages=4)
    del adm._running[0]
    assert adm._admit(2, 1330, light=True, pages=8)
    monkeypatch.setattr(capacity.os, "cpu_count", lambda: 1)
    assert not adm._admit(3, 1330, light=True, pages=8)


# --- admission --------------------------------------------------------------------

class _Host:
    def __init__(self, free):
        self.free, self.now = free, 0.0

    def admission(self, sleep=None):
        return Admission(available=lambda: self.free, clock=lambda: self.now, sleep=sleep or (lambda s: None))


def test_simultaneous_launches_do_not_count_the_same_free_memory_twice(monkeypatch):
    monkeypatch.setenv("OCULAR_MIN_FREE_MEMORY_MIB", "1000")
    host = _Host(free=4000)
    adm = host.admission()
    # 4000 libres, plancher 1000 : deux navigateurs de 1024, pas trois.
    assert [adm._admit(i, 1024) for i in range(3)] == [True, True, False]
    # Une fois leur mémoire VRAIMENT prise, elle est dans `free` : plus de réserve.
    host.now += capacity._RAMP_UP_S + 1
    host.free = 3500
    assert adm._admit(3, 1024)


def test_a_loaded_host_slows_ocular_down_but_never_stops_it(monkeypatch):
    host = _Host(free=10)
    adm = host.admission()
    with adm.slot():                     # rien en cours : on passe quand même
        assert not adm._admit("autre", 1024)
    with adm.slot():                     # la place est bien rendue
        pass


def test_waiting_launch_starts_when_memory_comes_back():
    host = _Host(free=100)
    waits = []

    def sleep(seconds):
        waits.append(seconds)
        host.free = 50_000
    adm = host.admission(sleep)
    adm._admit("en cours", 1024)
    with adm.slot(pages=8):
        assert waits == [capacity._POLL_S]


def test_slot_is_released_when_the_job_fails():
    adm = _Host(free=10).admission()
    with pytest.raises(RuntimeError), adm.slot():
        raise RuntimeError("échec")
    assert adm._running == {}


def test_unreadable_meminfo_does_not_block(monkeypatch):
    adm = Admission(available=lambda: None)
    assert adm._admit(1, 1024) and adm._admit(2, 1024)


# --- file ---------------------------------------------------------------------------

def test_batch_takes_the_head_of_the_queue_and_stops_at_the_first_private_job():
    q = RedisJobQueue(fakeredis.FakeStrictRedis())
    for job in (_job("a"), _job("b"), _job("s", steps=[{"wait": 1}]), _job("c")):
        q.enqueue(job)
    assert [j.job_id for j in q.dequeue_shareable(8)] == ["a", "b"]
    assert [q.dequeue(timeout=1).job_id for _ in range(2)] == ["s", "c"]      # ordre intact


@pytest.mark.parametrize("job,shareable", [
    (_job("a"), True), (_job("a", steps=[{"wait": 1}]), False), (_job("a", alone=True), False),
    (Job(job_id="h", profile="analysis", html="x"), False),
])
def test_only_plain_captures_share_a_browser(job, shareable):
    assert job.shareable is shareable


# --- lot ------------------------------------------------------------------------------

def _fake_container(monkeypatch, tmp_path, lines, returncode=0, calls=None):
    """Le service `sandbox` : écrit droit dans les descripteurs qu'on lui passe."""
    def run_job(kind, job_id, url, stdin, stdout, stderr):
        if calls is not None:
            calls.append((kind, job_id, url, os.read(stdin, 1 << 20)))
        os.write(stdout, b"\n".join(line if isinstance(line, bytes) else json.dumps(line).encode()
                                    for line in lines))
        return returncode
    monkeypatch.setattr(launcher, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setattr(launcher.sandbox, "run_job", run_job)
    monkeypatch.setenv("OCULAR_DOMAIN_INTEL", "0")


def test_batch_keeps_only_what_it_asked_for(monkeypatch, tmp_path):
    """Le conteneur a ouvert des pages hostiles : il ne peut pas répondre pour un
    autre job, ni deux fois, ni pour une autre URL."""
    calls = []
    _fake_container(monkeypatch, tmp_path, [
        {"job_id": "a", "result": _result("a", verdict="malicious"), "blobs": {}},
        {"job_id": "a", "result": _result("a"), "blobs": {}},                       # réécriture
        {"job_id": "victime", "result": _result("victime"), "blobs": {}},           # job d'un autre
        {"job_id": "b", "result": _result("b", target="https://ailleurs.test/"), "blobs": {}},
        {"job_id": "c", "result": "pas un objet", "blobs": {}},
        ["pas", "un", "objet"],
        {"job_id": "d", "result": _result("d"), "blobs": {}},
        b'{"job_id": "e", "resu',                                                   # coupé par la mort du conteneur
    ], calls=calls)
    out = launcher.run_batch([_job(i) for i in "abcde"])
    assert {j: json.loads(r)["verdict"] for j, r in out.items()} == {"a": "malicious", "d": "benign"}
    kind, job_id, url, stdin = calls[0]
    assert (kind, job_id, url) == ("batch", "lot-a", "")                            # URL jamais dans `docker inspect`
    assert [j["url"] for j in json.loads(stdin)["jobs"]] == [f"https://{i}.test/" for i in "abcde"]


def test_batch_killed_at_the_timeout_keeps_what_came_out(monkeypatch, tmp_path):
    _fake_container(monkeypatch, tmp_path, [{"job_id": "a", "result": _result("a"), "blobs": {}}, b""],
                    returncode=None)
    assert list(launcher.run_batch([_job("a"), _job("b")])) == ["a"]


def test_jobs_without_a_result_are_replayed_alone(monkeypatch):
    q = RedisJobQueue(fakeredis.FakeStrictRedis())
    q.enqueue(_job("plus-tard"))
    monkeypatch.setattr(main, "run_batch", lambda jobs: {"a": '{"verdict": "benign"}'})
    main.process_batch(q, [_job("a"), _job("b")])
    assert q.get_result("a") and q.get_result("b") is None and q.is_accepted("b")
    retry = q.dequeue(timeout=1)
    assert retry.job_id == "b" and not retry.shareable             # en tête, et seul


def test_a_missing_sandbox_does_not_drain_the_queue(monkeypatch):
    """Simple redémarrage du service : le job n'a pas commencé, il attend."""
    q = RedisJobQueue(fakeredis.FakeStrictRedis())

    def absent(job):
        raise main.sandbox.SandboxUnavailable("service sandbox injoignable")
    monkeypatch.setattr(main, "run_job", absent)
    main.process_one(q, _job("a"))
    assert q.get_result("a") is None and q.is_accepted("a")
    assert q.dequeue(timeout=1).job_id == "a"


def test_a_lost_batch_loses_no_job(monkeypatch):
    q = RedisJobQueue(fakeredis.FakeStrictRedis())

    def boom(jobs):
        raise RuntimeError("docker absent")
    monkeypatch.setattr(main, "run_batch", boom)
    main.process_batch(q, [_job("a"), _job("b")])
    assert {q.dequeue(timeout=1).job_id for _ in range(2)} == {"a", "b"}


# --- boucle ------------------------------------------------------------------------------

def _start_loops(q, count):
    adm = Admission(available=lambda: 100_000)
    for _ in range(count):
        threading.Thread(target=main._job_loop, args=(q, adm, Preflight()), daemon=True).start()


def _wait(condition, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end and not condition():
        time.sleep(0.01)
    return condition()


def test_workers_really_run_side_by_side(monkeypatch):
    q = RedisJobQueue(fakeredis.FakeStrictRedis())
    together = threading.Barrier(3, timeout=5)

    def slow(job):
        together.wait()                  # ne passe que si trois jobs tournent ENSEMBLE
        return '{"ok": true}'
    monkeypatch.setattr(main, "run_job", slow)
    for i in range(3):
        q.enqueue(_job(f"j{i}"))
    _start_loops(q, 3)
    assert _wait(lambda: all(q.get_result(f"j{i}") for i in range(3)))
    assert all("error" not in q.get_result(f"j{i}") for i in range(3))


def test_batching_needs_the_operator_to_ask_for_it(monkeypatch):
    seen = []
    monkeypatch.setattr(main, "run_job", lambda job: seen.append([job.job_id]) or "{}")
    monkeypatch.setattr(main, "run_batch", lambda jobs: seen.append([j.job_id for j in jobs]) or
                        {j.job_id: "{}" for j in jobs})
    for pages, expected in (("1", [["a"], ["b"], ["c"]]), ("2", [["a", "b"], ["c"]])):
        monkeypatch.setenv("OCULAR_PAGES_PER_BROWSER", pages)
        seen.clear()
        q = RedisJobQueue(fakeredis.FakeStrictRedis())
        for i in "abc":
            q.enqueue(_job(i))
        _start_loops(q, 1)
        assert _wait(lambda: q.get_result("c")) and seen == expected


def test_broker_starts_its_workers_and_cleans_up_first(monkeypatch):
    r = fakeredis.FakeStrictRedis()
    monkeypatch.setenv("OCULAR_MAX_PARALLEL_JOBS", "3")
    monkeypatch.setattr(main.redis.Redis, "from_url", staticmethod(lambda _url: r))
    for name in ("_start_reaper", "_start_gc", "_start_sweeper", "_start_session_cmds", "sweep_orphans"):
        monkeypatch.setattr(main, name, lambda *_: None)
    monkeypatch.setattr(main, "Admission", lambda: Admission(available=lambda: 100_000))
    swept, together = [], threading.Barrier(3, timeout=5)
    monkeypatch.setattr(main.sandbox, "sweep_jobs", lambda: swept.append(r.zcard("ocular:queue")))
    monkeypatch.setattr(main, "run_job", lambda job: together.wait() is not None and '{"ok": true}')
    q = RedisJobQueue(r)
    for i in range(3):
        q.enqueue(_job(f"j{i}"))
    threading.Thread(target=main.run_forever, daemon=True).start()
    assert _wait(lambda: all(q.get_result(f"j{i}") for i in range(3)))
    assert all("error" not in q.get_result(f"j{i}") for i in range(3))
    assert swept == [3]                               # avant de prendre le premier job


def test_a_batch_reserves_memory_for_every_page(monkeypatch):
    monkeypatch.setenv("OCULAR_MIN_FREE_MEMORY_MIB", "0")
    adm = _Host(free=3000).admission()
    with adm.slot(pages=8):
        assert not adm._admit("autre", 1024)
    with adm.slot(pages=1):
        assert adm._admit("autre", 1024)


def test_a_container_that_floods_its_output_is_killed_and_not_believed(monkeypatch, tmp_path):
    """Compromis, il pourrait remplir le disque partagé. Tué pendant qu'il écrit,
    et rien de sa sortie n'est retenu, pas même un résultat valide en tête."""
    killed = threading.Event()

    def run_job(kind, job_id, url, stdin, stdout, stderr):
        os.write(stdout, json.dumps({"job_id": "a", "result": _result("a"), "blobs": {}}).encode() + b"\n")
        os.write(stderr, b"x" * 5000)
        assert killed.wait(5), "jamais tué"
        return 137
    monkeypatch.setattr(launcher, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setattr(launcher, "_MAX_JOB_OUTPUT", 1000)
    monkeypatch.setattr(launcher.sandbox, "run_job", run_job)
    monkeypatch.setattr(launcher.sandbox, "kill_job", lambda job_id: job_id == "lot-a" and killed.set())
    with pytest.raises(RuntimeError, match="hors plafond"):
        launcher.run_batch([_job("a"), _job("b")])


def test_a_last_second_flood_is_caught_too(monkeypatch, tmp_path):
    _fake_container(monkeypatch, tmp_path, [{"result": _result("a"), "blobs": {}, "bourre": "x" * 5000}])
    monkeypatch.setattr(launcher, "_MAX_JOB_OUTPUT", 1000)
    with pytest.raises(RuntimeError, match="hors plafond"):
        launcher.run_job(_job("a"))


def test_large_results_are_never_parsed_side_by_side(monkeypatch):
    """Désérialisé, un résultat pèse plusieurs fois sa taille. Les registres, eux,
    répondent en parallèle : attendus sous le verrou, ils bloqueraient le broker."""
    parsing, worst, together = [], [], threading.Barrier(3, timeout=5)
    parse = OcularResult.model_validate_json

    def watched(raw):
        parsing.append(1)
        worst.append(len(parsing))
        time.sleep(0.02)
        result = parse(raw)
        parsing.pop()
        return result
    monkeypatch.setattr(launcher.OcularResult, "model_validate_json", watched)
    out = []

    def one(i):
        raw = json.dumps(_result(f"j{i}") | {"dom": {"final_url": f"https://j{i}.test/"}})
        out.append(launcher.enrich_domains(raw, lookup_chain=lambda urls: together.wait() is None or []))
    threads = [threading.Thread(target=one, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(out) == 3 and max(worst) == 1 and len(worst) == 6


def test_one_job_of_a_batch_cannot_use_the_room_of_the_others(monkeypatch, tmp_path):
    big = {"job_id": "a", "result": _result("a"), "blobs": {}, "bourre": "x" * 1500}
    _fake_container(monkeypatch, tmp_path, [big])
    monkeypatch.setattr(launcher, "_MAX_JOB_OUTPUT", 1000)       # 3000 pour le lot : non dépassé
    assert launcher.run_batch([_job("a"), _job("b"), _job("c")]) == {}       # chacun sera rejoué seul


def test_a_result_far_over_its_budget_is_refused(monkeypatch, tmp_path):
    """Les résultats d'un lot restent en mémoire ensemble : leur taille est bornée."""
    monkeypatch.setenv("OCULAR_MAX_RESULT_JSON_BYTES", "65536")
    fat = _result("a") | {"target": "https://a.test/", "verdict": "x" * 200_000}
    _fake_container(monkeypatch, tmp_path, [
        {"job_id": "a", "result": fat, "blobs": {}}, {"job_id": "b", "result": _result("b"), "blobs": {}}])
    assert list(launcher.run_batch([_job("a"), _job("b")])) == ["b"]
    _fake_container(monkeypatch, tmp_path, [{"result": fat, "blobs": {}}])
    with pytest.raises(RuntimeError, match="hors plafond"):
        launcher.run_job(_job("a"))


def test_a_light_browser_needs_less_room(monkeypatch):
    monkeypatch.setenv("OCULAR_MIN_FREE_MEMORY_MIB", "0")
    adm = _Host(free=3000).admission()
    with adm.slot(pages=8, light=True):
        assert adm._admit("autre", 1024)


def test_a_light_page_alone_cannot_take_the_whole_host(monkeypatch):
    from sandbox.containers import job_args
    monkeypatch.setattr("sandbox.containers.isolated_egress", lambda: True)
    monkeypatch.setenv("OCULAR_EGRESS_VOLUME", "v")
    monkeypatch.setattr("sandbox.containers.os.cpu_count", lambda: 8)
    for pages, memory, cores in (("1", "2g", "2"), ("8", "3g", "4")):
        monkeypatch.setenv("OCULAR_LIGHT_PAGES_PER_BROWSER", pages)
        args = job_args("light", "j", "https://a.example/")
        assert args[args.index("--memory") + 1] == memory and args[args.index("--cpus") + 1] == cores
