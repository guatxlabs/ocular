# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Une capture prise dans une coupure DNS attend, est rejouée, ou dit pourquoi elle n'a rien
vu : jamais un « unknown » qu'on prendrait pour un avis sur le site."""
import contextlib
import json
import threading

import fakeredis
import pytest

import broker.filter_dns as filter_dns
import runner_recon.capture as cap
from broker import launcher, main
from bus.queue import Job, RedisJobQueue
from engine.dns_health import EXIT_DNS_UNREACHABLE, DnsUnreachable
from engine.egress_relay import DNS_LOST
from engine.ssrf import DnsResolutionError, resolve_allowed_ip

_JOB = Job(job_id="c", profile="capture", url="https://a.test/")


@pytest.fixture
def outage(monkeypatch):
    """`outage(durée)` : DNS du filtre absent pendant ce temps, sur une horloge factice."""
    now = [0.0]

    def install(until):
        monkeypatch.setenv("OCULAR_EGRESS_SOCKET", "/x")
        monkeypatch.setattr(filter_dns, "filter_resolves", lambda path: now[0] >= until)
        wait = filter_dns.FilterDns(clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s))
        monkeypatch.setattr(filter_dns, "FILTER_DNS", wait)
        return wait, now
    return install


def test_a_capture_waits_for_the_dns_to_come_back(outage):
    wait, now = outage(20)
    assert wait.ready(["https://a.test/"]) and 20 <= now[0] < 23


def test_a_long_outage_is_paid_once_not_by_every_capture(outage):
    wait, now = outage(10_000)
    assert not wait.ready(["https://a.test/"])
    spent = now[0]
    assert filter_dns.PATIENCE_S <= spent < filter_dns.PATIENCE_S + 5
    assert not wait.ready(["https://b.test/"]) and now[0] == spent


def test_an_address_or_a_missing_filter_waits_for_nothing(outage, monkeypatch):
    wait, now = outage(10_000)
    assert wait.ready(["http://192.0.2.7/"])
    monkeypatch.delenv("OCULAR_EGRESS_SOCKET")
    assert wait.ready(["https://a.test/"]) and now[0] == 0


@pytest.fixture
def container(monkeypatch):
    """Codes de sortie successifs du conteneur de capture."""
    monkeypatch.setenv("OCULAR_DOMAIN_INTEL", "0")

    def install(*codes):
        left = list(codes)

        def run(kind, job_id, url, stdin, out, jobs=1):
            code = left.pop(0)
            if code == 0:
                out.write(json.dumps({"job_id": job_id, "result": {"verdict": "benign"}, "blobs": {}}).encode())
            return code, b""
        monkeypatch.setattr(launcher, "_run_container", run)
        monkeypatch.setattr(launcher, "_read_output", lambda out, urls=None: [("c", "RESULTAT")])
        return left
    return install


def test_a_capture_caught_by_the_outage_is_played_again(outage, container):
    outage(10)
    left = container(EXIT_DNS_UNREACHABLE, 0)
    assert launcher.run_job(_JOB) == "RESULTAT" and not left


@pytest.mark.parametrize("until,launches", [(10, 2), (10_000, 1)])
def test_an_outage_that_lasts_is_named(outage, container, until, launches):
    outage(until)
    left = container(EXIT_DNS_UNREACHABLE, EXIT_DNS_UNREACHABLE)
    with pytest.raises(DnsUnreachable, match="DNS injoignable") as failure:
        launcher.run_job(_JOB)
    assert len(left) == 2 - launches
    assert json.loads(main.error_result("c", failure.value))["code"] == "no_dns"


# --- le conteneur de capture ------------------------------------------------------------

class _Page:
    async def goto(self, *a, **k):
        pass


@pytest.mark.parametrize("answers,named", [
    ([DNS_LOST], True),
    ([DNS_LOST, b"HTTP/1.1 200 Connection established\r\n"], False),    # le site a parlé : on garde
    ([b"HTTP/1.1 502 Bad Gateway\r\n"], False),                         # le site est en cause
    ([], False),
])
async def test_a_page_that_never_opened_says_when_the_dns_is_the_cause(answers, named):
    contacts = cap.ContactedHosts()
    for answer in answers:
        contacts.note_answer(answer)
    with pytest.raises(DnsUnreachable) if named else contextlib.nullcontext():
        await cap._open_page(_Page(), "https://a.test/", 1000, [], contacts)


@pytest.mark.parametrize("filter_lost,cause", [(False, "no_dns"), (True, "no_egress")])
def test_an_outage_during_the_page_leaves_the_result_incomplete(filter_lost, cause):
    contacts = cap.ContactedHosts()
    contacts.dns_lost, contacts.filter_lost = True, filter_lost
    capture = cap.NetworkCapture()
    assert cap._what_is_missing(capture, contacts, lost=False, unread=False) == cause
    assert "résultat incomplet" in capture.console[-1]["text"]


def test_the_container_reports_it_with_its_own_code():
    async def capture():
        raise DnsUnreachable("x")
    assert cap._emit("https://a.test/", capture) == EXIT_DNS_UNREACHABLE


# --- arrêt propre du broker ----------------------------------------------------------------

def test_the_broker_finishes_its_job_before_leaving(monkeypatch):
    queue = RedisJobQueue(fakeredis.FakeStrictRedis())
    stopping, done = threading.Event(), []
    for name in ("un", "deux"):
        queue.enqueue(Job(job_id=name, profile="analysis", html="x"))

    def slow(_queue, job):
        stopping.set()          # l'arrêt est demandé PENDANT ce job
        done.append(job.job_id)
    monkeypatch.setattr(main, "process_one", slow)
    main._job_loop(queue, main.Admission(available=lambda: 100_000), main.Preflight(), stopping)
    assert len(done) == 1 and queue.dequeue(timeout=1) is not None      # l'autre reste en file


# --- le nom n'a pas pu être résolu -----------------------------------------------------------

@pytest.mark.parametrize("code,raises", [("EAI_AGAIN", True), ("EAI_NONAME", False)])
def test_a_dns_outage_is_told_from_an_unknown_name(monkeypatch, code, raises):
    import socket

    def fails(*a, **k):
        raise socket.gaierror(getattr(socket, code), "x")
    monkeypatch.setattr(socket, "getaddrinfo", fails)
    if raises:
        with pytest.raises(DnsResolutionError):
            resolve_allowed_ip("a.test", 443)
    else:
        assert resolve_allowed_ip("a.test", 443) is None
