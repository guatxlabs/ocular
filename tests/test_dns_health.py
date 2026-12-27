# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Docker fige les serveurs DNS d'un conteneur à son démarrage. L'hôte en change (VPN,
autre réseau) : chaque service doit s'en apercevoir et repartir, sans tourner en rond."""
import asyncio
import contextlib
import os
import socket
import struct
import tempfile
import threading

import pytest

import engine.dns_health as dns
import engine.egress_guard as egress_guard
from engine.dns_health import DNS_LOST, DnsHealth, filter_resolves, needs_dns, probe, servers, watch_own_dns
from engine.egress_guard import EgressGuard
from engine.egress_relay import ContactedHosts, EgressRelay
from engine.egress_service import watch_dns
from engine.ssrf import DnsResolutionError


# --- la sonde -----------------------------------------------------------------

@contextlib.contextmanager
def _server(rcode, wrong_id=False):
    """Serveur DNS local qui répond `rcode` ; `None` : muet."""
    asked = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(3)

        def serve():
            with contextlib.suppress(OSError):
                query, peer = sock.recvfrom(512)
                asked.append(query)
                if rcode is not None:
                    ident = struct.unpack("!H", query[:2])[0] ^ (1 if wrong_id else 0)
                    sock.sendto(struct.pack("!6H", ident, 0x8180 | rcode, 1, 0, 0, 0) + query[12:], peer)
        thread = threading.Thread(target=serve)
        thread.start()
        yield sock.getsockname(), asked
        thread.join()


@pytest.mark.parametrize("rcode,alive", [
    (0, True),
    (5, True),       # refuse la question : il est donc là
    (2, False),      # SERVFAIL : ce que dit Docker quand l'hôte a changé de DNS
    (None, False),
])
def test_the_probe_tells_a_live_server_from_a_lost_one(rcode, alive):
    with _server(rcode) as (address, asked):
        assert probe(0.3, [address]) is alive
    assert asked[0][12:] == b"\0" + struct.pack("!2H", 2, 1)      # la racine : aucun site nommé


def test_an_answer_to_another_question_proves_nothing():
    with _server(0, wrong_id=True) as (address, _):
        assert probe(0.3, [address]) is False


def test_one_live_server_is_enough():
    with _server(2) as (lost, _), _server(0) as (alive, _):
        assert probe(0.5, [lost, alive]) is True


def test_the_servers_are_those_of_the_container(tmp_path):
    conf = tmp_path / "resolv.conf"
    conf.write_text("# x\nnameserver 127.0.0.11\nsearch a.test\nnameserver 2001:db8::1\noptions ndots:0\n")
    assert servers(str(conf)) == [("127.0.0.11", 53), ("2001:db8::1", 53)]
    assert servers(str(tmp_path / "absent")) == []


# --- quand repartir -------------------------------------------------------------

class _Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def _health(answers):
    clock = _Clock()
    return DnsHealth(lambda: answers[-1], clock), clock


async def test_a_short_cut_does_not_restart_the_filter():
    answers = [True]
    health, clock = _health(answers)
    assert await health.check(0)
    answers.append(False)
    clock.now += 1
    assert not await health.check(0) and not health.lost
    clock.now += dns.LOST_S - 1
    assert not health.lost
    answers.append(True)
    await health.check(0)
    clock.now += dns.LOST_S + 1
    assert not health.lost


async def test_a_dns_that_worked_then_vanished_is_lost_quickly():
    answers = [True]
    health, clock = _health(answers)
    await health.check(0)
    answers.append(False)
    clock.now += 1
    await health.check(0)
    clock.now += dns.LOST_S
    assert health.lost


async def test_a_dns_never_seen_alive_is_retried_less_often():
    """Portable hors ligne, site isolé : repartir ne servira peut-être à rien."""
    health, clock = _health([False])
    await health.check(0)
    clock.now += dns.LOST_S
    assert not health.lost
    clock.now += dns.NEVER_SEEN_S
    assert health.lost


async def test_a_name_resolved_meanwhile_outweighs_a_failed_probe():
    """Un serveur peut refuser la question de la sonde et résoudre les sites."""
    clock = _Clock()
    health = DnsHealth(lambda: health.seen() or False, clock)
    assert await health.check(0)
    assert not health.lost


async def test_simultaneous_questions_share_one_probe():
    calls = []
    health = DnsHealth(lambda: calls.append(1) or True)
    assert all(await asyncio.gather(*(health.check() for _ in range(20))))
    assert len(calls) == 1


async def test_the_filter_leaves_once_its_dns_is_lost():
    answers, left = [True], []
    health, clock = _health(answers)
    guard = EgressGuard(health=health)

    async def pause(seconds):
        clock.now += seconds
        if len(answers) < 40:
            answers.append(clock.now < 1050)
    await asyncio.wait_for(watch_dns(guard, lambda: left.append(clock.now), pause), 5)
    assert len(left) == 1 and 1050 + dns.LOST_S <= left[0] <= 1050 + dns.LOST_S + 2 * dns.EVERY_S


# --- la question posée au filtre --------------------------------------------------

@pytest.fixture
def path():
    with tempfile.TemporaryDirectory(prefix="oc-") as folder:
        yield os.path.join(folder, "p.sock")


@contextlib.asynccontextmanager
async def _filter(path, alive):
    guard = EgressGuard(connect_timeout=2, idle_timeout=2, health=DnsHealth(lambda: alive))
    await guard.start_shared(path)
    try:
        yield guard
    finally:
        await guard.stop()


@pytest.mark.parametrize("alive", [True, False])
async def test_the_filter_says_whether_it_can_resolve(path, alive):
    async with _filter(path, alive):
        assert await asyncio.to_thread(filter_resolves, path) is alive


async def test_an_absent_or_older_filter_says_nothing(path):
    assert filter_resolves(path) is None

    async def older(reader, writer):
        await reader.readline()
        writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        writer.close()
    async with await asyncio.start_unix_server(older, path):
        assert await asyncio.to_thread(filter_resolves, path) is None


async def _ask(path, request_line):
    reader, writer = await asyncio.open_unix_connection(path)
    writer.write(request_line + b"\r\n\r\n")
    answer = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return answer


@pytest.mark.parametrize("alive", [True, False])
@pytest.mark.parametrize("request_line", [b"CONNECT a.test:443 HTTP/1.1", b"GET http://a.test/ HTTP/1.1"])
async def test_a_dns_failure_is_not_called_a_block(path, monkeypatch, caplog, request_line, alive):
    """`egress blocked` doit alerter : un DNS en panne n'est pas une adresse interdite. Et un
    site dont le DNS est cassé ne fait pas croire à une panne du nôtre."""
    def fails(host, port):
        raise DnsResolutionError("x")
    monkeypatch.setattr(egress_guard, "resolve_allowed_ip", fails)
    async with _filter(path, alive):
        answer = await _ask(path, request_line)
    assert b" 502 " in answer and answer.startswith(DNS_LOST) is not alive
    assert "egress dns failure host=a.test" in caplog.text and "blocked" not in caplog.text


async def test_who_still_waits_for_a_name_is_told_before_the_filter_leaves(path, monkeypatch):
    """Coupée sans un mot, la capture croirait que le site a raccroché."""
    release = threading.Event()
    monkeypatch.setattr(egress_guard, "resolve_allowed_ip", lambda host, port: release.wait(5) and None)
    try:
        async with _filter(path, True) as guard:
            asked = asyncio.create_task(_ask(path, b"CONNECT a.test:443 HTTP/1.1"))
            while not guard._lookups:
                await asyncio.sleep(0.01)
            await guard.give_up()
            assert (await asyncio.wait_for(asked, 1)).startswith(DNS_LOST)
    finally:
        release.set()


async def test_the_page_remembers_that_a_name_could_not_be_resolved(path, monkeypatch):
    def fails(host, port):
        raise DnsResolutionError("x")
    monkeypatch.setattr(egress_guard, "resolve_allowed_ip", fails)
    for alive in (True, False):
        contacts = ContactedHosts()
        async with _filter(path, alive):
            relay = EgressRelay(path, contacts)
            reader, writer = await asyncio.open_connection("127.0.0.1", await relay.start())
            writer.write(b"CONNECT a.test:443 HTTP/1.1\r\n\r\n")
            await asyncio.wait_for(reader.read(), 5)
            writer.close()
            await relay.stop()
        assert contacts.dns_lost is not alive and contacts.absent_from([]) == ["a.test"]


async def test_a_site_cannot_pass_for_a_dns_outage(path, monkeypatch):
    """En HTTP simple, ses premiers octets sont relayés tels quels : imiter la ligne du filtre
    ferait finir sa capture en erreur, et jeter ce qu'on a vu de lui."""
    monkeypatch.setattr(egress_guard, "resolve_allowed_ip", lambda host, port: "127.0.0.1")

    async def site(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(DNS_LOST + b"Content-Length: 5\r\n\r\npiege")
        await writer.drain()
        writer.close()
    contacts = ContactedHosts()
    async with _filter(path, False), await asyncio.start_server(site, "127.0.0.1", 0) as server:
        relay = EgressRelay(path, contacts)
        reader, writer = await asyncio.open_connection("127.0.0.1", await relay.start())
        writer.write(f"GET http://a.test:{server.sockets[0].getsockname()[1]}/ HTTP/1.1\r\n\r\n".encode())
        answer = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        await relay.stop()
    assert answer.startswith(b"HTTP/1.1 502 ") and answer.endswith(b"piege")
    assert contacts.answered and not contacts.dns_lost


# --- web et broker ------------------------------------------------------------------

def _watch(own, shared, rounds=200):
    """Instant où le service s'arrête, `None` s'il tient."""
    clock, left = _Clock(), []

    class Enough(Exception):
        pass

    def sleep(seconds):
        nonlocal rounds
        rounds -= 1
        clock.now += seconds
        if not rounds:
            raise Enough
    with contextlib.suppress(Enough):
        watch_own_dns("x", lambda: left.append(clock.now - 1000), own=lambda: own(clock.now - 1000),
                      shared=lambda _: shared(clock.now - 1000), sleep=sleep, clock=clock)
    return left[0] if left else None


def test_a_service_left_behind_restarts_once_the_filter_is_back():
    left = _watch(own=lambda t: t < 100, shared=lambda t: t < 100 or t > 130)
    assert left is not None and 130 < left < 160


@pytest.mark.parametrize("shared", [False, None])
def test_a_service_stays_up_while_a_restart_would_not_help(shared):
    """Hôte hors ligne : l'interface et l'analyse d'un HTML soumis restent utilisables."""
    assert _watch(own=lambda t: t < 100, shared=lambda t: shared) is None


def test_a_healthy_service_stays_up():
    assert _watch(own=lambda t: True, shared=lambda t: True) is None


def test_a_service_that_never_resolved_does_not_restart_in_a_tight_loop():
    left = _watch(own=lambda t: False, shared=lambda t: True)
    assert left is not None and left >= dns.NEVER_SEEN_S


@pytest.mark.parametrize("url,named", [
    ("https://a.test/", True), ("http://192.0.2.7/", False), ("http://[2001:db8::1]:8080/x", False), ("", False)])
def test_an_address_needs_no_dns(url, named):
    assert needs_dns(url) is named
