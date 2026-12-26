# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Filtre commun à plusieurs conteneurs sans réseau, et le relais qui y mène."""
import asyncio
import contextlib
import os
import socket
import stat
import struct
import tempfile
import threading

import pytest

import engine.egress_guard as egress_guard
import engine.egress_policy as egress_policy
import engine.egress_relay as egress_relay
from engine.egress_guard import EgressGuard
from engine.egress_relay import ContactedHosts, EgressRelay, FilterUnreachable


@pytest.fixture
def path():
    # Chemin court : un socket Unix ne dépasse pas 108 caractères.
    with tempfile.TemporaryDirectory(prefix="oc-") as folder:
        yield os.path.join(folder, "p.sock")


@pytest.fixture
async def shared(path):
    guard = EgressGuard(connect_timeout=2, idle_timeout=2)
    await guard.start_shared(path)
    yield guard
    await guard.stop()


@pytest.fixture
async def relay_port(path):
    relay = EgressRelay(path)
    yield await relay.start()
    await relay.stop()


async def _ask(port, request, read=-1):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(request)
    await writer.drain()
    answer = await asyncio.wait_for(reader.read(read), 5)
    writer.close()
    return answer


async def test_every_container_may_use_the_socket(shared, path):
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o666
    await EgressGuard().start_shared(path)          # reste d'un arrêt brutal : remplacé


@pytest.mark.parametrize("target", ["127.0.0.1:80", "169.254.169.254:80", "10.0.0.5:443", "[::1]:80"])
async def test_internal_addresses_stay_closed_through_the_relay(shared, relay_port, target):
    assert b" 403 " in await _ask(relay_port, f"CONNECT {target} HTTP/1.1\r\n\r\n".encode())


async def test_bytes_cross_the_relay_both_ways_until_the_end(shared, relay_port, monkeypatch):
    big = os.urandom(3 * 1024 * 1024)

    async def site(reader, writer):
        assert await reader.readexactly(7) == b"bonjour"
        writer.write(big)
        await writer.drain()
        writer.close()
    server = await asyncio.start_server(site, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(egress_guard, "resolve_allowed_ip", lambda host, port: "127.0.0.1")
    answer = await _ask(relay_port, f"CONNECT site.test:{port} HTTP/1.1\r\n\r\nbonjour".encode())
    assert answer == b"HTTP/1.1 200 Connection established\r\n\r\n" + big
    server.close()


async def test_a_filter_that_restarts_is_awaited(path, relay_port):
    asked = asyncio.create_task(_ask(relay_port, b"CONNECT 127.0.0.1:80 HTTP/1.1\r\n\r\n"))
    await asyncio.sleep(0.3)
    guard = EgressGuard()
    await guard.start_shared(path)
    assert b" 403 " in await asked
    await guard.stop()


async def test_a_full_queue_is_retried_until_a_place_frees(path, relay_port):
    """Un voisin inonde le filtre : la page attend une place au lieu d'échouer."""
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(path)
    listener.listen(0)
    crowd = socket.socket(socket.AF_UNIX)
    crowd.connect(path)                                  # la file est pleine
    asked = asyncio.create_task(_ask(relay_port, b"GET http://a.test/ HTTP/1.1\r\n\r\n"))
    await asyncio.sleep(0.3)
    assert not asked.done()
    listener.accept()[0].close()
    listener.settimeout(2)
    conn, _ = await asyncio.to_thread(listener.accept)
    await asyncio.to_thread(conn.recv, 4096)
    conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
    conn.close()
    assert b" 200 " in await asked
    listener.close()
    crowd.close()


async def test_without_a_filter_nothing_goes_out(relay_port, monkeypatch):
    monkeypatch.setattr(egress_relay, "_CONNECT_TIMEOUT", 0.1)
    assert b" 502 " in await _ask(relay_port, b"CONNECT site.test:443 HTTP/1.1\r\n\r\n")


async def test_a_page_that_never_reached_the_filter_is_told_apart(path, monkeypatch):
    """Rien n'est sorti : l'erreur vient d'Ocular, pas du site. Dès qu'une connexion a
    abouti, la page a pu agir, et ce qu'on a vu d'elle doit rester."""
    monkeypatch.setattr(egress_relay, "_CONNECT_TIMEOUT", 0.1)
    contacts = ContactedHosts()
    relay = EgressRelay(path, contacts)
    port = await relay.start()
    assert not contacts.cut_off                          # rien demandé encore
    await _ask(port, b"CONNECT site.test:443 HTTP/1.1\r\n\r\n")
    assert contacts.cut_off and contacts.filter_lost
    guard = EgressGuard()
    await guard.start_shared(path)
    await _ask(port, b"CONNECT 127.0.0.1:80 HTTP/1.1\r\n\r\n")
    assert contacts.filter_lost and not contacts.cut_off
    await guard.stop()
    await relay.stop()


async def test_the_policy_refuses_an_unreachable_filter(path, monkeypatch):
    """Sans ce refus, le navigateur s'ouvrirait pour montrer sa propre page d'erreur."""
    monkeypatch.setattr(egress_relay, "_CONNECT_TIMEOUT", 0.1)
    monkeypatch.setenv("OCULAR_EGRESS_SOCKET", path)
    with pytest.raises(FilterUnreachable):
        await egress_policy.maybe_start_egress_guard()


async def test_the_policy_waits_for_a_filter_that_restarts(path, monkeypatch):
    monkeypatch.setenv("OCULAR_EGRESS_SOCKET", path)
    asked = asyncio.create_task(egress_policy.maybe_start_egress_guard())
    await asyncio.sleep(0.3)
    guard = EgressGuard()
    await guard.start_shared(path)
    relay, _ = await asked
    await relay.stop()
    await guard.stop()


async def test_the_policy_prefers_the_outside_filter(shared, path, monkeypatch):
    """Même filtre local coupé : le conteneur n'a de toute façon pas d'autre sortie."""
    monkeypatch.setenv("OCULAR_EGRESS_SOCKET", path)
    monkeypatch.setenv("OCULAR_EGRESS_GUARD", "0")
    guard, kwargs = await egress_policy.maybe_start_egress_guard()
    assert guard.upstream == path
    assert kwargs["proxy"]["server"].startswith("http://127.0.0.1:")
    await guard.stop()


@pytest.mark.parametrize("outside", [True, False])
async def test_what_belongs_to_no_page_never_leaves(shared, path, monkeypatch, outside):
    """Une page fermée confie ses derniers envois au proxy du navigateur : il ne mène nulle part."""
    monkeypatch.setenv("OCULAR_EGRESS_SOCKET", path) if outside else monkeypatch.delenv("OCULAR_EGRESS_SOCKET", raising=False)
    served = []
    real = EgressGuard._handle_client

    async def spy(self, reader, writer):
        served.append(writer)
        await real(self, reader, writer)
    monkeypatch.setattr(EgressGuard, "_handle_client", spy)
    outlet, kwargs = await egress_policy.maybe_start_egress_guard()
    port = int(kwargs["proxy"]["server"].rsplit(":", 1)[1])
    await asyncio.sleep(0.05)           # la politique vient de vérifier que le filtre répond
    before = len(served)
    assert port != outlet.upstream
    assert (await _ask(port, b"POST http://site.test/saisie HTTP/1.1\r\n\r\nsecret")).startswith(b"HTTP/1.1 403")
    await asyncio.sleep(0.05)
    assert len(served) == before
    relay = EgressRelay(outlet.upstream)        # la page, elle, atteint le filtre
    assert b" 403 " in await _ask(await relay.start(), b"CONNECT 127.0.0.1:80 HTTP/1.1\r\n\r\n")
    assert len(served) == before + 1
    await relay.stop()
    await outlet.stop()
    with pytest.raises(OSError):
        await asyncio.open_connection("127.0.0.1", port)


# --- part de chaque conteneur ---------------------------------------------------------------

@pytest.fixture
def groups(monkeypatch):
    """Le noyau atteste le groupe ; ici tout vient du même processus, il est donc posé."""
    current = [1]
    monkeypatch.setattr(egress_guard, "_peer_group", lambda writer: current[0])
    return current


def test_containers_are_told_apart_by_group_not_by_user():
    """Tous les conteneurs ont le même utilisateur : par lui, ils partageraient un quota."""
    class Conn:
        def getsockopt(self, level, option, size):
            assert (level, option) == (socket.SOL_SOCKET, socket.SO_PEERCRED)
            return struct.pack("3i", 7, 10001, 23456)
    assert egress_guard._peer_group(Conn()) == 23456


async def test_the_kernel_names_the_caller(shared, path):
    seen = []
    real = egress_guard._peer_group
    shared_handle = shared._handle_client

    async def spy(reader, writer):
        seen.append(real(writer.get_extra_info("socket")))
        await shared_handle(reader, writer)
    shared._handle_client = spy
    reader, writer = await asyncio.open_unix_connection(path)
    writer.write(b"x\r\n")
    await reader.read()
    assert seen == [os.getgid()]


async def test_a_container_cannot_take_every_connection(shared, path, groups, monkeypatch):
    monkeypatch.setattr(egress_guard, "_CLIENT_CONNECTIONS", 3)
    held = [await asyncio.open_unix_connection(path) for _ in range(3)]
    await asyncio.sleep(0.05)

    async def ask():
        reader, writer = await asyncio.open_unix_connection(path)
        try:
            writer.write(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\n\r\n")
            return await asyncio.wait_for(reader.read(), 5)
        except ConnectionError:
            return b""
        finally:
            writer.close()
    assert await ask() == b""
    groups[0] = 2                                   # un voisin n'en souffre pas
    assert b" 403 " in await ask()
    groups[0] = 1
    for _, writer in held:
        writer.close()
    await asyncio.sleep(0.05)
    assert b" 403 " in await ask()                  # place rendue
    await asyncio.sleep(0.05)
    assert shared._clients == {}                    # et rien ne s'accumule


async def test_a_container_cannot_take_every_resolution(shared, path, groups, monkeypatch):
    """Des centaines de noms muets d'une page : ses voisines résolvent quand même."""
    release, waiting = threading.Event(), []

    def resolve(host, port):
        if host.startswith("muet"):
            waiting.append(host)
            release.wait(5)
        return None
    monkeypatch.setattr(egress_guard, "resolve_allowed_ip", resolve)
    monkeypatch.setattr(egress_guard, "_CLIENT_LOOKUPS", 4)
    monkeypatch.setattr(shared, "_connect_timeout", 0.3)

    async def ask(host):
        reader, writer = await asyncio.open_unix_connection(path)
        writer.write(f"CONNECT {host}:443 HTTP/1.1\r\n\r\n".encode())
        return await asyncio.wait_for(reader.read(), 5)
    try:
        flood = [asyncio.create_task(ask(f"muet{i}.test")) for i in range(30)]
        # Bien au-delà de l'échéance d'une résolution (0,3 s) : un nom abandonné occupe
        # toujours son thread, sa place n'est donc pas rendue.
        await asyncio.sleep(1)
        assert len(waiting) == 4
        groups[0] = 2
        assert b" 403 " in await asyncio.wait_for(ask("voisin.test"), 1)
    finally:
        release.set()
    await asyncio.gather(*flood)
    groups[0] = 1
    assert b" 403 " in await ask("apres.test")          # les places reviennent


async def test_a_container_flooding_the_door_does_not_starve_its_neighbours(shared, path, groups, monkeypatch):
    monkeypatch.setattr(egress_guard, "_CLIENT_CONNECTIONS", 2)
    monkeypatch.setattr(egress_guard, "_peer_group", lambda conn: 1 if conn.recv(1, socket.MSG_PEEK) == b"x" else 2)
    warned = []
    monkeypatch.setattr(egress_guard.logger, "warning", lambda message, *args: warned.append(message % args))
    crowd = []
    for _ in range(300):
        conn = socket.socket(socket.AF_UNIX)
        conn.connect(path)
        conn.send(b"x")
        crowd.append(conn)
    reader, writer = await asyncio.open_unix_connection(path)
    writer.write(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\n\r\n")
    assert b" 403 " in await asyncio.wait_for(reader.read(), 2)
    writer.close()
    assert len([w for w in warned if "group=1" in w]) == 1       # le journal ne suit pas la rafale
    for conn in crowd:
        conn.close()


async def test_endless_headers_do_not_fill_the_shared_memory(shared, path, monkeypatch):
    monkeypatch.setattr(shared, "_connect_timeout", 60)       # la taille seule doit trancher
    asked = []
    monkeypatch.setattr(egress_guard, "resolve_allowed_ip", lambda *a: asked.append(a))
    reader, writer = await asyncio.open_unix_connection(path)
    writer.write(b"GET http://site.test/ HTTP/1.1\r\n")
    with contextlib.suppress(ConnectionError):
        for _ in range(100):
            writer.write(b"A: " + b"x" * 60_000 + b"\r\n")
            await writer.drain()
        assert await asyncio.wait_for(reader.read(), 3) == b""
    writer.close()
    assert asked == []


async def test_headers_sent_drop_by_drop_have_one_deadline(shared, path, monkeypatch):
    monkeypatch.setattr(shared, "_connect_timeout", 0.4)
    reader, writer = await asyncio.open_unix_connection(path)
    writer.write(b"GET http://site.test/ HTTP/1.1\r\n")

    async def drip():
        with contextlib.suppress(ConnectionError):
            while True:
                writer.write(b"A: b\r\n")
                await writer.drain()
                await asyncio.sleep(0.1)
    task = asyncio.create_task(drip())
    with contextlib.suppress(ConnectionError):
        assert await asyncio.wait_for(reader.read(), 2) == b""
    task.cancel()
