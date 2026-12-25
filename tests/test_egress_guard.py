# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Egress guard (Phase 3g, Task G1) : proxy CONNECT/HTTP filtrant côté
runner. Sépare clairement :
- tests SÉCU : le blocage réel (`resolve_allowed_ip` non mocké) refuse
  loopback/metadata avec 403, SANS jamais ouvrir de connexion sortante ;
- test RELAIS : `resolve_allowed_ip` est mocké pour bypasser le check et
  pointer vers un serveur de test local — ceci prouve uniquement que le
  pipe bidirectionnel fonctionne, pas la sécurité (le check est explicitement
  contourné pour ce test).
"""

from __future__ import annotations

import asyncio
import contextlib

import pytest

import engine.egress_guard as egress_guard_mod
from engine.egress_guard import EgressGuard


async def _open_client(port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection("127.0.0.1", port)


async def _read_status_line(reader: asyncio.StreamReader) -> str:
    line = await asyncio.wait_for(reader.readline(), timeout=5)
    return line.decode("latin-1")


@pytest.fixture
async def guard():
    g = EgressGuard(connect_timeout=2, idle_timeout=2)
    g.port = await g.start()  # test-only convenience attribute (public API contract is the return value)
    yield g
    await g.stop()


# --- SÉCU : blocage réel, aucune connexion sortante ------------------------


async def test_connect_to_loopback_blocked_with_403_and_no_upstream(guard, monkeypatch):
    called = False

    # Ouvre la connexion cliente AVANT de patcher asyncio.open_connection :
    # ce dernier est un module global, le patcher plus tôt casserait aussi
    # l'ouverture de la connexion cliente elle-même (pas seulement celle du
    # garde vers l'upstream qu'on veut surveiller ici).
    reader, writer = await _open_client(guard.port)

    async def _fail_if_called(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("aucune connexion sortante ne doit être ouverte")

    monkeypatch.setattr(egress_guard_mod.asyncio, "open_connection", _fail_if_called)

    writer.write(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\n\r\n")
    await writer.drain()

    status = await _read_status_line(reader)
    assert "403" in status
    assert called is False

    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()


async def test_connect_to_metadata_ip_blocked_with_403(guard, monkeypatch):
    called = False

    reader, writer = await _open_client(guard.port)

    async def _fail_if_called(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("aucune connexion sortante ne doit être ouverte")

    monkeypatch.setattr(egress_guard_mod.asyncio, "open_connection", _fail_if_called)

    writer.write(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\n\r\n")
    await writer.drain()

    status = await _read_status_line(reader)
    assert "403" in status
    assert called is False

    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()


async def test_connect_to_private_rfc1918_blocked_with_403(guard):
    reader, writer = await _open_client(guard.port)
    writer.write(b"CONNECT 10.0.0.5:443 HTTP/1.1\r\n\r\n")
    await writer.drain()

    status = await _read_status_line(reader)
    assert "403" in status

    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()


async def test_malformed_first_line_returns_400(guard):
    reader, writer = await _open_client(guard.port)
    writer.write(b"NOT A VALID REQUEST LINE AT ALL\r\n\r\n")
    await writer.drain()

    status = await _read_status_line(reader)
    assert "400" in status

    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()


async def test_connect_missing_port_and_garbage_target_is_400(guard):
    reader, writer = await _open_client(guard.port)
    writer.write(b"CONNECT ::::: HTTP/1.1\r\n\r\n")
    await writer.drain()

    status = await _read_status_line(reader)
    assert "400" in status

    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()


# --- RELAIS : check mocké, prouve uniquement le pipe bidirectionnel -------


async def _start_echo_server() -> tuple[asyncio.AbstractServer, int]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


async def test_connect_relay_pipes_bytes_both_directions_with_mocked_check(guard, monkeypatch):
    echo_server, echo_port = await _start_echo_server()
    try:
        # SÉCURITÉ CONTOURNÉE INTENTIONNELLEMENT ICI : ce test ne prouve que
        # le relais d'octets, pas le blocage (le serveur d'écho est en
        # 127.0.0.1, donc non-global — sans ce mock, resolve_allowed_ip
        # renverrait None et la connexion serait bloquée en 403).
        monkeypatch.setattr(
            egress_guard_mod,
            "resolve_allowed_ip",
            lambda host, port=0: "127.0.0.1",
        )

        reader, writer = await _open_client(guard.port)
        writer.write(f"CONNECT internal-target.invalid:{echo_port} HTTP/1.1\r\n\r\n".encode())
        await writer.drain()

        status = await _read_status_line(reader)
        assert "200" in status
        # consomme la ligne vide de fin d'en-têtes de la réponse CONNECT
        await asyncio.wait_for(reader.readline(), timeout=5)

        payload = b"hello through the tunnel"
        writer.write(payload)
        await writer.drain()

        echoed = await asyncio.wait_for(reader.readexactly(len(payload)), timeout=5)
        assert echoed == payload

        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    finally:
        echo_server.close()
        await echo_server.wait_closed()


async def test_absolute_http_relay_rewrites_to_origin_form_with_mocked_check(guard, monkeypatch):
    received: list[bytes] = []
    got_request = asyncio.Event()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.readuntil(b"\r\n\r\n")
        received.append(data)
        got_request.set()
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        monkeypatch.setattr(
            egress_guard_mod,
            "resolve_allowed_ip",
            lambda host, port=0: "127.0.0.1",
        )

        reader, writer = await _open_client(guard.port)
        target = f"http://internal-target.invalid:{port}/some/path"
        writer.write(f"GET {target} HTTP/1.1\r\nHost: internal-target.invalid:{port}\r\n\r\n".encode())
        await writer.drain()

        await asyncio.wait_for(got_request.wait(), timeout=5)
        first_line = received[0].split(b"\r\n", 1)[0]
        assert first_line == b"GET /some/path HTTP/1.1"

        body = await asyncio.wait_for(reader.readuntil(b"\r\n\r\nok"), timeout=5)
        assert b"200 OK" in body
        assert b"ok" in body

        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()


async def test_http_connection_is_never_reused(guard, monkeypatch):
    """Le garde ne lit que la première requête d'une connexion. Réutilisée, elle
    portait les suivantes en forme « proxy » jusqu'au site visité, qui voyait ainsi
    qu'il était observé."""
    received: list[bytes] = []

    async def handle(reader, writer):
        received.append(await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"
                     b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nConnection: Keep-Alive\r\nKeep-Alive: timeout=60\r\n"
                     b"Content-Length: 2\r\n\r\nok")
        await writer.drain()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        monkeypatch.setattr(egress_guard_mod, "resolve_allowed_ip", lambda host, port=0: "127.0.0.1")
        reader, writer = await _open_client(guard.port)
        writer.write(f"GET http://a.invalid:{port}/x HTTP/1.1\r\nHost: a.invalid\r\nX-Garde: oui\r\n"
                     "Connection: keep-alive\r\nProxy-Connection: keep-alive\r\n\r\n".encode())
        await writer.drain()
        answer = await asyncio.wait_for(reader.readuntil(b"\r\n\r\nok"), timeout=5)
        lines = received[0].split(b"\r\n")
        assert lines[0] == b"GET /x HTTP/1.1" and b"X-Garde: oui" in lines
        assert [h for h in lines if b"onnection" in h] == [b"Connection: close"]
        # Le site garde la connexion ouverte et l'annonce : le navigateur doit lire l'inverse.
        assert b"HTTP/1.1 103 Early Hints" in answer and b"\r\nSet-Cookie: a=1\r\n" in answer
        assert answer.count(b"Connection: close") == 1 and b"keep-alive" not in answer.lower()
        writer.close()
    finally:
        server.close()


async def test_a_slow_name_does_not_stop_the_others(guard, monkeypatch):
    import time

    def slow(host, port=0):
        time.sleep(0.5)
        return None
    monkeypatch.setattr(egress_guard_mod, "resolve_allowed_ip", slow)

    async def ask(i):
        reader, writer = await _open_client(guard.port)
        writer.write(f"CONNECT h{i}.invalid:443 HTTP/1.1\r\n\r\n".encode())
        await writer.drain()
        assert "403" in await _read_status_line(reader)
        writer.close()
    start = time.monotonic()
    await asyncio.gather(*(ask(i) for i in range(4)))
    assert time.monotonic() - start < 1.5            # 2 s si les résolutions se suivent


@pytest.mark.parametrize("sent,expected", [
    # Fins de ligne nues, nom suivi d'une espace.
    (b"HTTP/1.1 200 OK\nX: 1\nConnection : keep-alive\n\nok",
     b"HTTP/1.1 200 OK\nX: 1\nConnection: close\r\n\nok"),
    # Plus d'en-têtes, et plus longs, que ce que lit le garde côté requête.
    (b"HTTP/1.1 200 OK\r\n" + b"A: b\r\n" * 500 + b"L: " + b"x" * 200_000 + b"\r\n\r\nok",
     b"HTTP/1.1 200 OK\r\n" + b"A: b\r\n" * 500 + b"L: " + b"x" * 200_000 + b"\r\nConnection: close\r\n\r\nok"),
    # Une ligne du CORPS qui ressemble à un en-tête n'est pas touchée.
    (b"HTTP/1.0 200 OK\r\n\r\nConnection: keep-alive\r\nfin",
     b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nConnection: keep-alive\r\nfin"),
    # Pas du HTTP/1, ou réponse coupée : relayé tel quel.
    (b"<h1>nu</h1>\n\nConnection: x\n", b"<h1>nu</h1>\n\nConnection: x\n"),
    (b"HTTP/1.1 200 OK\r\nX: 1", b"HTTP/1.1 200 OK\r\nX: 1"),
], ids=["lf-seul", "tres-gros", "corps", "http09", "coupe"])
async def test_odd_responses_reach_the_browser_intact(guard, monkeypatch, sent, expected):
    """Sinon un site rendrait sa page illisible à Ocular, et à lui seul."""
    async def handle(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(sent)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        monkeypatch.setattr(egress_guard_mod, "resolve_allowed_ip", lambda host, port=0: "127.0.0.1")
        reader, writer = await _open_client(guard.port)
        writer.write(f"GET http://a.invalid:{port}/ HTTP/1.1\r\nHost: a.invalid\r\n\r\n".encode())
        await writer.drain()
        assert await asyncio.wait_for(reader.read(), timeout=5) == expected
        writer.close()
    finally:
        server.close()


async def test_names_that_never_answer_hold_back_neither_the_page_nor_the_result(monkeypatch):
    """Une page peut réclamer des centaines de noms à un DNS muet : ni l'analyse des
    corps (threads d'asyncio) ni la sortie du résultat ne doivent les attendre."""
    import threading
    import time
    release = threading.Event()
    monkeypatch.setattr(egress_guard_mod, "resolve_allowed_ip", lambda host, port=0: release.wait(10) and None)
    guard = EgressGuard(connect_timeout=0.5)
    port = await guard.start()

    async def ask(i):
        reader, writer = await _open_client(port)
        writer.write(f"CONNECT h{i}.invalid:443 HTTP/1.1\r\n\r\n".encode())
        await writer.drain()
        await asyncio.wait_for(reader.read(), timeout=5)      # rendu à l'échéance, pas avant la réponse
        writer.close()
    try:
        start = time.monotonic()
        asks = asyncio.gather(*(ask(i) for i in range(60)))
        await asyncio.sleep(0.1)
        await asyncio.wait_for(asyncio.to_thread(int), timeout=0.3)
        await asks
        await guard.stop()
        await asyncio.get_running_loop().shutdown_default_executor()     # ce que fait `asyncio.run`
        assert time.monotonic() - start < 3
    finally:
        release.set()


@pytest.mark.parametrize("body", [b"", b"champ=1&x=" + b"y" * 100_000], ids=["get", "post"])
async def test_a_second_request_never_reaches_the_first_site(guard, monkeypatch, body):
    """Le site masque son en-tête de réponse pour que la connexion reste ouverte.
    Relayée, la requête suivante lui donnerait la parole au nom d'un autre domaine."""
    guard._idle_timeout = 60          # fermée tout de suite, pas faute d'activité
    received = bytearray()
    done = asyncio.Event()

    async def handle(reader, writer):
        while len(received) < len(body) or b"\r\n\r\n" not in received:
            received.extend(await reader.read(65536))
        writer.write(b"http/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
        await writer.drain()
        while chunk := await reader.read(65536):
            received.extend(chunk)
        done.set()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        monkeypatch.setattr(egress_guard_mod, "resolve_allowed_ip", lambda host, port=0: "127.0.0.1")
        reader, writer = await _open_client(guard.port)
        writer.write(f"POST http://pirate.invalid:{port}/ HTTP/1.1\r\nHost: pirate.invalid\r\n"
                     f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        await writer.drain()
        await asyncio.wait_for(reader.readuntil(b"ok"), timeout=5)
        writer.write(b"GET http://banque.invalid/ HTTP/1.1\r\nHost: banque.invalid\r\n\r\n")
        await writer.drain()
        assert await asyncio.wait_for(reader.read(), timeout=5) == b""        # fermée, sans réponse
        await asyncio.wait_for(done.wait(), timeout=5)
        assert b"banque" not in received and received.endswith(body)
        writer.close()
    finally:
        server.close()


async def test_a_request_of_unknown_length_is_refused(guard, monkeypatch):
    monkeypatch.setattr(egress_guard_mod, "resolve_allowed_ip", lambda host, port=0: pytest.fail("rien ne doit sortir"))
    for header in ("Transfer-Encoding: chunked", "Content-Length: -1", "Content-Length: 1x"):
        reader, writer = await _open_client(guard.port)
        writer.write(f"POST http://a.invalid/ HTTP/1.1\r\nHost: a.invalid\r\n{header}\r\n\r\n".encode())
        await writer.drain()
        assert "411" in await _read_status_line(reader)
        writer.close()


async def test_a_second_request_glued_to_the_first_is_cut_off(guard, monkeypatch):
    received = bytearray()
    done = asyncio.Event()

    async def handle(reader, writer):
        while chunk := await reader.read(65536):
            received.extend(chunk)
        done.set()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        monkeypatch.setattr(egress_guard_mod, "resolve_allowed_ip", lambda host, port=0: "127.0.0.1")
        reader, writer = await _open_client(guard.port)
        writer.write(f"POST http://pirate.invalid:{port}/ HTTP/1.1\r\nHost: pirate.invalid\r\n"
                     "Content-Length: 3\r\n\r\nx=1GET http://banque.invalid/ HTTP/1.1\r\n\r\n".encode())
        await writer.drain()
        await asyncio.wait_for(done.wait(), timeout=5)
        assert received.endswith(b"\r\n\r\nx=1")
        writer.close()
    finally:
        server.close()


async def test_stopping_does_not_wait_for_a_site_that_never_hangs_up(monkeypatch):
    """Navigateur fermé, le site garde le tunnel ouvert. Attendre qu'il raccroche retenait le
    conteneur jusqu'à l'échéance d'inactivité, une minute, résultats déjà écrits."""
    hung_up = asyncio.Event()

    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await hung_up.wait()
        writer.close()

    site = await asyncio.start_server(silent, "127.0.0.1", 0)
    monkeypatch.setattr(egress_guard_mod, "resolve_allowed_ip", lambda host, port: "127.0.0.1")
    guard = EgressGuard()
    port = await guard.start()
    try:
        reader, writer = await _open_client(port)
        writer.write(f"CONNECT site.example:{site.sockets[0].getsockname()[1]} HTTP/1.1\r\n\r\n".encode())
        await writer.drain()
        assert "200" in await _read_status_line(reader)
        writer.close()
        await asyncio.wait_for(guard.stop(), timeout=3)
        with pytest.raises(OSError):
            await _open_client(port)
    finally:
        hung_up.set()
        site.close()
