# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""La coupure du relais : plus rien ne sort d'une page, et le navigateur n'y peut rien."""
from __future__ import annotations

import asyncio
import contextlib

import pytest

from engine.egress_relay import ContactedHosts, EgressRelay


def test_a_cut_relay_lets_nothing_out_even_on_an_open_connection():
    """Un navigateur réutilise ses connexions : ne plus en accepter ne suffit pas."""
    async def scenario():
        received = []

        async def upstream(reader, writer):
            while chunk := await reader.read(1000):
                received.append(chunk)
                writer.write(b"vu")
                await writer.drain()
            writer.close()

        server = await asyncio.start_server(upstream, "127.0.0.1", 0)
        contacts = ContactedHosts()
        relay = EgressRelay(server.sockets[0].getsockname()[1], contacts)
        port = await relay.start()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET http://avant.example/ HTTP/1.1\r\n\r\n")
        assert await reader.read(10) == b"vu"

        relay.cut()
        with contextlib.suppress(OSError):
            writer.write(b"POST http://apres.example/ HTTP/1.1\r\n\r\nmdp")
            await writer.drain()
            assert await asyncio.wait_for(reader.read(10), 2) == b""
        with pytest.raises(OSError):
            await asyncio.open_connection("127.0.0.1", port)
        await asyncio.sleep(0.1)
        server.close()
        return received, contacts.absent_from([])

    received, hosts = asyncio.run(scenario())
    assert received == [b"GET http://avant.example/ HTTP/1.1\r\n\r\n"] and hosts == ["avant.example"]
