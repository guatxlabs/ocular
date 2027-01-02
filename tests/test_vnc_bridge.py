# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
import asyncio
from contextlib import asynccontextmanager
from functools import partial

import pytest
import websockets
from websockets.asyncio.server import serve

from runner_recon_vnc.vnc_bridge import relay


@asynccontextmanager
async def _bridge(on_vnc):
    """Le pont devant un faux serveur VNC ; rend l'adresse à joindre."""
    vnc = await asyncio.start_server(on_vnc, "127.0.0.1", 0)
    port = vnc.sockets[0].getsockname()[1]
    async with serve(partial(relay, vnc=("127.0.0.1", port)), "127.0.0.1", 0,
                     subprotocols=["binary"], compression=None, ping_interval=None) as server:
        yield f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}/websockify"
    vnc.close()


async def test_bytes_cross_unchanged_both_ways():
    async def echo(reader, writer):
        writer.write(b"RFB 003.008\n")
        while data := await reader.read(65536):
            writer.write(data)
        writer.close()

    payload = bytes(range(256)) * 2048                       # 512 Kio, plus qu'une lecture
    async with _bridge(echo) as url, websockets.connect(url, subprotocols=["binary"]) as ws:
        assert await asyncio.wait_for(ws.recv(), 5) == b"RFB 003.008\n"
        await ws.send(payload)
        got = b""
        while len(got) < len(payload):
            got += await asyncio.wait_for(ws.recv(), 5)
        assert got == payload


async def test_vnc_leaving_closes_the_client():
    async def leave(reader, writer):
        writer.close()

    async with _bridge(leave) as url, websockets.connect(url, subprotocols=["binary"]) as ws:
        with pytest.raises(websockets.ConnectionClosed):
            await asyncio.wait_for(ws.recv(), 5)


async def test_client_leaving_closes_the_vnc_connection():
    gone = asyncio.Event()

    async def wait_end(reader, writer):
        await reader.read()
        gone.set()
        writer.close()

    async with _bridge(wait_end) as url:
        async with websockets.connect(url, subprotocols=["binary"]):
            pass
        await asyncio.wait_for(gone.wait(), 5)


async def test_no_vnc_server_is_said_not_hung():
    async with serve(partial(relay, vnc=("127.0.0.1", 1)), "127.0.0.1", 0,
                     subprotocols=["binary"]) as server:
        url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        async with websockets.connect(url, subprotocols=["binary"]) as ws:
            with pytest.raises(websockets.ConnectionClosed) as closed:
                await asyncio.wait_for(ws.recv(), 5)
    assert closed.value.rcvd.code == 1011
