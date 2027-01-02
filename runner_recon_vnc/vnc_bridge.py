# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pont WebSocket -> VNC du conteneur de session : recopie des octets, sans les lire.

Le serveur VNC n'écoute que sur la boucle locale du conteneur ; le `web` d'Ocular ne parle
que WebSocket. Le protocole WebSocket est celui de `websockets`, déjà employé par `web`.

usage : python -m runner_recon_vnc.vnc_bridge"""
from __future__ import annotations

import asyncio
from contextlib import suppress
from typing import Any

from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed
from websockets.typing import Subprotocol

LISTEN = ("0.0.0.0", 6080)
VNC = ("127.0.0.1", 5900)


async def relay(ws: Any, vnc: tuple[str, int] = VNC) -> None:
    """Un client, une connexion VNC. La fin de l'une ferme l'autre."""
    try:
        reader, writer = await asyncio.open_connection(*vnc)
    except OSError:
        await ws.close(1011, "VNC injoignable")
        return

    async def to_vnc() -> None:
        async for message in ws:
            writer.write(message if isinstance(message, bytes) else message.encode())
            await writer.drain()

    async def to_client() -> None:
        while data := await reader.read(65536):
            await ws.send(data)

    tasks = [asyncio.create_task(to_vnc()), asyncio.create_task(to_client())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        for task in tasks:
            with suppress(asyncio.CancelledError, ConnectionClosed, OSError):
                await task
        writer.close()


async def main() -> None:
    # Ni compression (des images déjà compressées) ni `ping` : un écran immobile n'est pas
    # une panne, et `web` surveille déjà la connexion.
    async with serve(relay, *LISTEN, subprotocols=[Subprotocol("binary")],
                     compression=None, ping_interval=None):
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
