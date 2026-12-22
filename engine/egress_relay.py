# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pont entre le navigateur et le filtre de sortie d'un AUTRE conteneur.

Le conteneur de capture n'a aucune interface réseau. Firefox ne sait joindre un proxy
HTTP que par TCP : ce relais l'écoute sur la boucle locale et recopie les octets vers le
socket Unix du filtre. Il ne décide de rien ; le contourner ne mène nulle part."""
from __future__ import annotations

import asyncio
import contextlib
import socket
import time

_CHUNK = 65536
# Le filtre peut redémarrer pendant une capture.
_CONNECT_TIMEOUT = 5.0
_CONNECT_RETRY = 0.2
# File d'attente pleine : un autre conteneur l'inonde, une place se libère à tout instant.
_CONNECT_RETRY_BUSY = 0.01


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Recopie jusqu'à la fin du flux, puis l'annonce : fermer d'un coup couperait une
    réponse que l'autre côté n'a pas fini de lire."""
    try:
        while chunk := await reader.read(_CHUNK):
            writer.write(chunk)
            await writer.drain()
    except OSError:
        pass
    finally:
        with contextlib.suppress(Exception):
            writer.write_eof()


class EgressRelay:
    def __init__(self, path: str) -> None:
        self._path = path
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None

    async def _connect(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
        deadline = time.monotonic() + _CONNECT_TIMEOUT
        while time.monotonic() < deadline:
            # Connexion directe : file d'attente pleine, asyncio se croirait connecté.
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.setblocking(False)
            try:
                conn.connect(self._path)
                return await asyncio.open_unix_connection(sock=conn)
            except OSError as exc:
                conn.close()
                await asyncio.sleep(_CONNECT_RETRY_BUSY if isinstance(exc, BlockingIOError) else _CONNECT_RETRY)
        return None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream = await self._connect()
        try:
            if upstream is None:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                await writer.drain()
                return
            await asyncio.gather(_copy(reader, upstream[1]), _copy(upstream[0], writer))
        except OSError:
            pass
        finally:
            for end in (writer, *(upstream[1:] if upstream else ())):
                with contextlib.suppress(Exception):
                    end.close()
