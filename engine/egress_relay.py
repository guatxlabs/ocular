# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pont entre le navigateur et le filtre de sortie d'un AUTRE conteneur.

Le conteneur de capture n'a aucune interface réseau. Firefox ne sait joindre un proxy
HTTP que par TCP : ce relais l'écoute sur la boucle locale et recopie les octets vers le
socket Unix du filtre. Il ne décide de rien ; le contourner ne mène nulle part.

Il sert aussi de TÉMOIN. Chaque page a le sien (`engine.egress_policy.RoutedBrowser`) :
il note vers quels hôtes elle est sortie. L'adresse complète des requêtes que Playwright
n'annonce pas vient du navigateur lui-même (`engine.request_journal`, `engine.shared_workers`)."""
from __future__ import annotations

import asyncio
import contextlib
import socket
import time
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from engine.request_journal import PageJournal
    from engine.shared_workers import PageSharedWorkers

_CHUNK = 65536
# Le filtre peut redémarrer pendant une capture.
_CONNECT_TIMEOUT = 5.0
_CONNECT_RETRY = 0.2
# File d'attente pleine : un autre conteneur l'inonde, une place se libère à tout instant.
_CONNECT_RETRY_BUSY = 0.01


_MAX_HOSTS = 500

# Début de la réponse du filtre quand il n'atteint plus aucun serveur DNS.
DNS_LOST = b"HTTP/1.1 502 DNS Unreachable\r\n"

# Code de sortie d'un conteneur de capture privé de son filtre (`EX_UNAVAILABLE`).
EXIT_FILTER_UNREACHABLE = 69


class FilterUnreachable(RuntimeError):
    """Aucune connexion au filtre de sortie : rien n'a été demandé au site."""


def _host_of(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


class ContactedHosts:
    """Hôtes que UNE page a demandés, vus du proxy : aucune de ses sorties n'y échappe. Un
    hôte noté a pu être refusé ensuite par le filtre. En HTTPS, on ne voit rien d'autre.

    `keep` : ce qu'on garde une fois plein, les premiers ou les derniers (session)."""

    def __init__(self, keep: Literal["first", "last"] = "first") -> None:
        self._hosts: dict[str, None] = {}      # ordonné : ordre d'apparition
        self._keep = keep
        self.dropped = 0
        self.filter_reached = False
        self.filter_lost = False               # au moins une connexion au filtre a échoué
        self.dns_lost = False                  # le filtre n'a pas pu résoudre un nom : DNS en panne
        self.answered = False                  # le filtre a rendu autre chose que cette panne
        self.journal: PageJournal | PageSharedWorkers | None = None
        self.cut: Callable[[], None] | None = None      # coupe cette page du réseau, pour de bon
        # Entrées de la liste réseau que le journal confirme. Sortie de la liste, une entrée ne
        # compte plus : son hôte redevient à signaler.
        self.confirmed: list[dict[str, Any]] = []

    @property
    def cut_off(self) -> bool:
        """La page n'a jamais atteint le filtre : ce que montre le navigateur vient de lui."""
        return self.filter_lost and not self.filter_reached

    @property
    def without_dns(self) -> bool:
        """Le DNS était en panne, et la page n'a RIEN reçu : elle n'a jamais été ouverte."""
        return self.dns_lost and not self.answered

    @property
    def went_out(self) -> bool:
        return bool(self._hosts)

    def note(self, head: bytes) -> None:
        """`head` : premiers octets d'une connexion. Le filtre ne sert qu'UNE requête par
        connexion, donc la première ligne dit tout."""
        method, _, rest = head.split(b"\r\n", 1)[0].decode("latin-1").partition(" ")
        target = rest.split(" ", 1)[0]
        host = _host_of("//" + target if method.upper() == "CONNECT" else target)
        if not host or host in self._hosts:
            return
        if len(self._hosts) >= _MAX_HOSTS:
            self.dropped += 1
            if self._keep == "first":
                return
            del self._hosts[next(iter(self._hosts))]
        self._hosts[host] = None

    def note_answer(self, head: bytes) -> None:
        """`head` : premiers octets rendus par le filtre. Un site en HTTP simple peut imiter
        cette ligne : il n'y gagne que de passer pour incomplet."""
        lost = head.startswith(DNS_LOST)
        self.dns_lost |= lost
        self.answered |= not lost

    def absent_from(self, network: Iterable[dict[str, Any]]) -> list[str]:
        """Hôtes demandés dont le NAVIGATEUR n'a donné aucune adresse. Ce qu'un worker
        déclare lui-même ne compte pas : la page pourrait y écrire ce qu'elle veut."""
        confirmed = {id(entry) for entry in self.confirmed}
        seen = {_host_of(str(entry.get("url") or "")) for entry in network
                if entry.get("resource_type") != "worker" or id(entry) in confirmed}
        return [host for host in self._hosts if host not in seen]


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                first: Callable[[bytes], None] | None = None) -> None:
    """Recopie jusqu'à la fin du flux, `first` voyant le premier morceau, puis l'annonce : fermer d'un coup couperait une
    réponse que l'autre côté n'a pas fini de lire."""
    try:
        while chunk := await reader.read(_CHUNK):
            if first is not None:
                first(chunk)
                first = None
            writer.write(chunk)
            await writer.drain()
    except OSError:
        pass
    finally:
        with contextlib.suppress(Exception):
            writer.write_eof()


class EgressRelay:
    """`upstream` : socket Unix du filtre partagé, ou port local d'un filtre du conteneur."""

    def __init__(self, upstream: str | int, contacts: ContactedHosts | None = None) -> None:
        self._upstream = upstream
        self._contacts = contacts
        self._server: asyncio.AbstractServer | None = None
        self._open: set[asyncio.StreamWriter] = set()
        self._cut = False

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None

    def cut(self) -> None:
        """Plus rien ne sort. Fermer l'écoute ne suffirait pas : le navigateur réutilise ses
        connexions. Celles du filtre sont rompues sans envoyer ce qui y attendait encore."""
        self._cut = True
        if self._server is not None:
            self._server.close()
            self._server = None
        for writer in list(self._open):
            writer.transport.abort()

    async def reachable(self) -> bool:
        """Le filtre accepte-t-il une connexion ? Attend celui qui redémarre."""
        upstream = await self._connect()
        if upstream is None:
            return False
        upstream[1].close()
        return True

    async def _connect(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
        if isinstance(self._upstream, int):
            try:
                return await asyncio.open_connection("127.0.0.1", self._upstream)
            except OSError:
                return None
        deadline = time.monotonic() + _CONNECT_TIMEOUT
        while time.monotonic() < deadline:
            # Connexion directe : file d'attente pleine, asyncio se croirait connecté.
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.setblocking(False)
            try:
                conn.connect(self._upstream)
                return await asyncio.open_unix_connection(sock=conn)
            except OSError as exc:
                conn.close()
                await asyncio.sleep(_CONNECT_RETRY_BUSY if isinstance(exc, BlockingIOError) else _CONNECT_RETRY)
        return None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._open.add(writer)
        upstream = None if self._cut else await self._connect()
        if upstream is not None:
            self._open.add(upstream[1])
        if self._cut:           # entre-temps
            for end in (writer, *(upstream[1:] if upstream else ())):
                self._open.discard(end)
                end.transport.abort()
            return
        if self._contacts is not None:
            self._contacts.filter_reached |= upstream is not None
            self._contacts.filter_lost |= upstream is None
        try:
            if upstream is None:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                await writer.drain()
                return
            seen = self._contacts
            await asyncio.gather(_copy(reader, upstream[1], seen and seen.note),
                                 _copy(upstream[0], writer, seen and seen.note_answer))
        except OSError:
            pass
        finally:
            for end in (writer, *(upstream[1:] if upstream else ())):
                self._open.discard(end)
                with contextlib.suppress(Exception):
                    end.close()


class DeadEnd:
    """Proxy du navigateur lui-même : il refuse tout. Chaque page a son relais ; ce qui arrive ici
    n'appartient à aucune. À la fermeture d'une page, Firefox oublie son relais avant d'avoir envoyé
    ses derniers signaux (`sendBeacon`) et les confie à ce proxy-ci : ils sortaient, même coupée."""

    def __init__(self) -> None:
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._refuse, "127.0.0.1", 0)
        return self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None

    async def _refuse(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(reader.read(_CHUNK), _CONNECT_TIMEOUT)
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
        with contextlib.suppress(Exception):
            writer.close()
