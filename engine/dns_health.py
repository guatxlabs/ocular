# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Le DNS de ce conteneur répond-il encore ?

Docker recopie les serveurs DNS de l'hôte au DÉMARRAGE d'un conteneur et ne les relit
jamais. Quand l'hôte en change (VPN, autre réseau), un service resté debout interroge un
serveur devenu injoignable : plus aucune page ne s'ouvre. Seul un redémarrage y remédie ;
chaque service s'arrête donc de lui-même, et Docker le relance (`restart: unless-stopped`).

- `egress` décide seul : sans DNS, il ne sert à rien ;
- `web` et `broker` attendent que `egress` résolve de nouveau. C'est la preuve qu'un
  démarrage neuf y remédie. Hôte hors ligne, ils restent debout.

Bibliothèque standard uniquement : ce module est dans l'image du filtre."""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import os
import socket
import struct
import threading
import time
from collections.abc import Callable, Iterable
from typing import Any, Optional
from urllib.parse import urlsplit

from ocular_logging import get_logger
from ocular_settings import dns_watch_enabled, egress_socket

log = get_logger("dns")

EVERY_S = 10.0             # entre deux sondes, tant que tout va bien
RETRY_S = 2.0
LOST_S = 15.0              # au-delà d'une coupure de Wi-Fi ou d'un VPN qui se connecte
NEVER_SEEN_S = 60.0        # jamais vu vivant : repartir ne servira peut-être à rien
_PROBE_S = 6.0             # Docker laisse 4 s à un serveur avant de passer au suivant

# Codes de sortie (`EX_TEMPFAIL`), d'un conteneur de capture et d'un service.
EXIT_DNS_UNREACHABLE = 75

_SERVFAIL = 2

# Réponse du filtre à une page quand il n'atteint plus aucun serveur DNS. Le relais s'y fie :
# le filtre est seul à pouvoir l'écrire.
DNS_LOST = b"HTTP/1.1 502 DNS Unreachable\r\n"


class DnsUnreachable(RuntimeError):
    """Le filtre de sortie ne résout plus aucun nom : la page n'a pas pu s'ouvrir."""


def servers(path: str = "/etc/resolv.conf") -> list[tuple[str, int]]:
    try:
        with open(path, encoding="utf-8", errors="replace") as conf:
            fields = [line.split() for line in conf]
    except OSError:
        return []
    return [(f[1], 53) for f in fields if len(f) > 1 and f[0] == "nameserver"][:3]


def _answers(server: tuple[Any, ...], timeout: float) -> bool:
    ident = os.urandom(2)
    # Serveurs de la racine : aucun nom de site ne sort, et tout serveur sait répondre.
    question = ident + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + b"\0" + struct.pack("!2H", 2, 1)
    try:
        family, kind, proto, _, address = socket.getaddrinfo(
            server[0], server[1], type=socket.SOCK_DGRAM, flags=socket.AI_NUMERICHOST)[0]
        with socket.socket(family, kind, proto) as sock:
            sock.settimeout(timeout)
            sock.connect(address)           # n'accepte que ses réponses
            sock.send(question)
            answer = sock.recv(4096)
    except OSError:
        return False
    # Docker répond SERVFAIL quand il n'atteint aucun serveur. Un refus, lui, vient d'un vivant.
    return len(answer) >= 12 and answer[:2] == ident and answer[3] & 15 != _SERVFAIL


def probe(timeout: float = _PROBE_S, asked: Optional[Iterable[tuple[Any, ...]]] = None) -> bool:
    """Un des serveurs DNS de ce conteneur répond-il ? Bloquant."""
    return any(_answers(server, timeout) for server in (servers() if asked is None else asked))


class DnsHealth:
    """Ce que `egress` sait de son DNS."""

    def __init__(self, ask: Callable[[], bool] = probe, clock: Callable[[], float] = time.monotonic) -> None:
        self._ask, self._clock = ask, clock
        self._lock = asyncio.Lock()
        self._checked: Optional[float] = None
        self._resolved = float("-inf")          # dernière preuve de vie
        self._down_since: Optional[float] = None

    @property
    def alive(self) -> bool:
        return self._down_since is None

    @property
    def lost(self) -> bool:
        """En panne depuis assez longtemps pour qu'un redémarrage soit la bonne réponse."""
        if self._down_since is None:
            return False
        seen = self._resolved != float("-inf")
        return self._clock() - self._down_since >= (LOST_S if seen else NEVER_SEEN_S)

    def seen(self) -> None:
        """Un nom vient d'être résolu, pour une page ou pour la sonde."""
        self._resolved = self._clock()
        self._down_since = None

    async def check(self, max_age: float = RETRY_S) -> bool:
        """Sonde, ou redonne une réponse de moins de `max_age` secondes. Une page peut le
        demander en boucle : une seule sonde à la fois."""
        async with self._lock:
            started = self._clock()
            if self._checked is None or started - self._checked >= max_age:
                if await asyncio.to_thread(self._ask):
                    self.seen()
                elif self._resolved < started and self._down_since is None:
                    self._down_since = started
                self._checked = self._clock()
        return self.alive


def filter_resolves(path: str, timeout: float = _PROBE_S + 2) -> Optional[bool]:
    """Le filtre de sortie, à l'autre bout du socket `path`, résout-il les noms ? `None` :
    il ne le dit pas (absent, en plein redémarrage, saturé). Bloquant."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(path)
            sock.sendall(b"GET /dns HTTP/1.1\r\n\r\n")
            status = sock.recv(64).split(b" ")[1:2]
    except OSError:
        return None
    return {b"204": True, b"503": False}.get(status[0]) if status else None


def is_name(host: Optional[str]) -> bool:
    """Un nom à résoudre, et non une adresse."""
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(host or "")
        return False
    return bool(host)


def needs_dns(url: str) -> bool:
    """Ouvrir `url` demande-t-il de résoudre un nom ?"""
    try:
        return is_name(urlsplit(url).hostname)
    except ValueError:
        return False


def watch_own_dns(path: str, leave: Callable[[], None], own: Callable[[], bool] = probe,
                  shared: Callable[[str], Optional[bool]] = filter_resolves,
                  sleep: Callable[[float], None] = time.sleep,
                  clock: Callable[[], float] = time.monotonic) -> None:
    """Appelle `leave` quand ce service ne résout plus rien alors que le filtre, reparti
    depuis, y arrive. Rend la main ensuite."""
    started, misses, seen = clock(), 0, False
    while True:
        sleep(RETRY_S if misses else EVERY_S)
        if own():
            misses, seen = 0, True
            continue
        misses = misses + 1 if shared(path) else 0
        # Jamais vu vivant : la configuration DNS de ce service est peut-être en cause.
        if misses >= 2 and (seen or clock() - started >= NEVER_SEEN_S):
            log.warning("dns unreachable from this service but not from egress: restarting")
            return leave()


def start_watch(leave: Callable[[], None]) -> None:
    """Surveille le DNS de ce service, s'il a un filtre à qui comparer."""
    path = egress_socket()
    if path and dns_watch_enabled():
        threading.Thread(target=watch_own_dns, args=(path, leave), daemon=True, name="ocular-dns").start()
