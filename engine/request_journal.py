# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Les requêtes d'une page selon le navigateur lui-même.

Playwright n'annonce aucune requête d'un worker sous Firefox. Interroger le worker ne suffit
pas : fermé aussitôt sa requête faite, il ne répond plus. Un observateur posé dans le navigateur
(`runner_recon/request_observer.js`) dit donc chaque requête au moment où elle part, avec son
adresse complète et ce qu'elle envoie, HTTPS compris. La page ne peut ni l'empêcher ni y écrire.

Tout passe par un tube, jamais par un fichier. Sous Chromium, même usage : `engine.shared_workers`."""
from __future__ import annotations

import asyncio
import contextlib
import fcntl
import json
import os
import termios
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Any, NamedTuple, Optional

from engine.received import MOST_BYTES, Received
from engine.wrapper import NetworkCapture, Recent, _max_post_data_bytes, _max_url_bytes, request_key
from ocular_logging import get_logger

if TYPE_CHECKING:
    from engine.egress_relay import ContactedHosts

log = get_logger("request-journal")

_READ = 1 << 16
_PIPE_BYTES = 1 << 20
_MAX_LINE = 2 << 20             # Firefox refuse une adresse de plus d'un Mio
_MAX_WAITING = 5_000            # requêtes d'une page pas encore relevées
_MAX_WAITING_CHARS = 8 << 20
_MAX_KNOWN = 50_000
_MAX_WORKERS = 500
_MAX_METHOD = 32
# Délai laissé au navigateur pour annoncer lui-même une requête.
_SETTLED_S = 1.0
_CATCH_UP_S = 2.0
_WORKER_CODE = {"worker", "sharedworker", "serviceworker"}


class Sent(NamedTuple):
    at: float                   # 0 : le navigateur ne l'annoncera pas, inutile d'attendre
    url: str
    method: str
    kind: str
    initiator: Optional[str]
    key: int
    body: Optional[str]
    unread: bool                # elle envoyait quelque chose qu'on n'a pas pu lire


def _size(sent: Sent) -> int:
    return len(sent.url) + len(sent.body or "")


class Waiting:
    """Requêtes d'une page, une fois chacune, en attente d'être relevées."""

    def __init__(self) -> None:
        self.sent: deque[Sent] = deque()
        self.chars = 0
        self.lost = 0
        self.seen = False
        self.received = Received()
        self._known = Recent(_MAX_KNOWN)
        self._workers: dict[int, str] = {}          # adresses de code de worker

    def origin(self, wanted: str, url: str, asker: str, from_worker: bool) -> tuple[str, Optional[str]]:
        """`(type, qui l'a demandée)`. Un script que Playwright n'a pas annoncé est un
        `importScripts`. `asker` : le document ou le code de worker qui demande."""
        if wanted in _WORKER_CODE and len(self._workers) < _MAX_WORKERS:
            self._workers[request_key("", url)] = url[:_max_url_bytes() + 1]
        worker = self._workers.get(request_key("", asker)) if asker else None
        if worker or from_worker or wanted in _WORKER_CODE or wanted == "script":
            return "worker", worker
        return ("other" if wanted in ("", "empty") else wanted), None

    def add(self, sent: Sent) -> None:
        self.seen = True
        repeated = sent.key in self._known
        self._known.add(sent.key)
        if repeated:
            return
        self.sent.append(sent)
        self.chars += _size(sent)
        # La dernière est celle qui compte : inonder d'abord ne la cache pas.
        while len(self.sent) > _MAX_WAITING or self.chars > _MAX_WAITING_CHARS:
            self.chars -= _size(self.sent.popleft())
            self.lost += 1

    def take(self, before: float) -> tuple[list[Sent], int]:
        out = []
        while self.sent and self.sent[0].at <= before:
            out.append(self.sent.popleft())
            self.chars -= _size(out[-1])
        lost, self.lost = self.lost, 0
        return out, lost


class RequestJournal:
    """Ce que dit l'observateur d'UN navigateur. Un fil le lit sans relâche : tube plein, Firefox s'arrêterait."""

    def __init__(self) -> None:
        self.heard = False                  # l'observateur s'est annoncé
        self.unplaced = 0                   # requêtes qu'on ne sait pas lire, ou d'aucune page connue
        reading, self._writing = os.pipe()
        with contextlib.suppress(OSError):
            fcntl.fcntl(reading, fcntl.F_SETPIPE_SZ, _PIPE_BYTES)
        self._lock = threading.Lock()
        self._waiting: dict[int, Waiting] = {}              # port du relais -> requêtes
        self._ports: dict[int, int] = {}                    # contexte de la page -> port de son relais
        self._unfiltered = 0
        self._got = self._handled = 0
        self._reading: Optional[int] = reading
        threading.Thread(target=self._follow, args=(reading,), name="request-journal", daemon=True).start()

    def env(self) -> dict[str, str]:
        """Environnement du navigateur à lancer."""
        # Un octet de plus que gardé : la coupe se voit.
        return {**os.environ, "OCULAR_REQUEST_JOURNAL": f"/proc/{os.getpid()}/fd/{self._writing}",
                "OCULAR_REQUEST_JOURNAL_BODY": str(_max_post_data_bytes() + 1),
                "OCULAR_REQUEST_JOURNAL_RECEIVED": str(MOST_BYTES)}

    def close(self) -> None:
        """Une fois le navigateur arrêté : le fil s'achève quand plus personne n'écrit."""
        if self._writing >= 0:
            os.close(self._writing)
            self._writing = -1

    def page(self, port: Optional[int]) -> PageJournal:
        """La page qui sort par le relais `port`. `None` : aucun filtre, donc aucun relais, et
        rien ne distingue deux pages ; seule, elle n'a pas à l'être."""
        self._unfiltered += port is None
        with self._lock:
            self._waiting.setdefault(port or 0, Waiting())
        return PageJournal(self, port or 0)

    # -- lecture, dans le fil --------------------------------------------------

    def _follow(self, reading: int) -> None:
        rest, too_long = b"", False
        while True:
            try:
                data = os.read(reading, _READ)
            except OSError:
                data = b""
            if not data:
                break
            self._got += len(data)
            *lines, rest = (rest + data).split(b"\n")
            for line in lines:
                try:
                    if too_long:
                        raise ValueError("line too long")
                    self._line(json.loads(line))
                except Exception as exc:  # noqa: BLE001 - ce fil arrêté, le navigateur se fige
                    self.unplaced += 1
                    log.warning("journal line failed err=%s", type(exc).__name__)
                too_long = False
            if len(rest) > _MAX_LINE:
                rest, too_long = b"", True
            self._handled += len(data)
        self._reading = None
        os.close(reading)

    def _line(self, said: dict[str, Any]) -> None:
        if "start" in said:
            self.heard = True
            return
        url, method = str(said["url"]), str(said["method"])[:_MAX_METHOD]
        body = said["body"].encode("latin-1").decode("utf-8", "replace") if "body" in said else None
        unread = "unread" in said
        if said["socket"]:
            url = "ws" + url.removeprefix("http")
        with self._lock:
            # Une page qui se ferme sort par le relais commun ; son contexte, lui, ne change pas.
            if said["port"] in self._waiting:
                self._ports.setdefault(said["page"], said["port"])
            waiting = self._waiting[self._ports[said["page"]]]
            if "received" in said:
                waiting.received.add(url, said["body"].encode("latin-1"), said["origin"] or None, int(said["received"]), bool(said["binary"]))
                return
            kind, initiator = waiting.origin(said["dest"], url, said["origin"], said["worker"])
            waiting.add(Sent(time.monotonic(), url[:_max_url_bytes() + 1], method, "websocket" if said["socket"] else kind,
                             initiator, request_key(method, url, body, unread), body, unread))

    # -- relevé, dans la boucle ------------------------------------------------

    async def catch_up(self) -> None:
        """Attend que tout ce que le navigateur a déjà écrit soit lu."""
        quiet, deadline = 0, time.monotonic() + _CATCH_UP_S
        while quiet < 2 and time.monotonic() < deadline:
            quiet = quiet + 1 if self._is_idle() else 0
            await asyncio.sleep(0.01)

    def _is_idle(self) -> bool:
        reading = self._reading
        if reading is None:
            return True
        try:
            left = int.from_bytes(fcntl.ioctl(reading, termios.FIONREAD, bytes(4)), "little")
        except OSError:
            return True
        return not left and self._got == self._handled

    def take(self, port: int, before: float) -> tuple[list[Sent], int]:
        if not port and self._unfiltered > 1:
            return [], 0
        with self._lock:
            return self._waiting[port].take(before)

    def pour_received(self, port: int, into: Received) -> None:
        with self._lock:
            self._waiting[port].received.pour_into(into)

    def saw(self, port: int) -> bool:
        return self._waiting[port].seen


class PageJournal:
    def __init__(self, journal: RequestJournal, port: int) -> None:
        self._journal, self._port = journal, port
        self._overflowed = False

    async def opened(self, _page: Any) -> None:
        """Rien à faire : le relais suffit à reconnaître la page."""

    async def take(self, min_age: float) -> tuple[list[Sent], int]:
        if not min_age:                 # sinon, ce qui n'est pas encore lu est trop frais
            await self._journal.catch_up()
        sent, lost = self._journal.take(self._port, time.monotonic() - min_age)
        self._overflowed |= lost > 0
        return sent, lost

    def pour_received(self, into: Received) -> None:
        self._journal.pour_received(self._port, into)

    def readable(self, went_out: bool) -> bool:
        """Faux si le journal est resté muet, a débordé, ou ignore une page pourtant sortie."""
        journal = self._journal
        if not journal.heard or journal.unplaced or self._overflowed:
            return False
        return not went_out or journal.saw(self._port)


async def list_unreported(capture: NetworkCapture, contacts: ContactedHosts, wait: bool = True) -> bool:
    """Ajoute au relevé les requêtes parties sans que le navigateur les annonce. Faux si le
    journal est illisible, ou un contenu : la page a pu envoyer ce qu'on ignore. Attend aussi les contenus que le
    navigateur rend à part (`engine.sent_bodies`).

    `wait` : attendre qu'une requête toute fraîche ait eu le temps d'être annoncée. Sinon, elle
    reste pour l'appel suivant."""
    if wait:
        await capture.bodies_read()
    if contacts.journal is None:
        return not capture.unread_sends
    sent, lost = await contacts.journal.take(0 if wait else _SETTLED_S)
    contacts.journal.pour_received(capture.received)
    fresh = [s.at for s in sent if not capture.reported(s.key)]
    if fresh and (left := max(fresh) + _SETTLED_S - time.monotonic()) > 0:
        await asyncio.sleep(left)
    # Une vérification préalable n'est qu'un détail de la requête qui la suit : seule, elle dit une
    # tentative que le site d'arrivée a refusée.
    for s in sorted(sent, key=lambda s: s.method == "OPTIONS"):
        if entry := capture.complete(s.url, s.method, s.kind, s.key, s.initiator, s.body, s.unread):
            contacts.confirmed.append(entry)
    kept = {id(entry) for entry in capture.network}
    contacts.confirmed = [entry for entry in contacts.confirmed if id(entry) in kept]
    capture.dropped_network += lost
    return contacts.journal.readable(contacts.went_out) and not capture.unread_sends
