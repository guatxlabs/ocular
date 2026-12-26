# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Les requêtes d'une page selon le journal réseau de Firefox (`MOZ_LOG`).

Playwright n'annonce aucune requête d'un worker sous Firefox. Interroger le worker ne suffit
pas : fermé aussitôt sa requête faite, il ne répond plus, et l'adresse était perdue. Le
navigateur, lui, écrit chaque requête au moment où il l'envoie, adresse complète comprise en
HTTPS. La page ne peut ni l'empêcher ni y écrire.

Le journal passe par un tube, jamais par un fichier : il contient les cookies de la page."""
from __future__ import annotations

import asyncio
import contextlib
import fcntl
import os
import re
import shutil
import tempfile
import termios
import threading
import time
from collections import OrderedDict, deque
from typing import TYPE_CHECKING, NamedTuple, Optional

from engine.wrapper import NetworkCapture, Recent, _max_url_bytes, request_key
from ocular_logging import get_logger

if TYPE_CHECKING:
    from engine.egress_relay import ContactedHosts

log = get_logger("request-journal")

# `sync` : sans lui, les dernières lignes attendent dans la mémoire du navigateur.
_MODULES = "sync,nsHttp:4"
_NAME = "m"
_READ = 1 << 16
_PIPE_BYTES = 1 << 20
_MAX_LINE = 2 << 20             # Firefox refuse une adresse de plus d'un Mio
_MAX_CHANNELS = 20_000
_MAX_WAITING = 5_000            # requêtes d'une page pas encore relevées
_MAX_WAITING_CHARS = 8 << 20
_MAX_KNOWN = 50_000
_MAX_WORKERS = 500
_MAX_METHOD = 32
# Délai laissé au navigateur pour annoncer lui-même une requête.
_SETTLED_S = 1.0
_CATCH_UP_S = 2.0

_POINTER = rb"(?:\[this=)?([0-9a-f]+)"
_CREATED = re.compile(rb"nsHttpChannel::Init " + _POINTER)
_OPENED = re.compile(rb"nsHttpChannel::AsyncOpen " + _POINTER)
_PAGE = re.compile(rb"NS_CompareLoadInfoAndLoadContext - loadInfo: (\d+),")
_SENDING = re.compile(rb"nsHttpChannel " + _POINTER + rb" created nsHttpTransaction")
_GONE = re.compile(rb"Destroying nsHttpChannel " + _POINTER)
# Relais emprunté, puis page ; `P` : par un proxy. En HTTPS, l'hôte demandé vient AVANT le relais : la page le choisit.
_ROUTE = re.compile(rb"TlsHandshaker::SetupSSL \w+ caps=\w+ P\S*?\[tlsflags\w+\]"
                    rb"(?:127\.0\.0\.1:(\d+)\[|\S+ \(http:127\.0\.0\.1:(\d+)\)).*\^userContextId=(\d+)")
_WORKER_CODE = {"worker", "sharedworker", "serviceworker"}


class _Sent(NamedTuple):
    at: float
    url: str
    method: str
    kind: str
    initiator: Optional[str]
    key: int


class _Waiting:
    """Requêtes d'une page, une fois chacune, en attente d'être relevées."""

    def __init__(self) -> None:
        self.sent: deque[_Sent] = deque()
        self.chars = 0
        self.lost = 0
        self._known = Recent(_MAX_KNOWN)
        self._workers: dict[int, str] = {}          # adresses de code de worker

    def origin(self, wanted: str, url: str, referer: str) -> tuple[str, Optional[str]]:
        """`(type, qui l'a demandée)`. Un script que Playwright n'a pas annoncé est un
        `importScripts` ; pour le reste, seule la provenance désigne un worker."""
        if wanted in _WORKER_CODE and len(self._workers) < _MAX_WORKERS:
            self._workers[request_key("", url)] = url[:_max_url_bytes() + 1]
        worker = self._workers.get(request_key("", referer)) if referer else None
        if worker or wanted in _WORKER_CODE or wanted == "script":
            return "worker", worker
        return ("other" if wanted in ("", "empty") else wanted), None

    def add(self, sent: _Sent) -> None:
        repeated = sent.key in self._known
        self._known.add(sent.key)
        if repeated:
            return
        self.sent.append(sent)
        self.chars += len(sent.url)
        # La dernière est celle qui compte : inonder d'abord ne la cache pas.
        while len(self.sent) > _MAX_WAITING or self.chars > _MAX_WAITING_CHARS:
            self.chars -= len(self.sent.popleft().url)
            self.lost += 1

    def take(self, before: float) -> tuple[list[_Sent], int]:
        out = []
        while self.sent and self.sent[0].at <= before:
            out.append(self.sent.popleft())
            self.chars -= len(out[-1].url)
        lost, self.lost = self.lost, 0
        return out, lost


class RequestJournal:
    """Journal d'UN navigateur. Un fil le lit sans relâche : tube plein, Firefox s'arrêterait."""

    def __init__(self) -> None:
        self.heard = False                  # le navigateur y a écrit au moins une fois
        self.unplaced = 0                   # requêtes dont le début est inconnu
        self._folder = tempfile.mkdtemp(prefix="journal-")
        reading, self._writing = os.pipe()
        with contextlib.suppress(OSError):
            fcntl.fcntl(reading, fcntl.F_SETPIPE_SZ, _PIPE_BYTES)
        os.symlink(f"/proc/{os.getpid()}/fd/{self._writing}", os.path.join(self._folder, f"{_NAME}.moz_log"))
        # Les autres processus du navigateur créeraient chacun leur fichier, cookies compris.
        os.chmod(self._folder, 0o500)
        self._lock = threading.Lock()
        self._pages: dict[int, int] = {}                    # port du relais -> page
        self._waiting: dict[int, _Waiting] = {}
        self._unfiltered = 0
        self._channels: OrderedDict[bytes, list] = OrderedDict()      # canal -> [page, adresse]
        self._created: Optional[bytes] = None
        self._opened: Optional[bytes] = None
        self._sending: Optional[bytes] = None
        self._request: Optional[list[bytes]] = None
        self._got = self._handled = 0
        self._reading: Optional[int] = reading
        threading.Thread(target=self._follow, args=(reading,), name="request-journal", daemon=True).start()

    def env(self) -> dict[str, str]:
        """Environnement du navigateur à lancer."""
        return {**os.environ, "MOZ_LOG": _MODULES, "MOZ_LOG_FILE": os.path.join(self._folder, _NAME)}

    def close(self) -> None:
        """Une fois le navigateur arrêté : le fil s'achève quand plus personne n'écrit."""
        if self._writing >= 0:
            os.close(self._writing)
            self._writing = -1
            os.chmod(self._folder, 0o700)
            shutil.rmtree(self._folder, ignore_errors=True)

    def page(self, port: Optional[int]) -> PageJournal:
        """La page qui sort par le relais `port`. `None` : aucun filtre, donc aucun relais, et
        rien ne distingue deux pages ; seule, elle n'a pas à l'être."""
        self._unfiltered += port is None
        return PageJournal(self, port)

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
                if not too_long:
                    try:
                        self._line(line)
                    except Exception as exc:  # noqa: BLE001 - ce fil arrêté, le navigateur se fige
                        log.warning("journal line failed err=%s", type(exc).__name__)
                too_long = False
            if len(rest) > _MAX_LINE:
                rest, too_long = b"", True
            self._handled += len(data)
        self._reading = None
        os.close(reading)

    def _line(self, line: bytes) -> None:
        head, _, text = line.partition(b"/nsHttp ")
        if not head.startswith(b"[Parent "):
            return
        self.heard = True
        if b": Main Thread]" in head:
            self._main_line(text)
        elif text.startswith(b"TlsHandshaker::SetupSSL") and (route := _ROUTE.match(text)):
            with self._lock:
                self._pages.setdefault(int(route[1] or route[2]), int(route[3]))

    def _main_line(self, text: bytes) -> None:
        if self._request is not None:
            if text == b"]":
                self._emit(self._request)
                self._request = self._sending = None
            else:
                self._request.append(text)
        elif text.startswith(b"nsHttpChannel"):
            if found := _CREATED.match(text):
                self._created = found[1]
                self._channels[found[1]] = [None, b""]
                if len(self._channels) > _MAX_CHANNELS:
                    self._channels.popitem(last=False)
            elif found := _OPENED.match(text):
                self._opened = found[1]
            elif found := _SENDING.match(text):
                self._sending = found[1]
        elif text.startswith(b"uri=") and self._created:
            self._channels[self._created][1] = text[4:]
            self._created = None
        elif self._opened and (found := _PAGE.match(text)):
            if self._opened in self._channels:
                self._channels[self._opened][0] = int(found[1])
            self._opened = None
        elif text == b"http request [" and self._sending:
            self._request = []
        elif found := _GONE.match(text):
            self._channels.pop(found[1], None)

    def _emit(self, lines: list[bytes]) -> None:
        channel = self._channels.get(self._sending or b"")
        if channel is None or not channel[1]:
            self.unplaced += 1
            return
        page, address = channel
        if not page:                    # le navigateur, pour lui-même : mises à jour, modules
            return
        url = address.decode("utf-8", "replace")
        method = lines[0].split()[0][:_MAX_METHOD].decode("latin-1") if lines and lines[0].split() else ""
        wanted, referer, socket = "", "", False
        for line in lines[1:]:
            name, _, value = line.strip().partition(b": ")
            if name == b"Sec-Fetch-Dest":
                wanted = value.decode("latin-1")
            elif name == b"Referer":
                referer = value.decode("latin-1")
            elif name == b"Upgrade" and value == b"websocket":
                socket = True
        if socket:
            url = "ws" + url.removeprefix("http")
        with self._lock:
            waiting = self._waiting.setdefault(page, _Waiting())
            kind, initiator = waiting.origin(wanted, url, referer)
            waiting.add(_Sent(time.monotonic(), url[:_max_url_bytes() + 1], method, "websocket" if socket else kind,
                              initiator, request_key(method, url)))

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

    def _page_of(self, port: Optional[int]) -> Optional[int]:
        if port is not None:
            return self._pages.get(port)
        return next(iter(self._waiting)) if self._unfiltered == 1 and len(self._waiting) == 1 else None

    def take(self, port: Optional[int], before: float) -> tuple[list[_Sent], int]:
        with self._lock:
            page = self._page_of(port)
            waiting = self._waiting.get(page) if page is not None else None
            return waiting.take(before) if waiting else ([], 0)


class PageJournal:
    def __init__(self, journal: RequestJournal, port: Optional[int]) -> None:
        self._journal, self._port = journal, port
        self._overflowed = False

    async def take(self, min_age: float) -> tuple[list[_Sent], int]:
        if not min_age:                 # sinon, ce qui n'est pas encore lu est trop frais
            await self._journal.catch_up()
        sent, lost = self._journal.take(self._port, time.monotonic() - min_age)
        self._overflowed |= lost > 0
        return sent, lost

    def readable(self, went_out: bool) -> bool:
        """Faux si le journal est resté muet, a débordé, ou ignore une page pourtant sortie."""
        journal = self._journal
        if not journal.heard or journal.unplaced or self._overflowed:
            return False
        return self._port is None or not went_out or journal._page_of(self._port) is not None


async def list_unreported(capture: NetworkCapture, contacts: ContactedHosts, wait: bool = True) -> bool:
    """Ajoute au relevé les requêtes parties sans que le navigateur les annonce. Faux si le
    journal est illisible : la page a pu demander ce qu'on ignore.

    `wait` : attendre qu'une requête toute fraîche ait eu le temps d'être annoncée. Sinon, elle
    reste pour l'appel suivant."""
    if contacts.journal is None:
        return True
    sent, lost = await contacts.journal.take(0 if wait else _SETTLED_S)
    fresh = [s.at for s in sent if not capture.reported(s.key)]
    if fresh and (left := max(fresh) + _SETTLED_S - time.monotonic()) > 0:
        await asyncio.sleep(left)
    # Une vérification préalable n'est qu'un détail de la requête qui la suit : seule, elle dit une
    # tentative que le site d'arrivée a refusée.
    for s in sorted(sent, key=lambda s: s.method == "OPTIONS"):
        if entry := capture.complete(s.url, s.method, s.kind, s.key, s.initiator):
            contacts.confirmed.append(entry)
    kept = {id(entry) for entry in capture.network}
    contacts.confirmed = [entry for entry in contacts.confirmed if id(entry) in kept]
    capture.dropped_network += lost
    return contacts.journal.readable(contacts.went_out)
