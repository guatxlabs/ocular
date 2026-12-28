# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Où part vraiment un mot de passe ? Un script peut ne changer la destination d'un formulaire qu'à
l'envoi, et la cacher à toute lecture de son code. On remplit donc le formulaire et on l'envoie.

Rien ne sort : la page est d'abord coupée du réseau, hors du navigateur (`EgressRelay.cut`). Sa
requête échoue, mais elle a dit où elle allait. Les valeurs sont fausses, et tirées au hasard.

Un champ que quelqu'un verrait est essayé jusqu'au bout, ou compté comme non lu : la page n'est alors
plus « benign ». Elle ne gagne rien à se figer ni à multiplier les champs.

À faire en DERNIER : la page en sort changée, et ce qu'elle tente alors n'est pas ce qu'elle a fait."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import secrets
import string
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, NamedTuple, Optional, Union

from engine import sent_bodies
from engine.request_journal import PageJournal
from engine.same_site import base_of, leaves_site
from engine.shared_workers import PageSharedWorkers
from engine.wrapper import NetworkCapture
from runner_recon.observe import MAX_FRAMES, MAX_POPUPS, SOURCE_CHARS

TRIAL_S = 14.0               # en tout
_MAX_TRIES = 3              # mots de passe essayés dans une page
_MAX_FIELDS = 6
_ACT_S = 1.5                # remplir un champ
_CLICK_S = 0.6              # au-delà, le bouton est recouvert
_ANSWER_S = 1.0             # ce que la page met à envoyer
_REST_S = 0.4               # un second envoi suit souvent le premier : le voleur, puis le vrai site
_MAX_SENT = 100
_MAX_SEEN = 20
_SETTLE_S = 0.1             # ce que le navigateur met à annoncer un WebSocket
_JOURNAL_S = 3.0
_MAX_REPLIES = 5
_MAX_WORKERS = 20
_LATE_S = 2.0               # de plus, si la page est restée là
_SENT_TO = ("http://", "https://", "ws://", "wss://")
_FIRST = ("camille", "julie", "thomas", "nicolas", "sarah", "laura", "david", "emma", "lucas", "marie")
_LAST = ("martin", "bernard", "petit", "robert", "moreau", "simon", "garcia", "roux", "fournier", "girard")
_MAILS = ("gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com")

# Les champs à remplir avec un mot de passe : ceux de son formulaire, sinon de la page.
_FIELDS_JS = """(password, most) => [...(password.form || password.getRootNode()).querySelectorAll('input')].filter((i) =>
  i !== password && !i.disabled && !i.readOnly && i.getClientRects().length
  && (['text', 'email', 'tel', 'password'].includes(i.type) ? !i.value : i.type === 'checkbox' && i.required && !i.checked))
  .slice(0, most)"""
# Ce sur quoi on cliquerait ensuite : un bouton d'envoi, sinon un bouton qui dit quelque chose (celui
# qui montre le mot de passe n'est qu'une icône), sinon ce que la page a déguisé en bouton.
_BUTTONS_JS = """(password) => {
  const inside = password.form || password.getRootNode();
  const after = (el) => password.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING && el.getClientRects().length;
  const clear = (el) => !el.checkVisibility || el.checkVisibility({opacityProperty: true, visibilityProperty: true});
  const find = (what) => [...inside.querySelectorAll(what)].filter(after);
  const says = (el) => (el.innerText || el.value || '').trim().length > 1;
  const pointed = (el) => says(el) && el.innerText.length < 40 && getComputedStyle(el).cursor === 'pointer';
  const all = [...new Set([
    ...find('button[type=submit], button:not([type]), input[type=submit], input[type=image]').filter((el) => el.type !== 'button'),
    ...find('button, input[type=button], [role=button]').filter(says),
    ...find('[onclick], div, span, a:not([href]), a[href^="#"], a[href^="javascript:"]').slice(0, 300).filter(pointed),
  ])];
  // Un bouton transparent se clique aussi, souvent posé sur l'image d'une vraie page.
  return [...all.filter(clear), ...all.filter((el) => !clear(el))].slice(0, 3);
}"""

# Coupée du réseau, la page n'ouvre plus de WebSocket, et n'enverrait donc rien : on lui fait croire
# qu'il s'ouvre, et `send` nous parle à la place du serveur. Rend de quoi relever ce qui a été dit.
# Firefox nous évalue à part de la page, avec des fonctions qu'elle n'a pas pu truquer : ce qu'on
# change n'est vu d'elle que posé chez elle (`wrappedJSObject`).
# `replies` : ce que chaque serveur avait dit en premier pendant la capture. Beaucoup de pages ne parlent
# qu'après lui ; il le leur redit. S'exécute aussi dans un worker, qui n'a pas de `window`.
# Le constructeur est un `Proxy` de la page elle-même : sous Firefox, elle peut appeler une fonction à
# nous, mais ni la construire ni lire un de nos objets.
_SOCKETS_JS = """(replies) => {
  const theirs = (object) => object.wrappedJSObject || object;
  const place = typeof window === 'undefined' ? globalThis : window;
  const Native = place.WebSocket, own = Native.prototype, write = JSON.stringify, soon = setTimeout, Read = Response, Said = Event, Told = MessageEvent;
  const {getOwnPropertyDescriptor: described, defineProperty: define} = Object, make = Reflect.construct;
  const address = described(own, 'url').get, state = described(own, 'readyState').get;
  const waiting = new WeakSet(), closed = new WeakSet();
  let said = [], size = 0, lost = false;
  const keep = (url, text, opened) => {
    size += url.length + text.length;
    if (size > 2000000) lost = true; else said[said.length] = [url, text, !!opened];
  };
  const posed = {
    readyState() { state.call(this); return closed.has(this) ? 3 : waiting.has(this) ? 0 : 1; },
    close() { address.call(this); closed.add(this); },
    send(data) {
      const url = address.call(this);
      if (typeof data === 'string') keep(url, data);
      else new Read(data).text().then((text) => keep(url, text), () => { lost = true; });
    },
  };
  const page = theirs(place), trap = new page.Object();
  trap.construct = (target, given, asked) => {
    const socket = make(target, given, asked);
    keep(address.call(socket), '', true);
    waiting.add(socket);
    for (const end of ['error', 'close']) socket.addEventListener(end, (e) => e.stopImmediatePropagation());
    const answers = replies[address.call(socket).split('?')[0]] || [];
    const answer = (next) => {
      if (closed.has(socket) || next === answers.length) return;
      socket.dispatchEvent(new Told('message', {data: answers[next]}));
      soon(() => answer(next + 1), 20);
    };
    soon(() => {
      waiting.delete(socket);
      if (!closed.has(socket)) socket.dispatchEvent(new Said('open'));
      soon(() => answer(0), 20);
    }, 60);
    return socket;
  };
  const Socket = new page.Proxy(theirs(Native), trap);
  define(theirs(own), 'readyState', {get: posed.readyState, configurable: true, enumerable: true});
  for (const name of ['close', 'send']) define(theirs(own), name, {value: posed[name], configurable: true, enumerable: true, writable: true});
  define(theirs(own), 'constructor', {value: Socket, configurable: true, writable: true});
  define(theirs(place), 'WebSocket', {value: Socket, configurable: true, writable: true});
  const there = () => theirs(place).WebSocket === Socket && described(theirs(own), 'send').value === posed.send;
  return () => { const told = write([said, lost || !there()]); said = []; lost = false; size = 0; return told; };
}"""


class Sent(NamedTuple):
    source: Optional[str]       # document d'où il part ; `None` : le principal
    place: str                  # l'adresse de celui-ci
    url: str
    method: str


class Before(NamedTuple):
    """Les WebSocket de la page avant l'essai, par adresse sans ses paramètres."""
    joined: frozenset[str] = frozenset()
    replies: Mapping[str, Sequence[str]] = {}


def before(capture: NetworkCapture) -> Before:
    replies: dict[str, list[str]] = {}
    ended = set()                   # la suite n'aurait plus de sens sans ce qui manque
    for message in capture.received.kept():
        url = _bare(message["url"])
        if message["binary"] or message["truncated_fields"] or len(replies.get(url, ())) == _MAX_REPLIES:
            ended.add(url)
        if url not in ended:
            replies.setdefault(url, []).append(message["text"])
    # La requête d'un WebSocket se dit `http`, sa connexion `ws`.
    return Before(frozenset(as_web(_bare(entry["url"])) for entry in capture.network
                            if entry.get("resource_type") == "websocket"), replies)


class Tried(NamedTuple):
    sent: tuple[Sent, ...] = ()
    unread: int = 0             # champs qu'on n'a pas pu essayer, envois qu'on n'a pas pu lire


def _forms_of(secret: str) -> tuple[str, ...]:
    """Ce qu'il reste de `secret` dans un envoi : tel quel, en hexadécimal, ou en base64, où il
    s'écrit de trois façons selon ce qui le précède."""
    raw = secret.encode()
    shifted = (base64.b64encode(b"\0" * shift + raw).decode()[4 if shift else 0:].rstrip("=")[:-2] for shift in range(3))
    return (secret, raw.hex(), *shifted)


def _login() -> str:
    return f"{secrets.choice(_FIRST)}.{secrets.choice(_LAST)}{secrets.randbelow(100)}@{secrets.choice(_MAILS)}"


def _password() -> tuple[str, str]:
    """Ce qu'on tape, et ce qu'on y reconnaîtra. Rien de fixe : ce code est public, et une page qui
    reconnaîtrait l'essai se tiendrait tranquille. Le reste est ce qu'exigent celles qui en vérifient la forme."""
    letters = string.ascii_letters + string.digits
    while True:
        secret = "".join(secrets.choice(letters) for _ in range(10 + secrets.randbelow(4)))
        if any(c.islower() for c in secret) and any(c.isupper() for c in secret) and any(c.isdigit() for c in secret):
            mark = secrets.choice("!?*$")       # pas de `#` : dans une adresse, la suite ne partirait pas
            return secrets.choice((secret + mark, mark + secret)), secret


def carries(secret: str, text: str) -> bool:
    folded = text.lower()
    return any(form.lower() in folded for form in _forms_of(secret))


async def _body(request: Any) -> Optional[str]:
    """`None` : illisible."""
    try:
        raw = request.post_data_buffer
    except Exception:  # noqa: BLE001 - selon le navigateur, un contenu qui n'est pas du texte
        return None
    text = raw.decode("utf-8", "replace") if raw else ""
    return await sent_bodies.read(request) if sent_bodies.is_left_out(text) else text


async def _stay(route: Any) -> None:
    """Répond « rien à afficher » à la place du serveur : la page qui envoie un premier formulaire reste
    là, et on peut essayer les autres."""
    with contextlib.suppress(Exception):
        await (route.fulfill(status=204) if route.request.is_navigation_request() else route.continue_())


class _Try(NamedTuple):
    typed: str
    secret: str                 # une valeur par champ : elle seule dit lequel a été envoyé, et quand que ce soit
    frame: Any
    source: Optional[str]
    place: str


@dataclass
class _Field:
    page: Any
    frame: Any
    element: Any
    done: bool = False          # essayé, ou rempli pour confirmer un autre


class _Trial:
    def __init__(self, page: Any, popups: Sequence[Any], before: Before,
                 journal: Union[PageJournal, PageSharedWorkers, None]) -> None:
        self._pages = [page, *popups]
        self._before, self._journal = before, journal
        self._mute: dict[str, _Try] = {}            # WebSocket neufs, vers ailleurs, où la page n'a rien dit
        self._hearing: set[asyncio.Future] = set()
        self._opened: dict[Any, Optional[_Try]] = {}     # fenêtres ouvertes pendant l'essai, et par lequel
        self._ears: dict[Any, Any] = {}             # par document : de quoi relever ses WebSocket
        self._sockets: Counter[str] = Counter()     # ceux que le navigateur annonce, d'où qu'ils viennent
        self._deaf = False                          # un document au moins ne se laisse pas écouter
        self._heard: Counter[str] = Counter()       # et ceux que la page a ouverts sous nos yeux
        self._tries: list[_Try] = []
        self._seen: list[_Field] = []
        self._sent: dict[Sent, None] = {}
        self._login, self._phone = _login(), f"06{secrets.randbelow(10**8):08}"
        self._reading: set[asyncio.Future] = set()
        self._unread = 0
        self._finished = False
        self._given_up: list[_Field] = []           # essai interrompu : compté comme non lu
        self._told = asyncio.Event()                # le champ essayé a été envoyé
        self._elsewhere = False                     # et donné à un autre site
        self._departed = False                      # et la page est partie avec

    def result(self) -> Tried:
        reading = sum(not one.done() for one in self._reading)
        # Vu, puis retiré ou caché avant son tour : quelqu'un aurait pu y écrire.
        untried = sum(not field.done for field in self._seen)
        return Tried(tuple(self._sent), self._unread + untried + reading + (not self._finished))

    # -- ce que la page envoie ---------------------------------------------

    def _on_request(self, request: Any) -> None:
        if not self._tries:
            return
        reading = asyncio.ensure_future(self._judge(request, tuple(self._tries)))
        self._reading.add(reading)
        reading.add_done_callback(self._reading.discard)

    async def _judge(self, request: Any, tries: tuple[_Try, ...]) -> None:
        url, method, body = str(request.url), str(request.method), await _body(request)
        # Un formulaire envoyé en `POST` est un envoi, même si la page a chiffré ce qu'il porte.
        sender = _whose(url + "\n" + (body or ""), tries) or (_who_leaves(request, tries) if method == "POST" else None)
        if sender is None:
            self._unread += body is None and url.startswith(("http://", "https://"))
            return
        self._note(sender, url, method, _departs(request, sender))

    def _note(self, sender: _Try, url: str, method: str, departs: bool = False) -> None:
        if url.startswith(_SENT_TO):
            sent = Sent(sender.source, sender.place, url.split("?")[0].split("#")[0], method)
            if sent in self._sent or len(self._sent) < _MAX_SENT:
                self._sent[sent] = None
            else:
                self._unread += 1
        if sender is self._tries[-1]:
            self._departed = self._departed or departs
            self._elsewhere = self._elsewhere or (
                url.startswith(_SENT_TO) and leaves_site(as_web(url), sender.place, (base_of(sender.place),)))
            self._told.set()

    def _on_page(self, opened: Any) -> None:
        """La page ouvre une fenêtre : « reconnectez-vous » s'y affiche aussi bien."""
        if opened in self._pages or opened in self._opened:
            return
        if len(self._opened) >= MAX_POPUPS:
            self._unread += 1
            return
        self._opened[opened] = self._tries[-1] if self._tries else None
        self._pages.append(opened)
        opened.on("websocket", self._on_socket)
        opened.on("worker", self._on_worker)

    def _on_socket(self, socket: Any) -> None:
        if self._sockets.total() < _MAX_SENT:
            self._sockets[str(socket.url)] += 1
        else:
            self._unread += bool(self._tries)

    def _on_worker(self, worker: Any) -> None:
        """Né pendant l'essai, il est écouté tout de suite : son premier envoi est souvent le seul."""
        if self._tries and len(self._workers()) <= _MAX_WORKERS:
            hearing = asyncio.ensure_future(self._listen(worker))
            self._hearing.add(hearing)
            hearing.add_done_callback(self._hearing.discard)

    def _workers(self) -> list[Any]:
        return [worker for page in self._pages if not page.is_closed() for worker in page.workers]

    def _is_new(self, url: str, place: str) -> bool:
        """Un serveur d'un autre site que la page n'avait pas joint avant l'essai."""
        return as_web(_bare(url)) not in self._before.joined and leaves_site(as_web(url), place, (base_of(place),))

    async def _listen(self, frame: Any) -> bool:
        """Relève ce que ce document, ou ce worker, envoie par WebSocket, dès la première fois et jusqu'à ce
        qu'il parte. Faux : on ne l'entend pas."""
        ear = self._ears.pop(frame, None)
        with contextlib.suppress(Exception):        # il a changé, ou ne répond plus
            if ear is not None:
                said, lost = json.loads(await asyncio.wait_for(ear.evaluate("(take) => take()"), _ACT_S))
                for url, text, opened in said:
                    self._heard[str(url)] += opened
                    if text:
                        self._mute.pop(str(url), None)
                    elif opened and self._tries and self._is_new(str(url), self._tries[-1].place):
                        self._mute[str(url)] = self._tries[-1]
                    if sender := _whose(f"{url}\n{text}", self._tries):
                        self._note(sender, str(url), "SEND" if text else "GET")
                self._ears[frame] = ear
                self._unread += bool(lost)
                return True
        self._unread += ear is not None and bool(self._tries)      # ce qu'il a dit est perdu
        with contextlib.suppress(Exception):
            self._ears[frame] = await asyncio.wait_for(frame.evaluate_handle(_SOCKETS_JS, self._before.replies), _ACT_S)
            return True
        return frame.is_detached() if hasattr(frame, "is_detached") else frame not in self._workers()

    async def _listen_all(self) -> bool:
        if self._hearing:
            await asyncio.wait(set(self._hearing), timeout=_ACT_S)
        workers = self._workers()
        places = [*(frame for _, frame in self._frames()), *workers[:_MAX_WORKERS]]
        return all(await asyncio.gather(*map(self._listen, places))) and len(workers) <= _MAX_WORKERS

    async def _unheard(self) -> Counter[str]:
        """Le navigateur, lui, annonce tout WebSocket. Un de plus qu'on n'a pas entendu, et la page a pu
        l'ouvrir depuis une iframe neuve ou garder pour elle le constructeur d'origine."""
        announced = Counter(self._sockets)          # avant le relevé : tout ce qui y est peut avoir été dit
        self._deaf = not await self._listen_all()
        return announced - self._heard

    async def _read_journal(self) -> None:
        """Ce que seul le navigateur dit : les requêtes d'un worker sous Camoufox, d'un SharedWorker partout.
        Elles n'y figurent qu'une fois ; celles d'avant l'essai n'y sont donc plus."""
        if self._journal is None:
            return
        sent, lost = await asyncio.wait_for(self._journal.take(0), _JOURNAL_S)
        self._unread += lost
        place = str(self._tries[0].place)
        for one in sent:
            if sender := _whose(f"{one.url}\n{one.body or ''}", self._tries):
                self._note(sender, one.url, one.method)
            else:
                # Ouvert par un worker qu'on ne peut pas écouter : ce qu'il y aurait dit reste inconnu.
                unheard = one.kind == "websocket" and not self._sockets[one.url] and not self._heard[one.url]
                self._unread += one.unread or (unheard and self._is_new(one.url, place))

    async def _answered(self) -> None:
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(self._told.wait(), _ANSWER_S)
            await asyncio.sleep(_REST_S)
        await self._listen_all()

    # -- ce qu'on y fait ---------------------------------------------------

    async def _fill(self, page: Any, frame: Any, password: Any, typed: str) -> None:
        # Sans formulaire, rien ne dit qu'un autre mot de passe confirme celui-ci : il aura son tour.
        in_form = await password.evaluate("(el) => !!el.form")
        fields = await password.evaluate_handle(_FIELDS_JS, _MAX_FIELDS)
        for field in (await fields.get_properties()).values():
            element = field.as_element()
            with contextlib.suppress(Exception):
                kind = (await element.get_attribute("type") or "text").lower()
                if kind == "checkbox":
                    await element.check(timeout=_ACT_S * 1000, no_wait_after=True)
                    continue
                await element.fill({"password": typed, "tel": self._phone}.get(kind, self._login),
                                   timeout=_ACT_S * 1000, no_wait_after=True)
                if kind == "password" and in_form:
                    (await self._known(page, frame, element)).done = True
        await password.focus()              # certains ne se déverrouillent qu'alors
        await password.fill(typed, timeout=_ACT_S * 1000, no_wait_after=True)

    async def _send(self, field: _Field, typed: str) -> None:
        password = field.element
        await self._fill(field.page, field.frame, password, typed)
        if self._reading:                   # envoyé à la saisie : ce n'est pas encore l'essai
            await asyncio.wait(set(self._reading), timeout=_REST_S)
        self._told.clear()
        self._departed = False
        await password.press("Enter", timeout=_ACT_S * 1000, no_wait_after=True)
        await self._answered()
        buttons = await password.evaluate_handle(_BUTTONS_JS)
        for button in (await buttons.get_properties()).values():
            if self._elsewhere:
                break
            element = button.as_element()
            self._told.clear()
            try:
                await element.click(timeout=_CLICK_S * 1000, no_wait_after=True)
            except Exception:  # noqa: BLE001 - recouvert par un bandeau
                await element.dispatch_event("click")
            # Même partie, la page est restée là (`_stay`) : un autre bouton peut viser ailleurs.
            await self._answered()
        field.done = True

    async def _known(self, page: Any, frame: Any, element: Any) -> _Field:
        for field in self._seen:
            if field.frame == frame:
                with contextlib.suppress(Exception):        # d'un document parti depuis
                    if await element.evaluate("(a, b) => a === b", field.element):
                        return field
        self._seen.append(_Field(page, frame, element))
        return self._seen[-1]

    async def _fields_of(self, page: Any, frame: Any) -> list[_Field]:
        """Les mots de passe qu'on y voit : personne n'écrirait dans les autres."""
        for last in (False, True):
            try:
                found = await asyncio.wait_for(frame.query_selector_all("input[type=password]:visible"), _ACT_S)
                self._unread += len(found) > _MAX_SEEN
                return [await self._known(page, frame, element) for element in found[:_MAX_SEEN]]
            except Exception:  # noqa: BLE001 - elle change de document, se tait, ou est partie
                if frame.is_detached() or page.is_closed():
                    break
                self._unread += last
        return []

    def _frames(self) -> list[tuple[Any, Any]]:
        return [(page, frame) for page in self._pages if not page.is_closed()
                for frame in sorted(page.frames, key=lambda f, page=page: f != page.main_frame)[:MAX_FRAMES + 1]]

    async def _untried(self) -> list[_Field]:
        found = await asyncio.gather(*(self._fields_of(*where) for where in self._frames()))
        return [field for some in found for field in some if not field.done and field not in self._given_up]

    def _begin(self, page: Any, frame: Any) -> _Try:
        main, own = page is self._pages[0], frame == page.main_frame
        # Les étiquettes de `observe.documents` : un envoi se rattache au document qui l'a fait.
        source = None if main and own else str((page.url or "popup") if own else (frame.url or "iframe"))[:SOURCE_CHARS]
        # Sans adresse à elle (`srcdoc`), une iframe est chez la page qui la porte.
        place = next((str(at) for at in (frame.url, page.url) if str(at).startswith("http")), str(self._pages[0].url))
        if page in self._opened:            # écrite par la page essayée, donc jugée avec elle
            opener = self._opened[page]
            source, place = (opener.source, opener.place) if opener else (None, str(self._pages[0].url))
        self._elsewhere = False
        self._tries.append(_Try(*_password(), frame, source, place))
        return self._tries[-1]

    async def run(self) -> None:
        contexts = {page.context for page in self._pages}
        for context in contexts:
            context.on("request", self._on_request)
            context.on("page", self._on_page)
        for page in self._pages:
            page.on("websocket", self._on_socket)
            page.on("worker", self._on_worker)
        quiet, before = True, Counter[str]()
        # Relus après chaque essai : un second champ n'apparaît parfois qu'après le premier.
        while fields := await self._untried():
            if not self._tries:
                await asyncio.gather(*(context.route("**/*", _stay) for context in contexts), self._listen_all())
                await asyncio.sleep(_SETTLE_S)
                before = await self._unheard()      # ouverts sans nous, à l'instant de la coupure
            if len(self._tries) == _MAX_TRIES:
                break
            field = fields[0]
            with contextlib.suppress(Exception):        # champ verrouillé, retiré, page figée
                await self._send(field, self._begin(field.page, field.frame).typed)
            if not field.done:
                self._given_up.append(field)
            quiet = quiet and (self._elsewhere or self._departed)
        if not quiet:
            await asyncio.sleep(_LATE_S)
        if self._tries:
            self._unread += bool(await self._unheard() - before) + self._deaf + len(self._mute)
            await self._read_journal()
        if self._reading:
            await asyncio.wait(set(self._reading), timeout=_ACT_S)
        self._finished = True


def as_web(url: str) -> str:
    """L'adresse web du serveur que joint un WebSocket."""
    return "http" + url[2:] if url.startswith(("ws://", "wss://")) else url


def _bare(url: str) -> str:
    return url.split("?", 1)[0]


def _whose(said: str, tries: Sequence[_Try]) -> Optional[_Try]:
    return next((one for one in reversed(tries) if carries(one.secret, said)), None)


def _departs(request: Any, sender: _Try) -> bool:
    try:
        return request.is_navigation_request() and request.frame == sender.frame
    except Exception:  # noqa: BLE001 - une autre fenêtre : la page, elle, reste là
        return False


def _who_leaves(request: Any, tries: Sequence[_Try]) -> Optional[_Try]:
    """Le champ dont le document part à cette adresse, dans sa fenêtre ou dans une nouvelle."""
    try:
        if not request.is_navigation_request():
            return None
        frame = request.frame
    except Exception:  # noqa: BLE001 - une fenêtre qui s'ouvre n'a pas encore de document
        return tries[-1]
    return next((one for one in reversed(tries) if one.frame == frame), None if frame.parent_frame else tries[-1])


async def try_forms(page: Any, popups: Sequence[Any], cut: Optional[Callable[[], None]], timeout: float,
                    before: Before = Before(), journal: Union[PageJournal, PageSharedWorkers, None] = None) -> Tried:
    """Ne lève jamais. Sans `cut`, rien ne garantit que les fausses valeurs restent ici : on n'essaie pas."""
    if cut is None:
        return Tried()
    cut()
    trial = _Trial(page, popups, before, journal)
    with contextlib.suppress(Exception):
        await asyncio.wait_for(trial.run(), timeout)
    return trial.result()
