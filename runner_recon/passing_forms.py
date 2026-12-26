# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Formulaires et textes qu'une page ne montre qu'un moment : dans le document principal, une
iframe, une popup ou un shadow DOM, même fermé.

Un observateur posé dans la page, en contexte isolé, signale chaque formulaire qui apparaît, avec
ce qui l'entoure, et chaque texte qui s'en va. Interroger la page de l'extérieur ne suffit pas :
huit pages lourdes dans un navigateur retardent chaque réponse de plusieurs secondes. On le fait
en plus, chaque seconde, pour les shadow roots que l'observateur ne voit pas naître."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import copy
import json
import re
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, NamedTuple, Optional
from urllib.parse import unquote, unquote_to_bytes

from engine.browser_js import OWN_MARK, SHARE_CLOSED_ROOTS_JS, WATCH_BY_CONSOLE_JS, WATCH_PAGE_JS
from engine.verdict import SHADOW_SOURCE
from runner_recon.observe import MAX_FRAMES, SOURCE_CHARS, _quietly

_PERIOD_S = 1.0
# Plus long pendant un départ : la page a pu montrer et retirer un formulaire sans être lue.
_HELD_S = 1.0
# Écart entre deux questions au-delà duquel un formulaire a pu passer dans un shadow root fermé.
_LATE_S = 3.0
_FRAME_TIMEOUT_S = 2
_OPEN_TIMEOUT_S = 5
# Ce qui entoure le formulaire (« votre compte est suspendu »), sans relire toute une grande page.
_MAX_AROUND_CHARS = 64 * 1024
_MAX_KEPT = 200
_MAX_KEPT_CHARS = 2 * 1024 * 1024       # tous ensemble : leur analyse suit l'échéance
_MAX_FIELDS = 1000
_MAX_NODES = 300_000
_MAX_RETRIES = 3
_MAX_FAILURES = 3
# Un document lu plus tard après son affichage a déjà pu perdre ce qu'il montrait.
_AT_ONCE_S = 0.25
# Une popup jamais annoncée parle chaque seconde : au-delà, plus personne ne l'écoute.
_SILENCE_S = 3.0
_CLOCKS_S = 0.2                  # Firefox arrondit l'heure de naissance d'un document
_BINDING = "ocularForm"
_WORLD = "ocular-forms"          # contexte isolé : son nom et son contenu sont hors de portée de la page
# Ces balises s'écrivent sans ce qu'un script y a rangé.
_UNWRITTEN = frozenset("area base basefont bgsound br col embed frame hr img input keygen link meta param source "
                       "template track wbr".split())
_READ_ATTRIBUTES = ("type", "name", "action", "method")
# Écrit dans le HTML de la page, un shadow root ne passe pas par `attachShadow`.
_WRITTEN_ROOT_RE = re.compile(rb"""shadowrootmode\s*=(?!\s*["']?open\b)""", re.IGNORECASE)
# Tout encodage que Chromium accepte écrit ce mot en ASCII, sauf à le couper : les zéros d'un UTF-16,
# les changements d'alphabet d'un ISO-2022-JP.
_INSIDE_WORDS_RE = re.compile(rb"\0|\x1b[($][@-Z]")
_TYPED_VALUE_RE = re.compile(r"""(<input\b[^<>]{0,4096}?\s)value="[^"]{0,65536}["]""", re.IGNORECASE)


class PassingForm(NamedTuple):
    source: Optional[str]           # `None` : le document principal
    html: str
    document: Optional[str]         # identité du document principal à ce moment (cf. `observe.document_id`)
    address: str = ""               # la sienne


class PassingText(NamedTuple):
    source: Optional[str]
    text: str
    document: Optional[str]
    address: str = ""


class _Looks:
    """Une page interrogée chaque seconde. `late` : elle a tardé à répondre ; `closed_roots` : elle a
    porté un shadow root fermé."""

    def __init__(self) -> None:
        self.late = self.closed_roots = self._was_late = False
        self._answered_at: Optional[float] = None
        self._failures = 0

    def failed(self) -> bool:
        """Échoue encore et encore : ce n'est plus une page qui s'en va. Vrai une seule fois."""
        self._failures += 1
        return self._failures == _MAX_FAILURES

    def displayed(self) -> None:
        self._answered_at = self._answered_at or time.monotonic()

    def answered(self) -> None:
        now, self._failures = time.monotonic(), 0
        self._was_late = self._answered_at is not None and now - self._answered_at > _LATE_S
        self.late = self.late or self._was_late
        self._answered_at = now

    async def open(self) -> None:
        """Pose l'observateur."""

    async def look(self) -> tuple[list[PassingForm], int]:
        raise NotImplementedError

    async def last_look(self) -> tuple[list[PassingForm], int]:
        """Ce qui restait à relever, et ce qui ne le sera plus."""
        return [], 0


class _ChromiumLooks(_Looks):
    """La page montre à l'observateur les shadow roots fermés qu'elle crée. Le domaine DOM n'est
    ouvert que le temps d'une question : entre deux, Chromium enverrait chaque changement de la page,
    et une page animée en fait des milliers."""

    def __init__(self, page: Any, label: Optional[str], tell: Callable[..., None]) -> None:
        super().__init__()
        self._page, self._label, self._tell = page, label, tell
        self._written_root = False
        self._explained: dict[str, bool] = {}   # iframe -> d'où vient son document ?
        self._opened: set[str] = set()
        self._born_at: Optional[float] = None   # une popup vit déjà quand on commence à la suivre
        self._worlds: dict[int, str] = {}       # contexte isolé -> iframe
        self._filled: set[str] = set()          # iframes dont le document a un contenu
        self._readings: set[asyncio.Future] = set()
        self._session: Any = None
        self._shown: dict = {}                  # le document principal affiché
        self._sent = 0
        self._explored: Any = None              # document dont l'arbre entier a été vu
        self._replaced = False
        self._closing: Optional[asyncio.Future] = None
        self._root: Optional[int] = None
        self._nodes: dict[int, tuple[Optional[int], dict]] = {}
        self._known: dict[int, str] = {}        # nœud (numéro stable) -> ses attributs utiles

    def _learn(self, node: dict, parent: Optional[int]) -> None:
        todo = [(node, parent)]
        while todo and len(self._nodes) < _MAX_NODES:
            node, parent = todo.pop()
            self._nodes[node["nodeId"]] = (parent, node)
            inside = [*node.get("children", ()), *node.get("shadowRoots", ())]
            if "contentDocument" in node:
                inside.append(node["contentDocument"])
            todo += [(child, node["nodeId"]) for child in inside]

    async def open(self) -> None:
        self._session = session = await self._page.context.new_cdp_session(self._page)
        session.on("DOM.documentUpdated", lambda _: setattr(self, "_replaced", True))
        session.on("DOM.setChildNodes", lambda e: [self._learn(n, e["parentId"]) for n in e["nodes"]])
        session.on("Runtime.bindingCalled", self._on_form)
        session.on("Page.frameNavigated", lambda e: self._on_document(e["frame"]))
        session.on("Page.documentOpened", lambda e: self._opened.add(e["frame"]["id"]))
        session.on("Page.lifecycleEvent", self._on_life)
        session.on("Page.windowOpen", self._on_window)
        session.on("Runtime.executionContextCreated", self._on_world)
        if self._label is None:                 # popups et iframes comprises
            self._page.context.on("response", self._on_response)
        source = (f"({WATCH_PAGE_JS})((kind, value, inShadow) => {_BINDING}(JSON.stringify("
                  "[kind, value, inShadow, window === window.top ? '' : location.href || 'iframe'])), "
                  f"{_MAX_AROUND_CHARS}, {_MAX_KEPT}, {OWN_MARK!r})")
        await session.send("Page.enable")
        self._on_document((await session.send("Page.getFrameTree"))["frameTree"]["frame"])
        await session.send("Page.setLifecycleEventsEnabled", {"enabled": True})
        await asyncio.gather(
            session.send("Runtime.enable"),
            session.send("Runtime.addBinding", {"name": _BINDING, "executionContextName": _WORLD}),
            session.send("Page.addScriptToEvaluateOnNewDocument", {
                "source": source, "worldName": _WORLD, "runImmediately": True}),
            session.send("Page.addScriptToEvaluateOnNewDocument", {
                "source": f"{SHARE_CLOSED_ROOTS_JS}({OWN_MARK!r})", "runImmediately": True}))
        if self._label is not None:
            late = self._born_at is not None and time.monotonic() - self._born_at > _AT_ONCE_S
            if late or await self._has_closed_roots():
                self._has_a_written_root()

    def _on_window(self, event: dict) -> None:
        """Une popup ouverte sur une adresse `javascript:` n'est annoncée à personne."""
        if str(event.get("url", "")).lower().startswith("javascript:"):
            self._tell([], 1)

    def _on_world(self, event: dict) -> None:
        context = event["context"]
        if context.get("name") == _WORLD:
            self._worlds[context["id"]] = context.get("auxData", {}).get("frameId", "")

    def _on_life(self, event: dict) -> None:
        """Un document qui n'est ni reçu ni rouvert a été écrit par une adresse `javascript:`. Son HTML
        n'existe nulle part ailleurs : on ne peut que regarder ce qu'il est devenu, et tout de suite."""
        frame, name = event["frameId"], event["name"]
        if name == "init":
            self._explained[frame] = frame in self._opened
            self._opened.discard(frame)
        elif name == "commit":                  # d'avant nous
            self._explained[frame] = True
            if frame == self._shown.get("id") and self._born_at is None:
                self._born_at = event["timestamp"]
        elif name == "DOMContentLoaded" and not self._explained.pop(frame, False):
            self._later(self._look_into(frame, event["timestamp"]))

    async def _look_into(self, frame: str, shown_at: float) -> None:
        main = frame == self._shown.get("id")
        try:
            if main:
                found = (await self._session.send("Runtime.evaluate", {"expression": "document"}))["result"]
            else:
                found = await self._session.send("DOM.getFrameOwner", {"frameId": frame})
            which = {key: found[key] for key in ("objectId", "backendNodeId") if key in found}
            node = (await self._session.send("DOM.describeNode", {**which, "depth": -1, "pierce": True}))["node"]
            closed = _holds_closed_roots(node if main else node["contentDocument"])
        except Exception:  # noqa: BLE001 - déjà parti, ou trop imbriqué
            closed = True
        # Même horloge que Chromium, dans le même conteneur.
        at_once = abs(time.monotonic() - shown_at) <= _AT_ONCE_S
        if closed or not at_once and (main or frame in self._filled):
            self._has_a_written_root()

    def _on_document(self, frame: dict) -> None:
        self._explained[frame["id"]] = True
        self._filled.discard(frame["id"])
        url = str(frame.get("url", ""))
        if url.startswith("data:"):
            self._read(_data(url))
        elif url.startswith("blob:"):
            self._read(self._blob(frame))
        if not frame.get("parentId"):
            self._shown = frame

    def _name(self) -> Optional[str]:
        """D'une popup : où elle est, et non où elle s'est ouverte."""
        if self._label is None:
            return None
        return (str(self._shown.get("url") or "") + str(self._shown.get("urlFragment") or "") or self._label)[:SOURCE_CHARS]

    def _form(self, source: Optional[str], html: str) -> PassingForm:
        return PassingForm(source, html, str(self._shown.get("loaderId")), str(self._shown.get("url", "")))

    def _on_form(self, event: dict) -> None:
        """Seul le contexte isolé peut appeler : ce n'est pas la page qui parle."""
        kind, value, in_shadow, frame = json.loads(event["payload"])
        if kind == "closed":
            self._has_a_written_root()
            return
        if kind == "filled":
            self._filled.add(self._worlds.get(event.get("executionContextId", 0), ""))
            return
        source = frame[:SOURCE_CHARS] or self._name() or (SHADOW_SOURCE if in_shadow else None)
        self._tell(*_told(kind, self._form(source, value)))

    async def look(self) -> tuple[list[PassingForm], int]:
        try:
            for _ in range(_MAX_RETRIES):
                self._replaced = False
                found, cut = await self._new_forms()
                if not self._replaced:
                    break               # sinon ces numéros sont ceux du document d'avant
                self._nodes.clear()
            return found, cut
        finally:
            self._nodes.clear()
            # Sans l'attendre : une page figée n'y répondrait jamais. L'ordre d'envoi suffit.
            self._closing = asyncio.ensure_future(_quietly(self._session.send("DOM.disable")))

    async def _new_forms(self) -> tuple[list[PassingForm], int]:
        # Questions envoyées ENSEMBLE, traitées dans l'ordre : dans un navigateur que huit pages
        # saturent, chaque aller-retour attend plusieurs secondes.
        send = self._session.send
        # L'arbre entier dit s'il y a des shadow roots fermés. Trop cher chaque seconde : une fois par
        # document, puis après chaque réponse tardive, seul cas où l'on doive le savoir.
        shown = self._shown.get("loaderId")
        whole = self._was_late or shown != self._explored
        if whole:
            self._explored = shown
            self.closed_roots = await self._has_closed_roots() or self.closed_roots
        _, tree, *searches = await asyncio.gather(
            send("DOM.enable"), send("DOM.getDocument", {"depth": 0}),
            *(send("DOM.performSearch", {"query": query}) for query in ("<form", "<input")))
        self._learn(tree["root"], None)
        self._root = tree["root"]["nodeId"]
        cut = sum(search["resultCount"] > _MAX_FIELDS for search in searches)
        answers = await asyncio.gather(*(
            send("DOM.getSearchResults", {"searchId": search["searchId"], "fromIndex": 0,
                                          "toIndex": min(search["resultCount"], _MAX_FIELDS)})
            for search in searches if search["resultCount"]))
        present = [node for answer in answers for node in answer["nodeIds"]]
        # Le parent d'un champ est toujours envoyé avec lui : sans fiche, la page est démesurée.
        cut += any(node not in self._nodes for node in present)
        known, fresh = {}, []
        for node_id in present:
            node = self._nodes.get(node_id, (None, {}))[1]
            attributes = _collects(node)
            if attributes is not None:
                known[node["backendNodeId"]] = attributes
                # Hors d'un shadow root, l'observateur l'a déjà signalé.
                if self._known.get(node["backendNodeId"]) != attributes and self._in_shadow(node_id):
                    fresh.append(node_id)
        self._known = known
        if not fresh:
            return [], cut
        found: list[PassingForm] = []
        around: set[int] = set()
        for node_id in fresh:
            if self._written_in(around, node_id):
                continue                # déjà gardé avec un autre
            if len(found) >= _MAX_KEPT:
                return found, cut + 1
            try:
                kept, html = await self._around(node_id)
            except Exception:  # noqa: BLE001 - retiré entre la question et la lecture
                cut += 1
                continue
            around.add(kept)
            found.append(self._form(self._source(node_id), html))
        return found, cut

    def _written_in(self, kept: set[int], node_id: int) -> bool:
        """L'HTML d'un de ceux qu'on a gardés écrit-il ce nœud ?"""
        for at in [node_id, *self._above(node_id)]:
            if at != node_id and str(self._nodes.get(at, (None, {}))[1].get("nodeName", "")).lower() in _UNWRITTEN:
                return False
            if at in kept:
                return True
        return False

    def _above(self, node_id: int) -> list[int]:
        """Ce qui le contient, jusqu'à son document ou son shadow root."""
        above: list[int] = []
        while node_id in self._nodes and self._nodes[node_id][1].get("nodeType") not in (9, 11):
            parent = self._nodes[node_id][0]
            if parent is None:
                break
            above.append(parent)
            node_id = parent
        return above

    async def _has_closed_roots(self) -> bool:
        """À part de la recherche : une page trop imbriquée fait échouer cette lecture-ci, et elle seule.
        Dans le doute, il y en a, et la page n'a pas répondu."""
        try:
            tree = await self._session.send("DOM.getDocument", {"depth": -1, "pierce": True})
        except Exception:  # noqa: BLE001 - la réponse ne tient pas dans le protocole
            self.late = True
            return True
        return _holds_closed_roots(tree["root"])

    def _has_a_written_root(self) -> None:
        """Fermé et écrit en HTML : l'observateur ne le voit pas, et deux lectures peuvent l'encadrer."""
        if not self._written_root:
            self._written_root = True
            self._tell([], 1)

    def _read(self, sent: Awaitable[bytes]) -> None:
        """Un shadow root écrit dans le HTML d'un document a pu être retiré : le HTML reçu le dit encore.
        Celui d'une iframe `srcdoc` est dans son attribut, que l'observateur lit."""
        async def read() -> None:
            try:
                html = await sent
            except Exception:  # noqa: BLE001 - la page est partie avec
                self._tell([], 1)
                return
            if _WRITTEN_ROOT_RE.search(_INSIDE_WORDS_RE.sub(b"", html)):
                self._has_a_written_root()
        self._later(read())

    def _later(self, work: Awaitable[None]) -> None:
        reading = asyncio.ensure_future(work)
        self._readings.add(reading)
        reading.add_done_callback(self._readings.discard)

    def _on_response(self, response: Any) -> None:
        # Sans adresse où aller, une « redirection » s'affiche comme une page.
        followed = response.status in (301, 302, 303, 307, 308) and response.headers.get("location")
        if response.request.resource_type == "document" and not followed:
            self._read(response.body())

    async def _blob(self, frame: dict) -> bytes:
        answer = await self._session.send("Page.getResourceContent", {"frameId": frame["id"], "url": frame["url"]})
        return answer["content"].encode("utf-8", "replace")

    async def last_look(self) -> tuple[list[PassingForm], int]:
        if self._readings:
            await asyncio.wait(list(self._readings), timeout=_FRAME_TIMEOUT_S)
        return [], len(self._readings)

    def _in_shadow(self, node_id: int) -> bool:
        above = self._above(node_id)
        return bool(above) and self._nodes.get(above[-1], (None, {}))[1].get("nodeType") == 11

    async def _around(self, node_id: int) -> tuple[int, str]:
        kept, html = node_id, await self._outer(node_id)
        limit = _MAX_AROUND_CHARS if self._sent < 8 * _MAX_AROUND_CHARS else _MAX_AROUND_CHARS // 16
        for parent in self._above(node_id):
            wider = await self._outer(parent)
            if len(wider) > limit or html not in wider:      # une balise vide s'écrit sans son contenu
                break
            kept, html = parent, wider
        self._sent += len(html)
        return kept, html

    async def _outer(self, node_id: int) -> str:
        return (await self._session.send("DOM.getOuterHTML", {"nodeId": node_id}))["outerHTML"]

    def _source(self, node_id: int) -> Optional[str]:
        shadow = False
        at: Optional[int] = node_id
        while at is not None and at != self._root and at in self._nodes:
            at, node = self._nodes[at]
            if node.get("nodeType") == 9:
                return str(node.get("documentURL") or "iframe")[:SOURCE_CHARS]
            shadow = shadow or "shadowRootType" in node
        return self._name() or (SHADOW_SOURCE if shadow else None)


async def _data(url: str) -> bytes:
    """Les deux lectures possibles : Chromium accepte des en-têtes que d'autres refusent. Un base64
    illisible lève, et compte comme non lu."""
    head, _, body = url.partition(",")
    sent = unquote_to_bytes(body)
    return sent + b"\n" + base64.b64decode(sent + b"===") if "base64" in unquote(head).lower() else sent


def _holds_closed_roots(tree: dict) -> bool:
    todo = [tree]
    while todo:
        node = todo.pop()
        if node.get("shadowRootType") == "closed":
            return True
        todo += [*node.get("children", ()), *node.get("shadowRoots", ())]
        if "contentDocument" in node:
            todo.append(node["contentDocument"])
    return False


def _collects(node: dict) -> Optional[str]:
    """Les attributs d'un formulaire ou d'un champ, `None` pour le reste : `<input` se trouve
    aussi dans le texte d'un script, et un champ caché ne demande rien. Un champ de texte qui
    devient un mot de passe est un nouveau champ."""
    name, pairs = str(node.get("nodeName", "")).lower(), node.get("attributes", ())
    attributes = dict(zip(pairs[::2], pairs[1::2]))
    if name != "form" and (name != "input" or attributes.get("type", "").lower() == "hidden"):
        return None
    return repr([attributes.get(key) for key in _READ_ATTRIBUTES])


def _told(kind: str, form: PassingForm) -> tuple[list[PassingForm], int, list[PassingText]]:
    if kind == "text":
        return [], 0, [PassingText(form.source, form.html, form.document, form.address)]
    return ([form], 0, []) if kind == "form" else ([], 1, [])


class _CamoufoxLooks(_Looks):
    """L'observateur est posé par le contexte, popups comprises, dès la naissance de chaque document."""

    def __init__(self, page: Any, label: Optional[str], tell: Callable[..., None]) -> None:
        super().__init__()
        self._page, self._label, self._tell = page, label, tell
        self._silent: dict[Any, float] = {}     # iframe qui n'a pas répondu -> depuis quand
        self._failing: dict[Any, int] = {}      # iframe -> erreurs de suite
        self._heard: set[tuple[str, int]] = set()   # messages, qui peuvent arriver deux fois
        self._announced: set[str] = set()       # observateurs entendus directement
        self._relayed: dict[str, Optional[float]] = {}  # popup jamais annoncée -> entendue quand ; finie : `None`
        self._left: set[str] = set()            # documents de popup partis, dont le suivant n'a pas parlé
        self._gone_at: dict[str, int] = {}      # observateur -> numéro de son dernier départ
        self._places: dict[str, set[str]] = {}  # observateur -> sa fenêtre, vue par celles qui l'ont ouverte

    async def open(self) -> None:
        if self._label is not None:
            return                              # popup : même contexte
        self._page.context.on("console", self._on_console)
        arguments = json.dumps([_MAX_AROUND_CHARS, _MAX_KEPT, OWN_MARK])
        await self._page.context.add_init_script(f"({WATCH_BY_CONSOLE_JS})({arguments})")

    def _on_console(self, message: Any) -> None:
        said = str(message.text)
        if not said.startswith(OWN_MARK):
            return                              # la page, qui ne connaît pas cette marque
        kind, value, in_shadow, frame, document, address, who, number, *relayed = json.loads(said[len(OWN_MARK):])
        page = message.page
        places = self._places.setdefault(who, set())
        places.update(filter(None, relayed))
        # La même fenêtre parle toujours, et elle seule le prouve. Une iframe part avec elle, et un message
        # d'avant le départ peut n'arriver qu'après.
        if not frame and kind not in ("left", "gone") and number > self._gone_at.get(who, 0):
            self._left = {gone for gone in self._left if gone != who and not places & self._places[gone]}
        if not relayed:
            self._announced.add(who)            # même si on l'avait déjà entendue par une autre
            self._left.discard(who)
        elif who in self._announced:
            return
        if (who, number) in self._heard:
            return
        self._heard.add((who, number))
        if relayed and not frame:
            self._relayed[who] = None if kind in ("gone", "left") else time.monotonic()
            if kind in ("left", "gone"):
                self._gone_at[who] = number
            if kind == "left":
                self._left.add(who)
        # `closed` : ici, aucun shadow root n'est hors de portée.
        if kind in ("closed", "filled", "popup", "gone", "left"):
            return
        kind = "text" if kind == "shown" else kind
        label = None if page in (None, self._page) else str(address or page.url or "popup")[:SOURCE_CHARS]
        if relayed:
            label = str(address or "popup")[:SOURCE_CHARS]
        source = frame[:SOURCE_CHARS] or label or (SHADOW_SOURCE if in_shadow else None)
        self._tell(*_told(kind, PassingForm(source, value, None if frame else document, address)), float(document) / 1000)

    async def look(self) -> tuple[list[PassingForm], int]:
        page, cut = self._page, 0
        main = getattr(page, "main_frame", None)
        frames = list(page.frames)[:MAX_FRAMES + 1]     # au-delà, `observe.documents` les compte

        async def ask(frame: Any) -> Any:
            return await asyncio.wait_for(
                frame.evaluate(WATCH_BY_CONSOLE_JS, [_MAX_AROUND_CHARS, _MAX_KEPT, OWN_MARK]), _FRAME_TIMEOUT_S)
        if main not in frames:
            return [], 0
        asked = time.time()
        # Une iframe muette ou détachée n'empêche pas de lire les autres.
        answers = await asyncio.gather(*map(ask, frames), return_exceptions=True)
        for frame in [f for f in self._silent if f.is_detached()]:
            del self._silent[frame]
            cut += 1                    # partie avec ce qu'elle avait relevé
        for frame, answer in zip(frames, answers):
            if isinstance(answer, BaseException):
                # Une erreur isolée : elle changeait de document. Encore et encore : elle se tait.
                self._failing[frame] = self._failing.get(frame, 0) + 1
                if isinstance(answer, asyncio.TimeoutError) or self._failing[frame] >= _MAX_FAILURES:
                    self._silent.setdefault(frame, asked)
                continue
            self._failing.pop(frame, None)
            since = self._silent.pop(frame, None)
            # Un document né depuis : celui qui se taisait a pu montrer ce que personne n'a vu.
            cut += since is not None and float(answer) / 1000 > since + _CLOCKS_S
        return [], cut

    async def last_look(self) -> tuple[list[PassingForm], int]:
        found, cut = await self.look()
        if any(not frame.is_detached() for frame in self._failing if frame not in self._silent):
            more, cut_again = await self.look()         # elle changeait peut-être de document
            found, cut = found + more, cut + cut_again
        cut += bool(self._left) or any(
            who not in self._announced and heard is not None and time.monotonic() - heard > _SILENCE_S
            for who, heard in self._relayed.items())
        return found, cut + len(self._silent.keys() | {f for f in self._failing if not f.is_detached()})


class FormWatch:
    """`pages` : la page soumise, puis ses popups. `departures` : un départ est-il en cours, et
    combien ont été demandés ; Chromium ne laisse rien lire pendant ce temps. `written` : la page est
    écrite dans `about:blank`, et non chargée d'une adresse. `typed` : quelqu'un y saisit, et ce qu'il
    saisit n'est pas gardé."""

    def __init__(self, engine: str, pages: Callable[[], Sequence[Any]],
                 departures: Callable[[], tuple[bool, int]] = lambda: (False, 0), written: bool = False,
                 typed: bool = False) -> None:
        self._written, self._typed = written, typed
        self._followed: list[_Looks] = []
        self._looks = _ChromiumLooks if engine == "chromium" else _CamoufoxLooks
        self._pages, self._departures = pages, departures
        # Firefox, lui, laisse lire une page qui s'en va : une réponse lente n'y est que lente.
        self._holds_back = engine == "chromium"
        self._watchers: dict[Any, asyncio.Task] = {}
        self._chars = 0
        self._task: Optional[asyncio.Task] = None
        self._stopped = asyncio.Event()
        self._called = asyncio.Event()
        self.shown: list[PassingForm] = []
        self.texts: list[PassingText] = []
        self.missing = 0
        self._since = 0.0
        self._before: Optional[FormWatch] = None

    async def start(self) -> None:
        """À appeler avant d'ouvrir la page : l'observateur s'y pose à la naissance du document."""
        page = self._pages()[0]
        with contextlib.suppress(AttributeError):       # une popup se suit dès qu'elle s'ouvre
            page.context.on("page", lambda _page: self._called.set())
        looks = self._looks(page, None, self._tell)
        await self._open(page, looks)
        self._watchers[page] = asyncio.create_task(self._watch(page, looks, popup=False))
        self._task = asyncio.create_task(self._follow())

    async def _open(self, page: Any, looks: _Looks) -> None:
        self._followed.append(looks)
        try:
            await asyncio.wait_for(looks.open(), _OPEN_TIMEOUT_S)
        except Exception:  # noqa: BLE001 - sans observateur, la page n'est pas innocentée
            self.missing += not page.is_closed()

    async def _pause(self, until: Optional[asyncio.Event] = None) -> None:
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for((until or self._stopped).wait(), _PERIOD_S)

    async def _follow(self) -> None:
        while not self._stopped.is_set():
            self._called.clear()
            for page in self._pages():
                if page is not None and page not in self._watchers:
                    looks = self._looks(page, str(page.url or "popup")[:SOURCE_CHARS], self._tell)
                    self._watchers[page] = asyncio.create_task(self._watch(page, looks, popup=True))
            await self._pause(self._called)

    async def _watch(self, page: Any, looks: _Looks, popup: bool) -> None:
        if popup:
            await self._open(page, looks)
        while not (self._stopped.is_set() or page.is_closed()):
            await self._pause()
            url = str(getattr(page, "url", "") or "")
            if popup or self._written or url not in ("", "about:blank"):
                looks.displayed()       # le temps compte
            asked, before, answered = time.monotonic(), self._departures(), False
            try:
                found, cut = await looks.look()
                answered = True
                looks.answered()
                self._tell(found, cut)
            except Exception:  # noqa: BLE001 - page partie, morte ou figée : la prochaine le dira
                self.missing += looks.failed() and not page.is_closed()
            finally:                    # interrompu à la fin de l'observation : retenu aussi
                after = self._departures()
                # Une réponse reçue PENDANT le départ n'a pas été retenue par lui.
                held = after != before or (before[0] and not answered)
                if self._holds_back and not popup and url not in ("", "about:blank") \
                        and held and time.monotonic() - asked > _HELD_S:
                    self.missing += 1

    def unseen(self, closed_roots: bool) -> int:
        """Ce qui a pu passer sans être vu. L'observateur voit tout, sauf les shadow roots fermés de
        Chromium : une page qui en a, ou en a eu, et a tardé à répondre n'est pas innocentée."""
        return self.missing + sum(
            looks.late and (closed_roots or looks.closed_roots) for looks in self._followed if self._holds_back)

    def forget(self, document: Optional[str]) -> None:
        """L'analyste demande une autre adresse : rien de ce qu'il a vu avant n'accuse celle-ci.
        `document` : celui qui est encore affiché."""
        self._before = copy.copy(self.seen_on(document))
        self._before._before = None
        self.shown, self.texts, self.missing, self._chars = [], [], 0, 0
        self._since = time.time()

    def seen_on(self, document: Optional[str]) -> FormWatch:
        """Ce qui compte pour le document affiché. L'adresse demandée a pu livrer un fichier, ou ne pas
        répondre : la page d'avant est alors toujours là, avec tout ce qu'elle a montré."""
        if self._before is None or (document is not None and not self._born_before(float(document) / 1000)):
            return self
        seen = copy.copy(self)
        seen.shown, seen.texts = self._before.shown + self.shown, self._before.texts + self.texts
        seen.missing = self._before.missing + self.missing
        return seen

    def _born_before(self, born: float) -> bool:
        return born < self._since - _CLOCKS_S

    def _tell(self, found: Sequence[PassingForm], cut: int = 0, texts: Sequence[PassingText] = (),
              born: Optional[float] = None) -> None:
        """`born` : naissance du document qui parle ; celui d'avant peut parler encore."""
        if self._before is not None and born is not None and self._born_before(born):
            self._before._tell(found, cut, texts)
            return
        self.missing += cut
        for told, kept in [*((form, self.shown) for form in found), *((text, self.texts) for text in texts)]:
            if self._typed and isinstance(told, PassingForm):
                told = told._replace(html=_TYPED_VALUE_RE.sub(r"\1", told.html))
            if told in kept:
                continue
            size = len(told[1])
            if len(kept) >= _MAX_KEPT or self._chars + size > _MAX_KEPT_CHARS:
                self.missing += 1
                return
            self._chars += size
            kept.append(told)

    async def stop(self) -> None:
        if self._stopped.is_set():
            return
        self._stopped.set()
        tasks = [t for t in (self._task, *self._watchers.values()) if t]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.wait(tasks, timeout=_OPEN_TIMEOUT_S)
        for looks in self._followed:
            if looks._answered_at is not None:
                looks.answered()        # depuis la dernière réponse
        rests = await asyncio.gather(*(looks.last_look() for looks in self._followed), return_exceptions=True)
        for rest in rests:
            if not isinstance(rest, BaseException):
                self._tell(*rest)
