# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bornes du suivi des formulaires passagers, et ce que le verdict en fait. Les navigateurs réels
sont couverts par les tests d'intégration des captures."""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from types import SimpleNamespace

import pytest

from engine.browser_js import OWN_MARK

from runner_recon import passing_forms
from runner_recon.passing_forms import FormWatch, PassingForm, PassingText, _ChromiumLooks
from runner_recon.report import NOTHING_OBSERVED, dom_info, page_verdict, scan_page, with_passing

_TRAP = '<p>verify your account</p><form action="http://x.test/p"><input type="password"></form>'
_PLAIN = b"<html><body><p>Une page ordinaire, avec assez de mots.</p></body></html>"
_LAST = (_PLAIN, "", "https://site.test/")


class _Context:
    def __init__(self):
        self.say = None

    def on(self, event, listener):
        if event == "console":
            self.say = lambda text, page=None: listener(SimpleNamespace(text=text, page=page))

    async def add_init_script(self, _script):
        pass


class _Page:
    url = "https://site.test/"

    def __init__(self):
        self.context = _Context()

    def is_closed(self) -> bool:
        return False


def _watch(monkeypatch, look, departures=lambda: (False, 0)) -> FormWatch:
    class Looks(passing_forms._Looks):
        def __init__(self, page, label, tell):
            super().__init__()

        async def look(self):
            return await look()
    monkeypatch.setattr(passing_forms, "_ChromiumLooks", Looks)
    monkeypatch.setattr(passing_forms, "_PERIOD_S", 0.01)
    monkeypatch.setattr(passing_forms, "_HELD_S", 0.05)
    page = _Page()
    return FormWatch("chromium", lambda: [page], departures)


async def _run(watch: FormWatch, seconds: float = 0.2) -> FormWatch:
    await watch.start()
    await asyncio.sleep(seconds)
    await watch.stop()
    return watch


@pytest.mark.asyncio
async def test_a_page_cannot_fill_the_memory(monkeypatch):
    """Au-delà du volume, un formulaire manque : la page n'est plus « benign »."""
    turn = iter(range(10_000))
    monkeypatch.setattr(passing_forms, "_MAX_KEPT_CHARS", 1000)

    async def look():
        return [PassingForm(None, f"{next(turn):0400}", "1")], 0
    watch = await _run(_watch(monkeypatch, look))
    assert len(watch.shown) == 2 and watch.missing


@pytest.mark.asyncio
@pytest.mark.parametrize("leaving", [True, False])
async def test_a_look_held_back_by_a_departure_is_missing(monkeypatch, leaving):
    """Sans départ, une réponse lente n'est qu'une machine chargée."""
    async def look():
        await asyncio.sleep(10)
    watch = await _run(_watch(monkeypatch, look, lambda: (leaving, int(leaving))))
    assert watch.missing == leaving and not watch.shown


@pytest.mark.asyncio
@pytest.mark.parametrize("closed_roots,late", [(True, True), (True, False), (False, True)])
async def test_a_closed_shadow_asked_too_late_is_missing(monkeypatch, closed_roots, late):
    """Rien d'autre ne le voit dans Chromium : sans réponse à temps, un formulaire a pu y passer."""
    async def look():
        await asyncio.sleep(0.15 if late else 0)
        return [], 0
    monkeypatch.setattr(passing_forms, "_LATE_S", 0.1)
    watch = await _run(_watch(monkeypatch, look))
    assert watch.unseen(closed_roots) == (closed_roots and late)


@pytest.mark.asyncio
@pytest.mark.parametrize("then,missing", [("answers", 0), ("silent", 1), ("detached", 1), ("replaced", 1)])
async def test_a_silent_frame_is_missing_unless_it_speaks_again(monkeypatch, then, missing):
    """Un shadow root posé sur un élément déjà là n'est vu qu'en reparcourant la page."""
    asked = []

    class Frame:
        url = "https://site.test/"

        def is_detached(self):
            return False

        async def evaluate(self, _js, _args):
            return "1"

    class Inside(Frame):
        def is_detached(self):
            return then == "detached" and len(asked) >= 2

        async def evaluate(self, _js, _args):
            asked.append(1)
            if len(asked) == 2 or (len(asked) > 2 and then == "silent"):
                await asyncio.sleep(10)
            return "9e15" if then == "replaced" and len(asked) > 2 else "1"
    monkeypatch.setattr(passing_forms, "_PERIOD_S", 0.01)
    monkeypatch.setattr(passing_forms, "_FRAME_TIMEOUT_S", 0.05)
    page = _Page()
    page.main_frame, inside = Frame(), Inside()
    page.frames = [page.main_frame, inside]
    watch = await _run(FormWatch("camoufox", lambda: [page]))
    assert watch.missing == missing


def _said(kind, value, frame="", born=None, in_shadow=False, mark=OWN_MARK, number=1, who=None, relayed=None,
          address="https://site.test/"):
    return mark + json.dumps([kind, value, in_shadow, frame, str(1000 * (born or time.time())), address,
                              who or uuid.uuid4().hex, number, *([] if relayed is None else [relayed])])


@pytest.mark.asyncio
async def test_only_our_own_messages_are_heard():
    page = _Page()
    page.main_frame, page.frames = None, []
    watch = FormWatch("camoufox", lambda: [page])
    await watch.start()
    page.context.say(_said("form", _TRAP, mark="ocular-deviné"))
    page.context.say(_said("form", _TRAP, frame="https://cadre.test/"))
    page.context.say(_said("text", "Votre compte est suspendu"))
    page.context.say(_said("lost", ""))
    await watch.stop()
    assert [form.source for form in watch.shown] == ["https://cadre.test/"]
    assert [told.text for told in watch.texts] == ["Votre compte est suspendu"] and watch.missing == 1


@pytest.mark.asyncio
async def test_a_new_address_forgets_what_the_previous_one_showed():
    """Même dit en retard, par un document né avant."""
    page = _Page()
    page.main_frame, page.frames = None, []
    watch = FormWatch("camoufox", lambda: [page], typed=True)
    await watch.start()
    page.context.say(_said("form", _TRAP))
    before = time.time() - 5
    watch.forget(None)
    page.context.say(_said("form", _TRAP, born=before))
    page.context.say(_said("text", "Votre compte est suspendu", born=before))
    assert not (watch.shown or watch.texts or watch.missing)
    page.context.say(_said("form", '<input type="password" value="saisi" name="p">'))
    await watch.stop()
    assert [form.html for form in watch.shown] == ['<input type="password"  name="p">']


@pytest.mark.asyncio
async def test_an_address_that_changes_nothing_forgets_nothing():
    """Elle a livré un fichier, ou n'a pas répondu : la page d'avant est toujours là, et parle encore."""
    page = _Page()
    page.main_frame, page.frames = None, []
    watch = FormWatch("camoufox", lambda: [page])
    await watch.start()
    old = time.time() - 60
    page.context.say(_said("form", _TRAP, born=old))
    for _ in range(2):
        watch.forget(str(1000 * old))
    page.context.say(_said("text", "Votre compte est suspendu", born=old))
    page.context.say(_said("lost", "", born=old))
    still, after = watch.seen_on(str(1000 * old)), watch.seen_on(str(1000 * time.time()))
    await watch.stop()
    assert (len(still.shown), len(still.texts), still.unseen(False)) == (1, 1, 1)
    assert not (after.shown or after.texts or after.unseen(False))


@pytest.mark.asyncio
@pytest.mark.parametrize("failures,looks,missing", [(1, 9, 0), (99, 9, 1), (99, 1, 1)])
async def test_a_frame_that_only_fails_is_missing(monkeypatch, failures, looks, missing):
    """Une erreur isolée : elle changeait de document. Toujours, ou à la fin : on n'en sait rien."""
    class Frame:
        url = "https://site.test/"

        def __init__(self, failures):
            self.failures = failures

        def is_detached(self):
            return False

        async def evaluate(self, _js, _args):
            self.failures -= 1
            if self.failures >= 0:
                raise RuntimeError("lecture impossible")
            return "1"
    page = _Page()
    page.main_frame = Frame(0)
    page.frames = [page.main_frame, Frame(failures)]
    camoufox = passing_forms._CamoufoxLooks(page, None, lambda *_: None)
    cut = sum([(await camoufox.look())[1] for _ in range(looks)])
    assert cut + (await camoufox.last_look())[1] == missing


@pytest.mark.asyncio
async def test_a_page_that_never_answers_well_is_missing_once(monkeypatch):
    async def look():
        raise RuntimeError("réponse trop profonde")
    assert (await _run(_watch(monkeypatch, look))).missing == 1


@pytest.mark.asyncio
async def test_without_its_observer_a_page_is_not_cleared():
    """`_Page` n'a pas de protocole de débogage : rien ne peut s'y poser."""
    page = _Page()
    watch = await _run(FormWatch("chromium", lambda: [page]), 0)
    assert watch.missing == 1


@pytest.mark.asyncio
async def test_a_failed_look_does_not_end_the_watch(monkeypatch):
    turn = iter([True, False])

    async def look():
        if next(turn, False):
            raise RuntimeError("navigation")
        return [PassingForm(None, _TRAP, "1")], 0
    watch = await _run(_watch(monkeypatch, look))
    assert [form.html for form in watch.shown] == [_TRAP] and not watch.missing


def _judged(*shown: PassingForm, documents=(), last_id="1"):
    watch = FormWatch("camoufox", lambda: [])
    watch.shown = list(shown)
    observed = with_passing(NOTHING_OBSERVED._replace(documents=list(documents)), watch, _LAST, last_id)
    return observed, page_verdict(_PLAIN, scan_page(_PLAIN, observed), observed)


@pytest.mark.parametrize("source,document,expected", [
    (None, "1", "initial"),
    ("shadow-dom", "1", "shadow-dom"),
    ("https://cadre.test/", "1", "https://cadre.test/"),
    ("shadow-dom", "0", "https://avant.test/"),       # d'une page quittée depuis
])
def test_a_passing_form_names_where_it_was(source, document, expected):
    observed, verdict = _judged(PassingForm(source, _TRAP, document, "https://avant.test/"))
    (form,) = dom_info(*_LAST, observed=observed).forms
    assert verdict == "malicious" and form["source"] == expected


def test_a_form_still_there_is_not_told_twice():
    documents = [("https://cadre.test/", f"<html>{_TRAP}</html>")]
    observed, _ = _judged(PassingForm("https://cadre.test/", _TRAP, "1"), documents=documents)
    assert observed.earlier == ()


def test_an_earlier_state_of_a_frame_adds_only_what_is_new():
    later = ("https://cadre.test/", _TRAP.replace("<form", "<b></b><form"))
    observed, _ = _judged(PassingForm("https://cadre.test/", _TRAP, "1"), documents=[later])
    alone = scan_page(_PLAIN, NOTHING_OBSERVED._replace(documents=[later]))
    assert len(observed.earlier) == 1 and scan_page(_PLAIN, observed).findings == alone.findings


_LOGIN = b'<html><body><form action="/in"><input type="password"></form></body></html>'


@pytest.mark.parametrize("source,document,verdict", [
    (None, "1", "suspicious"),
    ("shadow-dom", "1", "suspicious"),
    ("https://cadre.test/", "1", "benign"),       # le champ est dans un autre document
    (None, "0", "benign"),                        # d'une page quittée depuis
])
def test_a_passing_text_weighs_only_where_it_was(source, document, verdict):
    watch = FormWatch("camoufox", lambda: [])
    watch.texts = [PassingText(source, "Votre compte est suspendu", document, "https://avant.test/")]
    observed = with_passing(NOTHING_OBSERVED, watch, (_LOGIN, "", "https://site.test/"), "1")
    scan = scan_page(_LOGIN, observed)
    assert page_verdict(_LOGIN, scan, observed) == verdict
    assert "Account suspended text" in {f.rule for f in scan.findings}


def test_code_quoted_in_a_passing_text_accuses_nobody():
    watch = FormWatch("camoufox", lambda: [])
    watch.texts = [PassingText(None, "eval(atob('MQ==')) puis unescape('%41') : un cours de JavaScript", "1")]
    observed = with_passing(NOTHING_OBSERVED, watch, _LAST, "1")
    assert page_verdict(_PLAIN, scan_page(_PLAIN, observed), observed) == "benign"


@pytest.mark.asyncio
@pytest.mark.parametrize("status,headers,body,missing", [
    (200, {}, b'<template shadowrootmode="closed">', 1),
    (200, {}, b"<template ShadowRootMode" + b" " * 40 + b"= closed>", 1),
    (200, {}, '<template shadowrootmode="closed">'.encode("utf-16"), 1),
    (200, {}, b'<template shadow\x1b(Brootmode="closed">', 1),       # ISO-2022-JP
    (300, {}, b"<template shadowrootmode=closed>", 1),
    (302, {}, b"<template shadowrootmode=closed>", 1),               # sans adresse où aller : affichée
    (302, {"location": "/suite"}, RuntimeError("aucun corps"), 0),
    (200, {}, RuntimeError("page partie"), 1),
    (200, {}, b"<template shadowrootmode='open'>", 0),
    (200, {}, b"<p>Une page ordinaire</p>", 0),
])
async def test_the_html_received_tells_what_the_page_hides(status, headers, body, missing):
    async def read():
        if isinstance(body, Exception):
            raise body
        return body
    cut = []
    looks = passing_forms._ChromiumLooks(None, None, lambda _found, n=0, *_: cut.append(n))
    looks._on_response(SimpleNamespace(status=status, headers=headers, body=read,
                                       request=SimpleNamespace(resource_type="document")))
    await looks.last_look()
    assert sum(cut) == missing


@pytest.mark.asyncio
async def test_a_popup_never_announced_speaks_through_its_page():
    """Ses messages arrivent par les fenêtres qui l'ont ouverte. Une popup annoncée, elle, est aussi
    entendue directement, et ne compte qu'une fois."""
    page = _Page()
    page.main_frame, page.frames = None, []
    watch = FormWatch("camoufox", lambda: [page])
    await watch.start()
    mute = {"address": "about:blank", "who": "muette", "relayed": ""}
    page.context.say(_said("popup", "", number=1, **mute))
    page.context.say(_said("form", _TRAP, number=2, **mute))
    page.context.say(_said("form", _TRAP, number=2, **mute))         # répété par une autre fenêtre
    page.context.say(_said("shown", "Votre compte est suspendu", number=3, **mute))
    page.context.say(_said("popup", "", who="annoncée"), SimpleNamespace(url="https://popup.test/"))
    page.context.say(_said("shown", "Lue par ailleurs, celle-ci", number=2, who="annoncée", relayed=""))
    page.context.say(_said("unread", "", number=3, who="annoncée", relayed=""))
    await watch.stop()
    assert [form.source for form in watch.shown] == ["about:blank"]
    assert [told.text for told in watch.texts] == ["Votre compte est suspendu"] and not watch.missing


@pytest.mark.asyncio
@pytest.mark.parametrize("last,silence,announced,missing", [
    ("popup", 0, False, 0),
    ("popup", 9, False, 1),             # les fenêtres qui la répétaient sont parties
    ("gone", 9, False, 0),
    ("left", 0, False, 1),              # un autre document lui succède, et personne ne l'entend
    ("popup", 9, True, 0),
])
async def test_a_popup_left_without_a_voice_is_missing(monkeypatch, last, silence, announced, missing):
    page = _Page()
    page.main_frame, page.frames = None, []
    watch = FormWatch("camoufox", lambda: [page])
    await watch.start()
    page.context.say(_said(last, "", who="muette", relayed=""))
    if announced:
        page.context.say(_said("popup", "", who="muette"))      # le même message, arrivé après
    monkeypatch.setattr(passing_forms, "_SILENCE_S", 3.0 - silence)
    await watch.stop()
    assert watch.missing == missing


@pytest.mark.asyncio
@pytest.mark.parametrize("who,place,missing", [
    ("second", "page:0", 0),            # même fenêtre, document suivant
    ("premier", "page:0", 0),           # même observateur, qui a survécu au remplacement
    ("autre", "page:1", 1),             # une autre popup ne répond pas à sa place
    ("autre", "", 1),                   # ni une popup que personne ne reconnaît
    ("autre", None, 1),                 # ni une popup annoncée
    ("premier", None, 0),               # annoncée après coup : tout ce qu'elle a dit est redit
])
async def test_only_the_same_window_answers_for_a_popup_document_that_left(who, place, missing):
    assert await _missing_after_a_departure(who=who, number=3, relayed=place) == missing


@pytest.mark.asyncio
@pytest.mark.parametrize("told", [
    {"who": "iframe", "number": 1, "relayed": "page:0", "frame": "about:srcdoc"},   # partie avec lui
    {"who": "premier", "number": 1, "relayed": ""},                 # d'avant son départ, arrivé après
    {"who": "ancien", "number": 1, "relayed": "page:0"},            # d'un document plus ancien encore
])
async def test_nothing_said_before_a_departure_answers_for_it(told):
    assert await _missing_after_a_departure(**told) == 1


async def _missing_after_a_departure(**told) -> int:
    page = _Page()
    page.main_frame, page.frames = None, []
    watch = FormWatch("camoufox", lambda: [page])
    await watch.start()
    page.context.say(_said("left", "", who="ancien", number=2, relayed="page:0"))
    page.context.say(_said("popup", "", who="premier", relayed="page:0"))
    page.context.say(_said("left", "", who="premier", number=2, relayed="page:0"))
    page.context.say(_said("popup", "", **told), SimpleNamespace(url="https://popup.test/"))
    await watch.stop()
    return watch.missing


def _node(name, *children, **more):
    return {"nodeName": name, "children": list(children), **more}


_CLOSED = _node("HTML", _node("DIV", shadowRoots=[_node("#document-fragment", shadowRootType="closed")]))
_OPEN = _node("HTML", _node("DIV", shadowRoots=[_node("#document-fragment", shadowRootType="open")]))


@pytest.mark.asyncio
@pytest.mark.parametrize("events,tree,age,filled,missing", [
    (["init", "DOMContentLoaded"], _CLOSED, 0, True, 1),
    (["init", "DOMContentLoaded"], _OPEN, 0, True, 0),
    (["init", "DOMContentLoaded"], _OPEN, 5, True, 1),          # lu trop tard : il a pu en perdre un
    (["init", "DOMContentLoaded"], _OPEN, 5, False, 0),         # `javascript:''`, sur une machine chargée
    (["init", "DOMContentLoaded"], None, 0, False, 1),          # parti avant d'être lu
    (["init", "navigated", "DOMContentLoaded"], _CLOSED, 0, True, 0),     # reçu : son HTML est lu ailleurs
    (["opened", "init", "DOMContentLoaded"], _CLOSED, 0, True, 0),
    (["init", "navigated", "init", "DOMContentLoaded"], _CLOSED, 0, True, 1),
    (["commit", "DOMContentLoaded"], _CLOSED, 0, True, 0),
    (["init", "load"], _CLOSED, 0, True, 0),                    # `javascript:void(0)` n'écrit rien
])
async def test_a_document_that_comes_from_nowhere_is_looked_into(events, tree, age, filled, missing):
    class Session:
        async def send(self, method, _params=None):
            if tree is None:
                raise RuntimeError("plus d'iframe")
            return {"backendNodeId": 7} if method == "DOM.getFrameOwner" else {
                "node": _node("IFRAME", contentDocument=tree)}
    cut = []
    looks = passing_forms._ChromiumLooks(None, None, lambda _found, n=0, *_: cut.append(n))
    looks._session = Session()
    looks._on_world({"context": {"id": 3, "name": passing_forms._WORLD, "auxData": {"frameId": "F"}}})
    for name in events:
        if name == "navigated":
            looks._on_document({"id": "F", "parentId": "P", "url": "https://site.test/"})
        elif name == "opened":
            looks._opened.add("F")
        else:
            if filled and name == "DOMContentLoaded":
                looks._on_form({"payload": json.dumps(["filled", "", False, ""]), "executionContextId": 3})
            looks._on_life({"frameId": "F", "name": name, "timestamp": time.monotonic() - age})
    await looks.last_look()
    assert sum(cut) == missing


@pytest.mark.parametrize("url,missing", [("JavaScript:opener.W", 1), ("https://popup.test/", 0), ("", 0)])
def test_a_popup_chromium_never_announces_is_missing(url, missing):
    cut = []
    passing_forms._ChromiumLooks(None, None, lambda _found, n=0: cut.append(n))._on_window({"url": url})
    assert sum(cut) == missing


@pytest.mark.parametrize("between,kept,written", [
    (["DIV"], {1}, True), (["BASE"], {1}, False), (["DIV", "br"], {1}, False), (["TEMPLATE", "DIV"], {1}, False),
    (["DIV"], set(), False), (["BASE"], {2}, False), (["BASE", "DIV"], {3}, True),
])
def test_a_kept_ancestor_covers_only_what_its_html_writes(between, kept, written):
    """Une balise vide s'écrit sans ce qu'un script y a rangé : 1 contient `between`, puis le formulaire."""
    looks = _ChromiumLooks(SimpleNamespace(), None, lambda *_: None)
    names = ["DIV", *between, "FORM"]
    for i, name in enumerate(names, 1):
        looks._nodes[i] = (i - 1 or None, {"nodeId": i, "nodeName": name, "nodeType": 1})
    assert looks._written_in(kept, len(names)) is written
    assert looks._written_in({len(names)}, len(names))
