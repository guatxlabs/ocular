# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bornes du suivi des formulaires passagers, et ce que le verdict en fait. Les navigateurs réels
sont couverts par les tests d'intégration des captures."""
from __future__ import annotations

import asyncio

import pytest

from runner_recon import passing_forms
from runner_recon.passing_forms import FormWatch, PassingForm
from runner_recon.report import NOTHING_OBSERVED, dom_info, page_verdict, scan_page, with_passing

_TRAP = '<p>verify your account</p><form action="http://x.test/p"><input type="password"></form>'
_PLAIN = b"<html><body><p>Une page ordinaire, avec assez de mots.</p></body></html>"
_LAST = (_PLAIN, "", "https://site.test/")


class _Page:
    url = "https://site.test/"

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
async def test_a_lost_answer_is_asked_again(monkeypatch, then, missing):
    """La réponse perdue n'est pas oubliée par la page ; si elle ne peut plus revenir, elle manque."""
    asked = []

    class Frame:
        url = "https://site.test/"

        def is_detached(self):
            return False

        async def evaluate(self, _js, args):
            return [], "1"

    class Inside(Frame):
        def is_detached(self):
            return then == "detached" and len(asked) >= 2

        async def evaluate(self, _js, args):
            asked.append(args[2:])
            if len(asked) == 2 or (len(asked) > 2 and then == "silent"):
                await asyncio.sleep(10)
            born = "9e15" if then == "replaced" and len(asked) > 2 else "1"
            return [[n, f"<form>{n}", False] for n in range(1, len(asked) + 1) if n > args[3]], born
    monkeypatch.setattr(passing_forms, "_PERIOD_S", 0.01)
    monkeypatch.setattr(passing_forms, "_FRAME_TIMEOUT_S", 0.05)
    page = _Page()
    page.main_frame, inside = Frame(), Inside()
    page.frames = [page.main_frame, inside]
    watch = await _run(FormWatch("camoufox", lambda: [page]))
    assert asked[:3] == [["", 0], ["1", 1], ["1", 1]] and watch.missing == missing
    if then == "answers":
        assert len(watch.shown) == len(asked)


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
            return [], "1"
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
