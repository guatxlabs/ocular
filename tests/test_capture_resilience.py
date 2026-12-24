# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Navigateur, pilote ou filtre perdus pendant une capture (`runner_recon/capture.py`).

Rien n'a été vu du site : échec, sans résultat. Quelque chose a été vu : on le garde, et le
résultat se dit incomplet. Aucun navigateur ici ; les vrais plantages sont dans
`test_browser_crash_integration.py`."""

import asyncio
import contextlib
import io
import sys
from types import ModuleType, SimpleNamespace

import pytest

import runner_recon.capture as cap
from engine.egress_relay import EXIT_FILTER_UNREACHABLE, FilterUnreachable
from engine.wrapper import EXIT_BROWSER_FAILED, BrowserFailed


@pytest.mark.parametrize("function,stdin", [
    ("capture_url", ""), ("capture_scripted", '{"url": "https://a.test/", "steps": []}')])
@pytest.mark.parametrize("failure,code", [
    (FilterUnreachable(), EXIT_FILTER_UNREACHABLE),
    (BrowserFailed(), EXIT_BROWSER_FAILED),
    (RuntimeError("Connection closed"), EXIT_BROWSER_FAILED),
])
def test_a_capture_that_saw_nothing_is_a_failure_not_a_result(monkeypatch, capsys, function, stdin,
                                                             failure, code):
    """Un résultat, même « unknown », se lirait comme un avis sur le site."""
    async def refused(*a, **k):
        raise failure

    monkeypatch.setattr(cap, function, refused)
    monkeypatch.setattr("sys.argv", ["capture", "--url", "https://a.test/"])
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    assert cap.main() == code
    assert capsys.readouterr().out == ""


def test_the_process_leaves_at_once_with_its_code(monkeypatch):
    codes = []
    monkeypatch.setattr(cap.os, "_exit", codes.append)
    for code in (EXIT_FILTER_UNREACHABLE, 0):
        cap.leave(code)
    assert codes == [EXIT_FILTER_UNREACHABLE, 0]


class _Page:
    """Navigateur dont le filtre tombe : `reached` dit s'il a répondu une fois avant."""
    url = "https://a.test/"

    def __init__(self, reached):
        self._reached = reached

    async def new_page(self, contacts):
        contacts.filter_lost, contacts.filter_reached = True, self._reached
        return self

    async def goto(self, *a, **k):
        raise RuntimeError("NS_ERROR_PROXY_BAD_GATEWAY")

    async def content(self):
        return "<p>rien à voir</p>"

    async def title(self):
        return ""

    async def screenshot(self, **k):
        return b"PNG"

    async def evaluate(self, *a):
        return False if self._reached else "about:neterror?e=proxyConnectFailure"

    def on(self, *a):
        pass

    def is_closed(self):
        return False


@pytest.fixture
def lost_filter(monkeypatch):
    """`lost_filter(reached)` : les deux chemins de capture, sur un filtre perdu."""
    def install(reached):
        @contextlib.asynccontextmanager
        async def session():
            yield _Page(reached)
        monkeypatch.setattr(cap, "_camoufox_session", session)
        monkeypatch.setattr(cap, "capture_observe_seconds", lambda: (0.0, 0.0))
        return lambda: (cap.capture_url("https://a.test/"), cap.capture_scripted("https://a.test/", []))
    return install


async def test_a_filter_lost_before_the_page_opened_fails_the_capture(lost_filter):
    for capture in lost_filter(reached=False)():
        with pytest.raises(FilterUnreachable):
            await capture


async def test_a_filter_lost_later_keeps_the_evidence_and_says_so(lost_filter):
    """Sinon, une page qui sature le filtre ferait jeter tout ce qu'on a vu d'elle."""
    for capture in lost_filter(reached=True)():
        result, _ = await capture
        assert [c.level for c in result.console if "filtre de sortie" in c.text] == ["error"]
        assert result.incomplete == "no_egress" and result.verdict == "unknown"


_LOGIN = "<title>Banque</title><form action='http://collecte.test/p'><input type=password></form>"


class _Request(SimpleNamespace):
    """Playwright rend un objet par requête, qui sert de clé."""
    __hash__ = object.__hash__

    def is_navigation_request(self):
        return False


class _Dying:
    """Page qui meurt, ou se fige, à un moment donné :

    `goto` pendant l'ouverture, `shot` avant l'écran initial, `later` pendant l'observation,
    `end` juste après la dernière lecture du document.
    `answered` : le site avait déjà répondu. `closes` : ce que Playwright sait de la mort
    d'une page ; il ne sait rien de celle de son propre pilote."""
    url = "https://a.test/"

    def __init__(self, when, answered=True, closes=True, frozen=False, html=_LOGIN):
        self._when, self._answered, self._closes = when, answered, closes
        self._frozen, self._html = frozen, html
        self._listeners = {}
        self._dead = False
        self.context = SimpleNamespace(close=self._nothing)

    async def _nothing(self):
        pass

    async def new_page(self, contacts):
        return self

    def on(self, event, listener):
        self._listeners.setdefault(event, []).append(listener)

    def is_closed(self):
        return self._dead and self._closes and not self._frozen

    def die(self):
        self._dead = True

    async def _alive(self):
        if self._dead and self._frozen:
            await asyncio.Event().wait()
        if self._dead:
            raise RuntimeError("Target page, context or browser has been closed" if self._closes
                               else "Connection closed while reading from the driver")

    async def goto(self, *a, **k):
        await self._alive()
        request = _Request(url=self.url, method="GET", resource_type="document", post_data=None,
                           frame=None, redirected_from=None)
        for listener in self._listeners.get("request", []):
            listener(request)
        if self._answered:
            for listener in self._listeners.get("response", []):
                listener(SimpleNamespace(request=request, status=200, url=self.url, headers={}))
        if self._when == "goto":
            self.die()
        await self._alive()
        if self._when == "shot":
            self.die()

    async def screenshot(self, timeout=None, **k):
        if self._dead and self._frozen:
            raise TimeoutError
        await self._alive()
        return b"PNG"

    async def content(self):
        await self._alive()
        return self._html

    async def title(self):
        await self._alive()
        return "Banque"

    async def evaluate(self, script, *a):
        # La recherche d'un challenge suit l'écran initial ; `documentURI`, la dernière lecture.
        if self._when == ("end" if "documentURI" in script else "later"):
            self.die()
        await self._alive()
        return False


@pytest.fixture
def dying(monkeypatch):
    """Installe une page mourante. `close_fails` : le navigateur ne se ferme plus non plus."""
    monkeypatch.setattr(cap, "capture_observe_seconds", lambda: (0.0, 0.0))
    monkeypatch.setitem(sys.modules, "vision", ModuleType("vision"))       # OpenCV : dans l'image seulement
    for bound in ("_DOM_FINALIZE_TIMEOUT_S", "_TURNSTILE_TIMEOUT_S", "_FIRST_DOM_TIMEOUT_S",
                  "_ANSWER_TIMEOUT_S", "_SCREENSHOT_TIMEOUT_S", "_FINISH_TIMEOUT_S"):
        monkeypatch.setattr(cap, bound, 0.1)

    def install(page, close_fails=False):
        @contextlib.asynccontextmanager
        async def session():
            yield page
            if close_fails:
                raise RuntimeError("Browser.close: Connection closed while reading from the driver")
        monkeypatch.setattr(cap, "_camoufox_session", session)
    return install


@pytest.mark.parametrize("closes", [True, False], ids=["navigateur", "pilote"])
@pytest.mark.parametrize("scripted", [False, True], ids=["capture", "script"])
async def test_a_browser_that_died_before_any_answer_fails_the_capture(dying, scripted, closes):
    dying(_Dying("goto", answered=False, closes=closes), close_fails=not closes)
    with pytest.raises(BrowserFailed):
        await (cap.capture_scripted("https://a.test/", []) if scripted else cap.capture_url("https://a.test/"))


@pytest.mark.parametrize("closes", [True, False], ids=["navigateur", "pilote"])
@pytest.mark.parametrize("when", ["goto", "shot", "later"])
@pytest.mark.parametrize("scripted", [False, True], ids=["capture", "script"])
async def test_a_browser_that_died_later_keeps_the_evidence_and_says_so(dying, scripted, when, closes):
    """Une page qui fait tomber le navigateur effacerait sinon ses propres traces."""
    dying(_Dying(when, closes=closes), close_fails=not closes)
    result, _ = await (cap.capture_scripted("https://a.test/", []) if scripted
                       else cap.capture_url("https://a.test/"))
    assert [n.url for n in result.network] == ["https://a.test/"]
    assert result.incomplete == "browser_failed"
    assert [c.level for c in result.console if "résultat incomplet" in c.text] == ["error"]
    assert result.verdict != "benign"


@pytest.mark.parametrize("frozen,cause", [(False, "browser_failed"), (True, "page_unreadable")])
async def test_what_the_page_showed_first_survives_its_death(dying, frozen, cause):
    dying(_Dying("later", frozen=frozen))
    result, blobs = await cap.capture_url("https://a.test/")
    assert result.incomplete == cause
    assert [f["action"] for f in result.dom.forms] == ["http://collecte.test/p"]
    assert result.dom.title == "Banque" and result.screenshots
    assert _LOGIN.encode() in blobs.values()


@pytest.mark.parametrize("scripted", [False, True], ids=["capture", "script"])
async def test_a_form_shown_with_a_challenge_survives_its_solving(dying, monkeypatch, scripted):
    """Un kit peut poser un vrai challenge sur son formulaire, puis tout effacer une fois résolu."""
    page = _Dying("never")

    async def solve(*_, **__):
        page._html = "<p>rien à voir</p>"
        return True
    monkeypatch.setattr(cap, "solve_turnstile", solve)
    dying(page)
    result, _ = await (cap.capture_scripted("https://a.test/", []) if scripted else cap.capture_url("https://a.test/"))
    assert [f["action"] for f in result.dom.forms] == ["http://collecte.test/p"] and result.verdict != "benign"


@pytest.mark.parametrize("frozen", [False, True])
async def test_an_early_reading_never_makes_a_page_benign(dying, frozen):
    dying(_Dying("later", frozen=frozen, html="<p>rien à voir</p>"))
    result, _ = await cap.capture_url("https://a.test/")
    assert result.verdict == "unknown"


@pytest.mark.parametrize("scripted", [False, True], ids=["capture", "script"])
async def test_a_page_that_dies_after_the_last_reading_is_not_benign(dying, scripted):
    dying(_Dying("end", html="<p>rien à voir</p>"))
    result, _ = await (cap.capture_scripted("https://a.test/", []) if scripted
                       else cap.capture_url("https://a.test/"))
    assert (result.incomplete, result.verdict) == ("browser_failed", "unknown")


async def test_a_page_frozen_from_the_start_keeps_its_traffic(dying):
    dying(_Dying("shot", frozen=True))
    result, _ = await cap.capture_url("https://a.test/")
    assert [n.url for n in result.network] == ["https://a.test/"]
    assert result.incomplete == "page_unreadable"


@pytest.mark.parametrize("when,frozen", [("goto", False), ("shot", False), ("shot", True),
                                         ("later", False), ("later", True)])
async def test_a_page_that_dies_in_a_shared_browser_is_replayed_alone(dying, when, frozen):
    """La faute est peut-être celle d'une autre page du lot."""
    dying(_Dying(when, frozen=frozen))
    emitted = []
    await cap.capture_batch([{"job_id": "a", "url": "https://a.test/"}], lambda *job: emitted.append(job))
    assert emitted == []


async def test_a_healthy_page_is_complete(dying):
    dying(_Dying("never"))
    for capture in (cap.capture_url("https://a.test/"), cap.capture_scripted("https://a.test/", [])):
        result, _ = await capture
        assert result.incomplete is None


async def test_a_browser_that_will_not_close_does_not_cost_the_result(dying):
    dying(_Dying("never"), close_fails=True)
    for capture in (cap.capture_url("https://a.test/"), cap.capture_scripted("https://a.test/", [])):
        result, _ = await capture
        assert result.incomplete is None and result.network
