# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Logique de runner_recon/observe.py sur un navigateur factice : bornes, durée
d'observation, classement des fichiers. Le comportement réel est prouvé par
tests/test_capture_exhaustive_integration.py."""
import asyncio
import hashlib
import time
from types import SimpleNamespace

import pytest

import runner_recon.capture as cap
import runner_recon.observe as observe
from engine.downloads import identify, is_smuggled
from engine.verdict import compute_capture_verdict
from engine.wrapper import NetworkCapture
from ocular_settings import capture_observe_seconds
from runner_recon.observe import PageObserver, closed_shadows


class _Page:
    def __init__(self, url="https://page.test/"):
        self.url = url
        self.main_frame = object()
        self.frames = []
        self.closed = False
        self._handlers = {}

    def on(self, event, handler):
        self._handlers.setdefault(event, []).append(handler)

    def fire(self, event, arg):
        for h in self._handlers.get(event, []):
            h(arg)

    async def close(self):
        self.closed = True

    def is_closed(self):
        return self.closed


class _Request:
    post_data = None
    method = "GET"

    def __init__(self, url, frame, resource_type="document", redirected_from=None):
        self.url, self.frame, self.resource_type = url, frame, resource_type
        self.redirected_from = redirected_from

    def is_navigation_request(self):
        return self.resource_type == "document"


class _Download:
    def __init__(self, tmp_path, url, name, data=b"PK\x03\x04", hang=False):
        self.url, self.suggested_filename, self._hang = url, name, hang
        self.file = tmp_path / hashlib.md5(url.encode()).hexdigest()
        self.file.write_bytes(data)
        self.cancelled = False

    async def path(self):
        if self._hang:
            await asyncio.sleep(60)
        return self.file

    async def cancel(self):
        self.cancelled = True

    async def delete(self):
        self.file.unlink()


class _Script:
    status = 200

    def __init__(self, url, body=b"eval(x)", fails=False):
        self.url, self._body, self._fails = url, body, fails
        self.request = _Request(url, None, "script")

    async def body(self):
        if self._fails:
            raise RuntimeError("corps indisponible")
        return self._body


class _SlowScript(_Script):
    """Comme dans un vrai navigateur, le corps n'est rendu qu'une fois arrivé."""
    def __init__(self, url, delay):
        super().__init__(url, b"1")
        self._arrives = time.monotonic() + delay

    async def finished(self):
        await asyncio.sleep(max(0.0, self._arrives - time.monotonic()))

    async def body(self):
        await self.finished()
        return self._body


class _Frame:
    reads = 0

    def __init__(self, url, html):
        self.url, self._html = url, html

    async def content(self):
        _Frame.reads += 1
        if self._html is None:
            await asyncio.sleep(60)
        return self._html


def _observer(displayed=True, clock=None):
    """Observateur sur une page qui a (ou non) affiché un document."""
    page = _Page("https://page.test/" if displayed else "about:blank")
    page.main_frame = _Frame(page.url, "")
    capture = NetworkCapture()
    obs = PageObserver(capture, **({"clock": clock} if clock else {}))
    obs.attach(page)
    if displayed:
        page.fire("framenavigated", page.main_frame)
    return obs, page, capture


def _commit(page, url):
    page.main_frame.url = page.url = url
    page.fire("framenavigated", page.main_frame)


# --- téléchargements ----------------------------------------------------------

@pytest.mark.parametrize("head,name,kind,executable", [
    (b"MZ\x90", "facture.pdf", "pe", True),              # l'extension ment
    (b"", "facture.pdf.js", "unknown", True),            # script sans signature
    (b"", "facture.exe. ", "unknown", True),             # Windows ignore « . » et espace finaux
    (b"PK\x03\x04", "archive.zip", "zip", False),
    (b"PK\x03\x04", "macro.docm", "zip", True),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "outil.msi", "ole", True),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ancien.doc", "ole", False),
    (b"\0" * 0x8001 + b"CD001", "image.bin", "iso", True),
    (b"  <!DOCTYPE HTML>", "page", "html", False),
    (b"%PDF-1.7", "doc.pdf", "pdf", False),
])
def test_identify(head, name, kind, executable):
    assert identify(head, name) == (kind, executable)


def test_smuggled_urls():
    assert is_smuggled("blob:https://x/1") and is_smuggled("DATA:application/x,a")
    assert not is_smuggled("https://x/blob:") and not is_smuggled(None)


@pytest.mark.asyncio
async def test_download_is_hashed_then_deleted(tmp_path):
    obs, page, _ = _observer()
    dl = _Download(tmp_path, "https://page.test/a.zip", "a.zip", b"MZ" + b"x" * 100)
    page.fire("download", dl)
    (d,) = (await obs.finish(5)).downloads
    assert d.sha256 == "sha256:" + hashlib.sha256(b"MZ" + b"x" * 100).hexdigest()
    assert (d.size, d.kind, d.executable, d.trigger, d.error) == (102, "pe", True, "page", None)
    assert not dl.file.exists()          # jamais conservé, même dans le conteneur


@pytest.mark.asyncio
async def test_unfinished_download_is_reported_and_cancelled(tmp_path, monkeypatch):
    monkeypatch.setattr(observe, "_DOWNLOAD_TIMEOUT_S", 0.05)
    obs, page, _ = _observer()
    dl = _Download(tmp_path, "https://page.test/lent.exe", "lent.exe", hang=True)
    page.fire("download", dl)
    (d,) = (await obs.finish(5)).downloads
    assert d.sha256 is None and "non terminé" in d.error and dl.cancelled
    assert d.executable                   # l'extension suffit à alerter


@pytest.mark.asyncio
async def test_downloads_are_bounded_and_the_rest_is_counted(tmp_path):
    obs, page, _ = _observer()
    for i in range(observe.MAX_DOWNLOADS + 3):
        page.fire("download", _Download(tmp_path, f"https://page.test/{i}", f"{i}.zip"))
    seen = await obs.finish(5)
    assert len(seen.downloads) == observe.MAX_DOWNLOADS and seen.dropped == 3


@pytest.mark.asyncio
async def test_harmless_files_cannot_hide_the_dangerous_one(tmp_path):
    obs, page, _ = _observer()
    page.fire("download", _Download(tmp_path, "https://page.test/w", "premier.exe", b"MZ"))
    for i in range(observe.MAX_DOWNLOADS - 1):
        page.fire("download", _Download(tmp_path, f"https://page.test/{i}", f"{i}.zip"))
    page.fire("download", _Download(tmp_path, "https://page.test/x", "charge.exe", b"MZ"))
    page.fire("download", _Download(tmp_path, "blob:https://page.test/y", "y.zip"))
    seen = await obs.finish(5)
    assert len(seen.downloads) == observe.MAX_DOWNLOADS and seen.dropped == 2
    assert [d.filename for d in seen.downloads[-2:]] == ["charge.exe", "y.zip"]
    assert seen.downloads[0].filename == "premier.exe"     # un fichier à risque ne cède pas sa place


@pytest.mark.asyncio
async def test_popup_address_is_bounded():
    obs, page, _ = _observer()
    page.fire("popup", _Page("https://popup.test/" + "a" * 100_000))
    assert len((await obs.finish(5)).popups[0]) == observe._POPUP_URL_CHARS


@pytest.mark.asyncio
async def test_download_trigger(tmp_path):
    now = [100.0]
    obs, page, _ = _observer(displayed=False, clock=lambda: now[0])
    popup = _Page("about:blank")

    def fire(target, url):
        target.fire("download", _Download(tmp_path, url, "a"))
    _commit(page, "about:blank")                           # émis au lancement par le navigateur
    fire(page, "https://page.test/1")                      # rien d'affiché : c'est l'URL soumise
    fire(page, "blob:https://page.test/2")                 # un `blob:` ne peut venir que d'une page
    page.fire("popup", popup)
    fire(popup, "https://page.test/3")
    _commit(page, "https://page.test/")
    _commit(page, "about:blank")                           # la page tente de se faire oublier
    fire(page, "https://page.test/4")
    obs.note_action()
    fire(page, "https://page.test/5")                      # réponse au clic de l'analyste
    now[0] += observe._ACTION_WINDOW_S + 1
    fire(page, "https://page.test/6")                      # minuterie de la page, pas un clic
    seen = await obs.finish(5)
    assert [d.trigger for d in seen.downloads] == ["navigation", "page", "page", "page", "steps", "page"]


@pytest.mark.asyncio
async def test_download_navigation_leaves_the_redirect_chain(tmp_path):
    obs, page, capture = _observer(displayed=False)
    first = _Request("https://court.test/", page.main_frame)
    page.fire("request", first)
    page.fire("request", _Request("https://page.test/", page.main_frame, redirected_from=first))
    # la page déclenche un fichier servi derrière sa propre redirection, et son
    # propre affichage n'est signalé qu'APRÈS (ordre des événements non garanti)
    link = _Request("https://page.test/dl", page.main_frame)
    page.fire("request", link)
    _commit(page, "https://page.test/#ancre")
    page.fire("request", _Request("https://cdn.test/f.zip", page.main_frame, redirected_from=link))
    page.fire("download", _Download(tmp_path, "https://cdn.test/f.zip", "f.zip"))
    assert capture.redirect_chain() == ["https://court.test/", "https://page.test/"]
    await obs.finish(5)


@pytest.mark.asyncio
async def test_page_cannot_erase_a_hop_by_downloading_its_url(tmp_path):
    obs, page, capture = _observer(displayed=False)
    for url in ("https://depart.test/", "https://collecte.test/", "https://banque.test/"):
        page.fire("request", _Request(url, page.main_frame))
        _commit(page, url)
    page.fire("download", _Download(tmp_path, "https://collecte.test/", "x"))
    assert capture.redirect_chain() == ["https://depart.test/", "https://collecte.test/", "https://banque.test/"]
    await obs.finish(5)


@pytest.mark.asyncio
async def test_submitted_url_redirecting_to_a_file_keeps_its_chain(tmp_path):
    obs, page, capture = _observer(displayed=False)
    first = _Request("https://court.test/", page.main_frame)
    page.fire("request", first)
    page.fire("request", _Request("https://cdn.test/f.exe", page.main_frame, redirected_from=first))
    page.fire("download", _Download(tmp_path, "https://cdn.test/f.exe", "f.exe"))
    assert capture.redirect_chain() == ["https://court.test/", "https://cdn.test/f.exe"]
    await obs.finish(5)


@pytest.mark.asyncio
async def test_slowness_does_not_buy_an_empty_result(tmp_path):
    """Un téléchargement et un script qui ne finissent jamais, et cent iframes
    muettes : le délai est tenu, et ce qui a été VU est rendu."""
    obs, page, _ = _observer()
    page.frames = [page.main_frame, _Frame("https://ok.test/", "<form>"),
                   *(_Frame(f"https://muet.test/{i}", None) for i in range(100))]
    page.fire("download", _Download(tmp_path, "https://page.test/lent.exe", "lent.exe", hang=True))
    hung = _Script("https://a.test/lent.js")

    async def never():
        await asyncio.sleep(60)
    hung.body = never
    page.fire("response", hung)
    _Frame.reads = 0
    observe_timeout, observe._FRAME_TIMEOUT_S = observe._FRAME_TIMEOUT_S, 0.05
    try:
        seen = await asyncio.wait_for(obs.finish(0.3), 2)
    finally:
        observe._FRAME_TIMEOUT_S = observe_timeout
    (d,), (s,) = seen.downloads, seen.scripts
    assert d.executable and d.trigger == "page" and d.error == "lecture interrompue"
    assert s.url == "https://a.test/lent.js" and s.sha256 is None
    assert seen.documents == [("https://ok.test/", "<form>")]
    assert _Frame.reads == observe.MAX_FRAMES       # borne sur les ESSAIS, pas les succès
    # 101 iframes : 1 lue, 19 muettes, 81 hors borne ; plus le fichier et le script.
    assert seen.dropped == 19 + 81 + 2


@pytest.mark.asyncio
@pytest.mark.parametrize("headers,read", [
    ({}, True), ({"content-length": "9000000"}, False), ({"content-length": "3000000"}, True),
    ({"content-length": "3000000", "content-encoding": "br"}, False), ({"content-length": "x"}, True),
])
async def test_oversized_scripts_are_not_loaded(headers, read):
    obs, page, _ = _observer()
    script = _Script("https://a.test/gros.js")
    script.headers = headers
    page.fire("response", script)
    seen = await obs.finish(5)
    assert (seen.scripts[0].sha256 is not None) is read and seen.dropped == (0 if read else 1)


@pytest.mark.asyncio
async def test_script_bodies_share_a_total_budget(monkeypatch):
    monkeypatch.setattr(observe, "_MAX_SCRIPTS_TOTAL_BYTES", 10)
    monkeypatch.setattr(observe, "_PARALLEL_BODIES", 1)
    obs, page, _ = _observer()
    for i in range(4):
        page.fire("response", _Script(f"https://a.test/{i}.js"))       # 7 octets chacun
    seen = await obs.finish(5)
    assert [s.size for s in seen.scripts] == [7, 7, None, None] and seen.dropped == 2


def test_submitted_url_always_stays_first_in_the_chain():
    # Une page qui se télécharge elle-même (même URL) ne doit pas effacer le départ.
    _, page, capture = _observer()
    page.fire("request", _Request("https://page.test/", page.main_frame))
    page.fire("request", _Request("https://suite.test/", page.main_frame))
    capture.forget_download_navigation("https://page.test/")
    assert capture.redirect_chain() == ["https://page.test/", "https://suite.test/"]


# --- popups, scripts, documents -------------------------------------------------

@pytest.mark.asyncio
async def test_popups_are_bounded_watched_and_outside_the_chain():
    obs, page, capture = _observer()
    popups = [_Page(f"https://popup{i}.test/") for i in range(observe.MAX_POPUPS + 2)]
    for p in popups:
        page.fire("popup", p)
    popups[0].fire("request", _Request("https://popup0.test/", popups[0].main_frame))
    seen = await obs.finish(5)
    await asyncio.sleep(0)               # laisse les fermetures s'exécuter
    assert seen.popups == [p.url for p in popups[:observe.MAX_POPUPS]] and seen.dropped == 2
    assert [p.closed for p in popups] == [False] * observe.MAX_POPUPS + [True] * 2
    assert [n["url"] for n in capture.network] == ["https://popup0.test/"]
    assert capture.navigations == []


@pytest.mark.asyncio
async def test_scripts_are_bounded_and_a_failed_read_is_kept(monkeypatch):
    monkeypatch.setattr(observe, "MAX_SCRIPTS", 2)
    obs, page, _ = _observer()
    page.fire("response", _Script("https://a.test/1.js"))
    page.fire("response", _Script("https://a.test/1.js"))      # déjà lu
    page.fire("response", _Script("https://a.test/2.js", fails=True))
    page.fire("response", _Script("https://a.test/3.js"))
    seen = await obs.finish(5)
    assert [(s.url[-4:], s.rules, s.size) for s in seen.scripts] == [
        ("1.js", ["Dynamic code evaluation"], 7), ("2.js", [], None)]
    assert seen.dropped == 2                               # le 2e non lu, le 3e hors borne


@pytest.mark.asyncio
async def test_empty_frames_cannot_hide_a_popup_or_a_real_frame():
    obs, page, _ = _observer()
    popup = _Page("https://popup.test/")
    popup.main_frame = _Frame("https://popup.test/", "<form id=popup>")
    popup.frames = [popup.main_frame]
    page.fire("popup", popup)
    page.frames = [page.main_frame, *(_Frame("about:blank", " ") for _ in range(50)),
                   _Frame("https://cadre.test/", "<form id=cadre>")]
    seen = await obs.finish(5)
    assert seen.documents == [("https://popup.test/", "<form id=popup>"), ("https://cadre.test/", "<form id=cadre>")]
    assert seen.dropped == 51 - observe.MAX_FRAMES


@pytest.mark.asyncio
async def test_documents_share_a_total_budget(monkeypatch):
    monkeypatch.setattr(observe, "_MAX_DOCUMENTS_TOTAL_CHARS", 20)
    obs, page, _ = _observer()
    page.frames = [_Frame(f"https://c{i}.test/", "x" * 8) for i in range(4)]
    seen = await obs.finish(5)
    assert len(seen.documents) == 2 and seen.dropped == 2


@pytest.mark.asyncio
async def test_whole_capture_holds_one_deadline(monkeypatch):
    """Page qui retient tout ce qu'elle peut : DOM, écrans, téléchargement. La
    capture rend quand même son résultat, avant que le broker ne la tue."""
    import sys
    import time
    import types
    monkeypatch.setattr(cap, "_CAPTURE_BUDGET_S", 1.5)
    monkeypatch.setattr(cap, "_AFTER_OBSERVATION_S", 1.0)
    monkeypatch.setitem(sys.modules, "vision", types.ModuleType("vision"))

    class Page(_Page):
        shots = 0

        async def goto(self, url, **k):
            self.fire("framenavigated", self.main_frame)

        async def screenshot(self, **k):
            Page.shots += 1
            if Page.shots > 1:
                await asyncio.sleep(60)
            return b"png"

        async def evaluate(self, js):
            return False

        async def content(self):
            await asyncio.sleep(60)
    page = Page()

    class Ctx:
        async def new_page(self, *_, **__):
            return page

    @cap.contextlib.asynccontextmanager
    async def session():
        yield Ctx()
    monkeypatch.setattr(cap, "_camoufox_session", session)
    monkeypatch.setattr(cap, "_CF_INDICATOR_POLL_ATTEMPTS", 0)
    t0 = time.monotonic()
    result, _ = await asyncio.wait_for(cap.capture_url("https://x.test/"), 8)
    assert time.monotonic() - t0 < 6 and result.verdict == "unknown"


@pytest.mark.asyncio
async def test_a_busy_page_is_still_read_as_it_opened(monkeypatch):
    """Occupée au moment de la première lecture, elle y répond pendant l'observation."""
    import sys
    import types
    monkeypatch.setattr(cap, "_FIRST_DOM_TIMEOUT_S", 0.05)
    monkeypatch.setenv("OCULAR_CAPTURE_OBSERVE_S", "1")
    monkeypatch.setenv("OCULAR_CAPTURE_OBSERVE_MAX_S", "1")
    monkeypatch.setitem(sys.modules, "vision", types.ModuleType("vision"))

    class Page(_Page):
        reads = 0

        async def goto(self, url, **k):
            self.fire("framenavigated", self.main_frame)

        async def screenshot(self, **k):
            return b"png"

        async def evaluate(self, js):
            return False

        async def title(self):
            return ""

        async def content(self):
            Page.reads += 1
            if Page.reads > 1:
                return "<p>Une page ordinaire</p>"
            await asyncio.sleep(0.4)
            return '<form action="https://collecte.example/p"><input type="password"></form>'
    page = Page()

    class Ctx:
        async def new_page(self, *_, **__):
            return page

    @cap.contextlib.asynccontextmanager
    async def session():
        yield Ctx()
    monkeypatch.setattr(cap, "_camoufox_session", session)
    monkeypatch.setattr(cap, "_CF_INDICATOR_POLL_ATTEMPTS", 0)
    result, _ = await asyncio.wait_for(cap.capture_url("https://x.test/"), 10)
    assert [f["source"] for f in result.dom.forms] == ["initial"] and result.verdict == "suspicious"


@pytest.mark.asyncio
async def test_a_page_that_withholds_its_answer_does_not_stop_the_clock():
    obs, _, _ = _observer()

    async def never():
        await asyncio.sleep(60)
    await asyncio.wait_for(obs.settle(0, 0.3, expects_redirect=never), 2)


@pytest.mark.asyncio
async def test_a_page_that_withholds_its_dom_is_reported_not_awaited(monkeypatch):
    monkeypatch.setattr(cap, "_DOM_FINALIZE_TIMEOUT_S", 0.05)

    class Page:
        async def content(self):
            await asyncio.sleep(60)
    console = []
    dom = await asyncio.wait_for(cap.bounded_dom(Page(), "https://x.test/", console), 2)
    assert dom == (b"", "", "https://x.test/") and "timeout" in console[0]["text"]


# --- durée d'observation --------------------------------------------------------

class _Clock:
    """Horloge avancée par `asyncio.sleep` : la durée se teste sans l'attendre."""

    def __init__(self, monkeypatch, events=()):
        self.now, self.events = 0.0, list(events)

        async def sleep(seconds):
            self.now += seconds or 0.01
            while self.events and self.events[0][0] <= self.now:
                self.events.pop(0)[1]()
        monkeypatch.setattr(observe.asyncio, "sleep", sleep)

    def __call__(self):
        return self.now


async def _settle(monkeypatch, events=lambda page: [], expects=None):
    page, clock = _Page(), _Clock(monkeypatch)
    obs = PageObserver(NetworkCapture(), clock=clock)
    obs.attach(page)
    clock.events = events(page)

    async def announced():
        return bool(expects)
    await obs.settle(8, 15, expects_redirect=announced)
    return clock.now


@pytest.mark.asyncio
async def test_quiet_page_is_observed_for_the_minimum(monkeypatch):
    assert 8 <= await _settle(monkeypatch) < 8.5


@pytest.mark.asyncio
async def test_active_page_is_observed_until_it_calms_down(monkeypatch):
    def events(page):
        return [(t, lambda: page.fire("request", _Request("https://x/", None, "fetch"))) for t in (7.5, 8.5, 9.5)]
    assert 11 <= await _settle(monkeypatch, events) < 11.5


@pytest.mark.asyncio
async def test_page_that_never_calms_down_stops_at_the_maximum(monkeypatch):
    def events(page):
        return [(t, lambda: page.fire("request", _Request("https://x/", None, "fetch"))) for t in range(1, 60)]
    assert 15 <= await _settle(monkeypatch, events) < 15.5


@pytest.mark.asyncio
async def test_announced_redirect_is_awaited_then_followed(monkeypatch):
    assert 15 <= await _settle(monkeypatch, expects=True) < 15.5      # annoncée, jamais venue

    def events(page):
        return [(11, lambda: page.fire("request", _Request("https://faux.test/", page.main_frame)))]
    assert 12.5 <= await _settle(monkeypatch, events, expects=True) < 13


@pytest.mark.parametrize("html,expected", [
    ('<meta http-equiv="refresh" content="9;url=/x">', True),
    ("<script>setTimeout(() => { location.href = '/x' }, 9000)</script>", True),
    ("<script>setInterval(function(){ window.location.replace(u) }, 1)</script>", True),
    ("<script>b.onclick = () => { location.href = '/x' }</script>", False),
    ("<script>setTimeout(track, 100); if (location == u) {}</script>", False),
])
@pytest.mark.asyncio
async def test_announces_redirect(html, expected):
    class Page:
        async def content(self):
            return html
    assert await cap.announces_redirect(Page()) is expected


def test_observation_settings_are_bounded(monkeypatch):
    monkeypatch.setenv("OCULAR_CAPTURE_OBSERVE_S", "20")
    monkeypatch.setenv("OCULAR_CAPTURE_OBSERVE_MAX_S", "5")
    assert capture_observe_seconds() == (20.0, 20.0)       # jamais max < min
    monkeypatch.setenv("OCULAR_CAPTURE_OBSERVE_MAX_S", "600")
    assert capture_observe_seconds()[1] == 40.0            # le broker tue à 90 s
    monkeypatch.delenv("OCULAR_CAPTURE_OBSERVE_S")
    monkeypatch.delenv("OCULAR_CAPTURE_OBSERVE_MAX_S")
    assert capture_observe_seconds() == (8.0, 15.0)


# --- navigation ------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("message", ["Page.goto: Download is starting", "NS_BINDING_ABORTED",
                                     "interrupted by another navigation"])
async def test_leaving_the_page_is_neither_an_error_nor_retried_in_http(message):
    calls = []

    class Page:
        async def goto(self, url, **k):
            calls.append(url)
            raise RuntimeError(message)
    console = []
    await cap._goto_with_fallback(Page(), "https://x.test/f.exe", 1000, console)
    assert calls == ["https://x.test/f.exe"] and console == []


# --- navigateur partagé -----------------------------------------------------------

@pytest.mark.asyncio
async def test_time_already_spent_on_the_page_counts_as_observation(monkeypatch):
    page, clock = _Page(), _Clock(monkeypatch)
    obs = PageObserver(NetworkCapture(), clock=clock)
    obs.attach(page)
    clock.now = 3.0                                  # 3 s de recherche d'un challenge
    await obs.settle(8, 15, since=0.0)
    assert 8 <= clock.now < 8.5


class _SharedPage(_Page):
    def __init__(self, challenge=False):
        super().__init__()
        self.challenge, self.context = challenge, self
        self.context_closed = False

    async def goto(self, url, **k):
        self.url = url

    async def add_init_script(self, script):
        pass

    async def screenshot(self, **k):
        return b"png"

    async def evaluate(self, js):
        return self.challenge if js == cap._CF_INDICATOR_JS else ""

    async def content(self):
        return "<html><body><p>x</p></body></html>"

    async def title(self):
        return "t"

    async def close(self):
        self.context_closed = True


def _shared_browser(monkeypatch, pages):
    class Browser:
        async def new_page(self, *_, **__):
            page = pages.pop(0)
            if isinstance(page, Exception):
                raise page
            return page

    @cap.contextlib.asynccontextmanager
    async def session():
        yield Browser()
    monkeypatch.setattr(cap, "_camoufox_session", session)
    monkeypatch.setattr(cap, "_CF_INDICATOR_POLL_INTERVAL_S", 0)


@pytest.mark.asyncio
async def test_batch_emits_what_succeeds_and_stays_silent_on_the_rest(monkeypatch):
    ok, challenged = _SharedPage(), _SharedPage(challenge=True)
    _shared_browser(monkeypatch, [ok, challenged, RuntimeError("navigateur mort")])
    out = []
    await cap.capture_batch([{"job_id": j, "url": f"https://{j}.test/"} for j in ("a", "defi", "mort")],
                            lambda job_id, result, blobs: out.append((job_id, result.target, result.verdict)))
    assert out == [("a", "https://a.test/", "benign")]       # jamais un « unknown » pour la panne d'un voisin
    assert ok.context_closed and challenged.context_closed


def test_batch_mode_writes_one_line_per_job(monkeypatch, capsys):
    import io
    import json
    import sys
    _shared_browser(monkeypatch, [_SharedPage(), _SharedPage()])
    monkeypatch.setattr(sys, "argv", ["capture", "--batch"])
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"jobs": [
        {"job_id": "a", "url": "https://a.test/"}, {"job_id": "b", "url": "https://b.test/"}]})))
    cap.main()
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert {(d["job_id"], d["result"]["target"]) for d in lines} == {("a", "https://a.test/"), ("b", "https://b.test/")}
    assert all(d["blobs"] for d in lines)


@pytest.mark.asyncio
async def test_a_page_frozen_during_the_challenge_search_gains_nothing(monkeypatch):
    """Elle bloque son script 20 s, puis agit : ce gel ne vaut pas observation."""
    seen = {}

    class Frozen(_SharedPage):
        async def evaluate(self, js):
            if js == cap._CF_INDICATOR_JS and not seen:
                seen["gel"] = real() + 20
                monkeypatch.setattr(cap.time, "monotonic", lambda: real() + 20)
            return await super().evaluate(js)
    real = cap.time.monotonic

    async def settle(self, low, high, *, expects_redirect=None, since=None):
        seen["credit"] = cap.time.monotonic() - since
    monkeypatch.setattr(PageObserver, "settle", settle)
    _shared_browser(monkeypatch, [Frozen()])
    await cap.capture_batch([{"job_id": "a", "url": "https://a.test/"}], lambda *a: None)
    assert seen["credit"] <= cap._CF_SEARCH_S + 0.5


def test_runner_exits_without_waiting_for_stuck_threads():
    import subprocess
    import sys
    code = ("import concurrent.futures as f, time, runner_recon.capture as c\n"
            "f.ThreadPoolExecutor(1).submit(time.sleep, 60)\n"
            "c.main = lambda: print('x' * 200_000) or 0\nc.leave(c.main())")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=20)
    assert done.returncode == 0 and len(done.stdout.strip()) == 200_000      # tout est sorti


# --- ce qui n'a pas été lu n'innocente pas la page ----------------------------

def _judged(seen):
    return compute_capture_verdict([], seen.downloads, seen.yara.report())


async def test_a_page_whose_contents_were_all_read_can_be_benign(tmp_path):
    obs, page, _ = _observer()
    page.fire("download", _Download(tmp_path, "https://a.test/f", "f.zip"))
    page.fire("response", _Script("https://a.test/s.js", b"1"))
    assert _judged(await obs.finish(2)) == "benign"


@pytest.mark.parametrize("final", [True, False])
async def test_a_file_that_never_ends_does_not_clear_the_page(tmp_path, final):
    obs, page, _ = _observer()
    page.fire("download", _Download(tmp_path, "https://a.test/f", "f.zip", hang=True))
    assert _judged(await obs.finish(0.1, final=final)) == "unknown"


async def test_files_dropped_unread_do_not_clear_the_page(tmp_path):
    obs, page, _ = _observer()
    for i in range(observe.MAX_DOWNLOADS + 1):
        page.fire("download", _Download(tmp_path, f"https://a.test/{i}", f"{i}.zip"))
    seen = await obs.finish(2)
    assert not any(d.error for d in seen.downloads) and _judged(seen) == "unknown"


async def test_a_file_that_lost_its_place_unread_is_counted(tmp_path):
    obs, page, _ = _observer()
    for i in range(observe.MAX_DOWNLOADS):
        page.fire("download", _Download(tmp_path, f"https://a.test/{i}", f"{i}.zip", hang=not i))
    await asyncio.sleep(0.05)
    page.fire("download", _Download(tmp_path, "https://a.test/x", "x.exe"))
    assert (await obs.finish(2)).yara.report().unscanned == 1


async def test_a_script_that_never_arrives_never_takes_a_place(monkeypatch):
    monkeypatch.setattr(observe, "_SCRIPT_TIMEOUT_S", 0.2)
    obs, page, _ = _observer()
    for i in range(observe._PARALLEL_BODIES):
        page.fire("response", _SlowScript(f"https://a.test/lent{i}.js", 60))
    await asyncio.sleep(0.25)
    assert not obs._bodies.locked()
    assert (await obs.finish(1)).dropped == observe._PARALLEL_BODIES


async def test_scripts_held_back_do_not_cost_the_others_their_place():
    """Quatre scripts dont la fin n'arrive pas : les suivants sont lus quand même."""
    obs, page, _ = _observer()
    for i in range(observe._PARALLEL_BODIES):
        page.fire("response", _SlowScript(f"https://a.test/lent{i}.js", 60))
    page.fire("response", _SlowScript("https://a.test/kit.js", 0))
    seen = await obs.finish(0.3)
    assert [s.url for s in seen.scripts if s.size] == ["https://a.test/kit.js"] and _judged(seen) == "unknown"


@pytest.mark.parametrize("final", [True, False])
async def test_what_is_still_being_read_does_not_clear_the_page(tmp_path, final):
    obs, page, _ = _observer()
    page.fire("response", _SlowScript("https://a.test/s.js", 60))
    seen = await obs.finish(0.1, final=final)
    assert obs.unread == 1 and _judged(seen) == "unknown"
    assert final or not obs.yara.report().exhausted       # en session, il finira peut-être d'arriver


async def test_a_file_evicted_while_it_is_read_does_not_clear_a_session(tmp_path):
    obs, page, _ = _observer()
    obs._interactive = True
    for i in range(observe.MAX_DOWNLOADS + 1):
        page.fire("download", _Download(tmp_path, f"https://a.test/{i}", f"{i}.zip", hang=not i))
    seen = await obs.finish(0.3, final=False)
    assert not any(d.error for d in seen.downloads) and _judged(seen) == "unknown"


async def test_scripts_beyond_the_limit_do_not_clear_the_page(monkeypatch):
    monkeypatch.setattr(observe, "MAX_SCRIPTS", 1)
    obs, page, _ = _observer()
    for i in range(2):
        page.fire("response", _Script(f"https://a.test/{i}.js", b"1"))
    assert _judged(await obs.finish(2)) == "unknown"


@pytest.mark.parametrize("limit", ["announced", "total", "slow", "pending", "unavailable"])
async def test_an_unread_script_does_not_clear_the_page(monkeypatch, limit):
    obs, page, _ = _observer()
    script = _Script("https://a.test/s.js", b"1", fails=limit == "unavailable")
    if limit == "announced":
        script.headers = {"content-length": "9000000"}
    if limit == "total":
        monkeypatch.setattr(observe, "_MAX_SCRIPTS_TOTAL_BYTES", 0)
    if limit in ("slow", "pending"):
        monkeypatch.setattr(observe, "_SCRIPT_TIMEOUT_S", 0.05 if limit == "slow" else 5)
        monkeypatch.setattr(script, "body", lambda: asyncio.sleep(60))
    page.fire("response", script)
    assert _judged(await obs.finish(0.3)) == "unknown"


@pytest.mark.parametrize("final", [True, False])
@pytest.mark.parametrize("limit", ["mute", "count", "total", "length", "shadow", "popups", "dead"])
async def test_an_unread_document_does_not_clear_the_page(monkeypatch, limit, final):
    obs, page, _ = _observer()
    frames = [_Frame(f"https://c{i}.test/", "x" * 8) for i in range(2)]
    if limit == "mute":
        monkeypatch.setattr(observe, "_FRAME_TIMEOUT_S", 0.05)
        frames[1]._html = None
    elif limit == "shadow":
        async def cut(*_):
            return ["<p>", True]
        frames[1].evaluate = cut
    elif limit == "popups":
        monkeypatch.setattr(observe, "MAX_POPUPS", 0)
        page.fire("popup", _Page("https://popup.test/"))
    elif limit == "dead":
        async def fails():
            raise RuntimeError("page morte")
        monkeypatch.setattr(obs, "documents", fails)
    else:
        name, value = {"count": ("MAX_FRAMES", 1), "total": ("_MAX_DOCUMENTS_TOTAL_CHARS", 10),
                       "length": ("_MAX_DOCUMENT_CHARS", 7)}[limit]
        monkeypatch.setattr(observe, name, value)
    page.frames = [page.main_frame, *frames]
    seen = await obs.finish(1, final=final)
    assert seen.dropped >= 1 and _judged(seen) == "unknown"


async def test_a_page_whose_frames_were_all_read_can_be_benign():
    obs, page, _ = _observer()
    page.frames = [page.main_frame, _Frame("https://c.test/", "<p>x"), _Frame("about:blank", "")]
    assert _judged(await obs.finish(1)) == "benign"


async def test_a_frame_unread_once_does_not_weigh_on_the_rest_of_a_session(monkeypatch):
    monkeypatch.setattr(observe, "_FRAME_TIMEOUT_S", 0.05)
    obs, page, _ = _observer()
    page.frames = [page.main_frame, _Frame("https://lent.test/", None)]
    assert _judged(await obs.finish(1, final=False)) == "unknown"
    page.frames = [page.main_frame]
    assert _judged(await obs.finish(1, final=False)) == "benign"


class _DebugSession:
    """Protocole de débogage de Chromium : une page et une iframe, chacune avec un shadow fermé."""

    def __init__(self, tree):
        self._tree, self.asked = tree, []

    async def send(self, method, params):
        if method == "DOM.getDocument":
            if self._tree is None:
                await asyncio.sleep(60)
            return {"root": self._tree}
        self.asked.append(params["nodeId"])
        return {"outerHTML": f"<p>{params['nodeId']}</p>"}

    async def detach(self):
        pass


def _debugged(tree):
    session = _DebugSession(tree)

    async def new_cdp_session(_page):
        return session
    return SimpleNamespace(context=SimpleNamespace(new_cdp_session=new_cdp_session)), session


def _root(node_id, kind="closed", **more):
    return {"nodeId": node_id, "shadowRootType": kind, **more}


async def test_closed_shadow_roots_are_read_and_attributed():
    frame = {"documentURL": "about:srcdoc", "children": [{"shadowRoots": [_root(4)]}]}
    # Ouvert, mais dans un fermé : les scripts de la page ne l'atteignent pas davantage.
    nested = _root(1, children=[{"shadowRoots": [_root(2, "open", children=[{"shadowRoots": [_root(6)]}])]}])
    page, session = _debugged({"documentURL": "about:blank", "children": [
        {"shadowRoots": [nested]}, {"shadowRoots": [_root(3, "user-agent"), _root(5, "open")]}, {"contentDocument": frame}]})
    documents, missing, some, address = await closed_shadows(page, "shadow-dom")
    assert some and address == "about:blank"
    assert {source: set(html.split()) for source, html in documents} == {
        "shadow-dom": {"<p>1</p>", "<p>2</p>", "<p>6</p>"}, "about:srcdoc": {"<p>4</p>"}}
    assert missing == 0 and sorted(session.asked) == [1, 2, 4, 6]


async def test_unread_closed_shadow_roots_are_reported(monkeypatch):
    monkeypatch.setattr(observe, "_MAX_CLOSED_ROOTS", 2)
    many, session = _debugged({"children": [{"shadowRoots": [_root(n)]} for n in range(5)]})
    assert (await closed_shadows(many, "shadow-dom"))[1] == 3 and len(session.asked) == 2
    monkeypatch.setattr(observe, "_PIERCE_TIMEOUT_S", 0.05)
    assert await closed_shadows(_debugged(None)[0], "shadow-dom") == ([], 1, False, "")


@pytest.mark.asyncio
@pytest.mark.parametrize("every,missing", [(None, False), (0.02, True)])
async def test_a_page_cannot_put_off_its_reading_by_changing_address(monkeypatch, every, missing):
    monkeypatch.setattr(cap, "_DISPLAYED_S", 0.05)
    page = _Page()

    async def content():
        return "<p>x</p>"

    async def title():
        return ""
    page.content, page.title = content, title
    openings = cap._Openings(page, "https://x.test/", [], "camoufox")
    openings.watch(1)
    page.fire("framenavigated", page.main_frame)
    for _ in range(40):
        await asyncio.sleep(every or 0.02)
        if every:
            page.fire("framenavigated", page.main_frame)
    read = await openings.documents(1)
    openings.close()
    assert read[0].document[0] == b"<p>x</p>" and read[0].passing
    assert any(not o.document[0] for o in read) == missing and len(read) <= cap._MAX_OPENINGS + 1


@pytest.mark.asyncio
async def test_opening_documents_share_a_budget(monkeypatch):
    """Des documents énormes à la suite retarderaient l'analyse au-delà de l'échéance."""
    monkeypatch.setattr(cap, "_MAX_OPENINGS_BYTES", 25)
    page = _Page()

    async def content():
        return "x" * 10

    async def title():
        return ""
    page.content, page.title = content, title
    openings = cap._Openings(page, "https://x.test/", [], "camoufox")
    for _ in range(4):
        await openings.read(1)
    assert [len(o.document[0]) for o in await openings.documents(1)] == [10, 10, 0, 0]


@pytest.mark.asyncio
async def test_a_dead_page_does_not_keep_the_loop_busy():
    """Relire sans fin une page qui refuse aussitôt figerait les autres captures du lot."""
    import time
    page = _Page()
    reads = 0

    async def content():
        nonlocal reads
        reads += 1
        raise RuntimeError("Connection closed while reading from the driver")
    page.content = content
    openings = cap._Openings(page, "https://x.test/", [], "camoufox")
    openings.read(30)
    await asyncio.sleep(0.05)
    openings.close()
    t0 = time.monotonic()
    await asyncio.sleep(0.05)
    assert time.monotonic() - t0 < 1 and reads < 5

    openings = cap._Openings(page, "https://x.test/", [], "camoufox")
    await asyncio.wait_for(openings.read(30), 5)            # renonce de lui-même
    assert [o.document[0] for o in await openings.documents(1)] == [b""]
