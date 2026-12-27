# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificat refusé : ce qu'il pèse, et comment l'avertissement est passé (faux navigateur)."""
import asyncio
import contextlib

import pytest

from engine.result import DomInfo, StaticFinding
from engine.triage import compute_triage
from engine.verdict import HTTPS_FAILED, UNTRUSTED_CERTIFICATE, compute_capture_verdict
from runner_recon.capture import _goto_with_fallback
from runner_recon.certificates import _ACCEPT_JS, RefusedCertificates
from runner_recon.observe import MAX_POPUPS


def _finding(rule, source=None, severity="medium"):
    return StaticFinding(rule=rule, severity=severity, match="x", line=0, context="", source=source)


@pytest.mark.parametrize("rules, verdict", [
    ([(UNTRUSTED_CERTIFICATE, None)], "unknown"),
    ([(UNTRUSTED_CERTIFICATE, "https://cadre.test/")], "unknown"),
    ([(UNTRUSTED_CERTIFICATE, None), ("Password input field", None)], "suspicious"),
    ([(UNTRUSTED_CERTIFICATE, "https://f.test/#a"), ("Password input field", "popup")], "suspicious"),
    ([(UNTRUSTED_CERTIFICATE, "https://cadre.test/", "low"), ("Password input field", None)], "unknown"),
    ([(UNTRUSTED_CERTIFICATE, None), ("Email input field", None)], "unknown"),
])
def test_what_it_weighs(rules, verdict):
    findings = [_finding(*rule) for rule in rules]
    assert compute_capture_verdict(findings) == verdict
    triage = compute_triage(findings, verdict=verdict, dom=DomInfo())
    assert triage.band == "medium" and "untrusted_certificate" in [s.key for s in triage.signals]


class _Browser:
    """Page dont les adresses de `refused` butent sur l'avertissement ; `hard` : même une fois acceptées."""

    def __init__(self, *refused, hard=False, code="SEC_ERROR_EXPIRED_CERTIFICATE"):
        self.refused, self.hard, self.code = list(refused), hard, code
        self.url, self.frames, self.main_frame, self.asked, self.accepted = "about:blank", [], None, [], []

        self.listeners, self.closed, self.context, self.pages = {}, False, self, []

    def on(self, event, listener):
        self.listeners[event] = listener

    async def goto(self, url, **_):
        self.asked.append(url)
        self._open(url)

    def _open(self, url):
        self.url = url
        if url in self.refused:
            raise RuntimeError(f"Page.goto: {self.code}")

    async def evaluate(self, script):
        if script == _ACCEPT_JS:
            self.accepted.append(self.url)
            if not self.hard:
                self.refused.remove(self.url)
            return None
        return {"address": self.url, "code": self.code} if self.url in self.refused else None

    @contextlib.asynccontextmanager
    async def expect_navigation(self, **_):
        yield
        self._open(self.url)


class _Frame(_Browser):
    def is_detached(self):
        return self.closed


async def _open(browser, url="https://a.test/", **options):
    console = []
    certificates = RefusedCertificates(browser, console, **options)
    await _goto_with_fallback(browser, url, 5000, console, certificates)
    return certificates


@pytest.mark.asyncio
async def test_the_warning_is_passed_in_the_same_page():
    browser = _Browser("https://a.test/")
    certificates = await _open(browser)
    assert browser.asked == ["https://a.test/"] == browser.accepted        # ni seconde visite, ni repli en http
    assert [f.context.split(" :")[0] for f in certificates.findings] == ["certificat expiré"]
    assert not await certificates.pass_through(1)


@pytest.mark.asyncio
async def test_a_site_nobody_can_open_is_only_said():
    browser = _Browser("https://a.test/", hard=True)
    certificates = await _open(browser)
    assert browser.accepted == browser.asked == ["https://a.test/"] and len(certificates.findings) == 1
    assert not await certificates.pass_through(1)


@pytest.mark.asyncio
async def test_a_shared_browser_accepts_nothing():
    """L'exception y vaudrait pour les autres pages."""
    browser = _Browser("https://a.test/")
    certificates = await _open(browser, alone=False)
    assert browser.accepted == [] and browser.asked == ["https://a.test/"] and len(certificates.findings) == 1


@pytest.mark.asyncio
async def test_chromium_says_it_without_falling_back_to_http():
    browser = _Browser("https://a.test/", code="net::ERR_CERT_DATE_INVALID at https://a.test/")
    certificates = await _open(browser, engine="chromium")
    assert browser.asked == ["https://a.test/"] and browser.accepted == []
    assert [(f.match, f.context.split(" :")[0]) for f in certificates.findings] == [("https://a.test/", "certificat expiré, ou pas encore valable")]


@pytest.mark.asyncio
async def test_another_tls_failure_still_falls_back_to_http(monkeypatch):
    monkeypatch.setattr("runner_recon.certificates._WARNING_S", 0.0)
    browser = _Browser("https://a.test/", code="SSL_ERROR_UNSUPPORTED_VERSION")

    async def neterror(_):
        return {} if browser.url in browser.refused else None
    browser.evaluate = neterror
    certificates = await _open(browser)
    assert browser.asked == ["https://a.test/", "http://a.test/"] and [f.rule for f in certificates.findings] == [HTTPS_FAILED]


@pytest.mark.asyncio
async def test_a_session_keeps_only_those_of_the_site_on_screen():
    browser = _Browser("https://a.test/")
    certificates = await _open(browser)
    assert len(certificates.on("https://a.test/autre")) == 1 and certificates.on("https://b.test/") == ()


@pytest.mark.asyncio
async def test_a_refused_frame_is_said_not_opened():
    browser, frame = _Browser(), _Frame("https://cadre.test/")
    frame.url = "https://cadre.test/"
    browser.frames = [frame]
    certificates = RefusedCertificates(browser, [])
    assert not await certificates.pass_through(1)
    assert [f.source for f in certificates.findings] == ["https://cadre.test/"] and frame.accepted == []


@pytest.mark.asyncio
async def test_what_the_warning_says_is_not_trusted():
    browser = _Browser("https://a.test/", code="<b>SSL_ERROR_</b>")
    (finding,) = (await _open(browser)).findings
    assert finding.context.startswith("certificat refusé :")


@pytest.mark.asyncio
async def test_a_long_or_dressed_up_address_hides_nothing():
    host = ".".join(["a" * 60] * 4) + ".test"
    browser = _Browser(f"https://{host}/")
    certificates = await _open(browser, f"https://{host}/")
    assert len(certificates.on(f"https://qui:mdp@{host.upper()}:443/connexion")) == 1
    assert certificates.on(f"https://{host}:8443/") == () == certificates.on("https://[")


@pytest.mark.asyncio
async def test_refused_frames_push_out_neither_the_page_nor_its_windows():
    browser, window = _Browser("https://a.test/"), _shown("https://w.test/")
    certificates = RefusedCertificates(browser, [])
    assert await certificates.pass_through(1, [window])

    async def frames(turn):
        browser.frames = [_Frame(f"https://f{turn}-{i}.test/") for i in range(20)]
        for i, frame in enumerate(browser.frames):
            frame.url = f"https://f{turn}-{i}.test/"
        await certificates.pass_through(1)
    for turn in range(3):
        await frames(turn)
    with pytest.raises(RuntimeError):
        await browser.goto("https://a.test/")
    assert await certificates.pass_through(1)
    await frames(3)
    assert [f.match for f in certificates.findings if f.severity == "medium"] == ["https://w.test/", "https://a.test/"]
    assert len(certificates.findings) == 32


def _shown(address, *refused, kind=_Browser):
    browser = kind(*(refused or [address]))
    browser.url = address
    return browser


@pytest.mark.asyncio
async def test_every_window_is_opened():
    windows = [_shown(f"https://w{i}.test/") for i in range(MAX_POPUPS)]
    certificates = RefusedCertificates(_Browser(), [])
    assert await certificates.pass_through(5, windows)
    assert all(window.accepted for window in windows) and len(certificates.findings) == MAX_POPUPS


class _Failed:
    failure = "SEC_ERROR_UNKNOWN_ISSUER"

    def __init__(self, frame):
        self.frame = frame

    def is_navigation_request(self):
        return True


@pytest.mark.asyncio
async def test_a_session_watches_windows_and_frames_too(monkeypatch):
    page, window = _shown("https://a.test/", "-"), _shown("https://w.test/")
    slow, known = (_shown(f"https://{name}.test/", kind=_Frame) for name in ("lent", "connu"))
    page.main_frame = page.pages = None
    page.frames, page.pages = [slow, known], [page]
    slow.page = known.page = page
    answer, late = slow.evaluate, []

    async def later(script):
        late.append(1)
        return await answer(script) if len(late) > 3 else None
    slow.evaluate = later
    certificates = RefusedCertificates(page, [])
    certificates.watch()
    page.listeners["page"](window)          # son premier départ a échoué avant qu'on la connaisse
    page.listeners["requestfailed"](_Failed(known))
    page.listeners["requestfailed"](_Failed(slow))
    await asyncio.sleep(0.6)
    assert [f.source for f in certificates.findings] == ["https://w.test/", "https://connu.test/", "https://lent.test/"]
    assert not window.accepted and not known.accepted       # c'est l'analyste qui décide
    window.frames, page.pages, known.closed = [window], [page, window], True
    assert {f.source for f in certificates.on("https://a.test/")} == {"https://w.test/", "https://connu.test/", "https://lent.test/"}
    window.url, page.frames, slow.closed = "https://ailleurs.test/", [], True
    assert certificates.on("https://a.test/") == ()
