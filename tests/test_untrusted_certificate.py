# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificat refusé : ce qu'il pèse, et comment l'avertissement est passé (faux navigateur)."""
import contextlib

import pytest

from engine.result import DomInfo, StaticFinding
from engine.triage import compute_triage
from engine.verdict import UNTRUSTED_CERTIFICATE, compute_capture_verdict
from runner_recon.capture import _goto_with_fallback
from runner_recon.certificates import _ACCEPT_JS, RefusedCertificates


def _finding(rule, source=None):
    return StaticFinding(rule=rule, severity="medium", match="x", line=0, context="", source=source)


@pytest.mark.parametrize("rules, verdict", [
    ([(UNTRUSTED_CERTIFICATE, None)], "unknown"),
    ([(UNTRUSTED_CERTIFICATE, "https://cadre.test/")], "unknown"),
    ([(UNTRUSTED_CERTIFICATE, None), ("Password input field", None)], "suspicious"),
    ([(UNTRUSTED_CERTIFICATE, "https://cadre.test/"), ("Password input field", None)], "unknown"),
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
    assert browser.asked == ["https://a.test/", "http://a.test/"] and certificates.findings == ()


@pytest.mark.asyncio
async def test_a_session_keeps_only_those_of_the_site_on_screen():
    browser = _Browser("https://a.test/")
    certificates = await _open(browser)
    assert len(certificates.on("https://a.test/autre")) == 1 and certificates.on("https://b.test/") == ()


@pytest.mark.asyncio
async def test_a_refused_frame_is_said_not_opened():
    browser, frame = _Browser(), _Browser("https://cadre.test/")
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
