# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Un lien `https` qui échoue est relu en `http` : si le site écoutait en `https`, la page lue
n'est pas celle du lien, et ne peut pas l'innocenter."""
from __future__ import annotations

import pytest

from engine.result import StaticFinding
from engine.verdict import HTTPS_FAILED, UNTRUSTED_CERTIFICATE, compute_capture_verdict
from runner_recon.capture import _goto_with_fallback
from runner_recon.certificates import RefusedCertificates


class _Page:
    """`failures` : ce que répond chaque `goto`, dans l'ordre ; une adresse : la page où il arrive."""

    def __init__(self, *failures, answers=False, code=""):
        self.failures, self.answers, self.code = list(failures), answers, code
        self.asked, self.url, self.listeners = [], "about:blank", []

    def on(self, event, listener):
        assert event == "response"
        self.listeners.append(listener)

    async def goto(self, url, **_):
        self.asked.append(url)
        outcome = self.failures.pop(0)
        if self.answers:
            for listener in self.listeners:
                listener(object())
        if outcome.startswith("http"):
            self.url = outcome
            return
        raise RuntimeError(f"Page.goto: {outcome}\nCall log:\n  - navigating to {url}")

    async def evaluate(self, script):
        return {"code": self.code}


async def _open(page, url="https://a.test/x", engine="camoufox", alone=True):
    console = []
    certificates = RefusedCertificates(page, console, engine, alone)
    await _goto_with_fallback(page, url, 5000, console, certificates)
    return certificates


@pytest.mark.asyncio
@pytest.mark.parametrize(("failure", "code", "said"), [
    ("SSL_ERROR_UNSUPPORTED_VERSION", "SSL_ERROR_UNSUPPORTED_VERSION", "chiffrement"),
    ("SSL_ERROR_UNKNOWN", "SSL_ERROR_PROTOCOL_VERSION_ALERT", "chiffrement"),
    ("SSL_ERROR_UNKNOWN", "SSL_ERROR_NO_CYPHER_OVERLAP", "chiffrement"),
    ("net::ERR_SSL_VERSION_OR_CIPHER_MISMATCH at https://a.test/x", "", "chiffrement"),
    ("SSL_ERROR_UNKNOWN", "SSL_ERROR_RX_RECORD_TOO_LONG", "ne parle pas https"),
    ("net::ERR_SSL_PROTOCOL_ERROR at https://a.test/x", "", "ne parle pas https"),
    ("NS_ERROR_NET_RESET", "", "coupe la connexion"),
    ("net::ERR_CONNECTION_CLOSED at https://a.test/x", "", "coupe la connexion"),
    ("Timeout 5000ms exceeded.", "", "ne répond pas à temps"),
    ("NS_ERROR_NET_TIMEOUT", "", "ne répond pas à temps"),
    ("NS_ERROR_INCONNUE", "", "échoue"),
])
async def test_a_page_read_in_http_instead_is_said(failure, code, said):
    page = _Page(failure, "http://a.test/x", code=code)
    finding, = (await _open(page, engine="chromium" if "net::" in failure else "camoufox")).findings
    assert page.asked == ["https://a.test/x", "http://a.test/x"]
    assert (finding.rule, finding.match, finding.source) == (HTTPS_FAILED, "https://a.test/x", None)
    assert said in finding.context and "en http" in finding.context


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [
    "NS_ERROR_CONNECTION_REFUSED", "NS_ERROR_PROXY_BAD_GATEWAY", "NS_ERROR_UNKNOWN_HOST",
    "net::ERR_TUNNEL_CONNECTION_FAILED at https://a.test/x", "net::ERR_CONNECTION_REFUSED at https://a.test/x"])
async def test_a_site_that_only_has_http_is_an_ordinary_one(failure):
    assert (await _open(_Page(failure, "http://a.test/x"))).findings == ()


@pytest.mark.asyncio
async def test_a_site_that_answered_before_leading_nowhere_does_have_https():
    page = _Page("NS_ERROR_PROXY_BAD_GATEWAY", "http://a.test/x", answers=True)
    assert [f.rule for f in (await _open(page)).findings] == [HTTPS_FAILED]


@pytest.mark.asyncio
async def test_the_link_cannot_pass_for_an_error():
    page = _Page("NS_ERROR_NET_RESET", "http://a.test/x")
    assert (await _open(page, "https://a.test/NS_ERROR_CONNECTION_REFUSED")).findings


@pytest.mark.asyncio
@pytest.mark.parametrize(("arrived", "said"), [
    ("https://a.test/x", False), ("https://a.test:443/accueil", False),
    ("https://b.test/", True), ("https://a.test:8443/x", True)])
async def test_the_site_that_opens_at_the_second_try_was_read(arrived, said):
    assert bool((await _open(_Page("NS_ERROR_NET_RESET", arrived))).findings) is said


@pytest.mark.asyncio
async def test_nothing_read_at_all_is_explained_too():
    finding, = (await _open(_Page("SSL_ERROR_UNSUPPORTED_VERSION", "NS_ERROR_NET_RESET"))).findings
    assert "aucune page" in finding.context


@pytest.mark.asyncio
async def test_a_file_delivered_in_http_was_read():
    finding, = (await _open(_Page("NS_ERROR_NET_RESET", "Download is starting"))).findings
    assert "celle de l'adresse en http" in finding.context


@pytest.mark.asyncio
async def test_it_is_no_reason_to_leave_a_shared_browser():
    certificates = await _open(_Page("NS_ERROR_NET_RESET", "http://a.test/x"), alone=False)
    assert certificates.findings and not certificates.refused


@pytest.mark.parametrize(("others", "verdict"), [
    ([], "unknown"),
    ([("Password input field", "low")], "unknown"),
    ([(UNTRUSTED_CERTIFICATE, "medium"), ("Password input field", "low")], "suspicious"),
    ([("Dynamic code evaluation", "high"), ("Base64 decode", "medium")], "malicious"),
])
def test_such_a_page_is_never_cleared(others, verdict):
    findings = [StaticFinding(rule=rule, severity=severity, match="", line=0, context="")
                for rule, severity in [(HTTPS_FAILED, "medium"), *others]]
    assert compute_capture_verdict(findings) == verdict
