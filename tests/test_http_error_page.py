# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Une page d'erreur (403, 404, 500) est aussi ce que répond un site qui a reconnu un robot : elle
n'innocente pas le lien."""
from __future__ import annotations

import asyncio
import json

import pytest

from broker.light import judge
from engine.result import DomInfo, NetworkEntry, OcularResult, StaticFinding, StealthInfo
from engine.verdict import HTTP_ERROR, compute_capture_verdict
from runner_recon.certificates import RefusedCertificates
from runner_recon.report import error_page

URL = "https://a.test/x"


class _Page:
    """`shown` : adresse du document affiché, et code de la réponse d'où il vient."""

    def __init__(self, shown, url=URL):
        self.shown, self.url = shown, url

    async def evaluate(self, _script):
        if isinstance(self.shown, Exception):
            raise self.shown
        return self.shown

    def on(self, *_):
        pass


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 403, 404, 410, 429, 451, 500, 503, 599])
async def test_an_error_page_is_said(status):
    finding, = await error_page(_Page([URL, status]), 1)
    assert (finding.rule, finding.match, finding.source) == (HTTP_ERROR, URL, None)
    assert str(status) in finding.context


@pytest.mark.asyncio
@pytest.mark.parametrize("uri", ["about:neterror?e=httpErrorPage&u=x", "about:neterror?e=serverError&u=x"])
async def test_an_error_without_a_page_is_said_too(uri):
    finding, = await error_page(_Page([uri, 0]), 1)
    assert finding.rule == HTTP_ERROR and "sans page" in finding.context


@pytest.mark.asyncio
@pytest.mark.parametrize("shown", [
    [URL, 200], [URL, 204], [URL, 304], [URL, 0], ["about:blank", 0],
    ["about:neterror?e=netReset&u=https%3A//a.test/?e=serverError", 0],     # le lien n'est pas la cause
    None, [], [URL], [URL, "404"], [URL, True], [URL, None], [URL, 4040], {"0": URL}, RuntimeError("partie")])
async def test_nothing_else_passes_for_one(shown):
    assert await error_page(_Page(shown), 1) == ()


@pytest.mark.asyncio
async def test_a_frozen_page_does_not_hold_the_capture():
    class Frozen(_Page):
        async def evaluate(self, _script):
            await asyncio.sleep(60)
    assert await error_page(Frozen(None), 0.05) == ()


@pytest.mark.asyncio
async def test_a_long_address_is_cut():
    finding, = await error_page(_Page([URL, 404], url=URL + "a" * 5000), 1)
    assert len(finding.match) == 200


@pytest.mark.parametrize(("others", "verdict"), [
    ([], "unknown"),
    ([("Password input field", "low")], "unknown"),
    ([("Password input field", "low"), ("External form action", "medium")], "suspicious"),
    ([("Dynamic code evaluation", "high"), ("Base64 decode", "medium")], "malicious"),
])
def test_an_error_page_is_never_cleared(others, verdict):
    findings = [StaticFinding(rule=rule, severity=severity, match="", line=0, context="")
                for rule, severity in [(HTTP_ERROR, "low"), *others]]
    assert compute_capture_verdict(findings) == verdict


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "said"), [(404, "répond par une erreur"), (500, "répond par une erreur"),
                                              (302, "coupe la connexion")])
async def test_an_empty_error_in_https_is_not_a_cut_connection(status, said):
    """Firefox ne distingue pas, dans son message, une erreur sans page d'une connexion coupée."""
    class Response:
        pass
    Response.status = status
    certificates = RefusedCertificates(_Page(None), [])
    certificates._heard(Response())
    assert await certificates.https_failure(RuntimeError("Page.goto: NS_ERROR_NET_EMPTY_RESPONSE\n")) == said


def _first_look(**kw):
    fields = {"job_id": "j", "profile": "capture", "target": URL, "timestamp": "2026-01-01T00:00:00+00:00",
              "verdict": "unknown", "stealth": StealthInfo(engine="chromium"), "dom": DomInfo(final_url="https://a.test/ailleurs"),
              "network": [NetworkEntry(url=URL, method="GET", status=403, resource_type="document")],
              "static_findings": [StaticFinding(rule=HTTP_ERROR, severity="low", match=URL, line=0, context="")], **kw}
    return json.dumps(json.loads(OcularResult(**fields).model_dump_json()))


def test_a_first_look_says_it_even_if_the_page_changed_its_address():
    final, look = judge(_first_look())
    assert final is None and look.doubts == ["http_error"]


def test_a_first_look_cut_short_says_both():
    assert judge(_first_look(incomplete="page_unreadable"))[1].doubts == ["unreadable", "http_error"]
