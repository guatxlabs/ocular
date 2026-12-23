# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Résilience applicative de runner_recon/capture.py : même si le driver/
navigateur Camoufox meurt en cours de capture (page hostile Cloudflare/Auth0,
ex. "Connection closed"), `main()` doit quand même émettre sur stdout un
wrapper `OcularResult` valide — pas de crash silencieux consommé par
broker/launcher.py. Aucun navigateur requis ici : `capture_url` est
monkeypatchée pour lever directement l'exception."""

import io
import json

import pytest

import runner_recon.capture as cap
from engine.egress_relay import EXIT_FILTER_UNREACHABLE, FilterUnreachable


def test_main_emits_valid_wrapper_on_driver_failure(monkeypatch, capsys):
    async def boom(url, *a, **k):
        raise RuntimeError("Connection closed")

    monkeypatch.setattr(cap, "capture_url", boom)
    monkeypatch.setattr("sys.argv", ["capture", "--url", "https://example.com"])

    cap.main()

    out = capsys.readouterr().out
    d = json.loads(out)  # doit être un wrapper JSON valide malgré l'échec
    assert d["result"]["profile"] == "capture"
    assert d["result"]["target"] == "https://example.com"
    # rien n'a été analysé : « benign » serait un mensonge, et un moyen d'évasion
    assert d["result"]["verdict"] == "unknown"
    assert any("capture failed" in c["text"] for c in d["result"]["console"])


@pytest.mark.parametrize("function,stdin", [
    ("capture_url", ""), ("capture_scripted", '{"url": "https://a.test/", "steps": []}')])
def test_an_unreachable_filter_is_a_failure_not_a_result(monkeypatch, capsys, function, stdin):
    """Un résultat, même « unknown », se lirait comme un avis sur le site."""
    async def refused(*a, **k):
        raise FilterUnreachable

    monkeypatch.setattr(cap, function, refused)
    monkeypatch.setattr("sys.argv", ["capture", "--url", "https://a.test/"])
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    assert cap.main() == EXIT_FILTER_UNREACHABLE
    assert capsys.readouterr().out == ""


def test_the_process_exits_with_what_main_says(monkeypatch):
    codes = []
    monkeypatch.setattr(cap.os, "_exit", codes.append)
    for code in (EXIT_FILTER_UNREACHABLE, 0):
        monkeypatch.setattr(cap, "main", lambda code=code: code)
        cap.run()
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
        return "<html></html>"

    async def title(self):
        return ""

    async def screenshot(self, **k):
        return b"PNG"

    async def evaluate(self, *a):
        return "about:neterror?e=proxyConnectFailure"

    def on(self, *a):
        pass


@pytest.fixture
def lost_filter(monkeypatch):
    """`lost_filter(reached)` : les deux chemins de capture, sur un filtre perdu."""
    import contextlib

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
