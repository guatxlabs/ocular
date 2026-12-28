# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
import pytest
from fastapi.testclient import TestClient

import runner_recon_vnc.session_server as ss
from engine.browser_js import SHADOW_HTML_JS
from engine.egress_relay import ContactedHosts
from engine.result import StaticFinding
from engine.static import scan_html
from engine.verdict import UNTRUSTED_CERTIFICATE, compute_verdict
from engine.wrapper import NetworkCapture
from runner_recon_vnc.session_server import build_capture_result


def test_build_capture_result_url_profile_and_hash():
    # `eval(atob(...))` below is an inert byte-string fixture (fake captured
    # DOM), never executed — it only exercises engine.static's pattern match.
    r, blobs = build_capture_result(
        target="https://example.com/x",
        kind="url",
        png=b"\x89PNG\r\n\x1a\nAAA",
        dom=b"<script>eval(atob('x'))</script>",
        title="t",
        final="https://example.com/x",
        network=[{"url": "https://example.com/x", "method": "GET", "status": 200}],
    )
    assert r.profile == "capture"
    assert r.stealth.engine == "camoufox"
    assert r.input_hash.startswith("sha256:")
    assert r.verdict == "malicious"          # static détecte eval/atob dans le DOM capturé
    assert r.screenshots[0].image_ref in blobs
    assert r.artifacts.dom_html_ref in blobs
    assert r.network[0].url == "https://example.com/x"


def test_build_capture_result_includes_console_parity_with_static_analysis():
    # BUG 2 — l'interactif doit être un SUR-ENSEMBLE du résultat statique
    # (runner_analysis/render.py remplit `console` via NetworkCapture.console) :
    # `build_capture_result` doit relayer le même journal console, jamais le
    # laisser vide par construction.
    r, _ = build_capture_result(
        target="https://example.com/x",
        kind="url",
        png=b"",
        dom=b"<html></html>",
        title="t",
        final="https://example.com/x",
        network=[],
        console=[{"level": "error", "text": "boom"}, {"level": "log", "text": "hi"}],
    )
    assert [c.level for c in r.console] == ["error", "log"]
    assert [c.text for c in r.console] == ["boom", "hi"]


def test_build_capture_result_console_defaults_to_empty_list():
    r, _ = build_capture_result(
        target="https://example.com/x", kind="url", png=b"", dom=b"", title="", final="", network=[],
    )
    assert r.console == []


def test_build_capture_result_html_profile_and_hash():
    html_input = "<html><body>hello</body></html>"
    r, blobs = build_capture_result(
        target="inline-html",
        kind="html",
        png=b"\x89PNG\r\n\x1a\nBBB",
        dom=html_input.encode(),
        title="",
        final="",
        network=[],
        html_input=html_input,
    )
    assert r.profile == "analysis"
    assert r.input_hash.startswith("sha256:")
    assert r.verdict == "benign"


def test_build_capture_result_no_screenshot_no_dom():
    r, blobs = build_capture_result(
        target="https://example.com/",
        kind="url",
        png=b"",
        dom=b"",
        title="",
        final="",
        network=[],
    )
    assert r.screenshots == []
    assert r.artifacts.dom_html_ref is None
    assert r.static_findings == []
    assert r.verdict == "unknown"       # rien n'a été lu : rien n'est jugé


_LIVE_SECRET = "the-live-secret"


@pytest.fixture
def live_client(monkeypatch):
    monkeypatch.setenv("OCULAR_SESSION_SECRET", _LIVE_SECRET)
    ss._state.update(cm=None, page=None, cap=None, target=None, kind=None, html_input="")
    return TestClient(ss.app)


def test_live_no_active_session_returns_empty_structure(live_client):
    r = live_client.get("/live", headers={"X-Session-Secret": _LIVE_SECRET})
    assert r.status_code == 200
    from engine.result import Truncation

    assert r.json() == {
        "network": [],
        "console": [],
        "received": [],
        "findings": [],
        "counts": {"network": 0, "findings": 0, "console": 0},
        # `truncation` est présent même ici : un panneau qui n'affiche le
        # marqueur que lorsqu'il est non nul oblige le client à distinguer
        # « complet » de « ne sait pas ». Cf. tests/test_session_server_live_bounds.py.
        # Attendu DÉRIVÉ du modèle : recopié à la main, ce dict devient faux au
        # premier compteur ajouté à `Truncation`.
        "truncation": {k: 0 for k in Truncation.model_fields},
        # Aucune analyse n'a eu lieu : elle ne peut donc pas être périmée. Le
        # champ est présent même ici, pour la même raison que `truncation` —
        # son absence ferait distinguer « à jour » de « on ne sait pas ».
        "analysis_stale": False,
        "incomplete": None,
        "verdict": "unknown",
    }


def test_live_with_page_returns_network_findings_counts_verdict(live_client):
    dom_html = '<html><body><script src="https://evil.example/a.js"></script></body></html>'
    network_entries = [{"url": "https://evil.example/a.js", "method": "GET", "status": 200}]
    console_entries = [{"level": "error", "text": "boom"}]

    class _FakePage:
        def is_closed(self):
            return False

        async def content(self):
            return dom_html

        async def evaluate(self, js, *_):
            return ["", False] if js == SHADOW_HTML_JS else False

    class _FakeCap:
        address = staticmethod(str)
        network = network_entries
        console = console_entries

    ss._state.update(page=_FakePage(), cap=_FakeCap())

    r = live_client.get("/live", headers={"X-Session-Secret": _LIVE_SECRET})
    assert r.status_code == 200
    body = r.json()

    # reflète le réseau/console capturés et l'analyse statique du DOM courant —
    # mêmes fonctions que /capture (aucune duplication de la mécanique).
    expected_findings = scan_html(dom_html).findings
    assert body["network"] == network_entries
    assert body["console"] == console_entries
    assert len(body["findings"]) == len(expected_findings) > 0
    assert body["counts"] == {
        "network": len(network_entries), "findings": len(expected_findings), "console": len(console_entries),
        "forms": 0, "mailtos": 0,  # ce DOM n'a ni formulaire ni mailto
    }
    assert body["forms"] == [] and body["mailtos"] == []
    assert body["verdict"] == compute_verdict(expected_findings)


def test_live_dom_content_failure_falls_back_to_empty_dom(live_client):
    class _FakePage:
        def is_closed(self):
            return False

        async def content(self):
            raise RuntimeError("page closed")

    class _FakeCap:
        address = staticmethod(str)
        network = []
        console = []

    ss._state.update(page=_FakePage(), cap=_FakeCap())

    r = live_client.get("/live", headers={"X-Session-Secret": _LIVE_SECRET})
    assert r.status_code == 200
    body = r.json()
    assert body["findings"] == []
    assert body["counts"] == {"network": 0, "findings": 0, "console": 0, "forms": 0, "mailtos": 0}
    assert body["verdict"] == "unknown"       # rien n'a été lu : rien n'est jugé


def test_live_surfaces_forms_and_mailtos(live_client):
    # Phase 3j : /live expose les formulaires (action+méthode) et cibles mailto
    # du DOM courant (indicateur d'exfiltration), en direct comme la capture.
    dom_html = (
        '<form action="https://evil.example/collect" method="POST"></form>'
        '<a href="mailto:drop@evil.test">contact</a>'
    )

    class _FakePage:
        def is_closed(self):
            return False

        async def content(self):
            return dom_html

    class _FakeCap:
        address = staticmethod(str)
        network = []
        console = []

    ss._state.update(page=_FakePage(), cap=_FakeCap())

    body = live_client.get("/live", headers={"X-Session-Secret": _LIVE_SECRET}).json()
    assert body["forms"] == [{"action": "https://evil.example/collect", "method": "POST"}]
    assert body["mailtos"] == ["mailto:drop@evil.test"]
    assert body["counts"]["forms"] == 1 and body["counts"]["mailtos"] == 1


def test_live_network_bounded_to_last_500(live_client):
    network_entries = [{"url": f"https://x/{i}", "method": "GET", "status": 200} for i in range(600)]

    class _FakePage:
        def is_closed(self):
            return False

        async def content(self):
            return "<html></html>"

    class _FakeCap:
        address = staticmethod(str)
        network = network_entries
        console = []

    ss._state.update(page=_FakePage(), cap=_FakeCap())

    r = live_client.get("/live", headers={"X-Session-Secret": _LIVE_SECRET})
    body = r.json()
    assert len(body["network"]) == 500
    assert body["network"] == network_entries[-500:]
    assert body["counts"]["network"] == 600


def test_live_console_bounded_to_last_500(live_client):
    console_entries = [{"level": "log", "text": f"line {i}"} for i in range(600)]

    class _FakePage:
        def is_closed(self):
            return False

        async def content(self):
            return "<html></html>"

    class _FakeCap:
        address = staticmethod(str)
        network = []
        console = console_entries

    ss._state.update(page=_FakePage(), cap=_FakeCap())

    r = live_client.get("/live", headers={"X-Session-Secret": _LIVE_SECRET})
    body = r.json()
    assert len(body["console"]) == 500
    assert body["console"] == console_entries[-500:]
    assert body["counts"]["console"] == 600


def test_goto_missing_url_is_400_not_500(live_client):
    # Body sans `url` -> 400 propre (pas un KeyError 500),
    # ET aucune mutation d'état / démarrage navigateur avant validation.
    ss._state.update(page=None, cap=None, target=None, kind=None)
    r = live_client.post("/goto", headers={"X-Session-Secret": _LIVE_SECRET}, json={})
    assert r.status_code == 400
    assert ss._state["target"] is None and ss._state["kind"] is None


def test_load_missing_html_is_400_not_500(live_client):
    ss._state.update(page=None, cap=None, target=None, kind=None)
    r = live_client.post("/load", headers={"X-Session-Secret": _LIVE_SECRET}, json={})
    assert r.status_code == 400
    assert ss._state["target"] is None


class _OpenPage:
    """Page de session, telle que le navigateur la rend à l'analyste."""

    url = "https://a.test/"

    def __init__(self, dom="<p>contenu</p>", uri="https://a.test/", closed=False, status=200):
        self._dom, self._uri, self._closed, self._status = dom, uri, closed, status

    def is_closed(self):
        return self._closed

    async def content(self):
        if self._closed:
            raise RuntimeError("Target page, context or browser has been closed")
        return self._dom

    async def evaluate(self, script):
        if "responseStatus" in script:
            return [self._uri, self._status]
        return self._uri if script == "document.documentURI" else None

    async def title(self):
        return "t"

    async def screenshot(self, **_):
        return b"png"

    async def wait_for_load_state(self, *_, **__):
        pass


def _judge(client, page, lost=False):
    """Champs `(incomplete, verdict)` du panneau en direct, puis d'une sauvegarde."""
    contacts = ContactedHosts(keep="last")
    contacts.filter_reached, contacts.filter_lost = True, lost
    ss._state.update(page=page, cap=NetworkCapture(keep="last"), contacts=contacts, observer=None,
                     target="https://a.test/", kind="url")
    try:
        headers = {"X-Session-Secret": _LIVE_SECRET}
        live = client.get("/live", headers=headers).json()
        saved = client.post("/capture", json={}, headers=headers)
        kept = saved.json().get("result", {})
        return (live["incomplete"], live["verdict"]), (kept.get("incomplete"), kept.get("verdict"))
    finally:
        ss._state.update(page=None, cap=None, contacts=None)


def test_an_ordinary_page_is_judged_as_before(live_client):
    assert _judge(live_client, _OpenPage()) == ((None, "benign"), (None, "benign"))


def test_an_error_page_is_not_cleared_in_a_session(live_client):
    assert _judge(live_client, _OpenPage(status=403)) == ((None, "unknown"),) * 2


def test_a_session_that_lost_its_filter_says_so(live_client):
    assert _judge(live_client, _OpenPage(), lost=True) == (("no_egress", "unknown"),) * 2


def test_a_session_opens_a_site_whose_certificate_is_refused(live_client):
    class Certificates:
        async def opens_after(self, failure, _timeout):
            return "SEC_ERROR_" in str(failure)

        def on(self, address):
            return (StaticFinding(rule=UNTRUSTED_CERTIFICATE, severity="medium", match=address, line=0, context=""),)

    class Page(_OpenPage):
        failure = "SEC_ERROR_EXPIRED_CERTIFICATE"

        async def goto(self, *_, **__):
            raise RuntimeError(self.failure)

    page, ask = Page(), {"headers": {"X-Session-Secret": _LIVE_SECRET}, "json": {"url": "https://a.test/"}}
    ss._state.update(page=page, forms=None, certificates=Certificates())
    try:
        assert live_client.post("/goto", **ask).status_code == 200
        assert _judge(live_client, page) == ((None, "unknown"), (None, "unknown"))
        page.failure = "NS_ERROR_CONNECTION_REFUSED"
        ss._state.update(page=page)
        assert live_client.post("/goto", **ask).status_code == 502
    finally:
        ss._state.update(page=None, certificates=None)


def test_a_session_that_lost_its_dns_says_so():
    contacts = ContactedHosts()
    contacts.dns_lost = True
    ss._state.update(contacts=contacts)
    try:
        assert ss._what_is_missing(_OpenPage()) == "no_dns"
    finally:
        ss._state.update(contacts=None)


def test_losing_the_filter_does_not_hide_what_was_seen(live_client):
    hostile = _OpenPage(dom="<script>eval(atob('x'))</script>")
    assert _judge(live_client, hostile, lost=True) == (("no_egress", "malicious"),) * 2


def test_the_error_page_of_the_browser_is_never_benign_in_a_session(live_client):
    page = _OpenPage(dom="<p>Problem loading page</p>", uri="about:neterror?e=netReset")
    assert _judge(live_client, page) == ((None, "unknown"),) * 2


def test_a_dead_page_is_said_dead_by_the_live_panel(live_client):
    live, _ = _judge(live_client, _OpenPage(closed=True))
    assert live == ("browser_failed", "unknown")
