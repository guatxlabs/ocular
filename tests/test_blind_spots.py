# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce que l'événement `request` du navigateur ne dit pas : Web Workers, WebSocket, hôtes
joints en coulisse, et tout ce qu'une session interactive doit relever. Navigateur factice ;
le vrai est dans tests/test_blind_spots_integration.py."""
import asyncio
import hashlib
import time

import pytest

import engine.egress_policy as egress_policy
import engine.egress_relay as egress_relay
import runner_recon.capture as cap
import runner_recon.observe as observe
import runner_recon_vnc.session_server as ss
from engine.browser_js import SHADOW_HTML_JS, shadow_html
from engine.egress_relay import ContactedHosts, EgressRelay
from engine.result import Download
from engine.verdict import compute_capture_verdict
from engine.wrapper import NetworkCapture
from runner_recon.observe import PageObserver
from tests.test_observe import _commit, _Download, _Frame, _observer, _Page, _Request, _Script


class _Worker:
    """`code` : réponse à la lecture du code ; `urls` : réponses successives aux relectures,
    après quoi le worker est terminé."""

    def __init__(self, code=(), urls=(), url="blob:https://page.test/1"):
        self.url, self.code, self.urls, self.asked = url, code, list(urls), []

    async def evaluate(self, js, arg):
        self.asked.append(js)
        if js == observe.WORKER_SOURCES_JS:
            answer = [[list(s) for s in self.code], []] if isinstance(self.code, (list, tuple)) else self.code
        else:
            answer = self.urls.pop(0) if self.urls else RuntimeError("Target closed")
        if isinstance(answer, _Raw):
            return answer.answer
        if isinstance(answer, Exception):
            raise answer
        if answer == "muet":
            await asyncio.sleep(60)
        return answer


class _Raw(dict):
    """Réponse rendue telle quelle."""
    def __init__(self, answer):
        super().__init__()
        self.answer = answer


async def _run_worker(monkeypatch, *workers, **limits):
    monkeypatch.setattr(observe, "_WORKER_POLL_S", 0.01)
    for name, value in limits.items():
        monkeypatch.setattr(observe, name, value)
    obs, page, capture = _observer()
    for worker in workers:
        page.fire("worker", worker)
    await asyncio.sleep(0.1)
    return await obs.finish(2), capture, obs


# --- Web Workers ----------------------------------------------------------------

async def test_worker_requests_and_code_are_reported(monkeypatch):
    code = b"eval(atob('eA=='))" + bytes([0xE9])
    worker = _Worker([("blob:x", len(code), code.decode("latin-1"))],
                     [["https://vol.test/a"], ["https://vol.test/a", "https://vol.test/b"]])
    seen, capture, _ = await _run_worker(monkeypatch, worker)
    assert [(e["url"], e["resource_type"], e["initiator"]) for e in capture.network] == [
        ("https://vol.test/a", "worker", worker.url), ("https://vol.test/b", "worker", worker.url)]
    (script,) = seen.scripts
    assert script.sha256 == "sha256:" + hashlib.sha256(code).hexdigest() and script.size == len(code)
    assert "Base64 decode" in script.rules
    assert worker.asked.count(observe.WORKER_SOURCES_JS) == 1 and seen.dropped == 0


async def test_a_worker_that_never_shows_its_code_is_counted(monkeypatch):
    seen, _, obs = await _run_worker(monkeypatch, _Worker(RuntimeError("Target closed")))
    assert seen.dropped == 1 and not obs._workers and seen.yara.report().exhausted


class _Maker(_Frame):
    """Le document qui a fabriqué le worker : lui répond encore."""
    def __init__(self, code, url="https://page.test/a"):
        super().__init__(url, "")
        self.code = code

    async def evaluate(self, js, *args):
        if isinstance(self.code, Exception):
            raise self.code
        return self.code.answer if isinstance(self.code, _Raw) else [args[0][0], len(self.code), self.code]


async def _run_brief_worker(*frames, url="blob:https://page.test/1", chromium=False):
    page, obs = _Page(), PageObserver(NetworkCapture(), pierce=chromium)
    page.main_frame = _Frame(page.url, "")
    obs.attach(page)
    page.frames = list(frames)
    page.fire("worker", _Worker(RuntimeError("Worker was closed"), url=url))
    await asyncio.sleep(0.05)
    page.frames = []                    # seul le code du worker est jugé ici
    return await obs.finish(2)


@pytest.mark.parametrize("code", ["postMessage(navigator.language)", "self.onmessage = e => { self.close() }",
                                  "c.fillText(String.fromCharCode(9654), 0, 0); this.x = a[b]",
                                  "setTimeout(() => close(), 9); setTimeout(function () {}, 1); setInterval(async (a, b) => 1)"])
async def test_the_code_of_a_worker_already_gone_is_read_from_its_page(code):
    seen = await _run_brief_worker(_Maker(RuntimeError("autre"), "https://autre.test/"), _Maker(code))
    (script,) = seen.scripts
    assert script.worker and script.sha256 == "sha256:" + hashlib.sha256(code.encode()).hexdigest()
    assert seen.dropped == 0 and not seen.yara.report().exhausted


@pytest.mark.parametrize("code", [
    RuntimeError("effacé"), "importScripts('blob:https://page.test/2')", "self['imp' + 'ortScripts'](u)", "eval(u)",
    "self['\\x69mportScripts'](u)", "self[atob(n)](u)", "onmessage = e => self[e.data[0]](e.data[1])",
    "const g = self; g[n](u)", "onmessage = e => e.target[e.data](u)", "onmessage = e => setTimeout(e.data)",
    "const later = setTimeout; later(n)", "[].at['const' + 'ructor'](n)()", "[].at[`${a}ructor`](n)()", "(function () { return this })()[n](u)", _Raw(["x", 1]),
])
async def test_a_brief_worker_that_may_load_more_is_never_cleared(code):
    seen = await _run_brief_worker(_Maker(code))
    assert len(seen.scripts) == isinstance(code, str)          # lu quand même, sans innocenter la page
    assert seen.dropped == 1 and seen.yara.report().exhausted


async def test_brief_workers_share_one_budget(monkeypatch):
    monkeypatch.setattr(observe, "_MAX_WORKER_SCRIPTS_TOTAL_BYTES", 15)
    obs, page, _ = _observer()
    page.frames = [_Maker("x" * 10)]
    for n in range(3):
        page.frames[0].code = _Raw(["", 10, str(n) * 10])
        page.fire("worker", _Worker(RuntimeError("Worker was closed"), url=f"blob:https://page.test/{n}"))
        await asyncio.sleep(0.05)
    page.frames = []
    seen = await obs.finish(2)
    assert obs._worker_script_bytes == 10 and seen.dropped == 2 and len(seen.scripts) == 3


@pytest.mark.parametrize("how", [{"url": "https://page.test/w.js"}, {"chromium": True}])
async def test_a_page_is_only_asked_for_what_it_made_and_where_it_cannot_lie(how):
    seen = await _run_brief_worker(_Maker("1"), **how)
    assert seen.scripts == [] and seen.dropped and seen.yara.report().exhausted


async def test_a_mute_worker_is_counted_once_and_does_not_hold_the_capture(monkeypatch):
    seen, _, _ = await asyncio.wait_for(
        _run_worker(monkeypatch, _Worker("muet"), _BODY_TIMEOUT_S=0.01, _FRAME_TIMEOUT_S=0.05), 2)
    assert seen.dropped == 1 and seen.yara.report().exhausted


@pytest.mark.parametrize("code,urls,dropped", [
    (None, None, 1), (3, 5, 1), ("x", "https://x.test/", 1), ({"a": 1}, {}, 1),
    ([[1, 2, 3], ["u"]], [None, {}, "javascript:x"], 0),
])
async def test_a_worker_answers_whatever_it_likes(monkeypatch, code, urls, dropped):
    seen, capture, _ = await _run_worker(monkeypatch, _Worker(code, [urls]))
    assert capture.network == [] and seen.scripts == [] and seen.dropped == dropped


async def test_a_worker_cannot_stand_in_for_a_script_of_the_page(monkeypatch):
    monkeypatch.setattr(observe, "_WORKER_POLL_S", 0.01)
    obs, page, _ = _observer()
    page.fire("worker", _Worker([("https://vol.test/kit.js", 3, "ras")]))
    await asyncio.sleep(0.05)
    page.fire("response", _Script("https://vol.test/kit.js", b"eval(atob('eA=='))"))
    real, claimed = (await obs.finish(1)).scripts
    assert (real.worker, claimed.worker) == (False, True)
    assert "Base64 decode" in real.rules and real.sha256 != claimed.sha256


async def test_a_worker_sending_more_than_asked_is_not_kept(monkeypatch):
    seen, _, obs = await _run_worker(monkeypatch, _Worker([("blob:x", 1, "x" * 50)]), _MAX_WORKER_SCRIPT_BYTES=10)
    assert (seen.scripts[0].size, seen.scripts[0].sha256, seen.dropped) == (50, None, 1)
    assert obs._worker_script_bytes == 0 and seen.yara.report().exhausted


async def test_the_code_of_workers_is_bounded(monkeypatch):
    workers = [_Worker([(f"blob:{i}", 1, str(i))]) for i in range(5)]
    seen, _, _ = await _run_worker(monkeypatch, *workers, _MAX_WORKER_SCRIPTS=3)
    assert len(seen.scripts) == 3 and seen.dropped == 2 and seen.yara.report().exhausted


async def test_sources_a_worker_could_not_read_are_counted(monkeypatch):
    class Partial(_Worker):
        async def evaluate(self, js, arg):
            return [[], [f"https://a.test/{i}.js" for i in range(4)]] if js == observe.WORKER_SOURCES_JS else await super().evaluate(js, arg)
    seen, _, obs = await _run_worker(monkeypatch, Partial())
    assert seen.dropped == obs.unread_imports == 4 and seen.yara.report().exhausted


@pytest.mark.parametrize("answer", [[[], [None, 3]], [[], 4], [[], {}], [[], "x"]])
async def test_a_worker_lying_about_what_is_missing_is_not_cleared(monkeypatch, answer):
    seen, _, _ = await _run_worker(monkeypatch, _Worker(_Raw(answer)))
    assert seen.dropped >= 1 and seen.yara.report().exhausted


@pytest.mark.parametrize("fails,missing", [(False, 0), (True, 2)])
async def test_what_a_worker_imports_is_known_if_the_page_loaded_it_too(monkeypatch, fails, missing):
    """reCAPTCHA : son worker importe d'un autre domaine un script que la page charge aussi."""
    obs, page, _ = _observer()
    page.fire("worker", _Worker(_Raw([[], ["https://a.test/kit.js"]])))
    page.fire("response", _Script("https://a.test/kit.js", b"1", fails=fails))
    seen = await obs.finish(1)
    assert seen.dropped == missing and seen.yara.report().exhausted == bool(missing)


async def test_a_worker_that_stops_answering_is_counted_once(monkeypatch):
    seen, _, _ = await _run_worker(monkeypatch, _Worker(urls=["muet"] * 50), _BODY_TIMEOUT_S=0.005,
                                   _WORKER_POLL_S=0.001, _FRAME_TIMEOUT_S=0.05)
    assert seen.dropped == 1


async def test_the_code_of_workers_has_its_own_analysis_budget(monkeypatch):
    code = "eval(atob('eA=='))"
    workers = [_Worker([("blob:1", 18, code)]), _Worker([("blob:2", 19, code + " ")])]
    seen, _, _ = await _run_worker(monkeypatch, *workers, _MAX_WORKER_ANALYZED_CHARS=18)
    assert [bool(s.rules) for s in seen.scripts] == [True, False] and all(s.sha256 for s in seen.scripts)


async def test_a_code_slow_to_come_does_not_hide_the_requests(monkeypatch):
    class Slow(_Worker):
        async def evaluate(self, js, arg):
            if js == observe.WORKER_SOURCES_JS:
                await asyncio.sleep(60)
            return await super().evaluate(js, arg)
    _, capture, _ = await _run_worker(monkeypatch, Slow(urls=[[], ["https://vol.test/a"]]))
    assert [e["url"] for e in capture.network] == ["https://vol.test/a"]


async def test_a_worker_still_busy_at_the_end_is_counted():
    obs, page, _ = _observer()
    page.fire("worker", _Worker("muet"))
    assert (await obs.finish(0.2)).dropped == 1


async def test_a_worker_cannot_flood_the_report(monkeypatch):
    flood = [f"https://x.test/{i}" for i in range(50)]
    seen, capture, _ = await _run_worker(monkeypatch, _Worker(urls=[flood] * 1000), _MAX_WORKER_URLS=20)
    assert len(capture.network) == 20 and seen.dropped == 1


async def test_a_code_too_big_to_be_read_is_named_not_hashed(monkeypatch):
    seen, _, _ = await _run_worker(monkeypatch, _Worker([("blob:x", 9_000_000, None)]))
    assert (seen.scripts[0].size, seen.scripts[0].sha256, seen.dropped) == (9_000_000, None, 1)


async def test_living_workers_are_bounded(monkeypatch):
    workers = [_Worker(urls=[[]] * 1000) for _ in range(observe.MAX_WORKERS + 3)]
    seen, _, _ = await _run_worker(monkeypatch, *workers)
    assert seen.dropped == 3 and not workers[-1].asked


async def test_the_last_look_catches_a_late_request(monkeypatch):
    monkeypatch.setattr(observe, "_WORKER_POLL_S", 60)
    obs, page, capture = _observer()
    page.fire("worker", _Worker(urls=[[], ["https://vol.test/tard"]]))
    await asyncio.sleep(0.05)
    await obs.finish(1)
    assert [e["url"] for e in capture.network] == ["https://vol.test/tard"]


# --- WebSocket --------------------------------------------------------------------

def test_what_leaves_through_a_websocket_is_kept():
    page, socket, capture = _Page(), _Page("wss://vol.test/s"), NetworkCapture()
    capture.attach(page)
    page.fire("websocket", socket)
    page.fire("websocket", _Page(socket.url))          # déjà listé : pas de doublon
    socket.fire("framesent", "mdp=abc")
    socket.fire("framesent", b"\xff\x00")
    assert [(e["method"], e["post_data"]) for e in capture.network] == [
        ("GET", None), ("SEND", "mdp=abc"), ("SEND", "\ufffd\x00")]


@pytest.mark.parametrize("order", [("websocket", "request"), ("request", "websocket")])
def test_a_websocket_of_the_page_is_listed_once(order):
    page, capture = _Page(), NetworkCapture()
    capture.attach(page)
    events = {"websocket": lambda: _Page("wss://vol.test/s"),
              "request": lambda: _Request("https://vol.test/s", page.main_frame, "websocket")}
    for sockets in (1, 2):                             # vers la même adresse
        for event in order:
            page.fire(event, events[event]())
        assert len(capture.network) == sockets
    assert [e["url"].partition("://")[2] for e in capture.network] == ["vol.test/s"] * 2
    assert len(capture._req_index) == len(capture._req_order)


@pytest.mark.parametrize("sent,kept", [(b"\xda\x00a", "\ufffd\x00a"), (None, "")])
def test_a_binary_body_does_not_hide_its_request(sent, kept):
    class Binary(_Request):
        post_data_buffer = sent

        @property
        def post_data(self):
            return b"\xda".decode()                    # ce que fait playwright
    page, capture = _Page(), NetworkCapture()
    capture.attach(page)
    page.fire("request", Binary("https://vol.test/p", page.main_frame, "fetch"))
    assert [(e["url"], e["post_data"]) for e in capture.network] == [("https://vol.test/p", kept)]


def test_evicting_a_noted_entry_keeps_the_index_aligned(monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_NETWORK_ENTRIES", "2")
    capture = NetworkCapture(keep="last")
    for i in range(5):
        capture.note(f"https://x.test/{i}", "", "worker")
    assert [e["url"][-1] for e in capture.network] == ["3", "4"]
    assert len(capture._req_index) == len(capture._req_order) == 2 and capture.dropped_network == 3


# --- shadow DOM -------------------------------------------------------------------

async def test_the_shadow_dom_of_an_iframe_is_read():
    class Frame(_Frame):
        async def evaluate(self, js):
            return "<form action=/vol>"
    obs, page, _ = _observer()
    page.frames = [page.main_frame, Frame("https://cadre.test/", "<p>x</p>")]
    documents = (await obs.finish(1)).documents
    assert documents == [("https://cadre.test/", "<p>x</p>"), ("https://cadre.test/", "<form action=/vol>")]


def test_the_browser_opens_closed_shadow_roots_to_our_scripts():
    assert egress_policy.hardened_launch_kwargs()["config"] == {"forceScopeAccess": True}


# --- hôtes joints ------------------------------------------------------------------

def test_contacted_hosts_are_read_from_the_proxy_requests():
    hosts = ContactedHosts()
    for head in (b"CONNECT Cache.test:443 HTTP/1.1\r\nHost: menteur.test\r\n\r\n", b"GET http://vu.test/a HTTP/1.1\r\n",
                 b"POST http://clair.test:81/" + b"a" * 9000, b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\n",
                 b"", b"\xff\x00", b"GET http://[casse HTTP/1.1", b"CONNECT cache.test:443 HTTP/1.1\r\n"):
        hosts.note(head)
    assert hosts.absent_from([{"url": "https://vu.test/z"}, {"url": "http://[casse"}, {}]) == [
        "cache.test", "clair.test", "2001:db8::1"]


def test_contacted_hosts_are_bounded(monkeypatch):
    monkeypatch.setattr(egress_relay, "_MAX_HOSTS", 2)
    hosts = ContactedHosts()
    for i in range(4):
        hosts.note(b"CONNECT h%d.test:443 HTTP/1.1\r\n" % i)
    assert hosts.absent_from([]) == ["h0.test", "h1.test"] and hosts.dropped == 2
    # Ce qu'un worker déclare ne retire rien : il l'écrit lui-même.
    assert hosts.absent_from([{"url": "http://h0.test/", "resource_type": "worker"},
                              {"url": "http://h1.test/", "resource_type": "fetch"}]) == ["h0.test"]


def test_a_session_remembers_the_latest_hosts(monkeypatch):
    """Cinq cents noms bidon d'abord ne cachent pas le suivant."""
    monkeypatch.setattr(egress_relay, "_MAX_HOSTS", 2)
    hosts = ContactedHosts(keep="last")
    for i in range(4):
        hosts.note(f"CONNECT h{i}.test:443 HTTP/1.1\r\n".encode())
    assert hosts.absent_from([]) == ["h2.test", "h3.test"] and hosts.dropped == 2


async def test_each_page_leaves_through_its_own_relay(monkeypatch):
    """Et les octets passent sans être touchés, vers un filtre local (port TCP)."""
    received = []

    async def guard(reader, writer):
        received.append(await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        writer.close()
    server = await asyncio.start_server(guard, "127.0.0.1", 0)
    proxies = []

    class Browser:
        async def new_page(self, proxy):
            proxies.append(int(proxy["server"].rsplit(":", 1)[1]))
    monkeypatch.delenv("OCULAR_EGRESS_SOCKET", raising=False)
    routed = egress_policy.RoutedBrowser(
        Browser(), egress_policy.Outlet(server.sockets[0].getsockname()[1]))
    a, b = ContactedHosts(), ContactedHosts()
    await routed.new_page(a)
    await routed.new_page(b)
    request = b"CONNECT a.test:443 HTTP/1.1\r\n\r\n"
    reader, writer = await asyncio.open_connection("127.0.0.1", proxies[0])
    writer.write(request)
    assert (await asyncio.wait_for(reader.read(), 2)).startswith(b"HTTP/1.1 403")
    assert received == [request] and a.absent_from([]) == ["a.test"] and b.absent_from([]) == []
    await routed.stop()
    with pytest.raises(OSError):
        await asyncio.open_connection("127.0.0.1", proxies[0])
    server.close()


async def test_without_a_guard_pages_have_no_proxy():
    class Browser:
        async def new_page(self):
            return "page"
    assert await egress_policy.RoutedBrowser(Browser(), None).new_page(ContactedHosts()) == "page"


async def test_a_dead_local_guard_answers_502():
    relay = EgressRelay(1)
    reader, _ = await asyncio.open_connection("127.0.0.1", await relay.start())
    assert b" 502 " in await asyncio.wait_for(reader.read(), 2)
    await relay.stop()


# --- session interactive -------------------------------------------------------------

def _session():
    page, capture = _Page(), NetworkCapture(keep="last")
    page.main_frame = _Frame(page.url, "")
    obs = PageObserver(capture, interactive=True)
    obs.attach(page)
    return obs, page


async def test_a_session_state_can_be_taken_again_and_again(tmp_path):
    obs, page = _session()
    _commit(page, "https://page.test/")
    slow = _Download(tmp_path, "https://page.test/gros.zip", "gros.zip", hang=True)
    page.fire("download", slow)
    page.fire("download", _Download(tmp_path, "https://page.test/a.exe", "a.exe", b"MZ"))
    await asyncio.sleep(0.05)
    first, second = await obs.finish(0.05, final=False), await obs.finish(0.05, final=False)
    assert not slow.cancelled                              # l'analyste l'attend encore
    assert [(d.filename, d.trigger, d.error) for d in second.downloads] == [
        ("gros.zip", "session", "lecture interrompue"), ("a.exe", "session", None)]
    assert first.dropped == second.dropped == 1            # ne s'additionne pas d'un relevé à l'autre
    assert first.downloads[0] is not second.downloads[0]


async def test_a_session_keeps_the_latest_scripts(monkeypatch):
    monkeypatch.setattr(observe, "MAX_SCRIPTS", 2)
    obs, page = _session()
    for i in range(4):
        page.fire("response", _Script(f"https://x.test/{i}.js"))
    seen = await obs.finish(1, final=False)
    assert [s.url[-4] for s in seen.scripts] == ["2", "3"] and seen.dropped == 2


@pytest.mark.parametrize("event,after,renewed", [
    ("domcontentloaded", 31, True), ("domcontentloaded", 5, False), ("framenavigated", 31, False),
])
async def test_a_new_page_in_the_session_gets_its_own_budget(event, after, renewed):
    """Ni une `#ancre`, ni un rechargement en boucle : ils occuperaient l'analyse sans fin."""
    obs, page = _session()
    obs._script_bytes = observe._MAX_SCRIPTS_TOTAL_BYTES
    obs._clock = lambda: obs._budget_start + after if obs._script_bytes else 0.0
    page.fire(event, page.main_frame)
    page.fire("response", _Script("https://x.test/a.js"))
    assert bool((await obs.finish(1, final=False)).scripts[0].sha256) is renewed


async def test_a_session_keeps_the_latest_files(monkeypatch, tmp_path):
    monkeypatch.setattr(observe, "MAX_DOWNLOADS", 2)
    obs, page = _session()
    files = [_Download(tmp_path, f"https://x.test/{n}", n) for n in ("a.exe", "b.txt", "c.txt", "d.txt")]
    for f in files:
        page.fire("download", f)
    await asyncio.sleep(0.05)
    seen = await obs.finish(1, final=False)
    assert [d.filename for d in seen.downloads] == ["a.exe", "d.txt"] and seen.dropped == 2
    assert not any(f.cancelled for f in files)


async def test_nothing_pushes_an_executable_out_of_a_session(monkeypatch, tmp_path):
    """Il pèse sur le verdict : des exports fabriqués dans la page l'en feraient sortir."""
    monkeypatch.setattr(observe, "MAX_DOWNLOADS", 2)
    obs, page = _session()
    _commit(page, page.url)
    files = [_Download(tmp_path, url, name) for url, name in [
        ("https://x.test/a.exe", "a.exe"), ("blob:1", "1.txt"), ("blob:2", "2.txt"),
        ("https://x.test/b.exe", "b.exe"), ("https://x.test/c.exe", "c.exe"), ("blob:3", "3.txt")]]
    for f in files:
        page.fire("download", f)
    await asyncio.sleep(0.05)
    seen = await obs.finish(1, final=False)
    assert [d.filename for d in seen.downloads] == ["b.exe", "c.exe"] and seen.dropped == 4
    assert not any(f.cancelled for f in files)             # l'analyste les attend peut-être


async def test_a_disguised_executable_takes_its_place_once_read(monkeypatch, tmp_path):
    """Le nom n'est qu'un indice : des leurres en `.exe` ne cachent pas le vrai."""
    monkeypatch.setattr(observe, "MAX_DOWNLOADS", 2)
    obs, page = _session()
    files = [_Download(tmp_path, f"https://x.test/{n}", n, body) for n, body in [
        ("1.exe", b"x"), ("2.exe", b"x"), ("facture.pdf", b"MZ"), ("note.txt", b"x")]]
    for f in files:
        page.fire("download", f)
    await asyncio.sleep(0.1)
    seen = await obs.finish(1, final=False)
    assert [(d.filename, d.kind) for d in seen.downloads][-1] == ("facture.pdf", "pe") and len(seen.downloads) == 2
    assert not list(tmp_path.iterdir()) and not obs._reading       # refusé ou non, rien ne reste


@pytest.mark.parametrize("room,first,then,kept", [
    (1, "facture.pdf", "note.txt", ["facture.pdf"]),                 # révélé par sa lecture : il revient
    (1, "vieux.exe", "neuf.exe", ["neuf.exe"]),                      # connu d'avance : le plus récent reste
    (2, "facture.pdf", "note.txt", ["facture.pdf", "note.txt"]),     # jamais sorti : pas de doublon
])
async def test_what_reading_reveals_decides_who_stays(monkeypatch, tmp_path, room, first, then, kept):
    monkeypatch.setattr(observe, "MAX_DOWNLOADS", room)

    class Slow(_Download):
        async def path(self):
            await asyncio.sleep(0.05)
            return self.file
    obs, page = _session()
    page.fire("download", Slow(tmp_path, "https://x.test/1", first, b"MZ"))
    page.fire("download", _Download(tmp_path, "https://x.test/2", then, b"x"))
    await asyncio.sleep(0.2)
    assert [d.filename for d in obs.downloads] == kept


async def test_files_read_at_once_are_bounded(monkeypatch, tmp_path):
    monkeypatch.setattr(observe, "_MAX_READING", 2)
    obs, page = _session()
    files = [_Download(tmp_path, f"https://x.test/{n}", f"{n}.txt", hang=True) for n in range(4)]
    for f in files:
        page.fire("download", f)
    for _ in range(200):                # une machine lente met plus de temps à supprimer les deux refusés
        await asyncio.sleep(0.02)
        if not any(f.file.exists() for f in files[2:]):
            break
    assert [f.cancelled for f in files] == [False, False, True, True]
    assert [f.file.exists() for f in files] == [True, True, False, False]
    assert [bool(d.error and "trop" in d.error) for d in obs.downloads] == [False, False, True, True]


@pytest.mark.parametrize("prepare,url,popup,trigger", [
    (None, "https://x.test/a.exe", False, "navigation"),        # l'adresse ouverte EST le fichier
    (None, "https://x.test/a.exe", True, "session"),
    (None, "blob:https://x.test/1", False, "session"),
])
def test_only_the_opened_address_counts_as_a_navigation(prepare, url, popup, trigger):
    obs, _ = _session()
    if prepare:
        getattr(obs, prepare)()
    assert obs._trigger(url, popup) == trigger


async def test_html_loaded_in_a_session_is_a_page(session_state):
    class Page(_Page):
        async def goto(self, url, **_):
            self.url = url
            self.fire("framenavigated", self.main_frame)
    capture, page = NetworkCapture(keep="last"), Page("about:blank")
    obs = PageObserver(capture, interactive=True)
    obs.attach(page)
    ss._state.update(page=page, observer=obs, cap=capture)
    assert await ss.load({"html": "<p>x"}) == {"ok": True}
    first = page.url
    assert first.startswith("file://") and capture.address(first + "#a") == "about:blank"
    assert await ss.load({"html": "<p>y"}) == {"ok": True}
    assert page.url != first and capture.address("https://x.test/") == "https://x.test/"


def test_half_a_unicode_pair_does_not_reach_the_report():
    capture = NetworkCapture()
    capture.note("https://x.test/\ud800", "", "worker", post_data="a\ud800")
    assert (capture.network[0]["url"], capture.network[0]["post_data"]) == ("https://x.test/?", "a?")
    assert "truncated_fields" not in capture.network[0]


async def test_the_address_of_a_forged_file_is_cut_at_once(tmp_path):
    obs, page = _session()
    page.fire("download", _Download(tmp_path, "data:," + "x" * 200_000, "a.txt"))
    assert len(obs.downloads[0].url) < 40_000 and obs.downloads[0].truncated_fields == ["url"]
    assert obs.downloads[0].smuggled


def test_an_executable_of_a_session_weighs_on_the_verdict():
    """Rien n'y dit qui a cliqué : dans le doute, la page."""
    def verdict(**d):
        return compute_capture_verdict([], [Download(url="https://x.test/a", trigger="session", **d)])
    assert (verdict(executable=True), verdict(smuggled=True), verdict()) == ("suspicious", "benign", "benign")


async def test_closed_windows_leave_room_and_their_address(monkeypatch):
    monkeypatch.setattr(observe, "MAX_POPUPS", 1)

    class Popup(_Page):
        def is_closed(self):
            return self.closed
    obs, page = _session()
    first, second, third = (Popup(f"https://p{i}.test/") for i in range(3))
    page.fire("popup", first)
    first.closed = True
    page.fire("popup", second)
    page.fire("popup", third)
    await asyncio.sleep(0)
    seen = await obs.finish(1, final=False)
    assert seen.popups == ["https://p0.test/", "https://p1.test/", "https://p2.test/"]
    assert "request" in third._handlers                     # la plus récente est suivie
    assert seen.dropped == 1 and not second.closed and not third.closed          # en trop, mais c'est l'analyste qui l'a ouverte


@pytest.fixture
def session_state(tmp_path):
    before = dict(ss._state)
    ss._LIVE_ANALYSIS.clear()
    yield
    ss._state.clear()
    ss._state.update(before)
    ss._LIVE_ANALYSIS.clear()


async def test_live_and_capture_report_what_the_page_did(session_state, tmp_path):
    class Page(_Page):
        async def content(self):
            return "<html><body><p>x</p></body></html>"

        async def title(self):
            return "t"

        async def evaluate(self, js, *_):
            return '<form action="https://vol.test/p" method="post"></form>' if js == SHADOW_HTML_JS else False

        async def screenshot(self, **_):
            return b"png"

        async def wait_for_load_state(self, *_, **__):
            pass
    page, capture, contacts = Page(), NetworkCapture(keep="last"), ContactedHosts()
    page.main_frame = _Frame(page.url, "")
    obs = PageObserver(capture, interactive=True, run=ss._bounded_scan)
    obs.attach(page)
    _commit(page, page.url)
    page.fire("download", _Download(tmp_path, "blob:https://page.test/1", "facture.exe", b"MZ"))
    contacts.note(b"CONNECT cache.test:443 HTTP/1.1\r\n")
    contacts.dropped = 3
    await asyncio.sleep(0.05)
    ss._state.update(page=page, cap=capture, observer=obs, contacts=contacts, target=page.url, kind="url")

    live = await ss.live()
    assert live["downloads"][0]["filename"] == "facture.exe" and live["downloads"][0]["smuggled"]
    assert live["unseen_hosts"] == ["cache.test"] and live["verdict"] == "suspicious"
    assert live["forms"][0]["action"] == "https://vol.test/p"

    result = (await ss.capture({}))["result"]
    assert result["downloads"][0]["sha256"] and result["downloads"][0]["trigger"] == "session"
    assert result["unseen_hosts"] == ["cache.test"] and result["verdict"] == "suspicious"
    assert result["dom"]["forms"][0]["source"] == "shadow-dom"
    assert result["truncation"]["other_dropped"] == 3      # les hôtes oubliés


@pytest.mark.parametrize("message,ok", [("Page.goto: Download is starting", True), ("NS_ERROR_UNKNOWN_HOST", False)])
async def test_opening_a_file_in_a_session_is_not_a_failure(session_state, message, ok):
    class Page:
        async def goto(self, *_, **__):
            raise RuntimeError(message)
    ss._state["page"] = Page()
    answer = await ss.goto({"url": "https://x.test/a.exe"})
    assert answer == {"ok": True} if ok else answer.status_code == 502


async def test_only_the_head_of_a_connection_names_a_host():
    """La suite est du contenu : un envoi qui ressemble à une requête n'invente pas d'hôte."""
    async def guard(reader, writer):
        await reader.readuntil(b"faux.test/ HTTP/1.1\r\n")
        writer.close()
    server = await asyncio.start_server(guard, "127.0.0.1", 0)
    contacts = ContactedHosts()
    relay = EgressRelay(server.sockets[0].getsockname()[1], contacts)
    reader, writer = await asyncio.open_connection("127.0.0.1", await relay.start())
    writer.write(b"CONNECT vrai.test:443 HTTP/1.1\r\n\r\n")
    await writer.drain()
    await asyncio.sleep(0.05)
    writer.write(b"GET http://faux.test/ HTTP/1.1\r\n")
    await asyncio.wait_for(reader.read(), 2)
    assert contacts.absent_from([]) == ["vrai.test"]
    await relay.stop()
    server.close()


async def test_live_says_what_the_observer_could_not_keep(session_state):
    class Page(_Page):
        async def content(self):
            return "<p>x</p>"

        async def evaluate(self, *_):
            raise RuntimeError("page occupée")
    obs = PageObserver(NetworkCapture(keep="last"), interactive=True)
    obs.dropped = 4
    contacts = ContactedHosts(keep="last")
    contacts.dropped = 2
    page = Page()
    obs.attach(page)
    ss._state.update(page=page, cap=NetworkCapture(keep="last"), observer=obs, contacts=contacts)
    # 4 de l'observateur, 2 hôtes, et le shadow DOM de cette page, illisible.
    assert (await ss.live())["truncation"]["other_dropped"] == 7


KIT = ('<p>Votre compte est suspendu : verify your account</p>'
       '<form action="https://vol.test/p" method="post"><input type="password" name="password"></form>')


class _LivePage(_Page):
    """Une page, son shadow DOM et ses iframes, telle que `/live` la lit."""
    def __init__(self, html="<p>x</p>", shadow="", frames=()):
        super().__init__("https://page.test/")
        self.html, self.shadow, self.delay = html, shadow, 0.0
        self.main_frame = _Frame(self.url, html)
        self.frames = [self.main_frame, *frames]

    async def content(self):
        await asyncio.sleep(self.delay)
        return self.html

    async def evaluate(self, js, *_):
        return [self.shadow, False] if js == SHADOW_HTML_JS else False


def _watch(page):
    obs = PageObserver(NetworkCapture(keep="last"), interactive=True)
    obs.attach(page)
    ss._state.update(page=page, cap=NetworkCapture(keep="last"), observer=obs, contacts=None)
    return obs


@pytest.mark.parametrize("where", ["page", "shadow", "frame", "srcdoc", "popup", "far"])
async def test_live_reads_everything_that_is_on_screen(session_state, where):
    page = _LivePage(html={"page": KIT, "far": "x" * 3_000_000 + KIT}.get(where, "<p>x</p>"),
                     shadow=KIT if where == "shadow" else "",
                     frames=[_Frame({"frame": "https://cadre.test/"}.get(where, "about:blank"), KIT)]
                     if where in ("frame", "srcdoc") else ())
    obs = _watch(page)
    if where == "popup":
        popup = _LivePage(KIT)
        popup.url = popup.main_frame.url = "https://popup.test/"
        obs._on_popup(popup)
    live = await ss.live()
    source = {"shadow": "shadow-dom", "frame": "https://cadre.test/", "srcdoc": "about:blank",
              "popup": "https://popup.test/"}.get(where)
    assert live["verdict"] == "malicious"
    assert [(f["action"], f.get("source")) for f in live["forms"]] == [("https://vol.test/p", source)]
    assert {f["source"] for f in live["findings"]} == {source}


@pytest.mark.parametrize("frame,verdict", [(_Frame("https://cadre.test/", "<p>x</p>"), "benign"),
                                           (_Frame("https://cadre.test/", None), "unknown")])
async def test_live_is_not_reassuring_about_a_mute_frame(session_state, monkeypatch, frame, verdict):
    monkeypatch.setattr(observe, "_FRAME_TIMEOUT_S", 0.05)
    _watch(_LivePage(frames=[frame]))
    live = await ss.live()
    assert live["verdict"] == verdict and live["truncation"]["other_dropped"] == (verdict == "unknown")


async def test_a_change_in_a_frame_is_seen_by_the_next_poll(session_state):
    frame = _Frame("https://cadre.test/", "<p>x</p>")
    _watch(_LivePage(frames=[frame]))
    assert (await ss.live())["verdict"] == "benign"
    frame._html = KIT
    assert (await ss.live())["verdict"] == "malicious"


async def test_a_page_that_holds_its_own_reading_still_gets_an_answer(session_state, monkeypatch):
    monkeypatch.setattr(ss, "_CONTENT_TIMEOUT_S", 0.05)
    page = _LivePage(KIT, frames=[_Frame("https://cadre.test/", KIT)])
    page.delay = 30
    _watch(page)
    live = await asyncio.wait_for(ss.live(), 2)
    assert live["verdict"] == "malicious" and live["truncation"]["other_dropped"] == 1


async def test_a_long_analysis_answers_now_and_is_ready_later(session_state, monkeypatch):
    """L'analyse d'une page fabriquée pour être lente ne retient pas la réponse : le
    panneau dit qu'il n'a pas fini, et le relevé suivant a le résultat."""
    monkeypatch.setattr(ss, "_ANALYSIS_WAIT_S", 0.05)
    real, calls = ss._analyze_dom, []

    def slow(*args):
        calls.append(1)
        time.sleep(0.4)
        return real(*args)
    monkeypatch.setattr(ss, "_analyze_dom", slow)
    _watch(_LivePage(KIT))
    first, again = await ss.live(), await ss.live()
    assert [(p["verdict"], p["analysis_stale"]) for p in (first, again)] == [("unknown", True)] * 2
    await asyncio.sleep(0.6)
    ready = await ss.live()
    assert (ready["verdict"], ready["analysis_stale"], len(calls)) == ("malicious", False, 1)


async def test_an_analysis_that_fails_is_tried_again(session_state, monkeypatch):
    real, fail = ss._analyze_dom, [True]

    def broken(*args):
        if fail:
            fail.clear()
            raise RuntimeError("analyse")
        return real(*args)
    monkeypatch.setattr(ss, "_analyze_dom", broken)
    _watch(_LivePage(KIT))
    with pytest.raises(RuntimeError):
        await ss.live()
    assert not ss._LIVE_INFLIGHT and (await ss.live())["verdict"] == "malicious"


@pytest.mark.parametrize("answer,expected", [
    (["<p>", False], ("<p>", False)), (["<p>", True], ("<p>", True)), ("<p>", ("<p>", False)),
    (None, ("", False)), ([1, 2], ("", True)), ({}, ("", True)),
])
def test_the_answer_of_the_page_about_its_shadow_dom(answer, expected):
    assert shadow_html(answer) == expected


async def test_a_cut_shadow_dom_is_counted():
    class Page(_Page):
        async def evaluate(self, *_):
            return ["<p>x</p>", True]
    page, capture = Page(), NetworkCapture()
    obs = PageObserver(capture)
    obs.attach(page)
    assert (await obs.finish(1)).dropped == 1


async def test_a_capture_names_the_hosts_and_says_how_many_it_lost(monkeypatch):
    from tests.test_observe import _shared_browser, _SharedPage
    _shared_browser(monkeypatch, [_SharedPage()])

    real = ContactedHosts.__init__

    def __init__(self):
        real(self)
        self._hosts, self.dropped = {"cache.test": None}, 3
    monkeypatch.setattr(ContactedHosts, "__init__", __init__)
    out = []
    await cap.capture_batch([{"job_id": "a", "url": "https://a.test/"}], lambda _, result, __: out.append(result))
    assert out[0].unseen_hosts == ["cache.test"] and out[0].truncation.other_dropped == 3


async def test_the_analysis_of_one_page_does_not_freeze_the_others(monkeypatch):
    """Une page fabriquée pour être longue à analyser retiendrait sinon les lectures de
    ses voisines, qui passeraient pour muettes."""
    from tests.test_observe import _shared_browser, _SharedPage
    _shared_browser(monkeypatch, [_SharedPage()])
    real, beats, during = cap.build_result, [], []

    def slow(*args, **kwargs):
        before = len(beats)
        time.sleep(0.3)
        during.append(len(beats) - before)
        return real(*args, **kwargs)
    monkeypatch.setattr(cap, "build_result", slow)

    async def neighbour():
        while True:
            beats.append(1)
            await asyncio.sleep(0.02)
    other, out = asyncio.ensure_future(neighbour()), []
    await cap.capture_batch([{"job_id": "a", "url": "https://a.test/"}], lambda *job: out.append(job))
    other.cancel()
    assert len(out) == 1 and during[0] >= 5


async def test_a_session_wires_its_page_and_closes_its_relays(session_state, monkeypatch):
    import sys
    import types
    page = _Page()

    class Camoufox:
        def __init__(self, **_):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            pass

        async def new_page(self, proxy):
            self.port = int(proxy["server"].rsplit(":", 1)[1])
            return page
    fake = types.ModuleType("camoufox.async_api")
    fake.AsyncCamoufox = Camoufox
    monkeypatch.setitem(sys.modules, "camoufox", types.ModuleType("camoufox"))
    monkeypatch.setitem(sys.modules, "camoufox.async_api", fake)
    monkeypatch.setenv("OCULAR_EGRESS_GUARD", "1")
    monkeypatch.delenv("OCULAR_EGRESS_SOCKET", raising=False)
    ss._state.update(page=None, cm=None, guard=None)
    # Un verrou s'attache à la boucle du test qui l'a disputé : celui du module servirait aux suivants.
    monkeypatch.setattr(ss, "_browser_lock", asyncio.Lock())
    async with ss._lifespan(ss.app):
        await ss._ensure_browser()
        port = ss._state["cm"].port
        _, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.close()
        # Le balayage d'un script tient la même place unique que `/live` et `/capture`.
        assert ss._state["observer"]._run is ss._bounded_scan and ss._state["observer"]._interactive
        assert ss._state["contacts"]._keep == "last"
    with pytest.raises(OSError):
        await asyncio.open_connection("127.0.0.1", port)


async def test_an_automatic_capture_does_not_wait_for_files_in_excess(monkeypatch, tmp_path):
    monkeypatch.setattr(observe, "MAX_DOWNLOADS", 1)
    obs, page, _ = _observer()
    files = [_Download(tmp_path, f"https://x.test/{n}", f"{n}.txt", hang=True) for n in range(2)]
    for f in files:
        page.fire("download", f)
    await asyncio.sleep(0.05)
    assert [f.cancelled for f in files] == [False, True]
    assert (await obs.finish(0.05)).dropped == 2           # l'un en trop, l'autre inachevé
