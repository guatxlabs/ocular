# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce que Firefox écrit lui-même de ses requêtes : un Web Worker qui se ferme aussitôt, un
Service Worker ou un SharedWorker n'y échappent pas (`engine.request_journal`)."""
from __future__ import annotations

import asyncio
import os
import time

import pytest

from engine import egress_policy, request_journal, wrapper
from engine.egress_relay import ContactedHosts
from engine.request_journal import RequestJournal, list_unreported
from engine.wrapper import NetworkCapture


def _main(*lines: str) -> str:
    return "".join(f"[Parent 37: Main Thread]: {line}\n" for line in lines)


def _sent(url: str, page: int = 6, method: str = "GET", dest: str = "empty", channel: str = "7f0a", *headers: str) -> str:
    """Les lignes qu'écrit Firefox 159 pour une requête, dans leur ordre."""
    path = "/" + url.split("/", 3)[3]
    return _main(
        f"E/nsHttp nsHttpChannel::Init [this={channel}]", f"E/nsHttp HttpBaseChannel::Init [this={channel}]",
        "E/nsHttp host=x port=-1", f"E/nsHttp uri={url}", f"D/nsHttp nsHttpChannel::AsyncOpen [this={channel}]",
        "D/nsHttp 7f07 called from script: :0:1",
        f"D/nsHttp NS_CompareLoadInfoAndLoadContext - loadInfo: {page}, 0; loadContext: {page}, 0. [channel=7fff]",
        "D/nsHttp host=x port=-1", f"D/nsHttp uri={url}",
        f"E/nsHttp nsHttpChannel {channel} created nsHttpTransaction 7fee", "E/nsHttp nsHttpTransaction::Init [this=7fed caps=1]",
        "E/nsHttp http request [", f"E/nsHttp   {method} {path} HTTP/1.1", "E/nsHttp   Host: x",
        *(f"E/nsHttp   {header}" for header in headers), f"E/nsHttp   Sec-Fetch-Dest: {dest}", "E/nsHttp ", "E/nsHttp ]")


def _through(port: int, page: int, https: bool = True) -> str:
    where = f"x.test:443 (http:127.0.0.1:{port})[:]" if https else f"127.0.0.1:{port}"
    return ("[Parent 37: Socket Thread]: E/nsHttp TlsHandshaker::SetupSSL 7f28 caps=0x401 "
            f"P..........[tlsflags0x00000000]{where}[!h3]{{TPRH}}^userContextId={page}&partitionKey=%28http%2Cx.test%29\n")


@pytest.fixture
def journal(monkeypatch):
    monkeypatch.setattr(request_journal, "_SETTLED_S", 0.1)
    opened = RequestJournal()
    yield opened
    opened.close()


def _write(journal: RequestJournal, text: str) -> None:
    """Comme Firefox : par le chemin que son environnement lui donne."""
    with open(journal.env()["MOZ_LOG_FILE"] + ".moz_log", "w") as log:
        log.write(text)


async def _listed(journal, text, port=None, capture=None, hosts=(), wait=True, contacts=None):
    capture = capture or NetworkCapture()
    contacts = contacts or ContactedHosts()
    for host in hosts:
        contacts.note(f"CONNECT {host}:443 HTTP/1.1\r\n".encode())
    contacts.journal = contacts.journal or journal.page(port)
    _write(journal, text)
    read = await list_unreported(capture, contacts, wait=wait)
    return [(n["url"], n["method"], n["resource_type"]) for n in capture.network], read, contacts


async def test_what_the_browser_did_not_report_is_listed_with_its_address_and_method(journal):
    listed, read, _ = await _listed(journal, _sent("https://vol.test/x?mot=secret", method="POST"))
    assert listed == [("https://vol.test/x?mot=secret", "POST", "other")] and read


@pytest.mark.parametrize("dest, kind", [("empty", "other"), ("script", "worker"), ("worker", "worker"),
                                        ("sharedworker", "worker"), ("serviceworker", "worker"), ("image", "image")])
async def test_the_kind_comes_from_what_the_browser_says_it_wants(journal, dest, kind):
    listed, _, _ = await _listed(journal, _sent("https://a.test/x", dest=dest))
    assert listed == [("https://a.test/x", "GET", kind)]


async def test_a_request_is_said_to_come_from_a_worker_only_when_its_origin_shows_it(journal):
    """Un signal de fin de page n'est pas annoncé non plus, et ne vient d'aucun worker."""
    text = (_sent("https://a.test/w.js#1", dest="worker")
            + _sent("https://b.test/x", 6, "GET", "empty", "7f0a", "Referer: https://a.test/w.js")
            + _sent("https://b.test/y", 6, "GET", "empty", "7f0a", "Referer: https://a.test/"))
    capture = NetworkCapture()
    await _listed(journal, text, capture=capture)
    assert [(n["url"], n["resource_type"], n["initiator"]) for n in capture.network[1:]] == [
        ("https://b.test/x", "worker", "https://a.test/w.js#1"), ("https://b.test/y", "other", None)]


async def test_a_websocket_is_said_to_be_one(journal):
    listed, _, _ = await _listed(journal, _sent("https://a.test/ws", 6, "GET", "empty", "7f0a", "Upgrade: websocket"))
    assert listed == [("wss://a.test/ws", "GET", "websocket")]


async def test_what_the_browser_reported_is_not_listed_twice(journal):
    capture = NetworkCapture()
    capture.note("https://a.test/vu#ici", "GET", "fetch")
    capture.note("wss://a.test/ws", "GET", "websocket")
    text = (_sent("https://a.test/vu") + _sent("https://a.test/ws", 6, "GET", "empty", "7f0a", "Upgrade: websocket")
            + _sent("https://a.test/vu", method="OPTIONS") + _sent("https://a.test/vu", method="POST") * 2)
    listed, _, _ = await _listed(journal, text, capture=capture)
    assert [entry[:2] for entry in listed] == [
        ("https://a.test/vu#ici", "GET"), ("wss://a.test/ws", "GET"), ("https://a.test/vu", "POST")]


async def test_the_method_a_worker_could_not_tell_is_filled_in(journal):
    capture = NetworkCapture()
    capture.note("https://a.test/x", "", "worker", initiator="https://a.test/w.js")
    listed, _, _ = await _listed(journal, _sent("https://a.test/x", method="POST"), capture=capture)
    assert listed == [("https://a.test/x", "POST", "worker")]
    assert capture.network[0]["initiator"] == "https://a.test/w.js"


async def test_a_refused_preflight_is_listed(journal):
    listed, _, _ = await _listed(journal, _sent("https://a.test/x", method="OPTIONS"))
    assert listed == [("https://a.test/x", "OPTIONS", "other")]


async def test_an_entry_the_cap_pushed_out_does_not_come_back(journal, monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_NETWORK_ENTRIES", "1")
    capture = NetworkCapture(keep="last")
    capture.note("https://a.test/1", "GET", "fetch")
    capture.note("https://a.test/2", "GET", "fetch")
    listed, _, _ = await _listed(journal, _sent("https://a.test/1"), capture=capture)
    assert [entry[0] for entry in listed] == ["https://a.test/2"]


async def test_each_page_gets_its_own_requests(journal):
    """Plusieurs pages partagent le navigateur : le port de leur relais les distingue."""
    text = _through(4001, 6) + _through(4002, 7, https=False) + _sent("https://a.test/x", 6) + _sent("https://b.test/x", 7)
    first, _, _ = await _listed(journal, text, port=4001)
    second, _, _ = await _listed(journal, "", port=4002)
    assert [first[0][0], second[0][0], len(first), len(second)] == ["https://a.test/x", "https://b.test/x", 1, 1]


async def test_a_page_cannot_claim_the_relay_of_another(journal):
    """Elle demande `127.0.0.1:4002`, le relais de la voisine : la ligne porte ce port, et le sien ensuite."""
    text = _through(4001, 6).replace("x.test:443", "127.0.0.1:4002") + _through(4002, 7) + _sent("https://b.test/x", 7)
    listed, _, _ = await _listed(journal, text, port=4002)
    assert listed == [("https://b.test/x", "GET", "other")]


async def test_a_direct_connection_never_ties_a_relay_to_a_page(journal):
    direct = _through(4002, 6, https=False).replace(" P..........[", " ...........[")
    listed, _, _ = await _listed(journal, direct + _through(4002, 7) + _sent("https://b.test/x", 7), port=4002)
    assert [entry[0] for entry in listed] == ["https://b.test/x"]


async def test_the_browser_s_own_requests_are_nobody_s(journal):
    listed, _, _ = await _listed(journal, _sent("https://editeur.test/maj", 0) + _sent("https://a.test/x", 6))
    assert [entry[0] for entry in listed] == ["https://a.test/x"]


async def test_a_module_the_browser_fetches_for_itself_does_not_cast_doubt_on_the_page(journal):
    """Aucune page ne l'a demandé, et la ligne qui en nommerait une manque."""
    own = "".join(line for line in _sent("https://editeur.test/module").splitlines(True) if "loadInfo" not in line)
    listed, read, _ = await _listed(journal, own + _sent("https://a.test/x"))
    assert [entry[0] for entry in listed] == ["https://a.test/x"] and read


async def test_a_request_whose_start_was_forgotten_is_said_missing(journal, monkeypatch):
    monkeypatch.setattr(request_journal, "_MAX_CHANNELS", 1)
    first = _sent("https://a.test/x", channel="7faa")
    cut = first.index("[Parent 37: Main Thread]: E/nsHttp nsHttpChannel 7faa created")
    _, read, _ = await _listed(journal, first[:cut] + _sent("https://a.test/y", channel="7fbb") + first[cut:])
    assert not read


async def test_two_requests_at_once_are_not_mixed_up(journal):
    a, b = _sent("https://a.test/x", method="POST", channel="7faa"), _sent("https://b.test/y", 7, channel="7fbb")
    cut = a.index("[Parent 37: Main Thread]: E/nsHttp nsHttpChannel 7faa created")
    text = _through(4001, 6) + a[:cut] + b + a[cut:]
    listed, _, _ = await _listed(journal, text, port=4001)
    assert listed == [("https://a.test/x", "POST", "other")]


async def test_a_site_cannot_forge_a_line(journal, monkeypatch):
    """Une ligne démesurée se lit en morceaux : aucun morceau ne passe pour une ligne."""
    monkeypatch.setattr(request_journal, "_MAX_LINE", 200)
    head = "[Parent 37: Main Thread]: E/nsHttp   X: "
    forged = head + "a" * (200 - len(head)) + _sent("https://faux.test/x").replace("\n", " ") + "\n"
    listed, _, _ = await _listed(journal, forged + _sent("https://a.test/x"))
    assert [entry[0] for entry in listed] == ["https://a.test/x"]


async def test_a_header_does_not_pass_for_the_end_or_the_start_of_a_request(journal):
    listed, _, _ = await _listed(journal, _sent("https://a.test/x", 6, "GET", "empty", "7f0a", "]", "http request [", "POST: 1"))
    assert listed == [("https://a.test/x", "GET", "other")]


async def test_a_journal_that_stays_silent_is_not_taken_for_a_quiet_page(journal):
    _, read, _ = await _listed(journal, "")
    assert not read


async def test_a_page_that_went_out_but_is_not_in_the_journal_is_not_read(journal):
    _, read, _ = await _listed(journal, _sent("https://a.test/x", 6), port=4001, hosts=["a.test"])
    assert not read


async def test_a_page_that_never_went_out_misses_nothing(journal):
    listed, read, _ = await _listed(journal, _sent("https://editeur.test/maj", 0), port=4001)
    assert listed == [] and read


async def test_without_a_journal_nothing_is_said_to_be_missing():
    """Chromium annonce les requêtes de ses workers."""
    capture = NetworkCapture()
    assert await list_unreported(capture, ContactedHosts()) and capture.network == []


async def test_a_host_whose_address_is_listed_is_no_longer_unseen(journal):
    capture = NetworkCapture()
    text = _through(4001, 6) + _sent("https://a.test/w.js", dest="worker")
    _, _, contacts = await _listed(journal, text, 4001, capture, ["a.test", "b.test"])
    assert contacts.absent_from(capture.network) == ["b.test"]


async def test_a_host_dropped_from_the_full_list_stays_named(journal, monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_NETWORK_ENTRIES", "1")
    capture = NetworkCapture()
    capture.note("https://a.test/1", "GET", "fetch")
    _, _, contacts = await _listed(journal, _through(4001, 6) + _sent("https://b.test/x"), 4001, capture, ["b.test"])
    assert contacts.absent_from(capture.network) == ["b.test"] and capture.dropped_network == 1


async def test_the_live_panel_leaves_a_fresh_request_for_later(journal):
    """Le navigateur va peut-être l'annoncer : la lister aussitôt la doublerait."""
    text = _sent("https://a.test/x")
    listed, _, contacts = await _listed(journal, text, wait=False)
    assert listed == []
    await asyncio.sleep(request_journal._SETTLED_S)
    listed, _, _ = await _listed(journal, "", wait=False, contacts=contacts)
    assert [entry[0] for entry in listed] == ["https://a.test/x"]


async def test_the_live_panel_does_not_wait_for_a_flooded_journal(journal, monkeypatch):
    monkeypatch.setattr(RequestJournal, "_is_idle", lambda self: False)
    before = time.monotonic()
    await _listed(journal, _sent("https://a.test/x"), wait=False)
    assert time.monotonic() - before < 0.5


async def test_the_capture_waits_for_the_browser_to_announce_it(journal):
    before = time.monotonic()
    listed, _, _ = await _listed(journal, _sent("https://a.test/x"))
    assert listed and time.monotonic() - before >= request_journal._SETTLED_S


def test_other_processes_of_the_browser_write_nowhere(journal):
    """Leur journal ne sert à rien, contient des cookies, et une page pourrait en remplir la mémoire
    du conteneur : personne ne crée de fichier dans ce dossier."""
    folder = os.path.dirname(journal.env()["MOZ_LOG_FILE"])
    assert os.stat(folder).st_mode & 0o777 == 0o500 and os.listdir(folder) == ["m.moz_log"]


async def test_a_long_session_never_stops_listing(journal, monkeypatch):
    """Une page peut demander autant d'adresses qu'elle veut avant celle qui compte."""
    monkeypatch.setattr(request_journal, "_MAX_KNOWN", 4)
    monkeypatch.setattr(wrapper, "_MAX_REPORTED", 4)
    capture, contacts = NetworkCapture(keep="last"), ContactedHosts(keep="last")
    for i in range(5):
        text = "".join(_sent(f"https://a.test/{i}-{k}") for k in range(3))
        listed, read, _ = await _listed(journal, text, capture=capture, contacts=contacts)
        assert listed[-1][0] == f"https://a.test/{i}-2" and read
    assert len(listed) == 15


async def test_what_overflowed_is_never_benign_again(journal, monkeypatch):
    monkeypatch.setattr(request_journal, "_MAX_WAITING", 3)
    capture, contacts = NetworkCapture(), ContactedHosts()
    listed, read, _ = await _listed(journal, "".join(_sent(f"https://a.test/{i}") for i in range(5)),
                                    capture=capture, contacts=contacts)
    assert [entry[0][-1] for entry in listed] == ["2", "3", "4"] and not read      # la dernière est celle qui compte
    _, read, _ = await _listed(journal, "", capture=capture, contacts=contacts)
    assert not read


async def test_a_host_whose_entry_was_pushed_out_is_unseen_again(journal, monkeypatch):
    """Sinon une page efface un envoi en produisant assez de requêtes ensuite."""
    monkeypatch.setenv("OCULAR_MAX_NETWORK_ENTRIES", "2")
    capture = NetworkCapture(keep="last")
    text = _through(4001, 6) + _sent("https://b.test/x")
    _, _, contacts = await _listed(journal, text, 4001, capture, ["b.test"])
    assert contacts.absent_from(capture.network) == []
    for i in range(2):
        capture.note(f"https://a.test/{i}", "GET", "fetch")
    assert contacts.absent_from(capture.network) == ["b.test"]


def test_a_closed_journal_leaves_nothing_behind(journal):
    folder = os.path.dirname(journal.env()["MOZ_LOG_FILE"])
    journal.close()
    journal.close()
    assert not os.path.exists(folder)


async def test_a_page_opened_through_the_router_is_followed(journal, monkeypatch):
    ports = []

    class Browser:
        async def new_page(self, proxy):
            ports.append(int(proxy["server"].rsplit(":", 1)[1]))
    monkeypatch.delenv("OCULAR_EGRESS_SOCKET", raising=False)
    routed = egress_policy.RoutedBrowser(Browser(), {"proxy": {"server": "http://127.0.0.1:1"}}, journal=journal)
    contacts, capture = ContactedHosts(), NetworkCapture()
    await routed.new_page(contacts)
    _write(journal, _through(ports[0], 9) + _sent("https://a.test/x", 9))
    await list_unreported(capture, contacts)
    await routed.stop()
    assert [n["url"] for n in capture.network] == ["https://a.test/x"]


async def test_without_a_filter_several_pages_are_not_told_apart(journal):
    """Rien ne les distingue plus : on ne prête pas à l'une les requêtes de l'autre."""
    first = journal.page(None)
    journal.page(None)
    _write(journal, _sent("https://a.test/x"))
    contacts, capture = ContactedHosts(), NetworkCapture()
    contacts.journal = first
    await list_unreported(capture, contacts)
    assert capture.network == []
