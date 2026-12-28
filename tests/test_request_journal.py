# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce que Firefox dit lui-même de ses requêtes : un Web Worker qui se ferme aussitôt, un
Service Worker ou un SharedWorker n'y échappent pas (`engine.request_journal`)."""
from __future__ import annotations

import asyncio
import json
import re
import time

import pytest

from engine import egress_policy, request_journal, wrapper
from engine.egress_relay import ContactedHosts
from engine.request_journal import RequestJournal, list_unreported
from engine.wrapper import NetworkCapture


_START = '{"start":1}\n'


def _sent(url: str, port: int = 4001, method: str = "GET", dest: str = "empty", worker: bool = False,
          origin: str = "", socket: bool = False, body: bytes | None = None, **more) -> str:
    """La ligne qu'écrit l'observateur (`runner_recon/request_observer.js`) pour une requête."""
    line = {"page": port, "port": port, "url": url, "method": method, "dest": dest, "worker": worker, "origin": origin,
            "socket": socket, **more}
    if body is not None:
        line["body"] = body.decode("latin-1")
    return json.dumps(line) + "\n"


@pytest.fixture
def journal(monkeypatch):
    monkeypatch.setattr(request_journal, "_SETTLED_S", 0.1)
    opened = RequestJournal()
    yield opened
    opened.close()


def _write(journal: RequestJournal, text: str) -> None:
    """Comme Firefox : par le chemin que son environnement lui donne."""
    with open(journal.env()["OCULAR_REQUEST_JOURNAL"], "w") as log:
        log.write(text)


async def _listed(journal, text, port=4001, capture=None, hosts=(), wait=True, contacts=None):
    capture = capture or NetworkCapture()
    contacts = contacts or ContactedHosts()
    for host in hosts:
        contacts.note(f"CONNECT {host}:443 HTTP/1.1\r\n".encode())
    contacts.journal = contacts.journal or journal.page(port)
    _write(journal, _START + text)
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


@pytest.mark.parametrize("worker", [True, False])
@pytest.mark.parametrize("method, more, listed", [
    ("POST", {"unread": True}, True), ("OPTIONS", {"unread": True}, True), ("OPTIONS", {"body": b"mdp=abc"}, True), ("OPTIONS", {}, False)])
async def test_a_send_is_not_hidden_by_another_to_the_same_address(journal, method, more, listed, worker):
    """Ni celui d'un worker, ni un signal de fin de page, que rien n'annonce non plus. Une vérification préalable, elle, n'est qu'un détail de la requête qui la suit."""
    capture = NetworkCapture()
    capture.note("https://b.test/x", "POST", "fetch", post_data="anodin")
    await _listed(journal, _sent("https://b.test/x", method=method, worker=worker, **more), capture=capture)
    assert (len(capture.network) == 2) == listed


async def test_what_a_worker_says_on_a_websocket_is_listed(journal):
    """Deux messages différents sur la même connexion en font deux."""
    ws, asker = "https://b.test/ws", "https://a.test/w.js"
    text = _sent(asker, dest="worker") + _sent(ws, worker=True, origin=asker, socket=True) + "".join(
        _sent(ws, method="SEND", dest="", worker=True, origin=asker, socket=True, body=body) for body in (b"mdp=abc", b"\xff\x00", b"mdp=abc"))
    capture = NetworkCapture()
    _, read, _ = await _listed(journal, text, capture=capture)
    assert read and [(n["url"], n["method"], n["resource_type"], n["initiator"], n["post_data"]) for n in capture.network[1:]] == [
        ("wss://b.test/ws", "GET", "websocket", asker, None), ("wss://b.test/ws", "SEND", "websocket", asker, "mdp=abc"),
        ("wss://b.test/ws", "SEND", "websocket", asker, "\ufffd\x00")]


async def test_what_a_worker_receives_is_kept_apart(journal):
    ws, asker = "https://b.test/ws", "https://a.test/w.js"
    text = _sent(ws, worker=True, origin=asker, socket=True) + "".join(
        _sent(ws, worker=True, origin=asker, socket=True, body=body, received=size, binary=binary)
        for body, size, binary in (("é".encode(), 2, False), (b"\xff", 90_000, True)))
    capture = NetworkCapture()
    listed, read, _ = await _listed(journal, text, capture=capture)
    assert read and [entry[:2] for entry in listed] == [("wss://b.test/ws", "GET")]
    assert [(m["url"], m["text"], m["size"], m["binary"], m["initiator"], m["truncated_fields"]) for m in capture.received.kept()] == [
        ("wss://b.test/ws", "é", 2, False, asker, []), ("wss://b.test/ws", "\ufffd", 90_000, True, asker, ["text"])]


async def test_a_request_is_said_to_come_from_a_worker_only_when_its_origin_shows_it(journal):
    """Un signal de fin de page n'est pas annoncé non plus, et ne vient d'aucun worker."""
    text = (_sent("https://a.test/w.js#1", dest="worker") + _sent("https://b.test/x", worker=True, origin="https://a.test/w.js")
            + _sent("https://b.test/z", worker=True, origin="https://a.test/")
            + _sent("https://b.test/y", origin="https://a.test/"))
    capture = NetworkCapture()
    await _listed(journal, text, capture=capture)
    assert [(n["url"], n["resource_type"], n["initiator"]) for n in capture.network[1:]] == [
        ("https://b.test/x", "worker", "https://a.test/w.js#1"), ("https://b.test/z", "worker", None),
        ("https://b.test/y", "other", None)]


async def test_a_websocket_is_said_to_be_one(journal):
    listed, _, _ = await _listed(journal, _sent("https://a.test/ws", socket=True))
    assert listed == [("wss://a.test/ws", "GET", "websocket")]


async def test_what_the_browser_reported_is_not_listed_twice(journal):
    capture = NetworkCapture()
    capture.note("https://a.test/vu#ici", "GET", "fetch")
    capture.note("wss://a.test/ws", "GET", "websocket")
    text = (_sent("https://a.test/vu") + _sent("https://a.test/ws", socket=True)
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
    journal.page(4002)
    first, _, _ = await _listed(journal, _sent("https://a.test/x") + _sent("https://b.test/x", 4002))
    second, _, _ = await _listed(journal, "", port=4002)
    assert [first[0][0], second[0][0], len(first), len(second)] == ["https://a.test/x", "https://b.test/x", 1, 1]


async def test_what_a_closing_page_still_sends_is_its_own(journal):
    """Son contexte disparu, elle sort par le relais commun : les pages voisines n'en répondent pas."""
    journal.page(4002)
    text = _sent("https://a.test/x") + _sent("https://b.test/x", 4002, page=7) + _sent("https://b.test/adieu", 4999, page=7)
    first, read, _ = await _listed(journal, text)
    second, _, _ = await _listed(journal, "", port=4002)
    assert [len(first), read, [entry[0] for entry in second]] == [1, True, ["https://b.test/x", "https://b.test/adieu"]]


async def test_a_request_that_took_no_known_way_out_is_said_missing(journal):
    """Aucune page ne peut la revendiquer : toutes ont pu la faire."""
    listed, read, _ = await _listed(journal, _sent("https://a.test/x", 0, page=9) + _sent("https://a.test/y"))
    assert [entry[0] for entry in listed] == ["https://a.test/y"] and not read


@pytest.mark.parametrize("line", ['{"error":"NS_ERROR"}', "{", "[]", '{"port":4001}'])
async def test_a_line_that_says_nothing_is_said_missing(journal, line):
    listed, read, _ = await _listed(journal, line + "\n" + _sent("https://a.test/x"))
    assert [entry[0] for entry in listed] == ["https://a.test/x"] and not read


async def test_what_was_sent_is_listed(journal, monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_POST_DATA_BYTES", "8")
    capture = NetworkCapture()
    text = (_sent("https://a.test/1", method="POST", worker=True, body="mdp=é".encode()) + _sent("https://a.test/2", method="POST", body=b"\xff\x00")
            + _sent("https://a.test/3", method="POST", worker=True, body=b"123456789")
            + _sent("https://a.test/4", method="POST", worker=True, unread=True))
    await _listed(journal, text, capture=capture)
    assert [n["post_data"] for n in capture.network] == ["mdp=é", "\ufffd\x00", "12345678", None]
    assert [n.get("truncated_fields") for n in capture.network] == [None, None, ["post_data"], ["post_data"]]
    assert capture.truncation().post_data_truncated == 2


@pytest.mark.parametrize("filler", [b"a", "é".encode(), "漢".encode(), b"\xff"], ids=["ascii", "deux", "trois", "binaire"])
async def test_a_long_innocent_start_does_not_hide_what_follows(journal, monkeypatch, filler):
    monkeypatch.setenv("OCULAR_MAX_POST_DATA_BYTES", "4096")
    start = filler * (4000 // len(filler))
    capture = NetworkCapture()
    capture.note("https://a.test/x", "POST", "fetch", post_data=(start + b"rien").decode("utf-8", "replace"))
    text = "".join(_sent("https://a.test/x", method="POST", body=start + body) for body in (b"rien", b"secret"))
    await _listed(journal, text, capture=capture)
    assert len(capture.network) == 2


@pytest.mark.parametrize("shift", range(4))
@pytest.mark.parametrize("filler", ["a", "é", "漢", "😀"])
async def test_a_content_cut_by_the_journal_is_still_the_one_the_browser_reported(journal, monkeypatch, filler, shift):
    monkeypatch.setenv("OCULAR_MAX_POST_DATA_BYTES", "4096")
    whole = "x" * shift + filler * 5000
    capture = NetworkCapture()
    capture.note("https://a.test/x", "POST", "fetch", post_data=whole)
    await _listed(journal, _sent("https://a.test/x", method="POST", body=whole.encode()[:4097]), capture=capture)
    assert len(capture.network) == 1


async def test_two_different_sends_to_the_same_address_are_both_listed(journal):
    """Un premier envoi anodin, de la page ou du worker, ne cache pas le second."""
    capture = NetworkCapture()
    capture.note("https://a.test/x", "POST", "fetch", post_data="rien")
    text = "".join(_sent("https://a.test/x", method="POST", worker=True, body=body) for body in (b"anodin", b"secret", b"anodin"))
    await _listed(journal, text, capture=capture)
    assert [n["post_data"] for n in capture.network] == ["rien", "anodin", "secret"]


async def test_what_a_worker_sent_completes_the_entry_it_gave_itself(journal, monkeypatch):
    capture = NetworkCapture()
    capture.note("https://a.test/x", "", "worker", initiator="blob:1")
    await _listed(journal, _sent("https://a.test/x", method="POST", worker=True, body=b"secret"), capture=capture)
    (entry,) = capture.network
    assert (entry["method"], entry["post_data"], entry["initiator"]) == ("POST", "secret", "blob:1")
    counted = capture._bytes["network"]
    assert counted == capture.retained_bytes("network")


async def test_waiting_requests_are_bounded_with_what_they_send(journal, monkeypatch):
    monkeypatch.setattr(request_journal, "_MAX_WAITING_CHARS", 100)
    capture = NetworkCapture()
    text = "".join(_sent(f"https://a.test/{i}", method="POST", worker=True, body=b"x" * 60) for i in range(3))
    _, read, _ = await _listed(journal, text, capture=capture)
    assert [n["url"][-1] for n in capture.network] == ["2"] and not read


async def test_a_line_too_long_is_skipped_and_said_missing(journal, monkeypatch):
    """Lue en morceaux, aucun ne passe pour une ligne."""
    monkeypatch.setattr(request_journal, "_MAX_LINE", 300)
    listed, read, _ = await _listed(journal, "a" * 300 + _sent("https://faux.test/x") + _sent("https://a.test/x"))
    assert [entry[0] for entry in listed] == ["https://a.test/x"] and not read


async def test_a_journal_that_stays_silent_is_not_taken_for_a_quiet_page(journal):
    contacts = ContactedHosts()
    contacts.journal = journal.page(4001)
    assert not await list_unreported(NetworkCapture(), contacts)


def test_the_journal_never_touches_a_disk(journal):
    assert re.fullmatch(r"/proc/\d+/fd/\d+", journal.env()["OCULAR_REQUEST_JOURNAL"])


async def test_a_page_that_went_out_but_is_not_in_the_journal_is_not_read(journal):
    _, read, _ = await _listed(journal, "", hosts=["a.test"])
    assert not read


async def test_a_page_that_never_went_out_misses_nothing(journal):
    listed, read, _ = await _listed(journal, "")
    assert listed == [] and read


async def test_without_a_journal_nothing_is_said_to_be_missing():
    """Chromium annonce les requêtes de ses workers."""
    capture = NetworkCapture()
    assert await list_unreported(capture, ContactedHosts()) and capture.network == []


async def test_a_host_whose_address_is_listed_is_no_longer_unseen(journal):
    capture = NetworkCapture()
    text = _sent("https://a.test/w.js", dest="worker")
    _, _, contacts = await _listed(journal, text, 4001, capture, ["a.test", "b.test"])
    assert contacts.absent_from(capture.network) == ["b.test"]


async def test_a_host_dropped_from_the_full_list_stays_named(journal, monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_NETWORK_ENTRIES", "1")
    capture = NetworkCapture()
    capture.note("https://a.test/1", "GET", "fetch")
    _, _, contacts = await _listed(journal, _sent("https://b.test/x"), 4001, capture, ["b.test"])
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
    text = _sent("https://b.test/x")
    _, _, contacts = await _listed(journal, text, 4001, capture, ["b.test"])
    assert contacts.absent_from(capture.network) == []
    for i in range(2):
        capture.note(f"https://a.test/{i}", "GET", "fetch")
    assert contacts.absent_from(capture.network) == ["b.test"]


async def test_a_page_opened_through_the_router_is_followed(journal, monkeypatch):
    ports = []

    class Browser:
        async def new_page(self, proxy):
            ports.append(int(proxy["server"].rsplit(":", 1)[1]))
            return object()
    monkeypatch.delenv("OCULAR_EGRESS_SOCKET", raising=False)
    routed = egress_policy.RoutedBrowser(Browser(), egress_policy.Outlet(1), journal=journal)
    contacts, capture = ContactedHosts(), NetworkCapture()
    await routed.new_page(contacts)
    _write(journal, _START + _sent("https://a.test/x", ports[0]))
    await list_unreported(capture, contacts)
    await routed.stop()
    assert [n["url"] for n in capture.network] == ["https://a.test/x"]


async def test_without_a_filter_several_pages_are_not_told_apart(journal):
    """Rien ne les distingue plus : on ne prête pas à l'une les requêtes de l'autre."""
    first = journal.page(None)
    journal.page(None)
    _write(journal, _START + _sent("https://a.test/x", 0))
    contacts, capture = ContactedHosts(), NetworkCapture()
    contacts.journal = first
    await list_unreported(capture, contacts)
    assert capture.network == []
