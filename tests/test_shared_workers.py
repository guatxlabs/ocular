# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Les requêtes d'un SharedWorker sous Chromium, dont Playwright se détache (`engine.shared_workers`)."""
from __future__ import annotations

import asyncio
import base64
import json

import pytest

from engine import shared_workers
from engine.egress_relay import ContactedHosts
from engine.request_journal import list_unreported
from engine.shared_workers import SharedWorkers
from engine.wrapper import NetworkCapture


class _Session:
    """La session de Chromium. Le worker ne dit rien avant qu'on l'écoute, et part dès qu'on le lâche."""

    def __init__(self) -> None:
        self.asked = []
        self.on_event, self.calls, self.bodies, self.fail, self.silent = {}, [], {}, "", False

    def on(self, name, handler):
        self.on_event[name] = handler

    def fire(self, name, **params):
        self.on_event[name](params)

    def opens(self, context="A", url="https://a.test/s.js", held=True):
        self.fire("Target.attachedToTarget", sessionId="tenu", waitingForDebugger=held,
                  targetInfo={"type": "shared_worker", "targetId": "t", "url": url, "browserContextId": context})

    def says(self, method, session="lu", **params):
        self.fire("Target.receivedMessageFromTarget", sessionId=session, message=json.dumps({"method": method, "params": params}))

    def asks(self, url, method="GET", session="lu", **request):
        self.says("Network.requestWillBeSent", session, requestId="r", request={"url": url, "method": method, **request})

    async def send(self, name, params=None):
        self.calls.append(name)
        if name == self.fail:
            raise RuntimeError("Target closed")
        if name == "Target.attachToTarget":
            return {"sessionId": "lu"}
        if name == "Target.sendMessageToTarget" and not self.silent:
            asked = json.loads(params["message"])
            self.asked.append(asked["method"])
            answer = {"result": {}}
            if asked["method"] == "Network.getRequestPostData":
                answer = {"result": self.bodies["r"]} if "r" in self.bodies else {"error": {}}
            self.fire("Target.receivedMessageFromTarget", sessionId="lu", message=json.dumps({"id": asked["id"], **answer}))
        return {}


class _Page:
    def __init__(self, context="A"):
        page, self.context = self, self

        class Own:
            async def send(self, name):
                return {"targetInfo": {"browserContextId": context}}

            async def detach(self):
                page.detached = True
        self.own = Own()

    async def new_cdp_session(self, page):
        return self.own


@pytest.fixture
async def opened(monkeypatch):
    monkeypatch.setattr(shared_workers, "_ANSWER_S", 0.2)
    session = _Session()

    class Browser:
        async def new_browser_cdp_session(self):
            return session
    workers = await SharedWorkers.start(Browser())
    contacts = ContactedHosts()
    contacts.journal = workers.page(None)
    await contacts.journal.opened(_Page())
    return session, workers, contacts


async def _listed(contacts):
    capture = NetworkCapture()
    read = await list_unreported(capture, contacts)
    return [(n["url"], n["method"], n["resource_type"], n["initiator"], n["post_data"]) for n in capture.network], read


async def test_a_shared_worker_is_listed_with_what_it_asks_and_sends(opened):
    session, _, contacts = opened
    session.opens()
    await asyncio.sleep(0.01)
    session.asks("https://b.test/x?mot=secret")
    session.asks("https://b.test/y", "POST", hasPostData=True, postData="mdp=abc")
    session.asks("https://b.test/z", "POST", hasPostData=True, postData="?", postDataEntries=[
        {"bytes": base64.b64encode("é".encode()).decode()}, {"bytes": base64.b64encode(b"!").decode()}])
    listed, read = await _listed(contacts)
    asker = "https://a.test/s.js"
    assert listed == [(asker, "GET", "worker", asker, None), ("https://b.test/x?mot=secret", "GET", "worker", asker, None),
                      ("https://b.test/y", "POST", "worker", asker, "mdp=abc"), ("https://b.test/z", "POST", "worker", asker, "é!")]
    assert read


async def test_the_worker_is_held_until_it_is_listened_to(opened):
    session, _, _ = opened
    session.calls.clear()
    session.opens()
    await asyncio.sleep(0.01)
    assert session.calls == ["Target.attachToTarget", *["Target.sendMessageToTarget"] * 3, "Target.detachFromTarget"]
    assert session.asked == ["Network.enable", "Runtime.evaluate", "Runtime.runIfWaitingForDebugger"]
    session.opens(held=False)           # notre propre attache, annoncée elle aussi
    await asyncio.sleep(0.01)
    assert len(session.calls) == 5


@pytest.mark.parametrize("fail", ["Target.attachToTarget", "Target.sendMessageToTarget", "silence"])
async def test_a_worker_that_could_not_be_followed_is_said_missing_and_let_go(opened, fail):
    session, _, contacts = opened
    session.fail, session.silent = fail, fail == "silence"
    session.opens()
    _, read = await _listed(contacts)
    await asyncio.sleep(0.1)
    assert not read and session.calls.count("Target.detachFromTarget") == 1


async def test_a_worker_gone_before_it_is_let_go_misses_nothing(opened):
    session, _, contacts = opened
    session.fail = "Target.detachFromTarget"
    session.opens()
    _, read = await _listed(contacts)
    assert read


async def test_each_page_gets_its_own_workers(opened):
    session, workers, contacts = opened
    other = ContactedHosts()
    other.journal = workers.page(None)
    await other.journal.opened(_Page("B"))
    session.opens("B")
    await asyncio.sleep(0.01)
    session.asks("https://b.test/x")
    assert (await _listed(contacts)) == ([], True)
    assert len((await _listed(other))[0]) == 2


async def test_what_no_page_can_claim_is_missing_for_all(opened):
    session, _, contacts = opened
    session.opens("inconnu")
    assert (await _listed(contacts)) == ([], False)


@pytest.mark.parametrize("given, more", [
    ({"postData": "mdp=abc"}, {}), ({"postData": base64.b64encode(b"mdp=abc").decode(), "base64Encoded": True}, {}),
    ({"postData": "mdp=abc"}, {"postDataEntries": [{"bytes": base64.b64encode(b"mdp=").decode()}, {}]})])
async def test_a_body_the_event_does_not_give_whole_is_asked_for(opened, given, more):
    session, _, contacts = opened
    session.opens()
    await asyncio.sleep(0.01)
    session.bodies["r"] = given
    session.asks("https://b.test/x", "POST", hasPostData=True, **more)
    listed, _ = await _listed(contacts)
    assert listed[-1][-1] == "mdp=abc"


async def test_a_body_that_cannot_be_read_is_said_cut(opened):
    session, _, contacts = opened
    session.opens()
    await asyncio.sleep(0.01)
    session.asks("https://b.test/x", "POST", hasPostData=True)
    capture = NetworkCapture()
    await list_unreported(capture, contacts)
    assert capture.network[-1]["truncated_fields"] == ["post_data"]


@pytest.mark.parametrize("method, unread", [("POST", True), ("PATCH", True), ("GET", False), ("HEAD", False), ("OPTIONS", True)])
async def test_a_stream_chromium_says_nothing_of_is_said_missing(opened, method, unread):
    session, _, contacts = opened
    session.opens()
    await asyncio.sleep(0.01)
    session.asks("https://b.test/x", method)
    capture = NetworkCapture()
    await list_unreported(capture, contacts)
    assert capture.network[-1]["method"] == method and ("truncated_fields" in capture.network[-1]) == unread


async def test_a_preflight_sends_nothing(opened):
    session, _, contacts = opened
    session.opens()
    await asyncio.sleep(0.01)
    session.says("Network.requestWillBeSent", requestId="r", type="Preflight", request={"url": "https://b.test/x", "method": "OPTIONS"})
    capture = NetworkCapture()
    await list_unreported(capture, contacts)
    assert capture.network[-1]["method"] == "OPTIONS" and "truncated_fields" not in capture.network[-1]


async def test_an_unread_send_is_not_hidden_by_one_that_was_read(opened):
    """Ni par un message du worker, ni par une requête de la page, à la même adresse."""
    session, _, contacts = opened
    session.opens()
    await asyncio.sleep(0.01)
    session.says("Network.webSocketCreated", requestId="w", url="wss://b.test/ws")
    session.says("Network.webSocketFrameSent", requestId="w", response={"opcode": 1, "payloadData": "anodin"})
    session.says("Network.webSocketFrameSent", requestId="w", response={"opcode": 2, "payloadData": ""})
    session.asks("https://b.test/x", "POST")
    capture = NetworkCapture()
    capture.note("https://b.test/x", "POST", "fetch", post_data="anodin")
    await list_unreported(capture, contacts)
    unread = [(n["method"], n["url"]) for n in capture.network if n.get("truncated_fields")]
    assert unread == [("SEND", "wss://b.test/ws"), ("POST", "https://b.test/x")]


async def test_a_file_sent_on_a_websocket_is_said_missing(opened):
    session, _, contacts = opened
    session.opens()
    await asyncio.sleep(0.01)
    session.says("Network.webSocketCreated", requestId="w", url="wss://b.test/ws")
    session.says("Network.webSocketFrameSent", requestId="w", response={"opcode": 2, "payloadData": ""})
    capture = NetworkCapture()
    await list_unreported(capture, contacts)
    assert (capture.network[-1]["method"], capture.network[-1]["truncated_fields"]) == ("SEND", ["post_data"])


async def test_a_websocket_and_its_messages_are_listed(opened):
    session, _, contacts = opened
    session.opens()
    await asyncio.sleep(0.01)
    session.says("Network.webSocketCreated", requestId="w", url="wss://b.test/ws")
    session.says("Network.webSocketFrameSent", requestId="w", response={"opcode": 1, "payloadData": "mdp"})
    session.says("Network.webSocketFrameSent", requestId="w", response={"opcode": 2, "payloadData": base64.b64encode(b"bin").decode()})
    session.says("Network.webSocketFrameSent", requestId="?", response={"opcode": 1, "payloadData": "x"})
    listed, _ = await _listed(contacts)
    assert [(e[0], e[1], e[2], e[4]) for e in listed[1:]] == [
        ("wss://b.test/ws", "GET", "websocket", None), ("wss://b.test/ws", "SEND", "websocket", "mdp"),
        ("wss://b.test/ws", "SEND", "websocket", "bin")]


async def test_what_a_shared_worker_receives_is_kept(opened):
    session, _, contacts = opened
    session.opens()
    await asyncio.sleep(0.01)
    session.says("Network.webSocketCreated", requestId="w", url="wss://b.test/ws")
    for opcode, data in ((1, "ordre"), (2, base64.b64encode(b"\x00bin").decode()), (9, "")):
        session.says("Network.webSocketFrameReceived", requestId="w", response={"opcode": opcode, "payloadData": data})
    capture = NetworkCapture()
    await list_unreported(capture, contacts)
    assert [(m["url"], m["text"], m["binary"]) for m in capture.received.kept()] == [
        ("wss://b.test/ws", "ordre", False), ("wss://b.test/ws", "\x00bin", True)]


async def test_what_is_not_a_request_is_left_out(opened):
    session, _, contacts = opened
    session.opens(url="blob:https://a.test/1")
    await asyncio.sleep(0.01)
    session.asks("data:text/plain,x")
    session.fire("Target.receivedMessageFromTarget", sessionId="lu", message="{")
    session.asks("https://b.test/x", session="autre")
    listed, read = await _listed(contacts)
    assert listed == [] and not read


async def test_too_many_workers_are_let_go_and_said_missing(opened, monkeypatch):
    session, _, contacts = opened
    monkeypatch.setattr(shared_workers, "_MAX_FOLLOWED", 1)
    session.opens()
    await asyncio.sleep(0.01)
    session.calls.clear()
    session.opens()
    _, read = await _listed(contacts)
    assert not read and session.calls.count("Target.detachFromTarget") == 1 and "Target.attachToTarget" not in session.calls


async def test_nothing_is_waited_for(opened):
    """Playwright n'annoncera jamais ces requêtes."""
    session, _, contacts = opened
    session.opens()
    loop = asyncio.get_running_loop()
    before = loop.time()
    await _listed(contacts)
    assert loop.time() - before < 0.5
