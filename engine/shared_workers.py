# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Les requêtes d'un SharedWorker, sous Chromium.

Playwright annonce celles des autres workers, mais se détache de celui-ci. On s'y attache donc
soi-même. Chromium le tient à l'arrêt jusqu'à ce qu'on le mette en route, et Playwright le laisse
faire (`runner_analysis/patch_playwright.py`) : même une requête de la première ligne est vue.

Même usage que `engine.request_journal` : `engine.request_journal.list_unreported` relève les deux."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import itertools
import json
from typing import Any, Optional

from engine.received import Received
from engine.request_journal import Sent, Waiting
from engine.wrapper import _max_url_bytes, request_key
from ocular_logging import get_logger

log = get_logger("shared-workers")

LEFT_TO_US = "OCULAR_SHARED_WORKERS"        # variable lue par Playwright modifié
_ANSWER_S = 5.0
# Fermé dans la foulée d'une requête, le worker partirait avant que Chromium l'annonce. Il ne se
# ferme donc plus lui-même, mais avec sa page ; garder la vraie fonction, c'est risquer de la lui rendre.
_NO_CLOSE_JS = """Object.defineProperty(self, "close",
  {...Object.getOwnPropertyDescriptor(self, "close"), value: {close() {}}.close}); 0"""
_MAX_FOLLOWED = 200
_MAX_SOCKETS = 200
_TEXT, _DATA = 1, 2      # `opcode` d'un message WebSocket ; hors texte, il est en base64


class _Worker:
    def __init__(self, page: Waiting, url: str) -> None:
        self.page = page
        self.url = url
        self.sockets: dict[str, str] = {}


class SharedWorkers:
    """Les SharedWorkers d'UN navigateur, rendus à la page dont ils ont le contexte."""

    def __init__(self, session: Any) -> None:
        self._session = session
        self._pages: dict[str, Waiting] = {}
        self._workers: dict[str, _Worker] = {}             # session -> worker
        self._asked: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._ids = itertools.count(1)
        self._running: set[asyncio.Future[Any]] = set()
        self._followed = 0
        self.missed = 0                                    # workers ou messages dont on ne sait rien

    @classmethod
    async def start(cls, browser: Any) -> SharedWorkers:
        session = await browser.new_browser_cdp_session()
        workers = cls(session)
        session.on("Target.attachedToTarget", workers._on_attached)
        session.on("Target.detachedFromTarget", lambda e: workers._workers.pop(e.get("sessionId"), None))
        session.on("Target.receivedMessageFromTarget", workers._on_message)
        await session.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True,
                                                    "filter": [{"type": "shared_worker"}]})
        return workers

    def page(self, _port: Optional[int]) -> PageSharedWorkers:
        return PageSharedWorkers(self)

    # -- écoute ----------------------------------------------------------------

    def _on_attached(self, event: dict[str, Any]) -> None:
        if event.get("waitingForDebugger"):                # sinon, c'est notre propre attache
            self._run(self._follow(event["sessionId"], event["targetInfo"]))

    def _run(self, work: Any) -> None:
        task = asyncio.ensure_future(work)
        self._running.add(task)
        task.add_done_callback(self._running.discard)

    async def _follow(self, held: str, target: dict[str, Any]) -> None:
        try:
            page = self._pages[target["browserContextId"]]
            self._followed += 1
            if self._followed > _MAX_FOLLOWED:
                raise RuntimeError("too many shared workers")
            worker = _Worker(page, str(target["url"]))
            self._add(worker, worker.url, "GET", "worker")
            # Une attache à l'ancienne : l'autre forme parle à une session que Playwright ne transmet pas.
            reader = (await self._session.send("Target.attachToTarget", {"targetId": target["targetId"], "flatten": False}))["sessionId"]
            self._workers[reader] = worker
            await self._ask(reader, "Network.enable")
            if "exceptionDetails" in await self._ask(reader, "Runtime.evaluate", expression=_NO_CLOSE_JS):
                raise RuntimeError("close not replaced")
            await self._ask(reader, "Runtime.runIfWaitingForDebugger")
        except Exception as exc:  # noqa: BLE001 - dit manquant ; il reste à le lâcher
            self.missed += 1
            log.warning("shared worker not followed err=%s", type(exc).__name__)
        with contextlib.suppress(Exception):               # il a pu finir entre-temps
            await self._session.send("Target.detachFromTarget", {"sessionId": held})

    async def _ask(self, reader: str, method: str, **params: Any) -> dict[str, Any]:
        number = next(self._ids)
        self._asked[number] = asyncio.get_running_loop().create_future()
        try:
            await self._session.send("Target.sendMessageToTarget", {
                "sessionId": reader, "message": json.dumps({"id": number, "method": method, "params": params})})
            answer = await asyncio.wait_for(self._asked[number], _ANSWER_S)
        finally:
            del self._asked[number]
        return dict(answer["result"])

    def _on_message(self, event: dict[str, Any]) -> None:
        try:
            said = json.loads(event["message"])
            if "id" in said:
                asked = self._asked.get(said["id"])
                if asked is not None and not asked.done():
                    asked.set_result(said)
                return
            worker, params = self._workers[event["sessionId"]], said.get("params", {})
            if said["method"] == "Network.requestWillBeSent":
                self._on_request(event["sessionId"], worker, params)
            elif said["method"] == "Network.webSocketCreated":
                if len(worker.sockets) >= _MAX_SOCKETS:
                    self.missed += 1
                    return
                worker.sockets[params["requestId"]] = params["url"]
                self._add(worker, params["url"], "GET", "websocket")
            elif said["method"] == "Network.webSocketFrameSent" and params["requestId"] in worker.sockets:
                sent = params["response"]
                text = sent["payloadData"] if sent["opcode"] == _TEXT else _text(sent["payloadData"])
                # Vide : c'est ainsi que Chromium dit un `Blob`.
                self._add(worker, worker.sockets[params["requestId"]], "SEND", "websocket", text,
                          unread=not text and sent["opcode"] != _TEXT)
            elif said["method"] == "Network.webSocketFrameReceived" and params["requestId"] in worker.sockets:
                got = params["response"]
                if got["opcode"] in (_TEXT, _DATA):
                    text = got["payloadData"]
                    worker.page.received.add(worker.sockets[params["requestId"]], base64.b64decode(text) if got["opcode"] == _DATA else text,
                                             worker.url)
        except Exception as exc:  # noqa: BLE001 - un écouteur ne doit jamais lever
            self.missed += 1
            log.warning("shared worker message lost err=%s", type(exc).__name__)

    def _on_request(self, reader: str, worker: _Worker, params: dict[str, Any]) -> None:
        request = params["request"]
        body = request.get("postData")
        if entries := request.get("postDataEntries"):
            # Un fichier au milieu d'un formulaire est une partie sans contenu.
            body = None if any("bytes" not in entry for entry in entries) else _text(*(entry["bytes"] for entry in entries)) or None
        if body is None and request.get("hasPostData"):
            self._run(self._add_with_body(reader, worker, request, params["requestId"]))
        else:
            # D'un flux (`ReadableStream`), Chromium ne dit même pas qu'il y a un contenu.
            self._add(worker, request["url"], request["method"], "worker", body,
                      unread=body is None and request["method"] not in ("GET", "HEAD") and params.get("type") != "Preflight")

    async def _add_with_body(self, reader: str, worker: _Worker, request: dict[str, Any], number: str) -> None:
        body = None
        with contextlib.suppress(Exception):               # worker fini, ou contenu que Chromium ne rend pas
            sent = await self._ask(reader, "Network.getRequestPostData", requestId=number)
            body = _text(sent["postData"]) if sent.get("base64Encoded") else str(sent["postData"])
        self._add(worker, request["url"], request["method"], "worker", body, unread=body is None)

    def _add(self, worker: _Worker, url: str, method: str, kind: str, body: Optional[str] = None, unread: bool = False) -> None:
        if url.startswith(("http://", "https://", "ws://", "wss://")):
            worker.page.add(Sent(0, url[:_max_url_bytes() + 1], method, kind, worker.url[:_max_url_bytes() + 1],
                                 request_key(method, url, body, unread), body, unread))

    async def catch_up(self) -> None:
        """Attend ce que le navigateur a déjà dit, et les lectures en cours."""
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self._session.send("Target.getTargetInfo"), _ANSWER_S)
        if self._running:
            _, late = await asyncio.wait(set(self._running), timeout=_ANSWER_S)
            self.missed += len(late)


class PageSharedWorkers:
    def __init__(self, workers: SharedWorkers) -> None:
        self._workers = workers
        self._waiting = Waiting()
        self._overflowed = False

    async def opened(self, page: Any) -> None:
        """À appeler avant toute navigation de `page`, seule dans son contexte."""
        session = await page.context.new_cdp_session(page)
        context = (await session.send("Target.getTargetInfo"))["targetInfo"]["browserContextId"]
        self._workers._pages[context] = self._waiting
        await session.detach()

    async def take(self, min_age: float) -> tuple[list[Sent], int]:
        if not min_age:
            await self._workers.catch_up()
        sent, lost = self._waiting.take(0)
        self._overflowed |= lost > 0
        return sent, lost

    def pour_received(self, into: Received) -> None:
        self._waiting.received.pour_into(into)

    def readable(self, _went_out: bool) -> bool:
        return not self._workers.missed and not self._overflowed


def _text(*encoded: str) -> str:
    return b"".join(map(base64.b64decode, encoded)).decode("utf-8", "replace")
