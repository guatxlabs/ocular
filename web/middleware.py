# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Middleware ASGI de plafonnement du corps de requête. Extrait de `web/app.py`
(allègement du module). Les gardes courtes `_auth`/`_csp`/`_body_size_guard`
(en-têtes seulement) restent dans `web/app.py` — leur ordre d'enregistrement est
sensible ; seule cette classe ASGI autonome (~80 lignes) est déplacée."""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import time

from fastapi.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from ocular_logging import get_logger
from ocular_settings import frontends

log = get_logger("web.middleware")


class MaxBodySizeMiddleware:
    """Middleware ASGI pur (pas de `BaseHTTPMiddleware`) : filet de sécurité pour
    les corps `Transfer-Encoding: chunked` (donc sans `Content-Length`), que la
    garde par en-têtes ne voit pas. Enveloppe `receive` et accumule `len(body)`
    sur chaque message `http.request`.

    Dès que le total dépasse `max_bytes`, il émet LUI-MÊME la réponse 413 via
    `send` puis renvoie un `http.disconnect` à l'app enveloppée pour qu'elle
    cesse de lire. On NE lève PAS d'exception : une exception depuis le `receive`
    enveloppé ne remonte pas jusqu'ici — elle est avalée par le parsing de corps
    de FastAPI/Starlette et ressortirait en 400/422, jamais en 413. Émettre la
    réponse directement depuis `receive` est le seul chemin fiable.

    Anti double-réponse : `_guarded_send` laisse passer les messages tant que
    NOUS n'avons pas déjà répondu 413 ; une fois notre 413 émis, les `send`
    ultérieurs de l'app sont ignorés. Ne touche pas aux scopes non-http ni aux
    requêtes sans corps (GET)."""

    def __init__(self, app, max_bytes: int, payload: bytes):
        self.app = app
        self.max_bytes = max_bytes
        self.payload = payload

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        total = 0
        state = {"our_413_sent": False, "app_response_started": False}

        async def _guarded_send(message):
            if state["our_413_sent"]:
                return
            if message["type"] == "http.response.start":
                state["app_response_started"] = True
            await send(message)

        async def _guarded_receive():
            nonlocal total
            message = await receive()
            if message["type"] == "http.request":
                total += len(message.get("body", b""))
                if total > self.max_bytes and not state["our_413_sent"]:
                    if not state["app_response_started"]:
                        log.warning(
                            "body rejected (streamed) path=%s total=%d limit=%d",
                            scope.get("path"), total, self.max_bytes,
                        )
                        await send({
                            "type": "http.response.start",
                            "status": 413,
                            "headers": [
                                (b"content-type", b"application/json"),
                                (b"content-length", str(len(self.payload)).encode()),
                            ],
                        })
                        await send({"type": "http.response.body", "body": self.payload})
                        state["our_413_sent"] = True
                    return {"type": "http.disconnect"}
            return message

        await self.app(scope, _guarded_receive, _guarded_send)


def _addresses(name: str) -> set[str]:
    return {str(info[4][0]) for info in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)}


class FrontendOnlyMiddleware:
    """N'écoute que les frontaux désignés (`OCULAR_FRONTENDS`).

    Le web est attaché au réseau de chaque session interactive, pour en relayer l'écran. Un
    conteneur de session compromis l'atteint donc sans passer par le proxy qui authentifie :
    en forward-auth, il lui suffirait d'écrire lui-même les en-têtes d'identité pour devenir
    administrateur. L'adresse de l'appelant, elle, ne s'écrit pas.

    Vide : tout le monde, pour un web lancé hors de la pile du dépôt."""

    _REFRESH_S = 60.0
    _RETRY_S = 1.0           # un frontal redémarré a pu changer d'adresse
    _WARN_S = 60.0

    def __init__(self, app, resolve=_addresses, clock=time.monotonic) -> None:
        self.app = app
        self._resolve, self._clock = resolve, clock
        self._known: dict[str, set[str]] = {}
        self._read_at = float("-inf")
        self._warned_at = float("-inf")
        self._reading = asyncio.Lock()

    async def _read_names(self, names: list[str], max_age: float) -> None:
        async with self._reading:
            if self._clock() - self._read_at < max_age:
                return
            for name in names:
                try:
                    self._known[name] = await run_in_threadpool(self._resolve, name)
                except OSError:      # DNS muet : l'adresse connue reste la meilleure
                    log.warning("frontend unresolved name=%s", name)
            self._read_at = self._clock()

    async def _allowed(self, peer: str) -> bool:
        networks, names = frontends()
        if not networks and not names:
            return True
        try:
            address = ipaddress.ip_address(peer)
        except ValueError:
            return False
        address = getattr(address, "ipv4_mapped", None) or address
        if any(address in network for network in networks):
            return True
        for max_age in (self._REFRESH_S, self._RETRY_S) if names else ():
            await self._read_names(names, max_age)
            if any(str(address) in self._known.get(name, ()) for name in names):
                return True
        return False

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        peer = (scope.get("client") or ("",))[0]
        if await self._allowed(peer):
            await self.app(scope, receive, send)
            return
        if self._clock() - self._warned_at > self._WARN_S:
            self._warned_at = self._clock()
            log.warning("caller refused peer=%s : ni un frontal, ni dans OCULAR_FRONTENDS", peer)
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        await JSONResponse({"detail": "appelant refusé"}, status_code=403)(scope, receive, send)
