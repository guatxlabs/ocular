# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Webhook : chaque fin de job est envoyée à l'adresse fixée par l'opérateur.

Lit le même journal que `GET /jobs/events`, avec son propre curseur : un SIEM
arrêté une heure reçoit ce qu'il a manqué. Livraison AU MOINS une fois, dans
l'ordre ; `id` permet d'écarter un doublon."""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Optional

from bus.events import Event, EventLog
from ocular_logging import get_logger
from ocular_settings import webhook_allow_insecure, webhook_secret, webhook_url

log = get_logger("broker.notify")

_CURSOR_KEY = "ocular:webhook:cursor"
_IDLE_S = 1.0
_BACKOFF_MAX_S = 300.0
_TIMEOUT_S = 10.0
# Un événement porte une URL hostile, et un pare-feu applicatif peut le refuser
# TOUJOURS : sans abandon, une seule URL couperait toutes les notifications.
_MAX_REFUSALS = 4
# Refus qui parlent du destinataire et non de l'événement : on insiste.
_NOT_ABOUT_THE_EVENT = {401, 404, 407, 408, 425, 429}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Le corps signé ne part qu'à l'adresse configurée."""
    def redirect_request(self, *args, **kwargs):
        return None


# Ni redirection, ni proxy d'environnement : celui-ci sert aux captures.
_opener = urllib.request.build_opener(_NoRedirect(), urllib.request.ProxyHandler({}))


# Envoyé après un échec, sans rien d'hostile : si LUI passe, c'est l'événement que le
# destinataire refuse (coupure, 500, page de blocage), pas le destinataire qui est en panne.
_PING = Event("ping", {"ping": True})


def post_event(event: Event) -> int:
    """Envoie un événement et rend le statut HTTP. Lève `OSError` sans réponse."""
    body = json.dumps({"id": event.id, **event.data}).encode()
    at = str(int(time.time()))
    signature = hmac.new(webhook_secret().encode(), at.encode() + b"." + body, hashlib.sha256).hexdigest()
    request = urllib.request.Request(webhook_url(), data=body, method="POST", headers={
        "Content-Type": "application/json",
        "X-Ocular-Timestamp": at,
        "X-Ocular-Signature": "sha256=" + signature,
    })
    try:
        with _opener.open(request, timeout=_TIMEOUT_S) as response:   # noqa: S310 - adresse de l'opérateur
            return response.status
    except urllib.error.HTTPError as exc:
        exc.close()
        return exc.code


def _accepted(status: Optional[int]) -> bool:
    return status is not None and 200 <= status < 300


class Webhook:
    def __init__(self, client, post: Callable[[Event], int] = post_event) -> None:
        self._r, self._log, self._post = client, EventLog(client), post
        self._failures = 0
        self._refusals = 0

    def _cursor(self) -> str:
        raw = self._r.get(_CURSOR_KEY)
        if raw is None:
            # Première activation : on ne rejoue pas l'historique.
            raw = self._log.last()
            self._r.set(_CURSOR_KEY, raw)
        return raw.decode() if isinstance(raw, bytes) else raw

    def step(self) -> float:
        """Envoie au plus un événement ; rend l'attente avant le suivant."""
        events = self._log.after(self._cursor(), 1)
        if not events:
            return _IDLE_S
        event = events[0]
        status = self._send(event)
        if _accepted(status):
            return self._pass(event)
        about_event = status is not None and 400 <= status < 500 and status not in _NOT_ABOUT_THE_EVENT
        if about_event or _accepted(self._send(_PING)):
            self._refusals += 1
            if self._refusals >= _MAX_REFUSALS:
                log.error("webhook event refused job_id=%s status=%s, skipped", event.data.get("job_id"), status)
                return self._pass(event)
        if status is not None:
            log.warning("webhook failed status=%s", status)
        self._failures += 1
        return min(_BACKOFF_MAX_S, 2.0 ** min(self._failures, 10))

    def _send(self, event: Event) -> Optional[int]:
        try:
            return self._post(event)
        except Exception as exc:  # noqa: BLE001 - réseau, TLS, réponse illisible
            # Le type seul : le message porte l'adresse, qui peut contenir un jeton.
            log.warning("webhook unreachable err=%s", type(exc).__name__)
            return None

    def _pass(self, event: Event) -> float:
        self._r.set(_CURSOR_KEY, event.id)
        self._failures = self._refusals = 0
        return 0.0

    def run(self) -> None:
        while True:
            try:
                wait = self.step()
            except Exception as exc:  # noqa: BLE001 - Redis en vrac : on réessaie
                log.error("webhook loop error err=%s", type(exc).__name__)
                wait = _IDLE_S
            if wait:
                time.sleep(wait)


def _refusal() -> Optional[str]:
    if not webhook_secret():
        return "OCULAR_WEBHOOK_SECRET manquant"
    url = webhook_url().lower()
    if not url.startswith("https://") and not (url.startswith("http://") and webhook_allow_insecure()):
        return "https exigé (OCULAR_WEBHOOK_ALLOW_INSECURE=1 pour http)"
    return None


def start_webhook(client) -> Optional[threading.Thread]:
    if not webhook_url():
        return None
    refusal = _refusal()
    if refusal:
        log.error("webhook désactivé : %s", refusal)
        return None
    thread = threading.Thread(target=Webhook(client).run, daemon=True, name="ocular-webhook")
    thread.start()
    return thread
