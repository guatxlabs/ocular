# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Journal des jobs terminés (flux Redis borné), lu par deux consommateurs : l'API
`GET /jobs/events`, et l'envoi du webhook (`broker.notify`).

Un événement dit QU'UN job est fini et ce qu'il a conclu ; le détail reste dans le
résultat, qu'on va chercher par son identifiant."""
from __future__ import annotations

import json
import math
import re
from typing import Any, NamedTuple, Optional

_STREAM = "ocular:events"
# ~11 h à 15 captures par minute.
MAX_EVENTS = 10_000
_MAX_CHARS = 2048
CURSOR_RE = re.compile(r"[0-9]{1,16}(-[0-9]{1,10})?")


class Event(NamedTuple):
    id: str
    data: dict[str, Any]


def _readable(value: Any) -> Any:
    """Valeur que tout lecteur du journal saura recevoir : une moitié de caractère Unicode
    ou un nombre infini feraient échouer la réponse entière, et donc la lecture de tous
    les événements suivants."""
    if isinstance(value, str):
        return value[:_MAX_CHARS].encode("utf-8", "replace").decode()
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, list):
        return [_readable(item) for item in value]
    return value


class EventLog:
    def __init__(self, client) -> None:
        self._r = client

    def append(self, data: dict[str, Any]) -> None:
        # Le journal est borné en NOMBRE : une valeur dictée par la page (URL finale)
        # doit l'être en taille, ou elle remplirait la mémoire de Redis.
        short = {key: _readable(value) for key, value in data.items()}
        self._r.xadd(_STREAM, {"data": json.dumps(short)}, maxlen=MAX_EVENTS, approximate=True)

    def after(self, cursor: str, limit: int) -> list[Event]:
        """Au plus `limit` événements postérieurs à `cursor` (exclu)."""
        return [self._event(row) for row in self._r.xrange(_STREAM, min="(" + cursor, count=limit)]

    def oldest(self) -> Optional[str]:
        rows = self._r.xrange(_STREAM, count=1)
        return self._event(rows[0]).id if rows else None

    def last(self) -> str:
        rows = self._r.xrevrange(_STREAM, count=1)
        return self._event(rows[0]).id if rows else "0"

    @staticmethod
    def _event(row) -> Event:
        event_id, fields = row
        return Event(event_id.decode() if isinstance(event_id, bytes) else event_id,
                     json.loads(fields.get(b"data") or fields.get("data") or "{}"))


def is_before(cursor: str, other: str) -> bool:
    def parts(value: str) -> tuple[int, int]:
        ms, _, seq = value.partition("-")
        return int(ms), int(seq or 0)
    return parts(cursor) < parts(other)
