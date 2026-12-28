# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Les messages qu'une page reçoit par WebSocket : ce que son serveur lui dit de faire.

Une preuve à lire, jamais une accusation : un message ne compte ni dans le verdict ni dans le triage. Ce
qu'il fait afficher à la page est lu dans la page, comme le reste.

Le serveur choisit combien il en envoie. On garde les premiers et les derniers, à part de la liste
réseau : l'inonder ne chasse ni la suite, ni ce que la page envoie."""
from __future__ import annotations

from collections import deque
from typing import Any, Optional, Union

MOST_BYTES = 8 * 1024           # du texte gardé, par message
_MOST_URL = 2_000
_AT_EACH_END = 100


class Received:
    def __init__(self) -> None:
        self._first: list[dict[str, Any]] = []
        self._last: deque[dict[str, Any]] = deque()
        self.dropped = 0

    def add(self, url: str, payload: Union[str, bytes], initiator: Optional[str] = None,
            size: Optional[int] = None, binary: Optional[bool] = None) -> None:
        """`size`, `binary` : ceux du message entier, si `payload` n'en est que le début."""
        if isinstance(payload, str):
            size = _utf8_size(payload) if size is None else size
            raw, lost = payload[:MOST_BYTES].encode("utf-8", "replace")[:MOST_BYTES], "ignore"
        else:
            size = len(payload) if size is None else size
            raw, lost = payload[:MOST_BYTES], "replace"
        cut = [name for name, over in (("url", len(url) > _MOST_URL), ("text", size > len(raw))) if over]
        self._keep({"url": url[:_MOST_URL], "text": raw.decode("utf-8", lost), "size": size,
                    "binary": isinstance(payload, bytes) if binary is None else binary,
                    "initiator": initiator[:_MOST_URL] if initiator else None, "truncated_fields": cut})

    def _keep(self, message: dict[str, Any]) -> None:
        if len(self._first) < _AT_EACH_END:
            self._first.append(message)
            return
        self._last.append(message)
        if len(self._last) > _AT_EACH_END:
            self._last.popleft()
            self.dropped += 1

    def kept(self) -> list[dict[str, Any]]:
        return [*self._first, *self._last]

    def pour_into(self, other: Received) -> None:
        for message in self.kept():
            other._keep(message)
        other.dropped += self.dropped
        self.__init__()                                 # type: ignore[misc]


def _utf8_size(text: str) -> int:
    return len(text) if text.isascii() else len(text.encode("utf-8", "replace"))
