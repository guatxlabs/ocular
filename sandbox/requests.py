# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce que le broker peut demander, et rien d'autre.

C'est la frontière de sécurité du projet : un broker compromis parle à cette fonction.
Aucun champ ne choisit une image, une option, un montage ni un conteneur tiers. Les
identifiants sont préfixés ici, et chaque valeur est contrôlée avant usage."""
from __future__ import annotations

import re
import socket
from typing import Any, Optional

from sandbox import containers, sessions

_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_SECRET = re.compile(r"[A-Za-z0-9_-]{0,256}")
_URL = re.compile(r"\s*https?://[^\x00]{1,8192}", re.IGNORECASE)


class Refused(ValueError):
    """Demande hors du contrat."""


def _field(request: dict[str, Any], name: str, pattern: re.Pattern[str]) -> str:
    value = request.get(name)
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Refused(f"champ {name} invalide")
    return value


def _run(request: dict[str, Any], fds: list[int], requester: Optional[socket.socket]) -> Any:
    kind = request.get("kind")
    if not isinstance(kind, str) or kind not in containers.TIMEOUTS:
        raise Refused("type de job inconnu")
    if len(fds) != 3:
        raise Refused("trois flux attendus")
    # Un script part lui aussi de cette URL ; un lot et une analyse n'en ont pas.
    url = _field(request, "url", _URL) if kind in ("capture", "scripted") else ""
    return containers.run_job(kind, _field(request, "job_id", _ID), url, *fds, requester=requester)


def handle(request: Any, fds: list[int], requester: Optional[socket.socket] = None) -> Any:
    """Exécute une demande et rend sa réponse (sérialisable en JSON)."""
    if not isinstance(request, dict):
        raise Refused("demande illisible")
    op = request.get("op")
    if op == "run":
        return _run(request, fds, requester)
    if op == "kill":
        return containers.kill_job(_field(request, "job_id", _ID))
    if op == "sweep":
        return containers.sweep_jobs()
    if op == "session_launch":
        return sessions.launch(_field(request, "session_id", _ID), _field(request, "secret", _SECRET))
    if op == "session_stop":
        return sessions.stop(_field(request, "session_id", _ID))
    if op == "session_list":
        return sessions.existing()
    raise Refused("opération inconnue")
