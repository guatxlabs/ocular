# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Les fichiers et les `Blob` qu'une page envoie, sous Chromium.

Chromium annonce la requête sans eux, et Playwright n'en dit rien : ni le fichier, ni le reste du
formulaire qui le porte. Modifié (`runner_analysis/patch_playwright.py`), il les demande aussitôt, met
une marque à la place du contenu, et rend celui-ci quand on lui demande les en-têtes de la requête.

Deux envois restent illisibles, et sont dits tels : un flux (`ReadableStream`), et un `Blob` envoyé par
WebSocket. Camoufox lit le second, et ne sait pas envoyer le premier. Sans réseau, rien ne distingue
un flux d'un envoi vide : les deux sont dits illisibles."""
from __future__ import annotations

import asyncio
import base64
import os
import secrets
from typing import Any, Optional

LEFT_OUT = "OCULAR_SENT_BODIES"         # variable lue par Playwright modifié
OFFLINE = "OCULAR_SENT_OFFLINE"          # de même
_ANSWER_S = 5.0


def ask_for_them(most: int, offline: bool = False) -> str:
    """À appeler avant de lancer Playwright. `most` : octets rendus par contenu. La marque est tirée au
    hasard : une page qui l'enverrait elle-même ne la connaît pas."""
    os.environ[OFFLINE] = "1" if offline else ""
    os.environ[LEFT_OUT] = mark = f"{most}:{secrets.token_hex(16)}"
    return mark


def is_left_out(body: Optional[str]) -> bool:
    return bool(body) and body == os.environ.get(LEFT_OUT)


async def read(request: Any) -> Optional[str]:
    """`None` : le navigateur ne l'a pas rendu."""
    try:
        (given,) = await asyncio.wait_for(request.headers_array(), _ANSWER_S)
        return base64.b64decode(given["value"]).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - page fermée, contenu perdu : dit manquant par l'appelant
        return None
