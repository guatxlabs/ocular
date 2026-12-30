# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Relire le JSON d'un conteneur qui a ouvert une page hostile, sans qu'il dicte la mémoire.

Borner les octets ne suffit pas : `[[],[],…]` occupe trente fois sa taille une fois lu, et
128 Mio, permis pour une capture, en prenaient plus de trois Gio. Les éléments sont donc
comptés AVANT la lecture, dans le texte."""
from __future__ import annotations

import json
import re
from typing import Any

# Un résultat au plafond de ses 5 000 requêtes en compte environ 200 000.
MAX_ELEMENTS = 600_000

# Une chaîne entière, sautée d'un bloc, ou ce qui annonce un élément. Quantificateurs
# possessifs : une chaîne jamais fermée se lit une fois, pas une fois par guillemet.
_TOKEN = re.compile(rb'"[^"\\]*+(?:\\.[^"\\]*+)*+"|[\[{,"]', re.DOTALL)


def loads(raw: bytes, max_elements: int = MAX_ELEMENTS) -> Any:
    """Comme `json.loads`. Lève `ValueError` sur tout ce qui ne se lit pas, trop d'éléments
    et imbrication sans fin compris."""
    count = 0
    for token in _TOKEN.finditer(raw):
        if token.end() - token.start() > 1:
            continue
        if token.group() == b'"':
            raise ValueError("chaîne JSON jamais fermée")
        count += 1
        if count > max_elements:
            raise ValueError("trop d'éléments")
    try:
        return json.loads(raw)
    except RecursionError:
        raise ValueError("imbrication trop profonde") from None
