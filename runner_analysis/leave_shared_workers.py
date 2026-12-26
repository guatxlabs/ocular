# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fait laisser les SharedWorkers à Ocular par Playwright (`engine.shared_workers`).

Playwright s'attache à chacun, le met en route, puis s'en détache : sa première requête partait
parfois avant qu'on écoute. Avec `OCULAR_SHARED_WORKERS`, il n'y touche plus. Exécuté au build de
l'image, qui échoue si la version de Playwright n'a plus cette ligne.

usage : leave_shared_workers.py <coreBundle.js>"""
from __future__ import annotations

import sys
from pathlib import Path

_BEFORE = '''        if (targetInfo.type === "browser")
          return;
        const session = this._session.createChildSession(sessionId);'''
_AFTER = _BEFORE.replace('"browser")', '"browser" || targetInfo.type === "shared_worker" && process.env.OCULAR_SHARED_WORKERS)')


def main(path: str) -> None:
    bundle = Path(path)
    text = bundle.read_text(encoding="utf-8")
    if text.count(_BEFORE) != 1:
        sys.exit("FATAL playwright : la ligne à modifier est absente ou répétée")
    bundle.write_text(text.replace(_BEFORE, _AFTER), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1])
