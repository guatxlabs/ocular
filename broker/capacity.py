# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Combien de conteneurs lancer À LA FOIS sans mettre l'hôte à genoux.

Mesuré : lancer un navigateur coûte ~7,5 s de CPU, une vraie page 5 à 20 s de plus,
et l'attente d'une page calme presque rien. Une capture prend 0,7 à 1,2 Gio : sur une
petite machine, c'est la MÉMOIRE qui borne le parallélisme. Un nombre fixe de
travailleurs ne suffit pas : il ignore ce que l'hôte porte par ailleurs (sessions
interactives, SIEM voisin). On regarde donc la mémoire disponible AVANT chaque
lancement."""
from __future__ import annotations

import contextlib
import os
import threading
import time
from collections.abc import Callable, Iterator
from typing import Optional

from ocular_logging import get_logger
from ocular_settings import max_parallel_jobs, min_free_memory_mib, pages_per_browser

log = get_logger("broker.capacity")

# Mémoire à prévoir pour un navigateur, et par page de plus dans le même (mesuré :
# 2,1 Gio pour huit pages de sites publics courants).
_BROWSER_MIB = 1024
_EXTRA_PAGE_MIB = 220
# Un conteneur tout juste lancé n'a pas encore pris sa mémoire : `MemAvailable`
# l'ignore. Sans réserve, dix lancements simultanés verraient tous la même place
# libre et la prendraient tous.
_RAMP_UP_S = 10.0
_POLL_S = 0.5


def batch_size() -> int:
    """Pages par navigateur, bornées par les cœurs : huit vraies pages demandent
    ~90 s de CPU, et un lot trop lent dépasserait l'échéance du conteneur."""
    return min(pages_per_browser(), 4 * (os.cpu_count() or 1))


def _meminfo(field: str) -> Optional[int]:
    """Champ de `/proc/meminfo` en Mio. C'est celui de l'HÔTE, même lu dans un
    conteneur — précisément ce qu'on veut. `None` s'il est illisible."""
    try:
        with open("/proc/meminfo", encoding="ascii") as fh:
            for line in fh:
                if line.startswith(field + ":"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def parallel_jobs() -> int:
    """Nombre de travailleurs : `OCULAR_MAX_PARALLEL_JOBS`, ou déduit de l'hôte.

    Deux par cœur (l'attente est gratuite, pas le démarrage), et un par Gio en en
    laissant deux au système. 4 vCPU / 8 Gio -> 6."""
    configured = max_parallel_jobs()
    if configured:
        return configured
    total = _meminfo("MemTotal")
    by_memory = (total // 1024 - 2) if total else 1
    return max(1, min(2 * (os.cpu_count() or 1), by_memory, 32))


class Admission:
    """Laisse passer un lancement quand l'hôte a la place."""

    def __init__(self, available: Callable[[], Optional[int]] = lambda: _meminfo("MemAvailable"),
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self._available, self._clock, self._sleep = available, clock, sleep
        self._lock = threading.Lock()
        self._running: dict[object, tuple[float, int]] = {}   # jeton -> (départ, Mio prévus)

    def _admit(self, token: object, need: int) -> bool:
        with self._lock:
            free = self._available()
            now = self._clock()
            ramping = sum(mib for start, mib in self._running.values() if now - start < _RAMP_UP_S)
            # Rien en cours -> on passe TOUJOURS : un hôte durablement chargé
            # ralentit Ocular, il ne l'arrête pas.
            if self._running and free is not None and free - ramping - need < min_free_memory_mib():
                return False
            self._running[token] = (now, need)
            return True

    @contextlib.contextmanager
    def slot(self, pages: int = 1) -> Iterator[None]:
        token = object()
        need = _BROWSER_MIB + _EXTRA_PAGE_MIB * (pages - 1)
        if not self._admit(token, need):
            log.warning("mémoire hôte insuffisante : lancement retardé (%d Mio prévus)", need)
            while not self._admit(token, need):
                self._sleep(_POLL_S)
        try:
            yield
        finally:
            with self._lock:
                del self._running[token]
