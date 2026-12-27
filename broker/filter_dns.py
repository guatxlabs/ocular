# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Attendre que le filtre de sortie résolve les noms, avant d'ouvrir une page.

Quand l'hôte change de DNS, `egress` redémarre (cf. `engine.dns_health`) : quelques dizaines
de secondes pendant lesquelles aucun site ne s'ouvre. Une capture lancée là ne verrait rien."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable
from typing import Optional

from engine.dns_health import filter_resolves, needs_dns
from ocular_settings import egress_socket

# Le filtre s'en aperçoit et revient en une trentaine de secondes.
PATIENCE_S = 60.0


class FilterDns:
    def __init__(self, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self._clock, self._sleep = clock, sleep
        self._lock = threading.Lock()
        self._down_since: Optional[float] = None

    def ready(self, urls: Iterable[str]) -> bool:
        """Attend au besoin. `False` : le DNS manque toujours. La patience se compte depuis
        le début de la PANNE : hôte hors ligne, chaque capture n'attend pas à son tour."""
        path = egress_socket()
        if not path or not any(map(needs_dns, urls)):
            return True
        while filter_resolves(path) is False:
            with self._lock:
                now = self._clock()
                if self._down_since is None:
                    self._down_since = now
                if now - self._down_since >= PATIENCE_S:
                    return False
            self._sleep(1.0)
        with self._lock:
            self._down_since = None
        return True


FILTER_DNS = FilterDns()
