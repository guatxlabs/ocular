# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""L'hôte répond-il encore ? Une connexion TCP, avant de payer un navigateur.

Beaucoup d'URL d'alertes pointent vers un site déjà fermé. C'est le seul tri fait
SANS navigateur, et à dessein : demander la page en HTTP permettrait à un site de
reconnaître le client et de lui répondre « 404 » pour ne jamais être ouvert. Une
connexion TCP ne lui apprend rien qu'il puisse trier, et aucun octet du site n'est
lu ici, à côté du socket Docker.

Dans le doute, on ouvre le navigateur."""
from __future__ import annotations

import errno
import os
import socket
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from typing import Optional
from urllib.parse import urlsplit

from bus.queue import Job
from engine.ssrf import is_ip_allowed
from ocular_settings import preflight_enabled

_CONNECT_S = 4.0           # deux réémissions de SYN
_TOTAL_S = 14.0
_MAX_ADDRESSES = 4
# Cet hôte n'a pas ce type d'adresse (IPv6, le plus souvent). Les conteneurs de
# capture sortent par le même hôte : l'adresse ne leur servira pas non plus.
_NOT_FROM_HERE = {errno.ENETUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}
# Sans connexion réussie depuis ce délai, c'est peut-être le broker qui n'a pas de
# réseau (pare-feu, VPN) : ses échecs ne prouvent rien sur les sites.
_PROOF_S = 600.0


class Unreachable(Exception):
    """Aucune adresse publique du site n'accepte de connexion."""


def _behind_proxy() -> bool:
    return any(os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"))


def _targets(url: str) -> list[tuple[str, int]]:
    parts = urlsplit(url)
    host = parts.hostname or ""
    # Le navigateur essaie HTTPS puis HTTP quand aucun port n'est imposé.
    return [(host, port) for port in ([parts.port] if parts.port else [443, 80])]


class Preflight:
    def __init__(self, resolve=socket.getaddrinfo, connect=socket.create_connection,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._resolve, self._connect, self._clock = resolve, connect, clock
        self._last_success: Optional[float] = None

    def _refuses(self, address: tuple[str, int], timeout: float) -> Optional[bool]:
        """L'adresse refuse ou ignore la connexion. `None` : cet hôte ne peut pas
        l'essayer. Toute autre erreur ne dit rien du site et remonte."""
        try:
            self._connect(address, timeout).close()
        except (ConnectionRefusedError, TimeoutError):
            return True
        except OSError as exc:
            if ":" in address[0] and exc.errno in _NOT_FROM_HERE:
                return None
            raise
        self._last_success = self._clock()
        return False

    def _is_dead(self, url: str) -> bool:
        deadline = self._clock() + _TOTAL_S
        for host, port in _targets(url):
            addresses = {info[4][0] for info in self._resolve(host, port, type=socket.SOCK_STREAM)}
            # Adresse interne, ou trop d'adresses pour toutes les essayer : au
            # navigateur, et à son garde egress, de trancher.
            if not addresses or len(addresses) > _MAX_ADDRESSES or not all(map(is_ip_allowed, addresses)):
                return False
            answers = []
            for address in sorted(addresses):
                left = deadline - self._clock()
                if left <= 0:
                    return False
                answers.append(self._refuses((address, port), min(left, _CONNECT_S)))
                if answers[-1] is False:
                    return False
            if True not in answers:          # aucune adresse essayable d'ici
                return False
        return True

    def is_dead(self, job: Job) -> bool:
        if job.profile != "capture" or not preflight_enabled() or _behind_proxy():
            return False
        try:
            dead = self._is_dead(job.url or "")
        except (OSError, ValueError):
            return False
        proven = self._last_success is not None and self._clock() - self._last_success < _PROOF_S
        return dead and proven

    def dead_jobs(self, jobs: Iterable[Job]) -> set[str]:
        jobs = list(jobs)
        if len(jobs) == 1:
            return {jobs[0].job_id} if self.is_dead(jobs[0]) else set()
        with ThreadPoolExecutor(max_workers=max(1, len(jobs))) as pool:
            return {job.job_id for job, dead in zip(jobs, pool.map(self.is_dead, jobs)) if dead}
