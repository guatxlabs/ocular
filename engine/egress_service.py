# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Service de sortie : le filtre de `engine.egress_guard`, hors des conteneurs qui
ouvrent les pages. Seul chemin vers Internet d'une capture ou d'une session, il refuse
toute adresse interne, même à un navigateur compromis."""
from __future__ import annotations

import asyncio
import os
import signal
import sys
from collections.abc import Awaitable, Callable

from engine.dns_health import EVERY_S, EXIT_DNS_UNREACHABLE, RETRY_S
from engine.egress_guard import EgressGuard
from ocular_logging import get_logger
from ocular_settings import dns_watch_enabled, egress_deny, egress_socket

log = get_logger("egress-service")


def _leave() -> None:
    # Sans attendre les threads bloqués sur le DNS mort : c'est lui qu'on quitte.
    os._exit(EXIT_DNS_UNREACHABLE)


async def watch_dns(guard: EgressGuard, leave: Callable[[], None] = _leave,
                    pause: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
    """S'arrête quand le DNS est perdu : Docker relance ce service avec celui de l'hôte."""
    while not guard.health.lost:
        alive = await guard.health.check(0)
        await pause(EVERY_S if alive else RETRY_S)
    log.warning("egress dns unreachable: restarting to pick up the DNS servers of the host")
    await guard.give_up()
    leave()


async def serve(path: str) -> None:
    stopping = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stopping.set)
    guard = EgressGuard()
    await guard.start_shared(path)
    log.info("egress ready path=%s", path)
    watching = asyncio.create_task(watch_dns(guard)) if dns_watch_enabled() else None
    await stopping.wait()
    if watching is not None:
        watching.cancel()


def main() -> None:
    path = egress_socket()
    if not path:
        sys.exit("OCULAR_EGRESS_SOCKET requis")
    egress_deny()       # réglage illisible : refuser de démarrer
    asyncio.run(serve(path))


if __name__ == "__main__":
    main()
