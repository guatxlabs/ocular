# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Service de sortie : le filtre de `engine.egress_guard`, hors des conteneurs qui
ouvrent les pages. Seul chemin vers Internet d'une capture ou d'une session, il refuse
toute adresse interne, même à un navigateur compromis."""
from __future__ import annotations

import asyncio
import signal
import sys

from engine.egress_guard import EgressGuard
from ocular_logging import get_logger
from ocular_settings import egress_socket

log = get_logger("egress-service")


async def serve(path: str) -> None:
    stopping = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stopping.set)
    guard = EgressGuard()
    await guard.start_shared(path)
    log.info("egress ready path=%s", path)
    await stopping.wait()


def main() -> None:
    path = egress_socket()
    if not path:
        sys.exit("OCULAR_EGRESS_SOCKET requis")
    asyncio.run(serve(path))


if __name__ == "__main__":
    main()
