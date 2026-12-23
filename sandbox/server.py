# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Service qui tient le socket Docker : une connexion, une demande, une réponse.

Socket Unix `SEQPACKET` : chaque message arrive entier, et les flux d'un job (entrée,
sortie, erreurs) sont transmis en DESCRIPTEURS. Ce service ne lit donc jamais ce qu'une
page hostile a produit."""
from __future__ import annotations

import contextlib
import json
import os
import signal
import socket
import sys
import threading
from typing import Any

from ocular_logging import get_logger
from ocular_settings import egress_volume, runner_runtime, sandbox_socket, yara_volume
from sandbox.containers import Full, sweep_jobs
from sandbox.requests import Refused, handle
from sandbox.sessions import warn_if_host_reachable

log = get_logger("sandbox")

MAX_MESSAGE = 64 * 1024
# Au-delà des 64 jobs que le broker sait mener de front, plus les commandes de session.
_MAX_CONNECTIONS = 128
_REQUEST_TIMEOUT = 5.0


def _answer(conn: socket.socket) -> dict[str, Any]:
    conn.settimeout(_REQUEST_TIMEOUT)
    message, fds, flags, _ = socket.recv_fds(conn, MAX_MESSAGE, 3)
    try:
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise Refused("demande tronquée")
        return {"value": handle(json.loads(message), fds, conn)}
    except (Refused, Full, json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        log.warning("request refused reason=%s", str(exc)[:200])
        return {"error": f"demande refusée: {str(exc)[:200]}"}
    except Exception as exc:  # noqa: BLE001 - une demande ratée n'arrête pas le service
        log.error("request failed err=%s", str(exc)[:200])
        return {"error": f"échec: {type(exc).__name__}"}
    finally:
        for fd in fds:
            os.close(fd)


def _serve_one(conn: socket.socket, slots: threading.BoundedSemaphore) -> None:
    try:
        with conn, contextlib.suppress(OSError):   # demandeur parti : rien à lui dire
            conn.send(json.dumps(_answer(conn)).encode())
    finally:
        slots.release()


def listen(path: str) -> socket.socket:
    """Socket d'écoute. Le dossier n'est monté que chez le broker : c'est ce montage qui
    donne le droit d'appeler, pas le mode du fichier (les deux services ont des
    utilisateurs différents)."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(path)
    os.chmod(path, 0o666)
    listener.listen(_MAX_CONNECTIONS)
    return listener


def serve(listener: socket.socket) -> None:
    slots = threading.BoundedSemaphore(_MAX_CONNECTIONS)
    while True:
        conn, _ = listener.accept()
        slots.acquire()
        threading.Thread(target=_serve_one, args=(conn, slots), daemon=True).start()


def _sweep(moment: str) -> None:
    try:
        sweep_jobs()
    except Exception as exc:  # noqa: BLE001 - le ménage ne conditionne pas le service
        log.error("%s job sweep error err=%s", moment, str(exc)[:200])


def _terminate(*_: object) -> None:
    """Les captures en cours n'ont plus personne pour les attendre ni les arrêter."""
    _sweep("shutdown")
    sys.exit(0)


def main() -> None:
    signal.signal(signal.SIGTERM, _terminate)
    path = sandbox_socket()
    if not path:
        sys.exit("OCULAR_SANDBOX_SOCKET requis")
    egress_volume(), runner_runtime(), yara_volume()   # réglage invalide : refuser de démarrer, pas à la première capture
    listener = listen(path)
    _sweep("startup")
    warn_if_host_reachable()
    log.info("sandbox ready path=%s", path)
    serve(listener)


if __name__ == "__main__":
    main()
