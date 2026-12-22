# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Côté broker : demander un conteneur sans jamais toucher à Docker.

Avec `OCULAR_SANDBOX_SOCKET` (déploiement compose), la demande part vers
`sandbox.server`. Sans lui (développement, installation sans compose), elle est
exécutée dans ce processus, par le MÊME code et les mêmes contrôles : il lui faut alors
lui-même l'accès à Docker."""
from __future__ import annotations

import json
import socket
import time
from collections.abc import Sequence
from typing import Any, Optional

from ocular_settings import sandbox_socket
from sandbox.containers import TIMEOUTS
from sandbox.requests import handle

# Le service démarre en même temps que le broker, et peut redémarrer sous lui.
_CONNECT_WINDOW = 10.0
_CONNECT_RETRY = 0.2
# Une commande de session enchaîne jusqu'à quatre commandes Docker bornées.
_COMMAND_TIMEOUT = 90.0
_MAX_REPLY = 1024 * 1024


class SandboxError(RuntimeError):
    """Le service n'a pas exécuté la demande."""


class SandboxUnavailable(SandboxError):
    """Service injoignable : la demande n'est jamais partie, on peut la refaire."""


def _connect(path: str) -> socket.socket:
    deadline = time.monotonic() + _CONNECT_WINDOW
    while True:
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            conn.connect(path)
            return conn
        except (FileNotFoundError, ConnectionRefusedError) as exc:
            conn.close()
            if time.monotonic() >= deadline:
                raise SandboxUnavailable("service sandbox injoignable") from exc
            time.sleep(_CONNECT_RETRY)
        except BaseException:
            conn.close()
            raise


def _call(request: dict[str, Any], fds: Sequence[int] = (), timeout: float = _COMMAND_TIMEOUT) -> Any:
    path = sandbox_socket()
    if not path:
        return handle(request, list(fds))
    with _connect(path) as conn:
        conn.settimeout(timeout)
        try:
            socket.send_fds(conn, [json.dumps(request).encode()], fds)
            reply = conn.recv(_MAX_REPLY)
        except OSError as exc:
            raise SandboxError(f"service sandbox interrompu: {type(exc).__name__}") from exc
    if not reply:
        raise SandboxError("service sandbox interrompu")
    answer = json.loads(reply)
    if "error" in answer:
        raise SandboxError(answer["error"])
    return answer["value"]


def run_job(kind: str, job_id: str, url: str, stdin: int, stdout: int, stderr: int) -> Optional[int]:
    """Code retour du conteneur, `None` s'il a été arrêté à son échéance."""
    return _call({"op": "run", "kind": kind, "job_id": job_id, "url": url},
                 (stdin, stdout, stderr), timeout=TIMEOUTS[kind] + 60)


def kill_job(job_id: str) -> None:
    _call({"op": "kill", "job_id": job_id})


def sweep_jobs() -> int:
    return _call({"op": "sweep"})


def launch_session(session_id: str, secret: str) -> str:
    return _call({"op": "session_launch", "session_id": session_id, "secret": secret})


def stop_session(session_id: str) -> None:
    _call({"op": "session_stop", "session_id": session_id})


def list_sessions() -> dict[str, list[str]]:
    return _call({"op": "session_list"})
