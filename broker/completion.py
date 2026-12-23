# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fin d'un job : résultat, places rendues, réutilisation, événement."""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
from typing import Any

from broker.launcher import read_outcome
from broker.light import with_first_look
from bus.events import EventLog
from bus.intake import Intake
from bus.queue import Job, RedisJobQueue
from ocular_logging import get_logger
from ocular_settings import result_ttl

log = get_logger("broker.completion")


def finish(queue: RedisJobQueue, job: Job, result_json: str) -> None:
    """Enregistre le résultat d'un job. Seul cet enregistrement peut échouer
    bruyamment : le reste est un service rendu autour, pas une condition."""
    if job.first_look:
        result_json = with_first_look(result_json, job.first_look)
    intake = Intake(queue)
    outcome: dict[str, Any] = {"status": "error", "error": "résultat illisible", "code": "failed"}
    try:
        # Un résultat illisible doit passer par l'oubli, plus bas, comme tout échec.
        with contextlib.suppress(ValueError, AttributeError, TypeError, KeyError):
            outcome = read_outcome(result_json)
        if job.profile == "capture":
            # AVANT que le résultat soit visible : un échec, une page qu'on n'a pas pu
            # juger, ou vue en partie seulement, ne doit être redonné à personne.
            # Un regard non confirmé ne sert qu'aux demandes qui s'en contentent.
            verdict = outcome.get("verdict")
            if outcome.get("incomplete") == "unconfirmed":
                pass
            elif verdict in (None, "unknown") or (outcome.get("incomplete") and verdict != "malicious"):
                intake.forget(job)
            elif verdict == "malicious" and not job.steps:
                intake.remember_hostile(job, result_ttl())
    except Exception as exc:  # noqa: BLE001 - cf. docstring
        log.error("completion error job_id=%s err=%s", job.job_id, str(exc)[:200])
    queue.set_result(job.job_id, result_json, ttl=result_ttl())
    try:
        intake.release(job)
        # Lue APRÈS l'enregistrement : qui s'est abonné trop tard pour y figurer a
        # vu le résultat en s'abonnant (cf. `web.submissions`).
        EventLog(queue.client).append({
            "job_id": job.job_id, "profile": job.profile,
            # Seulement une URL qui a été OUVERTE : avec du HTML déposé, ou un script
            # qui navigue ailleurs, un « benign » se lirait comme celui de l'URL.
            "target": job.url if job.profile == "capture" else None,
            "scripted": bool(job.steps), **outcome,
            "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "requested_by": intake.audience(job),
        })
        queue.conclude(job.job_id)
    except Exception as exc:  # noqa: BLE001 - cf. docstring
        log.error("completion error job_id=%s err=%s", job.job_id, str(exc)[:200])
