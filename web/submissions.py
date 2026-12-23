# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Soumission d'un job : redonner une capture déjà faite, sinon vérifier l'URL,
prendre une place et mettre en file. Commun à `POST /jobs` et `POST /jobs/batch`."""
from __future__ import annotations

import contextlib
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeout
from contextlib import contextmanager
from typing import Optional

from bus.intake import Intake
from bus.queue import Job, Priority, RedisJobQueue
from engine.ssrf import DnsResolutionError, validate_capture_url
from engine.urlnorm import normalize_url
from ocular_logging import get_logger
from ocular_settings import max_pending_jobs, max_pending_per_analyst, result_ttl
from web.models import MAX_URL_CHARS, BatchItem, JobResponse

log = get_logger("web.submissions")

DNS_DETAIL = "résolution DNS impossible"
FORBIDDEN_DETAIL = "url interdite"
_SLOW_DNS_DETAIL = "résolution DNS trop lente"

# Résolution des lots : des threads PROPRES à chaque lot, une échéance, et quelques lots
# à la fois par identité. Cent noms qui ne répondent pas n'immobilisent ni les autres
# requêtes, ni les lots des autres analystes.
_BATCH_DNS_S = 20.0
_BATCH_DNS_THREADS = 8
_MAX_BATCHES_PER_OWNER = 4
_running_batches: Counter[str] = Counter()
_running_lock = threading.Lock()


class Refused(Exception):
    """Soumission refusée. `retry` : la même demande peut passer plus tard."""

    def __init__(self, status: int, detail: str, retry: bool = False) -> None:
        super().__init__(detail)
        self.status, self.detail, self.retry = status, detail, retry


def url_to_open(url: str) -> str:
    """URL telle que le navigateur l'ouvrira, fragment compris."""
    try:
        return normalize_url(url, keep_fragment=True)
    except ValueError:
        raise Refused(400, FORBIDDEN_DETAIL) from None


def check_url(url: str, validate: Callable[[str], None] = validate_capture_url) -> None:
    try:
        validate(url)
    except DnsResolutionError:
        raise Refused(400, DNS_DETAIL) from None
    except ValueError:
        raise Refused(400, FORBIDDEN_DETAIL) from None


def reuse(queue: RedisJobQueue, url: str, owner: str, priority: Priority,
          max_age: int, same_page: bool, light: bool = False) -> Optional[JobResponse]:
    """Capture existante à rendre à la place d'une nouvelle, s'il y en a une."""
    intake = Intake(queue)
    # Deux tours : un job qui se termine pendant qu'on s'y rattache est cherché de
    # nouveau, car il a pu échouer.
    for _ in range(2):
        known = intake.find(url, max_age, same_page, keep=result_ttl(), light=light)
        if known is None:
            return None
        if not known.done:
            intake.watch(known.job_id, owner, result_ttl())
            # Relu APRÈS l'abonnement : s'il vient de finir, l'événement est peut-être
            # déjà parti sans nous.
            if queue.get_result(known.job_id) is not None:
                continue
            queue.hasten(known.job_id, owner, priority)
        log.info("job reused job_id=%s done=%s same_page=%s", known.job_id, known.done, known.same_page)
        return JobResponse(job_id=known.job_id, status="done" if known.done else "pending",
                           reused="same_page" if known.same_page else "same_url")
    return None


def enqueue(queue: RedisJobQueue, job: Job) -> JobResponse:
    try:
        job.model_dump_json()
    except ValueError:
        # Moitié de caractère Unicode : refusée AVANT de prendre une place.
        raise Refused(422, "contenu impossible à encoder") from None
    intake, ttl = Intake(queue), result_ttl()
    refusal = intake.reserve(job, ttl, max_pending_jobs(), max_pending_per_analyst())
    if refusal:
        log.warning("job refused, queue limit reached job_id=%s", job.job_id)
        raise Refused(429, refusal, retry=True)
    # Le marqueur tient aussi longtemps que la file : un job qui attend n'est pas un
    # job perdu. Le broker le ramène à `job_ttl` au démarrage. Tout est posé AVANT la
    # mise en file, le broker peut conclure dans la milliseconde.
    try:
        queue.mark_accepted(job.job_id, ttl)
        if job.profile == "capture" and not job.steps:
            intake.remember(job, ttl)
        queue.enqueue(job)
    except Exception:
        # Sans cela, un job jamais entré en file garderait sa place `ttl` secondes, et
        # d'autres demandes s'y rattacheraient.
        for undo in (lambda: intake.release(job), lambda: intake.forget(job), lambda: queue.unmark(job.job_id)):
            with contextlib.suppress(Exception):
                undo()
        raise
    log.info("job submitted job_id=%s profile=%s priority=%s html_bytes=%d",
             job.job_id, job.profile, job.priority, len(job.html or ""))
    return JobResponse(job_id=job.job_id, status="queued")


def new_job_id() -> str:
    return "job-" + uuid.uuid4().hex[:12]


@contextmanager
def _batch_slot(owner: str) -> Iterator[None]:
    with _running_lock:
        if _running_batches[owner] >= _MAX_BATCHES_PER_OWNER:
            raise Refused(429, "trop de lots envoyés en même temps, réessayez plus tard", retry=True)
        _running_batches[owner] += 1
    try:
        yield
    finally:
        with _running_lock:
            _running_batches[owner] -= 1
            if not _running_batches[owner]:
                del _running_batches[owner]


def submit_batch(queue: RedisJobQueue, urls: list[str], owner: str, priority: Priority,
                 max_age: int, same_page: bool,
                 validate: Callable[[str], None] = validate_capture_url, light: bool = False) -> list[BatchItem]:
    """Une réponse par URL, dans l'ordre. Une URL refusée n'arrête pas les autres."""
    with _batch_slot(owner):
        pool = ThreadPoolExecutor(max_workers=_BATCH_DNS_THREADS, thread_name_prefix="ocular-batch-dns")
        try:
            return _submit_all(queue, urls, owner, priority, max_age, same_page, light,
                               lambda url: pool.submit(check_url, url, validate))
        finally:
            pool.shutdown(wait=False, cancel_futures=True)


def _submit_all(queue: RedisJobQueue, urls: list[str], owner: str, priority: Priority,
                max_age: int, same_page: bool, light: bool, check: Callable[[str], Future]) -> list[BatchItem]:
    answers: dict[str, BatchItem] = {}          # par URL normalisée : un doublon ne coûte rien
    checks: dict[str, Future] = {}
    opened: list[str] = []
    # Une moitié de caractère Unicode ne peut ni s'ouvrir, ni être rendue telle quelle.
    shown = [raw.encode("utf-8", "replace").decode() for raw in urls]
    for raw, given in zip(shown, urls):
        try:
            if raw != given:
                raise Refused(400, FORBIDDEN_DETAIL)
            if len(raw) > MAX_URL_CHARS:
                raise Refused(400, "url trop longue")
            url = url_to_open(raw)
        except Refused as exc:
            opened.append(raw)
            answers[raw] = _rejected(raw, exc)
            continue
        opened.append(url)
        if url in answers or url in checks:
            continue
        found = reuse(queue, url, owner, priority, max_age, same_page, light)
        if found:
            answers[url] = BatchItem(url=url, **found.model_dump())
        else:
            checks[url] = check(url)
    deadline = time.monotonic() + _BATCH_DNS_S
    for url, checked in checks.items():
        try:
            checked.result(timeout=max(0.0, deadline - time.monotonic()))
            accepted = enqueue(queue, Job(job_id=new_job_id(), profile="capture", url=url,
                                          owner=owner, priority=priority, light=light))
            answers[url] = BatchItem(url=url, **accepted.model_dump())
        except FutureTimeout:
            checked.cancel()
            answers[url] = _rejected(url, Refused(400, _SLOW_DNS_DETAIL, retry=True))
        except Refused as exc:
            answers[url] = _rejected(url, exc)
    return [answers[url].model_copy(update={"url": raw}) for raw, url in zip(shown, opened)]


def _rejected(url: str, exc: Refused) -> BatchItem:
    return BatchItem(url=url, status="rejected", error=exc.detail, retry=exc.retry)
