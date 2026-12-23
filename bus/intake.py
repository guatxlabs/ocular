# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce qui entoure la file : places réservées par demandeur, captures déjà faites
qu'on peut redonner, et qui prévenir quand un job se termine.

Le web réserve et cherche, le broker libère et enregistre. Tout expire : un broker
tué en plein travail ne retient pas les places de ses jobs indéfiniment."""
from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from typing import NamedTuple, Optional
from urllib.parse import urlsplit, urlunsplit

from bus.queue import Job, RedisJobQueue, owner_key

_PENDING_KEY = "ocular:pending"
_RECENT_PREFIX = "ocular:recent:"        # URL exacte -> dernière capture
_RECENT_LIGHT_PREFIX = "ocular:recent-light:"    # idem, par le navigateur léger
_HOSTILE_URL_PREFIX = "ocular:hostile-url:"    # URL exacte -> capture jugée malveillante
_HOSTILE_PAGE_PREFIX = "ocular:hostile-page:"  # page (URL sans query) -> idem
_WATCHERS_PREFIX = "ocular:watchers:"    # identités à prévenir en plus du demandeur
_MAX_WATCHERS = 100


class Known(NamedTuple):
    """Capture qu'on peut redonner à la place d'une nouvelle."""
    job_id: str
    done: bool
    same_page: bool = False


def _digest(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8", "replace")).hexdigest()


def page_of(url: str) -> str:
    """URL sans query ni fragment : ce que partagent les liens d'une même campagne,
    où seul l'identifiant du destinataire change."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


class Intake:
    def __init__(self, queue: RedisJobQueue, clock: Callable[[], float] = time.time) -> None:
        self._queue, self._r, self._clock = queue, queue.client, clock

    # --- places -------------------------------------------------------------

    @staticmethod
    def _members(job: Job) -> list[str]:
        return [f"{job.job_id}:{i}" for i in range(job.slots)]

    @staticmethod
    def _keys(owner: str) -> tuple[str, str]:
        return _PENDING_KEY, f"{_PENDING_KEY}:{owner_key(owner)}"

    def usage(self, owner: str) -> tuple[int, int]:
        """`(places prises en tout, places prises par ce demandeur)`."""
        everyone, mine = self._keys(owner)
        with self._r.pipeline() as pipe:
            for key in (everyone, mine):
                pipe.zremrangebyscore(key, "-inf", self._clock())
            pipe.zcard(everyone)
            pipe.zcard(mine)
            *_, total, own = pipe.execute()
        return total, own

    def hold(self, job: Job, ttl: int) -> None:
        """Garde les places du job `ttl` secondes de plus (il démarre)."""
        until = dict.fromkeys(self._members(job), self._clock() + ttl)
        with self._r.pipeline() as pipe:
            for key in self._keys(job.owner):
                pipe.zadd(key, until)
                pipe.expire(key, max(ttl, 86400))
            pipe.execute()

    def reserve(self, job: Job, ttl: int, max_total: int, max_owner: int) -> Optional[str]:
        """Prend les places du job, ou dit pourquoi il n'y en a pas.

        On prend AVANT de compter : deux demandes simultanées peuvent se refuser
        l'une l'autre à la dernière place, jamais dépasser ensemble la limite."""
        self.hold(job, ttl)
        total, own = self.usage(job.owner)
        reason = None
        if max_total and total > max_total:
            reason = "file pleine, réessayez plus tard"
        elif max_owner and own > max_owner:
            reason = "trop de captures en attente pour ce compte, réessayez plus tard"
        if reason:
            self.release(job)
        return reason

    def release(self, job: Job) -> None:
        with self._r.pipeline() as pipe:
            for key in self._keys(job.owner):
                pipe.zrem(key, *self._members(job))
            pipe.execute()

    # --- captures déjà faites -------------------------------------------------

    def remember(self, job: Job, ttl: int) -> None:
        """Note qu'une capture de cette URL est demandée : la même demande, même
        avant sa fin, pourra s'y rattacher."""
        self._r.set((_RECENT_LIGHT_PREFIX if job.light else _RECENT_PREFIX) + _digest(job.url or ""),
                    json.dumps([job.job_id, self._clock()]), ex=ttl)

    def forget(self, job: Job) -> None:
        """Une capture ratée ne se redonne pas."""
        for prefix in (_RECENT_PREFIX, _RECENT_LIGHT_PREFIX):
            key = prefix + _digest(job.url or "")
            if (self._read(key) or ("",))[0] == job.job_id:
                self._r.delete(key)

    def remember_hostile(self, job: Job, ttl: int) -> None:
        entry, url = json.dumps([job.job_id, self._clock()]), job.url or ""
        self._r.set(_HOSTILE_URL_PREFIX + _digest(url), entry, ex=ttl)
        self._r.set(_HOSTILE_PAGE_PREFIX + _digest(page_of(url)), entry, ex=ttl)

    def _read(self, key: str) -> Optional[tuple[str, float]]:
        raw = self._r.get(key)
        if raw is None:
            return None
        job_id, at = json.loads(raw)
        return job_id, at

    def find(self, url: str, max_age: int, same_page: bool, keep: int,
             light: bool = False) -> Optional[Known]:
        """Capture de `url` vieille d'au plus `max_age` secondes, finie ou en cours.

        Une capture malveillante passe avant une plus récente qui ne l'est pas : un
        kit à visite unique ne montre qu'un leurre à partir de la deuxième.

        `same_page` accepte aussi celle d'un autre lien vers la même page, mais
        SEULEMENT si elle a été jugée malveillante : sinon il suffirait à un
        attaquant de faire capturer d'abord un lien anodin pour blanchir les
        suivants.

        `light` : un premier regard suffit, même non confirmé. Une demande complète, elle,
        ne s'en contente jamais."""
        if max_age <= 0:
            return None
        known = self._usable(_HOSTILE_URL_PREFIX + _digest(url), max_age, keep)
        if known is None and same_page:
            known = self._usable(_HOSTILE_PAGE_PREFIX + _digest(page_of(url)), max_age, keep)
            known = known and known._replace(same_page=True)
        known = known or self._usable(_RECENT_PREFIX + _digest(url), max_age, keep)
        return known or (self._usable(_RECENT_LIGHT_PREFIX + _digest(url), max_age, keep) if light else None)

    def _usable(self, key: str, max_age: int, keep: int) -> Optional[Known]:
        entry = self._read(key)
        if entry is None or self._clock() - entry[1] > max_age:
            return None
        # L'acceptation est lue AVANT le résultat : un job qui se termine entre les
        # deux est vu fini, jamais perdu.
        running = self._queue.is_accepted(entry[0])
        if self._queue.keep_result(entry[0], keep):
            # Relue APRÈS : un échec est oublié avant d'être visible (cf. `finish`),
            # il a donc disparu d'ici s'il est arrivé pendant cette recherche.
            return Known(entry[0], done=True) if self._read(key) == entry else None
        return Known(entry[0], done=False) if running else None

    # --- qui prévenir ---------------------------------------------------------

    def watch(self, job_id: str, owner: str, ttl: int) -> None:
        """`owner` attend aussi ce job, demandé par quelqu'un d'autre."""
        key = _WATCHERS_PREFIX + job_id
        if self._r.scard(key) < _MAX_WATCHERS:
            with self._r.pipeline() as pipe:
                pipe.sadd(key, owner)
                pipe.expire(key, ttl)
                pipe.execute()

    def audience(self, job: Job) -> list[str]:
        watchers = {w.decode() if isinstance(w, bytes) else w
                    for w in self._r.smembers(_WATCHERS_PREFIX + job.job_id)}
        return sorted(watchers | {job.owner})
