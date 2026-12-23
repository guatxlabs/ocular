# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import hashlib
import json
import re
import zlib
from typing import Literal, Optional

from pydantic import BaseModel

from engine.result import FirstLook

Priority = Literal["high", "normal", "low"]

# File ORDONNÉE (zset) : le score d'un job est l'heure virtuelle à laquelle son
# demandeur aura reçu sa part (partage équitable pondéré). Un analyste qui dépose
# mille URL ne fait donc pas attendre celui qui en dépose une, et une priorité
# basse avance moins vite sans jamais être affamée.
_QUEUE_KEY = "ocular:queue"
_SEQ_KEY = "ocular:queue:seq"
_CLOCK_KEY = "ocular:queue:clock"          # score du dernier job servi
_MEMBER_PREFIX = "ocular:queue:member:"    # job partageable en file -> son élément dans le zset
# Jobs dépilés et pas encore conclus. Seul un broker arrêté en plein travail en laisse
# derrière lui : le suivant les conclut (cf. `interrupted`).
_INFLIGHT_KEY = "ocular:inflight"
_FLOW_PREFIX = "ocular:queue:flow:"        # score du dernier job déposé, par (demandeur, priorité)
_FLOW_TTL = 86400
_LOOK_AHEAD = 64        # jobs de l'autre mode qu'un lot peut enjamber
_COST: dict[str, int] = {"high": 1, "normal": 4, "low": 16}

RESULT_PREFIX = "ocular:result:"
# Empreintes d'artefacts citées par un résultat : le ramasse-miettes les lit sans
# décompresser ni parcourir le résultat lui-même.
REFS_PREFIX = "ocular:refs:"
# Seulement les champs qui citent un artefact : une page peut écrire `sha256:…` des
# millions de fois dans ses URL. Dans une chaîne JSON ses guillemets sont échappés, elle
# ne peut donc pas imiter un champ.
REF_FIELDS = ("image_ref", "screenshot_ref", "har_ref", "dom_html_ref")
_REF_RE = re.compile(r'"(?:%s)"\s*:\s*"(sha256:[0-9a-f]{64})"' % "|".join(REF_FIELDS))
# Marqueur « job accepté », posé à la soumission avec un TTL. Sert à distinguer,
# pour GET /jobs/{id} SANS résultat, un job RÉELLEMENT en cours (marqueur présent
# -> "pending") d'un job perdu/expiré (marqueur absent -> "unknown", terminal) :
# évite le job fantôme qui poll "en attente" à l'infini quand Redis a été vidé
# (compose down/up : file éphémère) ou que le job n'a jamais produit de résultat.
ACCEPTED_PREFIX = "ocular:accepted:"


class Job(BaseModel):
    job_id: str
    profile: str
    html: Optional[str] = None
    url: Optional[str] = None
    steps: Optional[list] = None
    # À capturer dans un navigateur à lui, quel que soit le mode : le job a déjà
    # échoué dans un lot, ou sa page exige un clic à l'écran.
    alone: bool = False
    # Premier regard sous Chromium. Un doute, et le même job repasse en capture complète avec
    # ce que ce regard avait vu (cf. `broker.light`).
    light: bool = False
    first_look: Optional[FirstLook] = None
    owner: str = ""                 # demandeur, tel que résolu par le web
    priority: Priority = "normal"

    @property
    def slots(self) -> int:
        """Places occupées dans la file : une par job, plus une par 256 Kio de
        contenu. Redis tient en mémoire vive, compter les jobs ne la borne pas."""
        # Taille telle que STOCKÉE : le JSON écrit un caractère de contrôle sur six octets.
        stored = json.dumps([self.html, self.steps], ensure_ascii=False)
        size = len(stored.encode("utf-8", "replace"))
        return 1 + size // (256 * 1024)

    @property
    def shareable(self) -> bool:
        return self.profile == "capture" and not self.steps and not self.alone


def _encode(result_json: str) -> bytes:
    return b"z" + zlib.compress(result_json.encode("utf-8", "surrogatepass"), 1)


def decode_result(raw: bytes | str) -> str:
    """Un résultat stocké avant la compression commence par `{`, jamais par `z`."""
    if isinstance(raw, str):
        return raw
    if raw[:1] == b"z":
        raw = zlib.decompress(raw[1:])
    return raw.decode("utf-8", "surrogatepass")


def owner_key(owner: str) -> str:
    """Identité telle qu'elle entre dans une clé Redis : de longueur fixe, et sans
    caractère choisi par un IdP."""
    return hashlib.sha256(owner.encode("utf-8", "replace")).hexdigest()[:32]


class RedisJobQueue:
    def __init__(self, client) -> None:
        self._r = client

    @property
    def client(self):
        return self._r

    def _turn(self, owner: str, priority: Priority) -> tuple[str, float]:
        """Clé du flux de ce demandeur, et heure virtuelle de son prochain tour."""
        flow = f"{_FLOW_PREFIX}{priority}:{owner_key(owner)}"
        clock, last = self._r.mget(_CLOCK_KEY, flow)
        return flow, max(float(clock or 0), float(last or 0)) + _COST[priority]

    def enqueue(self, job: Job) -> None:
        flow, score = self._turn(job.owner, job.priority)
        # Le numéro d'ordre en tête départage deux scores égaux : premier arrivé,
        # premier servi.
        member = f"{self._r.incr(_SEQ_KEY):016d}|{job.model_dump_json()}"
        with self._r.pipeline() as pipe:
            if job.shareable:
                pipe.set(_MEMBER_PREFIX + job.job_id, member, ex=_FLOW_TTL)
            pipe.zadd(_QUEUE_KEY, {member: score})
            pipe.set(flow, score, ex=_FLOW_TTL)
            pipe.execute()

    def hasten(self, job_id: str, owner: str, priority: Priority) -> None:
        """`owner` attend un job déposé par un autre : il passe au rang que `owner`
        aurait eu en le déposant lui-même, et lui coûte son tour. Sinon, déposer une
        URL en `low` derrière ses propres jobs retarderait tous ceux qui la demandent."""
        member = self._r.get(_MEMBER_PREFIX + job_id)
        current = None if member is None else self._r.zscore(_QUEUE_KEY, member)
        if current is None:
            return
        flow, score = self._turn(owner, priority)
        if score < current:
            with self._r.pipeline() as pipe:
                # `xx` : ne ressuscite pas un job dépilé entre-temps.
                pipe.zadd(_QUEUE_KEY, {member: score}, xx=True, lt=True)
                pipe.set(flow, score, ex=_FLOW_TTL)
                pipe.execute()

    def depth(self) -> int:
        """Jobs en attente d'un travailleur."""
        return self._r.zcard(_QUEUE_KEY)

    def mark_accepted(self, job_id: str, ttl: int) -> None:
        """Marque un job comme accepté (borné par `ttl`). Au-delà du TTL sans
        résultat, le job est considéré perdu/expiré (cf. `is_accepted`)."""
        self._r.set(ACCEPTED_PREFIX + job_id, "1", ex=ttl)

    def unmark(self, job_id: str) -> None:
        """Le job n'est finalement pas entré en file."""
        self._r.delete(ACCEPTED_PREFIX + job_id)

    def is_accepted(self, job_id: str) -> bool:
        """Le job est-il encore dans sa fenêtre d'acceptation (en file/traitement) ?"""
        return bool(self._r.exists(ACCEPTED_PREFIX + job_id))

    def dequeue(self, timeout: int = 0) -> Optional[Job]:
        try:
            item = self._r.bzpopmin([_QUEUE_KEY], timeout=timeout)
        except Exception:  # noqa: BLE001
            # timeout/déconnexion redis transitoire : ne pas tuer le broker.
            # Effet volontairement étroit : on ne masque qu'un cycle de dépilage,
            # la boucle broker réessaie au tour suivant.
            return None
        if item is None:
            return None
        _, member, score = item
        self._advance(score)
        job = self._parse(member)
        self._start(job)
        return job

    def _start(self, job: Job) -> None:
        with self._r.pipeline() as pipe:
            pipe.hset(_INFLIGHT_KEY, job.job_id, job.model_dump_json())
            pipe.delete(_MEMBER_PREFIX + job.job_id)
            pipe.execute()

    def conclude(self, job_id: str) -> None:
        self._r.hdel(_INFLIGHT_KEY, job_id)

    def interrupted(self) -> list[Job]:
        """Jobs qu'un broker précédent a pris sans les conclure. À n'appeler qu'au
        démarrage, avant de dépiler quoi que ce soit."""
        jobs = []
        for job_id, raw in self._r.hgetall(_INFLIGHT_KEY).items():
            try:
                jobs.append(Job.model_validate_json(raw))
            except ValueError:
                self._r.hdel(_INFLIGHT_KEY, job_id)
        return jobs

    @staticmethod
    def _parse(member: bytes) -> Job:
        return Job.model_validate_json(member.partition(b"|")[2])

    def _advance(self, score: float) -> None:
        # Lecture puis écriture non atomiques : deux travailleurs peuvent se croiser.
        # L'horloge ne sert qu'à l'équité, un léger recul est sans conséquence.
        if score > float(self._r.get(_CLOCK_KEY) or 0):
            self._r.set(_CLOCK_KEY, score)

    def dequeue_shareable(self, limit: int, light: bool = False) -> list[Job]:
        """Jusqu'à `limit` jobs partageables pris en TÊTE de file, sans attendre.
        S'arrête au premier qui ne l'est pas : l'ordre de service est respecté. Ceux de
        l'autre mode gardent leur place : ils veulent un autre navigateur."""
        jobs: list[Job] = []
        for member, score in self._r.zrange(_QUEUE_KEY, 0, limit + _LOOK_AHEAD - 1, withscores=True):
            if len(jobs) >= limit:
                break
            try:
                job = self._parse(member)
            except ValueError:
                self._r.zrem(_QUEUE_KEY, member)     # illisible : consommé, comme dans `dequeue`
                continue
            if not job.shareable:
                break
            if job.light is light and self._r.zrem(_QUEUE_KEY, member):   # 0 : pris par un autre
                self._advance(score)
                self._start(job)
                jobs.append(job)
        return jobs

    def requeue_alone(self, job: Job) -> None:
        """Remet un job en TÊTE de file, à traiter seul."""
        self.requeue(job.model_copy(update={"alone": True}))

    def requeue(self, job: Job) -> None:
        """Remet un job en TÊTE de file : il a déjà attendu."""
        member = f"{self._r.incr(_SEQ_KEY):016d}|{job.model_dump_json()}"
        with self._r.pipeline() as pipe:
            pipe.zadd(_QUEUE_KEY, {member: 0})
            pipe.hdel(_INFLIGHT_KEY, job.job_id)
            pipe.execute()

    def set_result(self, job_id: str, result_json: str, ttl: Optional[int] = None) -> None:
        # ttl > 0 -> expiration ; None/0/négatif -> clé permanente (Redis
        # refuserait ex<=0). Le `> 0` explicite évite qu'un ttl négatif
        # accidentel ne provoque une erreur Redis.
        ex = ttl if ttl is not None and ttl > 0 else None
        with self._r.pipeline() as pipe:
            # Les empreintes d'abord, dans la même transaction : jamais un résultat
            # visible dont le ramasse-miettes ignorerait les artefacts.
            pipe.set(REFS_PREFIX + job_id, " ".join(sorted(set(_REF_RE.findall(result_json)))), ex=ex)
            pipe.set(RESULT_PREFIX + job_id, _encode(result_json), ex=ex)
            # Job terminal (résultat ou erreur) : le marqueur d'acceptation n'a plus
            # de raison d'être — on le retire (get_result prime de toute façon).
            pipe.delete(ACCEPTED_PREFIX + job_id)
            pipe.execute()

    def get_result(self, job_id: str) -> Optional[str]:
        raw = self._r.get(RESULT_PREFIX + job_id)
        return None if raw is None else decode_result(raw)

    def keep_result(self, job_id: str, ttl: int) -> bool:
        """Le résultat existe-t-il ? Si oui, il est gardé `ttl` secondes de plus :
        celui à qui on vient de le redonner doit avoir le temps de le lire."""
        with self._r.pipeline() as pipe:
            pipe.expire(RESULT_PREFIX + job_id, ttl)
            pipe.expire(REFS_PREFIX + job_id, ttl)
            return bool(pipe.execute()[0])
