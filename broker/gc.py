# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import os
import re
import time
from collections import Counter

import redis

from bus.queue import REFS_PREFIX, RESULT_PREFIX, decode_result
from engine.artifacts import PARTIAL_RE, filename_to_ref
from ocular_logging import get_logger
from ocular_settings import artifacts_dir, max_artifacts_mib, max_results_mib, redis_url

log = get_logger("broker.gc")

_MIB = 1024 * 1024


def enforce_budgets(artifacts_dir: str, client) -> int:
    """Supprime les résultats qui expirent les PREMIERS tant que l'ensemble dépasse
    la mémoire (résultats dans Redis) ou le disque (artefacts) accordés ; leurs
    artefacts partent au `collect` qui suit. Sans cela, la place occupée est dictée
    par le débit : à 15 captures par minute, 24 h de résultats ne tiennent pas sur
    une petite machine. Les analyses sauvegardées ne sont pas concernées."""
    keys = [k.decode() if isinstance(k, bytes) else k for k in client.scan_iter(match=f"{RESULT_PREFIX}*")]
    if not keys:
        return 0
    with client.pipeline(transaction=False) as pipe:
        for key in keys:
            pipe.pttl(key)
            pipe.strlen(key)
            pipe.get(REFS_PREFIX + key[len(RESULT_PREFIX):])
        rows = pipe.execute()
    # Les empreintes sont en mémoire aussi, et ne se compressent pas.
    rows[1::3] = [length + len(refs or b"") for length, refs in zip(rows[1::3], rows[2::3])]
    sizes = _artifact_sizes(artifacts_dir)
    # Un résultat sans expiration (-1) est rangé en dernier : personne n'a prévu
    # qu'il disparaisse.
    results = sorted(
        ((ttl if ttl >= 0 else float("inf"), key, length, (refs or b"").decode().split())
         for key, ttl, length, refs in zip(keys, rows[0::3], rows[1::3], rows[2::3])),
        key=lambda row: row[0])
    cited = Counter(ref for *_, refs in results for ref in refs)
    memory = sum(length for _, _, length, _ in results)
    disk = sum(sizes.get(ref, 0) for ref in cited)
    evicted = 0
    for _, key, length, refs in results:
        if memory <= max_results_mib() * _MIB and disk <= max_artifacts_mib() * _MIB:
            break
        client.delete(key, REFS_PREFIX + key[len(RESULT_PREFIX):])
        evicted += 1
        memory -= length
        for ref in refs:
            cited[ref] -= 1
            if not cited[ref]:             # deux captures partagent souvent une image
                disk -= sizes.get(ref, 0)
    if evicted:
        log.warning("résultats supprimés avant leur expiration, budget dépassé count=%d", evicted)
    return evicted


def _artifact_sizes(artifacts_dir: str) -> dict[str, int]:
    sizes: dict[str, int] = {}
    if os.path.isdir(artifacts_dir):
        with os.scandir(artifacts_dir) as entries:
            for entry in entries:
                try:
                    sizes[filename_to_ref(entry.name)] = entry.stat().st_size
                except (ValueError, OSError):
                    continue
    return sizes


def collect(artifacts_dir: str, client, min_age_seconds: int = 300) -> int:
    """Ramène les résultats à leur budget (`enforce_budgets`), puis supprime les
    artefacts orphelins (aucun résultat Redis ne référence leur ref).
    Garde-fous : (1) période de grâce — un fichier plus récent que min_age_seconds n'est
    jamais supprimé (évite d'effacer les artefacts d'un job écrit mais pas encore stocké
    dans Redis) ; (2) ne touche QUE les fichiers au format `sha256_<64hex>`,
    et leurs écritures inachevées.
    Retourne le nombre de fichiers supprimés."""
    enforce_budgets(artifacts_dir, client)
    referenced: set[str] = set()
    for key in client.scan_iter(match=f"{RESULT_PREFIX}*"):
        name = key.decode() if isinstance(key, bytes) else key
        refs = client.get(REFS_PREFIX + name[len(RESULT_PREFIX):])
        if refs is None:                               # résultat écrit par une version antérieure
            raw = client.get(key)
            refs = decode_result(raw) if raw else ""
        referenced.update(_refs_in(refs.decode() if isinstance(refs, bytes) else refs))
    if not os.path.isdir(artifacts_dir):
        return 0
    now = time.time()
    removed = 0
    for fname in os.listdir(artifacts_dir):
        try:
            ref = "" if PARTIAL_RE.fullmatch(fname) else filename_to_ref(fname)
        except ValueError:
            continue                                   # ignore les fichiers étrangers
        path = os.path.join(artifacts_dir, fname)
        if now - os.path.getmtime(path) < min_age_seconds:
            continue                                   # période de grâce : job possiblement en cours
        if ref not in referenced:
            os.remove(path)
            removed += 1
    return removed


def _refs_in(text: str) -> set[str]:
    return set(re.findall(r"sha256:[0-9a-f]{64}", text))


if __name__ == "__main__":
    # Passe par l'accesseur commun, comme tout le reste du système : lire
    # REDIS_URL en direct IGNORAIT OCULAR_REDIS_URL, donc un déploiement
    # utilisant ce nom (prioritaire partout ailleurs) faisait pointer le GC
    # vers un AUTRE Redis que celui du broker et du web — il n'y aurait vu
    # aucun résultat, et aurait donc supprimé des artefacts encore référencés.
    c = redis.Redis.from_url(redis_url())
    n = collect(artifacts_dir(), c)
    print(f"gc: {n} artefacts supprimés")
