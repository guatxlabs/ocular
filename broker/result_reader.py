# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lit la sortie d'un conteneur qui a ouvert une page hostile. Processus À PART
(`python -m broker.result_reader`), borné en mémoire et en temps.

Entrée standard : `{fd, artifacts_dir, expected, max_line}`. Sortie : pour chaque
résultat valable, `[job_id, taille]` sur une ligne, puis le résultat. Les artefacts sont
rangés ici. Un résultat qui sort d'ici se relit sans danger : sa taille ET son nombre
d'éléments sont bornés."""
from __future__ import annotations

import contextlib
import json
import os
import resource
import sys
from typing import IO, Any, Optional

from engine.artifacts import store_blobs
from engine.limits import source_budget

# La plus grosse sortie permise (160 Mio) s'y lit ; dix fois moins de JSON hostile, non.
_MAX_MEMORY = 768 * 1024 * 1024
_MAX_CPU_S = 60
# Un résultat au plafond de ses 5 000 requêtes compte environ 200 000 éléments, et le
# broker relit 600 000 éléments en 300 Mio. Un tableau de tableaux vides en loge dix
# millions dans les mêmes Mio.
_MAX_ELEMENTS = 600_000
# Un script compte au plus 50 étapes, donc autant d'écrans. Des centaines de milliers de
# fichiers minuscules bloqueraient la lecture des autres jobs, et le dossier.
_MAX_ARTIFACTS = 500


def _warn(message: str) -> None:
    """Le broker journalise chaque ligne : un saut de ligne venu du résultat y
    écrirait de faux messages."""
    print("".join(c if c.isprintable() else "?" for c in message[:500]), file=sys.stderr)


def _confine() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (_MAX_MEMORY, _MAX_MEMORY))
    resource.setrlimit(resource.RLIMIT_CPU, (_MAX_CPU_S, _MAX_CPU_S))
    # Si la mémoire du broker déborde malgré tout, c'est ce processus qui part.
    with contextlib.suppress(OSError), open("/proc/self/oom_score_adj", "w", encoding="ascii") as fh:
        fh.write("1000")


def _count_elements(value: Any) -> int:
    count, pending = 0, [value]
    while pending:
        item = pending.pop()
        children = item.values() if isinstance(item, dict) else item if isinstance(item, list) else ()
        count += len(children)
        if count > _MAX_ELEMENTS:
            raise ValueError("résultat hors plafond (nombre d'éléments)")
        pending.extend(children)
    return count


def _store(wrapper: dict[str, Any], artifacts_dir: str) -> str:
    """Range les artefacts et rend le résultat, contrôlé."""
    result = wrapper["result"]
    _count_elements(result)
    result_json = json.dumps(result)
    # Le runner s'impose déjà ce budget ; le double laisse passer un délestage
    # incomplet. Au-delà, ce n'est plus notre runner qui parle.
    if len(result_json) > 2 * source_budget("capture"):
        raise ValueError("résultat hors plafond")
    blobs = wrapper.get("blobs", {})
    if len(blobs) > _MAX_ARTIFACTS:
        raise ValueError("trop d'artefacts")
    store_blobs(blobs, artifacts_dir)
    # Le runner le dit aussi, mais sur une sortie que personne ne lit quand il réussit.
    truncation = result.get("truncation") or {}
    if any(truncation.values()):
        _warn(f"résultat tronqué job_id={result.get('job_id')} "
              + " ".join(f"{k}={v}" for k, v in sorted(truncation.items()) if v))
    return result_json


def _emit(out: IO[bytes], job_id: str, result_json: str) -> None:
    body = result_json.encode()
    out.write(json.dumps([job_id, len(body)]).encode() + b"\n" + body)
    out.flush()


def _read_batch(source: IO[bytes], out: IO[bytes], artifacts_dir: str,
                expected: dict[str, str], max_line: int) -> None:
    """Un résultat par ligne, dont la dernière peut être coupée par la mort du
    conteneur. Il ne répond que pour les jobs qu'on lui a confiés, une fois, et pour
    l'URL demandée."""
    pending = dict(expected)
    while line := source.readline(max_line + 1):
        if len(line) > max_line:
            raise ValueError("ligne hors plafond")
        try:
            wrapper = json.loads(line)
            del line
            job_id = wrapper["job_id"]
            if job_id in pending and wrapper["result"]["target"] == pending[job_id]:
                result_json = _store(wrapper, artifacts_dir)
                del pending[job_id]
                _emit(out, job_id, result_json)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError, MemoryError) as exc:
            _warn(f"ligne de lot écartée: {type(exc).__name__} {str(exc)[:200]}")


def read(source: IO[bytes], out: IO[bytes], artifacts_dir: str,
         expected: Optional[dict[str, str]], max_line: int) -> None:
    if expected is None:
        _emit(out, "", _store(json.loads(source.read(max_line + 1)), artifacts_dir))
    else:
        _read_batch(source, out, artifacts_dir, expected, max_line)


def main() -> None:
    order = json.load(sys.stdin)
    _confine()
    try:
        with os.fdopen(order["fd"], "rb") as source:
            read(source, sys.stdout.buffer, order["artifacts_dir"], order["expected"], order["max_line"])
    except Exception as exc:  # noqa: BLE001 - une ligne, pas une trace : la donnée est hostile
        sys.exit(f"{type(exc).__name__}: {str(exc)[:200]}")


if __name__ == "__main__":
    main()
