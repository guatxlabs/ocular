# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from itertools import zip_longest
from pathlib import Path
from typing import IO, Any, Optional
from urllib.parse import urljoin

from broker import filter_dns
from bus.queue import Job
from engine import domain_intel
from engine.dns_health import EXIT_DNS_UNREACHABLE, DnsUnreachable
from engine.egress_relay import EXIT_FILTER_UNREACHABLE, FilterUnreachable
from engine.result import OcularResult
from engine.triage import compute_triage
from engine.wrapper import EXIT_BROWSER_FAILED, BrowserFailed
from ocular_logging import get_logger
from ocular_settings import artifacts_dir, domain_intel_enabled
from sandbox import client as sandbox

log = get_logger("broker.launcher")

_ARTIFACTS_DIR = artifacts_dir()

# Un résultat au plafond pèse quelques dizaines de Mio, et plusieurs fois plus une fois
# désérialisé. Un seul à la fois en mémoire, lecture comprise : le broker tient dans son
# plafond quel que soit le nombre de captures parallèles.
_PARSE_LOCK = threading.Lock()

# Lecture de la sortie d'un conteneur (cf. `broker.result_reader`) : de quoi traiter la
# plus grosse sortie permise, en secondes.
_READ_TIMEOUT = 120
_ROOT = Path(__file__).resolve().parent.parent
# Ce que le lecteur a le droit de connaître. Il lit des données hostiles : ni Redis, ni
# le secret du webhook ne passent par lui.
_READER_ENV = ("PATH", "PYTHONPATH", "LANG", "LC_ALL", "OCULAR_LOG_LEVEL",
               "OCULAR_MAX_RESULT_JSON_BYTES", "OCULAR_MAX_ARTIFACT_BYTES",
               "OCULAR_MAX_INTERNAL_CAPTURE_BYTES")


def _read_output(out: IO[bytes], expected: Optional[dict[str, str]] = None) -> Iterator[tuple[str, str]]:
    """`(job_id, résultat)` pour chaque résultat valable de `out`, artefacts rangés.

    `expected` : jobs d'un lot et leur URL ; sans lui, `out` porte un résultat unique,
    et une sortie illisible lève. La lecture se fait dans un processus à part, borné en
    mémoire et en temps : le conteneur a exécuté une page hostile, et quelques Mio de
    JSON bien choisis prennent des Gio une fois lus — ici, ils emporteraient tous les
    jobs en cours."""
    out.seek(0)
    order = json.dumps({"fd": out.fileno(), "artifacts_dir": os.path.abspath(_ARTIFACTS_DIR), "expected": expected,
                        "max_line": _MAX_JOB_OUTPUT})
    with tempfile.TemporaryFile(dir=_spool_dir()) as results, tempfile.TemporaryFile(dir=_spool_dir()) as err:
        with _PARSE_LOCK:
            try:
                returncode = subprocess.run(
                    [sys.executable, "-m", "broker.result_reader"], input=order.encode(), cwd=_ROOT,
                    env={k: os.environ[k] for k in _READER_ENV if k in os.environ},
                    stdout=results, stderr=err, pass_fds=[out.fileno()], timeout=_READ_TIMEOUT).returncode
            except subprocess.TimeoutExpired:
                returncode = -1
        err.seek(0)
        reason = err.read(8192).decode(errors="replace").strip()
        for line in reason.splitlines():
            log.warning("lecture d'un résultat : %s", line[:500])
        if returncode != 0 and expected is None:
            raise RuntimeError(f"runner a échoué: résultat illisible ({reason[-200:]})")
        results.seek(0)
        while header := results.readline():
            job_id, size = json.loads(header)
            body = results.read(size)
            if len(body) == size:       # lecteur tué en pleine écriture
                yield job_id, body.decode()


def _text(value: Any) -> Optional[str]:
    """Un événement ne porte que des valeurs simples : une liste ou un objet, sorti d'un
    runner compromis, échapperait à la borne de taille du journal."""
    return value if isinstance(value, str) else None


_MAX_EVENT_RULES = 20
_MAX_RULE_CHARS = 128


def yara_rules(result: dict[str, Any]) -> list[str]:
    """Règles YARA qui pèsent dans le verdict, les plus graves d'abord. Rien n'est tenu pour
    bien formé : ce résultat sort peut-être d'un runner compromis."""
    report = result.get("yara")
    matches = report.get("matches") if isinstance(report, dict) else None
    names = [m["rule"][:_MAX_RULE_CHARS] for m in (matches if isinstance(matches, list) else ())
             if isinstance(m, dict) and isinstance(m.get("rule"), str) and m.get("level") != "info"]
    return list(dict.fromkeys(names))[:_MAX_EVENT_RULES]


def read_outcome(result_json: str) -> dict[str, Any]:
    """Conclusion d'un résultat, en quelques champs : ce qu'un événement en dit."""
    with _PARSE_LOCK:
        result = json.loads(result_json)
        if result.get("status") == "error":
            return {"status": "error", "error": _text(result.get("error")), "code": _text(result.get("code"))}
        triage = result.get("triage") or {}
        score = triage.get("score")
        return {"status": "done", "verdict": _text(result.get("verdict")),
                "incomplete": _text(result.get("incomplete")),
                "score": score if isinstance(score, (int, float)) else None, "band": _text(triage.get("band")),
                "final_url": _text((result.get("dom") or {}).get("final_url")),
                "yara": yara_rules(result)}


def _urls_to_identify(result: OcularResult) -> list[str]:
    """URLs dont le domaine mérite une fiche. Le module n'en consulte que les
    premiers domaines : les trois familles sont donc ENTRELACÉES, pour qu'une page
    ne puisse pas épuiser le quota avec des leurres d'une seule (vingt formulaires
    factices avant le vrai téléchargement).

    La page d'arrivée passe en tête : une page de phishing SANS redirection a
    aussi un domaine né la veille."""
    def absolute(form: dict) -> str:
        # `login.php` est un chemin, `//hôte/p` un autre site : seule la
        # résolution contre la page qui porte le formulaire les départage.
        base = str(form.get("source") or "")
        if not base.startswith(("http://", "https://")):
            base = result.dom.final_url
        try:
            return urljoin(base, str(form.get("action") or ""))
        except ValueError:
            return ""
    families = (
        [result.dom.final_url, *result.dom.redirect_chain],
        [absolute(f) for f in result.dom.forms],
        [d.url for d in result.downloads],
    )
    mixed = (url for row in zip_longest(*families, fillvalue="") for url in row)
    return [url for url in mixed if url.lower().startswith(("http://", "https://"))]


def enrich_domains(result_json: str, lookup_chain=domain_intel.lookup_chain) -> str:
    """Ajoute à un résultat `capture` les fiches RDAP des domaines qui comptent
    (`dom.domains`, cf. `_urls_to_identify`), puis RECALCULE le triage pour que
    les signaux de domaines y figurent. Fait ici, côté broker, et pas dans le
    runner : le bac à sable de capture n'a pas à joindre les registres.

    Ne fait jamais échouer le job : un résultat illisible, une page sans domaine ou
    une panne RDAP rendent le résultat tel quel (le triage du runner reste)."""
    try:
        with _PARSE_LOCK:
            urls = _urls_to_identify(OcularResult.model_validate_json(result_json))
    except Exception:  # noqa: BLE001 - le résultat brut reste la référence
        return result_json
    if not domain_intel.chain_domains(urls):
        return result_json
    # Plusieurs secondes de réseau : ni verrou, ni résultat désérialisé en mémoire.
    domains = lookup_chain(urls)

    def identify(result: OcularResult) -> bool:
        result.dom.domains = domains
        retriage(result)
        return True
    return edit_result(result_json, identify) or result_json


def retriage(result: OcularResult) -> None:
    """Refait le triage après un changement de ce qu'il lit."""
    result.triage = compute_triage(
        result.static_findings, verdict=result.verdict,
        network=[n.model_dump() for n in result.network],
        console=[c.model_dump() for c in result.console],
        dom=result.dom, downloads=result.downloads,
        yara=result.yara.matches if result.yara else (),
    )


def edit_result(result_json: str, change: Callable[[OcularResult], bool]) -> Optional[str]:
    """Résultat modifié par `change`, ou `None` si elle répond non."""
    with _PARSE_LOCK:
        result = OcularResult.model_validate_json(result_json)
        return result.model_dump_json() if change(result) else None


def scripted_stdin(job: Job) -> bytes:
    """Payload stdin JSON du chemin capture scripté (3c) : {url, steps}.
    Jamais passé par env/argument CLI (pas de fuite dans `docker inspect`)."""
    return json.dumps({"url": job.url or "", "steps": job.steps}).encode()


def _order(job: Job) -> tuple[str, bytes | None]:
    """Type de conteneur d'un job, et ce qu'il lit sur son entrée."""
    if job.profile == "analysis":
        return "analysis", (job.html or "").encode()
    if job.profile == "capture":
        return ("scripted", scripted_stdin(job)) if job.steps else ("capture", None)
    raise ValueError(f"profil non géré: {job.profile}")


def run_job(job: Job) -> str:
    try:
        return _run_once(job)
    except DnsUnreachable:
        # Le filtre redémarre avec le DNS de l'hôte. Rien n'a été vu du site : on rejoue.
        if not filter_dns.FILTER_DNS.ready([job.url or ""]):
            raise
    return _run_once(job)


def _run_once(job: Job) -> str:
    kind, stdin = _order(job)
    log.info("runner launch job_id=%s kind=%s", job.job_id, kind)
    started = time.monotonic()
    with tempfile.TemporaryFile(dir=_spool_dir()) as out:
        returncode, stderr = _run_container(kind, job.job_id, job.url or "", stdin, out)
        duration_ms = int((time.monotonic() - started) * 1000)
        if returncode is None:
            log.error("runner timeout job_id=%s duration_ms=%d", job.job_id, duration_ms)
            raise RuntimeError(f"runner timeout (job {job.job_id})")
        if returncode == EXIT_FILTER_UNREACHABLE:
            log.error("egress filter unreachable job_id=%s duration_ms=%d", job.job_id, duration_ms)
            raise FilterUnreachable("filtre de sortie injoignable depuis le conteneur de capture : service "
                                    "egress arrêté, ou moteur d'exécution qui bloque son socket")
        if returncode == EXIT_DNS_UNREACHABLE:
            log.error("dns unreachable job_id=%s duration_ms=%d", job.job_id, duration_ms)
            raise DnsUnreachable("DNS injoignable : aucun nom de site ne peut être résolu, rien n'a été vu de "
                                 "celui-ci. Vérifier le réseau de l'hôte, puis soumettre de nouveau")
        if returncode == EXIT_BROWSER_FAILED:
            log.error("browser failed job_id=%s duration_ms=%d err=%s", job.job_id, duration_ms,
                      stderr.decode(errors="replace").strip()[-300:])
            raise BrowserFailed("le navigateur ne s'est pas ouvert, ou s'est arrêté avant toute réponse du site")
        if returncode != 0:
            log.error("runner failed job_id=%s duration_ms=%d", job.job_id, duration_ms)
            raise RuntimeError(f"runner a échoué: {stderr.decode(errors='replace')[:500]}")
        log.info("runner done job_id=%s duration_ms=%d", job.job_id, duration_ms)
        result_json = next((result for _, result in _read_output(out)), None)
    if result_json is None:
        raise RuntimeError("runner a échoué: résultat illisible")
    if job.profile == "capture" and domain_intel_enabled():
        result_json = enrich_domains(result_json)
    return result_json


def _spool_dir() -> str:
    """Où reçoit-on la sortie d'un runner : sur le DISQUE (volume des artefacts),
    pas en mémoire — plusieurs arrivent en même temps, et une page en choisit la
    taille. Fichiers anonymes : rien à nettoyer si le broker meurt."""
    os.makedirs(_ARTIFACTS_DIR, exist_ok=True)
    return _ARTIFACTS_DIR


# Sortie maximale d'un job : résultat (32 Mio), DOM (32 Mio) et écrans, en base64.
_MAX_JOB_OUTPUT = 160 * 1024 * 1024


class _OutputWatch:
    """Tue un conteneur dont la sortie dépasse `cap`. Il a ouvert des pages
    hostiles : compromis, il pourrait écrire sans fin et remplir le disque que
    partagent le broker et les artefacts."""

    def __init__(self, job_id: str, files: list[IO[bytes]], cap: int, interval: float = 0.5) -> None:
        self._job_id, self._files, self._cap, self._interval = job_id, files, cap, interval
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)
        self.exceeded = False

    def _size(self) -> int:
        return sum(os.fstat(f.fileno()).st_size for f in self._files)

    def _watch(self) -> None:
        while not self._done.wait(self._interval):
            if self._size() > self._cap:
                sandbox.kill_job(self._job_id)
                return

    def __enter__(self) -> _OutputWatch:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._done.set()
        self._thread.join()
        # Relu à la fin : une rafale entre deux relevés compte aussi.
        self.exceeded = self._size() > self._cap


def _run_container(kind: str, job_id: str, url: str, stdin: bytes | None,
                   out: IO[bytes], jobs: int = 1) -> tuple[int | None, bytes]:
    """`(code retour, début de stderr)`, code `None` si le conteneur a été arrêté à son
    échéance. Ce qu'il avait déjà écrit dans `out` y reste. Une sortie trop grosse
    lève : rien de ce qu'elle contient n'est digne de foi."""
    # L'entrée reste en mémoire : un script porte les mots de passe à saisir.
    with (tempfile.TemporaryFile(dir=_spool_dir()) as err,
          os.fdopen(os.memfd_create("ocular-stdin"), "w+b") as given):
        given.write(stdin or b"")
        given.seek(0)               # vide aussi le tampon : le conteneur lit le descripteur
        with _OutputWatch(job_id, [out, err], jobs * _MAX_JOB_OUTPUT) as watch:
            returncode = sandbox.run_job(kind, job_id, url, given.fileno(), out.fileno(), err.fileno())
        if watch.exceeded:
            log.error("runner output over cap job_id=%s", job_id)
            raise RuntimeError("runner a échoué: sortie hors plafond")
        err.seek(0)
        return returncode, err.read(4096)


def run_batch(jobs: list[Job], light: bool = False) -> dict[str, str]:
    """Captures de plusieurs jobs dans UN navigateur : `{job_id: résultat}`.

    `light` : sous Chromium. Un job ABSENT du retour n'a pas de résultat fiable (page qui exige son propre
    navigateur, navigateur tombé, délai dépassé) : à l'appelant de le rejouer seul.
    Les résultats sortis avant une panne sont gardés."""
    urls = {job.job_id: job.url or "" for job in jobs}
    stdin = json.dumps({"jobs": [{"job_id": j, "url": u} for j, u in urls.items()]}).encode()
    log.info("runner batch launch jobs=%d light=%s", len(jobs), light)
    started = time.monotonic()
    with tempfile.TemporaryFile(dir=_spool_dir()) as out:
        returncode, _ = _run_container("light" if light else "batch", f"lot-{jobs[0].job_id}", "", stdin, out, jobs=len(jobs))
        results = dict(_read_output(out, urls))
    log.info("runner batch done light=%s jobs=%d results=%d rc=%s duration_ms=%d", light, len(jobs), len(results),
             returncode, int((time.monotonic() - started) * 1000))
    if domain_intel_enabled():
        results = {job_id: enrich_domains(result) for job_id, result in results.items()}
    return results


run_analysis_job = run_job  # rétro-compat pour les tests/imports existants
