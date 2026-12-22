# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import tempfile
import threading
import time
from typing import IO, Any, Optional
from itertools import zip_longest
from urllib.parse import urljoin

from bus.queue import Job
from engine import domain_intel
from engine.artifacts import store_blobs
from engine.limits import source_budget
from engine.result import OcularResult
from engine.triage import compute_triage
from ocular_logging import get_logger
from ocular_settings import artifacts_dir, domain_intel_enabled

log = get_logger("broker.launcher")

_IMAGE = "ocular-runner-analysis:latest"
_SECCOMP = "schemas/seccomp-analysis.json"
_RECON_IMAGE = "ocular-runner-recon:latest"
RECON_SECCOMP = "schemas/seccomp-recon.json"
_ARTIFACTS_DIR = artifacts_dir()

_ANALYSIS_TIMEOUT = 60
_CAPTURE_TIMEOUT = 90
# Job scripté (3c, `job.steps` non vide) : le runner applique son propre
# budget wall-clock TOTAL de 120s (`runner_recon/capture.py:SCRIPTED_EXEC_TIMEOUT_S`)
# et émet un résultat PARTIEL (journal + screenshots déjà pris) avant de
# rendre la main. Le timeout conteneur ici doit donc être STRICTEMENT
# supérieur à ce budget (marge de démarrage Camoufox + extraction DOM finale
# après l'arrêt du budget), sinon le broker `docker kill` le conteneur avant
# que le runner n'ait eu la chance d'émettre ce résultat partiel — perte
# totale (aucun stdout) au lieu d'un résultat dégradé mais exploitable.
# Constante DÉDIÉE, séparée de `_CAPTURE_TIMEOUT` (3a, capture sans steps,
# strictement inchangé à 90s).
_SCRIPTED_TIMEOUT = 180
_ANALYSIS_MEMORY = "2g"
_ANALYSIS_PIDS_LIMIT = "256"
CAPTURE_MEMORY = "4g"          # session interactive (broker/sessions.py)
CAPTURE_PIDS_LIMIT = "512"
# Une capture jetable tient dans 2 Gio (pic mesuré : 1,2 Gio sur des pages réelles
# lourdes). Le plafond compte double depuis que plusieurs tournent à la fois : c'est
# ce qu'UNE page hostile peut prendre à l'hôte.
_JOB_CAPTURE_MEMORY = "2g"
_BATCH_MEMORY = "4g"
# 16 pages dans 512 processus faisaient tomber le navigateur (mesuré).
_BATCH_PIDS_LIMIT = "2048"
_BATCH_TIMEOUT = 100


def _cpu_limit(cores: int = 2) -> str:
    """Cœurs qu'un conteneur de job peut occuper. Une page qui mine ne doit pas
    affamer les captures voisines ; deux suffisent à un navigateur, quatre à un lot
    (à deux, huit vraies pages passaient de 34 à 47 s). Docker refuse une valeur
    supérieure au nombre de cœurs de l'hôte."""
    return str(min(cores, os.cpu_count() or 1))


def _proxy_env() -> list[str]:
    out: list[str] = []
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        if os.environ.get(k):
            out += ["-e", f"{k}={os.environ[k]}"]
    return out


def egress_policy_env() -> list[str]:
    """Propage la POLITIQUE egress du broker au conteneur runner réseau-ON, pour
    que la configuration soit cohérente de bout en bout : le garde egress
    (`OCULAR_EGRESS_GUARD`, défaut ON) et surtout le mode STRICT
    (`OCULAR_REQUIRE_EGRESS_GUARD`) sont lus DANS le runner — sans ce forwarding,
    poser le mode strict côté broker/compose n'aurait aucun effet sur le runner.
    Seules ces deux variables (booléennes, sûres) sont transmises."""
    out: list[str] = []
    for k in ("OCULAR_EGRESS_GUARD", "OCULAR_REQUIRE_EGRESS_GUARD"):
        v = os.environ.get(k)
        if v is not None:
            out += ["-e", f"{k}={v}"]
    return out


def observe_env() -> list[str]:
    """Propage au runner la durée d'observation d'une page (cf.
    `ocular_settings.capture_observe_seconds`), qui n'est lue que là-bas."""
    out: list[str] = []
    for k in ("OCULAR_CAPTURE_OBSERVE_S", "OCULAR_CAPTURE_OBSERVE_MAX_S"):
        v = os.environ.get(k)
        if v is not None:
            out += ["-e", f"{k}={v}"]
    return out


def read_cap_env() -> list[str]:
    """Propage les PLAFONDS DE LECTURE au conteneur qui PRODUIT la réponse.

    L'invariant « plafond de lecture ≥ budget de la source » se vérifie dans
    `engine.limits.resolve`, qui a besoin des DEUX valeurs. Le budget de la
    source est lu dans le conteneur de session ; le plafond de lecture est celui
    du web. Sans ce forwarding, la session réconcilie contre le DÉFAUT du web au
    lieu de sa valeur réelle : un opérateur qui serre le plafond de lecture côté
    web verrait la session continuer à produire au-dessus, et chaque appel
    échouerait. Le sens inverse (session desserrée) est déjà couvert, la source
    étant ramenée sous ce qu'elle croit lisible."""
    out: list[str] = []
    for k in ("OCULAR_MAX_INTERNAL_JSON_BYTES", "OCULAR_MAX_INTERNAL_CAPTURE_BYTES"):
        v = os.environ.get(k)
        if v is not None:
            out += ["-e", f"{k}={v}"]
    return out


# Alias rétro-compat : le stockage d'artefacts vit désormais dans
# `engine.artifacts.store_blobs` (module neutre, sans Docker/subprocess),
# réutilisé tel quel par `web.app` pour la capture de session interactive —
# aucune duplication de la logique anti-traversal entre broker et web.
_store_blobs = store_blobs


# Un wrapper hostile pèse jusqu'à ~130 Mio (DOM et écrans au plafond, en base64), et
# quelques fois plus une fois désérialisé. Un seul à la fois en mémoire : le broker
# tient dans son plafond quel que soit le nombre de captures parallèles.
_PARSE_LOCK = threading.Lock()


def _parse_and_store(stdout: str | bytes, artifacts_dir: str) -> str:
    return _store_wrapper(json.loads(stdout), artifacts_dir)


def _store_wrapper(wrapper: dict[str, Any], artifacts_dir: str) -> str:
    _store_blobs(wrapper.get("blobs", {}), artifacts_dir)
    result = wrapper["result"]
    # Le runner journalise déjà « résultat tronqué … », mais sur STDERR — que
    # `run_job` capture puis JETTE quand `returncode == 0` (stderr n'est lu qu'en
    # cas d'échec). Pour un job qui réussit, ce WARNING n'atteignait donc
    # personne, et le marqueur restait un champ JSON que rien ne lisait. Ici,
    # c'est le seul point du broker qui voit le résultat : un résultat amputé
    # doit laisser une trace côté exploitant, pas seulement dans le payload.
    truncation = result.get("truncation") or {}
    if any(truncation.values()):
        log.warning(
            "résultat tronqué à la réception job_id=%s %s",
            result.get("job_id"),
            " ".join(f"{k}={v}" for k, v in sorted(truncation.items()) if v),
        )
    result_json = json.dumps(result)              # résultat léger, sans blobs
    # Le runner s'impose déjà ce budget ; le double laisse passer un délestage
    # incomplet. Au-delà, ce n'est plus notre runner qui parle.
    if len(result_json) > 2 * source_budget("capture"):
        raise ValueError("résultat hors plafond")
    return result_json


def _text(value: Any) -> Optional[str]:
    """Un événement ne porte que des valeurs simples : une liste ou un objet, sorti d'un
    runner compromis, échapperait à la borne de taille du journal."""
    return value if isinstance(value, str) else None


def read_outcome(result_json: str) -> dict[str, Any]:
    """Conclusion d'un résultat, en quelques champs : ce qu'un événement en dit."""
    with _PARSE_LOCK:
        result = json.loads(result_json)
        if result.get("status") == "error":
            return {"status": "error", "error": _text(result.get("error")), "code": _text(result.get("code"))}
        triage = result.get("triage") or {}
        score = triage.get("score")
        return {"status": "done", "verdict": _text(result.get("verdict")),
                "score": score if isinstance(score, (int, float)) else None, "band": _text(triage.get("band")),
                "final_url": _text((result.get("dom") or {}).get("final_url"))}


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
    with _PARSE_LOCK:
        result = OcularResult.model_validate_json(result_json)
        result.dom.domains = domains
        result.triage = compute_triage(
            result.static_findings, verdict=result.verdict,
            network=[n.model_dump() for n in result.network],
            console=[c.model_dump() for c in result.console],
            dom=result.dom, downloads=result.downloads,
        )
        return result.model_dump_json()


def base_hardening(name: str, rm: bool = True) -> list[str]:
    """Flags de durcissement communs à tous les conteneurs lancés par le
    broker (jobs jetables ET sessions interactives détachées) : nommage,
    aucune capability, no-new-privileges, rootfs read-only, utilisateur
    non-root. `rm=False` pour les conteneurs détachés persistants (sessions),
    dont le cycle de vie est géré explicitement (kill puis rm -f). Les
    specifics (network/seccomp/mémoire/tmpfs/proxy/image/args) restent
    composés par les appelants (`build_docker_args`, `build_session_args`)."""
    flags: list[str] = []
    if rm:
        flags.append("--rm")
    flags += [
        "--name", name,
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only",
        "--user", "10001:10001",
    ]
    return flags


def _recon_args(name: str, memory: str, pids: str, cores: int = 2) -> list[str]:
    """Options d'un conteneur recon jetable, image comprise."""
    return [
        *base_hardening(name),
        "--security-opt", f"seccomp={RECON_SECCOMP}",
        "--tmpfs", "/work:size=512m,mode=1777",
        "--tmpfs", "/tmp:size=64m,mode=1777",
        "--memory", memory, "--memory-swap", memory,
        "--cpus", _cpu_limit(cores),
        "--pids-limit", pids,
        *_proxy_env(),
        *egress_policy_env(),   # OCULAR_EGRESS_GUARD / _REQUIRE_EGRESS_GUARD
        *observe_env(),
        _RECON_IMAGE,
    ]


def build_docker_args(job: Job) -> list[str]:
    if job.profile == "analysis":
        return [
            "docker", "run", "-i",
            *base_hardening(f"ocular-job-{job.job_id}"),
            "--network", "none",
            "--security-opt", f"seccomp={_SECCOMP}",
            "--tmpfs", "/work:size=256m,mode=1777",
            "--memory", _ANALYSIS_MEMORY, "--memory-swap", _ANALYSIS_MEMORY,
            "--cpus", _cpu_limit(),
            "--pids-limit", _ANALYSIS_PIDS_LIMIT,
            _IMAGE,
            "--job-id", job.job_id,
        ]
    if job.profile == "capture":
        # Réseau ON (recon a besoin d'Internet) mais durci : pas de docker.sock,
        # pas de host-network, non-root, cap-drop ALL, seccomp dédié, read-only+tmpfs.
        # Chemin scripté (3c) : job.steps non vide -> stdin interactif (-i) requis
        # pour que le conteneur lise {url, steps} sur stdin (cf. scripted_stdin) ;
        # les steps ne sont JAMAIS ajoutés aux args (donc absents de docker inspect).
        # Sans steps -> chemin 3a strictement inchangé (pas de -i).
        scripted = bool(job.steps)
        return [
            "docker", "run",
            *(["-i"] if scripted else []),
            *_recon_args(f"ocular-job-{job.job_id}", _JOB_CAPTURE_MEMORY, CAPTURE_PIDS_LIMIT),
            "--url", job.url or "",
        ]
    raise ValueError(f"profil non géré: {job.profile}")


def scripted_stdin(job: Job) -> bytes:
    """Payload stdin JSON du chemin capture scripté (3c) : {url, steps}.
    Jamais passé par env/argument CLI (pas de fuite dans `docker inspect`)."""
    return json.dumps({"url": job.url or "", "steps": job.steps}).encode()


def run_job(job: Job) -> str:
    log.info("runner launch job_id=%s profile=%s", job.job_id, job.profile)
    if job.profile == "capture":
        log.warning("capture job job_id=%s : IP exposée (proxy=%s)",
                    job.job_id, bool(_proxy_env()))
    started = time.monotonic()
    if job.profile == "analysis":
        stdin = (job.html or "").encode()
    elif job.profile == "capture" and job.steps:
        stdin = scripted_stdin(job)
    else:
        stdin = None
    if job.profile == "analysis":
        timeout = _ANALYSIS_TIMEOUT
    elif job.profile == "capture" and job.steps:
        # Chemin scripté (3c) : cf. docstring de `_SCRIPTED_TIMEOUT`.
        timeout = _SCRIPTED_TIMEOUT
    else:
        # Chemin capture 3a (sans steps) : strictement inchangé.
        timeout = _CAPTURE_TIMEOUT
    with tempfile.TemporaryFile(dir=_spool_dir()) as out:
        returncode, stderr = _run_container(build_docker_args(job), f"ocular-job-{job.job_id}", stdin, timeout, out)
        duration_ms = int((time.monotonic() - started) * 1000)
        if returncode is None:
            log.error("runner timeout job_id=%s duration_ms=%d", job.job_id, duration_ms)
            raise RuntimeError(f"runner timeout (job {job.job_id})")
        if returncode != 0:
            log.error("runner failed job_id=%s duration_ms=%d", job.job_id, duration_ms)
            raise RuntimeError(f"runner a échoué: {stderr.decode(errors='replace')[:500]}")
        log.info("runner done job_id=%s duration_ms=%d", job.job_id, duration_ms)
        with _PARSE_LOCK:
            out.seek(0)
            result_json = _parse_and_store(out.read(), _ARTIFACTS_DIR)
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

    def __init__(self, name: str, files: list[IO[bytes]], cap: int, interval: float = 0.5) -> None:
        self._name, self._files, self._cap, self._interval = name, files, cap, interval
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)
        self.exceeded = False

    def _size(self) -> int:
        return sum(os.fstat(f.fileno()).st_size for f in self._files)

    def _watch(self) -> None:
        while not self._done.wait(self._interval):
            if self._size() > self._cap:
                _kill(self._name)
                return

    def __enter__(self) -> _OutputWatch:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._done.set()
        self._thread.join()
        # Relu à la fin : une rafale entre deux relevés compte aussi.
        self.exceeded = self._size() > self._cap


def _kill(name: str) -> None:
    subprocess.run(["docker", "kill", name], capture_output=True, check=False)


def _run_container(args: list[str], name: str, stdin: bytes | None, timeout: int,
                   out: IO[bytes], jobs: int = 1) -> tuple[int | None, bytes]:
    """`(code retour, début de stderr)`, code `None` si le conteneur a été tué au
    timeout. Ce qu'il avait déjà écrit dans `out` y reste. Une sortie trop grosse
    lève : rien de ce qu'elle contient n'est digne de foi."""
    with tempfile.TemporaryFile(dir=_spool_dir()) as err:
        with _OutputWatch(name, [out, err], jobs * _MAX_JOB_OUTPUT) as watch:
            try:
                returncode: int | None = subprocess.run(
                    args, input=stdin, stdout=out, stderr=err, timeout=timeout).returncode
            except subprocess.TimeoutExpired:
                _kill(name)
                returncode = None
        if watch.exceeded:
            log.error("runner output over cap container=%s", name)
            raise RuntimeError("runner a échoué: sortie hors plafond")
        err.seek(0)
        return returncode, err.read(4096)


def _read_batch_line(out: IO[bytes], urls: dict[str, str], results: dict[str, str]) -> bool:
    """Ajoute à `results` le job de la ligne suivante ; `False` à la fin. Ligne et
    objets sont libérés au retour : jamais plus d'un job en mémoire."""
    with _PARSE_LOCK:
        line = out.readline(_MAX_JOB_OUTPUT + 1)
        if len(line) > _MAX_JOB_OUTPUT:
            raise RuntimeError("runner a échoué: sortie hors plafond")
        with contextlib.suppress(ValueError, KeyError, TypeError):   # ligne coupée par la mort du conteneur
            wrapper = json.loads(line)
            job_id = wrapper["job_id"]
            # Le conteneur a exécuté des pages hostiles : il ne répond que pour
            # les jobs qu'on lui a confiés, une fois, et pour l'URL demandée.
            if job_id in urls and job_id not in results and wrapper["result"]["target"] == urls[job_id]:
                results[job_id] = _store_wrapper(wrapper, _ARTIFACTS_DIR)
        return bool(line)


def run_batch(jobs: list[Job]) -> dict[str, str]:
    """Captures de plusieurs jobs dans UN navigateur : `{job_id: résultat}`.

    Un job ABSENT du retour n'a pas de résultat fiable (page qui exige son propre
    navigateur, navigateur tombé, délai dépassé) : à l'appelant de le rejouer seul.
    Les résultats sortis avant une panne sont gardés."""
    name = f"ocular-job-lot-{jobs[0].job_id}"
    urls = {job.job_id: job.url or "" for job in jobs}
    stdin = json.dumps({"jobs": [{"job_id": j, "url": u} for j, u in urls.items()]}).encode()
    args = ["docker", "run", "-i", *_recon_args(name, _BATCH_MEMORY, _BATCH_PIDS_LIMIT, cores=4), "--batch"]
    log.warning("capture batch jobs=%d : IP exposée (proxy=%s)", len(jobs), bool(_proxy_env()))
    started = time.monotonic()
    results: dict[str, str] = {}
    with tempfile.TemporaryFile(dir=_spool_dir()) as out:
        returncode, _ = _run_container(args, name, stdin, _BATCH_TIMEOUT, out, jobs=len(jobs))
        out.seek(0)
        while _read_batch_line(out, urls, results):
            pass
    log.info("runner batch done jobs=%d results=%d rc=%s duration_ms=%d", len(jobs), len(results),
             returncode, int((time.monotonic() - started) * 1000))
    if domain_intel_enabled():
        results = {job_id: enrich_domains(result) for job_id, result in results.items()}
    return results


def sweep_job_containers() -> int:
    """Tue les conteneurs de job laissés par un broker précédent. Leur résultat
    n'a plus de lecteur, et ils occupent la mémoire que `capacity` croit libre."""
    ps = subprocess.run(["docker", "ps", "-aq", "--filter", "name=^/?ocular-job-"],
                        capture_output=True, text=True, check=False, timeout=15)
    ids = ps.stdout.split() if ps.returncode == 0 else []
    if ids:
        subprocess.run(["docker", "rm", "-f", *ids], capture_output=True, check=False, timeout=30)
        log.info("stale job containers removed count=%d", len(ids))
    return len(ids)


run_analysis_job = run_job  # rétro-compat pour les tests/imports existants
