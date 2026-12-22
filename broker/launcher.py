# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import json
import os
import subprocess
import time
from itertools import zip_longest
from urllib.parse import urljoin

from bus.queue import Job
from engine import domain_intel
from engine.artifacts import store_blobs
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
CAPTURE_MEMORY = "4g"
CAPTURE_PIDS_LIMIT = "512"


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


def _parse_and_store(stdout: str, artifacts_dir: str) -> str:
    wrapper = json.loads(stdout)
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
    return json.dumps(result)                     # résultat léger, sans blobs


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
        result = OcularResult.model_validate_json(result_json)
    except Exception:  # noqa: BLE001 - le résultat brut reste la référence
        return result_json
    urls = _urls_to_identify(result)
    if not domain_intel.chain_domains(urls):
        return result_json
    result.dom.domains = lookup_chain(urls)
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


def build_docker_args(job: Job) -> list[str]:
    if job.profile == "analysis":
        return [
            "docker", "run", "-i",
            *base_hardening(f"ocular-job-{job.job_id}"),
            "--network", "none",
            "--security-opt", f"seccomp={_SECCOMP}",
            "--tmpfs", "/work:size=256m,mode=1777",
            "--memory", _ANALYSIS_MEMORY,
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
            *base_hardening(f"ocular-job-{job.job_id}"),
            "--security-opt", f"seccomp={RECON_SECCOMP}",
            "--tmpfs", "/work:size=512m,mode=1777",
            "--tmpfs", "/tmp:size=64m,mode=1777",
            "--memory", CAPTURE_MEMORY,
            "--pids-limit", CAPTURE_PIDS_LIMIT,
            *_proxy_env(),
            *egress_policy_env(),   # OCULAR_EGRESS_GUARD / _REQUIRE_EGRESS_GUARD
            *observe_env(),
            _RECON_IMAGE,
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
    try:
        proc = subprocess.run(
            build_docker_args(job),
            input=stdin,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", f"ocular-job-{job.job_id}"],
                       capture_output=True, check=False)
        log.error("runner timeout job_id=%s duration_ms=%d",
                   job.job_id, int((time.monotonic() - started) * 1000))
        raise RuntimeError(f"runner timeout (job {job.job_id})")
    duration_ms = int((time.monotonic() - started) * 1000)
    if proc.returncode != 0:
        log.error("runner failed job_id=%s duration_ms=%d", job.job_id, duration_ms)
        raise RuntimeError(f"runner a échoué: {proc.stderr.decode()[:500]}")
    log.info("runner done job_id=%s duration_ms=%d", job.job_id, duration_ms)
    result_json = _parse_and_store(proc.stdout.decode(), _ARTIFACTS_DIR)
    if job.profile == "capture" and domain_intel_enabled():
        result_json = enrich_domains(result_json)
    return result_json


run_analysis_job = run_job  # rétro-compat pour les tests/imports existants
