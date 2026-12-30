# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Conteneurs de JOB : composition des commandes, exécution, ménage."""
from __future__ import annotations

import contextlib
import hashlib
import os
import select
import socket
import subprocess
import threading
from typing import Optional

from ocular_logging import get_logger
from ocular_settings import (
    egress_guard_enabled,
    egress_volume,
    light_pages_per_browser,
    max_parallel_jobs,
    runner_runtime,
    yara_volume,
)

log = get_logger("sandbox.containers")

JOB_PREFIX = "ocular-job-"
_ANALYSIS_IMAGE = "ocular-runner-analysis:latest"
_RECON_IMAGE = "ocular-runner-recon:latest"
_ANALYSIS_SECCOMP = "schemas/seccomp-analysis.json"
RECON_SECCOMP = "schemas/seccomp-recon.json"

# Échéance de chaque type de job, en secondes. `scripted` : le runner s'arrête de
# lui-même à 120 s et rend un résultat PARTIEL ; tué avant, il ne rendrait rien. La
# marge couvre le démarrage du navigateur et la lecture finale du DOM.
TIMEOUTS = {"analysis": 60, "capture": 90, "scripted": 180, "batch": 100, "light": 100}

_ANALYSIS_MEMORY = "2g"
_ANALYSIS_PIDS_LIMIT = "256"
CAPTURE_MEMORY = "4g"          # session interactive (`sandbox.sessions`)
CAPTURE_PIDS_LIMIT = "512"
# Une capture jetable tient dans 2 Gio (pic mesuré : 1,2 Gio sur des pages réelles
# lourdes). Le plafond compte double depuis que plusieurs tournent à la fois : c'est
# ce qu'UNE page hostile peut prendre à l'hôte.
_JOB_CAPTURE_MEMORY = "2g"
_BATCH_MEMORY = "4g"
# 16 pages dans 512 processus faisaient tomber le navigateur (mesuré).
_BATCH_PIDS_LIMIT = "2048"

_RUNNER_UID = 10001
# Où le conteneur trouve le filtre de sortie (cf. `engine.egress_service`).
_EGRESS_DIR = "/run/ocular-egress"
_YARA_DIR = "/yara-rules"         # lu par `engine.yara_scan`
_TIMEOUT_CLEANUP = 30.0


def _cpu_limit(cores: int = 2) -> str:
    """Cœurs qu'un conteneur de job peut occuper. Une page qui mine ne doit pas
    affamer les captures voisines ; deux suffisent à un navigateur, quatre à un lot
    (à deux, huit vraies pages passaient de 34 à 47 s). Docker refuse une valeur
    supérieure au nombre de cœurs de l'hôte."""
    return str(min(cores, os.cpu_count() or 1))


def forward_env(*names: str) -> list[str]:
    """`-e NOM=valeur` pour chaque variable POSÉE dans ce service. Les runners lisent
    ces réglages chez eux : non transmis, ils n'auraient aucun effet."""
    out: list[str] = []
    for name in names:
        value = os.environ.get(name)
        if value is not None:
            out += ["-e", f"{name}={value}"]
    return out


def _proxy_env() -> list[str]:
    return forward_env(*(n for n in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
                          if os.environ.get(n)))


def egress_policy_env() -> list[str]:
    return forward_env("OCULAR_EGRESS_GUARD", "OCULAR_REQUIRE_EGRESS_GUARD", "OCULAR_EGRESS_DENY")


def _observe_env() -> list[str]:
    return forward_env("OCULAR_CAPTURE_OBSERVE_S", "OCULAR_CAPTURE_OBSERVE_MAX_S")


def isolated_egress() -> bool:
    """Les runners sortent-ils par le filtre EXTÉRIEUR (`OCULAR_EGRESS_VOLUME`) ?

    Sinon le filtre tourne dans leur propre conteneur : il retient une page, pas un
    navigateur compromis, qui ouvrirait une connexion directe à côté. Un exploitant
    qui coupe le filtre (labo) garde l'accès direct qu'il a demandé."""
    return bool(egress_volume()) and egress_guard_enabled()


def egress_mount() -> list[str]:
    return [
        "--mount", f"type=volume,src={egress_volume()},dst={_EGRESS_DIR},readonly,volume-nocopy",
        "-e", f"OCULAR_EGRESS_SOCKET={_EGRESS_DIR}/proxy.sock",
    ]


def _network_args() -> list[str]:
    """Aucune interface réseau quand le filtre est dehors ; réseau Docker par défaut
    sinon."""
    return ["--network", "none", *egress_mount()] if isolated_egress() else _proxy_env()


def _runner_gid(name: str) -> int:
    """Groupe propre à un conteneur. C'est ainsi que le filtre de sortie, commun à
    tous, distingue qui l'appelle : le noyau atteste le groupe, le conteneur ne peut
    pas en changer. Une collision ne fait que partager un quota."""
    return 20000 + int.from_bytes(hashlib.sha256(name.encode()).digest()[:4], "big") % 40000


def base_hardening(name: str, rm: bool = True) -> list[str]:
    """Durcissement commun aux jobs et aux sessions. `rm=False` pour les sessions,
    retirées explicitement."""
    gid = _runner_gid(name) if isolated_egress() else _RUNNER_UID
    runtime = runner_runtime()
    return [
        *(["--rm"] if rm else []),
        *(["--runtime", runtime] if runtime else []),
        "--name", name,
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only",
        "--user", f"{_RUNNER_UID}:{gid}",
        *(["--mount", f"type=volume,src={yara_volume()},dst={_YARA_DIR},readonly,volume-nocopy"]
          if yara_volume() else []),
    ]


def recon_args(name: str, memory: str, pids: str, cores: int = 2,
               image: tuple[str, ...] = (_RECON_IMAGE,)) -> list[str]:
    """Options d'un conteneur de capture jetable, image comprise."""
    return [
        *base_hardening(name),
        *_network_args(),
        "--security-opt", f"seccomp={RECON_SECCOMP}",
        "--tmpfs", "/work:size=512m,mode=1777",
        "--tmpfs", "/tmp:size=64m,mode=1777",
        "--memory", memory, "--memory-swap", memory,
        "--cpus", _cpu_limit(cores),
        "--pids-limit", pids,
        *egress_policy_env(),
        *_observe_env(),
        *image,
    ]


def job_args(kind: str, job_id: str, url: str = "") -> list[str]:
    """Commande complète d'un job. HTML, étapes de script et lots passent par l'entrée
    standard, jamais ici : `docker inspect` les montrerait."""
    name = JOB_PREFIX + job_id
    if kind == "analysis":
        return [
            "docker", "run", "-i",
            *base_hardening(name),
            "--network", "none",
            "--security-opt", f"seccomp={_ANALYSIS_SECCOMP}",
            "--tmpfs", "/work:size=256m,mode=1777",
            "--memory", _ANALYSIS_MEMORY, "--memory-swap", _ANALYSIS_MEMORY,
            "--cpus", _cpu_limit(),
            "--pids-limit", _ANALYSIS_PIDS_LIMIT,
            *_observe_env(),
            _ANALYSIS_IMAGE,
            "--job-id", job_id,
        ]
    if kind == "batch":
        return ["docker", "run", "-i",
                *recon_args(name, _BATCH_MEMORY, _BATCH_PIDS_LIMIT, cores=4), "--batch"]
    if kind == "light":
        if not isolated_egress():
            # Chromium n'a pas ici son propre bac à sable (cf. `runner_recon.light`) :
            # compromis, il ne doit trouver aucun réseau.
            raise ValueError("le mode léger exige le filtre de sortie extérieur")
        memory, cores = ("3g", 4) if light_pages_per_browser() > 1 else ("2g", 2)
        return ["docker", "run", "-i",
                *recon_args(name, memory, _BATCH_PIDS_LIMIT, cores=cores,
                            image=("--entrypoint", "python", _ANALYSIS_IMAGE)), "-m", "runner_recon.light"]
    if kind in ("capture", "scripted"):
        # `-i` : le conteneur ne lit son entrée que si elle est attachée, et c'est là
        # qu'un job scripté trouve ses étapes.
        return ["docker", "run", *(["-i"] if kind == "scripted" else []),
                *recon_args(name, _JOB_CAPTURE_MEMORY, CAPTURE_PIDS_LIMIT), "--url", url]
    raise ValueError(f"type de job non géré: {kind}")


def _execute(args: list[str], stdin: int, stdout: int, stderr: int, timeout: float,
             requester: Optional[socket.socket] = None) -> Optional[int]:
    """Code retour, ou `None` si l'échéance est passée ou si le demandeur a raccroché
    (broker mort : plus personne ne lira ce résultat)."""
    with subprocess.Popen(args, stdin=stdin, stdout=stdout, stderr=stderr) as proc:
        exited = os.pidfd_open(proc.pid)
        try:
            watched = select.poll()
            watched.register(exited, select.POLLIN)
            if requester is not None:
                watched.register(requester, select.POLLIN)
            events = dict(watched.poll(timeout * 1000))
        finally:
            os.close(exited)
        if exited in events:
            return proc.wait()
        proc.kill()
        return None


# Le demandeur se borne déjà ; ici, c'est un broker compromis qu'on borne. Autant que le
# broker en lance au plus (`broker.capacity`).
_MAX_JOBS = max_parallel_jobs() or 32
_JOB_SLOTS = threading.BoundedSemaphore(_MAX_JOBS)
# Le temps que se retirent les conteneurs d'un broker qui vient de redémarrer.
_SLOT_WAIT = 45.0


class Full(RuntimeError):
    """Plafond de conteneurs atteint."""


def run_job(kind: str, job_id: str, url: str, stdin: int, stdout: int, stderr: int,
            requester: Optional[socket.socket] = None) -> Optional[int]:
    """Lance un job et attend sa fin. Les trois flux sont des descripteurs fournis par
    le broker : ce que dit le conteneur ne passe jamais par ce processus."""
    args = job_args(kind, job_id, url)
    if not _JOB_SLOTS.acquire(timeout=_SLOT_WAIT):
        raise Full(f"{_MAX_JOBS} jobs déjà en cours")
    try:
        returncode = _execute(args, stdin, stdout, stderr, TIMEOUTS[kind], requester)
        if returncode is None or returncode < 0:    # négatif : client Docker tué, pas le conteneur
            kill_job(job_id)
        return returncode
    finally:
        _JOB_SLOTS.release()


def kill_job(job_id: str) -> None:
    _remove([JOB_PREFIX + job_id])


def _remove(containers: list[str]) -> None:
    """`rm -f` et non `kill` : un conteneur créé mais pas encore démarré resterait."""
    with contextlib.suppress(subprocess.TimeoutExpired):
        subprocess.run(["docker", "rm", "-f", *containers], capture_output=True, check=False,
                       timeout=_TIMEOUT_CLEANUP)


def sweep_jobs() -> int:
    """Retire les conteneurs de job laissés par un arrêt brutal. Leur résultat n'a plus
    de lecteur, et ils occupent la mémoire que le broker croit libre."""
    ps = subprocess.run(["docker", "ps", "-aq", "--filter", f"name=^/?{JOB_PREFIX}"],
                        capture_output=True, text=True, check=False, timeout=_TIMEOUT_CLEANUP)
    ids = ps.stdout.split() if ps.returncode == 0 else []
    if ids:
        _remove(ids)
        log.info("stale job containers removed count=%d", len(ids))
    return len(ids)
