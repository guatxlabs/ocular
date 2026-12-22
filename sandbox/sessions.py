# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Conteneurs et réseaux de SESSION interactive.

Une session a son propre réseau Docker : un conteneur compromis n'a aucune route vers
celui d'une autre. Le conteneur web y est attaché, pour l'écran et le pilotage ; aucun
port n'est publié sur l'hôte."""
from __future__ import annotations

import contextlib
import subprocess
import threading
from collections.abc import Iterator

from ocular_logging import get_logger
from ocular_settings import max_sessions, session_screen, web_container
from sandbox.containers import (
    CAPTURE_MEMORY,
    CAPTURE_PIDS_LIMIT,
    RECON_SECCOMP,
    Full,
    base_hardening,
    egress_mount,
    egress_policy_env,
    forward_env,
    isolated_egress,
)

log = get_logger("sandbox.sessions")

# Sans borne, un démon Docker coincé (containerd bloqué, disque plein) figerait
# l'appelant pour toujours. Un dépassement est traité comme un échec ordinaire.
_TIMEOUT_NET = 15.0
_TIMEOUT_CONTAINER = 30.0
_TIMEOUT_RETURNCODE = 124  # convention `timeout(1)`

_SESSION_IMAGE = "ocular-runner-recon-vnc:latest"
CONTAINER_PREFIX = "ocular-sess-"
NET_PREFIX = "ocular-sess-net-"

# Réseau sans route vers l'extérieur. `isolated` retire aussi l'adresse de l'HÔTE sur
# ce réseau : sans lui, la session joint les services qui y écoutent (mesuré).
_INTERNAL = ["--internal"]
_WITHOUT_HOST = ["-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated"]


def _run(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    """Best-effort : ne lève ni sur un échec, ni sur un dépassement."""
    try:
        return subprocess.run(args, capture_output=True, text=True, errors="replace",
                              check=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        log.warning("commande conteneur expirée timeout=%ss cmd=%s", timeout, " ".join(args[:3]))
        return subprocess.CompletedProcess(args, _TIMEOUT_RETURNCODE, "", "délai dépassé")


def session_name(session_id: str) -> str:
    return CONTAINER_PREFIX + session_id


def session_net(session_id: str) -> str:
    return NET_PREFIX + session_id


def session_args(session_id: str, secret: str = "") -> list[str]:
    """Conteneur DÉTACHÉ, retiré explicitement par `stop`. `secret` : exigé par le
    serveur de session sur chaque commande ; seul le web le connaît."""
    return [
        "docker", "run", "-d",
        *base_hardening(session_name(session_id), rm=False),
        "--network", session_net(session_id),
        *(egress_mount() if isolated_egress() else []),
        "--security-opt", f"seccomp={RECON_SECCOMP}",
        "--tmpfs", "/work:size=512m,mode=1777",
        "--tmpfs", "/tmp:size=64m,mode=1777",
        "--memory", CAPTURE_MEMORY, "--memory-swap", CAPTURE_MEMORY,   # pas de swap en plus
        "--pids-limit", CAPTURE_PIDS_LIMIT,
        "-e", f"OCULAR_SESSION_SECRET={secret}",
        "-e", f"OCULAR_SESSION_SCREEN={session_screen()}",
        *egress_policy_env(),
        # Plafonds de LECTURE du web : la session y accorde sa propre production
        # (cf. `engine.limits.resolve`), sinon ses réponses seraient refusées.
        *forward_env("OCULAR_MAX_INTERNAL_JSON_BYTES", "OCULAR_MAX_INTERNAL_CAPTURE_BYTES"),
        _SESSION_IMAGE,
    ]


def warn_if_host_reachable() -> None:
    """Certains Docker d'avant la version 28 IGNORENT l'option `isolated` sans erreur :
    sans ce contrôle, rien ne dirait que les sessions voient l'hôte."""
    version = _run(["docker", "version", "--format", "{{.Server.Version}}"], _TIMEOUT_NET).stdout.strip()
    major = version.partition(".")[0]
    if isolated_egress() and major.isdigit() and int(major) < 28:
        log.warning("Docker %s : l'hôte reste joignable depuis une session (Docker 28 requis)", version)


def _create_network(net: str) -> None:
    """`isolated` n'existe pas avant Docker 28 : on se rabat alors sur un réseau interne
    simple, toujours sans Internet, en le disant."""
    options = [[*_INTERNAL, *_WITHOUT_HOST], _INTERNAL] if isolated_egress() else [[]]
    for attempt in options:
        created = _run(["docker", "network", "create", *attempt, net], _TIMEOUT_NET)
        if created.returncode == 0:
            if attempt is not options[0]:
                log.warning("session network net=%s : l'hôte y reste joignable (Docker 28 requis)", net)
            return
        # Tout autre échec est passager : se rabattre laisserait l'hôte joignable pour rien.
        if "gateway" not in created.stderr.lower():
            break
    if "already exists" in created.stderr:
        return
    log.warning("session network create failed net=%s stderr=%s "
                "(pool d'adresses Docker épuisé ? cf. default-address-pools)", net, created.stderr[:200])


_LAUNCHING: set[str] = set()
_LAUNCHING_LOCK = threading.Lock()


@contextlib.contextmanager
def _place(session_id: str) -> Iterator[None]:
    """Une place parmi `OCULAR_MAX_SESSIONS`. Le web la compte déjà ; ici, on borne un
    broker compromis : chaque session retient jusqu'à 4 Gio, et un sous-réseau d'un pool
    que Docker partage avec tout l'hôte."""
    limit = max_sessions()
    with _LAUNCHING_LOCK:
        left = existing()
        others = {*left["containers"], *left["networks"], *_LAUNCHING} - {session_id}
        if limit and len(others) >= limit:
            raise Full(f"{limit} sessions déjà en cours")
        _LAUNCHING.add(session_id)
    try:
        yield
    finally:
        with _LAUNCHING_LOCK:
            _LAUNCHING.discard(session_id)


def launch(session_id: str, secret: str = "") -> str:
    """Lance une session et rend le nom de son conteneur. Lève si le plafond est atteint.

    ORDRE contraignant : réseau, conteneur, puis attache du web. Quand le broker
    publie la session, le web est déjà sur son réseau et la résout par son nom.

    Best-effort : le nom est rendu même si une commande échoue, c'est le contrôle de
    santé du web qui décide de l'état réel."""
    with _place(session_id):
        return _launch(session_id, secret)


def _launch(session_id: str, secret: str) -> str:
    name, net = session_name(session_id), session_net(session_id)
    log.info("session launch session_id=%s net=%s", session_id, net)  # jamais le secret
    _create_network(net)
    started = _run(session_args(session_id, secret), _TIMEOUT_CONTAINER)
    if started.returncode != 0:
        log.warning("session launch failed session_id=%s returncode=%s stderr=%s",
                    session_id, started.returncode, started.stderr[:200])
    web = web_container()
    attached = _run(["docker", "network", "connect", net, web], _TIMEOUT_NET)
    if attached.returncode != 0:
        log.warning("session network connect failed session_id=%s net=%s web=%s stderr=%s",
                    session_id, net, web, attached.stderr[:200])
    return name


def stop(session_id: str) -> None:
    """Retire le conteneur PUIS le réseau : Docker refuse de supprimer un réseau
    occupé. Ne lève pas si l'un ou l'autre a déjà disparu."""
    net = session_net(session_id)
    _run(["docker", "rm", "-f", session_name(session_id)], _TIMEOUT_CONTAINER)
    _run(["docker", "network", "disconnect", "-f", net, web_container()], _TIMEOUT_NET)
    _run(["docker", "network", "rm", net], _TIMEOUT_NET)


def _listed(args: list[str], prefix: str) -> list[str]:
    """Identifiants de session tirés d'une liste Docker. Le filtre `name=` de Docker
    cherche une SOUS-CHAÎNE : sans le contrôle du préfixe, on toucherait à ce qui
    appartient à d'autres."""
    listed = _run([*args, "--filter", f"name={prefix}"], _TIMEOUT_NET)
    names = listed.stdout.split() if listed.returncode == 0 else []
    return [name[len(prefix):] for name in names if name.startswith(prefix)]


def existing() -> dict[str, list[str]]:
    """Sessions qui ont encore un conteneur, et sessions qui ont encore un réseau. Les
    deux listes sont indépendantes : un réseau orphelin retient un sous-réseau d'un
    pool FINI, même quand son conteneur a disparu."""
    return {
        "containers": _listed(["docker", "ps", "-a", "--format", "{{.Names}}"], CONTAINER_PREFIX),
        "networks": _listed(["docker", "network", "ls", "--format", "{{.Name}}"], NET_PREFIX),
    }
