# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

from bus.queue import RESULT_PREFIX
from ocular_logging import get_logger
from sandbox import client as sandbox
from sandbox.sessions import CONTAINER_PREFIX

log = get_logger("broker.sessions")


def launch_session(session_id: str, secret: str = "") -> str:
    """Démarre une session et rend le nom de son conteneur."""
    return sandbox.launch_session(session_id, secret)


def stop_session(session_id: str) -> None:
    """Retire le conteneur et le réseau d'une session, même déjà disparus.

    Prend un `session_id`, pas un nom de conteneur : les deux sont des `str`, et une
    inversion viserait un conteneur inexistant en laissant fuir le réseau de la
    session."""
    if session_id.startswith(CONTAINER_PREFIX):
        raise ValueError(f"session_id attendu, pas un nom de conteneur: {session_id!r}")
    sandbox.stop_session(session_id)


def sweep_orphans(registry) -> int:
    """Retire ce qui reste de sessions ABSENTES du registre : arrêt brutal du broker,
    `compose down` (les conteneurs de session sont lancés hors compose), réseau dont la
    suppression avait échoué. Un réseau orphelin retient un sous-réseau du pool Docker,
    qui est fini. Rend le nombre de sessions nettoyées."""
    left = sandbox.list_sessions()
    orphans = [sid for sid in dict.fromkeys([*left["containers"], *left["networks"]])
               if registry.get(sid) is None]
    for session_id in orphans:
        stop_session(session_id)
    if orphans:
        log.info("session orphans swept count=%d", len(orphans))
    return len(orphans)


_GLOB_META = "\\*?[]"


def _escape_glob(value: str) -> str:
    """Neutralise les métacaractères de glob Redis (`\\ * ? [ ]`) pour qu'une
    valeur interpolée dans un motif `SCAN MATCH` ne matche QU'elle-même.
    L'antislash passe en premier : l'échapper après aurait ré-échappé les
    antislashs posés par les autres remplacements."""
    for ch in _GLOB_META:
        value = value.replace(ch, "\\" + ch)
    return value


def purge_session_results(client, session_id: str) -> int:
    """Supprime de Redis les captures interactives ÉPHÉMÈRES d'une session
    (`ocular:result:sesscap-{sid}-*`). Une capture non nommée n'est jamais
    persistée en SQLite → à la fermeture/expiration de la session elle doit
    disparaître (exigence : « ne sauvegarde que si un nom est donné »). Les
    captures SAUVEGARDÉES sont déjà copiées en SQLite par POST /saved, donc
    purger le résultat Redis reste sûr. Best-effort (aucune exception propagée).
    Retourne le nombre de clés supprimées."""
    # `scan_iter(match=...)` prend un GLOB Redis : `*`, `?`, `[...]` et `\` y
    # sont des MÉTACARACTÈRES. Interpolé brut, un session_id hostile élargissait
    # le motif (`sesscap-*-*`) et purgeait les captures éphémères de TOUTES les
    # sessions actives. Le web filtre déjà le format en amont ; ce verrou-ci est
    # INDÉPENDANT (le broker ne doit jamais dépendre de l'hygiène de l'appelant).
    pattern = f"{RESULT_PREFIX}sesscap-{_escape_glob(session_id)}-*"
    removed = 0
    try:
        for key in client.scan_iter(match=pattern, count=100):
            client.delete(key)
            removed += 1
    except Exception as exc:  # noqa: BLE001 - purge best-effort, ne bloque jamais le teardown
        log.warning("purge session results failed session_id=%s err=%s", session_id, str(exc)[:200])
    if removed:
        log.info("session results purged session_id=%s count=%d", session_id, removed)
    return removed


def reap(registry, now_epoch: float, ttl: float, idle: float, disconnect_grace=None) -> int:
    """Détruit les sessions expirées (TTL absolu, inactivité, ou — si
    `disconnect_grace` fourni — fermeture brutale du navigateur au-delà de la
    grâce) : pour chaque id retourné par `registry.expired`, stoppe la session
    via `stop_session`, qui dérive le nom **déterministe** `ocular-sess-{id}`
    (jamais via `registry.get` qui peut renvoyer None sur une course entre
    l'expiration et le reap — le conteneur existe toujours indépendamment de
    l'état du registre) puis retire la session du registre.
    Retourne le nombre de sessions réellement traitées."""
    count = 0
    for session_id in registry.expired(now_epoch, ttl, idle, disconnect_grace=disconnect_grace):
        purge_session_results(registry.client, session_id)  # captures éphémères non nommées
        try:
            stop_session(session_id)
        except Exception as exc:  # noqa: BLE001 - reste au registre : repris au prochain passage
            log.error("session reap failed session_id=%s err=%s", session_id, str(exc)[:200])
            continue
        registry.delete(session_id)
        count += 1
    return count
