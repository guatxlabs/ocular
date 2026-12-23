# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from typing import Optional

_PREFIX = "ocular:session:"
_CMD_QUEUE_KEY = "ocular:session-cmds"
# Hors de `_PREFIX` : la cause d'un échec n'est pas une session, rien ne doit l'y compter.
_FAILURE_PREFIX = "ocular:session-failure:"
_FAILURE_TTL_S = 900


def _iso_to_epoch(iso: str) -> float:
    """Convertit un timestamp ISO 8601 en epoch (secondes). Naïf => supposé UTC."""
    dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _decode(raw: dict) -> dict:
    def d(v):
        return v.decode() if isinstance(v, bytes) else v

    return {d(k): d(v) for k, v in raw.items()}


def _key_to_id(key) -> str:
    k = key.decode() if isinstance(key, bytes) else key
    return k[len(_PREFIX):]


class SessionRegistry:
    """Registre Redis des sessions interactives (un hash par session).

    Clé : `ocular:session:{session_id}`. Champs : session_id, container, kind,
    target, token, owner, created_at, last_activity (ces deux derniers stockés
    en epoch — cohérent avec `expired()` qui compare des epochs).

    `owner` porte l'identité (`web.identity.resolve_identity`) de l'analyste qui
    a créé la session : c'est la clé du contrôle d'appartenance appliqué par
    TOUTES les routes de session côté web. En mode bearer (défaut) tous les
    porteurs du jeton partagé ont l'identité "token" et voient donc les mêmes
    sessions — comportement inchangé, c'est le MÊME identifiant partagé.
    """

    def __init__(self, client) -> None:
        self._r = client

    @property
    def client(self):
        """Client Redis sous-jacent — exposé pour les opérations transverses
        (ex. purge des résultats de capture au nettoyage de session côté broker),
        sans réutiliser l'attribut privé `_r` d'un autre module."""
        return self._r

    def _key(self, session_id: str) -> str:
        return f"{_PREFIX}{session_id}"

    def create(
        self,
        session_id: str,
        container: str,
        kind: str,
        target: str,
        token: str,
        now_iso: str,
        secret: str = "",
        owner: str = "",
    ) -> None:
        """Crée (ou écrase) l'entrée d'une session. `container` peut être VIDE :
        c'est la réservation *pending* que le web pose en acceptant la session, AVANT
        d'en demander le lancement (cf. `set_container`). Elle peut donc être sondée,
        supprimée et comptée pendant qu'elle attend son tour, et le balayage des
        orphelins ne voit jamais son conteneur sans elle.
        Une entrée pending est complète du point de vue de `expired()`
        (created_at/last_activity posés), et `web._wait_session_ready` continue
        d'attendre puisqu'il exige un `container` non vide."""
        epoch = _iso_to_epoch(now_iso)
        self._r.hset(
            self._key(session_id),
            mapping={
                "session_id": session_id,
                "container": container,
                "kind": kind,
                "target": target,
                "token": token,
                "secret": secret,
                # Propriétaire : voir la docstring de classe. Une valeur VIDE
                # dénote une session sans propriétaire connu, que le web refuse
                # aux non-admins (fail-closed).
                "owner": owner,
                "created_at": epoch,
                "last_activity": epoch,
            },
        )

    def get(self, session_id: str) -> Optional[dict]:
        raw = self._r.hgetall(self._key(session_id))
        if not raw:
            return None
        return _decode(raw)

    def _hset_if_alive(self, key: str, field: str, value) -> None:
        """`hset` atomique conditionné à ce que la session soit encore VIVANTE
        (champ `created_at` présent). Ferme la TOCTOU où un `delete` concurrent,
        entre un simple `exists` et le `hset`, RESSUSCITERAIT un hash partiel
        (ghost sans `created_at` → faisait planter le reaper). WATCH : si la clé
        change entre-temps, on réessaie et, la clé étant alors supprimée/sans
        `created_at`, on n'écrit rien. Best-effort : une erreur redis transitoire
        n'est jamais propagée (mise à jour d'activité non critique)."""
        with self._r.pipeline() as pipe:
            while True:
                try:
                    pipe.watch(key)
                    if not pipe.hexists(key, "created_at"):
                        pipe.reset()
                        return
                    pipe.multi()
                    pipe.hset(key, field, value)
                    pipe.execute()
                    return
                except Exception as exc:  # noqa: BLE001
                    if type(exc).__name__ == "WatchError":
                        continue  # clé modifiée -> réessaie (sortira si supprimée)
                    pipe.reset()
                    return

    def touch(self, session_id: str, now_iso: str) -> None:
        # hset conditionné (anti-résurrection) : ne réécrit que si la session
        # a encore son created_at, sinon no-op (session déjà supprimée).
        self._hset_if_alive(self._key(session_id), "last_activity", _iso_to_epoch(now_iso))

    def set_container(self, session_id: str, container: str) -> None:
        """Complète une réservation *pending* avec le nom du conteneur réellement
        lancé. Conditionné à ce que la session soit encore vivante
        (`_hset_if_alive`) : si le reaper a supprimé la session pendant le
        lancement, on ne la RESSUSCITE pas sous forme de hash partiel — c'est le
        balayage des orphelins qui récupérera le conteneur, comportement correct
        puisqu'il n'a alors plus de session."""
        self._hset_if_alive(self._key(session_id), "container", container)

    def mark_connected(self, session_id: str) -> None:
        """Efface `disconnected_at` : la session est (de nouveau) activement
        connectée (WS ouvert, ou poll `/live` en cours). Sans effet si le
        champ était déjà absent (session jamais déconnectée). `hdel` ne crée
        jamais de clé -> pas de risque de résurrection ici."""
        self._r.hdel(self._key(session_id), "disconnected_at")

    def mark_disconnected(self, session_id: str, now_epoch: float) -> None:
        """Marque l'heure (epoch) de déconnexion — utilisée par `expired()`
        (règle de grâce) pour nettoyer une session dont le navigateur est
        parti brutalement. No-op (anti-résurrection) sur une session
        inconnue/déjà supprimée (cohérent avec `touch`)."""
        self._hset_if_alive(self._key(session_id), "disconnected_at", now_epoch)

    def get_secret(self, session_id: str) -> Optional[str]:
        """Secret de session (frontière conteneur) que SEUL le web connaît, pour
        signer ses appels internes `/goto`/`/load`/`/capture` (header
        `X-Session-Secret`). Distinct du token WS. Jamais renvoyé par
        `list_active` ni loggé. Retourne None si la session est inconnue."""
        raw = self._r.hget(self._key(session_id), "secret")
        if raw is None:
            return None
        return raw.decode() if isinstance(raw, bytes) else raw

    def list_active(self) -> list[dict]:
        out = []
        for key in self._r.scan_iter(match=f"{_PREFIX}*"):
            raw = self._r.hgetall(key)
            if raw:
                sess = _decode(raw)
                # anti-fuite frontière conteneur : le secret n'est JAMAIS
                # renvoyé dans une liste (comme le token WS filtré côté web).
                sess.pop("secret", None)
                # `owner` est délibérément CONSERVÉ ici : c'est sur lui que
                # `GET /sessions` filtre les sessions d'autrui. C'est la ROUTE
                # qui le retire de la réponse (comme le token), pas ce registre.
                out.append(sess)
        return out

    def fail(self, session_id: str, code: str) -> None:
        """Note pourquoi une session a échoué. Survit un quart d'heure à la session, que le
        serveur détruit aussitôt : sans quoi l'analyste ne lirait qu'un 404. La première
        cause reste. Sans effet si la session a déjà été supprimée."""
        owner = self._r.hget(self._key(session_id), "owner")
        if owner is None:
            return
        owner = owner.decode() if isinstance(owner, bytes) else owner
        self._r.set(_FAILURE_PREFIX + session_id, json.dumps({"owner": owner, "code": code}),
                    nx=True, ex=_FAILURE_TTL_S)

    def failure(self, session_id: str) -> Optional[dict]:
        """`{"owner", "code"}` d'une session qui a échoué, ou None."""
        raw = self._r.get(_FAILURE_PREFIX + session_id)
        return json.loads(raw) if raw else None

    def delete(self, session_id: str) -> None:
        self._r.delete(self._key(session_id))

    def expired(
        self,
        now_epoch: float,
        ttl: float,
        idle: float,
        disconnect_grace: Optional[float] = None,
    ) -> list[str]:
        """Ids des sessions dont l'âge dépasse `ttl` (absolu depuis created_at)
        OU dont l'inactivité dépasse `idle` (depuis last_activity) — logique
        inchangée. Si `disconnect_grace` est fourni (signature rétro-compatible
        : défaut `None` == comportement d'avant), reaper AUSSI une session
        dont `disconnected_at` est présent et > 0 ET dont l'écoulement depuis
        cette déconnexion dépasse `disconnect_grace` (fermeture brutale du
        navigateur). Une session sans `disconnected_at` (jamais connectée, ou
        actuellement connectée — `mark_connected` l'efface) n'est JAMAIS
        reaper par cette règle, seulement par ttl/idle ci-dessus."""
        ids = []
        # Itère les CLÉS (pas list_active) pour pouvoir supprimer un hash partiel
        # via sa clé même s'il n'a pas de champ session_id.
        for key in self._r.scan_iter(match=f"{_PREFIX}*"):
            raw = self._r.hgetall(key)
            if not raw:
                continue
            sess = _decode(raw)
            # AUTO-GUÉRISON : un hash partiel (ghost sans created_at/last_activity,
            # ou valeurs non numériques — créé jadis par une TOCTOU touch/delete)
            # faisait planter le reaper (KeyError) qui abandonnait le cycle AVANT
            # de rien nettoyer -> reaper mort à vie + fuite de tous les conteneurs.
            # On le supprime et on continue, au lieu de lever.
            try:
                created = float(sess["created_at"])
                last = float(sess["last_activity"])
            except (KeyError, TypeError, ValueError):
                self._r.delete(key)
                continue
            reap_it = (now_epoch - created) > ttl or (now_epoch - last) > idle
            if not reap_it and disconnect_grace is not None:
                disconnected_at = sess.get("disconnected_at")
                if disconnected_at not in (None, ""):
                    try:
                        disconnected_at = float(disconnected_at)
                    except (TypeError, ValueError):
                        disconnected_at = 0.0
                    if disconnected_at > 0 and (now_epoch - disconnected_at) > disconnect_grace:
                        reap_it = True
            if reap_it:
                ids.append(sess.get("session_id") or _key_to_id(key))
        return ids

    def valid_token(self, session_id: str, token: str) -> bool:
        """Comparaison en temps constant. Le token n'est jamais loggé ici."""
        sess = self.get(session_id)
        if sess is None or token is None:
            return False
        stored = sess.get("token", "")
        return secrets.compare_digest(stored.encode(), token.encode())


class SessionCmdQueue:
    """File Redis `ocular:session-cmds` : le web (sans Docker) enqueue des
    demandes `launch`/`stop`, le broker les consomme dans sa boucle, exécute
    `launch_session`/`stop_session` et tient le registre à jour. Une commande ne porte que
    l'identifiant : le reste, secrets compris, est au registre. Symétrique à `RedisJobQueue` (bus/queue.py)."""

    def __init__(self, client) -> None:
        self._r = client

    def enqueue_cmd(self, action: str, session_id: str) -> None:
        self._r.rpush(_CMD_QUEUE_KEY, json.dumps({"action": action, "session_id": session_id}))

    def dequeue_cmd(self, timeout: int = 0) -> Optional[dict]:
        try:
            item = self._r.blpop([_CMD_QUEUE_KEY], timeout=timeout)
        except Exception:  # noqa: BLE001
            # timeout/déconnexion redis transitoire : ne pas tuer le broker,
            # même effet volontairement étroit que RedisJobQueue.dequeue.
            return None
        if item is None:
            return None
        _, raw = item
        raw = raw.decode() if isinstance(raw, bytes) else raw
        return json.loads(raw)
