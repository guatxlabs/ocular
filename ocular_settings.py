# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès centralisé à la configuration par variables d'environnement.

RÈGLE INVARIANTE — **un accesseur ne lève JAMAIS sur une valeur malformée ; il
retombe sur son défaut** (et applique un plancher). Ce n'est pas du confort :
ces accesseurs sont appelés depuis les boucles démon du broker (reaper, gc,
sweeper). Un `int()` nu sur `OCULAR_REAPER_INTERVAL=60s` levait un `ValueError`
qui tuait le thread SANS UN SEUL LOG — le broker continuait de servir, mais plus
aucune session n'était jamais reapée : fuite illimitée de conteneurs (~4 Go
chacun). De même, un intervalle à `0` produisait `sleep(0)`, soit une boucle
folle à 100 % CPU martelant Docker et Redis.

Tout nouvel accesseur numérique DOIT donc passer par `_env_int` / `_env_float`.

Seule exception : les noms Docker de `_docker_name`, qui portent une protection. Lus par
le seul service `sandbox`, et contrôlés à son démarrage.
"""
from __future__ import annotations

import ipaddress
import os
import re
from functools import lru_cache


def _env_num(name: str, default, minimum, maximum, cast):
    """Socle commun de `_env_int`/`_env_float` : lit `name`, le convertit avec
    `cast`, et retombe SILENCIEUSEMENT sur `default` si la variable est absente,
    vide ou illisible. Le résultat est ensuite borné à [`minimum`, `maximum`]
    (bornes ignorées si None) — c'est ce plancher qui interdit qu'un `0` ou un
    négatif ne devienne un intervalle de boucle."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        val = default
    else:
        try:
            val = cast(raw.strip())
        except (TypeError, ValueError):
            val = default
    if minimum is not None:
        val = max(minimum, val)
    if maximum is not None:
        val = min(maximum, val)
    return val


def _env_int(name: str, default: int, minimum: int | None = 1, maximum: int | None = None) -> int:
    """Entier de configuration. Ne lève jamais (cf. règle en tête de module).
    `minimum=1` par défaut : la quasi-totalité de ces réglages (intervalles,
    timeouts, quotas) n'a aucun sens à 0 ou en négatif."""
    return int(_env_num(name, default, minimum, maximum, int))


def _env_float(
    name: str, default: float, minimum: float | None = 1.0, maximum: float | None = None
) -> float:
    """Flottant de configuration. Mêmes garanties que `_env_int`."""
    return float(_env_num(name, default, minimum, maximum, float))


def redis_url() -> str:
    return os.environ.get("OCULAR_REDIS_URL", os.environ.get("REDIS_URL", "redis://localhost:6379"))


def runner_image() -> str:
    return os.environ.get("OCULAR_RUNNER_IMAGE", "ocular-runner-analysis:latest")


def job_memory() -> str:
    return os.environ.get("OCULAR_JOB_MEMORY", "2g")


def job_pids() -> int:
    return _env_int("OCULAR_JOB_PIDS", 256)


def job_timeout() -> int:
    return _env_int("OCULAR_JOB_TIMEOUT", 60)


def render_timeout_ms() -> int:
    return _env_int("OCULAR_RENDER_TIMEOUT_MS", 15000)


def result_ttl() -> int:
    return _env_int("OCULAR_RESULT_TTL", 86400)


def job_ttl() -> int:
    """Fenêtre d'acceptation d'un job (marqueur `ocular:accepted:*`) : au-delà,
    un job toujours sans résultat est déclaré perdu/expiré (GET /jobs -> unknown),
    ce qui arrête le polling fantôme. Doit couvrir largement le temps de
    traitement le plus long (capture scriptée ~3 min + attente en file)."""
    return _env_int("OCULAR_JOB_TTL", 1800)


def max_results_mib() -> int:
    """`OCULAR_MAX_RESULTS_MIB` : mémoire accordée aux résultats dans Redis
    (compressés). Au-delà, les plus proches de leur expiration partent d'abord."""
    return _env_int("OCULAR_MAX_RESULTS_MIB", 512, minimum=16)


def max_artifacts_mib() -> int:
    """`OCULAR_MAX_ARTIFACTS_MIB` : disque accordé aux écrans et DOM des résultats
    non sauvegardés. Même règle que `max_results_mib`."""
    return _env_int("OCULAR_MAX_ARTIFACTS_MIB", 8192, minimum=64)


def max_pending_jobs() -> int:
    """`OCULAR_MAX_PENDING_JOBS` : places de la file, jobs en cours compris (cf.
    `bus.queue.Job.slots`). Au-delà, une soumission est refusée (429) plutôt
    qu'acceptée pour dans une heure. 0 = sans limite."""
    return _env_int("OCULAR_MAX_PENDING_JOBS", 1000, minimum=0)


def max_pending_per_analyst() -> int:
    """`OCULAR_MAX_PENDING_PER_ANALYST` : part de la file qu'UNE identité peut
    occuper. Tous les porteurs du jeton statique partagent la même. 0 = sans
    limite."""
    return _env_int("OCULAR_MAX_PENDING_PER_ANALYST", 500, minimum=0)


def reuse_seconds() -> int:
    """`OCULAR_REUSE_SECONDS` : âge maximal d'un résultat rendu à la place d'une
    nouvelle capture, pour un LOT qui n'en demande pas un autre. Une soumission
    unitaire capture toujours, sauf si elle précise `max_age`."""
    return _env_int("OCULAR_REUSE_SECONDS", 3600, minimum=0)


def dns_watch_enabled() -> bool:
    """Un service qui n'atteint plus son DNS s'arrête pour que Docker le relance (cf.
    `engine.dns_health`). OFF hors du compose : sans politique de redémarrage, il
    resterait arrêté."""
    return os.environ.get("OCULAR_DNS_WATCH", "0").strip().lower() in ("1", "true", "yes", "on")


def preflight_enabled() -> bool:
    """Contrôle de connexion avant d'ouvrir un navigateur (cf. `broker.preflight`).
    ON par défaut ; `OCULAR_PREFLIGHT=0` pour le couper."""
    return os.environ.get("OCULAR_PREFLIGHT", "1").strip().lower() not in ("0", "false", "no", "off")


def webhook_url() -> str:
    """`OCULAR_WEBHOOK_URL` : adresse prévenue de chaque fin de job. Fixée par
    l'opérateur, JAMAIS par une requête. Vide = désactivé."""
    return os.environ.get("OCULAR_WEBHOOK_URL", "").strip()


def webhook_secret() -> str:
    """Clé HMAC-SHA256 des notifications. Sans elle, rien n'est envoyé."""
    return os.environ.get("OCULAR_WEBHOOK_SECRET", "").strip()


def webhook_allow_insecure() -> bool:
    """Autorise un webhook en `http://`, sur un réseau de confiance : le corps
    porte les URL enquêtées, en clair."""
    return os.environ.get("OCULAR_WEBHOOK_ALLOW_INSECURE", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def max_html_bytes() -> int:
    return _env_int("OCULAR_MAX_HTML_BYTES", 5000000)


def log_level() -> str:
    """Nom BRUT du niveau demandé (normalisé casse/espaces). La VALIDATION est
    faite par `ocular_logging.resolve_level`, qui retombe sur INFO si le nom est
    inconnu — un `setLevel` sur un niveau inconnu levait et faisait échouer
    l'import de tout le système (cf. règle en tête de module)."""
    return os.environ.get("OCULAR_LOG_LEVEL", "INFO").strip().upper()


def saved_db_path() -> str:
    return os.environ.get("OCULAR_SAVED_DB", "/saved/saved.db")


def admin_token() -> str | None:
    return os.environ.get("OCULAR_ADMIN_TOKEN")


def trust_forward_auth() -> bool:
    """Opt-in strict : par défaut False → l'en-tête d'identité forward-auth
    n'est JAMAIS lu (anti-spoofing, comportement bearer inchangé)."""
    return os.environ.get("OCULAR_TRUST_FORWARD_AUTH", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def forward_auth_user_header() -> str:
    return os.environ.get("OCULAR_FORWARD_USER_HEADER", "X-Forwarded-User")


def forward_auth_email_header() -> str:
    return os.environ.get("OCULAR_FORWARD_EMAIL_HEADER", "X-Forwarded-Email")


def admin_group() -> str:
    """Nom du groupe IdP accordant l'admin (`DELETE /saved`). Défaut `""` =
    admin-par-groupe désactivé (seul `OCULAR_ADMIN_TOKEN` fait foi)."""
    return os.environ.get("OCULAR_ADMIN_GROUP", "")


def forward_auth_groups_header() -> str:
    return os.environ.get("OCULAR_FORWARD_GROUPS_HEADER", "X-Forwarded-Groups")


def forward_for_header() -> str:
    """En-tête portant l'IP cliente transmise par le frontal de confiance.
    Lu UNIQUEMENT si `trust_forward_auth()` est actif — même surface de
    confiance que les en-têtes d'identité (cf. `web/identity.py`)."""
    return os.environ.get("OCULAR_FORWARD_FOR_HEADER", "X-Forwarded-For")


# --- OIDC JWT in-app (sans reverse-proxy) — opt-in strict -------------------
# MÊME MODÈLE que le forward-auth ci-dessus : par défaut OFF, et tant que
# `oidc_enabled()` est faux AUCUN de ces accesseurs n'est appelé (cf.
# `web/identity._oidc_claims`) — le comportement est alors identique, octet pour
# octet, à celui d'avant l'introduction de l'OIDC.
#
# Différence de nature avec le forward-auth : ici Ocular ne fait confiance à
# AUCUN intermédiaire, il vérifie lui-même la signature du jeton contre la clé
# publique de l'IdP (JWKS). La surface de confiance n'est plus « le proxy
# strippe bien l'en-tête » mais « l'URL JWKS configurée est bien celle de mon
# IdP » — d'où l'exigence HTTPS par défaut ci-dessous.


def oidc_enabled() -> bool:
    """Opt-in strict : par défaut False → le bearer n'est JAMAIS interprété comme
    un JWT, aucune requête JWKS n'est émise, et `resolve_identity` se comporte
    exactement comme avant (bearer statique + forward-auth uniquement)."""
    return os.environ.get("OCULAR_OIDC_ENABLED", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def oidc_issuer() -> str:
    """`iss` EXIGÉ dans le jeton (comparaison exacte, jamais un préfixe). Vide =
    configuration incomplète → tout jeton est refusé (fail-closed) : sans ancrage
    sur l'émetteur, un jeton signé par n'importe quel IdP dont on aurait par
    ailleurs l'URL JWKS serait accepté."""
    return os.environ.get("OCULAR_OIDC_ISSUER", "").strip()


def oidc_audience() -> str:
    """`aud` EXIGÉ dans le jeton. Vide = configuration incomplète → refus.
    Ne PAS rendre ce contrôle optionnel : sans lui, un jeton émis par le même
    IdP pour une AUTRE application (un autre client du même realm) ouvrirait
    Ocular — c'est la confusion d'audience, la faute classique des validations
    OIDC maison. Piège Keycloak : par défaut `aud` vaut `account`, pas le
    client-id ; il faut un *audience mapper* côté realm (cf. README)."""
    return os.environ.get("OCULAR_OIDC_AUDIENCE", "").strip()


def oidc_jwks_url() -> str:
    """URL du document JWKS de l'IdP (Keycloak :
    `.../realms/<r>/protocol/openid-connect/certs`). Vide = refus.
    Volontairement EXPLICITE plutôt que dérivée de l'issuer par découverte
    `/.well-known/openid-configuration` : la découverte ajoute un second appel
    sortant et une indirection de plus sur le chemin d'authentification, pour
    n'économiser qu'une variable d'environnement."""
    return os.environ.get("OCULAR_OIDC_JWKS_URL", "").strip()


def oidc_allow_insecure_jwks() -> bool:
    """Autorise un JWKS en `http://` (IdP joignable uniquement sur le réseau
    interne du déploiement). Par défaut False → seul `https://` est accepté.

    Ce n'est pas du purisme : le JWKS EST l'ancre de confiance. Qui peut
    répondre à sa place injecte sa propre clé publique et signe les jetons qu'il
    veut — donc s'authentifie comme n'importe quel analyste, admin compris. En
    clair sur le réseau, ça se réduit à un MITM. Même forme d'opt-in explicite
    que `llm_allow_internal()`."""
    return os.environ.get("OCULAR_OIDC_ALLOW_INSECURE_JWKS", "0").strip().lower() in (
        "1", "true", "yes", "on",
    )


def oidc_jwks_ttl() -> int:
    """Durée de vie du cache JWKS (s). 300 s : un IdP tourne ses clés à l'échelle
    des heures/jours, et une clé nouvellement publiée est de toute façon
    récupérée à la demande (refetch sur `kid` inconnu, cf. `web/oidc.JwksCache`).
    Ce TTL borne surtout le nombre d'appels sortants BLOQUANTS sur le chemin
    d'authentification."""
    return _env_int("OCULAR_OIDC_JWKS_TTL", 300, minimum=1)


def oidc_clock_skew() -> int:
    """Tolérance d'horloge (s) appliquée à `exp` et `nbf`. 60 s : sans elle, une
    dérive NTP de quelques secondes entre l'IdP et l'hôte Ocular produit des 401
    intermittents impossibles à diagnostiquer. `minimum=0` : une tolérance nulle
    est un réglage légitime (horloges synchronisées), contrairement à un
    intervalle de boucle nul."""
    return _env_int("OCULAR_OIDC_CLOCK_SKEW", 60, minimum=0)


def oidc_http_timeout() -> float:
    """Échéance (s) de la récupération du JWKS. Court par construction : l'appel
    est SYNCHRONE sur le chemin d'authentification (cf. limite documentée dans
    `web/oidc`), donc un IdP qui pend ne doit pas immobiliser un worker."""
    return _env_float("OCULAR_OIDC_HTTP_TIMEOUT", 5.0, minimum=1.0)


def oidc_username_claim() -> str:
    """Claim portant l'identité affichable. Défaut `preferred_username`
    (Keycloak, Authentik). Repli sur `sub` si absente — `sub` est le seul
    identifiant garanti par la spec, mais c'est un UUID illisible dans une piste
    d'audit."""
    return os.environ.get("OCULAR_OIDC_USERNAME_CLAIM", "preferred_username").strip()


def oidc_groups_claim() -> str:
    """Claim portant les groupes (alimente `OCULAR_ADMIN_GROUP`, exactement comme
    l'en-tête groupes du forward-auth). Chemin POINTÉ accepté, parce que les
    rôles Keycloak sont IMBRIQUÉS : `realm_access.roles`. Défaut `groups`
    (Authentik, oauth2-proxy, et Keycloak avec un mapper de groupes)."""
    return os.environ.get("OCULAR_OIDC_GROUPS_CLAIM", "groups").strip()


def session_ttl() -> int:
    return _env_int("OCULAR_SESSION_TTL", 1800)     # 30 min absolu


def session_idle() -> int:
    return _env_int("OCULAR_SESSION_IDLE", 600)     # 10 min inactivité


def reaper_interval() -> int:
    # plancher 1 s : `sleep(0)` ferait une boucle folle à 100 % CPU.
    return _env_int("OCULAR_REAPER_INTERVAL", 60, minimum=1)


def gc_interval() -> int:
    return _env_int("OCULAR_GC_INTERVAL", 600, minimum=1)  # plancher : cf. reaper_interval


def sweep_interval() -> int:
    """Période du balayage des orphelins (conteneurs `ocular-sess-*` et réseaux
    `ocular-sess-net-*` sans session vivante). Défaut 600 s : les résidus
    n'apparaissent qu'en cas d'anomalie (teardown partiel, conteneur tué hors
    flux), un passage toutes les 10 min récupère le pool d'adresses Docker sans
    marteler le démon Docker toutes les minutes."""
    return _env_int("OCULAR_SWEEP_INTERVAL", 600, minimum=1)  # plancher : cf. reaper_interval


_SCREEN_RE = re.compile(r"^\d{3,5}x\d{3,5}$")


def session_screen() -> str:
    """Résolution de l'Xvfb / du framebuffer de la session interactive, au format
    `LARGEURxHAUTEUR` (défaut `1920x1080`). Configurable via `OCULAR_SESSION_SCREEN`
    — non hardcodé, pour s'adapter à différentes tailles d'écran / cadres client.
    Valeur invalide -> défaut (jamais d'injection : validée par regex avant d'être
    passée à l'entrypoint du conteneur de session)."""
    val = os.environ.get("OCULAR_SESSION_SCREEN", "1920x1080").strip()
    return val if _SCREEN_RE.match(val) else "1920x1080"


def session_disconnect_grace() -> int:
    """Délai (secondes) laissé à une session dont le WS s'est déconnecté
    (y compris brutalement) avant que le reaper ne la nettoie — distinct de
    `session_idle()` : une session activement pollée via `/live` reste
    connectée (mark_connected efface `disconnected_at`)."""
    # minimum=0 : une grâce nulle (nettoyage dès la déconnexion) est un réglage
    # LÉGITIME, contrairement à un intervalle de boucle nul.
    return _env_int("OCULAR_SESSION_DISCONNECT_GRACE", 45, minimum=0)


def egress_guard_enabled() -> bool:
    """Secure-by-default (plan 3g) : le garde egress (`engine.egress_guard.
    EgressGuard`) est **ON** par défaut sur les runners réseau-ON (recon
    batch + session interactive) — `OCULAR_EGRESS_GUARD=0` (ou
    false/no/off) pour le désactiver explicitement. Le navigateur Camoufox
    n'a alors aucun bypass caché : c'est ce garde, résolution+pinning IP au
    moment de la connexion, qui défait le DNS-rebinding résiduel qu'un
    contrôle SSRF au submit (`engine.ssrf.validate_capture_url`) ne peut pas
    couvrir seul."""
    return os.environ.get("OCULAR_EGRESS_GUARD", "1").strip().lower() not in (
        "0", "false", "no", "off",
    )


def max_parallel_jobs() -> int:
    """`OCULAR_MAX_PARALLEL_JOBS` : conteneurs de job simultanés. 0 (défaut) =
    déduit de l'hôte (cf. `broker.capacity.parallel_jobs`)."""
    return _env_int("OCULAR_MAX_PARALLEL_JOBS", 0, minimum=0, maximum=64)


def min_free_memory_mib() -> int:
    """`OCULAR_MIN_FREE_MEMORY_MIB` : mémoire de l'hôte qu'un lancement ne doit pas
    entamer. En dessous, le broker attend qu'une capture se termine."""
    return _env_int("OCULAR_MIN_FREE_MEMORY_MIB", 1024, minimum=0)


def pages_per_browser() -> int:
    """`OCULAR_PAGES_PER_BROWSER` : URL capturées dans un même navigateur.

    1 (défaut) = un conteneur jetable par page, l'isolation la plus forte. Au-delà,
    une page qui COMPROMET le navigateur peut lire et falsifier les captures de ses
    voisines : à réserver au volume sans confidentialité entre analystes
    (cf. docs/DEPLOY-SECURITY.md). Plafonné à 8, au-delà le navigateur devient
    instable."""
    return _env_int("OCULAR_PAGES_PER_BROWSER", 1, minimum=1, maximum=8)


def light_pages_per_browser() -> int:
    """`OCULAR_LIGHT_PAGES_PER_BROWSER` : la même chose pour le mode léger seul. Vide = comme
    `OCULAR_PAGES_PER_BROWSER`.

    Y partager un navigateur coûte moins d'assurance qu'en mode complet : aucun résultat léger ne
    dit « benign », et une page douteuse est revue ailleurs. Une page qui compromet le navigateur
    peut encore cacher les doutes sur ses voisines, ou les accuser."""
    return _env_int("OCULAR_LIGHT_PAGES_PER_BROWSER", pages_per_browser(), minimum=1, maximum=8)


def capture_observe_seconds() -> tuple[float, float]:
    """`(minimum, maximum)` d'observation d'une page après son chargement.

    Une page hostile n'agit pas au chargement : elle attend. Le minimum
    (`OCULAR_CAPTURE_OBSERVE_S`, défaut 8) s'applique à TOUTE page, même
    silencieuse ; le maximum (`OCULAR_CAPTURE_OBSERVE_MAX_S`, défaut 15) borne
    celle qui reste active ou qui annonce une redirection. Le maximum est
    plafonné à 40 s : au-delà, le broker tuerait le conteneur (90 s, chargement
    compris) et tout le résultat serait perdu."""
    low = _env_float("OCULAR_CAPTURE_OBSERVE_S", 8.0, minimum=0.0, maximum=40.0)
    high = _env_float("OCULAR_CAPTURE_OBSERVE_MAX_S", 15.0, minimum=0.0, maximum=40.0)
    return low, max(low, high)


def domain_intel_enabled() -> bool:
    """Consultation RDAP (âge + titulaire) des domaines de la chaîne de
    redirection, faite par le BROKER après la capture. ON par défaut ; le
    registre de chaque TLD apprend alors qu'on s'intéresse au domaine (la
    capture l'a déjà contacté). `OCULAR_DOMAIN_INTEL=0` pour la couper."""
    return os.environ.get("OCULAR_DOMAIN_INTEL", "1").strip().lower() not in (
        "0", "false", "no", "off",
    )


def require_egress_guard() -> bool:
    """Mode STRICT (déploiement en réseau sensible : entreprise/prod/client).
    Quand `OCULAR_REQUIRE_EGRESS_GUARD` est actif, désactiver le garde egress est
    INTERDIT : un runner réseau-ON REFUSE de démarrer le navigateur si le garde
    est off (fail-closed), au lieu de lui donner un accès réseau direct non
    filtré. À poser sur tout déploiement où Ocular ne doit JAMAIS pouvoir pivoter
    vers le réseau interne. Défaut off (rétro-compat ; recommandé ON en prod —
    cf. docs/DEPLOY-SECURITY.md)."""
    return os.environ.get("OCULAR_REQUIRE_EGRESS_GUARD", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def sandbox_socket() -> str:
    """Socket Unix du service qui tient Docker (`sandbox.server`). Vide : le broker
    exécute lui-même les commandes Docker (développement, installation sans compose)."""
    return os.environ.get("OCULAR_SANDBOX_SOCKET", "").strip()


def egress_socket() -> str:
    """Socket Unix du filtre de sortie. Côté service (`engine.egress_service`), où
    écouter ; côté runner, par où sortir — le conteneur n'a alors aucun réseau ; côté web
    et broker, à qui demander si le DNS répond. Vide : le filtre tourne dans le conteneur
    du navigateur."""
    return os.environ.get("OCULAR_EGRESS_SOCKET", "").strip()


_DOCKER_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def _docker_name(variable: str) -> str:
    """Nom d'objet Docker posé par l'exploitant, `""` s'il est absent. Une valeur
    invalide LÈVE : l'ignorer retirerait en silence la protection qu'il a demandée."""
    value = os.environ.get(variable, "").strip()
    if value and not _DOCKER_NAME_RE.fullmatch(value):
        raise ValueError(f"{variable} invalide: {value!r}")
    return value


Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@lru_cache(maxsize=8)
def _networks(value: str) -> tuple[Network, ...]:
    return tuple(ipaddress.ip_network(part.strip(), strict=False) for part in value.split(",") if part.strip())


def egress_deny() -> tuple[Network, ...]:
    """`OCULAR_EGRESS_DENY` : adresses PUBLIQUES à refuser quand même aux pages, séparées par
    des virgules (`203.0.113.7, 198.51.100.0/24`). Une valeur illisible LÈVE : l'ignorer
    ouvrirait en silence ce que l'exploitant croit fermé."""
    value = os.environ.get("OCULAR_EGRESS_DENY", "")
    try:
        return _networks(value)
    except ValueError as exc:
        raise ValueError(f"OCULAR_EGRESS_DENY invalide: {exc}") from None


def frontends() -> tuple[tuple[Network, ...], list[str]]:
    """`OCULAR_FRONTENDS` : qui a le droit d'appeler le web, adresses ou réseaux d'un côté,
    noms à résoudre de l'autre. Vide : tout le monde."""
    networks: list[Network] = []
    names: list[str] = []
    for part in filter(None, map(str.strip, os.environ.get("OCULAR_FRONTENDS", "").split(","))):
        try:
            networks += _networks(part)
        except ValueError:
            names.append(part)
    return tuple(networks), names


def egress_volume() -> str:
    """Volume Docker qui porte le socket du filtre de sortie, monté dans les runners."""
    return _docker_name("OCULAR_EGRESS_VOLUME")


def yara_volume() -> str:
    """Volume Docker des règles YARA de l'exploitant, monté en lecture seule."""
    return _docker_name("OCULAR_YARA_VOLUME")


def runner_runtime() -> str:
    """Runtime Docker des runners (`runsc` pour gVisor), déclaré au préalable dans
    `/etc/docker/daemon.json`. Vide : celui de Docker par défaut."""
    return _docker_name("OCULAR_RUNNER_RUNTIME")


def session_ready_timeout() -> float:
    """Délai global (secondes) laissé au broker pour lancer le conteneur de
    session + au session_server pour répondre `/health`, avant de renvoyer
    504 côté web."""
    return _env_float("OCULAR_SESSION_READY_TIMEOUT", 30.0, minimum=1.0)


def artifacts_dir() -> str:
    """Répertoire des artefacts (screenshots/DOM/HAR) contenu-adressés.
    Défaut `artifacts` (relatif). Centralise l'accès à `OCULAR_ARTIFACTS_DIR`."""
    return os.environ.get("OCULAR_ARTIFACTS_DIR", "artifacts")


def web_container() -> str:
    """Nom du conteneur web, que le broker attache/détache aux réseaux
    per-session (`docker network connect`). Le compose dérive le
    `container_name` du service web de cette MÊME variable (source unique :
    les deux ne peuvent pas diverger, même si un opérateur la surcharge),
    avec `ocular-web` pour défaut — le nom reste ainsi DÉTERMINISTE (sinon
    Docker génère `<projet>-web-1`, non devinable par le broker).
    Surchargeable par `OCULAR_WEB_CONTAINER` ; une valeur vide retombe sur
    le défaut (un nom vide ferait échouer `network connect` de façon opaque)."""
    return os.environ.get("OCULAR_WEB_CONTAINER", "").strip() or "ocular-web"


def max_sessions() -> int:
    """Plafond de sessions interactives CONCURRENTES (anti-épuisement de
    ressources : chaque session = un conteneur ~4g). Le web refuse (429)
    au-delà. `0` = illimité (comportement historique). Défaut 25."""
    # minimum=0 : `0` = illimité, sémantique historique à préserver.
    return _env_int("OCULAR_MAX_SESSIONS", 25, minimum=0)


def llm_enabled() -> bool:
    """Option d'explication LLM (triage 3o). OFF par défaut : l'explication est
    strictement opt-in et n'entre JAMAIS dans le chemin de scoring. Ne s'arme
    qu'avec `OCULAR_LLM_ENABLED=1` ET un `OCULAR_LLM_BASE_URL` non vide."""
    return os.environ.get("OCULAR_LLM_ENABLED", "0") == "1"


def llm_base_url() -> str:
    """Base URL OpenAI-compatible (ex. `https://host/v1`). Vide par défaut =
    endpoint /explain désarmé (404)."""
    return os.environ.get("OCULAR_LLM_BASE_URL", "").strip()


def llm_model() -> str:
    return os.environ.get("OCULAR_LLM_MODEL", "").strip()


def llm_allow_internal() -> bool:
    """Opt-in explicite : autorise un `llm_base_url()` interne (loopback /
    RFC1918 / link-local) pour un LLM auto-hébergé. Par défaut False → la garde
    egress (`validate_capture_url`) rejette tout hôte interne avant l'appel."""
    return os.environ.get("OCULAR_LLM_ALLOW_INTERNAL", "0") == "1"
