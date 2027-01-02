<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Ocular — Ce dont il dépend

Une dépendance de moins, c'est une faille de moins à suivre. Mais du code maison à la place d'une
bibliothèque éprouvée peut être moins sûr. Règle suivie : retirer ce qui ne sert pas, garder ce qui lit
un protocole ou un format compliqué. État au 2 janvier 2027.

## Par service

| service | logiciels externes | pourquoi les garder |
|---|---|---|
| `egress` | aucun, hors Python | seule sortie des pages vers Internet : rien d'autre à surveiller |
| `sandbox` | client Docker | lance les conteneurs |
| `broker` | redis-py, pydantic | file des captures ; contrôle de la forme des résultats |
| `web` | FastAPI, uvicorn, redis-py, pydantic, websockets | HTTP et WebSocket exposés : des lecteurs de protocole éprouvés valent mieux que les nôtres |
| `redis` | Valkey | file et registre en mémoire, mot de passe en option |
| `gateway` | nginx (`alpine-slim`) | tient le port publié et relaie des octets |
| capture légère, HTML soumis | Chromium, Playwright, pydantic, yara-x | le navigateur, son pilote, le moteur de règles |
| capture complète | Camoufox, Playwright, OpenCV, NumPy, pydantic, yara-x, Xvfb, xdotool | idem, et la case Turnstile, trouvée à l'image puis cliquée |
| session interactive | la même image, plus x11vnc, matchbox, FastAPI, uvicorn, websockets, curl | l'écran à distance |

L'interface est en JavaScript sans cadre ni étape de construction. Elle embarque noVNC et deux polices
([`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md)). La vérification des jetons OIDC, l'appel au LLM et les
webhooks n'emploient que la bibliothèque standard.

Ne servent qu'aux tests, donc dans aucune image livrée : pytest, fakeredis, httpx, jsonschema, ruff, mypy.

## Ce qui ne vaut pas d'être retiré

- **OpenCV** : il faudrait réécrire un décodeur PNG et une recherche d'image à plusieurs échelles, pour un
  clic qu'on ne peut vérifier que contre un vrai Turnstile.
- **Valkey** : SQLite pourrait tenir la file, mais le registre des sessions, les attentes et les expirations
  s'appuient dessus. C'est une réécriture de toute la coordination.
- **nginx** : une centaine de lignes de Python le remplaceraient, à l'endroit le plus exposé, pour
  un relais qu'il fait bien.
- **La bibliothèque `camoufox`** : elle compose l'identité du navigateur, qu'un site compare à celle d'un
  vrai visiteur. C'est elle qui apporte `orjson` (voir plus bas).

## Pourquoi Python, et pas Rust

Ocular est parti d'un outil interne déjà écrit en Python, qui pilotait Camoufox et reconnaissait la case
Turnstile avec OpenCV (choix D5, D6 et D8 du
[document d'origine](superpowers/specs/2026-07-12-ocular-moteur-unifie-design.md)). Le langage n'y est pas
discuté pour lui-même. Playwright, qui pilote les deux navigateurs, n'a pas de version Rust officielle.

Réécrire seulement les parties exposées au réseau ne vaut pas le coût aujourd'hui :

- Python protège déjà des erreurs de mémoire, principal apport de Rust en sécurité ;
- `egress` n'a aucune bibliothèque externe. En Rust, il en faudrait plusieurs dizaines ;
- le temps de calcul est dans le navigateur, déjà en C++ et en Rust.

Ce choix serait à revoir si `egress` limitait un jour le débit. Le moteur YARA, qui lit des contenus
hostiles, est déjà en Rust.

## Failles connues et non corrigées

Ces points ne se règlent pas par une mise à jour.

- **Camoufox suit Firefox avec retard.** Ocular livre la version 159.0 (`beta.44`). Les versions suivantes
  de Camoufox, jusqu'à `beta.54`, sont encore sur Firefox 159, alors que Firefox 162 corrige entre autres des
  failles de sortie du bac à sable (CVE-2026-147030, CVE-2026-147065, CVE-2026-147068). Une page qui en exploite une tient
  le conteneur de capture, qui n'a ni réseau direct, ni privilège, ni disque : voir
  [`DEPLOY-SECURITY.md`](DEPLOY-SECURITY.md) §1. À monter dès que Camoufox passe à Firefox 162. Les copies
  de Camoufox publiées par des tiers sous des versions plus récentes ne sont pas à employer.
- **`orjson`**, apporté par `camoufox` dans l'image de capture : PYSEC-2026-4403 à 4406, sans version
  corrigée. Il ne lit que des fichiers livrés avec le navigateur et les réglages de lancement, jamais
  le contenu d'une page.
- **Paquets Debian des images** : plusieurs avis, sans correctif publié par Debian. `make update` les reprend
  dès qu'ils le sont.

## Tenir à jour

- `make update` reprend images de base, paquets système et bibliothèques. À faire au moins une fois par mois.
- La CI refuse un changement si une bibliothèque Python porte un avis connu (`pip-audit`).
- Dependabot propose les montées de ce qui est figé : images de base, actions GitHub, `ruff`, `yara-x`. Ses
  PR échouent au contrôle d'identité des commits : reprendre le changement dans un commit du projet, et la
  PR se ferme d'elle-même.
- Chromium et Camoufox se montent à la main : [`DEPLOY-SECURITY.md`](DEPLOY-SECURITY.md) §2.6.
- noVNC : recopier `core/` et `vendor/` du paquet npm `@novnc/novnc`, avec sa licence.
