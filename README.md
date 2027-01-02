# Ocular

Ouvre une page suspecte à la place de l'analyste, dans un conteneur jetable, et rend des images,
des faits mesurés et un verdict. La page n'atteint jamais le navigateur de l'analyste.

| | |
|---|---|
| [`docs/SIEM.md`](docs/SIEM.md) | envoyer des URL par lots, recevoir les verdicts |
| [`docs/DEPLOY-SECURITY.md`](docs/DEPLOY-SECURITY.md) | à lire avant un déploiement en réseau d'entreprise |
| [`docs/DEPENDANCES.md`](docs/DEPENDANCES.md) | ce dont Ocular dépend, pourquoi, et comment le tenir à jour |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | ce qui est livré, ce qui reste ouvert, les limites |
| `docs/superpowers/` | plans et choix d'origine, datés : l'historique, pas l'état actuel |

**Pour commencer**, il faut Docker (28 ou plus récent de préférence) avec Compose, `make`, et environ
10 Go de disque pour les images :

```sh
cp deploy/.env.example deploy/.env    # puis y poser OCULAR_TOKEN et OCULAR_DOCKER_GID
make up                               # http://localhost:8000
make update                           # de temps en temps : correctifs de sécurité, voir « Mettre à jour »
```

## Aperçu

**Verdict et score décomposé.** Chaque contribution au score est affichée : le
score n'est jamais un nombre opaque, il se relit ligne à ligne.

![Verdict « malicious » sur un échantillon hostile : priorité 100/100 en bande
haute, avec le détail de chaque contribution au score — cluster d'obfuscation,
langage d'urgence, identifiants postés vers un domaine externe, exfiltration
mailto.](docs/images/verdict.png)

**Soumission.** URL ou HTML collé, et un **DSL scripté borné** — une séquence
`click/fill/sleep/press/scroll/capture` rejouée après le chargement, sans
jamais exécuter de JavaScript arbitraire.

![Vue de soumission : bascule URL / HTML, champ d'URL indiquant que le domaine
nu est accepté et la capture furtive assurée par Camoufox avec gestion du
Turnstile, puis un champ de script JSON optionnel avec son exemple et trois
modèles prêts à l'emploi — accepter les cookies, remplir un formulaire,
capture pleine page.](docs/images/soumission.png)

**Détections statiques**, classées par sévérité, avec l'extrait de code et la
ligne qui les déclenche.

![Liste des détections : évaluation de code dynamique, écriture DOM directe,
formulaire et script externes, décodages base64 et URL, textes de vérification
de compte — chacune avec son extrait de code et son numéro de ligne.](docs/images/detections.png)

**Session interactive isolée.** La page hostile est rendue dans un conteneur
éphémère, sur son propre réseau, et pilotée à distance : le contenu n'atteint
jamais le navigateur de l'analyste.

![Session interactive : une page web rendue dans le conteneur isolé et affichée
via noVNC, avec la barre d'action (agrandir, marquer le Turnstile comme passé,
sauvegarder l'analyse, fermer la session).](docs/images/session-interactive.png)

> Ces captures sont produites **par Ocular lui-même** — le moteur furtif du
> projet pilote sa propre interface.

## Utiliser

### En local (CLI, sans docker compose)

`make analyze` lance le moteur depuis l'hôte, avec Python 3.11 ou plus récent :

```sh
python3 -m venv .venv && .venv/bin/pip install -e .    # une fois
make analyze FILE=suspect.html
```

Construit l'image `ocular-runner-analysis` si besoin, lance l'analyse dans le conteneur durci
(`--network none`, seccomp, `--read-only`, utilisateur non-root) et affiche le résultat JSON.

### Analyser une URL (recon live)

```sh
make analyze URL=https://exemple-suspect.tld
```

Construit `ocular-runner-analysis` **et** `ocular-runner-recon` si besoin, puis lance une
capture live (profil `capture` : Camoufox anti-detect + Xvfb, résolution auto du Turnstile
Cloudflare via vision) dans le conteneur durci — `--cap-drop ALL`, seccomp dédié, `--read-only`,
utilisateur non-root — et affiche le résultat JSON (verdict statique calculé sur le DOM capturé).

**Ce que la capture relève.** La page est observée au moins 8 s après son chargement, jusqu'à 15 s
si elle reste active ou annonce une redirection (`OCULAR_CAPTURE_OBSERVE_S`,
`OCULAR_CAPTURE_OBSERVE_MAX_S`) : une page hostile n'agit pas au chargement, elle attend.
Un HTML soumis (profil `analysis`) est ouvert comme un fichier du disque et observé de la même façon,
sans réseau ; s'il n'a ni script ni cadre, il est jugé dès son affichage. Un envoi dont le contenu n'a
pas pu être lu interdit le verdict « benign ».

| relevé | détail |
|---|---|
| redirections | HTTP, `location`, `meta refresh`, y compris tardives, avec âge et titulaire des domaines |
| téléchargements | nom, empreinte sha256, taille, type d'après la **signature**, déclenché avec ou sans clic, fabriqué dans la page (HTML smuggling) ou non. Le fichier n'est **jamais conservé** |
| formulaires | document principal, iframes, popups et shadow DOM, ouverts ou fermés, avec leur origine ; et ceux que la page n'a montrés qu'un moment, sans la valeur des champs quand quelqu'un y saisit |
| destination réelle d'un mot de passe | une fois tout relevé, la page est coupée du réseau, puis son formulaire est rempli de fausses valeurs et envoyé : rien ne sort, mais la requête dit où elle allait, même si un script ne change l'adresse qu'à l'envoi (`"source": "submitted"`). Vers un autre site, elle accuse comme un formulaire externe |
| textes montrés un moment | un message alarmant qui disparaît est jugé avec le document qui le portait |
| liens | texte affiché et adresse réelle de chacun, document principal, iframes, popups et shadow DOM ; ceux qui quittent le site d'abord (300 au plus) |
| scripts écrits dans la page | leur code (les 2000 premiers caractères, 40 scripts au plus), empreinte et taille |
| départ automatique | la page part vers un autre site sans qu'on clique : signalé, mais n'accuse pas seul. Ni en session ni en capture scriptée, où quelqu'un agit |
| marque imitée | la page se présente comme une marque connue (`engine/brands.py`), et part seule là où mène aussi le lien à son nom, ou demande un mot de passe hors de ses domaines, sous son nom ou sous son seul logo : « suspicious ». Un nom de marque seul n'accuse pas |
| scripts externes | URL, empreinte, taille (1000 au plus), motifs d'obfuscation (indicatifs : jQuery en contient, ils n'entrent pas dans le verdict) |
| règles YARA | documents, scripts et fichiers sont comparés à des règles qui reconnaissent des contenus malveillants connus (voir plus bas) |
| Web Workers | code (empreinte, taille, motifs) et requêtes : adresse complète, méthode et contenu envoyé, messages WebSocket compris, même d'un worker qui se ferme aussitôt, d'un Service Worker ou d'un SharedWorker. Le navigateur le dit lui-même, sans que la page y ait prise |
| WebSocket | adresse, messages **envoyés** et **reçus** par la page ou ses workers ; des reçus, le début (8 Kio) des cent premiers et des cent derniers, affiché en texte et sans effet sur le verdict |
| hôtes demandés en coulisse | vus du proxy de sortie, par lequel tout passe. L'hôte seulement, et seulement si la liste réseau n'en donne aucune adresse : connexion ouverte d'avance, par exemple |
| écran | à l'arrivée, puis après observation si l'image a changé, et les deux premières popups |

**Règles YARA.** Ocular livre une vingtaine de règles à lui (`engine/yara/`) : faux « captcha » qui
fait coller une commande, programme caché dans la page, mots de passe envoyés à un robot Telegram ou un
salon Discord, raccourci ou script Windows piégé, macro qui démarre seule, `facture.pdf.exe` dans une
archive… Pour ajouter les vôtres, ou un jeu public :

```bash
make yara-rules DIR=chemin/vers/regles   # fichiers .yar et .yara, sous-dossiers compris
```

La commande vérifie les règles, dit lesquelles sont refusées et pourquoi, puis **remplace** les
précédentes ; les captures suivantes s'en servent, sans redémarrage. Une règle pèse sur le verdict selon
sa ligne `meta: verdict = "info"`, `"suspicious"` ou `"malicious"` ; sans cette ligne, `suspicious`.
`content` y vaut `"document"`, `"script"` ou `"download"` ; `filename`, `filepath` et `extension` sont
aussi définis. Un jeu public vient avec sa licence et ses faux positifs : l'essayer sur vos propres
sites avant de s'y fier. Les règles YARA ne remplacent pas un antivirus : elles ne reconnaissent que ce
qu'elles décrivent.

**Débit.** Le broker mène plusieurs captures de front, autant que la mémoire de l'hôte le permet
(`OCULAR_MAX_PARALLEL_JOBS`, `OCULAR_MIN_FREE_MEMORY_MIB`). Ordres de grandeur mesurés sur des sites
publics courants :

| | durée | CPU par page | mémoire par page |
|---|---|---|---|
| un conteneur par page (défaut) | 14 à 28 s | 12 à 28 s | 0,7 à 1,2 Gio |
| huit pages par navigateur (`OCULAR_PAGES_PER_BROWSER=8`) | ~35 s le lot | ~11 s | ~0,3 Gio |

Soit, à la louche, **15 captures par minute pour 4 vCPU** par défaut, et une vingtaine en lot. Le coût
est celui du site visité : aucun réglage ne le fait disparaître. Le mode lot **affaiblit l'isolation**
entre les pages — lire [`docs/DEPLOY-SECURITY.md`](docs/DEPLOY-SECURITY.md) §1 avant de l'activer.

**Mode léger** (`"mode": "light"` dans l'API) : un premier regard sous Chromium, ~3 s de CPU et
~0,3 Gio par page ordinaire, trois fois moins de calcul que le mode complet. Un site peut reconnaître ce navigateur : le mode léger ne rend donc
jamais « benign ». Une page accusée et lue en entier est rendue telle quelle, tout autre doute est recapturé d'office par Camoufox. Fait pour trier un flux,
pas pour innocenter une URL ([`docs/SIEM.md`](docs/SIEM.md) §5). `OCULAR_LIGHT_PAGES_PER_BROWSER=8`
double le rythme de ces premiers regards en gardant chaque capture complète seule dans son conteneur.

Si aucun document n'a pu être lu (navigateur mort, connexion refusée, URL qui livre directement un
fichier), le verdict est `unknown`, jamais `benign` : rien n'a été jugé. Un site dont le navigateur refuse
le certificat est ouvert quand même, comme par un visiteur qui accepte le risque, et le refus est dit. Si la connexion
chiffrée elle-même échoue, la page est relue en `http` et n'innocente pas le lien. Une page d'erreur du site
(403, 404, 500) ne l'innocente pas non plus : il répond aussi cela à un visiteur qu'il écarte. Une page qui
fait tomber son navigateur, se ferme ou se fige n'efface pas ses traces : ce qui a été vu est rendu, et
`incomplete` dit pourquoi la suite manque ([`docs/SIEM.md`](docs/SIEM.md)).

**Auto-résolution Turnstile.** Repose sur un rendu headed réel dans le Xvfb du conteneur
(`runner_recon/vision.py` + `xdotool`) : template matching sur le screenshot pour localiser la
case, puis clic **OS** (X11 réel, pas `page.mouse`) pour franchir la vérification `isTrusted`
d'un widget interactif. Le widget se chargeant dans une iframe async, `solve_turnstile`
(`runner_recon/capture.py`) retente la détection ~6 fois sur ~4s avant de conclure à l'absence de
Turnstile. Les coordonnées de clic sont mappées du repère **image** (viewport du screenshot,
ce que renvoie `vision.detect()`) au repère **écran** (ce qu'attend `xdotool`) via
`window.mozInnerScreenX/Y` (offset du chrome Firefox, API Gecko) et `devicePixelRatio`
(`vision.image_to_screen`) — sans cet offset le clic tombe à côté de la case. Après le clic,
une nouvelle détection vérifie que la case a bien disparu avant de marquer `turnstile_solved`
(jamais un `True` optimiste non vérifié). **Limite connue** : le mapping, la boucle de retry et
la logique de vérification sont couverts par des tests unitaires (page/vision mockées, cf.
`tests/test_vision_coords.py` et `tests/test_capture_logic.py`) et par le smoke d'intégration
docker sur une page sans Turnstile (`tests/test_deploy_images.py::test_runner_recon_image_builds_and_navigates`),
mais la résolution effective d'un **vrai** challenge Cloudflare n'a pas pu être validée en bout
en bout dans cet environnement — à confirmer contre une cible réelle.

**⚠️ Avertissement — exposition IP.** Contrairement au profil `analysis` (`--network none`),
le profil `capture` a le réseau **activé** : le conteneur `ocular-runner-recon` effectue une
vraie requête sortante vers l'URL cible, ce qui expose l'IP de la machine qui exécute Ocular à
la cible (et à tout service tiers qu'elle charge). Pour analyser une cible sans révéler son IP
réelle (recon offensive, cible potentiellement hostile ou surveillée), faire transiter ce trafic
par un VPN ou Tor via les variables `HTTP_PROXY`/`HTTPS_PROXY`, lues et transmises au conteneur
par `broker/launcher.py` :

```sh
HTTPS_PROXY=socks5h://127.0.0.1:9050 make analyze URL=https://exemple-suspect.tld
```

Une garde SSRF (`engine/ssrf.py`) bloque en amont les URL dont l'hôte résout vers une IP privée
(RFC1918), loopback, link-local ou le service de metadata cloud (`169.254.169.254`) — best-effort
au moment du submit, pas une protection complète contre le DNS-rebinding (cf. docstring du
module).

### Via l'API (web + broker + redis, avec docker compose)

```sh
OCULAR_TOKEN=<jeton-fort> make up      # port 8000 déjà pris : OCULAR_PORT=8010, ici ou dans deploy/.env
curl -X POST http://localhost:8000/jobs \
  -H "Authorization: Bearer $OCULAR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"profile": "analysis", "html": "<html>...</html>"}'
curl http://localhost:8000/jobs/<job_id> \
  -H "Authorization: Bearer $OCULAR_TOKEN"
```

Toutes les routes exigent `Authorization: Bearer $OCULAR_TOKEN` ; sans `OCULAR_TOKEN` configuré
côté serveur, l'API répond `503` (fail-closed), jamais un accès sans auth.

### Depuis un SIEM

Envoi par lots de 100 URL, réutilisation d'une capture récente, priorités, limites par analyste,
résumé pour machine, et fin de job lue par curseur ou reçue par webhook signé :
[`docs/SIEM.md`](docs/SIEM.md).

```sh
curl -X POST http://localhost:8000/jobs/batch \
  -H "Authorization: Bearer $OCULAR_TOKEN" -H "Content-Type: application/json" \
  -d '{"urls": ["https://exemple-suspect.tld/a", "https://exemple-suspect.tld/b"]}'
```

### Tier dynamique scripté (3c)

Le profil `capture` seul ne voit que ce qui se charge **au chargement de la page**. Or beaucoup de
comportements hostiles ne se déclenchent qu'**après une interaction** : formulaire de phishing
multi-étapes (identifiants → OTP → redirection), balise de tracking posée uniquement au clic
(« beacon »), contenu qui ne s'affiche qu'après un `scroll` ou la fermeture d'un consentement. Le
tier scripté rejoue une **séquence d'actions déclarative** dans le même conteneur `capture`
(`ocular-runner-recon`, aucune image supplémentaire) pendant que le trafic réseau est capturé, pour
révéler ces appels post-interaction en un run éphémère et jetable.

**Le DSL.** Une liste de *steps*, chacun un objet à une seule clé parmi les verbes en allowlist
`goto`, `fill`, `click`, `wait`, `press`, `capture`, `scroll` :

```json
[
  {"click": "#accept-cookies"},
  {"fill": {"sel": "#email", "value": "victime@exemple.tld"}},
  {"click": "#submit"},
  {"wait": 1000},
  {"capture": "apres-soumission"}
]
```

`goto` navigue vers une nouvelle URL (revalidée SSRF), `fill` remplit un champ (`{sel, value}`),
`click`/`wait`(ms ou `{selector}`)/`press` (touche en allowlist) pilotent l'interaction, `scroll`
déplace la page (`"top"`/`"bottom"`/pixels), `capture` prend un screenshot labellisé. Un `capture`
final est **ajouté automatiquement** si la séquence ne s'y termine pas déjà, pour toujours obtenir
un état de fin. Bornes strictes : ≤ 50 steps, sélecteur ≤ 500 caractères, valeur `fill` ≤ 2000,
`wait` ≤ 30000 ms, `scroll` ≤ 100000 px, label ≤ 64 caractères — tout dépassement ou verbe hors
allowlist est rejeté avant exécution.

**Garanties de sécurité.**

- **Aucun JS arbitraire, aucun `eval`** : les verbes sont une allowlist stricte validée par
  `engine.steps.validate_steps` (source unique, importée à la fois par le web et par le runner —
  pas de seconde implémentation qui pourrait diverger) ; sélecteurs et valeurs passent par l'**API
  locator** Playwright (`page.locator`, `page.fill`), jamais interpolés dans du code exécuté.
- **Steps transmis par stdin, jamais par argument ni variable d'environnement** : le broker écrit
  `{"url": ..., "steps": [...]}` sur l'entrée standard du conteneur (`docker run --rm -i`) — les
  steps (et donc les valeurs saisies) sont **absents de `docker inspect`** et des arguments de
  commande visibles par les autres processus de l'hôte.
- **Valeurs `fill` redigées** : toute valeur de champ est remplacée par `"***"` dans le journal
  d'actions renvoyé au client et dans les logs — jamais de mot de passe/identifiant en clair
  stocké ou affiché après l'exécution.
- **SSRF sur l'URL initiale ET chaque `goto`** : `engine.ssrf.validate_capture_url` s'applique à
  l'URL de départ comme à toute navigation demandée en cours de séquence (mêmes règles que le
  profil `capture` — IP privées/loopback/link-local/metadata cloud bloquées en amont).
- **Même durcissement conteneur que le profil `capture` 3a**, réutilisé tel quel (pas de
  duplication) : `--cap-drop ALL`, seccomp dédié, `--read-only`, non-root, réseau activé
  uniquement pour joindre la cible (mêmes avertissements IP/proxy que ci-dessus).

**Utilisation.**

```sh
cat > steps.json <<'EOF'
[{"click": "#accept-cookies"}, {"fill": {"sel": "#email", "value": "test@exemple.tld"}},
 {"click": "#submit"}, {"wait": 1000}, {"capture": "apres-soumission"}]
EOF
OCULAR_TOKEN=<jeton-fort> make script URL=https://exemple-suspect.tld STEPS=steps.json
```

`make script` lit le fichier `STEPS`, construit `{"profile":"capture","url":$URL,"steps":<contenu>}`
et le soumet à `POST /jobs` — même mécanisme et même jeton `Authorization: Bearer $OCULAR_TOKEN` que
la section « Via l'API » ci-dessus. Steps invalides (verbe inconnu, borne dépassée, SSRF sur un
`goto`) → `422` avec le motif de rejet. Le résultat expose le **journal d'actions** (`dynamic_steps` :
action, succès, durée, erreur éventuelle — valeurs déjà redigées) et la **galerie de captures
labellisées**, aussi bien depuis l'API que depuis le formulaire scripté de l'UI (`http://localhost:8000`,
onglet capture — champ « script » au format JSON ci-dessus).

### Via l'UI

```sh
OCULAR_TOKEN=<jeton-fort> make up
```

Puis ouvrir `http://localhost:8000` — connexion avec le jeton, soumission de job, suivi des
jobs, détail (captures, DOM) en PWA installable.

### Interactif (navigation manuelle)

Pour les cas où l'analyse automatique (profils `analysis`/`capture`) ne suffit pas — cible qui
détecte l'automatisation, formulaire à remplir à la main, navigation multi-étapes — Ocular
propose une session interactive : un conteneur Camoufox headed persistant, piloté à la souris/
clavier depuis le navigateur de l'analyste via un client noVNC embarqué dans l'UI.

**Modèle de sécurité — pixels-only.** L'analyste ne parle jamais directement au conteneur
cible :

- **Rendu pixels uniquement**, via la gateway web : le navigateur de l'analyste ouvre un
  WebSocket vers `web` (`/sessions/{id}/ws`, auth par sous-protocole — le jeton capability ne
  transite jamais dans l'URL ni les logs), qui relaie le flux RFB/noVNC depuis le conteneur de
  session, sur le réseau Docker **dédié à cette session** (`ocular-sess-net-{id}`, créé au
  lancement et détruit au teardown ; le `web` y est attaché dynamiquement pour le seul besoin
  du proxy). Aucun DOM, aucun cookie, aucun
  fichier téléchargé côté cible n'atteint jamais la machine de l'analyste — seulement une image.
- **Presse-papiers coupé à la source** : le serveur VNC du conteneur tourne avec
  `x11vnc -noclipboard -nosetclipboard` (`runner_recon_vnc/entrypoint_vnc.sh`) — aucun texte ne
  peut transiter entre le presse-papiers de l'analyste et la session, quel que soit le client
  noVNC utilisé côté navigateur.
- **Aucun port hôte publié** : le conteneur de session (`ocular-runner-recon-vnc`) est lancé par
  le service `sandbox` sans `-p`/`--publish` (`sandbox/sessions.py`) ; `session_server`
  (8090) et le pont WebSocket (6080) écoutent sur `0.0.0.0` uniquement parce qu'il n'y a rien à
  publier vers l'hôte — l'isolation vient de l'absence de mapping combinée au réseau interne
  **dédié à la session**, jamais d'un bind localhost. Le serveur VNC brut (5900) n'écoute lui QUE sur
  `localhost` à l'intérieur du conteneur ; seul ce pont (même conteneur) y accède.
- **Isolation inter-sessions** : chaque session obtient son **propre** réseau docker
  (`ocular-sess-net-{id}`), créé au lancement et supprimé au teardown. Deux
  sessions sont donc sur des réseaux **disjoints** : une session compromise ne peut pas joindre
  le `:6080` (pont WebSocket, sans auth propre) ni le `:8090` d'un pair — elle ne le voit tout
  simplement pas. Seul le `web` est attaché à chaque réseau de session (nécessaire au proxy) ;
  le broker, lui, n'y est attaché à aucun. Prouvé par
  `tests/test_session_isolation_integration.py`.
- **Conteneur éphémère + reaper** : chaque session a une durée de vie bornée — TTL absolu
  (`OCULAR_SESSION_TTL`, 1800 s par défaut) et timeout d'inactivité (`OCULAR_SESSION_IDLE`,
  600 s), contrôlés par un reaper qui tourne dans le broker (thread démon, intervalle
  `OCULAR_REAPER_INTERVAL`, 60 s) et détruit (`docker rm -f`) tout conteneur
  expiré, même orphelin (nom déterministe `ocular-sess-{id}`, pas de dépendance au registre).
- **Balayage des orphelins** : au démarrage du broker *et* périodiquement (thread démon,
  intervalle `OCULAR_SWEEP_INTERVAL`, 600 s), les conteneurs `ocular-sess-*` et les réseaux
  `ocular-sess-net-*` sans session vivante au registre sont supprimés. Sans ce passage
  périodique, un résidu né en cours de vie (teardown partiellement échoué, conteneur tué hors
  flux) retiendrait un sous-réseau du pool d'adresses Docker — ressource finie — jusqu'au
  prochain redémarrage du broker.

**⚠️ Avertissement — IP exposée et contenu rendu côté conteneur.** Comme le profil `capture`, une
session interactive fait naviguer réellement Camoufox vers l'URL cible (ou rend le HTML fourni) :
l'IP de la machine qui exécute Ocular est exposée à la cible (utiliser `HTTPS_PROXY`/Tor si
nécessaire, cf. section précédente). Le contenu potentiellement hostile de la cible (JS, popups,
téléchargements déclenchés automatiquement) s'exécute et se rend **dans le conteneur durci**
(`--cap-drop ALL`, seccomp recon, `--read-only`, non-root) — jamais sur la machine de l'analyste,
qui ne reçoit que des pixels.

**Ouvrir une session — la création est ASYNCHRONE (202) :**

```sh
curl -X POST http://localhost:8000/sessions \
  -H "Authorization: Bearer $OCULAR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://exemple-suspect.tld"}'
# HTTP 202 Accepted (réponse en < 1 s)
# -> {"session_id": "sess-…", "token": "…", "ready_timeout_s": 30.0}
#    token : capability WS, valable tant que la session vit
#    ready_timeout_s : passé ce délai sans être prête, la session est détruite
```

> **202 ne veut PAS dire « prête ».** La session est *acceptée* ; son conteneur met encore ~7-9 s
> à démarrer. Il faut ensuite **sonder** sa disponibilité (ci-dessous) avant de brancher le
> WebSocket noVNC ou de capturer.

Cette route était autrefois **synchrone** : elle attendait la disponibilité (jusqu'à
`OCULAR_SESSION_READY_TIMEOUT`, 30 s) avant de répondre. Un client qui abandonnait pendant
l'attente — timeout, `Ctrl-C`, proxy amont, onglet fermé — n'apprenait **jamais** son
`session_id` alors que la session était déjà créée : elle immobilisait un conteneur (~4 Go) et un
sous-réseau du pool docker jusqu'à son TTL, **sans que personne ne puisse la supprimer**. Le
client reçoit désormais l'identifiant immédiatement et peut donc toujours nettoyer.

**Sonder la disponibilité :** `GET /sessions/{session_id}`

```sh
curl http://localhost:8000/sessions/sess-… -H "Authorization: Bearer $OCULAR_TOKEN"
# -> {"session_id":"sess-…","state":"starting","ready":false,
#     "kind":"recon-vnc","target":"https://exemple-suspect.tld/","created_at":…,"last_activity":…}
```

| `state` | signification |
| --- | --- |
| `pending` | acceptée, son conteneur n'est **pas encore lancé** : les sessions sont lancées une par une |
| `starting` | conteneur lancé, son `session_server` ne répond pas encore `/health` |
| `ready` | prête : WebSocket noVNC et `/capture` utilisables |
| `failed` | échec définitif : la réponse porte `code` et `error`, la session est détruite |

| `code` | |
| --- | --- |
| `no_egress` | le service `egress` ne répond pas : la session ne pourrait joindre aucun site |
| `browser_failed` | le navigateur ne s'est pas ouvert, ou s'est arrêté |
| `launch_failed` | le conteneur n'a pas pu être lancé |
| `start_timeout` | la session n'était pas prête après `ready_timeout_s` |

`ready` (booléen) est le dérivé `state == "ready"` : s'arrêter dessus plutôt que sur une liste
d'états intermédiaires codée en dur, pour survivre à l'ajout d'un état.

La réponse ne contient **jamais** le token capability WS ni le secret de frontière conteneur
(même filtrage que `GET /sessions`) ; `owner` n'est rendu qu'à un admin. Comme toutes les routes
de session, elle rend **404** aussi bien pour une session inconnue que pour celle d'un autre
analyste (indistinguables à dessein : pas d'oracle d'existence) — l'admin passe outre.

**Nettoyage — la contrepartie du 202.** Si la disponibilité n'arrive pas dans un délai
raisonnable, ou si le sondage échoue, le client **doit** appeler `DELETE /sessions/{session_id}`.
Un `failed` ou un 404 pendant le sondage est un échec terminal, pas un état d'attente : le serveur
a renoncé, ou la session a été supprimée. La cause d'un échec reste lisible un quart d'heure après
la destruction de la session, par son propriétaire.

**Panne en cours de session.** `GET /sessions/{session_id}/live` et le résultat de `/capture` portent
`incomplete` : `no_egress` si le filtre de sortie a été perdu, `no_dns` si le DNS ne répondait plus,
`browser_failed` si le navigateur s'est arrêté. Le verdict n'est alors jamais `benign`, pas plus que devant une page d'erreur du navigateur.

Le client noVNC de l'UI se connecte ensuite à `/sessions/{session_id}/ws` avec ce jeton comme
sous-protocole WebSocket. Plus simple : ouvrir `#/interactive` dans l'UI (`http://localhost:8000`
une fois connecté avec `$OCULAR_TOKEN`), qui gère la création de session, le sondage (avec
progression visible), le nettoyage en cas d'échec et l'affichage noVNC sans manipuler l'API
directement.

### Sauvegardes et verdict de l'analyste

Un résultat expire au bout de 24 h. `POST /saved` (`{"job_id": "…", "label": "…"}`) le garde, avec ses
images, dans une base SQLite du volume `ocular-saved`. `GET /saved` les liste,
`GET /saved/{id}/result` en rend une. `POST /saved/{id}/verdict` y ajoute l'avis d'un analyste, signé de
son nom, à côté du verdict calculé, qui n'est jamais écrasé. Supprimer demande le rôle admin.

### Portabilité authentification & secrets

Ocular n'impose **aucun** fournisseur d'identité ni gestionnaire de secrets — c'est un choix
délibéré de portabilité :

- **Authentification** : toutes les routes protégées (`/jobs*`, `/saved*`, `/sessions*`)
  exigent un simple jeton `Authorization: Bearer $OCULAR_TOKEN` vérifié côté serveur
  (`web/app.py`). Ce jeton opaque fonctionne aussi bien seul (déploiement mono-utilisateur) que
  derrière **n'importe quel** reverse-proxy ou couche SSO en amont (Authentik, Authelia, OIDC
  générique, LDAP, Basic Auth Caddy/Nginx…) — Ocular ne connaît ni ne dépend d'un fournisseur en
  particulier ; le proxy n'a qu'à transmettre ou fixer l'en-tête `Authorization`.
- **Secrets** : `OCULAR_TOKEN`, `OCULAR_ADMIN_TOKEN` (et tout autre secret) sont lus depuis des
  variables d'environnement (`deploy/.env`, cf. `deploy/.env.example`). N'importe quel
  gestionnaire de secrets capable d'injecter des variables d'environnement au démarrage du
  conteneur (Vault, SOPS, `docker compose --env-file`, secrets Kubernetes, gestionnaire du
  VPS…) fonctionne sans modification — **aucun n'est requis** : un simple fichier `.env` local
  suffit pour un déploiement mono-VPS.

#### Identité IdP (forward-auth) — optionnel

Pour tracer **qui** analyse/tranche (verdict analyste, provenance des sauvegardes), Ocular peut
dériver l'identité de l'utilisateur depuis les en-têtes injectés par un reverse-proxy
authentifié — compatible **n'importe quel** IdP (Keycloak, Authentik, Authelia, oauth2-proxy,
LDAP fronté par un proxy…), sans verrouillage.

- **Désactivé par défaut.** L'en-tête d'identité n'est lu que si `OCULAR_TRUST_FORWARD_AUTH=1`.
  Sans cette variable, seul le `Bearer $OCULAR_TOKEN` authentifie (comportement inchangé).
- Variables : `OCULAR_TRUST_FORWARD_AUTH` (opt-in), `OCULAR_FORWARD_USER_HEADER`
  (défaut `X-Forwarded-User`), `OCULAR_FORWARD_EMAIL_HEADER` (défaut `X-Forwarded-Email`).
- Quand activé, une requête proxifiée porteuse de l'en-tête d'identité est autorisée
  automatiquement (l'analyste derrière l'IdP n'a **aucun jeton à coller**) ; l'identité alimente
  `saved_by` et le verdict analyste. `GET /auth/whoami` renvoie l'identité de l'appelant.
- **IP cliente dans la piste d'audit** (même opt-in) : le frontal `gateway` détient le port
  publié et relaie en **L4**, donc le pair TCP vu par `web` est toujours le gateway. Quand
  `OCULAR_TRUST_FORWARD_AUTH=1`, la ligne d'audit `session create` prend l'IP dans
  `OCULAR_FORWARD_FOR_HEADER` (défaut `X-Forwarded-For`), **élément le plus à gauche** (le client
  d'origine ; la liste est construite par ajout successif). Sans l'opt-in, l'en-tête est ignoré
  et l'IP du pair est journalisée : une IP de frontal, honnête et connue, vaut mieux qu'une IP
  choisie par le client. Le gateway étant du L4, il transmet l'en-tête **inchangé** — c'est bien
  le reverse-proxy amont qui doit le poser et stripper les copies clientes.
- **Rôle admin via groupe IdP** (opt-in, nécessite aussi `OCULAR_TRUST_FORWARD_AUTH=1`) :
  définir `OCULAR_ADMIN_GROUP=<nom-de-groupe>` accorde le rôle admin (`DELETE /saved`) à tout
  appelant dont l'en-tête de groupes (`OCULAR_FORWARD_GROUPS_HEADER`, défaut `X-Forwarded-Groups`,
  liste séparée par des virgules) **contient exactement** ce groupe (comparaison sensible à la
  casse, sans espaces parasites — un `OCULAR_ADMIN_GROUP=" admins"` ne matchera pas `admins`).
  `X-Admin-Token` reste un fallback valable en parallèle. Vide (défaut) → admin uniquement via
  `X-Admin-Token`. `GET /auth/whoami` expose `groups` et `is_admin` (l'UI masque les contrôles
  admin aux non-admins — mais le backend reste la vraie garde).

> ⚠️ **IMPÉRATIF de sécurité.** N'activez `OCULAR_TRUST_FORWARD_AUTH` **que** derrière un
> reverse-proxy qui **authentifie ET supprime (strip) toute copie des en-têtes de confiance
> venant du client** — au minimum `X-Forwarded-User` **ET `X-Forwarded-Groups`** (et les en-têtes
> d'email/de groupes/d'IP que vous configurez, cf. `X-Forwarded-For` ci-dessus : non strippé, il
> laisse un client empoisonner l'IP de la piste d'audit). Sinon, un client peut usurper `X-Forwarded-User: x`
> ou, si `OCULAR_ADMIN_GROUP` est activé, `X-Forwarded-Groups: <groupe-admin>` et **escalader en
> admin**. Recommandations : (1) gardez `OCULAR_TOKEN`/`OCULAR_ADMIN_TOKEN` définis même en mode
> forward-auth (filet) ; (2) seul le proxy atteint `web` : il refuse
> tout appelant absent d'`OCULAR_FRONTENDS` (défaut `gateway`, le frontal de la pile). Un proxy qui
> parle à `web` sans passer par `gateway` doit y être ajouté, par son nom, son adresse ou son réseau
> (`gateway,traefik`), sinon il reçoit 403. Ne videz pas ce réglage : les sessions interactives
> atteignent `web`, et l'une d'elles, compromise, pourrait écrire ces en-têtes ; (3) le proxy doit **écraser** ces en-têtes, pas seulement les ajouter.

#### OIDC JWT in-app (sans reverse-proxy) — optionnel

Quand il n'y a **pas** de reverse-proxy authentifiant devant Ocular, le client peut présenter
directement le jeton d'accès de l'IdP : `Authorization: Bearer <jwt>`. Ocular en vérifie
lui-même la signature contre le JWKS du fournisseur (Keycloak, Authentik…), puis `iss`, `aud`
et `exp`. Contrairement au forward-auth, aucun tiers n'est cru sur parole : un client peut
forger l'en-tête qu'il veut, pas la signature.

- **L'écran d'une session** s'ouvre par un WebSocket, où un navigateur ne peut pas poser
  d'en-tête : l'UI y joint le jeton en sous-protocole. N'écrivez pas `Sec-WebSocket-Protocol`
  dans les journaux de vos proxys.
- Un compte nommé `token` est refusé : c'est l'identité des porteurs du jeton statique.
- **Désactivé par défaut.** Sans `OCULAR_OIDC_ENABLED=1`, aucun bearer n'est interprété comme
  un JWT et aucun appel JWKS n'est émis — comportement strictement inchangé.
- **Trois variables sont OBLIGATOIRES** ; s'il en manque une, **tout** jeton est refusé :
  `OCULAR_OIDC_ISSUER` (valeur exacte attendue en `iss`), `OCULAR_OIDC_AUDIENCE` (attendue en
  `aud`), `OCULAR_OIDC_JWKS_URL` (ex. `https://idp/realms/soc/protocol/openid-connect/certs`).
- **Côté IdP, le jeton doit PORTER l'audience attendue.** Vérifié sur un Keycloak 26.0 réel :
  un jeton du client `admin-cli` n'a AUCUN claim `aud` et se fait donc refuser
  (`aud-non-conforme`) — ce n'est pas un défaut, la RFC 9068 exige `aud` sur un jeton d'accès.
  Il faut un client muni d'un **mappeur d'audience** (`oidc-audience-mapper`, `included.client.audience`
  = la valeur d'`OCULAR_OIDC_AUDIENCE`). Un `aud` multi-valué — le cas courant, par exemple
  `["ocular", "master-realm", "account"]` — est accepté dès que l'audience attendue en fait partie.
- **Le JWKS doit être en HTTPS.** C'est l'ancre de confiance : qui répond à sa place publie ses
  propres clés et signe les jetons qu'il veut. Pour un IdP joignable seulement en clair sur le
  réseau interne, l'assumer explicitement avec `OCULAR_OIDC_ALLOW_INSECURE_JWKS=1`.
- **Piège Keycloak** : sans *audience mapper* sur le client du realm, `aud` vaut `account` et
  non votre `client_id` — les jetons seront refusés (à juste titre : sans contrôle d'audience,
  un jeton émis pour une autre application du même realm ouvrirait Ocular).
- Réglages : `OCULAR_OIDC_USERNAME_CLAIM` (défaut `preferred_username`, repli `sub`),
  `OCULAR_OIDC_GROUPS_CLAIM` (défaut `groups` ; **chemin pointé** accepté pour les rôles
  Keycloak : `realm_access.roles`), `OCULAR_OIDC_CLOCK_SKEW` (défaut 60 s),
  `OCULAR_OIDC_JWKS_TTL` (défaut 300 s), `OCULAR_OIDC_HTTP_TIMEOUT` (défaut 5 s).
- `OCULAR_ADMIN_GROUP` fonctionne à l'identique via le claim de groupes : `DELETE /saved` est
  accordé à qui présente un jeton valide contenant ce groupe. `GET /auth/whoami` renvoie
  `{"method": "oidc", ...}`.
- Algorithmes acceptés : **RS256/RS384/RS512** uniquement (défauts de Keycloak et d'Authentik).
  `none`, les algorithmes symétriques `HS*`, ainsi que `PS*`/`ES*` sont refusés.

Les trois voies coexistent ; l'ordre de préséance est **bearer statique → forward-auth → OIDC**,
de sorte que l'ajout de l'OIDC ne peut jamais changer la réponse d'une requête que les deux
premières tranchaient déjà.

## Déployer

Sur un VPS :

1. Créer `deploy/.env` (copie de `deploy/.env.example`) avec `OCULAR_TOKEN` **et** (si l'admin par
   token est voulu) `OCULAR_ADMIN_TOKEN`, tous deux générés par `openssl rand -base64 32` — jamais
   les valeurs d'exemple.
2. `make up` — construit automatiquement l'image runner (`build-runner` en dépendance) puis
   démarre les services (`redis`, tenu par Valkey, `web`, `broker`, `sandbox`, `egress`, `gateway`) via
   `docker compose`.
3. `make update` pour reprendre les correctifs (voir plus bas).
4. `make down` pour arrêter ; `make gc` pour nettoyer les artefacts orphelins (fichiers du
   volume `ocular-artifacts` dont plus aucun résultat Redis ne référence le ref). `make gc`
   s'exécute dans le conteneur `broker` (via `docker compose exec`, qui a accès au bon Redis
   et au volume partagé) — la stack doit être démarrée (`make up`) au préalable.

Les réglages se posent dans `deploy/.env` ; `deploy/.env.example` cite les principaux, et
`deploy/docker-compose.yml` montre ceux que chaque service reçoit. Un réglage absent de ce fichier, comme
les plafonds de [`docs/DEPLOY-SECURITY.md`](docs/DEPLOY-SECURITY.md) §2.10, doit y être ajouté au service
concerné pour avoir un effet.

### Mettre à jour

```sh
git pull
make update
```

`make up` réemploie les images déjà construites : une bibliothèque ou un paquet système corrigé entre-temps
n'y entre pas. `make update` reprend tout à neuf (plus de 1 Go à télécharger, dont le navigateur) puis
relance la pile. À faire au moins une fois par mois, et à chaque `git pull`. Les sauvegardes et les
images des pages sont gardées ; la file et les résultats non sauvegardés, en mémoire, peuvent être perdus.

Seul le service `sandbox` accède au socket Docker ; il tourne en non-root et l'obtient par le
groupe du socket : renseigner `OCULAR_DOCKER_GID` dans `deploy/.env` (`stat -c '%g'
/var/run/docker.sock`), sans quoi aucune capture ne démarre. Le tier `web` monte le volume partagé
`ocular-artifacts` en **lecture-écriture** — et non en lecture seule : il y écrit les artefacts des
captures de session interactive (`POST /sessions/{id}/capture`). Ce qui borne le risque n'est pas le
mode de montage mais le **store adressé par contenu** : `store_blobs` vérifie que `ref ==
sha256(contenu)` avant toute écriture, donc un `web` compromis ne peut déposer un blob que **sous son
propre nom de hash** — il ne peut pas empoisonner une entrée existante. Il est recommandé de mettre un
reverse-proxy (Caddy) avec TLS + une couche d'authentification supplémentaire devant `web` avant
toute exposition publique.

## Sécurité

Ocular **charge et exécute du contenu web hostile** : c'est sa fonction. Le confinement
(séparation des privilèges, conteneurs éphémères durcis, isolation réseau par session, garde
SSRF avec épinglage d'IP) est décrit dans [`SECURITY.md`](SECURITY.md), qui documente aussi
les **limites connues et assumées** — dont le fait que le service `sandbox` monte le socket Docker.

Pour signaler une vulnérabilité : **ne pas ouvrir d'issue publique**, voir
[`SECURITY.md`](SECURITY.md).

Prérequis de déploiement (règles `DOCKER-USER`, `default-address-pools`) :
[`docs/DEPLOY-SECURITY.md`](docs/DEPLOY-SECURITY.md).

## Contribuer

La convention d'opération du dépôt — discipline git, actions gatées, pièges vérifiés — est
dans [`AGENTS.md`](AGENTS.md). Elle s'applique aux sessions humaines comme aux agents.

Avant toute proposition de fusion : `make test` et `make test-int` verts, plus une
vérification live de ce qui a changé.

Si le changement touche l'UI (`web/ui/`), ajouter `make smoke-ui` : il charge les vues
principales — login, submit, jobs, détail/verdict, interactif — dans un **vrai navigateur**
(Camoufox headless, dans le conteneur runner) et échoue sur la moindre exception JS non
rattrapée. C'est le seul contrôle qui EXÉCUTE l'application : `make test` vérifie que les
fichiers sont servis, les tests `.mjs` que des fonctions isolées calculent juste — un module
ES qui n'importe plus passe au vert chez les deux. Il exige une pile levée (`make up`) et
reste donc hors CI *(les runners GitHub n'ont pas de navigateur)* ; sans pile, il **saute**
en indiquant la commande à lancer.

## Licence

**GNU Affero General Public License v3.0 ou ultérieure** (AGPL-3.0-or-later), pour le
code propre au projet.

L'AGPL ajoute à la GPL une obligation qui compte pour un outil comme celui-ci : si vous
**exposez une version modifiée en service réseau**, vous devez en proposer le source
correspondant à ses utilisateurs — pas seulement à ceux à qui vous distribuez un binaire.
C'est délibéré : Ocular est fait pour tourner en service.

    Copyright (C) 2026 GuatX

    Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le
    modifier selon les termes de la GNU Affero General Public License telle que
    publiée par la Free Software Foundation, soit la version 3 de la licence,
    soit (à votre choix) toute version ultérieure.

    Ce programme est distribué dans l'espoir qu'il sera utile, mais SANS AUCUNE
    GARANTIE, sans même la garantie implicite de QUALITÉ MARCHANDE ou
    D'ADÉQUATION À UN USAGE PARTICULIER. Voir la GNU Affero General Public
    License pour plus de détails.

    Vous devriez avoir reçu une copie de la GNU Affero General Public License
    avec ce programme. Si ce n'est pas le cas, voir <https://www.gnu.org/licenses/>.

Texte intégral : [`COPYING`](COPYING).

Les composants tiers embarqués (noVNC sous MPL-2.0, pako sous MIT) restent sous **leur
propre licence** — voir [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
