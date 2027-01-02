<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Ocular — Intégration à un SIEM

Le SIEM envoie des URL, Ocular prévient quand chacune est jugée. Rien n'est propre à un produit :
JSON sur HTTP, un journal lu par curseur et un webhook signé.

```sh
API=http://localhost:8000
AUTH="Authorization: Bearer $OCULAR_TOKEN"
```

## 1. Envoyer des URL

```sh
curl -X POST $API/jobs/batch -H "$AUTH" -H "Content-Type: application/json" -d '{
  "urls": ["https://exemple-suspect.tld/login?id=1", "https://interne.example/"],
  "priority": "low", "max_age": 3600, "same_page": false }'
```

De 1 à 100 URL. La réponse donne un élément par URL, dans l'ordre ; une URL refusée n'arrête pas les
autres :

| `status` | sens |
|---|---|
| `queued` | capture nouvelle, en file |
| `pending` | cette URL est déjà en cours de capture, on s'y rattache |
| `done` | capture récente redonnée, résultat prêt |
| `rejected` | refusée : `error` dit pourquoi, `retry: true` s'il suffit d'attendre |

- **`max_age`** (secondes) : âge maximal d'une capture existante acceptée à la place. Par défaut
  `OCULAR_REUSE_SECONDS` (3600) pour un lot, et **0 pour `POST /jobs`** : un clic d'analyste recapture
  toujours. `POST /jobs` accepte les mêmes champs.
  Une capture malveillante de cette URL passe avant une plus récente qui ne l'est pas : certains kits
  ne se montrent qu'une fois.
- **`same_page`** : une campagne envoie souvent la même page avec un identifiant par destinataire.
  À `true`, une capture **malveillante** de la même adresse sans ses paramètres suffit
  (`reused: "same_page"`, et le `target` du résultat est l'autre lien). Un verdict « benign » n'est
  jamais étendu à un autre lien. À éviter pour les sites où le paramètre choisit tout le contenu,
  comme les redirecteurs.
- **`mode`** : `full` (défaut) ou `light`, un premier regard sous Chromium, trois fois moins cher
  en calcul. Voir §5.
- **`priority`** : `high`, `normal` (défaut de `POST /jobs`) ou `low` (défaut d'un lot).

## 2. Partage entre analystes

Chaque identité reçoit sa part : mille URL déposées par le SIEM ne font pas attendre celle qu'un
analyste vient de soumettre. Une priorité haute avance plus vite, une basse n'est jamais oubliée. Qui se
rattache à une capture en attente la fait avancer au rang que sa propre demande aurait eu.

Tous les porteurs du jeton statique sont **une seule** identité, `token`. Pour distinguer les
analystes, utiliser l'OIDC ou le forward-auth (voir le README).

`GET /jobs/queue` donne l'occupation. Au-delà des limites, `429` avec `Retry-After` :

| variable | défaut | |
|---|---|---|
| `OCULAR_MAX_PENDING_JOBS` | 1000 | places en tout, jobs en cours compris |
| `OCULAR_MAX_PENDING_PER_ANALYST` | 500 | places par identité |

Un job prend une place, plus une par 256 Kio de HTML déposé. Une identité peut envoyer quatre lots en
même temps ; le suivant reçoit aussi `429`.

## 3. Savoir quand c'est fini

### En lisant le journal

```sh
curl "$API/jobs/events?after=0&wait=25" -H "$AUTH"
# {"events": [{"id": "1766400000000-0", "job_id": "job-…", "profile": "capture", "target": "https://…",
#              "scripted": false, "status": "done", "verdict": "malicious", "incomplete": null, "score": 82, "band": "high",
#              "final_url": "https://…", "yara": ["Archive_fausse_extension"], "finished_at": "…"}],
#  "next": "1766400000000-0", "gap": false}
```

Le verdict porte sur ce qui a été **vu**. `target` est vide pour du HTML déposé, et `scripted: true`
signale une capture menée par un script, qui a pu quitter `target` : lire `final_url`
(coupée à 2048 caractères).

Rappeler avec `after=<next>`. `wait` (30 s au plus) garde la requête ouverte jusqu'au premier
événement. Chacun voit les jobs qu'il a demandés ou rejoints, l'admin (`X-Admin-Token` ou groupe) les
voit tous, avec `requested_by`. Le journal garde environ 10 000 événements ; `gap: true` signale que
des événements ont pu être perdus avant d'être lus. Il vit dans le service `redis`, donc en mémoire : un
redémarrage de ce service l'efface, comme la file.

### En recevant un webhook

`OCULAR_WEBHOOK_URL` et `OCULAR_WEBHOOK_SECRET`, posés côté broker. Un `POST` par événement, même
contenu que ci-dessus avec `requested_by`. Livraison **au moins une fois**, dans l'ordre : écarter
un doublon par `id`. Un destinataire en panne est rappelé avec un délai croissant (5 min au plus).

Un pare-feu applicatif peut refuser un événement à cause de l'URL hostile qu'il porte. Après chaque
échec, Ocular envoie donc `{"id": "ping", "ping": true}`, signé de la même façon : répondre `2xx` et
l'ignorer. Un événement refusé quatre fois alors que le `ping` passe, ou refusé par `400`, `403`,
`413`…, est sauté ; il reste lisible dans le journal.

Vérifier la signature avant de lire le corps, et refuser un horodatage trop ancien :

```python
import hashlib, hmac, time

def authentic(headers, body: bytes, secret: str) -> bool:
    at = headers["X-Ocular-Timestamp"]
    expected = hmac.new(secret.encode(), at.encode() + b"." + body, hashlib.sha256).hexdigest()
    return (hmac.compare_digest(headers["X-Ocular-Signature"], "sha256=" + expected)
            and abs(time.time() - int(at)) < 300)
```

HTTPS est exigé ; `OCULAR_WEBHOOK_ALLOW_INSECURE=1` accepte `http://` sur un réseau de confiance.

## 4. Lire le résultat

`GET /jobs/{id}/summary` : verdict, triage, URL finale, redirections, hôtes contactés, âge des
domaines, formulaires, téléchargements (sha256), règles YARA reconnues et détections, en quelques Kio le plus souvent. `cut`
nomme ce qui a été raccourci (50 éléments par liste, 200 hôtes, 2048 caractères par valeur). `GET /jobs/{id}` rend le résultat complet, qui peut peser plusieurs Mio.

Dans `findings`, `Brand imitation` dit que la page se fait passer pour une marque ; `Page leaves on its own`
et `Brand link leads elsewhere` sont de simples constats. `Untrusted certificate` dit que le navigateur a
refusé le certificat d'un site (`match`), et pourquoi : la page a été ouverte quand même, comme par un visiteur
qui accepte le risque. Elle n'est jamais « benign », et « suspicious » si elle demande un mot de passe.
`HTTPS link failed` dit que la connexion chiffrée au site du lien échoue (vieux protocole, connexion coupée) : un
visiteur ne l'ouvrirait pas, et ce qui a été lu vient de la même adresse en `http`. Jamais « benign » non plus.
`HTTP error page` dit que le site a répondu par une erreur (403, 404, 500) : lien mort, ou visiteur écarté. Rien
n'accuse la page, mais elle n'est jamais « benign ». Leur raison (`context`), les liens (`dom.links`) et
les scripts de la page (`dom.inline_scripts`) sont dans le résultat complet.

**Les valeurs viennent d'une page hostile** : les traiter comme des données, jamais comme du HTML ni
comme une requête.

`yara` nomme les règles reconnues, les plus graves d'abord : `level` est le poids que la règle se donne,
`ruleset` dit si elle est livrée avec Ocular ou posée par vous (`local`), `content` et `source` où elle
a été vue. L'événement de fin porte les noms de celles qui pèsent dans le verdict. Dans le résultat
complet, `yara.unscanned` compte les contenus non examinés en entier et `yara.rules` les règles
chargées : à 0, rien n'a été cherché. `yara.exhausted` : un fichier, un script, une iframe ou une
popup n'a pas été lu en entier (trop gros, trop lent, trop nombreux, trop long à examiner),
peut-être exprès ; la page n'est alors jamais `benign`. Même règle si `truncation.html_chars_dropped`
n'est pas nul : la page est trop longue pour avoir été lue en entier.

`status: "error"` n'est pas un verdict. `code: "unreachable"` veut dire qu'aucune adresse du site
n'acceptait de connexion : aucun navigateur n'a été ouvert (`OCULAR_PREFLIGHT=0` pour l'ouvrir quand
même). `code: "interrupted"` : le broker a redémarré pendant la capture, soumettre l'URL de nouveau.
`code: "no_egress"` : la capture n'a pas pu joindre le service `egress`, rien n'a été demandé au site.
C'est une panne d'Ocular (`docker compose logs egress`), à corriger avant de soumettre de nouveau.
`code: "no_dns"` : aucun nom de site ne pouvait être résolu, même après une minute d'attente. Rien n'est
dit du site ; vérifier le réseau de l'hôte, puis soumettre de nouveau.
`code: "browser_failed"` : le navigateur ne s'est pas ouvert, ou s'est arrêté avant toute réponse du
site. Soumettre de nouveau ; si toutes les captures finissent ainsi, voir `docker compose logs broker`.

`incomplete` dit qu'un résultat `done` n'a vu qu'une partie de la page. Ce qu'il contient reste valable,
et son verdict n'est jamais `benign` :

| `incomplete` | |
|---|---|
| `null` | la capture est allée au bout |
| `browser_failed` | navigateur arrêté, ou page qui s'est fermée, pendant la capture |
| `page_unreadable` | page figée : le document final n'a pas pu être lu |
| `no_egress` | service `egress` perdu pendant la capture |
| `no_dns` | DNS injoignable pendant la capture : des éléments de la page manquent |
| `unconfirmed` | mode `light` : rien trouvé, mais rien de confirmé (§5) |

Une page peut provoquer les deux premiers exprès, pour cacher la suite : à regarder en session
interactive si cela se répète. Une capture incomplète n'est pas redonnée aux demandes suivantes, sauf si
elle est malveillante.

Un résultat est gardé 24 h (`OCULAR_RESULT_TTL`), moins si les budgets `OCULAR_MAX_RESULTS_MIB` et
`OCULAR_MAX_ARTIFACTS_MIB` sont atteints. Pour le conserver, `POST /saved`.

## 5. Dimensionner

Compter ~15 captures **neuves** par minute pour 4 vCPU, estimées à partir du CPU mesuré sur de vraies
pages. Le reste du débit vient de ce qui n'est pas recapturé : URL répétées, campagnes, sites fermés.
Si la file s'allonge, `GET /jobs/queue` le montre avant que les refus commencent.

### Mode léger

`"mode": "light"` ouvre l'URL dans un Chromium sans interface, avec les mêmes relevés. Un site peut
**reconnaître** ce navigateur et lui montrer une page innocente. Ocular en tire quatre règles :

- le mode léger ne conclut **jamais `benign`**. S'il ne trouve rien, le verdict est `unknown` et
  `incomplete` vaut `unconfirmed` : à traiter comme « non vérifié », pas comme « sain » ;
- `malicious` est rendu tout de suite ;
- `suspicious` aussi, si la page a répondu 200 sur le site demandé, a été lue en entier et n'a rien
  remis : une capture complète ne pourrait plus l'innocenter. `stealth.engine` vaut alors `chromium` ;
- à tout autre doute, la page est recapturée d'office en mode complet, sous le **même** `job_id`, et
  c'est ce second résultat qui est rendu.

`first_look` dit ce que le premier regard avait vu (`verdict`, `rules`) et ce qui l'empêchait de s'en
tenir là, ou l'a fait accuser (`doubts`) :

| `doubts` | |
|---|---|
| `suspicious`, `high_score` | contenu suspect, ou triage au-dessus de « faible » |
| `password_field`, `download` | la page demande un mot de passe, ou remet un fichier |
| `other_site` | la page finale est sur un autre domaine |
| `http_error` | le site n'a pas répondu 200 : c'est aussi ainsi qu'il écarte un robot |
| `unread_body` | un envoi dont le contenu n'a pas pu être lu |
| `no_text` | page blanche, ou faite d'images |
| `unreadable`, `no_result` | page illisible, challenge, ou capture perdue |

Un premier regard `suspicious` n'est jamais effacé par une capture complète plus rassurante : certains
sites ne se montrent qu'une fois. Un résultat `unconfirmed` ou `suspicious` du premier regard n'est
redonné qu'aux demandes `light`. Un site qui montrerait à Chromium une page seulement suspecte, et pire
à un visiteur, sort donc `suspicious` et non `malicious` : demander `full` pour trancher.

**Limite.** Un site qui reconnaît Chromium et lui sert une page ordinaire, avec du texte et sans
formulaire, ne lève aucun doute : le résultat reste `unconfirmed`. Pour une URL signalée par une
personne ou liée à une alerte, demander `full`. Le mode léger sert à trier un flux.

**Coût mesuré** sur 8 sites publics, un conteneur par page, en moyenne :

| | CPU par page | mémoire par page | durée |
|---|---|---|---|
| `light` | 3,3 s | 0,3 Gio | 10 s |
| `full` | 9,9 s | 0,7 Gio | 13 s |

À plusieurs pages par navigateur l'écart de calcul se réduit (environ 1,5 fois, sur 4 sites).

**Débit mesuré** sur 40 sites publics demandés d'un coup, navigateurs limités à 4 cœurs, ~7 Gio de
mémoire libre, captures complètes toujours seules dans leur conteneur :

| | premiers regards par minute | tout compris, 12 à 13 pages sur 40 reprises en complet |
|---|---|---|
| une page légère par navigateur (défaut) | ~27 | ~23 |
| huit (`OCULAR_LIGHT_PAGES_PER_BROWSER=8`) | ~55 | ~26 |

Les pages sans doute sortent donc deux fois plus vite, mais ce sont les reprises qui fixent le total :
un tiers des pages y prend plus de la moitié du calcul. Sans aucune reprise, des lots de huit ont tenu
64 à 70 pages par minute. Lire [`DEPLOY-SECURITY.md`](DEPLOY-SECURITY.md) §1 avant de regrouper.

Ces mesures datent d'avant qu'une page `suspicious` lue en entier soit rendue sans reprise. Effet de
cette règle, sur 40 pages d'essai locales, 4 cœurs, 16 Gio, huit pages légères par navigateur (une page
d'essai est plus légère qu'un vrai site : comparer les colonnes, pas aux chiffres ci-dessus) :

| | avant | après |
|---|---|---|
| file ordinaire (2 pages suspectes) | 51 par minute, 12 reprises | 55 par minute, 10 reprises |
| file d'hameçonnage (12 pages suspectes) | 37 par minute, 20 reprises | 69 par minute, 8 reprises |

Le mode léger exige le filtre `egress` de la pile fournie. Sans lui, chaque demande `light` finit en
capture complète.
