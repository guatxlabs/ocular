<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Ocular — Roadmap

Moteur autonome de **capture et d'analyse web durcie** : ouvrir une page hostile à la place de
l'analyste, en rendre des **pixels** et des faits mesurés, jamais du contenu exécutable.

Cette page dit **ce qui est livré**, **ce qui reste ouvert** et **comment contribuer**. Le détail
d'un correctif est dans le message du commit qui le porte ; la chronologie des campagnes n'est pas
publiée.

## Ce que fait Ocular

Quatre modes, un même schéma de résultat (`OcularResult`) et un même verdict :

| mode | usage |
|---|---|
| **analyse** | un HTML ou un `.eml` déposé — une cinquantaine de détecteurs statiques, aucun réseau |
| **capture** | une URL ouverte pour de vrai (Camoufox), copies d'écran, DOM, trafic réseau |
| **interactif** | l'analyste pilote la page en **pixels seuls**, via noVNC — aucun DOM ne rejoint son poste |
| **scripté** | un DSL déclaratif borné (`goto/fill/click/wait/press/capture/scroll`), sans `eval` |

## Livré

- **Séparation de privilèges** — un seul service, `sandbox`, tient le socket Docker : sans réseau, sans
  contenu hostile, il n'accepte que « lancer ou arrêter ce job » et choisit lui-même les options. Le
  web et le broker n'ont aucun accès à Docker. Les runners sont **éphémères et durcis** (seccomp deny
  par défaut sans espaces de noms ni sockets exotiques, `cap-drop ALL`, non-root, lecture seule).
- **Aucun réseau pour les pages** — capture en `--network none`, session sur un réseau interne. Leur
  seule sortie est le service `egress`, dans un autre conteneur : il résout, **épingle l'IP**, refuse
  les adresses non publiques, défait le DNS-rebinding. WebRTC désactivé. Deux sessions n'ont aucune
  route l'une vers l'autre.
- **Lecture bornée des résultats** — la sortie d'un runner est lue dans un processus limité en mémoire
  et en temps : un résultat piégé fait échouer son job, pas le broker.
- **Authentification** — bearer fail-closed à comparaison temps-constant ; **forward-auth** (opt-in
  strict) derrière n'importe quel reverse-proxy ; **validation OIDC JWT dans l'application** pour un
  IdP sans proxy. Les groupes de l'IdP peuvent accorder l'admin, sans escalade possible.
- **Capture dans la durée** — la page est observée au moins 8 s : redirections tardives, appels
  différés, téléchargements (empreinte seule, fichier jamais conservé), popups, iframes, shadow DOM
  ouverts et fermés, scripts externes, Web Workers et WebSocket, messages reçus compris (le
  début des cent premiers et des cent derniers, montré, jamais compté dans le verdict). Un hôte
  demandé sans requête visible est nommé, 500 au plus, le surplus compté. La session interactive relève la même chose, sauf la
  chaîne de redirection et les écrans des popups. Navigateur épinglé par version et sha256, sans
  bloqueur de publicité.
- **Captures parallèles** — nombre déduit de l'hôte, admission selon sa mémoire libre, limites de
  CPU et de mémoire par conteneur. Mode lot en option, plusieurs pages par navigateur, avec reprise
  individuelle de tout ce qui échoue.
- **Intégration à un SIEM** — lots d'URL, capture récente redonnée au lieu d'être refaite, file
  équitable entre analystes avec priorités et limites, journal des jobs terminés lu par curseur ou
  envoyé par webhook signé, résumé pour machine ([`SIEM.md`](SIEM.md)). Une vraie page coûte 12 à
  28 s de CPU : au-delà de quelques dizaines par minute, le gain vient des captures évitées.
- **Règles YARA** — documents, scripts et fichiers remis sont comparés à un jeu livré et à celui de
  l'exploitant, dans le conteneur jetable ; une page qui épuise cette analyse n'est jamais « benign ».
- **Verdict** — calculé à partir des détecteurs, corroboré plutôt que déclenché par un signal isolé,
  et **jamais écrasé** par la révision d'un analyste, qui est enregistrée à côté avec son auteur.
- **Ce que la page porte, et pour qui elle se fait passer** — ses liens avec leur vraie destination, le
  code de ses scripts, ses départs automatiques ; une page qui se présente comme une marque connue et
  mène ailleurs est « suspicious ».
- **Sauvegardes** — SQLite auto-contenu, dédup par empreinte du contenu, provenance (qui, quand,
  Turnstile franchi ou non), purge et export côté admin.
- **Résultats exploitables** — filtrage structuré des entrées réseau et des findings (domaine, type
  MIME, URL, statut ; inclusions et exclusions cumulables), sans expression régulière libre.
- **Cycle de vie** — plafonds anti-OOM déclarés dans le résultat quand ils ont coupé, TTL des jobs,
  reaper de sessions, ramasse-miettes des artefacts, budget de mémoire et de disque pour les résultats.

## Ce qui reste ouvert

- **Angles morts de la capture** — en-têtes de réponse et adresses IP des serveurs ne sont pas relevés. Un envoi en flux (`ReadableStream`), que seul Chromium sait faire, est signalé sans son
  contenu ; dans un HTML soumis, donc sans réseau, un envoi vide ne s'en distingue pas et est signalé aussi. Un site au certificat invalide s'ouvre et le dit, sauf dans une iframe ou sous
  HSTS. Un site qui n'accepte qu'un vieux chiffrement ne s'ouvre pas, comme pour un visiteur : sa page n'est lue qu'en `http`.
- **Noyau partagé avec l'hôte** — `OCULAR_RUNNER_RUNTIME` accepte un moteur qui interpose son propre
  noyau. gVisor a été essayé : mêmes relevés, environ trois fois moins de captures complètes par
  minute, et un peu plus de moitié du débit en mode léger. Restent son mode KVM et Kata, qui demandent une
  machine avec `/dev/kvm`, et les sites publics en HTTPS.
- **Reprise après un arrêt du broker** — les captures en cours sont marquées interrompues, pas relancées.
- **Navigateurs à maintenir** — Camoufox et Chromium sont épinglés par empreinte ; leur montée est un
  geste manuel, à faire à chaque publication de sécurité. Camoufox suit Firefox avec retard : voir
  [`DEPENDANCES.md`](DEPENDANCES.md).
- **Bibliothèques Python sans empreinte** — les images prennent la dernière version publiée au moment de
  leur construction. Un fichier de verrouillage avec empreintes rendrait deux constructions identiques, au prix
  d'une mise à jour à valider pour chaque correctif.
- **Paquets système non examinés en CI** — le contrôle bloquant ne lit que les bibliothèques Python.
- **Rôles plus fins qu'admin / non-admin** — viewer, analyste. Aucun besoin ne s'est manifesté.
- **Authentik** — la validation OIDC est éprouvée contre un Keycloak réel, pas contre Authentik.
- **Récupération JWKS synchrone** — sur un chemin `async`, bornée (une par TTL, échéance courte).
  La rendre non bloquante imposerait de propager `async` jusque dans les chemins WebSocket.
- **Smoke e2e de l'UI hors matrice CI** — ce n'est pas le navigateur qui manque : il vit dans
  l'image `ocular-runner-recon`, et les runners GitHub ont Docker. C'est le COÛT — bâtir ou
  tirer ~3,4 Go d'image et lever la pile complète, sur un runner dont le disque tient dans une
  quinzaine de gigaoctets. Il reste une cible d'opérateur (`make smoke-ui`), comme les tests
  d'intégration.

## Limites assumées

- **Le pixel n'est pas une garantie de confinement.** Le mode interactif ne fait pas rejoindre le
  poste de l'analyste par du DOM, mais il exécute bien la page dans un conteneur ; la sûreté vient
  de l'isolation et du durcissement, pas du canal d'affichage.
- **Le proxy doit stripper l'en-tête d'identité.** Ocular ne peut pas distinguer seul un en-tête
  forward-auth posé par le proxy de celui posé par un client. C'est pour cela que la lecture est
  opt-in et que le bearer reste un filet.
- **Un jeton OIDC doit porter l'audience attendue.** Un client sans mappeur d'audience produit un
  jeton sans `aud`, refusé — conforme à la RFC 9068, et à configurer côté IdP.
- **Un formulaire essayé ne dit pas tout.** L'essai a lieu sans réseau, sur les pages qui montrent un
  champ mot de passe. Une page peut lui échapper en demandant d'abord quelque chose à son serveur, en
  attendant plusieurs secondes, en chiffrant le mot de passe avant une requête de script, en
  l'envoyant par un WebSocket qu'un SharedWorker tenait déjà ouvert, en attendant la réponse d'un
  serveur à ce qu'elle lui dit d'abord, en ne le
  détournant qu'au quatrième bouton, puisqu'on en essaie trois, ou en truquant ou en gardant
  de côté, dès son arrivée, les fonctions du navigateur dont l'essai se sert. Elle n'y gagne rien de plus
  qu'en le recevant sur son propre site, ce qu'aucun essai ne distingue. Une page restée muette peut donc
  être « benign », contrairement à celle dont un champ visible n'a pas pu être essayé, ou de
  celle qui ouvre alors, vers un autre site, un WebSocket qu'on n'entend pas ou où elle attend qu'on lui
  parle. À un serveur déjà joint pendant la visite, l'essai redit ses premiers messages. Ni les sessions ni
  les captures scriptées ne sont essayées : quelqu'un y agit.
- **Un worker parti trop vite n'est pas toujours lu.** Son code se lit alors depuis la page qui l'a fabriqué,
  si elle ne l'a pas encore effacé et s'il n'en charge visiblement pas un autre. Sinon la page est
  « unknown ». Un code composé à l'exécution lui échappe, comme dans tout script. Le HTML soumis et le premier regard léger ne le font pas : la page pourrait y mentir.
- **Une marque n'est reconnue qu'à son nom écrit, ou à son logo s'il est seul au-dessus du mot de passe.**
  Trente-six marques ont leur logo dans `engine/logo_shapes.json`, aucune banque française : il manque des
  dessins libres. Le logo est cherché dans la page elle-même, à l'écran, ni dans ses cadres, ni en session, ni
  dans un fichier reçu. Un logo retouché, sur un fond dégradé, ou à côté d'une autre image lui échappe ; une
  image qui contient toute la page aussi. Une marque absente de `engine/brands.py` n'est jamais reconnue. Une imitation qui attend un
  clic, sans mot de passe à saisir ni départ automatique, garde son constat sans être accusée.
  La liste des domaines où une marque héberge ses clients est tenue à la main : elle n'est pas complète.
  Il en va de même des renvois ouverts et des partages qu'elle offre sous un chemin de son propre site.
  Du texte masqué par la mise en forme, mêlé au nom de la marque, l'empêche aussi d'être reconnue.
- **Un piège qui ne demande d'abord que l'adresse e-mail n'est pas accusé pour cela.** Tant que le mot de
  passe n'est pas dans la page, rien ne distingue ce premier écran d'une inscription à une lettre
  d'information. Un texte d'urgence, une marque imitée ou du code brouillé l'accusent toujours.
- **La copie exacte d'une vraie page de connexion, reçue en fichier, reste « suspicious »** si elle parle
  de confirmer un compte ou un paiement : sans adresse, rien ne la distingue de l'imitation.
- **Titre, liens et mots de passe se lisent dans le HTML que rend le navigateur.** Une page qui range par
  script un formulaire dans un élément où le HTML n'admet que du texte (`<xmp>`, `<noembed>`) l'affiche
  sans que ces règles-là le voient.
- **Les détecteurs statiques signalent, ils ne prouvent pas.** Un verdict `malicious` exige une
  corroboration ; un signal isolé reste un finding visible sans emporter la conclusion.

## Sous-projets

- **Documentation auth/secrets portable** — OIDC/LDAP/reverse-proxy quelconque, `.env` ou Vault/SOPS.

## Gouvernance du dépôt

Deux règles s'appliquent à toute contribution, humaine ou automatisée, et sont **vérifiées par la
machine** : une **identité publique unique** (`guatxlabs <noreply@guatx.com>`, en auteur et en
committer) et un **message adressé à un lecteur public**, pas à un interlocuteur. Le détail, écrit
pour quelqu'un qui arrive sans contexte, est dans [`AGENTS.md`](../AGENTS.md).

## Contribuer

Rien ne se merge sans une vérification **réelle** : la suite unitaire seule a déjà laissé passer
une panne totale des jobs. Lire [`AGENTS.md`](../AGENTS.md) avant d'ouvrir une PR ; pour une
vulnérabilité, suivre [`SECURITY.md`](../SECURITY.md) — pas d'issue publique.

```sh
make test        # suite unitaire, dans une image jetable
make test-int    # intégration : exige Docker
make smoke-ui    # smoke navigateur : exige `make up` + l'image runner
```
