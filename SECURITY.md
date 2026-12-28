# Politique de sécurité — Ocular

## Signaler une vulnérabilité

**Ne pas ouvrir d'issue publique** pour une vulnérabilité. Utiliser le
signalement privé de la forge (*Security advisories*), ou le contact indiqué
dans les métadonnées du dépôt.

Merci d'inclure : la version ou le commit, le mode de déploiement (compose,
natif), une reproduction minimale, et l'impact que vous estimez.

## Versions couvertes

Ocular **n'a pas encore de release taguée** : il n'existe donc aucune version à
énumérer ici, et rien d'autre que `main` n'est maintenu. Les correctifs de
sécurité atterrissent sur `main`, et c'est le commit de `main` qu'il faut citer
dans un signalement.

Cette section dira quelles versions sont couvertes le jour où il y aura des tags
— pas avant. Annoncer une politique de support par version alors qu'aucune
version n'existe serait une promesse fausse, et ferait chercher à un rapporteur
un numéro qu'il ne peut pas trouver.

## Ce qu'est Ocular, et ce que cela implique

Ocular **charge et exécute du contenu web hostile** : c'est sa fonction. La
sécurité du projet ne consiste donc pas à éviter le contenu malveillant, mais à
le confiner.

Toute vulnérabilité permettant à une **page analysée** de s'échapper de son
conteneur, d'atteindre le plan de contrôle, ou de faire émettre au moteur des
requêtes non prévues (SSRF), est considérée comme **critique**.

## Modèle de menace — ce qui est défendu

- **Séparation des privilèges** : un seul service, `sandbox`, a accès au socket
  Docker. Il n'a aucun réseau, ne lit aucun contenu de page, et n'accepte qu'une
  poignée de demandes (lancer ou arrêter un job, une session) dont il choisit
  lui-même toutes les options. Ni le `web`, ni le `broker` ne peuvent lancer un
  conteneur de leur choix.
- **Confinement des runners** : conteneurs éphémères, non-root, `cap_drop: ALL`,
  `no-new-privileges`, rootfs en lecture seule, seccomp (dont pas de nouvel espace
  de noms, et seulement les familles de sockets d'un navigateur).
- **Aucun réseau pour les runners** : une capture tourne en `--network none`, une
  session sur un réseau interne. Leur seule sortie est le service `egress`, dans un
  autre conteneur, qui refuse toute adresse interne. Un navigateur entièrement
  compromis ne peut donc pas le contourner.
- **Lecture bornée des résultats** : ce que rend un runner est lu dans un processus
  à part, limité en mémoire et en temps. Un résultat piégé fait échouer son job,
  pas le `broker`.
- **Isolation réseau par session** : chaque session interactive reçoit son
  propre réseau Docker. Une session ne peut pas joindre une autre session.
- **Garde SSRF / egress** : les URL sont résolues puis **épinglées** à l'IP
  résolue avant connexion, sans nouvelle résolution — ce qui ferme le
  DNS-rebinding. Les plages non routables et internes sont refusées, NAT64
  compris.
- **Appartenance des sessions** : en mode identité, une session n'est
  accessible qu'à son propriétaire. La session d'autrui et un identifiant
  inexistant renvoient **le même 404**, pour ne pas créer d'oracle d'existence.

## Limites connues — assumées, non masquées

Les points suivants sont des propriétés **connues** du design. Les signaler
n'apporte rien de nouveau ; les documenter honnêtement évite un faux sentiment
de sécurité.

- **Le service `sandbox` tient l'hôte.** Il monte le socket Docker : qui y
  exécuterait du code obtiendrait la machine. C'est inhérent, il faut bien un
  composant qui lance les conteneurs. D'où sa taille réduite, l'absence de réseau et
  de contenu hostile.
- **Un `broker` compromis garde un pouvoir sur Ocular**, pas sur l'hôte : il peut
  lancer et arrêter des captures et des sessions, jusqu'aux plafonds que `sandbox`
  impose, et falsifier les résultats qu'il enregistre.
- **Le noyau est partagé.** Un conteneur n'est pas une machine virtuelle : une faille
  du noyau Linux accessible au navigateur ouvre l'hôte. Le profil seccomp réduit cette
  surface sans l'annuler ; `OCULAR_RUNNER_RUNTIME` permet de choisir un autre moteur
  d'exécution. gVisor a été essayé, au prix d'environ deux tiers du débit, un peu moins
  de la moitié en mode léger ; Kata non.
- **Une session interactive peut joindre l'API d'Ocular** : le `web` est sur son
  réseau pour relayer les pixels. Il exige un jeton sur chaque route sensible.
- **Une page peut faire sortir des données par les noms qu'elle demande.** Le service
  `egress` résout chaque nom avant de décider ; restreindre le DNS revient au
  déploiement.
- **L'authentification Redis est câblée mais désactivée par défaut**, pour ne
  pas casser les déploiements existants. Redis porte les **secrets de session en
  clair**. L'activer est une ligne dans `deploy/.env`. En déploiement partagé,
  l'activer.
- **L'API écoute sur la loopback par défaut.** L'exposer est un acte explicite
  de l'opérateur. Le jeton Bearer est **statique**, sans rotation ni limitation
  de débit : le modèle documenté suppose un reverse-proxy authentifiant en
  amont.
- **Le mode forward-auth est opt-in et repose sur un contrat.** Le proxy amont
  **doit** supprimer les copies clientes des en-têtes d'identité, sinon ils sont
  falsifiables. Sans le drapeau de confiance, ces en-têtes sont ignorés.
- **Les règles pare-feu IPv6 ne sont pas validées** ; le déploiement de
  référence est IPv4.

Voir `docs/DEPLOY-SECURITY.md` pour les prérequis de déploiement, dont les
règles `DOCKER-USER` (qui doivent utiliser `RETURN`, jamais `ACCEPT`) et le
dimensionnement de `default-address-pools`.
