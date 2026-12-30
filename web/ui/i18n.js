// SPDX-FileCopyrightText: 2026 GuatX
// SPDX-License-Identifier: AGPL-3.0-or-later
// i18n.js — dictionnaire FR->EN appliqué au DOM (même approche que le socle UI : seuls
// les libellés connus sont traduits ; les données — verdict brut, urls, matches —
// ne matchent aucune clé donc restent intactes). Actif seulement si LANG === 'en'.
import { LANG } from './state.js';

const I18N_EN = {
  // header / nav
  'Analyser': 'Analyze', 'Jobs': 'Jobs', 'Se déconnecter': 'Sign out',
  'Sauvegardes': 'Saved', 'Admin': 'Admin',
  'Langue / Language': 'Language', 'Thème clair / sombre': 'Light / dark theme',
  'Changer de thème': 'Toggle theme',
  // login
  'Connexion': 'Sign in', 'Jeton d\'accès': 'Access token',
  'Colle ton jeton Ocular pour accéder au moteur.': 'Paste your Ocular token to reach the engine.',
  'jeton (Bearer)': 'token (Bearer)', 'Se connecter': 'Sign in',
  'Jeton refusé — vérifie la valeur et réessaie.': 'Token rejected — check the value and try again.',
  'Le serveur n\'a pas de jeton configuré (OCULAR_TOKEN).': 'The server has no token configured (OCULAR_TOKEN).',
  // submit
  'Analyser une page': 'Analyze a page', 'Colle du HTML ou dépose un .eml, puis lance l\'analyse.': 'Paste HTML or drop an .eml, then run the analysis.',
  'HTML à analyser': 'HTML to analyze',
  'colle du HTML (ou charge un fichier .htm/.html/.eml)': 'paste HTML (or load a .htm/.html/.eml file)',
  'Charger un fichier': 'Load a file', 'aucun fichier': 'no file',
  'URL à analyser': 'URL to analyze', 'analyse d\'URL live': 'live URL analysis',
  'Lancer l\'analyse': 'Run analysis', 'Analyse en cours…': 'Analyzing…',
  'Ajoute du HTML ou charge un fichier .htm/.html/.eml avant de lancer.': 'Add HTML or load a .htm/.html/.eml file before running.',
  // submit — toggle profil + capture URL
  'Colle du HTML, dépose un fichier .htm/.html/.eml, ou capture une URL live.':
    'Paste HTML, drop a .htm/.html/.eml file, or capture a live URL.',
  'Analyser HTML': 'Analyze HTML', 'Analyser URL': 'Analyze URL',
  'Profil d\'analyse': 'Analysis profile',
  'capture live via moteur furtif (Camoufox) — Turnstile géré':
    'live capture via stealth engine (Camoufox) — Turnstile handled',
  'Renseigne une URL avant de lancer.': 'Enter a URL before running.',
  'URL manquante — renseigne une URL avant de lancer.': 'URL missing — enter a URL before running.',
  'URL invalide — vérifie le format (ex. https://exemple.com).':
    'Invalid URL — check the format (e.g. https://example.com).',
  'URL interdite : cible non publique (IP exposée / SSRF). Utilise une URL publique.':
    'Forbidden URL: non-public target (exposed IP / SSRF). Use a public URL.',
  'HTML manquant ou trop volumineux.': 'HTML missing or too large.',
  'Cette URL a déjà été capturée et conservée. Tu peux la revoir sans relancer le moteur.':
    'This URL has already been captured and saved. You can review it without rerunning the engine.',
  // submit — champ script (tier dynamique scripté 3c)
  'Script (JSON, optionnel)': 'Script (JSON, optional)',
  'Rejoue une séquence d\'actions (fill/click/wait/press/capture/scroll) après le chargement — DSL borné, aucun JS arbitraire.':
    'Replays a sequence of actions (fill/click/wait/press/capture/scroll) after loading — bounded DSL, no arbitrary JS.',
  'Exemple : accepter les cookies': 'Example: accept cookies',
  'Exemple : remplir un formulaire': 'Example: fill a form',
  // jobs
  'Mes analyses': 'My analyses', 'Les jobs soumis depuis ce navigateur.': 'Jobs submitted from this browser.',
  'Aucune analyse pour l\'instant.': 'No analysis yet.', 'Lancer une analyse': 'Run an analysis',
  'en attente': 'pending', 'échec': 'failed', 'Échec': 'Failed',
  // detail
  '← Jobs': '← Jobs', 'Capture d\'écran': 'Screenshot', 'chargement de la capture…': 'loading screenshot…',
  'Aucune capture pour ce job.': 'No screenshot for this job.',
  'Détections statiques': 'Static findings', 'Aucune détection statique.': 'No static findings.',
  'Réseau': 'Network', 'Console': 'Console', 'DOM': 'DOM',
  'Télécharger le DOM': 'Download the DOM', 'aucune requête réseau': 'no network request',
  'console vide': 'empty console', 'Titre': 'Title', 'URL finale': 'Final URL',
  'Chaîne de redirection': 'Redirect chain', 'Domaines': 'Domains', 'Fenêtres ouvertes': 'Opened windows', 'Fenêtre ouverte': 'Opened window',
  'Téléchargements': 'Downloads', 'Scripts externes': 'External scripts', 'taille': 'size', 'motifs': 'patterns',
  'exécutable': 'executable', 'fabriqué dans la page': 'built in the page', 'sans clic': 'without a click',
  'URL soumise': 'submitted URL', 'pendant le script': 'during the script', 'pendant la session': 'during the session',
  'Hôtes demandés hors de la liste réseau': 'Hosts requested outside the network list',
  'vus du proxy de sortie seulement : connexion ouverte d’avance, worker partagé, ou requête sortie de la liste. Le filtre a pu les refuser.':
    'seen by the egress proxy only: a connection opened ahead of time, a shared worker, or a request that left the list. The filter may have refused them.', 'autre document': 'other document', 'effacé ensuite': 'later removed', 'essayé sans réseau': 'tried offline',
  'Scripts de la page': 'Scripts in the page', 'Liens': 'Links', 'Voir les autres liens': 'Show the other links', 'Voir les autres scripts': 'Show the other scripts',
  'Messages WebSocket': 'WebSocket messages', 'Voir les autres messages': 'Show the other messages', 'envoyé': 'sent', 'reçu': 'received', 'binaire': 'binary',
  'autre site': 'other site', '(sans texte)': '(no text)',
  'détections': 'findings', 'requêtes': 'requests',
  'Job introuvable ou expiré.': 'Job not found or expired.',
  'Analyse en attente — actualisation automatique…': 'Analysis pending — auto-refreshing…',
  'Aucune capture pour cette analyse.': 'No screenshot for this analysis.',
  'Capture indisponible.': 'Screenshot unavailable.',
  // detail — journal d'actions (tier dynamique scripté 3c)
  'Journal d\'actions': 'Action log', 'ok': 'ok',
  // detail — furtivité / capture (profil capture)
  'Moteur furtif': 'Stealth engine', 'Turnstile passé': 'Turnstile solved',
  'Capture initiale': 'Initial capture', 'Après Turnstile': 'After Turnstile',
  'Capture finale': 'Final capture', 'Capture': 'Capture',
  'IP exposée': 'Exposed IP', 'URL interdite': 'Forbidden URL',
  // sauvegarde (panneau détail)
  'Conserver cette analyse': 'Keep this analysis', 'Sauvegarder': 'Save',
  'Enregistrer la capture': 'Save capture',
  'étiquette (optionnelle)': 'label (optional)', 'Analyse sauvegardée': 'Analysis saved',
  'Voir dans Sauvegardes': 'View in Saved',
  'Artefacts expirés — relance l\'analyse avant de sauvegarder.': 'Artifacts expired — rerun the analysis before saving.',
  'Un autre analyste a déjà sauvegardé cette page — la remplacer effacerait son verdict.': 'Another analyst already saved this page — replacing it would erase their verdict.',
  'Nom déjà utilisé — choisis une autre étiquette.': 'Name already used — pick another label.',
  // vue Sauvegardes
  'Analyses conservées côté serveur, indépendantes du navigateur.': 'Analyses kept server-side, independent of the browser.',
  'Aucune analyse sauvegardée.': 'No saved analysis.',
  'Ouvre une analyse terminée puis « Sauvegarder ».': 'Open a finished analysis then “Save”.',
  '(sans étiquette)': '(no label)',
  // modale de dédup
  'Analyse déjà sauvegardée': 'Already saved',
  'Ce HTML a déjà été analysé et conservé. Tu peux la revoir sans relancer le moteur.':
    'This HTML has already been analyzed and saved. You can review it without rerunning the engine.',
  'Sauvegardée': 'Saved', 'Étiquette': 'Label',
  'Analyser quand même': 'Analyze anyway', 'Voir': 'View', 'Annuler': 'Cancel',
  // vue Admin
  'Purge des analyses sauvegardées. Actions destructives.': 'Purge saved analyses. Destructive actions.',
  // vue Admin — gate is_admin (Phase 3h)
  'Admin requis.': 'Admin required.',
  'Tes groupes :': 'Your groups:',
  'Aucun groupe détecté.': 'No group detected.',
  'groupes': 'groups',
  'Token administrateur': 'Admin token',
  'Gardé en mémoire pour cette session uniquement — jamais stocké. Requis pour supprimer.':
    'Kept in memory for this session only — never stored. Required to delete.',
  'Tout purger': 'Purge all', 'Supprimer': 'Delete',
  'Supprimer cette sauvegarde ?': 'Delete this save?',
  'Purger toutes les sauvegardes ?': 'Purge all saves?',
  'Renseigne le token admin avant de supprimer.': 'Enter the admin token before deleting.',
  'Token admin refusé — vérifie la valeur.': 'Admin token rejected — check the value.',
  'Administration désactivée : le serveur n\'a pas de OCULAR_ADMIN_TOKEN.':
    'Administration disabled: the server has no OCULAR_ADMIN_TOKEN.',
  // interactif (sessions live — T8)
  'Interactif': 'Interactive', 'Session interactive': 'Interactive session',
  'Ouvre une page live et pilote son rendu dans le conteneur isolé.':
    'Open a live page and drive its rendering in the isolated container.',
  'IP exposée · contenu rendu côté conteneur.': 'Exposed IP · content rendered in the container.',
  'Ouvrir une URL': 'Open a URL', 'Rendre du HTML': 'Render HTML',
  'URL à ouvrir': 'URL to open', 'HTML à rendre': 'HTML to render',
  'chargement live dans le conteneur (moteur furtif)': 'live loading in the container (stealth engine)',
  'Ouvrir la session': 'Open the session', 'Ouverture de la session…': 'Opening the session…',
  'Renseigne une URL avant d\'ouvrir.': 'Enter a URL before opening.',
  'Ajoute du HTML avant d\'ouvrir.': 'Add HTML before opening.',
  'Session non prête — le conteneur n\'a pas démarré à temps.':
    'Session not ready — the container did not start in time.',
  'Requête invalide (URL/HTML manquant ou trop volumineux).':
    'Invalid request (URL/HTML missing or too large).',
  'connexion…': 'connecting…', 'connecté': 'connected', 'déconnecté': 'disconnected',
  'connexion perdue': 'connection lost', 'accès refusé': 'access denied',
  'noVNC introuvable': 'noVNC not found',
  'Capturer': 'Capture', 'capture…': 'capturing…', 'Fermer': 'Close',
  'Capture enregistrée': 'Capture saved', 'Voir l\'analyse': 'View the analysis',
  'Capture échouée — la session ne répond pas.': 'Capture failed — the session is not responding.',
  // interactif — flux sauvegarde nommée (Phase 3j) + zoom + exfil
  'Enregistrer': 'Save', 'Sauvegardé': 'Saved',
  'nom de la sauvegarde (requis)': 'save name (required)',
  'Donne un nom pour enregistrer la sauvegarde.': 'Enter a name to save.',
  'Nom déjà utilisé — choisis-en un autre.': 'Name already used — pick another.',
  'Artefacts expirés — relance la capture avant d\'enregistrer.': 'Artifacts expired — recapture before saving.',
  'Agrandir': 'Enlarge', 'Réduire': 'Shrink',
  'Formulaires & mailto': 'Forms & mailto', 'aucun formulaire ni mailto': 'no forms or mailto',
  'Formulaires': 'Forms', 'Cibles mailto': 'Mailto targets', '(page courante)': '(current page)',
  'externe': 'external',
  // interactif — panneau live (Task C3 3d-2 C, poll /sessions/{id}/live)
  'appels réseau': 'network calls', 'verdict inconnu': 'unknown verdict',
  // detail — filtre SOC du tableau réseau (Task 2 3d-2 I, réutilise filter.js)
  'Filtre réseau': 'Network filter', 'correspondances': 'matches',
  'Domaine': 'Domain', 'Type': 'Type', 'Statut': 'Status',
  'contient': 'contains', 'égal': 'equal', 'exclure': 'exclude',
  'valeur…': 'value…', 'retirer': 'remove',
  // sévérités
  'critical': 'critical', 'high': 'high', 'medium': 'medium', 'low': 'low',
  // verdicts
  'Verdict': 'Verdict',
  'chargement…': 'loading…', 'Réessayer': 'Retry',
  // bandeau whoami (Phase 3e — GET /auth/whoami) : réutilise la clé 'connecté'
  // déjà déclarée plus haut (statut de session interactive) — même mot, même sens.
  // provenance de sauvegarde (Phase 3e) — 'Turnstile passé' déjà traduit plus haut
  'sauvé par': 'saved by', 'classé par': 'classified by',
  'Turnstile non passé': 'Turnstile not solved',
  // verdict analyste (Phase 3e — POST /saved/{id}/verdict)
  'Verdict analyste': 'Analyst verdict', 'Pas de verdict analyste.': 'No analyst verdict yet.',
  'Classer': 'Classify', 'légitime': 'legitimate', 'suspect': 'suspicious', 'malveillant': 'malicious',
  'note (optionnelle)': 'note (optional)', 'Note analyste': 'Analyst note',
  'Verdict invalide.': 'Invalid verdict.',
  // session interactive — création ASYNCHRONE (202 + sondage de disponibilité).
  // Libellés de PROGRESSION : le démarrage prend ~7-9 s, c'est normal ; l'UI doit
  // le montrer plutôt que de rester figée sur un spinner muet. Posés après le
  // rendu -> traduits via `t()`, pas par `i18nWalk`.
  'Démarrage du conteneur…': 'Starting the container…',
  'Préparation du navigateur…': 'Preparing the browser…',
  'La session n\'a pas démarré à temps — elle a été supprimée. Réessaie.':
    'The session did not start in time — it has been deleted. Try again.',
  'La session a été interrompue avant d\'être prête — elle a été supprimée. Réessaie.':
    'The session was interrupted before it was ready — it has been deleted. Try again.',
  'Impossible de suivre le démarrage de la session (réseau) — elle a été supprimée. Réessaie.':
    'Could not track the session start-up (network) — it has been deleted. Try again.',
};

// Traduction d'une chaîne CONSTRUITE APRÈS le rendu (libellé de progression,
// message d'erreur posé dynamiquement) : `i18nWalk` ne passe qu'une fois, à la
// fin du rendu de la vue (cf. core.js), donc il ne verrait jamais ces
// chaînes-là. MÊME dictionnaire, même règle : hors LANG='en' ou hors clé
// connue, la chaîne FR d'origine est rendue telle quelle.
export function t(fr) {
  if (LANG !== 'en') return fr;
  return I18N_EN[fr] || fr;
}

export function i18nWalk(root) {
  if (LANG !== 'en' || !root) return;
  root.querySelectorAll('[placeholder],[title],[aria-label]').forEach((el) => {
    ['placeholder', 'title', 'aria-label'].forEach((a) => {
      const v = el.getAttribute(a);
      if (v && I18N_EN[v.trim()]) el.setAttribute(a, I18N_EN[v.trim()]);
    });
  });
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
  const nodes = [];
  let n;
  while ((n = w.nextNode())) nodes.push(n);
  nodes.forEach((t) => {
    const k = t.nodeValue.trim();
    if (k && I18N_EN[k]) t.nodeValue = t.nodeValue.replace(k, I18N_EN[k]);
  });
}
