// SPDX-FileCopyrightText: 2026 GuatX
// SPDX-License-Identifier: AGPL-3.0-or-later
// filter.js — filtrage/recherche des entrées réseau d'un résultat, côté client,
// SANS regex utilisateur (anti-ReDoS) : matching uniquement par String.includes
// (insensible à la casse) et égalité insensible à la casse. Logique pure
// (entryHost/entryMime/matchChip/filterEntries) + UI (buildFilterBar), XSS-clean
// via el()/textContent (jamais innerHTML de données non fiables).
//
// NB : AUCUN import (statique OU dynamique) de core.js ici. core.js exécute du
// bootstrap dépendant du navigateur dès son chargement (state.js lit
// `localStorage` au niveau module, core.js appelle `boot()`), ce qui casserait
// le chargement de ce module en environnement non-DOM (ex.
// `node tests/filter_test.mjs`, qui n'exerce que la logique pure). `el` est donc
// INJECTÉ par l'appelant dans `buildFilterBar` — la barre est ainsi construite de
// façon SYNCHRONE (indispensable pour que le `i18nWalk` synchrone de core.js
// couvre les libellés de la barre).

// ---- logique pure ----

export function entryHost(url) {
  try {
    return new URL(url).host;
  } catch {
    return '';
  }
}

export function entryMime(entry) {
  const headers = (entry && entry.headers) || {};
  for (const k of Object.keys(headers)) {
    if (String(k).toLowerCase() === 'content-type') {
      const v = headers[k];
      if (v == null) continue;
      return String(v).split(';')[0].trim();
    }
  }
  return (entry && entry.resource_type) || '';
}

function fieldValue(entry, field) {
  if (!entry) return undefined;
  switch (field) {
    case 'url': return entry.url;
    case 'domain': return entryHost(entry.url);
    case 'type': return entry.resource_type;
    case 'status': return entry.status == null ? undefined : String(entry.status);
    case 'mime': return entryMime(entry);
    // champs console (réutilise la même mécanique includes/equals, anti-ReDoS)
    case 'text': return entry.text;
    case 'level': return entry.level;
    default: return undefined;
  }
}

// ---- dédup natif ----
// Regroupe les entrées identiques (selon `keyFn`) en UNE seule, annotée `_count`
// (nombre d'occurrences fusionnées). Ordre stable (première apparition conservée).
// Pur, testable sans DOM. Utilisé pour le réseau (méthode+statut+type+url) et la
// console (niveau+texte) — évite les lignes répétées à l'écran.
export function dedupEntries(entries, keyFn) {
  const list = Array.isArray(entries) ? entries : [];
  const seen = new Map();
  const out = [];
  for (const e of list) {
    const k = keyFn(e);
    const hit = seen.get(k);
    if (hit) { hit._count += 1; continue; }
    const clone = Object.assign({}, e, { _count: 1 });
    seen.set(k, clone);
    out.push(clone);
  }
  return out;
}

export const networkKey = (n) => [n && n.method, n && n.status, n && n.resource_type, n && n.url].join('');
export const consoleKey = (c) => [c && c.level, c && c.text].join('');

// ---- constantes & rendus PARTAGÉS (detail.js + interactive.js) ----
// `el` (et `esc` pour la console) sont INJECTÉS par l'appelant : filter.js reste
// importable hors-DOM (cf. en-tête). Factorise du code jusqu'ici dupliqué à
// l'identique — en particulier le rendu exfil, dont une dérive = risque sécu.

export const CONSOLE_FIELD_DEFS = [
  { value: 'text', label: 'Texte' },
  { value: 'level', label: 'Niveau' },
];
export const SEV_CLASS = { critical: 'sev-4', high: 'sev-3', medium: 'sev-2', low: 'sev-1' };
export const VERDICT_CLASS = { benign: 'v-benign', suspicious: 'v-suspicious', malicious: 'v-malicious', unknown: 'v-unknown' };

// Rangée <tr> réseau (méthode/statut/type/url + badge ×N de dédup).
// Une coupe se DIT à l'endroit où l'analyste regarde. `truncation` en tête de
// vue répond à « ce résultat est-il complet ? » ; il ne désigne AUCUNE ligne.
// Une URL amputée avait donc exactement l'apparence d'une URL entière — et sur
// une balise GET de kit de phishing, ce qui disparaît est la fin de la query
// string, c'est-à-dire la pièce à conviction.
export function truncatedFields(entry) {
  const f = entry && entry.truncated_fields;
  const list = Array.isArray(f) ? f.slice() : [];
  // Alias historique : un payload déjà stocké ne porte que le booléen.
  if (entry && entry.post_data_truncated && !list.includes('post_data')) list.push('post_data');
  return list;
}

const TRUNC_TITLE = 'ce champ a été COUPÉ par un plafond anti-OOM — ce n\'est pas la '
  + 'valeur émise par la page, la fin manque';

// Marqueurs de coupe d'UNE entrée, DÉRIVÉS de `truncated_fields`.
//
// Le rendu ne part plus d'une liste de champs écrite ici : il part des noms que
// l'entrée PORTE. `badge(field)` marque un champ que l'appelant affiche ;
// `rest()` rend le complément — tout nom coupé qu'AUCUN rendu n'a réclamé.
// Un champ que le moteur se met à couper demain atteint donc l'analyste sans
// qu'aucun appelant n'ait à être modifié.
//
// CE QUE ÇA FERME, mesuré sur 651840c : `engine.wrapper._clip_field` peut
// nommer `url`, `post_data`, `headers`, `text`, `title` et `final_url` ;
// `grep -rn truncatedBadge web/ui/` ne rendait que trois appels — `url`,
// `post_data`, `text`. Avec `dom.truncated_fields = ['title', 'final_url']`,
// `detail.js` affichait `addRow('URL finale', dom.final_url)` SANS marqueur :
// une URL d'atterrissage amputée avait exactement l'apparence d'une URL
// entière. `headers`, lui, n'a même pas de ligne où se poser dans l'UI —
// c'est `rest()` qui le porte.
//
// Sens de défaillance : `rest()` calcule le complément des champs RÉCLAMÉS au
// moment où on l'appelle. Appelé trop tôt, il en nomme trop ; il ne peut pas en
// taire. Un marqueur en trop se voit, un marqueur manquant ne se voit pas.
export function truncationMarks(entry) {
  const claimed = new Set();
  const cut = truncatedFields(entry);
  return {
    badge(el, field) {
      claimed.add(field);
      if (!cut.includes(field)) return null;
      return el('span.truncbadge', { title: TRUNC_TITLE }, '✂ coupé');
    },
    rest(el) {
      const left = cut.filter((f) => !claimed.has(f)).sort();
      if (!left.length) return null;
      return el('span.truncbadge', {
        title: TRUNC_TITLE + ' (champ non affiché ailleurs dans cette vue)',
      }, '✂ coupé : ' + left.join(', '));
    },
  };
}

export function networkRow(el, n) {
  const marks = truncationMarks(n);
  return el('tr', {}, [
    el('td', {}, n.method || ''),
    el('td', {}, n.status != null ? String(n.status) : '—'),
    el('td', {}, n.resource_type || ''),
    // `initiator` : le Web Worker qui a fait la requête.
    el('td', { title: (n.url || '') + (n.initiator ? ' ← ' + n.initiator : '') }, [
      el('span', {}, n.url || ''),
      marks.badge(el, 'url'),
      marks.badge(el, 'post_data'),
      // `headers` et tout champ coupé qui n'a pas de colonne ici.
      marks.rest(el),
      n._count > 1 ? el('span.dupbadge', { title: n._count + ' occurrences' }, '×' + n._count) : null,
    ]),
  ]);
}

// Ligne console (niveau/texte + badge ×N). `esc` injecté (classe CSS du niveau).
export function consoleLine(el, esc, c) {
  const marks = truncationMarks(c);
  return el('div.consline', {}, [
    el('span', { class: 'lvl ' + esc(c.level || '') }, c.level || ''),
    el('span.ctext', {}, c.text || ''),
    marks.badge(el, 'text'),
    marks.rest(el),
    c._count > 1 ? el('span.dupbadge', { title: c._count + ' occurrences' }, '×' + c._count) : null,
  ]);
}

// Rangée exfil d'un FORMULAIRE (action+méthode). Heuristique de risque
// (POST/externe/mailto) — signal sécu, source unique pour éviter la dérive.
export function exfilFormRow(el, form) {
  const action = String((form && form.action) || '');
  const method = String((form && form.method) || 'GET').toUpperCase();
  const isMailto = /^mailto:/i.test(action);
  const isExternal = /^https?:\/\//i.test(action);
  const risky = isMailto || isExternal || method === 'POST';
  return el('div', { class: 'exfil-row' + (risky ? ' exfil-risk' : '') }, [
    el('span.exfil-method', {}, method),
    el('span.exfil-dest', { title: action }, action || '(page courante)'),
    isMailto ? el('span.exfil-tag', {}, 'mailto') : (isExternal ? el('span.exfil-tag', {}, 'externe') : null),
    // Formulaire hors du document principal (iframe, popup, shadow DOM) : il est
    // invisible dans le DOM téléchargeable, l'analyste doit savoir où le chercher.
    sourceTag(el, form && form.source),
  ]);
}

function sourceTag(el, source) {
  return source ? el('span.exfil-tag', { title: String(source) },
    { 'shadow-dom': 'shadow DOM', initial: 'effacé ensuite', submitted: 'essayé sans réseau' }[source] || 'autre document') : null;
}

// Taille lisible. `null` (fichier jamais lu) ne doit pas s'afficher « 0 o ».
export function sizeLabel(n) {
  if (n == null) return 'taille inconnue';
  if (n < 1024) return n + ' o';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' Kio';
  return (n / 1048576).toFixed(1) + ' Mio';
}

const TRIGGER_LABEL = {
  navigation: 'URL soumise', page: 'sans clic', steps: 'pendant le script', session: 'pendant la session',
};

// Rangée d'un FICHIER remis par la page. Nom et URL viennent de la page : textNode.
export function downloadRow(el, d) {
  const marks = truncationMarks(d);
  const risky = d.executable || d.smuggled;
  const detail = [d.kind || 'unknown', sizeLabel(d.size), d.sha256 || d.error || ''];
  return el('div', { class: 'exfil-row' + (risky ? ' exfil-risk' : '') }, [
    el('span.exfil-method', { title: d.url || '' }, d.filename || '(sans nom)'),
    marks.badge(el, 'filename'),
    el('span.exfil-dest', { title: detail.join(' · ') }, detail.filter(Boolean).join(' · ')),
    d.executable ? el('span.exfil-tag', {}, 'exécutable') : null,
    d.smuggled ? el('span.exfil-tag', {}, 'fabriqué dans la page') : null,
    el('span.exfil-tag', {}, TRIGGER_LABEL[d.trigger] || String(d.trigger || '')),
    marks.badge(el, 'url'),
    marks.rest(el),
  ]);
}

const YARA_LEVEL = { malicious: 'malveillant', suspicious: 'suspect', info: 'à noter' };
const YARA_CONTENT = { document: 'page', script: 'script', download: 'fichier' };

// Règles YARA reconnues. Nom et texte viennent de la règle, l'origine vient de la page :
// textNode partout. `null` si aucune.
export function yaraMatches(el, matches) {
  const items = Array.isArray(matches) ? matches : [];
  if (!items.length) return null;
  return el('div.exfil-list', {}, items.map((m) => {
    const marks = truncationMarks(m);
    const where = [YARA_CONTENT[m.content] || String(m.content), m.source || ''].filter(Boolean).join(' · ');
    return el('div', { class: 'exfil-row' + (m.level === 'info' ? '' : ' exfil-risk') }, [
      el('span.exfil-tag', {}, YARA_LEVEL[m.level] || String(m.level)),
      el('span.exfil-method', {}, String(m.rule)),
      el('span.exfil-dest', { title: m.description || '' }, m.description || ''),
      el('span.exfil-tag', { title: m.sha256 || '' }, where),
      m.ruleset === 'local' ? el('span.exfil-tag', {}, 'règle locale') : null,
      marks.rest(el),
    ]);
  }));
}

// Ce que l'analyse YARA n'a pas pu faire ; vide si tout a été examiné.
export function yaraGaps(report) {
  const r = report || {};
  return [
    !r.rules ? 'Aucune règle YARA chargée.' : '',
    r.exhausted ? 'Un fichier, un script, une iframe ou une popup n\'a pas été lu en entier, peut-être exprès : la page ne peut pas être dite « benign ».' : '',
    r.unscanned ? `${r.unscanned} contenu(s) non examiné(s) en entier.` : '',
    r.ignored ? `${r.ignored} erreur(s) dans les règles installées.` : '',
    r.dropped ? `${r.dropped} reconnaissance(s) de plus, non listée(s).` : '',
  ].filter(Boolean);
}

// Hôtes que la page a demandés sans que le navigateur en signale la requête. Le
// texte dit pourquoi c'est possible : l'icône d'un site en fait partie, ce n'est
// pas une accusation. `null` si la liste est vide.
export function unseenHosts(el, hosts) {
  const items = Array.isArray(hosts) ? hosts : [];
  if (!items.length) return null;
  return el('div', {}, [
    ...items.map((h) => el('div', {}, String(h))),
    el('p.muted', {}, 'vus du proxy de sortie seulement : connexion ouverte d’avance, worker partagé, ou requête sortie de la liste. Le filtre a pu les refuser.'),
  ]);
}

// Rangée d'un script externe. Les motifs sont un FAIT, pas un signal de risque
// (jQuery en porte) : jamais la couleur d'alerte.
export function scriptRow(el, s) {
  const marks = truncationMarks(s);
  const rules = Array.isArray(s.rules) ? s.rules : [];
  return el('tr', {}, [
    el('td', { title: s.sha256 || '' }, (s.sha256 || '—').replace('sha256:', '').slice(0, 12)),
    el('td', {}, sizeLabel(s.size)),
    el('td', { title: s.url || '' }, [
      el('span', {}, s.url || ''), s.worker ? el('span.exfil-tag', {}, 'worker') : null, marks.badge(el, 'url'), marks.rest(el),
    ]),
    el('td', {}, rules.join(', ')),
  ]);
}

// Rangée d'un lien. Texte et adresse viennent de la page : textNode, jamais un lien
// cliquable, qui emmènerait l'analyste là où la page le voulait.
export function linkRow(el, link) {
  const marks = truncationMarks(link);
  const url = String(link.url || '');
  return el('div.exfil-row', {}, [
    el('span.link-text', { title: link.text || '' }, link.text || '(sans texte)'),
    el('span.exfil-dest', { title: url }, url),
    link.away ? el('span.exfil-tag', {}, 'autre site') : null,
    sourceTag(el, link.source), marks.rest(el),
  ]);
}

// Script écrit dans la page : replié, son code en texte.
export function inlineScriptRow(el, s) {
  const marks = truncationMarks(s);
  const code = String(s.code || '');
  return el('details.inline-script', {}, [
    el('summary', { title: s.sha256 || '' }, [
      el('span.exfil-method', {}, sizeLabel(s.size)), el('span.exfil-dest', {}, code.replace(/\s+/g, ' ').slice(0, 160)),
      sourceTag(el, s.source), marks.badge(el, 'code'),
    ]),
    el('pre', {}, code),
  ]);
}

// Ce que la page et ses serveurs se sont dit par WebSocket : les envois sont dans la liste réseau,
// les réceptions à part (engine/received.py). L'ordre entre les deux n'est pas connu.
export function socketMessages(received, network) {
  const sent = (Array.isArray(network) ? network : []).filter((n) => n && n.method === 'SEND');
  return [
    ...sent.map((n) => ({ sent: true, url: n.url, text: n.post_data || '', initiator: n.initiator, truncated_fields: truncatedFields(n) })),
    ...(Array.isArray(received) ? received : []),
  ];
}

// Message WebSocket : replié, son contenu en texte. Il vient de la page ou de son serveur : textNode.
export function socketRow(el, m) {
  const marks = truncationMarks(m);
  const text = String(m.text || '');
  return el('details.inline-script', {}, [
    el('summary', { title: (m.url || '') + (m.initiator ? ' ← ' + m.initiator : '') }, [
      el('span.exfil-method', {}, m.sent ? 'envoyé' : 'reçu'),
      m.sent ? null : el('span', {}, sizeLabel(m.size)),
      el('span.exfil-dest', {}, text.slice(0, 160).replace(/\s+/g, ' ')),
      m.binary ? el('span.exfil-tag', {}, 'binaire') : null,
      m.sent ? marks.badge(el, 'post_data') : marks.badge(el, 'text'), marks.rest(el),
    ]),
    el('div.exfil-dest', {}, m.url || ''),
    el('pre', {}, text),
  ]);
}

// Rangée exfil d'une cible mailto (toujours à risque).
export function exfilMailtoRow(el, mailto) {
  const m = String(mailto || '');
  return el('div.exfil-row.exfil-risk', {}, [
    el('span.exfil-method', {}, 'mailto'),
    el('span.exfil-dest', { title: m }, m.replace(/^mailto:/i, '')),
  ]);
}

// Libellé du marqueur `OcularResult.truncation` — helper PUR (aucun DOM), donc
// testable dans tests/filter_test.mjs.
//
// Sans lui, un résultat amputé s'affichait exactement comme un résultat complet :
// l'analyste croyait voir tout le trafic d'une page qui en avait émis cent fois
// plus. C'est l'angle mort que le champ était censé fermer, et que personne ne
// lisait. Rend `null` quand rien n'a été coupé — l'absence de bandeau signifie
// alors « complet », pas « on ne sait pas ».
//
// Deux familles distinctes, jamais confondues dans le libellé : `*_dropped` =
// des éléments ENTIERS manquent (preuve absente) ; `text_truncated` = les
// éléments sont là mais un champ texte a été coupé.
//
// Cette table est un DICTIONNAIRE DE LIBELLÉS, plus une liste de ce qui est
// rendu : le bandeau parcourt les compteurs REÇUS (cf. `truncationNotice`).
// Un compteur qui n'y figure pas est quand même annoncé, sous un libellé
// dérivé de son nom. `/live` en produit désormais qui ne sont dans aucun
// modèle : `_fit_live_payload` (runner_recon_vnc/session_server.py) délestre
// toutes les listes du payload et nomme son compteur `<champ>_dropped` — donc
// `forms_dropped` et `mailtos_dropped` aujourd'hui, d'autres demain.
const TRUNCATION_LABELS = new Map([
  ['network_dropped', 'appels réseau non conservés'],
  ['received_dropped', 'messages WebSocket reçus non conservés'],
  ['console_dropped', 'messages console non conservés'],
  ['findings_dropped', 'détections non conservées'],
  ['forms_dropped', 'formulaires non conservés'],
  ['mailtos_dropped', 'cibles mailto non conservées'],
  ['other_dropped', 'éléments non conservés (fenêtres sans compteur dédié)'],
  ['post_data_truncated', 'corps de requête coupés'],
  ['text_truncated', 'champs texte coupés'],
  ['html_chars_dropped', 'caractères de page non analysés'],
  ['over_cap_bytes', 'octets au-delà du plafond, que le délestage n\'a pas pu retirer'],
]);

// Libellé d'un compteur inconnu, dérivé de son NOM : `<quoi>_dropped` = des
// éléments entiers manquent, `<quoi>_truncated` = des champs ont été coupés,
// `<quoi>_chars_dropped` = une CHAÎNE a été coupée et voici de combien (les
// deux natures de volume variable du payload `/live` : une liste se déleste,
// une chaîne se coupe). Le suffixe le plus long est reconnu d'abord, sans quoi
// `_chars_dropped` se lirait comme un `_dropped`. Le nom brut est conservé dans
// le libellé — c'est le vocabulaire du payload, et il vaut mieux un compteur
// affiché sous son nom technique qu'un compteur tu.
function truncationLabel(key) {
  const known = TRUNCATION_LABELS.get(key);
  if (known) return known;
  if (key.endsWith('_chars_dropped')) return `caractères coupés dans « ${key.slice(0, -14)} »`;
  if (key.endsWith('_dropped')) return `« ${key.slice(0, -8)} » non conservés`;
  if (key.endsWith('_truncated')) return `« ${key.slice(0, -10)} » coupés`;
  return `« ${key} »`;
}

export function truncationNotice(truncation) {
  if (!truncation || typeof truncation !== 'object') return null;
  // Ordre : les compteurs connus d'abord, dans l'ordre du dictionnaire (stable
  // d'un rendu à l'autre), puis les autres, triés. Ce qui est PARCOURU est la
  // liste des clefs REÇUES : aucun compteur ne peut arriver sans être annoncé.
  const received = Object.keys(truncation);
  const known = [...TRUNCATION_LABELS.keys()].filter((k) => received.includes(k));
  const unknown = received.filter((k) => !TRUNCATION_LABELS.has(k)).sort();
  const parts = [];
  for (const key of [...known, ...unknown]) {
    const n = Number(truncation[key]) || 0;
    if (n > 0) parts.push(`${n} ${truncationLabel(key)}`);
  }
  if (!parts.length) return null;
  return `Résultat incomplet : ${parts.join(', ')} — les plafonds anti-OOM ont mordu.`;
}

const INCOMPLETE_LABELS = new Map([
  ['browser_failed', 'le navigateur s\'est arrêté, ou la page s\'est fermée, pendant la capture'],
  ['no_egress', 'le filtre de sortie a été perdu pendant la capture'],
  ['no_dns', 'le DNS ne répondait plus pendant la capture, des éléments de la page manquent'],
  ['page_unreadable', 'la page s\'est figée, son document final n\'a pas pu être lu'],
]);

// Phrase d'une capture interrompue, ou null. Une cause inconnue est dite quand même.
export function incompleteNotice(cause) {
  if (!cause) return null;
  if (cause === 'unconfirmed') {
    return 'Premier regard seulement : le navigateur léger n\'a rien trouvé, mais un site peut le reconnaître et lui cacher son contenu. Relancer l\'analyse de cette URL pour un avis complet.';
  }
  return `Capture incomplète : ${INCOMPLETE_LABELS.get(cause) || cause}. Ce qui suit a été vu avant.`;
}

const DOUBT_LABELS = new Map([
  ['no_result', 'il n\'a pas pu capturer la page'],
  ['no_text', 'page sans texte'],
  ['suspicious', 'contenu suspect'],
  ['unreadable', 'page illisible'],
  ['http_error', 'le site a répondu par une erreur'],
  ['password_field', 'champ de mot de passe'],
  ['download', 'téléchargement'],
  ['other_site', 'renvoi vers un autre site'],
  ['high_score', 'score de triage élevé'],
  ['unread_body', 'envoi dont le contenu n\'a pas pu être lu'],
]);

// Ce que le navigateur léger avait vu avant la capture complète, ou null s'il n'y a rien à dire.
export function firstLookNotice(look) {
  if (!look || !(look.doubts || []).length) return null;
  const why = look.doubts.map((d) => DOUBT_LABELS.get(d) || d).join(', ');
  const rules = (look.rules || []).length ? ` Détections de ce premier regard : ${look.rules.join(', ')}.` : '';
  return `Un premier regard léger avait relevé : ${why}.${rules}`;
}

export function matchChip(entry, chip) {
  if (!chip) return false;
  const val = fieldValue(entry, chip.field);
  if (val == null) return false;
  if (chip.value == null) return false;
  const a = String(val).toLowerCase();
  const b = String(chip.value).toLowerCase();
  if (chip.op === 'equals') return a === b;
  // default / 'contains' : substring uniquement, jamais de regex
  return a.includes(b);
}

export function filterEntries(entries, chips) {
  const list = Array.isArray(entries) ? entries : [];
  const list2 = Array.isArray(chips) ? chips : [];
  const includes = list2.filter((c) => !c.exclude);
  const excludes = list2.filter((c) => c.exclude);
  return list.filter((entry) => {
    for (const c of includes) if (!matchChip(entry, c)) return false;
    for (const c of excludes) if (matchChip(entry, c)) return false;
    return true;
  });
}

// ---- UI ----

const FIELDS = [
  { value: 'url', label: 'URL' },
  { value: 'domain', label: 'Domaine' },
  { value: 'type', label: 'Type' },
  { value: 'status', label: 'Statut' },
  { value: 'mime', label: 'MIME' },
];

const OPS = [
  { value: 'contains', label: 'contient' },
  { value: 'equals', label: 'égal' },
];

function chipLabel(chip) {
  const opSym = chip.op === 'equals' ? '=' : '~';
  const prefix = chip.exclude ? '−' : '+';
  return `${prefix}${chip.field}${opSym}${chip.value}`;
}

export function buildFilterBar(getEntries, onChange, opts = {}) {
  // `el` est injecté par l'appelant (jamais importé ici : voir en-tête). La barre
  // est donc construite de façon SYNCHRONE -> insérée avant i18nWalk().
  const el = opts.el;
  if (typeof el !== 'function') {
    throw new TypeError('buildFilterBar: opts.el (fabrique de nœuds) requis');
  }
  // `opts.fieldDefs` : liste de champs SUR MESURE ({value,label}) — remplace
  // entièrement le menu réseau par défaut (utilisé par la console : text/level).
  // Sinon `opts.fields` restreint les champs réseau intégrés.
  const fields = Array.isArray(opts.fieldDefs) && opts.fieldDefs.length
    ? opts.fieldDefs
    : (Array.isArray(opts.fields) && opts.fields.length
      ? FIELDS.filter((f) => opts.fields.includes(f.value))
      : FIELDS);

  const chips = [];

  const textInput = el('input.filter-value', { type: 'text', placeholder: 'valeur…' });
  const fieldSelect = el('select.filter-field', {}, fields.map((f) =>
    el('option', { value: f.value }, [f.label])));
  const opSelect = el('select.filter-op', {}, OPS.map((o) =>
    el('option', { value: o.value }, [o.label])));
  const excludeToggle = el('input.filter-exclude', { type: 'checkbox' });

  const chipsWrap = el('div.filter-chips');
  const counter = el('span.filter-count');

  function refresh() {
    const all = (typeof getEntries === 'function' ? getEntries() : []) || [];
    const filtered = filterEntries(all, chips);
    counter.textContent = `${filtered.length} / ${all.length}`;
    if (typeof onChange === 'function') onChange(filtered);
  }

  function renderChips() {
    chipsWrap.replaceChildren(...chips.map((chip, idx) => {
      const removeBtn = el('button.chip-remove', {
        type: 'button',
        'aria-label': 'retirer',
        onclick: () => {
          chips.splice(idx, 1);
          renderChips();
          refresh();
        },
      }, ['×']);
      return el(`span.filter-chip${chip.exclude ? '.exclude' : '.include'}`, {}, [
        el('span.chip-label', {}, [chipLabel(chip)]),
        removeBtn,
      ]);
    }));
  }

  function addChip() {
    const value = textInput.value;
    if (!value) return;
    chips.push({
      field: fieldSelect.value,
      op: opSelect.value,
      value,
      exclude: !!excludeToggle.checked,
    });
    textInput.value = '';
    renderChips();
    refresh();
  }

  const addBtn = el('button.filter-add', { type: 'button', onclick: addChip }, ['+']);
  textInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); addChip(); }
  });

  const bar = el('div.filter-bar', {}, [
    el('div.filter-controls', {}, [
      fieldSelect,
      opSelect,
      textInput,
      el('label.filter-exclude-label', {}, [excludeToggle, el('span', {}, ['exclure'])]),
      addBtn,
    ]),
    chipsWrap,
    counter,
  ]);

  renderChips();
  refresh();

  // Expose le refresh interne sur le nœud (rétro-compatible : detail.js ignore
  // `.refresh`). Utile aux appelants dont les données évoluent APRÈS la
  // construction de la barre (ex. panneau live pollé toutes les 2s) : ils
  // gardent une réf mutable, `getEntries` renvoie les données courantes, et
  // `bar.refresh()` ré-applique les chips DÉJÀ posés sur ces nouvelles données
  // + re-rend — sans reconstruire la barre (donc chips préservés).
  bar.refresh = refresh;

  return bar;
}
