// SPDX-FileCopyrightText: 2026 GuatX
// SPDX-License-Identifier: AGPL-3.0-or-later
// detail_downloads_test.mjs — la VRAIE vue détail affiche ce que la page a fait :
// fichiers remis, popups, scripts externes, formulaires hors du document principal.
import assert from 'node:assert';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { installDom, reply, until } from './dom_shim.mjs';

const UI = pathToFileURL(
  path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'web', 'ui') + path.sep,
).href;

const RESULT = {
  schema_version: '1.0', job_id: 'j1', profile: 'capture', target: 'https://cible.test/',
  timestamp: '2026-12-22T10:00:00Z', verdict: 'suspicious',
  screenshots: [], network: [{ url: 'wss://vol.test/s', method: 'SEND', resource_type: 'websocket', post_data: 'mdp=<img src=w>', truncated_fields: [] }],
  received: [{ url: 'wss://vol.test/s', text: 'demande le code <img src=v>', size: 9000, binary: true, initiator: null, truncated_fields: ['text'] },
    ...Array.from({ length: 24 }, (_, i) => ({ url: 'wss://vol.test/s', text: `m${i}`, size: 2, binary: false, initiator: null, truncated_fields: [] }))],
  console: [], dynamic_steps: [], artifacts: {}, truncation: {},
  static_findings: [{
    rule: 'Password input field', severity: 'medium', match: '<input>', line: 3, context: '',
    source: 'https://cadre.test/',
  }, { rule: 'Brand imitation', severity: 'high', match: 'https://vol.test/', line: 0, context: 'raison écrite', source: null },
  { rule: 'URL decode', severity: 'medium', match: 'unescape', line: 4, context: '', source: null, cleared: 'simple <b>morceau</b>' }],
  downloads: [
    { url: 'blob:x', filename: 'facture<img src=x>.exe', sha256: 'sha256:' + 'ab'.repeat(32), size: 5000,
      kind: 'pe', executable: true, smuggled: true, trigger: 'page', truncated_fields: [] },
    { url: 'https://cible.test/lent.zip', filename: 'lent.zip', sha256: null, size: null, kind: 'unknown',
      executable: false, smuggled: false, trigger: 'steps', error: 'non terminé après 15 s', truncated_fields: [] },
  ],
  yara: { rules: 30, ignored: 0, unscanned: 2, dropped: 0, matches: [
    { rule: 'Archive_piegee', ruleset: 'local', level: 'malicious', description: 'Leurre <b>connu</b>', content: 'download',
      source: 'facture<img src=x>.exe', sha256: 'sha256:' + 'ab'.repeat(32), truncated_fields: [] },
    { rule: 'Rien_de_grave', ruleset: 'ocular', level: 'info', description: '', content: 'document', source: '', truncated_fields: [] },
  ] },
  unseen_hosts: ['cache.test'],
  scripts: [{ url: 'https://cdn.test/a.js', sha256: 'sha256:' + 'cd'.repeat(32), size: 10,
    rules: ['Dynamic code evaluation'], worker: true, truncated_fields: [] },
    ...Array.from({ length: 53 }, (_, i) => ({ url: `https://cdn.test/m${i}.js`, sha256: null, size: 1, rules: [] }))],
  dom: {
    title: 't', final_url: 'https://cible.test/', redirect_chain: [], mailtos: [],
    links: [
      { url: 'https://vol.test/x', text: 'Voir <img src=y>', away: true, source: 'initial', truncated_fields: [] },
      ...Array.from({ length: 24 }, (_, i) => ({ url: `https://cible.test/p${i}`, text: '', away: false, source: null, truncated_fields: [] })),
    ],
    inline_scripts: [{ code: "location.replace('https://vol.test/x'); '<img src=z>'", sha256: 'sha256:' + 'ef'.repeat(32), size: 3000,
      source: null, truncated_fields: ['code'] }],
    popups: ['https://popup.test/'],
    forms: [{ action: 'https://collecte.test/p', method: 'POST', source: 'shadow-dom' }],
    truncated_fields: ['links'],
  },
};

const { appNode, screen } = installDom({
  hash: '#/job/j1',
  routes: (url) => {
    if (url === '/auth/whoami') return reply({ identity: 'a', method: 'token', groups: [] });
    if (url === '/jobs/j1') return reply(RESULT);
    return undefined;
  },
});

await import(UI + 'core.js');
await until('résultat affiché', () => /URL finale/.test(screen()));
const shown = screen();

assert.match(shown, /Téléchargements/);
assert.ok(shown.includes('facture<img src=x>.exe'), 'nom de fichier hostile : affiché en TEXTE');
assert.equal(appNode.querySelectorAll('img').length, 0, 'nom de fichier interprété comme du HTML');
assert.match(shown, /pe · 4\.9 Kio · sha256:abab/);
assert.match(shown, /exécutable/);
assert.match(shown, /fabriqué dans la page/);
assert.match(shown, /sans clic/);
assert.match(shown, /taille inconnue · non terminé après 15 s/, 'un échec de lecture doit se voir');
assert.match(shown, /Règles YARA/);
assert.match(shown, /malveillant.*Archive_piegee.*Leurre <b>connu<\/b>.*fichier · facture<img src=x>\.exe.*règle locale/s);
assert.match(shown, /à noter.*Rien_de_grave/s);
assert.match(shown, /2 contenu\(s\) non examiné/);
assert.match(shown, /pendant le script/);
assert.match(shown, /https:\/\/popup\.test\//);
assert.match(shown, /Scripts externes/);
assert.match(shown, /cdcdcdcdcdcd/);
assert.match(shown, /a\.jsworker/, 'un code déclaré par un worker doit le dire');
assert.match(shown, /shadow DOM/);
assert.match(shown, /Hôtes demandés hors de la liste réseau/);
assert.match(shown, /cache\.test/);
assert.match(shown, /N'accuse pas : simple <b>morceau<\/b>/, 'un constat innocenté dit pourquoi, et la raison reste du texte');
assert.match(shown, /raison écrite/, 'une détection sans ligne doit dire pourquoi');
assert.doesNotMatch(shown, /L0/);
assert.match(shown, /Liens 25.*coupé.*Voir <img src=y>https:\/\/vol\.test\/xautre siteeffacé ensuite/s);
assert.match(shown, /Voir les autres liens 5/);
assert.match(shown, /Voir les autres scripts 4.*m52\.js/s, 'la suite est repliée, pas perdue');
assert.match(shown, /Scripts de la page 1.*2\.9 Kio.*location\.replace.*coupé/s);
assert.equal(appNode.querySelectorAll('a').filter((a) => /vol\.test/.test(a.getAttribute?.('href') || a.href || '')).length, 0, 'jamais de lien cliquable vers la page');
assert.match(shown, /Messages WebSocket 26.*envoyé.*mdp=<img src=w>.*reçu.*8\.8 Kio.*demande le code <img src=v>.*binaire.*coupé/s);
assert.match(shown, /Voir les autres messages 6.*m23/s);
assert.match(shown, /↪ L3/, 'une détection hors du document principal doit le dire');

console.log('detail_downloads_test OK');
process.exit(0);
