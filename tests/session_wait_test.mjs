// SPDX-FileCopyrightText: 2026 GuatX
// SPDX-License-Identifier: AGPL-3.0-or-later
// session_wait_test.mjs — l'interface attend une session PLUS longtemps que le serveur
// (web/ui/api.js), quel que soit le délai réglé côté serveur. Horloge simulée.
import assert from 'node:assert';
import { installDom, reply } from './dom_shim.mjs';

let state = { session_id: 's1', state: 'starting', ready: false };
installDom({ hash: '#/interactive', routes: () => reply(state) });
const { pollSessionReady } = await import('../web/ui/api.js');

let now = 0;
Date.now = () => now;
globalThis.setTimeout = (fn, ms) => { now += ms; queueMicrotask(fn); };

async function gaveUpAfter(opts) {
  const start = now;
  await assert.rejects(pollSessionReady('s1', opts), (e) => e.timedOut === true);
  return (now - start) / 1000;
}

const usual = await gaveUpAfter({});
assert.ok(usual > 30 && usual < 60, `défaut : ${usual} s`);
const longer = await gaveUpAfter({ serverTimeoutS: 120 });
assert.ok(longer > 120 && longer < 150, `serveur à 120 s : ${longer} s`);

// Un démarrage échoué arrête l'attente tout de suite, avec sa cause.
state = { ...state, state: 'failed', code: 'no_egress', error: 'filtre injoignable' };
const start = now;
await assert.rejects(pollSessionReady('s1', {}), (e) => e.failure === 'no_egress' && e.message === 'filtre injoignable');
assert.equal(now, start);
console.log('session_wait_test OK');
process.exit(0);
