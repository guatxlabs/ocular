# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Snippets JS FIXES partagés entre le tier batch (runner_recon/capture.py) et le
tier interactif (runner_recon_vnc/session_server.py). Source UNIQUE : ces deux
chaînes étaient dupliquées à l'identique (marquées « miroir de… » en commentaire),
ce qui laissait dériver le comportement entre les tiers.

AUCUN contenu utilisateur n'est interpolé dans ces chaînes (elles sont exécutées
telles quelles via `page.evaluate`)."""
from __future__ import annotations

from typing import Any

# Présence d'un challenge Cloudflare Turnstile dans le DOM (booléen).
CF_INDICATOR_JS = (
    "() => !!document.querySelector("
    "'[data-sitekey], .cf-turnstile, "
    "script[src*=\"challenges.cloudflare.com\"], "
    "iframe[src*=\"challenges.cloudflare.com\"]')"
)

# HTML des shadow roots, que `page.content()` ne sérialise pas : un formulaire posé
# dedans est visible à l'écran et absent du DOM capturé. Borné en nombre de nœuds et
# en longueur. Les roots FERMÉS ne se lisent que par `openOrClosedShadowRoot`, que le
# navigateur n'expose qu'avec `forceScopeAccess` (cf. `egress_policy`) ; ailleurs, les
# roots ouverts seuls. Rend `[html, coupé]`, à lire par `shadow_html`.
SHADOW_HTML_JS = """() => {
  const out = []; let size = 0, seen = 0, cut = false;
  const walk = (root) => {
    for (const el of root.querySelectorAll('*')) {
      if (++seen > 50000 || size > 1000000) { cut = true; return; }
      const shadow = el.openOrClosedShadowRoot || el.shadowRoot;
      if (shadow) {
        const html = shadow.innerHTML; out.push(html); size += html.length;
        walk(shadow);
      }
    }
  };
  walk(document);
  const html = out.join('\\n');
  return [html.slice(0, 1000000), cut || html.length > 1000000];
}"""


def shadow_html(answer: Any) -> tuple[str, bool]:
    """Réponse de `SHADOW_HTML_JS` : `(html, une partie manque)`. Elle vient de la page."""
    if isinstance(answer, (list, tuple)) and len(answer) == 2 and isinstance(answer[0], str):
        return answer[0], bool(answer[1])
    return (answer, False) if isinstance(answer, str) else ("", answer is not None)


# Ce qu'un Web Worker a chargé. S'exécute DANS le worker : aucune de ses requêtes n'est
# signalée par le navigateur. Le worker peut fausser ces réponses ; le relais de la page,
# non (`engine.egress_relay.ContactedHosts`). SYNCHRONE : une promesse n'aboutit pas tant
# que le worker dort, et un worker au repos ne répondrait jamais.
WORKER_URLS_JS = """(max) => {
  const own = String(self.location.href);
  const urls = new Set(performance.getEntriesByType('resource').map((e) => e.name));
  urls.delete(own);
  return [...urls].slice(0, max);
}"""

# Son code, et celui qu'il importe. `only-if-cached` relit le cache sans rien redemander au
# site ; il exige la même origine. Rend `[sources, adresses des sources illisibles]`.
WORKER_SOURCES_JS = """async (maxBytes) => {
  const own = String(self.location.href);
  const imported = performance.getEntriesByType('resource')
    .filter((e) => e.initiatorType === 'other').map((e) => e.name);
  const wanted = [...new Set([own, ...imported])];
  const out = [];
  const missing = wanted.slice(20, 40);
  if (wanted.length > 40) missing.push('');
  for (const url of wanted.slice(0, 20)) {
    try {
      const inline = /^(blob|data):/i.test(url);
      const resp = await fetch(url, inline ? {} : { cache: 'only-if-cached', mode: 'same-origin' });
      if (!resp.ok) { missing.push(url); continue; }
      const bytes = new Uint8Array(await resp.arrayBuffer());
      let text = null;
      if (bytes.length <= maxBytes) {
        text = '';
        for (let i = 0; i < bytes.length; i += 32768) {
          text += String.fromCharCode.apply(null, bytes.subarray(i, i + 32768));
        }
      }
      out.push([url, bytes.length, text]);
    } catch (e) { missing.push(url); /* hors cache, autre origine, ou `blob:` déjà révoqué */ }
  }
  return [out, missing];
}"""

# Parcourt la page PAS À PAS (attente à chaque palier -> déclenche le lazy-load),
# pause en bas, retour en haut. Tout est `await` -> `page.evaluate` ne rend la
# main qu'à la FIN du parcours. Borné (hauteur + nombre de pas).
SCROLL_TO_LOAD_JS = """async () => {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  let total = 0, steps = 0;
  const dist = Math.max(200, Math.floor(window.innerHeight * 0.85));
  while (total < document.body.scrollHeight && steps < 80 && total < 200000) {
    window.scrollBy(0, dist); total += dist; steps += 1;
    await sleep(150);
  }
  await sleep(500);
  window.scrollTo(0, 0);
  await sleep(200);
}"""
