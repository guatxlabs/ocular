# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Snippets JS FIXES partagés entre le tier batch (runner_recon/capture.py) et le
tier interactif (runner_recon_vnc/session_server.py). Source UNIQUE : ces deux
chaînes étaient dupliquées à l'identique (marquées « miroir de… » en commentaire),
ce qui laissait dériver le comportement entre les tiers.

AUCUN contenu utilisateur n'est interpolé dans ces chaînes (elles sont exécutées
telles quelles via `page.evaluate`)."""
from __future__ import annotations

import secrets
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


# Ce par quoi nos scripts se font reconnaître : tiré au sort, et jamais à portée de la page.
OWN_MARK = "ocular-" + secrets.token_hex(16)

# Signale par `emit(genre, valeur, dans un shadow root)` ce que la page ne montre qu'un moment :
# - `form` : chaque formulaire ou champ, dès qu'il apparaît, avec ce qui l'entoure tant que
#   l'ensemble reste sous `around` ;
# - `text` : un texte affiché, quand il s'en va. Celui qui reste se lit à la fin ;
# - `lost`, `text-lost` : au-delà de `max` formulaires, ou du volume de texte ;
# - `closed` : la page a de quoi porter un shadow root fermé que personne ne voit d'ici ;
# - `filled` : le document d'une iframe a un contenu, sans dire lequel.
# L'observateur vit avec le document : même effacé aussitôt, sur une machine saturée, un
# formulaire est vu. À n'évaluer que dans un contexte isolé, où la page ne le voit pas. Un shadow
# root posé sur un élément déjà là ne se signale pas : `SHARE_CLOSED_ROOTS_JS` le montre à Chromium,
# et Firefox, qui les ouvre tous, reparcourt la page cinq fois par seconde. Rend de quoi la
# reparcourir aussitôt.
#
# Un champ nommé `outerHTML` ou `localName` MASQUE cette propriété du formulaire, même en contexte
# isolé : tout se lit donc par les prototypes.
WATCH_PAGE_JS = """(emit, around, max, mark) => {
  const known = new WeakMap(), roots = new WeakSet(), closed = new WeakMap();
  const attributes = ['type', 'name', 'action', 'method', 'href'], told = new Set();
  const written = /shadowrootmode\\s*(=(?!\\s*["']?open\\b)|$)/i;
  const wordless = new Set(['script', 'style', 'noscript', 'template']);
  const getter = (type, name) => {
    const { get } = Object.getOwnPropertyDescriptor(type.prototype, name);
    return (node) => get.call(node);
  };
  const nameOf = getter(Element, 'localName'), outer = getter(Element, 'outerHTML');
  const inner = getter(ShadowRoot, 'innerHTML'), parentOf = getter(Node, 'parentNode'), hostOf = getter(ShadowRoot, 'host');
  const kindOf = getter(Node, 'nodeType'), connected = getter(Node, 'isConnected');
  const lastOf = getter(Node, 'lastChild'), before = getter(Node, 'previousSibling'), dataOf = getter(CharacterData, 'data');
  const call = (type, name) => (node, ...rest) => type.prototype[name].call(node, ...rest);
  const read = call(Element, 'getAttribute'), contains = call(Node, 'contains'), closest = call(Element, 'closest'), rootOf = call(Node, 'getRootNode');
  const all = { 1: call(Element, 'querySelectorAll'), 9: call(Document, 'querySelectorAll'),
                11: call(DocumentFragment, 'querySelectorAll') };
  let left = max, sent = 0, room = 8 * around;
  const send = (el, inShadow, before) => {
    // Beaucoup de formulaires : de moins en moins de contexte, plutôt que des formulaires perdus.
    const limit = nameOf(el) === 'base' ? 0 : sent < 8 * around ? around : around / 16;
    let at = el, html = outer(el), parent;
    while ((parent = parentOf(at)) && kindOf(parent) !== 9) {
      const wider = kindOf(parent) === 11 ? inner(parent) : outer(parent);
      if (wider.length > limit || !wider.includes(html)) break;
      at = parent; html = wider;
    }
    if (html === before) return [at, html];
    sent += html.length;
    if (html.length <= 16 * around && left-- > 0) emit('form', html, inShadow);
    else if (left > -2) { left = -2; emit('lost', '', false); }
    return [at, html];
  };
  // Ces balises s'écrivent sans ce qu'un script y a rangé : garder un parent ne garde pas ce qu'elles cachent.
  const unwritten = 'area,base,basefont,bgsound,br,col,embed,frame,hr,img,input,keygen,link,meta,param,source,template,track,wbr';
  const writtenIn = (kept, el) => {
    const parent = parentOf(el), hides = parent && kindOf(parent) === 1 ? closest(parent, unwritten) : null;
    return kept.some((k) => contains(k, el) && (k === el || !hides || !contains(k, hides)));
  };
  const visit = (el, kept) => {
    const name = nameOf(el);
    if (name === 'iframe' && written.test(read(el, 'srcdoc') || '')) emit('closed', '', false);
    if (name !== 'base' && name !== 'form' && (name !== 'input' || (read(el, 'type') || '').toLowerCase() === 'hidden')) return;
    const now = JSON.stringify(attributes.map((a) => read(el, a)));
    if (known.get(el) === now) return;
    known.set(el, now);
    // Il dit où partent les formulaires de la page, même retiré ensuite. Jamais dans `kept` : un script
    // peut y ranger un formulaire, que son HTML ne montre pas.
    if (name === 'base') { send(el, false); return; }
    if (writtenIn(kept, el)) return;
    const inShadow = kindOf(rootOf(el)) === 11;
    const [at, html] = send(el, inShadow);
    kept.push(at);
    // Le texte qui l'accompagne arrive parfois après lui.
    setTimeout(() => { if (connected(el)) send(el, inShadow, html); }, 700);
  };
  const shadowOf = (el) => {
    const shadow = closed.get(el) || el.openOrClosedShadowRoot || el.shadowRoot;
    return shadow && kindOf(shadow) === 11 ? shadow : null;
  };
  const textOf = (node) => {
    if (typeof node === 'string') return node;
    const words = [], todo = [node];
    // Un texte trop long pour être rendu en entier dépasse aussi ce qu'on garde : `tell` le dira.
    for (let size = 0, seen = 0; todo.length; seen++) {
      if (size > 8 * around || seen > 200000) return 'x'.repeat(8 * around + 1);
      const at = todo.pop(), kind = kindOf(at);
      if (kind === 3) { const text = dataOf(at); words.push(text); size += text.length; continue; }
      if (kind === 1 && wordless.has(nameOf(at))) continue;
      for (let child = lastOf(at); child; child = before(child)) todo.push(child);
      const shadow = kind === 1 && shadowOf(at);
      if (shadow) todo.push(shadow);
    }
    return words.join(' ');
  };
  const plain = (nodes) => nodes.map(textOf).join(' ').replace(/\\s+/g, ' ').trim();
  const tell = (text, inShadow) => {
    if (text.length < 12 || told.has(text) || room < 0) return;
    room -= text.length;
    told.add(text);
    if (room < 0) emit('text-lost', '', false);
    // Des morceaux qui se recouvrent : aucune phrase n'est coupée en deux.
    else for (let at = 0; at === 0 || at + 200 < text.length; at += around - 200) emit('text', text.slice(at, at + around), inShadow);
  };
  const look = (el, kept) => {
    visit(el, kept);
    const shadow = shadowOf(el);
    if (shadow) follow(shadow, kept);
  };
  const walk = (root, kept) => { for (const el of all[kindOf(root)](root, '*')) look(el, kept); };
  const follow = (root, kept) => {
    if (!roots.has(root)) {
      roots.add(root);
      new MutationObserver((changes) => {
        const seen = [], gone = [], come = [], never = new Set();
        for (const change of changes) {
          if (change.target === document) listen();
          // Déjà retiré : jamais affiché, le navigateur n'a pas eu la main entre les deux.
          if (change.type === 'attributes') { if (connected(change.target)) visit(change.target, seen); continue; }
          if (change.type === 'characterData') {
            if (!never.has(change.target)) gone.push(change.oldValue || '');
            come.push(change.target);
            continue;
          }
          for (const node of change.removedNodes) {
            if (connected(node) || never.has(node)) continue;
            gone.push(node);
            // Parti avec un shadow root que personne n'avait encore vu.
            if (kindOf(node) === 1) for (const el of [node, ...all[1](node, '*')]) {
              const shadow = shadowOf(el);
              if (shadow && !roots.has(shadow)) follow(shadow, seen);
            }
          }
          for (const node of change.addedNodes) {
            if (!connected(node)) { never.add(node); continue; }
            come.push(node);
            if (kindOf(node) === 1) { look(node, seen); walk(node, seen); }
          }
        }
        if (!gone.length || room < 0) return;
        const text = plain(gone);
        if (text.length > 8 * around || !plain(come).includes(text)) tell(text, kindOf(root) === 11);
      }).observe(root, {childList: true, subtree: true, attributes: true, attributeFilter: [...attributes, 'srcdoc'],
                        characterData: true, characterDataOldValue: true});
    }
    walk(root, kept);
  };
  // Montré par `SHARE_CLOSED_ROOTS_JS`. Sur `performance` et non sur la fenêtre, dont
  // `document.open()` retire tous les écouteurs.
  performance.addEventListener(mark, (event) => {
    event.stopImmediatePropagation();
    const root = rootOf(event.relatedTarget);
    if (kindOf(root) !== 11) {
      // Du HTML. Le mot en fin de texte : sa valeur viendra d'un autre appel.
      if (written.test(dataOf(event.relatedTarget))) emit('closed', '', false);
      return;
    }
    closed.set(hostOf(root), root);
    follow(root, []);
  });
  let timer = 0, filled = null;
  const again = () => {
    const start = performance.now();
    listen();
    follow(document, []);
    if (filled !== document && window !== window.top && all[9](document, '*').length > 3) {
      filled = document;
      emit('filled', '', false);
    }
    if (!('openOrClosedShadowRoot' in Element.prototype)) return;
    clearTimeout(timer);
    // Une page énorme n'y passe pas plus d'un vingtième de son temps.
    timer = setTimeout(again, Math.max(200, 20 * (performance.now() - start)));
  };
  const leave = () => {
    again();
    // Le document principal est lu par ailleurs ; une iframe qui part emporte ce qu'elle montrait.
    if (window !== window.top) tell(plain([document]), false);
    // Une adresse `javascript:` écrit un autre document dans la même fenêtre, dont `load` peut tarder.
    setTimeout(again, 0);
  };
  const listen = () => {
    // Firefox garde la même fenêtre pour le premier vrai document d'une iframe.
    for (const moment of ['DOMContentLoaded', 'load']) window.addEventListener(moment, again, true);
    window.addEventListener('pagehide', leave, true);
  };
  again();
  return again;
}"""

# Pour Chromium, où aucun script n'atteint un shadow root fermé qu'il n'a pas créé. Seul script posé
# dans le monde de la page : il remplace de quoi en créer un, et montre à l'observateur un nœud
# posé dedans, le temps d'un événement dont elle ne voit rien. Elle peut remarquer le remplacement
# en le cherchant ; `__proto__: null` l'empêche seulement de s'y glisser. Ce navigateur-là, elle le reconnaît déjà à bien d'autres signes.
SHARE_CLOSED_ROOTS_JS = """((mark) => {
  const apply = Reflect.apply, here = window, Shown = Comment, Told = MouseEvent, Hook = Proxy, Trusted = here.TrustedHTML;
  const getter = (name) => Object.getOwnPropertyDescriptor(here, name).get;
  const gone = getter('closed'), channel = getter('performance'), parent = getter('parent'), opener = getter('opener');
  const { appendChild, removeChild } = Node.prototype, { dispatchEvent } = EventTarget.prototype;
  const { includes, slice } = String.prototype, lower = String.prototype.toLowerCase;
  // Une fonction prise dans une iframe ou une popup sert encore après leur départ : l'événement va à
  // la première fenêtre encore là. Lues par nos accesseurs, celles-ci sont hors d'atteinte de la page.
  const windows = [here], channels = [];
  for (let i = 0; i < windows.length && i < 20; i++) {
    try {
      channels[i] = apply(channel, windows[i], []);
      const up = apply(parent, windows[i], []), next = up === windows[i] ? apply(opener, up, []) : up;
      if (next && next.document) windows[i + 1] = next;
    } catch (e) {}
  }
  const show = (node) => {
    let at = 0;
    while (at < channels.length - 1 && apply(gone, windows[at], [])) at++;
    apply(dispatchEvent, channels[at], [new Told(mark, { __proto__: null, relatedTarget: node })]);
  };
  const unread = () => show(new Shown('shadowrootmode'));
  const wrap = (owner, name, after, before) => {
    const own = Object.getOwnPropertyDescriptor(owner, name);
    if (!own || typeof own.value !== 'function') return;
    own.value = new Hook(own.value, { __proto__: null, apply(target, self, args) {
      if (before) before(args);
      const result = apply(target, self, args);
      try { after(result, args); } catch (e) {}
      return result;
    } });
    Object.defineProperty(owner, name, own);
  };
  const property = (type, name) => {
    const own = Object.getOwnPropertyDescriptor(type.prototype, name);
    return own ? own.get : () => undefined;
  };
  const mode = property(ShadowRoot, 'mode'), clonable = property(ShadowRoot, 'clonable');
  wrap(Element.prototype, 'attachShadow', (root) => {
    const node = new Shown('');
    apply(appendChild, root, [node]);
    try { show(node); } finally { apply(removeChild, root, [node]); }
    // Ses copies naîtront sans passer par ici.
    if (apply(clonable, root, []) && apply(mode, root, []) === 'closed') unread();
  });
  // Écrit en HTML, un shadow root ne passe pas par `attachShadow` : on ne peut que le dire.
  const factory = here.trustedTypes, trusted = Trusted && Trusted.prototype.toString;
  const policy = factory ? property(TrustedTypePolicyFactory, 'defaultPolicy') : () => null;
  let written = '';
  const textOf = (value) => {
    if (trusted) try { return apply(trusted, value, []); } catch (e) {}
    return null;
  };
  // Un objet peut se lire autrement à chaque fois : lu une seule, et c'est ce texte que la page écrit.
  const fixed = (every) => (args) => {
    for (let i = 0; i < (every ? args.length : 1); i++) {
      const kind = typeof args[i];
      if (args[i] !== null && (kind === 'object' || kind === 'function') && textOf(args[i]) === null) args[i] = `${args[i]}`;
    }
  };
  const html = (every) => (_, args) => {
    for (let i = 0; i < (every ? args.length : 1); i++) {
      const text = typeof args[i] === 'string' ? args[i] : textOf(args[i]);
      if (text !== null) written += text;
    }
    // Une politique par défaut réécrit ce qu'on lui donne.
    if (factory && apply(policy, factory, [])) unread();
    if (apply(includes, apply(lower, written, []), ['shadowrootmode'])) { const text = written; written = ''; show(new Shown(text)); }
    written = apply(slice, written, [-20]);
  };
  for (const name of ['write', 'writeln']) wrap(Document.prototype, name, html(true), fixed(true));
  for (const owner of [Document, Element.prototype, ShadowRoot.prototype, CharacterData.prototype])
    for (const name of Object.getOwnPropertyNames(owner)) {
      if (!name.includes('HTML') || name === 'getHTML' || name === 'insertAdjacentHTML') continue;
      if (name.startsWith('stream')) wrap(owner, name, unread);      // écrit plus tard, morceau par morceau
      else wrap(owner, name, html(false), fixed(false));
    }
})"""

# Pose l'observateur dans Camoufox, ou le fait reparcourir la page s'il y est déjà. Il parle par la
# console, seul canal qui parte aussitôt et survive au départ d'une iframe ; la page ne voit pas ces
# messages-là. Rend l'identité du document.
#
# Une popup ouverte sur une adresse `javascript:` n'est annoncée à personne, et sa console se perd.
# Toute popup parle donc aussi aux fenêtres qui l'ont ouverte, par un événement au nom secret, et à
# celles de son origine, par un canal du même nom (il manque entre deux sites, que Firefox cloisonne).
# Elles répètent, et le numéro du message dit s'il a déjà été entendu. Par là seulement, `shown` rend
# le texte affiché, `popup` dit chaque seconde que quelqu'un écoute encore, `gone` qu'elle est
# fermée, et `left` qu'un autre document y prend la suite. La fenêtre, elle, reste la même : celle qui
# l'a ouverte la reconnaît et lui donne un numéro. Une iframe d'un autre site n'y a pas accès : la popup la lit, ou dit `unread`.
WATCH_BY_CONSOLE_JS = """([around, max, mark]) => {
  // `hasOwn` : un élément de la page nommé ainsi répondrait à la place.
  if (!Object.hasOwn(globalThis, '__ocular')) {
    const say = console.debug.bind(console), top = window === window.top, born = String(performance.timeOrigin);
    const popup = !!window.top.opener || (top && ['', 'about:blank'].includes(location.href));
    const own = String(Math.random()), hosts = new Set();
    // Retenues dès maintenant : la page peut couper le lien ensuite.
    for (let at = window.top.opener; at && hosts.size < 20 && !hosts.has(at);)
      try { hosts.add(at); at = at.parent !== at ? at.parent : at.opener; } catch (e) { break; }
    const repeat = (told, place) => say(mark + JSON.stringify([...JSON.parse(told), place]));
    let channel = null, count = 0;
    try {
      channel = new BroadcastChannel(mark);
      channel.onmessage = (event) => repeat(event.data, '');
    } catch (e) { /* origine sans stockage */ }
    const places = [];
    let place = '';
    performance.addEventListener(mark, (event) => {
      event.stopImmediatePropagation();
      if (typeof event.detail === 'string') { repeat(event.detail, place); return; }
      const speaker = event.relatedTarget && event.relatedTarget.defaultView;
      if (speaker && !places.includes(speaker)) places.push(speaker);
      place = speaker ? own + ':' + places.indexOf(speaker) : '';
    });
    const message = (kind, value, inShadow, frame = top ? '' : location.href || 'iframe') => JSON.stringify(
      [kind, value, inShadow, frame, born, location.href, own, ++count]);
    const relay = (told) => {
      if (!popup) return;
      if (channel) channel.postMessage(told);
      let shown = null;
      try { shown = window.top.document; } catch (e) { /* d'un autre site : message sans fenêtre */ }
      for (const host of hosts)
        try {
          host.performance.dispatchEvent(new MouseEvent(mark, {relatedTarget: shown}));
          host.performance.dispatchEvent(new CustomEvent(mark, {detail: told}));
        } catch (e) { /* partie */ }
    };
    const emit = (kind, value, inShadow) => {
      const told = message(kind, value, inShadow);
      say(mark + told);
      relay(told);
    };
    if (popup && top) {
      emit('popup', '', false);
      window.addEventListener('pagehide', () => relay(message(window.closed ? 'gone' : 'left', '', false)), true);
      // Un élément de la page nommé `body` ou `querySelector` masquerait ceux du document.
      const read = (type, name) => {
        const { get } = Object.getOwnPropertyDescriptor(type.prototype, name);
        return (node) => get.call(node);
      };
      const bodyOf = read(Document, 'body'), rootOf = read(Document, 'documentElement'), urlOf = read(Document, 'URL');
      const all = (doc, wanted) => Document.prototype.querySelectorAll.call(doc, wanted);
      const outer = read(Element, 'outerHTML'), textOf = read(HTMLElement, 'innerText');
      const told = new Set();
      let room = 8 * around, ticks = 0;
      const once = (kind, value, frame) => {
        if (room <= 0 || told.has(kind + value)) return;
        told.add(kind + value);
        room -= value.length;
        if (room <= 0) relay(message('unread', '', false));
        // Des morceaux qui se recouvrent : aucune phrase n'est coupée en deux.
        else if (kind !== 'shown') relay(message(kind, value, false, frame));
        else for (let at = 0; at === 0 || at + 200 < value.length; at += around - 200)
          relay(message(kind, value.slice(at, at + around), false, frame));
      };
      const tell = (doc, frame, foreign) => {
        const text = bodyOf(doc) ? String(textOf(bodyOf(doc))).trim() : '';
        if (text) once('shown', text, frame);
        if (foreign && all(doc, 'form, input').length) once('form', outer(rootOf(doc)), frame);
        for (const el of all(doc, 'iframe, frame, object, embed')) {
          const inside = el.contentDocument;
          if (!inside) { once('unread', '', frame); continue; }
          // Une iframe de même origine a son observateur, qui parle ici aussi.
          const url = urlOf(inside);
          if (foreign || !(url.startsWith('about:') || new URL(url).origin === self.origin)) tell(inside, url, true);
        }
      };
      setInterval(() => {
        if (++ticks %% 5 === 0) relay(message('popup', '', false));
        try { tell(document, '', false); } catch (e) { once('unread', '', ''); }
      }, 200);
    }
    Object.defineProperty(globalThis, '__ocular', {value: {again: (%s)(emit, around, max, mark)}});
  } else globalThis.__ocular.again();
  return String(performance.timeOrigin);
}""" % WATCH_PAGE_JS


def shadow_html(answer: Any) -> tuple[str, bool]:
    """Réponse de `SHADOW_HTML_JS` : `(html, une partie manque)`. Elle vient de la page."""
    if isinstance(answer, (list, tuple)) and len(answer) == 2 and isinstance(answer[0], str):
        return answer[0], bool(answer[1])
    return (answer, False) if isinstance(answer, str) else ("", answer is not None)


# Ce qu'un Web Worker a chargé. S'exécute DANS le worker : aucune de ses requêtes n'est
# annoncée par Playwright. Le worker peut fausser ces réponses ou se fermer avant ; le
# navigateur lui-même complète (`engine.request_journal`). SYNCHRONE : une promesse n'aboutit pas tant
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

# Le même code, lu depuis la page qui l'a fabriqué : `[adresse, taille, texte]`, un caractère par octet.
# Pas de `subarray` : Firefox l'interdit ici, sur des octets qui appartiennent à la page.
PAGE_BLOB_JS = """async ([url, maxBytes]) => {
  const blob = await (await fetch(url)).blob();
  if (blob.size > maxBytes) return [url, blob.size, null];
  const reader = new FileReader();
  const read = new Promise((done, failed) => { reader.onload = done; reader.onerror = failed; });
  reader.readAsBinaryString(blob);
  await read;
  return [url, blob.size, reader.result];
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
