# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Le logo sous lequel une page demande un mot de passe.

Un bouton « Se connecter avec X » porte aussi un logo, sans que la page se dise X. On ne regarde donc
que la première image au-dessus du mot de passe, si elle est seule et si rien n'invite à cliquer dessus, sauf pour revenir
à l'accueil. Une page qui ne demande pas de mot de passe n'est pas regardée."""
from __future__ import annotations

import asyncio
import contextlib
from typing import Any, Optional

from engine.logos import recognise

LOOK_S = 3.0
_MARGIN = 4                 # le fond autour, à quoi l'encre se compare

# Le rectangle de cette image, dans la fenêtre. Un même dessin peut remplir plusieurs éléments : le premier suffit.
_FIRST_IMAGE_JS = """() => {
  const box = (e) => e.getBoundingClientRect();
  const visible = (e) => e.checkVisibility ? e.checkVisibility({opacityProperty: true, visibilityProperty: true}) : e.getClientRects().length > 0;
  const password = [...document.querySelectorAll('input[type=password]')].find((i) => box(i).width > 20 && visible(i));
  if (!password) return null;
  const limit = box(password).top;
  const pressed = (e) => {
    if (e.closest('button, summary, label, select, [role=button], [role=menuitem]')) return true;
    const link = e.closest('a[href]');
    if (!link) return getComputedStyle(e).cursor === 'pointer';
    try {
      const to = new URL(link.href), here = to.origin === location.origin && to.pathname === location.pathname;
      return !here && !/^\\/?(?:index\\.\\w+)?$/.test(to.pathname);
    } catch { return true; }
  };
  const found = [];
  for (const e of [...document.body.querySelectorAll('*')].slice(0, 5000)) {
    const drawn = e.localName === 'img' || e.localName === 'canvas' || e.localName === 'svg' && !e.parentElement.closest('svg')
      || /url\\(/.test(getComputedStyle(e).backgroundImage) && !e.querySelector('input');
    if (!drawn) continue;
    const {left, top, width, height} = box(e);
    if (width < 16 || height < 16 || width > 470 || height > 190 || top >= limit) continue;
    if (left < 0 || top < 0 || left + width > innerWidth || top + height > innerHeight || !visible(e) || pressed(e)) continue;
    found.push({x: left, y: top, width, height});
  }
  const first = found.sort((a, b) => a.y - b.y || a.x - b.x)[0];
  if (!first) return null;
  // Deux images côte à côte : deux services reliés, ou des moyens de paiement. On ne sait pas qui parle.
  const gap = (one) => Math.max(one.x - first.x - first.width, first.x - one.x - one.width);
  const beside = found.some((one) => one.y < first.y + first.height && gap(one) >= 0 && gap(one) < 200);
  return beside ? null : first;
}"""


async def shown_logo(page: Any, timeout: float) -> Optional[str]:
    """Le nom de sa marque, ou `None`. Ne lève jamais : une page qui se fige n'y gagne que de ne pas être regardée."""
    async def look() -> Optional[str]:
        at = await page.evaluate(_FIRST_IMAGE_JS)
        if at is None:
            return None
        left, top = max(0, at["x"] - _MARGIN), max(0, at["y"] - _MARGIN)
        clip = {"x": left, "y": top, "width": at["x"] + at["width"] + _MARGIN - left, "height": at["y"] + at["height"] + _MARGIN - top}
        # Hors de la boucle : lire les points d'une image prend un dixième de seconde.
        return await asyncio.to_thread(recognise, await page.screenshot(clip=clip, timeout=1000 * timeout))

    with contextlib.suppress(Exception):
        return await asyncio.wait_for(look(), timeout)
    return None
