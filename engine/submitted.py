# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Du HTML soumis, ouvert comme un fichier du disque, ainsi que le ferait sa victime.

Écrit dans une page sans adresse (`about:blank`), il n'aurait droit ni aux cookies, ni à
`localStorage`, ni aux SharedWorkers : son script s'arrêterait à la première de ces lignes, et le
piège qu'il pose ensuite ne serait jamais vu.

Le navigateur ne laisse pas un fichier en lire un autre : le conteneur reste hors de sa portée."""
from __future__ import annotations

import codecs
from pathlib import Path


def as_file(html: str, folder: str) -> str:
    """L'écrit dans `folder`, et rend son adresse."""
    file = Path(folder, "document.html")
    # La marque d'ordre l'emporte sur l'encodage que la page déclare : c'est du texte qu'on a reçu.
    file.write_bytes(codecs.BOM_UTF8 + html.encode("utf-8", "replace").removeprefix(codecs.BOM_UTF8))
    return file.as_uri()
