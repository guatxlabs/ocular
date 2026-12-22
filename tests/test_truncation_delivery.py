# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Le marqueur `OcularResult.truncation` doit ATTEINDRE quelqu'un.

`engine.result.Truncation` énonce l'angle mort qu'il ferme : « l'analyste
croirait voir tout le trafic d'une page qui en a émis cent fois plus ». Le champ
était bien écrit — mais personne ne le lisait :

  - `grep truncation web/` = 0 occurrence hors commentaires ; la vue détail ne
    l'affichait pas ;
  - le WARNING « résultat tronqué … » du runner part sur STDERR, que
    `broker/launcher.py` capture (`capture_output=True`) puis JETTE quand
    `returncode == 0` — stderr n'est lu qu'en cas d'échec.

Pour les deux profils batch, le seul canal restant était donc un champ JSON que
rien ne lisait : le champ est écrit, la garantie n'est pas livrée.

Deux canaux : le journal du broker, pour l'exploitant (`test_result_reader.py`), et un
helper de présentation consommé par l'UI, pour l'analyste, testé ici (le rendu est
verrouillé par tests/filter_test.mjs).
"""


def test_the_ui_has_a_consumer_for_the_marker():
    """Garde anti-régression du finding : le marqueur doit être LU côté UI, pas
    seulement écrit côté moteur. Le comportement du helper est verrouillé par
    tests/filter_test.mjs ; ce test-ci vérifie qu'il est bien câblé dans les deux
    surfaces qui affichent un résultat."""
    import pathlib
    filter_js = pathlib.Path("web/ui/filter.js").read_text()
    assert "export function truncationNotice" in filter_js

    for view in ("web/ui/views/detail.js", "web/ui/views/interactive.js"):
        text = pathlib.Path(view).read_text()
        assert "truncationNotice" in text, f"{view} n'affiche pas le marqueur de troncature"
