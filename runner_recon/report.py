# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Du relevé d'une page OUVERTE à ses conclusions : documents balayés, formulaires,
verdict. Commun à la capture automatique (`runner_recon.capture`) et à la session
interactive (`runner_recon_vnc.session_server`) : un même relevé donne le même verdict.
Aucun navigateur n'est lancé ici."""
from __future__ import annotations

import asyncio
import contextlib
import re
from typing import Any, Optional
from urllib.parse import urldefrag, urljoin

from engine.result import DomInfo, Truncation, Verdict
from engine.static import HtmlScan, extract_forms, extract_mailtos, scan_html
from engine.verdict import compute_capture_verdict
from engine.yara_scan import YaraScan
from runner_recon.observe import SOURCE_CHARS, Observed

# Messages de `page.goto` qui ne sont PAS un échec de connexion : l'URL a livré un
# fichier, ou la page est partie ailleurs avant d'avoir fini de charger. Rejouer
# en http redemanderait le fichier, ou ramènerait au point de départ une page qui
# vient justement de rediriger.
GOTO_LEFT_THE_PAGE = ("ownload is starting", "interrupted by another navigation", "NS_BINDING_ABORTED",
                      "net::ERR_ABORTED")

NOTHING_OBSERVED = Observed(downloads=[], scripts=[], popups=[], documents=[], dropped=0)


def _scan(dom_html: bytes) -> HtmlScan:
    """Factorisé entre le chemin 3a (`build_result`) et le chemin scripté 3c
    (`capture_scripted`) — même calcul de findings statiques à partir du DOM
    capturé, une seule implémentation.

    Rend l'`HtmlScan` COMPLET (détections + part du document non balayée) et non
    la seule liste : c'est ce qui garantit que le marqueur de troncature suit les
    détections jusqu'au résultat, sans avoir à le rebrancher tier par tier."""
    return scan_html(dom_html.decode("utf-8", "replace")) if dom_html else HtmlScan([], 0)


def with_missing(observed: Observed) -> Observed:
    """Un document que la page a montré et qu'on n'a pas lu : elle ne peut plus être « benign »."""
    yara = observed.yara.fork() if observed.yara else YaraScan()
    yara.skip()
    return observed._replace(yara=yara, dropped=observed.dropped + 1)


def with_earlier(observed: Observed, first: tuple[bytes, str, str], last: tuple[bytes, str, str],
                 other_document: bool = False) -> Observed:
    """Garde le document lu à l'ouverture (`DOM, titre, adresse`) s'il n'est plus celui de la
    fin : effacer un faux formulaire, ou partir ailleurs, ne fait pas qu'il n'a pas été montré.
    Pas lu, il manque : une page qui se fige à l'ouverture n'est pas innocentée.

    `other_document` : le navigateur en a chargé un autre entre les deux. Dans le doute,
    c'est la même page, dont tous les indices se corroborent."""
    if first[0] == last[0]:
        return observed
    if not first[0]:
        return with_missing(observed)
    moved = other_document and urldefrag(first[2])[0] != urldefrag(last[2])[0]
    return observed._replace(earlier=(first[2][:SOURCE_CHARS] if moved else None, first[0].decode("utf-8", "replace")))


def same_page(earlier: HtmlScan, later: HtmlScan) -> HtmlScan:
    """Deux états d'UNE page : leurs indices se corroborent. Ce qui figure dans les deux
    n'est compté qu'une fois."""
    known = {(f.rule, f.match, f.deep) for f in earlier.findings if not f.source}
    added = [f for f in later.findings if f.source or (f.rule, f.match, f.deep) not in known]
    return later._replace(
        findings=[*earlier.findings, *added],
        chars_dropped=max(earlier.chars_dropped, later.chars_dropped),
        findings_dropped=max(earlier.findings_dropped, later.findings_dropped))


def dom_info(
    dom_html: bytes, title: str, final_url: str, redirect_chain: Optional[list[str]] = None,
    observed: Observed = NOTHING_OBSERVED,
) -> DomInfo:
    """DomInfo enrichi des formulaires (action+méthode) et cibles mailto extraits
    du DOM (indicateurs d'exfiltration ; cf. static.extract_forms/extract_mailtos).
    Factorisé entre les deux chemins de capture (3a et scripté).

    Un formulaire trouvé dans une iframe, une popup ou un shadow DOM porte
    `source` ; il n'est pas répété s'il figure déjà dans le document principal
    (dont les scripts contiennent souvent le HTML qu'ils injectent). `initial` : la page
    l'a montré, puis retiré."""
    dom_str = dom_html.decode("utf-8", "replace") if dom_html else ""
    forms, mailtos = extract_forms(dom_str), extract_mailtos(dom_str)

    # Comparés par DESTINATION : `/p` dans la page et `/p` dans une iframe d'un
    # autre site ne partent pas au même endroit.
    def key_of(form: dict, base: str) -> tuple[str, str]:
        try:
            return urljoin(base, form["action"]), form["method"]
        except ValueError:
            return form["action"], form["method"]
    seen = {key_of(f, final_url) for f in forms}
    earlier = [(observed.earlier[0] or "initial", observed.earlier[1])] if observed.earlier else []
    for source, html in [*observed.documents, *earlier]:
        base = source if source.startswith(("http://", "https://")) else final_url
        for form in extract_forms(html):
            key = key_of(form, base)
            if key not in seen:
                seen.add(key)
                forms.append({**form, "source": source})
        mailtos += [m for m in extract_mailtos(html) if m not in mailtos]
    return DomInfo(
        title=title, final_url=final_url, redirect_chain=redirect_chain or [],
        forms=forms, mailtos=mailtos, popups=observed.popups,
    )


def scan_page(dom_html: bytes, observed: Observed) -> HtmlScan:
    """Balayage du document principal ET de ceux qu'il embarque ou ouvre. Chaque
    détection secondaire NOMME son document : le verdict ne corrobore qu'à
    l'intérieur d'un même document (cf. `engine.verdict.compute_capture_verdict`)."""
    main = _scan(dom_html)
    yara = observed.yara.fork() if observed.yara else YaraScan()
    yara.read(dom_html, content="document", source="")
    others = list(observed.documents)
    if observed.earlier:
        moved_from, shown = observed.earlier
        if moved_from is None:
            yara.read(shown.encode("utf-8", "replace"), content="document", source="")
            main = same_page(scan_html(shown), main)
        else:
            others.append((moved_from, shown))
    findings, dropped, unkept = list(main.findings), main.chars_dropped, main.findings_dropped
    for source, html in others:
        yara.read(html.encode("utf-8", "replace"), content="document", source=source)
        scan = scan_html(html)
        findings += [f.model_copy(update={"source": source}) for f in scan.findings]
        dropped += scan.chars_dropped
        unkept += scan.findings_dropped
    return HtmlScan(findings, dropped, yara.report(), unkept)


def page_verdict(dom_html: bytes, scan: HtmlScan, observed: Observed, browser_error: bool = False) -> Verdict:
    """Jamais `benign` si le document PRINCIPAL n'a pas été lu en entier : navigateur mort,
    connexion refusée, page qui retient sa propre lecture, URL qui livre un
    fichier. Sans cela, faire ÉCHOUER la capture suffisait à passer — ou ouvrir
    une popup anodine à côté. Ce qui a été vu ailleurs garde son poids."""
    unread = browser_error or scan.chars_dropped > 0 or is_empty_document(dom_html.decode("utf-8", "replace"))
    return compute_capture_verdict(scan.findings, observed.downloads, scan.yara, unread)


# Ce que `content()` rend d'un `about:blank`.
_EMPTY_DOCUMENT_RE = re.compile(r"</?(?:html|head|body)>|<!doctype html>", re.IGNORECASE)


def is_empty_document(dom: str) -> bool:
    return not _EMPTY_DOCUMENT_RE.sub("", dom).strip()


async def is_browser_error_page(page: Any, timeout: float) -> bool:
    """Le document affiché vient-il du navigateur, et non du site ? Connexion refusée
    ou coupée, nom introuvable, certificat rejeté : sans cela, un site qui n'a
    jamais répondu était jugé « benign ». Ne sert qu'à retirer un « benign » : un
    site qui imiterait cet état n'efface aucun indice."""
    with contextlib.suppress(Exception):
        uri = await asyncio.wait_for(page.evaluate("document.documentURI"), timeout)
        return str(uri).startswith(("about:neterror", "about:certerror", "chrome-error:"))
    return False


def with_dropped(truncation: Optional[Truncation], dropped: int) -> Truncation:
    base = truncation or Truncation()
    return base.model_copy(update={"other_dropped": base.other_dropped + dropped})
