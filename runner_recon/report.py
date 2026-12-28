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
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import Any, Optional, Union
from urllib.parse import urljoin

from engine import imposture, page_content
from engine.brands import is_shared
from engine.result import DomInfo, InlineScript, LinkInfo, StaticFinding, Truncation, Verdict
from engine.same_site import base_of, Base, leaves_site
from engine.static import EXTERNAL_FORM, HtmlScan, document_bases, extract_forms, extract_mailtos, scan_html
from engine.verdict import _URGENCY, HTTP_ERROR, SHADOW_SOURCE, compute_capture_verdict
from engine.wrapper import NetworkCapture
from engine.yara_scan import YaraScan
from runner_recon.observe import SOURCE_CHARS, Observed, same_origin
from runner_recon.passing_forms import FormWatch, PassingForm, PassingText
from runner_recon.tried_forms import Tried, as_web

# Messages de `page.goto` qui ne sont PAS un échec de connexion : l'URL a livré un
# fichier, ou la page est partie ailleurs avant d'avoir fini de charger. Rejouer
# en http redemanderait le fichier, ou ramènerait au point de départ une page qui
# vient justement de rediriger.
GOTO_LEFT_THE_PAGE = ("ownload is starting", "interrupted by another navigation", "NS_BINDING_ABORTED",
                      "net::ERR_ABORTED")

NOTHING_OBSERVED = Observed(downloads=[], scripts=[], popups=[], documents=[], dropped=0)


def _scan(dom_html: bytes, address: str = "", bases: Collection[Base] = ()) -> HtmlScan:
    """Factorisé entre le chemin 3a (`build_result`) et le chemin scripté 3c
    (`capture_scripted`) — même calcul de findings statiques à partir du DOM
    capturé, une seule implémentation.

    Rend l'`HtmlScan` COMPLET (détections + part du document non balayée) et non
    la seule liste : c'est ce qui garantit que le marqueur de troncature suit les
    détections jusqu'au résultat, sans avoir à le rebrancher tier par tier."""
    return scan_html(dom_html.decode("utf-8", "replace"), address, bases) if dom_html else HtmlScan([], 0)


PageDocument = tuple[bytes, str, str]      # DOM, titre, adresse


@dataclass
class Opening:
    """Une lecture d'avant la dernière, remplie au fil de l'eau : une page qui se fige ensuite
    n'efface pas ce qu'on en a lu. DOM vide : pas lue."""
    document: PageDocument
    id: Optional[str] = None
    # Lue en plein chargement : jugée seule. Une page y porte des textes et du code qu'elle
    # retire aussitôt (traductions, amorçage), et qui n'accusent pas ce qu'elle devient.
    passing: bool = False


def with_missing(observed: Observed, count: int = 1) -> Observed:
    """Un document que la page a montré et qu'on n'a pas lu : elle ne peut plus être « benign »."""
    if not count:
        return observed
    yara = observed.yara.fork() if observed.yara else YaraScan()
    yara.skip()
    return observed._replace(yara=yara, dropped=observed.dropped + count)


def with_departures(observed: Observed, capture: NetworkCapture) -> Observed:
    """Où la page est partie seule. Perdue de vue, elle ne peut plus être « benign »."""
    return with_missing(observed, int(capture.lost_track))._replace(left=capture.departures())


def with_tried(observed: Observed, tried: Tried) -> Observed:
    return with_missing(observed, tried.unread)._replace(sent=tuple(tuple(sent) for sent in tried.sent))


def with_earlier(observed: Observed, openings: Sequence[Opening], last: PageDocument,
                 last_id: Optional[str] = None) -> Observed:
    """Garde ce qui a été lu à l'ouverture (et après un challenge) et n'est plus là à la fin :
    effacer un faux formulaire, ou partir ailleurs, ne fait pas qu'il n'a pas été montré.
    Pas lu, il manque : une page qui se fige à l'ouverture n'est pas innocentée.

    L'identité du document (cf. `observe.document_id`) dit s'il a changé, jamais son adresse,
    que la page choisit. Inconnue, c'est la même page, dont tous les indices se corroborent."""
    earlier: list[tuple[Optional[str], str, str]] = []
    for opening in openings:
        dom, _, address = opening.document
        if dom == last[0] and same_origin(address, last[2]):
            continue            # la même page servie par deux sites se juge sur chacun
        if not dom:
            observed = with_missing(observed)
            continue
        moved = opening.passing or (None not in (opening.id, last_id) and opening.id != last_id)
        entry = (address[:SOURCE_CHARS] if moved else None, dom.decode("utf-8", "replace"), address)
        if entry not in earlier:
            earlier.append(entry)
    return observed._replace(earlier=tuple(earlier)) if earlier else observed


def with_passing(observed: Observed, watch: FormWatch, last: PageDocument,
                 last_id: Optional[str] = None, closed_roots: bool = False) -> Observed:
    """Garde les formulaires et les textes montrés un moment, dans la page ou ce qu'elle embarque, et
    qui n'y sont plus. Ceux d'une page quittée sont jugés à part, sous l'adresse de celle-ci."""
    def place(told: Union[PassingForm, PassingText]) -> tuple[Optional[str], bool]:
        moved = None not in (told.document, last_id) and told.document != last_id
        return (told.address[:SOURCE_CHARS] if moved and told.source in (None, SHADOW_SOURCE) else told.source), moved

    observed = with_missing(observed, watch.unseen(closed_roots))
    final = {None: [last[0].decode("utf-8", "replace")]}
    for source, html in observed.documents:
        final.setdefault(source, []).append(html)
    earlier = list(observed.earlier)
    read_at = {None: last[2], SHADOW_SOURCE: observed.shadow_address}
    for form in watch.shown:
        source, moved = place(form)
        moved = moved or (source in read_at and not same_origin(form.address, read_at[source]))
        still_there = not moved and any(form.html in html for html in final.get(source, ()))
        entry = (source, form.html, form.address)
        if not still_there and entry not in earlier:
            earlier.append(entry)
    texts: dict[Optional[str], list[str]] = {}
    said_at: dict[Optional[str], str] = {}
    for told in watch.texts:
        source = place(told)[0]
        texts.setdefault(source, []).append(told.text)
        # Le document principal a pu changer de site sans qu'on le sache : l'adresse du texte est la sienne.
        at = _address(source, told.address)
        said_at[source] = at if same_origin(said_at.setdefault(source, at), at) else ""
    return observed._replace(earlier=tuple(earlier),
                             texts=tuple((source, "\n".join(shown), said_at[source]) for source, shown in texts.items()))


def _sign(finding: StaticFinding) -> tuple[str, str, bool, bool]:
    """Ce qui en fait le même constat dans deux états d'un document. Innocenté dans l'un, il peut accuser dans l'autre."""
    return finding.rule, finding.match, finding.deep, finding.cleared is None


def same_page(earlier: HtmlScan, later: HtmlScan) -> HtmlScan:
    """Deux états d'UNE page : leurs indices se corroborent. Ce qui figure dans les deux
    n'est compté qu'une fois."""
    known = {_sign(f) for f in earlier.findings if not f.source}
    added = [f for f in later.findings if f.source or _sign(f) not in known]
    return later._replace(
        findings=[*earlier.findings, *added],
        chars_dropped=max(earlier.chars_dropped, later.chars_dropped),
        findings_dropped=max(earlier.findings_dropped, later.findings_dropped))


def dom_info(
    dom_html: bytes, title: str, final_url: str, redirect_chain: Optional[list[str]] = None,
    observed: Observed = NOTHING_OBSERVED, submitted: str = "",
) -> DomInfo:
    """DomInfo enrichi des formulaires (action+méthode) et cibles mailto extraits
    du DOM (indicateurs d'exfiltration ; cf. static.extract_forms/extract_mailtos).
    Factorisé entre les deux chemins de capture (3a et scripté).

    Un formulaire trouvé dans une iframe, une popup ou un shadow DOM porte
    `source` ; il n'est pas répété s'il figure déjà dans le document principal
    (dont les scripts contiennent souvent le HTML qu'ils injectent). `initial` : la page
    l'a montré, puis retiré. `submitted` : là où il est vraiment parti, une fois essayé.

    `submitted` (paramètre) : le HTML soumis, dont les liens restent listés quoi que la page en fasse."""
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
    earlier = [(source or "initial", html) for source, html, _ in observed.earlier]
    for source, html in [*observed.documents, *earlier]:
        base = source if source.startswith(("http://", "https://")) else final_url
        for form in extract_forms(html):
            key = key_of(form, base)
            if key not in seen:
                seen.add(key)
                forms.append({**form, "source": source})
        mailtos += [m for m in extract_mailtos(html) if m not in mailtos]
    for _, _, action, method in observed.sent:
        if (action, method) not in seen:
            seen.add((action, method))
            forms.append({"action": action, "method": method, "source": "submitted"})
    links, scripts, cut = _contents([
        (None, dom_str, final_url),
        *((source, html, _address(source, observed.shadow_address or final_url)) for source, html in observed.documents),
        *((source or "initial", html, _address(source, place)) for source, html, place in observed.earlier),
        *([("initial", submitted, "")] if submitted else [])])
    return DomInfo(
        title=title, final_url=final_url, redirect_chain=redirect_chain or [],
        forms=forms, mailtos=mailtos, popups=observed.popups, links=links, inline_scripts=scripts, truncated_fields=cut,
    )


def _contents(documents: list[tuple[Optional[str], str, str]]) -> tuple[list[LinkInfo], list[InlineScript], list[str]]:
    """Liens et scripts de tous les documents, chacun une fois, et les noms des listes écourtées."""
    links: dict[tuple[str, str], LinkInfo] = {}
    scripts: dict[str, InlineScript] = {}
    dropped = 0
    for source, html, place in documents:
        content = page_content.read(html, place)
        dropped += content.scripts_dropped
        for link in content.links:
            links.setdefault((link.url, link.text), link.model_copy(update={"source": source}))
        for script in content.scripts:
            scripts.setdefault(script.sha256, script.model_copy(update={"source": source}))
    kept, unlisted = page_content.keep_links(list(links.values()))
    shown = list(scripts.values())[:page_content.MAX_SCRIPTS]
    return kept, shown, [name for name, short in (("links", unlisted), ("inline_scripts", dropped or len(shown) < len(scripts))) if short]


def _address(source: Optional[str], page: str) -> str:
    """Adresse d'un document, d'après l'étiquette qu'il porte. Seul le shadow DOM a celle de la page
    (`page`, au moment où il a été lu) : une iframe ou une popup sans adresse ne l'emprunte pas."""
    return page if source in (None, SHADOW_SOURCE) else source


def _bases_by_document(page: str, others: list[tuple[str, str, str]], observed: Observed,
                       address: str) -> dict[str, set[Base]]:
    """Les `<base>` de chaque document, y compris ceux qu'il n'a plus. Le shadow DOM a ceux de la page.
    Une iframe ou une popup sans adresse (`srcdoc`, `about:blank`) hérite de son parent : on ne sait
    pas lequel, donc de tous. Une autre peut changer d'adresse sans quitter son site : elle a ceux de
    tout ce qu'on a lu de ce site."""
    bases = {SHADOW_SOURCE: document_bases(page, address)}
    for source, html, place in others:
        bases.setdefault(source, set()).update(document_bases(html, place))
    for source, html, place in observed.earlier:
        bases.setdefault(source or SHADOW_SOURCE, set()).update(document_bases(html, _address(source, place)))
    everyone = set().union(*bases.values())
    placed = {source: found for source, found in bases.items() if source.startswith(("http://", "https://"))}
    return {source: set().union(*(found for other, found in placed.items() if same_origin(source, other)))
            if source in placed else everyone for source in bases} | {SHADOW_SOURCE: bases[SHADOW_SOURCE]}


def _same_site(one: str, other: str) -> bool:
    """Deux adresses d'un même site, ou deux absences d'adresse. La page qu'un client tient chez une marque
    n'est pas du site de la marque."""
    if page_content.same_owner(one, other):
        return is_shared(one) == is_shared(other)
    return not (page_content.is_web(one) or page_content.is_web(other))


def _imposture(page: str, others: list[tuple[str, str, str]], observed: Observed, address: str,
               submitted: str) -> tuple[list[StaticFinding], bool]:
    """Chaque document est jugé sur ce qu'il affiche et sur ce qu'il a fait (cf. `engine.imposture`). Et
    vrai si l'un d'eux porte trop de liens pour les lire tous."""
    # Tous les états d'une page, les suivantes du même site, son shadow DOM et ses cadres du même site ou
    # sans adresse sont la même page : un titre dans l'un, un mot de passe dans l'autre s'y réunissent. Un
    # cadre d'un autre site est jugé à part, comme une page qu'elle a quittée pour un autre site.
    states: list[tuple[Optional[str], str, bool, list[str]]] = [(None, address, False, [page])]
    embedded = len(observed.documents)
    for i, (source, html, place) in enumerate([
            *others, *((None, html, place) for source, html, place in observed.earlier if source is None),
            *([(None, submitted, "")] if submitted else [])]):
        framed = False
        if source is not None:
            if page_content.is_web(source) and _same_site(source, address):
                source, place = None, address
            elif not page_content.is_web(source):
                source, place = None, place if page_content.is_web(place) else address
            else:
                framed = i < embedded or not any(_same_site(start, source) for start, _ in observed.left)
        known = next((shown for of, at, inside, shown in states
                      if (of, inside) == (source, framed) and _same_site(at, place)), None)
        if known is None:
            states.append((source, place, framed, [html]))
        else:
            known.append(html)
    asked_in = [place for _, place, framed, shown in states
                if framed and any(page_content.read(html, place).asks_password for html in shown)]
    found = imposture.departures(observed.left, address)
    for source, place, framed, shown in states:
        gone = [] if framed else [to for start, to in observed.left if _same_site(start, place)]
        gone += observed.popups if source is None else []
        logo = observed.logo if source is None and not framed and _same_site(place, address) else None
        found += imposture.judge(shown, place, gone, source, () if framed else asked_in, logo)
    unread = any(page_content.read(html, place).links_unread for _, place, _, shown in states for html in shown)
    return list({(f.rule, f.match, f.source): f for f in reversed(found)}.values())[::-1], unread


def scan_page(dom_html: bytes, observed: Observed, address: str = "", submitted: str = "") -> HtmlScan:
    """Balayage du document principal ET de ceux qu'il embarque ou ouvre. Chaque
    détection secondaire NOMME son document : le verdict ne corrobore qu'à
    l'intérieur d'un même document (cf. `engine.verdict.compute_capture_verdict`).

    `address` : celle de la page au moment où `dom_html` a été lu. `submitted` : le HTML soumis."""
    yara = observed.yara.fork() if observed.yara else YaraScan()
    yara.read(dom_html, content="document", source="")
    # Les autres ne sont souvent que des morceaux : un shadow DOM, un formulaire de passage. Le bouton
    # qui les envoie ailleurs peut être dans le reste de la page, comme le `<base>` d'où ils partent.
    pieces = [html for _, html in observed.documents] + [html for _, html, _ in observed.earlier]
    whole = not (b"formaction" in dom_html.lower() or any("formaction" in html.lower() for html in pieces))
    others = [(source, html, _address(source, observed.shadow_address)) for source, html in observed.documents]
    bases = _bases_by_document(dom_html.decode("utf-8", "replace"), others, observed, address)
    page = bases[SHADOW_SOURCE]
    homes = imposture.at_home([(address, dom_html.decode("utf-8", "replace")), *((place, html) for _, html, place in others),
                               *((place, html) for _, html, place in observed.earlier)])

    def at_home(scan: HtmlScan, place: str) -> HtmlScan:
        reason = imposture.host_speaks(homes, place)
        return scan if reason is None else scan._replace(findings=[
            f.model_copy(update={"cleared": reason}) if f.rule in _URGENCY else f for f in scan.findings])

    main = at_home(_scan(dom_html, address, page), address)
    for moved_from, shown, shown_at in observed.earlier:
        if moved_from is None:
            yara.read(shown.encode("utf-8", "replace"), content="document", source="")
            main = same_page(at_home(scan_html(shown, shown_at, page, whole), shown_at), main)
        else:
            others.append((moved_from, shown, _address(moved_from, shown_at)))
    findings, dropped, unkept = list(main.findings), main.chars_dropped, main.findings_dropped
    known: set[tuple] = set()
    for i, (source, html, place) in enumerate(others):
        yara.read(html.encode("utf-8", "replace"), content="document", source=source)
        scan = at_home(scan_html(html, place, bases[source], whole), place)
        # Un état antérieur du même document ne répète pas ce qu'on y a déjà trouvé.
        findings += [f.model_copy(update={"source": source}) for f in scan.findings
                     if i < len(observed.documents) or (source, *_sign(f)) not in known]
        known |= {(source, *_sign(f)) for f in scan.findings}
        dropped += scan.chars_dropped
        unkept += scan.findings_dropped
    for source, shown, said_at in observed.texts:
        # Du texte n'est pas du code : seul ce qui presse le lecteur y accuse. Une règle YARA, elle,
        # peut réunir ce texte et le script de la page.
        within = dom_html if source in (None, SHADOW_SOURCE) else "\n".join(
            html for place, html in observed.documents if place == source).encode("utf-8", "replace")
        yara.read(within + b"\n" + shown.encode("utf-8", "replace"), content="document", source=source or "")
        already = {f.rule for f in findings if (f.source or None) == source and f.cleared is None}
        findings += [f.model_copy(update={"source": source}) for f in at_home(scan_html(shown), said_at).findings
                     if f.rule in _URGENCY - already]
    for source, place, sent_to, _ in observed.sent:
        accused = any(f.rule == EXTERNAL_FORM and f.cleared is None and (f.source or None) == source for f in findings)
        if not accused and leaves_site(as_web(sent_to), place, (base_of(place),)):
            findings.append(StaticFinding(rule=EXTERNAL_FORM, severity="medium", match=sent_to[:200], line=0,
                                          context="mot de passe envoyé à l'essai", source=source))
    posing, unread = _imposture(dom_html.decode("utf-8", "replace"), others, observed, address, submitted)
    findings += [*posing, *observed.refused]
    if unread:
        yara.skip()             # une part de la page n'a pas été lue : jamais « benign »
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


# Celles que Firefox affiche quand le site a répondu par une erreur sans rien à montrer.
_EMPTY_ERROR_RE = re.compile(r"about:neterror\?e=(httpErrorPage|serverError)(&|$)")
_ANSWERED_JS = """() => {
  const [opened] = performance.getEntriesByType("navigation");
  return [document.documentURI, opened ? opened.responseStatus : 0];
}"""


async def error_page(page: Any, timeout: float) -> tuple[StaticFinding, ...]:
    """Le document affiché est-il une page d'erreur du site (403, 404, 500) ? Le code est demandé au
    navigateur : l'adresse ne suffit pas à retrouver la réponse, la page peut en changer sans rien
    recharger. Une page qui mentirait ici aurait plus simple : répondre 200."""
    said = None
    with contextlib.suppress(Exception):
        said = await asyncio.wait_for(page.evaluate(_ANSWERED_JS), timeout)
    if not isinstance(said, list) or len(said) != 2:
        return ()
    uri, status = said
    if type(status) is int and 400 <= status <= 599:
        why = f"le site a répondu {status} : la page lue est une page d'erreur"
    elif _EMPTY_ERROR_RE.match(str(uri)):
        why = "le site a répondu par une erreur, sans page"
    else:
        return ()
    return (StaticFinding(rule=HTTP_ERROR, severity="low", match=str(page.url)[:200], line=0,
                          context=f"{why} ; un site répond aussi cela à un visiteur qu'il écarte"),)


def with_dropped(truncation: Optional[Truncation], dropped: int) -> Truncation:
    base = truncation or Truncation()
    return base.model_copy(update={"other_dropped": base.other_dropped + dropped})
