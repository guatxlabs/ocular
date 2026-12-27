# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import os
import re
from collections.abc import Collection, Iterator
from functools import cached_property
from typing import Any, NamedTuple, Optional

from engine.cleared import Clearing
from engine.limits import max_findings
from engine.result import Severity, StaticFinding, YaraReport
from engine.same_site import Base, base_of, leaves_site

# --- Budgets de balayage -------------------------------------------------------
# Le document balayé est HOSTILE par définition : sa TAILLE, sa FORME et la
# DENSITÉ de chaque amorce sont choisies par l'attaquant. Un moteur à
# rétro-action (le `re` de CPython) coûte, pour un motif donné :
#
#     (nombre de positions de départ) × (travail par position de départ)
#
# Un quantificateur NON BORNÉ (`*`, `+`, `{n,}`) rend le second facteur
# proportionnel à la taille du document : le moteur consomme jusqu'à la fin puis
# rétrograde depuis CHAQUE position de départ -> coût QUADRATIQUE. C'est ce qui
# était mesuré ici, forme `eval(` répétée, chemin complet (analyze_html +
# extract_forms + extract_mailtos), avant ce correctif :
#
#     16 Kio 332 ms · 32 Kio 1 392 ms · 64 Kio 5 648 ms · 128 Kio 27 295 ms
#
# soit ×4 par DOUBLEMENT de taille — et ZÉRO détection produite, donc rien à
# voir avec le nombre de matches. Forme `<input` répétée : 128 Kio = 52 608 ms.
#
# Les constantes ci-dessous bornent le travail par position de départ. Elles ne
# sont pas des « cas couverts » : `_compile_bounded` REFUSE À L'IMPORT tout motif
# de ce module qui contiendrait encore un quantificateur non borné (cf. plus
# bas), donc la propriété vaut pour les motifs présents ET futurs.
#
# Deux familles, et la différence est ce qui fixe le coût :
#
#   - Classe qui EXCLUT les caractères de sa propre amorce (`[^<>]` après
#     `<form`, `[^"']` après une quote ouvrante) : le balayage d'une position
#     s'arrête au caractère suivant qui pourrait ouvrir la position SUIVANTE.
#     Les intervalles balayés sont donc DISJOINTS, leur somme vaut le document
#     une fois, et le coût est linéaire QUELLE QUE SOIT la borne. C'est aussi la
#     classe CORRECTE : une zone d'attributs ne contient ni `<` ni `>`, une
#     valeur entre quotes ne contient pas sa quote. D'où des bornes larges.
#
#   - Classe qui n'exclut PAS son amorce (`[^)]` après `eval(`, `[^;]` après
#     `innerHTML=`) : les intervalles se recouvrent, le coût est
#     `borne / longueur_d_amorce` par caractère de document. Ces bornes-là sont
#     serrées et CALIBRÉES SUR UNE MESURE de contenu réel (1 437 fichiers
#     HTML/JS de cette machine dont 10 échantillons malveillants réels) :
#         `[^)]` : 111 occurrences, p50=5, p99=52, max=166   -> borne 200
#         `[^;]` : 321 occurrences, p50=31, p99=1006, max=1217 -> borne 4096
#     Aucune occurrence réelle mesurée n'est perdue à ces bornes (0/111, 0/321).
#     La borne 200 de `[^)]` a une seconde justification, structurelle :
#     `StaticFinding.match` vaut `m.group(0)[:200]`, donc un argument plus long
#     n'apparaissait DÉJÀ pas dans la sortie. Elle porte le motif le plus cher du
#     lot — mesuré à 67 % du coût total sur la forme `eval(` répétée.
#     `[^;]` n'a pas de caractère de fermeture à trouver, donc il apparie sans
#     rétrograder : sa borne est large sans coûter.
_WS = r"\s{0,32}"        # séparateur entre lexèmes (mesuré sur le corpus : run max = 1)
_WS1 = r"\s{1,32}"
_ATTR = r"[^<>]{0,262144}"        # zone d'attributs À L'INTÉRIEUR d'une balise
_AVAL = r"[^\"'<>]{1,262144}"     # valeur d'attribut À L'INTÉRIEUR d'une balise
_SVAL = r"[^\"']{1,262144}"       # littéral de chaîne JS (peut contenir `<`)
_SVAL0 = r"[^\"']{0,262144}"
_ARG = r"[^)]{1,200}"             # argument d'un appel JS   — calibré, cf. ci-dessus
_STMT = r"[^;]{1,4096}"           # membre droit d'affectation JS — idem

EXTERNAL_FORM = "External form action"
_URL_DECODE = "URL decode"
_NEW_FUNCTION = "Dynamic function creation"
_URGENT = frozenset({"Account verification text", "Identity confirmation text", "Payment update text", "Account suspended text"})

# (pattern, description, severity) — porté d'un détecteur interne antérieur.
PATTERNS: list[tuple[str, str, Severity]] = [
    # Malicious redirection: not explicitly listed in the Phase 3d-2j re-tier
    # table, but structurally identical to its siblings "Forced URL change" /
    # "Forced navigation" (also plain navigation signals) -> tiered "low" too.
    (rf"window\.location{_WS}[=.].{{0,80}}?[\"']({_SVAL})[\"']", "Malicious redirection", "low"),
    (rf"location\.href{_WS}={_WS}[\"']({_SVAL})[\"']", "Forced URL change", "low"),
    (rf"document\.location{_WS}={_WS}[\"']({_SVAL})[\"']", "Forced navigation", "low"),
    (rf"eval{_WS}\({_WS}({_ARG})\)", "Dynamic code evaluation", "high"),
    (rf"Function{_WS}\({_WS}[\"']({_SVAL0})[\"']", _NEW_FUNCTION, "high"),
    # setTimeout/setInterval avec une chaîne = exécution de code par chaîne
    # (équivalent d'un eval différé) -> signal fort "high", et membres de _OBF
    # côté verdict (cf. engine/verdict.py).
    (rf"setTimeout{_WS}\({_WS}[\"']({_SVAL})[\"']", "Delayed code execution", "high"),
    (rf"setInterval{_WS}\({_WS}[\"']({_SVAL})[\"']", "Repeated code execution", "high"),
    (rf"document\.write{_WS}\({_WS}({_ARG})\)", "Direct DOM write", "medium"),
    (rf"innerHTML{_WS}={_WS}({_STMT})", "HTML injection", "low"),
    (rf"outerHTML{_WS}={_WS}({_STMT})", "Complete HTML replacement", "low"),
    (rf"fetch{_WS}\({_WS}[\"']({_SVAL})[\"']", "Fetch request", "low"),
    (rf"XMLHttpRequest{_WS}\({_WS}\)", "AJAX request", "low"),
    (rf"\.submit{_WS}\({_WS}\)", "Form submission", "low"),
    (rf"<form{_ATTR}action{_WS}={_WS}[\"']({_AVAL})[\"']", "Form action URL", "low"),
    # Ces deux-là ne trouvent que la balise : `_Forms` dit où elle envoie. Le bouton l'emporte sur
    # l'adresse du formulaire.
    (r"<form[ \t\n\f\r/][^<>]{0,262144}", EXTERNAL_FORM, "medium"),
    (r"<(?:button|input)[ \t\n\f\r/][^<>]{0,262144}", EXTERNAL_FORM, "medium"),
    (rf"<form{_ATTR}method{_WS}={_WS}[\"']post[\"']", "POST form detected", "low"),
    (rf"<img{_ATTR}src{_WS}={_WS}[\"']https?://({_AVAL})[\"']", "External image", "medium"),
    (rf"<script{_ATTR}src{_WS}={_WS}[\"']https?://({_AVAL})[\"']", "External script", "medium"),
    (r"document\.cookie", "Cookie access", "low"),
    (rf"localStorage\.getItem{_WS}\({_WS}[\"']({_SVAL})[\"']", "Local storage read", "low"),
    (rf"sessionStorage\.getItem{_WS}\({_WS}[\"']({_SVAL})[\"']", "Session storage read", "low"),
    (rf"localStorage\.setItem{_WS}\({_WS}[\"']({_SVAL})[\"']", "Local storage write", "low"),
    (r"navigator\.userAgent", "Browser detection", "low"),
    (r"navigator\.platform", "OS detection", "low"),
    (r"screen\.width|screen\.height", "Resolution detection", "low"),
    (r"navigator\.language", "Language detection", "low"),
    (rf"on(?:click|load|error|focus|blur|submit){_WS}={_WS}[\"']({_SVAL})[\"']", "Event handler", "low"),
    (rf"addEventListener{_WS}\({_WS}[\"']({_SVAL})[\"']", "Event listener", "low"),
    (rf"onsubmit{_WS}=", "Form submit handler", "low"),
    (rf"oncopy{_WS}={_WS}[\"']return{_WS1}false[\"']", "Copy disabled", "low"),
    (rf"onpaste{_WS}=", "Paste handler", "low"),
    # Iframe/object/embed restent "medium" (pas "high") : les embeds tiers
    # (YouTube, maps, widgets, pubs) sont extrêmement courants sur des pages
    # légitimes -> choix anti-faux-positif assumé.
    (rf"<iframe{_ATTR}src{_WS}={_WS}[\"']({_AVAL})[\"']", "Embedded iframe", "medium"),
    (rf"<object{_ATTR}data{_WS}={_WS}[\"']({_AVAL})[\"']", "Embedded object", "medium"),
    (rf"<embed{_ATTR}src{_WS}={_WS}[\"']({_AVAL})[\"']", "Embedded content", "medium"),
    (rf"atob{_WS}\({_WS}[\"']({_SVAL})[\"']", "Base64 decode", "medium"),
    (rf"atob{_WS}\(", "Base64 decoding function", "low"),
    (rf"btoa{_WS}\({_WS}({_ARG})\)", "Base64 encode", "low"),
    (rf"unescape{_WS}\({_WS}[\"']({_SVAL})[\"']", _URL_DECODE, "medium"),
    (rf"String\.fromCharCode{_WS}\(({_ARG})\)", "String construction", "medium"),
    (rf"charCodeAt{_WS}\(", "Character code access", "low"),
    (rf"<input{_ATTR}type{_WS}={_WS}[\"']password[\"']", "Password input field", "low"),
    (rf"<input{_ATTR}name{_WS}={_WS}[\"']pass", "Password field (name)", "low"),
    (rf"<input{_ATTR}name{_WS}={_WS}[\"']email", "Email input field", "low"),
    (rf"<input{_ATTR}name{_WS}={_WS}[\"']user", "Username input field", "low"),
    # Langage d'urgence (phishing) — couverture EN + FR + ES + DE + PT. Tous les
    # patterns non-EN sont mappés sur les MÊMES `rule` names que l'anglais pour
    # rejoindre le cluster _URGENCY côté verdict (cf. engine/verdict.py).
    # Quantificateurs bornés `.{0,20}` (pas d'imbrication) -> ReDoS-safe.
    # Collocations mot-clé+proximité (pas de mot isolé trop courant type
    # compte/cuenta/konto/conta) -> anti-faux-positif.
    # Quantificateurs BORNÉS `.{0,20}` comme les variantes non-EN ci-dessous :
    # un `.*` glouton non borné ici est un ReDoS quadratique : l'ancien
    # `verify.*account` pinnait un cœur broker plusieurs dizaines de secondes.
    (r"verify.{0,20}account", "Account verification text", "medium"),
    (r"confirm.{0,20}identity", "Identity confirmation text", "medium"),
    (r"update.{0,20}payment", "Payment update text", "medium"),
    (r"suspended.{0,20}account", "Account suspended text", "medium"),
    (r"v[eé]rifi.{0,25}(compte|identit)", "Account verification text", "medium"),
    (r"confirm.{0,25}(identit|compte)", "Identity confirmation text", "medium"),
    (r"(mett|mise).{0,20}jour.{0,20}paiement", "Payment update text", "medium"),
    (r"compte.{0,20}(suspendu|bloqu[eé]|d[eé]sactiv)", "Account suspended text", "medium"),
    # ES — le radical "verific" ne couvre pas la forme "verifique" (c -> qu
    # devant e en espagnol) -> alternance des deux radicaux.
    (r"(?:verific|verifiqu).{0,25}cuenta", "Account verification text", "medium"),
    (r"confirm.{0,25}(identidad|cuenta)", "Identity confirmation text", "medium"),
    (r"actualiz.{0,25}pago", "Payment update text", "medium"),
    (r"cuenta.{0,20}(suspendid|bloquead|desactivad)", "Account suspended text", "medium"),
    # DE — l'allemand place souvent le verbe avant l'objet ("Bitte
    # verifizieren Sie Ihr Konto" / "Bestätigen Sie Ihre Identität") ->
    # alternance des deux ordres, toujours avec écarts bornés `.{0,20}`.
    (
        r"(?:konto|zugang).{0,20}(?:verifizier|best[aä]tig)\w{0,15}"
        r"|(?:verifizier|best[aä]tig).{0,25}(?:konto|zugang)",
        "Account verification text",
        "medium",
    ),
    (
        r"identit[aä]t.{0,20}best[aä]tig\w{0,15}|best[aä]tig.{0,25}identit[aä]t",
        "Identity confirmation text",
        "medium",
    ),
    (
        r"zahlung.{0,25}aktualisier\w{0,15}|aktualisier.{0,25}zahlung",
        "Payment update text",
        "medium",
    ),
    (r"konto.{0,20}(gesperrt|deaktiviert|suspendier)", "Account suspended text", "medium"),
    # PT — même remarque qu'en ES ("verifique" via c -> qu). Mot entier : sans cela,
    # `ConfirmationDialogContainer` ou « confirm your contact » étaient de l'urgence.
    (r"(?:verific|verifiqu).{0,25}contas?(?![a-z])", "Account verification text", "medium"),
    (r"confirm.{0,25}(identidade|contas?(?![a-z]))", "Identity confirmation text", "medium"),
    (r"atualiz.{0,25}pagamento", "Payment update text", "medium"),
    (r"contas?(?![a-z]).{0,20}(suspens|bloquead|desativ)", "Account suspended text", "medium"),
]

class UnboundedPatternError(ValueError):
    """Un motif de ce module contient un quantificateur non borné. Levée À
    L'IMPORT : le module ne peut pas se charger, donc aucun chemin d'exécution
    ne peut balayer du contenu hostile avec un motif à coût non borné."""


def quantifier_bounds(pattern: str) -> list[Optional[int]]:
    """Borne haute de CHAQUE quantificateur de `pattern`, dans l'ordre ; `None`
    pour un quantificateur NON BORNÉ (`*`, `+`, `{n,}`, y compris leurs formes
    paresseuse `*?` et possessive `*+`).

    Analyseur à la main plutôt qu'une regex sur la regex : il faut distinguer un
    `*` littéral d'un quantificateur, ce qui demande de suivre les échappements
    (`\\*`) et les classes de caractères (`[*+]`), qu'aucune expression régulière
    ne fait de façon fiable. Lève `UnboundedPatternError` si un groupe QUANTIFIÉ
    contient lui-même un quantificateur (imbrication) : c'est l'autre façon de
    faire exploser le travail par position de départ, et aucun motif de ce
    module n'en a besoin."""
    bounds: list[Optional[int]] = []
    stack: list[list[Optional[int]]] = [bounds]
    i, n = 0, len(pattern)

    def read_quant(j: int) -> Optional[tuple[Optional[int], int]]:
        """(borne_haute, position_suivante) si un quantificateur commence en `j`."""
        if j >= n:
            return None
        c = pattern[j]
        if c in "*+":
            j += 1
        elif c == "?":
            return 1, j + 1
        elif c == "{":
            m = re.match(r"\{(\d*)(,?)(\d*)\}", pattern[j:])
            if not m or not (m.group(1) or m.group(3)):
                return None                      # `{` littéral
            lo, comma, hi = m.groups()
            j += m.end()
            top = int(hi) if hi else (None if comma else int(lo))
            if j < n and pattern[j] in "?+":     # `{m,n}?` / `{m,n}+`
                j += 1
            return top, j
        else:
            return None
        if j < n and pattern[j] in "?+":         # `*?` / `*+` / `+?` / `++`
            j += 1
        return None, j

    while i < n:
        c = pattern[i]
        if c == "\\":
            i += 2
        elif c == "[":
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":      # `]` en 1re position = littéral
                i += 1
            while i < n and pattern[i] != "]":
                i += 2 if pattern[i] == "\\" else 1
            i += 1
        elif c == "(":
            stack.append([])
            i += 1
            if i < n and pattern[i] == "?":
                # On ne consomme QUE le préfixe qui dit le type de groupe, puis on
                # rend la main à la boucle : le CORPS doit être analysé comme
                # n'importe quel autre. Sauter jusqu'au premier `:` ou `)` avalait
                # le corps des assertions — `(?=a*)` et `(?!x+)` passaient donc la
                # garde, qui aurait dû les refuser.
                i += 1
                rest = pattern[i:]
                if rest[:1] == "#":              # commentaire : pas de motif dedans
                    while i < n and pattern[i] != ")":
                        i += 2 if pattern[i] == "\\" else 1
                elif rest[:2] in ("<=", "<!"):   # lookbehind
                    i += 2
                elif rest[:1] in ("=", "!", ":", ">"):  # lookahead, groupe, atomique
                    i += 1
                elif (m := re.match(r"P?<\w+>", rest)):        # groupe nommé
                    i += m.end()
                elif (m := re.match(r"P=\w+(?=\))", rest)):    # backref nommée
                    i += m.end()
                elif (m := re.match(r"[aiLmsuxt]*(?:-[imsx]+)?(?=[:)])", rest)):
                    i += m.end() + (1 if rest[m.end()] == ":" else 0)   # drapeaux
                else:
                    # FAIL-CLOSED : une construction que la garde ne sait pas lire
                    # est refusée, jamais sautée en silence — sauter, c'est
                    # exactement ce qui a laissé passer les assertions.
                    raise UnboundedPatternError(
                        f"construction `(?...)` non reconnue dans {pattern!r} : la "
                        f"garde refuse ce qu'elle ne sait pas analyser"
                    )
        elif c == ")":
            inner = stack.pop() if len(stack) > 1 else []
            i += 1
            q = read_quant(i)
            if q is not None:
                top, i = q
                if any(b is None or b > 1 for b in inner):
                    raise UnboundedPatternError(
                        f"quantificateur imbriqué dans un groupe quantifié : {pattern!r}"
                    )
                stack[-1].append(top)
            stack[-1].extend(inner)
        else:
            q = read_quant(i)
            if q is None:
                i += 1
            else:
                top, i = q
                stack[-1].append(top)
    return bounds


def _compile_bounded(pattern: str) -> re.Pattern[str]:
    """SEUL endroit de ce module où une expression régulière devient un
    apparieur. Toute regex qui balaye du contenu de page passe par ici — les 64
    motifs de `PATTERNS` comme les 4 extracteurs `_FORM_TAG_RE` / `_ACTION_RE` /
    `_METHOD_RE` / `_MAILTO_RE`, qui balayaient eux aussi le document entier
    (`<form\\b[^>]*>` était quadratique sur `<form` répété, exactement comme les
    motifs de détection).

    La garde n'énumère pas des cas à bloquer : elle REFUSE la propriété
    manquante. Un motif à quantificateur non borné fait échouer l'import du
    module — impossible d'en ajouter un plus tard sans que la suite le voie."""
    for position, bound in enumerate(quantifier_bounds(pattern)):
        if bound is None:
            raise UnboundedPatternError(
                f"quantificateur non borné n°{position + 1} dans {pattern!r} : "
                "le coût par position de départ deviendrait proportionnel à la "
                "taille du document analysé (donc quadratique, cf. en-tête de "
                "engine/static.py). Bornez-le (`{0,N}`)."
            )
    return re.compile(pattern, re.IGNORECASE)


# --- Où un motif peut commencer --------------------------------------------------
# Insensible à la casse, `re` essaie chaque motif à CHAQUE caractère : ~1,4 s de CPU par
# Mio pour les 64, sur chaque document et chaque script d'une page. Or tous débutent par
# un texte fixe (`eval`, `<form`, `konto`…), que `str.find` localise presque gratuitement.
# On n'essaie donc le motif que là ; le résultat est le même, au match près
# (tests/test_static_anchors.py).
_MAX_ANCHORS = 16


def _anchors(pattern: str) -> tuple[str, ...]:
    """Débuts possibles de `pattern`, en minuscules : tout match commence par l'un d'eux.
    Vide s'il n'y en a pas ; le motif est alors essayé partout."""
    from re import _parser                     # le découpage même que fait `re.compile`

    def begin(items: Any) -> tuple[set[str], bool]:
        """Débuts d'une suite d'éléments, et si elle s'y réduit tout entière."""
        out = {""}
        for op, arg in items:
            name, whole = str(op), True
            if name == "LITERAL":
                heads = {chr(arg)}
            elif name == "IN" and all(str(kind) == "LITERAL" for kind, _ in arg):
                heads = {chr(code) for _, code in arg}
            elif name == "SUBPATTERN":
                heads, whole = begin(arg[-1])
            elif name == "BRANCH":
                parts = [begin(alternative) for alternative in arg[1]]
                heads, whole = set().union(*(h for h, _ in parts)), all(w for _, w in parts)
            else:
                return out, False
            if len(out) * len(heads) > _MAX_ANCHORS:
                return out, False
            out = {a + b for a in out for b in heads}
            if not whole:
                return out, False
        return out, True

    found = {_fold(a) for a in begin(_parser.parse(pattern))[0]}
    return () if "" in found else tuple(sorted(found))


def _fold(text: str) -> str:
    """`text` en minuscules, SANS changer de longueur, au sens de `re.IGNORECASE` : pour
    lui, quatre caractères hors ASCII valent aussi un `i`, un `s` ou un `k`."""
    if not text.isascii():
        for odd, plain in (("\u0130", "i"), ("\u0131", "i"), ("\u017f", "s"), ("\u212a", "k")):
            text = text.replace(odd, plain)
    return text.lower()


def _occurrences(rx: re.Pattern[str], anchors: tuple[str, ...], text: str, folded: str) -> Iterator[re.Match[str]]:
    """`rx.finditer(text)`, en n'essayant que là où un début apparaît."""
    if not anchors:
        yield from rx.finditer(text)
        return
    if len(anchors) == 1:           # le cas courant, un quart de temps en moins
        anchor, = anchors
        find, match = folded.find, rx.match
        at = find(anchor)
        while at >= 0:
            found = match(text, at)
            if found:
                yield found
                at = find(anchor, max(at + 1, found.end()))
            else:
                at = find(anchor, at + 1)
        return
    ahead = {anchor: folded.find(anchor) for anchor in anchors}
    ahead = {anchor: at for anchor, at in ahead.items() if at >= 0}
    while ahead:
        at = min(ahead.values())
        found = rx.match(text, at)
        if found:
            yield found
        # Un match consomme ce qu'il couvre, comme dans `finditer`.
        resume = max(at + 1, found.end()) if found else at + 1
        for anchor, seen in list(ahead.items()):
            if seen < resume:
                ahead[anchor] = folded.find(anchor, resume)
                if ahead[anchor] < 0:
                    del ahead[anchor]


_COMPILED = [(_compile_bounded(p), d, s, _anchors(p)) for p, d, s in PATTERNS]

# --- Fenêtre d'analyse ---------------------------------------------------------
# Deuxième borne, INDÉPENDANTE de la forme du contenu. Les motifs bornés ci-dessus
# rendent le coût LINÉAIRE en la taille du document ; celle-ci borne la TAILLE, et
# c'est la conjonction des deux qui donne un plafond de temps en millisecondes —
# le seul chiffre qu'un exploitant puisse utiliser.
#
# L'unité est le CARACTÈRE et non l'octet UTF-8, contrairement aux plafonds
# d'`engine.wrapper` : ce budget-ci borne un coût CPU (le moteur `re` balaye des
# caractères d'un `str` déjà en mémoire), pas une empreinte mémoire. Annoncer des
# octets ici serait annoncer la mauvaise grandeur.
#
# Calibrée sur des pages réelles : les accueils les plus lourds font de 0,5 à 1,6
# million de caractères, un très long article d'encyclopédie 3,5.
_DEFAULT_MAX_ANALYZED_HTML_CHARS = 4 * 1024 * 1024
_HARD_MAX_ANALYZED_HTML_CHARS = 16 * 1024 * 1024
# Au-delà, une détection est dite `deep`. Les motifs ont été calibrés sur des documents
# plus courts que cela : plus on lit, plus on trouve de code ordinaire qui leur ressemble.
_CALIBRATED_CHARS = 512 * 1024
_warned_env: set[str] = set()


def max_analyzed_html_chars() -> int:
    """`OCULAR_MAX_ANALYZED_HTML_CHARS`, défaut `_DEFAULT_MAX_ANALYZED_HTML_CHARS`
    (4 194 304 caractères). Plancher 1, borne haute `_HARD_MAX_ANALYZED_HTML_CHARS`
    (16 777 216) : ce plafond se baisse, il ne se retire pas. Toute valeur
    illisible ou hors bornes est journalisée UNE FOIS par variable (le volume de
    journal ne doit pas être dicté par le trafic de la page).

    Une page plus longue n'est jamais « benign » : le piège peut être dans la part
    que personne n'a lue. `chars_dropped` dit combien il en manque — cf.
    docs/DEPLOY-SECURITY.md §2.10 (b bis)."""
    raw = os.environ.get("OCULAR_MAX_ANALYZED_HTML_CHARS")
    if raw is None:
        return _DEFAULT_MAX_ANALYZED_HTML_CHARS
    try:
        val = int(raw)
    except ValueError:
        _warn_once("OCULAR_MAX_ANALYZED_HTML_CHARS illisible=%r — défaut %d retenu",
                   raw, _DEFAULT_MAX_ANALYZED_HTML_CHARS)
        return _DEFAULT_MAX_ANALYZED_HTML_CHARS
    clamped = min(max(1, val), _HARD_MAX_ANALYZED_HTML_CHARS)
    if clamped != val:
        _warn_once("OCULAR_MAX_ANALYZED_HTML_CHARS=%d hors bornes [1, %d] — ramené à %d",
                   val, _HARD_MAX_ANALYZED_HTML_CHARS, clamped)
    return clamped


def _warn_once(fmt: str, *args: object) -> None:
    import logging
    key = fmt % args
    if key in _warned_env:
        return
    _warned_env.add(key)
    logging.getLogger("ocular.static").warning(fmt, *args)


def analysis_window(html: str) -> tuple[str, int]:
    """SEUL endroit où l'on décide COMBIEN de document est balayé. Rend
    `(fenêtre, caractères_écartés)`. Les trois fonctions de balayage de ce module
    (`scan_html`, `extract_forms`, `extract_mailtos`) commencent par cet appel :
    aucune d'elles ne peut voir plus que cette fenêtre."""
    cap = max_analyzed_html_chars()
    if len(html) <= cap:
        return html, 0
    return html[:cap], len(html) - cap


# Une balise lue comme le veut la norme HTML (« attribute name state » et suivants). Ses espaces sont
# ces cinq-là : `\s` en compte d'autres, qu'un navigateur garde dans le NOM.
_MAX_BLANKS = 65536
_MAX_VALUE = 262144
_HTML_WS = rf"[ \t\n\f\r]{{0,{_MAX_BLANKS}}}"
_VALUE_BEGINS_RE = _compile_bounded(rf"[ \t\n\f\r]{{{_MAX_BLANKS}}}|{_HTML_WS}=")
_BASE_RE = _compile_bounded(r"<base[ \t\n\f\r/]")
_BLANK_RE = _compile_bounded(r"[ \t\n\f\r/]")
_GAP_RE = _compile_bounded(r"[ \t\n\f\r/]{1,65536}")
_NAME_RE = _compile_bounded(r"[^ \t\n\f\r/>][^ \t\n\f\r/>=]{0,65536}")
_VALUE_RE = _compile_bounded(
    rf"{_HTML_WS}={_HTML_WS}(?:\"([^\"]{{0,{_MAX_VALUE}}})\"|'([^']{{0,{_MAX_VALUE}}})'|((?![ \t\n\f\r\"'])[^ \t\n\f\r>]{{0,65536}}))")
_END_RE = _compile_bounded(r"[ \t\n\f\r/>]")
_FULL_ADDRESS_RE = _compile_bounded(rf"action{_WS}={_WS}[\"']https?://")
_ADDRESS_IN = {"<form": "action", "<base": "href"}      # `formaction` pour un bouton
_UNREADABLE = "//?"                     # hors de tout site
# Ce qu'on lit de balises, en tailles de document : jamais fermées, elles se relisent l'une l'autre.
_MAX_READINGS = 3
_STEP_COST = 24                         # d'un attribut, en caractères : c'est lui qui prend du temps


class _Forms:
    """Où partent les formulaires d'un document. `bases` : celles de la page dont `html` n'est qu'un
    morceau. `whole` : faux si un bouton, ailleurs, peut envoyer ceux d'ici."""

    def __init__(self, html: str, folded: str, address: str, bases: Collection[Base] = (), whole: bool = True) -> None:
        self._html, self._address, self._around, self._whole = html, address, bases, whole
        self._based = "<base" in folded
        self._buttons = "formaction" in folded
        self._left = _MAX_READINGS * (len(html) + 1000)
        self._judged: dict[str, bool] = {}

    def _sent_to(self, at: int) -> str:
        """L'adresse que porte la balise ouverte en `at` ; vide si elle n'en porte pas ou ne se ferme
        jamais. Ce qui dépasse nos bornes est `_UNREADABLE`, et compte comme parti."""
        html = self._html
        wanted, opened = _ADDRESS_IN.get(html[at:at + 5].lower(), "formaction"), _BLANK_RE.search(html, at)
        read = at = opened.start() if opened else len(html)
        while at < len(html):
            if self._left < 0:
                return _UNREADABLE
            if gap := _GAP_RE.match(html, at):
                at = gap.end()
                continue
            name = _NAME_RE.match(html, at)
            if not name:
                return ""                               # `>`
            at = name.end()
            if value := _VALUE_RE.match(html, at):
                at = value.end()
            elif _VALUE_BEGINS_RE.match(html, at):
                self._left -= _MAX_VALUE
                return _UNREADABLE                      # une valeur trop longue, ou jamais fermée
            # Décompté avant toute sortie : une valeur sans guillemets court jusqu'au premier blanc.
            self._left, read = self._left - (at - read + _STEP_COST), at
            if (not value or value[3] is not None) and at < len(html) and not _END_RE.match(html, at):
                return _UNREADABLE                      # coupé : sa suite n'est pas un attribut
            if name[0].lower() == wanted:               # répété, le premier compte
                return (value[1] or value[2] or value[3] or "") if value else ""
        return ""

    @cached_property
    def bases(self) -> set[Base]:
        """Toutes comptent : la première peut n'être qu'un commentaire. On n'en garde que ce qui les
        distingue, donc une poignée."""
        tags = _BASE_RE.finditer(self._html) if self._based else ()
        return {base_of(self._address), *self._around, *(base_of(self._address, self._sent_to(tag.start())) for tag in tags)}

    def leaves(self, tag: re.Match[str]) -> bool:
        form = tag[0][:5].lower() == "<form"
        if not form and not self._buttons:
            return False
        to = self._sent_to(tag.start())
        if self._left < 0:
            return True
        if to not in self._judged:
            self._judged[to] = leaves_site(to, self._address, self.bases)
        if self._judged[to]:
            return True
        # Une adresse complète ailleurs que dans `action` (`data-action`), ou qu'un bouton peut changer.
        return (form and _FULL_ADDRESS_RE.search(tag[0]) is not None
                and not (self._whole and to.lower().startswith(("http://", "https://"))))


def document_bases(html: str, address: str) -> set[Base]:
    """D'où partent les adresses incomplètes d'un document, pour les morceaux qu'on en lit à part."""
    html, _ = analysis_window(html)
    return _Forms(html, _fold(html), address).bases


class HtmlScan(NamedTuple):
    """Résultat du balayage statique + ce qu'il n'a PAS regardé.
    `chars_dropped` > 0 = le document a été tronqué AVANT analyse : les
    détections qui vivaient au-delà n'existent pas dans ce résultat. Jamais
    tu — cf. `OcularResult.truncation.html_chars_dropped`."""
    findings: list[StaticFinding]
    chars_dropped: int
    yara: Optional[YaraReport] = None     # posé par qui balaye aussi avec `engine.yara_scan`
    findings_dropped: int = 0             # vues, mais au-delà de ce que le résultat gardera


def scan_html(html: str, address: str = "", bases: Collection[Base] = (), whole: bool = True) -> HtmlScan:
    """SEUL balayage statique du module. Le contenu est HOSTILE par définition :
    sa taille, sa forme et la densité de chaque amorce sont choisies par
    l'attaquant. Deux bornes, indépendantes l'une de l'autre :

    1. `analysis_window` borne la TAILLE réellement balayée et DIT ce qu'elle a
       écarté (`HtmlScan.chars_dropped`) ;
    2. `_compile_bounded` garantit qu'aucun motif n'a de quantificateur non
       borné, donc que le travail par position de départ ne dépend PAS de la
       taille du document.

    Ce qui est MESURÉ après ces deux bornes est dans l'en-tête du module et dans
    tests/test_static_linear.py — pas d'affirmation ici que la mesure ne porte.

    Le numéro de ligne, lui, était recalculé depuis le début pour CHAQUE match
    (`html.count("\\n", 0, m.start())`), soit O(n) par match. `finditer` rend les
    matches par position croissante : on compte donc les sauts de ligne PAR
    INTERVALLE DISJOINT depuis le match précédent. La somme des intervalles d'une
    passe vaut la fenêtre une seule fois, à résultat identique (vérifié contre le
    recomptage naïf dans tests/test_static_linear.py).

    Une page peut répéter un motif des centaines de milliers de fois. On n'en garde
    que ce que le résultat gardera ; une règle vue pour la première fois y prend la place
    d'une répétition : le verdict porte sur les règles présentes, pas sur leur nombre.

    `address` : celle du document, donnée par le navigateur. Un formulaire qui reste sur ce site
    n'est pas externe. Vide, tout formulaire à l'adresse complète l'est. `bases`, `whole` : cf. `_Forms`."""
    html, dropped = analysis_window(html)
    findings: list[StaticFinding] = []
    folded = _fold(html)
    cap, unkept = max_findings(), 0
    forms = _Forms(html, folded, address, bases, whole)
    clearing = Clearing(html)
    clears = {_URL_DECODE: clearing.tag_piece, _NEW_FUNCTION: clearing.global_object, EXTERNAL_FORM: clearing.search_form,
              **dict.fromkeys(_URGENT, clearing.in_a_table)}
    repeats: list[int] = []     # positions, dans `findings`, de ce qui n'est pas une première
    for rx, description, severity, anchors in _COMPILED:
        seen: set[bool] = set()             # un constat innocenté ne prend pas la place d'un qui accuse
        clear = clears.get(description)
        cursor = 0     # fin de l'intervalle déjà compté pour ce motif
        line = 1       # numéro de ligne à la position `cursor`
        for m in _occurrences(rx, anchors, html, folded):
            if description == EXTERNAL_FORM and not forms.leaves(m):
                continue
            cleared = clear(m) if clear else None
            first = (cleared is None) not in seen
            seen.add(cleared is None)
            if len(findings) >= cap:
                if not first:
                    unkept += 1
                    continue
                if repeats:
                    del findings[repeats.pop()]     # après elle, que des premières : aucune position ne bouge
                    unkept += 1
            if not first:
                repeats.append(len(findings))
            line += html.count("\n", cursor, m.start())
            cursor = m.start()
            start = max(0, m.start() - 30)
            findings.append(
                StaticFinding(
                    rule=description,
                    severity=severity,
                    match=m.group(0)[:200],
                    line=line,
                    context=html[start : m.end() + 30].replace("\n", " ")[:200],
                    deep=m.start() >= _CALIBRATED_CHARS,
                    cleared=cleared,
                )
            )
    return HtmlScan(findings, dropped, findings_dropped=unkept)


def analyze_html(html: str) -> list[StaticFinding]:
    """Vue « détections seules » de `scan_html`, pour les appelants qui n'ont pas
    de marqueur de troncature à porter. Ce n'est PAS un second chemin de
    balayage : la fenêtre et les motifs bornés s'appliquent à l'identique, parce
    que tout passe par `scan_html`."""
    return scan_html(html).findings


# --- extraction structurée formulaires + mailto (Phase 3j) ---------------------
# Où atterrit la saisie utilisateur d'une page : c'est l'indicateur d'exfiltration
# le plus direct d'un kit de phishing. On expose, pour l'analyste, l'action de
# CHAQUE formulaire (méthode + destination — un POST vers un domaine tiers ou un
# mailto trahit un harvester) et TOUTES les cibles mailto de la page. Tout est
# borné (anti-DoS) et purement regex (pas de dépendance parseur ; même style que
# le reste du module). Partagé par les 4 tiers (analyse HTML, capture, scripté,
# interactif) via le remplissage de `DomInfo.forms` / `DomInfo.mailtos`.
_MAX_FORMS = 100
_MAX_MAILTOS = 100
# Mêmes garde et même fenêtre que les motifs de détection : ces quatre-là
# balayent le MÊME document hostile, et `<form\b[^>]*>` était quadratique sur
# `<form` répété pour exactement la même raison.
_FORM_TAG_RE = _compile_bounded(rf"<form\b{_ATTR}>")
_ACTION_RE = _compile_bounded(rf"\baction{_WS}={_WS}[\"']({_AVAL}|)[\"']")
_METHOD_RE = _compile_bounded(rf"\bmethod{_WS}={_WS}[\"']({_AVAL}|)[\"']")
_MAILTO_RE = _compile_bounded(
    rf"(?:href|action){_WS}={_WS}[\"']{_WS}(mailto:{_SVAL})[\"']"
)


def extract_forms(html: str) -> list[dict]:
    """Liste `[{action, method}]` des formulaires (méthode en MAJUSCULES, GET par
    défaut ; action vide = soumission vers l'URL courante = auto-post). Borné."""
    html, _ = analysis_window(html)
    forms: list[dict] = []
    for m in _FORM_TAG_RE.finditer(html):
        tag = m.group(0)
        am = _ACTION_RE.search(tag)
        mm = _METHOD_RE.search(tag)
        action = (am.group(1).strip() if am else "")[:500]
        method = (mm.group(1).strip().upper() if mm and mm.group(1).strip() else "GET")[:16]
        forms.append({"action": action, "method": method})
        if len(forms) >= _MAX_FORMS:
            break
    return forms


def extract_mailtos(html: str) -> list[str]:
    """Cibles `mailto:` uniques (liens ET actions de formulaire), ordre stable, bornées."""
    html, _ = analysis_window(html)
    seen: list[str] = []
    for m in _MAILTO_RE.finditer(html):
        val = m.group(1).strip()[:320]
        if val not in seen:
            seen.append(val)
            if len(seen) >= _MAX_MAILTOS:
                break
    return seen
