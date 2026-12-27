# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

from collections.abc import Sequence
from typing import Optional

from engine.cleared import UNPROVEN
from engine.imposture import IMITATION
from engine.result import Download, StaticFinding, Verdict, YaraMatch, YaraReport

# clusters de règles (par `rule`)
# _OBF inclut les exécutions de code par chaîne (setTimeout/setInterval string),
# équivalentes à eval : eval + setTimeout("code") -> cluster >=2 -> malicious.
_OBF = {"Dynamic code evaluation", "Dynamic function creation", "Base64 decode",
        "URL decode", "String construction", "Direct DOM write",
        "Delayed code execution", "Repeated code execution"}
_CRED = {"Password input field", "Password field (name)",
         "Email input field", "Username input field"}
# Ce qu'il est anormal d'envoyer à un autre site. Une adresse e-mail seule n'en est pas : toute lettre
# d'information confiée à un prestataire le fait. Près d'un texte d'urgence, elle compte toujours.
_SECRET = _CRED - {"Email input field"}
_URGENCY = {"Account verification text", "Identity confirmation text",
            "Payment update text", "Account suspended text"}
PASSWORD_RULES = {"Password input field", "Password field (name)"}
# Site dont le navigateur refuse le certificat (cf. `runner_recon.certificates`) : rien ne prouve qu'il est
# celui qu'il dit. Beaucoup d'honnêtes l'ont laissé expirer. `low` : une iframe, restée fermée.
UNTRUSTED_CERTIFICATE = "Untrusted certificate"
# Le lien `https` a échoué, la page lue est celle de l'adresse en `http` : un visiteur ne l'aurait pas vue.
HTTPS_FAILED = "HTTPS link failed"
# Le site a répondu par une erreur (403, 404, 500) : le lien est mort, ou il écarte ce visiteur-ci.
HTTP_ERROR = "HTTP error page"


def sends_a_secret_away(rules: set[str]) -> bool:
    """`rules` : celles d'UN document."""
    return bool(_SECRET & rules) and "External form action" in rules


def compute_verdict(findings: list[StaticFinding]) -> Verdict:
    findings = [f for f in findings if f.cleared is None]
    rules = {f.rule for f in findings}
    sev = {f.severity for f in findings}
    obf = _OBF & rules
    cred = bool(_CRED & rules)
    urgency = bool(_URGENCY & rules)
    ext_form = "External form action" in rules

    # 1. Menace forte / corroborée -> malicious
    # Branche défensive : aucun pattern de engine/static.py n'émet "critical"
    # aujourd'hui (re-tier 3d-J) ; garde-fou si un futur détecteur en émet.
    if "critical" in sev:
        return "malicious"
    if len(obf) >= 2:                       # cluster obfuscation/exécution
        return "malicious"
    if cred and urgency and ext_form:       # kit phishing complet
        return "malicious"

    # 2. Faisceau d'indices -> suspicious
    if cred and urgency:                    # collecte de credentials + langage d'urgence
        return "suspicious"
    if sends_a_secret_away(rules):          # credentials postés vers un domaine externe
        # signal fort quelle que soit la langue ; reste suspicious (pas
        # malicious) car un OAuth/SSO légitime poste aussi en externe.
        return "suspicious"
    if "high" in sev:                       # un eval/Function/setTimeout string isolé, une marque imitée
        return "suspicious"
    if obf and (cred or ext_form):          # obfuscation + collecte/form externe
        return "suspicious"

    # 3. Sinon
    return "benign"


_RANK: tuple[Verdict, ...] = ("benign", "unknown", "suspicious", "malicious")
# Hors du document principal (iframes, popups), seuls les indices de COLLECTE
# comptent. Les motifs d'obfuscation y sont le bruit normal des régies et des
# widgets tiers : les compter rendrait « malicious » toute page à publicité.
# Une fausse marque aussi : elle a déjà été jugée dans son propre document.
_COLLECTION = _CRED | _URGENCY | {"External form action", IMITATION, UNTRUSTED_CERTIFICATE}


# Étiquette des détections trouvées dans les shadow roots de la page soumise.
SHADOW_SOURCE = "shadow-dom"


def _document(finding: StaticFinding) -> str | None:
    """Document auquel rattacher une détection. Le shadow DOM n'en est pas un
    autre : c'est la MÊME page à l'écran, simplement absente de sa sérialisation.
    Le séparer permettrait d'échapper à la corroboration en y posant le formulaire."""
    return None if finding.source == SHADOW_SOURCE else finding.source


def weighs(finding: StaticFinding) -> bool:
    """Cette détection accuse-t-elle ? Un indice de collecte, toujours. Un indice de code
    brouillé, seulement dans la page elle-même et dans la partie où il a été calibré : au
    bout d'une très longue page honnête on finit par en trouver plusieurs, sans rapport. Un
    indice innocenté (cf. engine.cleared), jamais."""
    if finding.cleared is not None:
        return False
    return finding.rule in _COLLECTION or (_document(finding) is None and not finding.deep)


def rules_by_document(findings: Sequence[StaticFinding]) -> dict[str | None, set[str]]:
    """Règles présentes dans CHAQUE document. Une corroboration n'a de sens qu'à
    l'intérieur d'un document : un champ mot de passe ici et un formulaire
    externe dans une iframe sans rapport ne font pas un kit de phishing."""
    out: dict[str | None, set[str]] = {}
    for f in findings:
        out.setdefault(_document(f), set()).add(f.rule)
    return out


def worst_verdict(*verdicts: Verdict) -> Verdict:
    return max(verdicts, key=_RANK.index)


def yara_verdict(matches: Sequence[YaraMatch]) -> Verdict:
    """Le poids le plus lourd que se donnent les règles reconnues. Une règle vise un
    contenu précis : contrairement aux motifs, elle compte où qu'elle soit trouvée."""
    levels = {m.level for m in matches}
    return "malicious" if "malicious" in levels else "suspicious" if "suspicious" in levels else "benign"


def _by_document(findings: Sequence[StaticFinding]) -> list[Verdict]:
    by_source: dict[str | None, list[StaticFinding]] = {}
    for f in findings:
        if weighs(f):
            by_source.setdefault(_document(f), []).append(f)
    return [compute_verdict(group) for group in by_source.values()]


def compute_capture_verdict(findings: Sequence[StaticFinding], downloads: Sequence[Download] = (),
                            yara: Optional[YaraReport] = None, unread: bool = False) -> Verdict:
    """Verdict d'une page OUVERTE : le pire des verdicts de ses documents, plus
    ce qu'elle a fait. Un fichier fabriqué dans la page, ou un exécutable, que la
    page télécharge SEULE (sans clic) est au moins `suspicious` ; un exécutable
    FABRIQUÉ dans la page l'est même après un clic — le leurre consiste justement
    à le faire cliquer, alors qu'un export légitime n'est pas un exécutable. En session,
    rien ne dit qui a cliqué : un exécutable y pèse, un simple export non.

    `unread` : une partie de la page n'a pas été lue. Ce qui a été vu garde son poids."""
    verdicts = _by_document(findings)
    verdicts.append(yara_verdict(yara.matches if yara else ()))
    if any((d.trigger == "page" and (d.smuggled or d.executable)) or (d.executable and (d.smuggled or d.trigger == "session"))
           for d in downloads):
        verdicts.append("suspicious")
    # Sans regarder dans quel document : la page choisit leurs adresses, et peut les séparer.
    if any(f.rule == UNTRUSTED_CERTIFICATE and f.severity != "low" for f in findings) \
            and any(f.rule in PASSWORD_RULES and weighs(f) for f in findings):
        verdicts.append("suspicious")
    verdict = worst_verdict(*verdicts)
    # Un fichier encore en lecture, ou perdu, ne dit rien de bon de la page.
    unread = unread or any(d.error for d in downloads) or bool(yara and yara.exhausted)
    # Du code qui aurait accusé, s'il n'était pas si loin : du remplissage ne le blanchit pas.
    # Un formulaire externe sans rien à y saisir n'y ajoute rien : tout grand site en a un.
    doubtful = compute_verdict([f for f in findings if _document(f) is None and f.rule != "External form action"]) != "benign"
    doubtful = doubtful or any(f.rule in (UNTRUSTED_CERTIFICATE, HTTPS_FAILED, HTTP_ERROR) for f in findings)
    # Une phrase alarmante gardée en réserve, un champ de recherche où un script mettrait le mot de passe :
    # la page peut s'en servir après notre départ.
    in_reserve = [f.model_copy(update={"cleared": None}) if f.cleared in UNPROVEN else f for f in findings]
    doubtful = doubtful or any(v != "benign" for v in _by_document(in_reserve))
    return "unknown" if verdict == "benign" and (unread or doubtful) else verdict
