# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import json
import os
from collections.abc import Sequence
from typing import Any, Optional
from urllib.parse import urlparse

from engine.domain_intel import chain_domains
from engine.imposture import IMITATION
from engine.result import DomInfo, Download, StaticFinding, Triage, TriageSignal, Verdict, YaraMatch
from engine.triage_weights import BUILTIN, MANY_THIRD_PARTIES_THRESHOLD, YOUNG_DOMAIN_DAYS
from engine.verdict import _CRED, _OBF, _URGENCY, UNTRUSTED_CERTIFICATE, rules_by_document, sends_a_secret_away, weighs


def _network_hosts(network: list[dict[str, Any]]) -> set[str]:
    hosts = set()
    for n in network or []:
        try:
            h = urlparse(n.get("url", "")).hostname
        except ValueError:
            h = None
        if h:
            hosts.add(h)
    return hosts


def _domain_signals(dom: Optional[DomInfo]) -> dict[str, tuple[bool, str]]:
    """Signaux tirés des fiches RDAP DÉJÀ stockées dans `dom.domains` (aucune
    requête ici : la calibration rejoue ce calcul hors ligne). Un titulaire
    inconnu ou masqué ne compte jamais comme « différent »."""
    domains = list(dom.domains) if dom else []
    young = [d for d in domains if d.age_days is not None and d.age_days < YOUNG_DOMAIN_DAYS]
    hops = chain_domains(dom.redirect_chain) if dom else []
    # Titulaires des domaines DE LA CHAÎNE seulement : `domains` porte aussi les
    # cibles de formulaires et de téléchargements, où un tiers est ordinaire.
    owners = {d.registrant.casefold().strip(): d.registrant
              for d in domains if d.registrant and d.domain in hops}
    return {
        "young_domain": (bool(young), ", ".join(f"{d.domain} : {d.age_days} j" for d in young)),
        "registrant_mismatch": (len(owners) > 1, " / ".join(sorted(owners.values())) if len(owners) > 1 else ""),
        "cross_domain_redirect": (len(hops) > 1, " → ".join(hops) if len(hops) > 1 else ""),
    }


def _download_signals(downloads: Sequence[Download]) -> dict[str, tuple[bool, str]]:
    executables = [d for d in downloads if d.executable]
    smuggled = [d for d in downloads if d.smuggled]
    alone = [d for d in downloads if d.trigger == "page"]

    def summary(items: list[Download]) -> str:
        # Un COMPTE et des types de notre table, jamais le nom du fichier : la page
        # le choisit, et ce détail est aussi transmis au résumé LLM (web/llm.py).
        kinds = ", ".join(sorted({d.kind for d in items}))
        return f"{len(items)} fichier(s) : {kinds}" if items else ""
    return {
        "executable_download": (bool(executables), summary(executables)),
        "html_smuggling":      (bool(smuggled), summary(smuggled)),
        "auto_download":       (bool(alone), summary(alone)),
    }


def _yara_signals(matches: Sequence[YaraMatch]) -> dict[str, tuple[bool, str]]:
    # Un compte, pas les noms : ce détail part aussi au résumé LLM (web/llm.py), et les
    # règles de l'exploitant peuvent être confidentielles.
    malicious, suspicious = (sum(m.level == level for m in matches) for level in ("malicious", "suspicious"))
    return {
        "yara_malicious":  (bool(malicious), f"{malicious} règle(s)" if malicious else ""),
        "yara_suspicious": (bool(suspicious and not malicious), f"{suspicious} règle(s)" if suspicious else ""),
    }


def extract_signals(
    findings: list[StaticFinding],
    network: list[dict[str, Any]],
    console: list[dict[str, Any]],
    dom: DomInfo,
    downloads: Sequence[Download] = (),
    yara: Sequence[YaraMatch] = (),
) -> dict[str, tuple[bool, str]]:
    """Un signal par clé -> (présent, detail). Source unique des features,
    rejouée à l'identique par la calibration (pas de dérive train/serve)."""
    findings = [f for f in findings if weighs(f)]
    documents = rules_by_document(findings)
    # Obfuscation et sévérité haute : document principal seul, et pas trop loin
    # (`engine.verdict.weighs`). Collecte : n'importe quel document, mais les
    # indices doivent être réunis dans LE MÊME.
    severities = {f.severity for f in findings if f.source is None}
    obf = _OBF & documents.get(None, set())
    cred_urgency = any(_CRED & r and _URGENCY & r for r in documents.values())
    cred_ext = any(sends_a_secret_away(r) for r in documents.values())
    ext_form = any("External form action" in r for r in documents.values())
    imitation = any(IMITATION in r for r in documents.values())
    refused = sum(f.rule == UNTRUSTED_CERTIFICATE for f in findings)
    hosts = _network_hosts(network)
    n_err = sum(1 for c in (console or []) if str(c.get("level")) == "error")
    n_redir = len(dom.redirect_chain) if dom else 0

    return {
        "obfuscation_cluster":   (len(obf) >= 2, f"{len(obf)} patterns d'obfuscation" if obf else ""),
        "obfuscation_single":    (len(obf) == 1, "1 pattern d'obfuscation" if len(obf) == 1 else ""),
        "cred_and_urgency":      (cred_urgency, "identifiants + urgence" if cred_urgency else ""),
        "cred_external_form":    (cred_ext, "identifiants + form externe" if cred_ext else ""),
        "brand_imitation":       (imitation, "page qui se présente comme une marque et mène ailleurs" if imitation else ""),
        "untrusted_certificate": (bool(refused), f"{refused} site(s)" if refused else ""),
        "external_form":         (ext_form, "action de formulaire externe" if ext_form else ""),
        "mailto_exfil":          (bool(dom and dom.mailtos), f"{len(dom.mailtos)} mailto:" if dom and dom.mailtos else ""),
        "high_severity_finding": ("high" in severities, "finding sévérité haute" if "high" in severities else ""),
        "many_third_parties":    (len(hosts) > MANY_THIRD_PARTIES_THRESHOLD, f"{len(hosts)} hôtes distincts" if hosts else ""),
        "console_errors":        (n_err > 0, f"{n_err} erreurs console" if n_err else ""),
        "redirect_chain":        (n_redir > 1, f"{n_redir} sauts" if n_redir > 1 else ""),
        **_domain_signals(dom),
        **_download_signals(downloads),
        **_yara_signals(yara),
    }


def load_weights() -> tuple[dict, Optional[str]]:
    """Poids depuis OCULAR_TRIAGE_WEIGHTS (JSON) sinon BUILTIN. Fichier
    absent-mais-configuré / illisible / malformé -> BUILTIN + message d'erreur
    (jamais d'exception : fail-safe)."""
    path = os.environ.get("OCULAR_TRIAGE_WEIGHTS", "").strip()
    if not path:
        return BUILTIN, None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        _validate_weights(data)  # lève ValueError si la forme est invalide
        return data, None
    except Exception as exc:  # noqa: BLE001 — fail-safe volontaire
        return BUILTIN, f"{type(exc).__name__}: {exc}"


def _is_number(x: Any) -> bool:
    # bool est sous-classe de int : on l'exclut pour rester strict sur les poids.
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _validate_weights(data: Any) -> None:
    """Validation EXPLICITE de forme (pas d'assert : robuste sous `python -O`).
    Lève ValueError sur toute anomalie ; l'appelant retombe alors sur BUILTIN."""
    if not isinstance(data, dict):
        raise ValueError("racine des poids non-dict")
    if not isinstance(data.get("version"), str):
        raise ValueError("champ 'version' absent ou non-str")
    if not _is_number(data.get("base")):
        raise ValueError("champ 'base' absent ou non-numérique")
    bands = data.get("bands")
    if not isinstance(bands, dict) or not _is_number(bands.get("medium")) \
            or not _is_number(bands.get("high")):
        raise ValueError("champ 'bands' invalide (medium/high numériques requis)")
    # ordre des seuils requis : sinon _band (qui teste >= high AVANT >= medium)
    # mis-classerait tous les scores (ex. medium=70/high=40 -> score 50 = high).
    if not (0 <= bands["medium"] < bands["high"] <= 100):
        raise ValueError("seuils 'bands' incohérents (0 <= medium < high <= 100 requis)")
    signals = data.get("signals")
    if not isinstance(signals, dict):
        raise ValueError("champ 'signals' absent ou non-dict")
    for key, entry in signals.items():
        if isinstance(entry, str) or not isinstance(entry, (list, tuple)) \
                or len(entry) != 2 or not _is_number(entry[0]) \
                or not isinstance(entry[1], str):
            raise ValueError(f"signal '{key}' invalide (attendu [poids, libellé])")


def _band(score: int, bands: dict) -> str:
    if score >= bands["high"]:
        return "high"
    if score >= bands["medium"]:
        return "medium"
    return "low"


def _second_opinion(band: str) -> Verdict:
    return {"high": "malicious", "medium": "suspicious", "low": "benign"}[band]


def compute_triage(
    findings: list[StaticFinding],
    *,
    verdict: str,
    network: Optional[list[dict[str, Any]]] = None,
    console: Optional[list[dict[str, Any]]] = None,
    dom: Optional[DomInfo] = None,
    downloads: Sequence[Download] = (),
    yara: Sequence[YaraMatch] = (),
    weights: Optional[dict] = None,
) -> Triage:
    load_err = None
    if weights is None:
        weights, load_err = load_weights()
    dom = dom or DomInfo()
    signals_present = extract_signals(findings, network or [], console or [], dom, downloads, yara)

    sig_weights = weights["signals"]
    base = float(weights["base"])
    contributions: list[TriageSignal] = [
        TriageSignal(key="base", label="base", weight=base, detail="")
    ]
    for key, (present, detail) in signals_present.items():
        if present and key in sig_weights:
            w, label = sig_weights[key][0], sig_weights[key][1]
            contributions.append(TriageSignal(key=key, label=label, weight=float(w), detail=detail))

    if load_err:
        contributions.append(TriageSignal(
            key="weights_load_error", label="poids par défaut (fichier illisible)",
            weight=0.0, detail=load_err[:200]))

    # Décomposition en espace ENTIER : on arrondit chaque contribution une seule
    # fois, on somme les entiers pour `raw`, puis on clampe. L'ajustement de clamp
    # s'applique à la valeur *déjà arrondie* de base, de sorte que les entiers
    # stockés/affichés somment toujours exactement à `score` — même si `base` est
    # demi-entière (l'arrondi bancaire de round(base+delta) ne casse plus rien).
    rounded = [round(c.weight) for c in contributions]
    raw = sum(rounded)
    score = max(0, min(100, raw))
    contributions[0].weight = rounded[0] + (score - raw)

    band = _band(score, weights["bands"])
    second = _second_opinion(band)
    # `agrees_with_rules` = None quand le verdict règles n'est PAS un avis
    # comparable (ex. "unknown" sur une capture en échec) : il n'y a alors rien
    # à (dés)accorder -> pas de badge « diverge » parasite côté UI (qui ne
    # l'affiche que sur `=== false`).
    agrees = (second == verdict) if verdict in ("benign", "suspicious", "malicious") else None
    # tri : base en tête reste informatif ; les signaux par |poids| desc.
    signals_sorted = [contributions[0]] + sorted(
        contributions[1:], key=lambda s: abs(s.weight), reverse=True)
    return Triage(
        score=score, band=band, second_opinion=second,
        agrees_with_rules=agrees,
        signals=signals_sorted, weights_version=str(weights["version"]),
    )
