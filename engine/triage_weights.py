# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Poids par défaut du scoreur de triage (engine/triage.py). SEUL point de
réglage des poids/seuils : éditable à la main, versionné en Git. Un jeu calibré
(tools/calibrate_triage.py) a la même forme et remplace celui-ci via
OCULAR_TRIAGE_WEIGHTS. Poids calés sur la logique de engine/verdict.py."""

BUILTIN = {
    "version": "builtin-5",  # builtin-2 : + domaines (RDAP) ; 3 : + téléchargements ; 4 : + marque imitée ; 5 : + certificat refusé
    "base": 5,
    "bands": {"medium": 40, "high": 70},  # score < medium -> low ; >= high -> high
    "signals": {
        # clé -> (poids, libellé FR)
        # 65 = base(5)+65 >= high(70) : un cluster d'obfuscation SEUL (>=2 règles
        # _OBF, même medium) atteint la bande `high` -> 2e avis `malicious`, aligné
        # sur compute_verdict (`len(obf)>=2 -> malicious`). Évite une fausse
        # divergence sur le signal malveillant le plus fort ; le 2e avis garde sa
        # liberté de diverger sur les signaux plus faibles. Poids provisoire (la
        # calibration l'ajustera avec les données).
        "obfuscation_cluster":   (65.0, "Cluster d'obfuscation/exécution"),
        # Le 2e avis suit le poids que la règle YARA se donne : 5+65 -> high, 5+35 -> medium.
        "yara_malicious":        (65.0, "Règle YARA : malveillant"),
        "yara_suspicious":       (35.0, "Règle YARA : suspect"),
        "obfuscation_single":    (18.0, "Obfuscation isolée"),
        "cred_and_urgency":      (25.0, "Identifiants + langage d'urgence"),
        "cred_external_form":    (22.0, "Identifiants postés vers un domaine externe"),
        "brand_imitation":       (35.0, "Marque imitée"),     # 5+35 -> medium : 2e avis « suspicious »
        "untrusted_certificate": (35.0, "Certificat refusé par le navigateur"),
        "external_form":         (10.0, "Formulaire vers action externe"),
        "mailto_exfil":          (12.0, "Exfiltration par mailto:"),
        "high_severity_finding": (15.0, "Finding de sévérité haute"),
        "many_third_parties":    (8.0,  "Nombreux tiers réseau"),
        "console_errors":        (4.0,  "Erreurs console"),
        "redirect_chain":        (6.0,  "Chaîne de redirections"),
        # Signaux de domaines (engine/domain_intel.py, RDAP). 30 : un domaine
        # de moins de `YOUNG_DOMAIN_DAYS` dans la chaîne fait passer une page
        # par ailleurs muette (base 5 + redirections 6 + inter-domaines 4 + 30
        # = 45) en bande `medium` — c'est le
        # profil type d'un lien de phishing qui rebondit vers la marque imitée.
        "young_domain":          (30.0, "Domaine récent"),
        "registrant_mismatch":   (10.0, "Titulaires différents dans la chaîne"),
        "cross_domain_redirect": (4.0,  "Redirection inter-domaines"),
        # Téléchargements (runner_recon/observe.py). 35 et 40 : un exécutable
        # livré par l'URL soumise (5+35 = 40), ou un fichier fabriqué dans la
        # page, suffit à lui seul à atteindre `medium` — à regarder, sans
        # conclure : un éditeur légitime sert aussi des installateurs.
        "executable_download":   (35.0, "Exécutable téléchargé"),
        "html_smuggling":        (40.0, "Fichier fabriqué dans la page (HTML smuggling)"),
        "auto_download":         (15.0, "Téléchargement déclenché sans clic"),
    },
}

# Seuil (nombre d'hôtes réseau distincts) au-delà duquel `many_third_parties`
# se déclenche. Ici (pas dans BUILTIN) car c'est un paramètre d'extraction, pas
# un poids calibrable.
MANY_THIRD_PARTIES_THRESHOLD = 10

# Âge (jours) sous lequel un domaine de la chaîne est « récent ». 30 j : la
# plupart des domaines de phishing servent dans le mois qui suit leur achat.
YOUNG_DOMAIN_DAYS = 30
