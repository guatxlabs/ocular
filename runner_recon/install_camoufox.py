# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Installe UNE version désignée du navigateur Camoufox, vérifiée par sha256.

Exécuté au build de l'image recon, à la place de `camoufox fetch` qui installe
la dernière version parue (cf. runner_recon/Dockerfile).

usage : install_camoufox.py <version> <release> <sha256> <répertoire>"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import urllib.request
import zipfile

_URL = ("https://github.com/daijro/camoucat/releases/download/"
        "v{version}-{release}/camoufox-{version}-{release}-lin.x86_64.zip")
# Cf. runner_recon/Dockerfile pour la raison de chaque exclusion.
_SKIPPED = ("addons/", "fonts/M/", "fonts/MW/", "fonts/W/")


def wanted(name: str) -> bool:
    return not name.startswith(_SKIPPED)


def main(version: str, release: str, sha256: str, dest: str) -> None:
    url = _URL.format(version=version, release=release)
    digest = hashlib.sha256()
    with tempfile.TemporaryFile() as archive:
        with urllib.request.urlopen(url, timeout=60) as resp:
            while chunk := resp.read(1 << 20):
                digest.update(chunk)
                archive.write(chunk)
        if digest.hexdigest() != sha256:
            sys.exit(f"FATAL camoufox : sha256 attendu={sha256} obtenu={digest.hexdigest()}")
        os.makedirs(dest, exist_ok=True)
        with zipfile.ZipFile(archive) as z:
            z.extractall(dest, members=[n for n in z.namelist() if wanted(n)])
    # `zipfile` ne restaure pas les droits d'exécution ; l'installeur amont pose
    # le même mode uniforme.
    for root, dirs, files in os.walk(dest):
        for name in dirs + files:
            os.chmod(os.path.join(root, name), 0o755)
    # Lu par la bibliothèque au lancement (contrôle de compatibilité).
    with open(os.path.join(dest, "version.json"), "w", encoding="utf-8") as fh:
        json.dump({"version": version, "release": release}, fh)
    if not shutil.which(os.path.join(dest, "camoufox-bin")):
        sys.exit("FATAL camoufox : camoufox-bin absent ou non exécutable après extraction")
    print(f"camoufox {version}-{release} installé, sha256 vérifié")


if __name__ == "__main__":
    main(*sys.argv[1:5])
