# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Identification d'un fichier téléchargé, SANS l'ouvrir : signature binaire des
premiers octets, et extension. Fonctions pures, testables hors navigateur."""
from __future__ import annotations

import hashlib
import os
from typing import NamedTuple, Optional

_CHUNK = 1 << 20
# Assez pour la signature ISO 9660, à l'octet 0x8001.
_HEAD_BYTES = 0x8001 + 5

# (décalage, signature, type, exécutable). Première correspondance retenue.
_SIGNATURES: tuple[tuple[int, bytes, str, bool], ...] = (
    (0, b"MZ", "pe", True),
    (0, b"\x7fELF", "elf", True),
    (0, b"\xcf\xfa\xed\xfe", "macho", True),
    (0, b"\xca\xfe\xba\xbe", "macho-or-class", True),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00", "lnk", True),
    (0, b"#!", "script", True),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", False),   # .doc/.xls/.msi : l'extension tranche
    (0, b"PK\x03\x04", "zip", False),                        # .docx/.jar/.apk/.zip : idem
    (0, b"Rar!\x1a\x07", "rar", False),
    (0, b"7z\xbc\xaf\x27\x1c", "7z", False),
    (0, b"\x1f\x8b", "gzip", False),
    (0, b"MSCF", "cab", False),
    (0, b"%PDF-", "pdf", False),
    (0, b"\x89PNG\r\n\x1a\n", "png", False),
    (0, b"\xff\xd8\xff", "jpeg", False),
    (0x8001, b"CD001", "iso", True),                         # monté d'un double-clic
)

# Extensions que le système EXÉCUTE ou INTERPRÈTE au double-clic. Les types
# texte (.js, .hta, .ps1…) n'ont pas de signature : seule l'extension les trahit.
# Les formats Office à macros y sont ; les archives simples n'y sont pas.
_EXECUTABLE_EXT = frozenset(
    "exe msi msix msixbundle appx appxbundle scr com pif cpl dll bat cmd ps1 psm1 vbs vbe js jse "
    "wsf wsh hta lnk url jar jnlp reg iso img vhd vhdx apk xapk dmg pkg app command sh run deb rpm "
    "appimage desktop docm dotm xlsm xltm xlam xll pptm ppam one chm msc application".split()
)
_HTML_MARKS = (b"<!doctype html", b"<html", b"<script", b"<svg")


class Identity(NamedTuple):
    kind: str
    executable: bool


def identify(head: bytes, filename: str) -> Identity:
    """Type d'après la signature, exécutabilité d'après la signature OU
    l'extension : un `.exe` renommé `.pdf` et un `.js` sans signature doivent
    ressortir tous les deux."""
    kind, executable = "unknown", False
    for offset, magic, name, runs in _SIGNATURES:
        if head[offset:offset + len(magic)] == magic:
            kind, executable = name, runs
            break
    else:
        if head[:512].lstrip().lower().startswith(_HTML_MARKS):
            kind = "html"
    # Windows ignore points et espaces de fin : « facture.exe. » s'exécute.
    ext = os.path.splitext(filename.rstrip(". ").lower())[1].lstrip(".")
    return Identity(kind, executable or ext in _EXECUTABLE_EXT)


def fingerprint(path: str, filename: str) -> tuple[str, int, Identity]:
    """`(sha256, taille, identité)` du fichier, lu par blocs (jamais entier en
    mémoire)."""
    digest, size, head = hashlib.sha256(), 0, b""
    with open(path, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            if not head:
                head = chunk[:_HEAD_BYTES]
            digest.update(chunk)
            size += len(chunk)
    return "sha256:" + digest.hexdigest(), size, identify(head, filename)


def is_smuggled(url: Optional[str]) -> bool:
    return (url or "").lower().startswith(("blob:", "data:"))
