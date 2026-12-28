# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reconnaître une marque à son logo, et ne l'accuser que si la page se présente sous ce logo."""
from __future__ import annotations

import struct
import zlib

import pytest

from engine.brands import BRANDS
from engine.imposture import IMITATION
from engine.logos import _known, ink, read_png, recognise, shape_of, written
from runner_recon.report import NOTHING_OBSERVED, page_verdict, scan_page

WHITE, GREY = (255, 255, 255), (110, 110, 110)
RED, GREEN, BLUE, YELLOW = (242, 80, 34), (127, 186, 0), (0, 164, 239), (255, 185, 0)
_LOGIN = b"<title>Sign in</title><p>Une page ordinaire</p><form action=/login method=post><input type=password></form>"


def _png(rows, channels=3, filters=lambda y: 0) -> bytes:
    """`rows` : des lignes de couleurs. `filters` : celui de chaque ligne, parmi ceux du format."""
    raw, above = b"", bytes(len(rows[0]) * channels)
    for y, row in enumerate(rows):
        line = bytes(v for colour in row for v in (*colour, 255)[:channels])
        kind, said = filters(y), bytearray()
        for i, value in enumerate(line):
            left, corner = (line[i - channels], above[i - channels]) if i >= channels else (0, 0)
            up = above[i]
            guess = min((left, up, corner), key=lambda v: abs(left + up - corner - v))
            said.append((value - (0, left, up, (left + up) // 2, guess)[kind]) & 255)
        raw, above = raw + bytes([kind]) + said, line

    def chunk(name, data):
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
    size = struct.pack(">IIBBBBB", len(rows[0]), len(rows), 8, {3: 2, 4: 6}[channels], 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", size) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def _squares(colours=(RED, GREEN, BLUE, YELLOW), side=20, name=0, back=WHITE):
    """Quatre carrés, suivis si `name` d'un bloc gris à la place d'un nom."""
    rows = []
    for y in range(-6, 2 * side + 8):
        row = [back] * (2 * side + 14 + name)
        for x in range(2 * side + 2):
            if 0 <= y < 2 * side + 2 and side not in (x, y) and side + 1 not in (x, y):
                row[x + 6] = colours[(x > side) + 2 * (y > side)]
        if name and 8 <= y < 2 * side - 8:
            row[2 * side + 20:-6] = [GREY] * (name - 12)
        rows.append(row)
    return rows


@pytest.mark.parametrize("side", [9, 20, 45])
@pytest.mark.parametrize("name", [0, 90])
@pytest.mark.parametrize("back", [WHITE, (20, 20, 20)])
def test_a_logo_is_recognised_at_any_size_alone_or_before_a_name(side, name, back):
    assert recognise(_png(_squares(side=side, name=name, back=back))) == "Microsoft"


@pytest.mark.parametrize("colours", [(BLUE,) * 4, (GREY,) * 4, (YELLOW, BLUE, GREEN, RED)])
def test_four_squares_of_other_colours_are_only_a_grid(colours):
    assert recognise(_png(_squares(colours))) is None


@pytest.mark.parametrize("channels", [3, 4])
def test_every_way_a_browser_writes_a_line_is_read(channels):
    rows = _squares()
    read = read_png(_png(rows, channels, lambda y: y % 5))
    assert [bytes(row) for row in read.rows] == [bytes(v for c in row for v in (*c, 255)[:channels]) for row in rows]


@pytest.mark.parametrize("png", [
    b"", b"\x89PNG\r\n\x1a\n", _png(_squares())[:60], b"\x89PNG\r\n\x1a\n" + b"\0" * 40, _png([[WHITE] * 40] * 40),
    _png([[WHITE] * 5] * 5), _png([[WHITE] * 600] * 200)])
def test_an_unreadable_or_empty_picture_names_nobody(png):
    assert recognise(png) is None


def test_every_known_shape_belongs_to_a_listed_brand_and_only_to_it():
    names = {brand.name for brand in BRANDS}
    known = _known()
    assert {name for name, _ in known} <= names and all(len(shape.cells) == 256 for _, shape in known)
    # Un logiciel que chacun installe chez soi y montre son logo.
    assert "GitHub" not in {name for name, _ in known}


def test_a_shape_can_be_written_to_be_added():
    ratio, cells = written(shape_of(ink(read_png(_png(_squares())))))
    assert ratio == 1.0 and len(cells) == 256 and {"0", "f"} <= set(cells)


def _judged(logo, address, page=_LOGIN):
    observed = NOTHING_OBSERVED._replace(logo=logo)
    scan = scan_page(page, observed, address)
    return page_verdict(page, scan, observed), [f.context for f in scan.findings if f.rule == IMITATION]


def test_a_password_asked_under_the_logo_of_another_accuses():
    verdict, why = _judged("Microsoft", "https://piege.example/")
    assert verdict == "suspicious" and why == ["montre le logo de Microsoft et demande un mot de passe sur piege.example"]


def test_a_brand_already_named_is_accused_once():
    assert len(_judged("Microsoft", "https://piege.example/", _LOGIN.replace(b"Sign in", b"Microsoft"))[1]) == 1


@pytest.mark.parametrize("logo, address, page", [
    ("Microsoft", "https://login.microsoftonline.com/x", _LOGIN), ("OVHcloud", "https://webmail.mail.ovh.net/", _LOGIN),
    (None, "https://piege.example/", _LOGIN), ("Microsoft", "https://piege.example/", b"<p>Une page ordinaire</p>"),
    ("Microsoft", "", _LOGIN)])
def test_a_logo_at_home_or_without_a_password_accuses_nobody(logo, address, page):
    assert _judged(logo, address, page) == ("benign", [])
