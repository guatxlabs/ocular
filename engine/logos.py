# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reconnaître le logo d'une marque dans une petite image de la page, par sa forme.

Les formes de `logo_shapes.json` viennent de dessins publiés en CC0 (simple-icons 9.0.0, SVG Logos
1.2.21). `python3 -m engine.logos logo.png` écrit celle d'une image, pour en ajouter une.

MESURÉ sur 36 455 icônes et logos libres : à 0,94, aucune icône n'est prise pour une marque, sauf les
quatre carrés de Microsoft, qui sont aussi l'icône d'une grille. Leurs couleurs tranchent."""
from __future__ import annotations

import json
import math
import struct
import sys
import zlib
from collections.abc import Sequence
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple, Optional

SIDE = 16                       # cases par côté
_ALIKE = 0.94
_RATIO = 0.12                   # écart toléré entre deux proportions, en logarithme
_GAP = 0.1                      # vide, en part de la hauteur, entre un symbole et le nom qui le suit
_MAX_PIXELS = 480 * 200
_FAR = 60                       # écart de couleur au-delà duquel un point n'est plus du fond
_CHANNELS = {2: 3, 6: 4}


class Picture(NamedTuple):
    width: int
    height: int
    channels: int
    rows: list[bytearray]


class Shape(NamedTuple):
    ratio: float                # largeur / hauteur
    cells: tuple[float, ...]    # part d'encre de chaque case, centrée et de norme 1


def read_png(png: bytes) -> Optional[Picture]:
    """Celui d'un navigateur : 8 bits par couleur, non entrelacé. Tout autre rend `None`."""
    if png[:8] != b"\x89PNG\r\n\x1a\n" or len(png) < 33:
        return None
    width, height, depth, kind, _, _, laced = struct.unpack(">IIBBBBB", png[16:29])
    channels = _CHANNELS.get(kind, 0)
    if depth != 8 or laced or not channels or not 0 < width * height <= _MAX_PIXELS:
        return None
    at, data = 8, b""
    while at + 8 <= len(png):
        size, name = struct.unpack(">I4s", png[at:at + 8])
        data += png[at + 8:at + 8 + size] if name == b"IDAT" else b""
        at += size + 12
    stride = width * channels
    try:
        raw = zlib.decompressobj().decompress(data, (stride + 1) * height)
    except zlib.error:
        return None
    if len(raw) != (stride + 1) * height:
        return None
    rows, above = [], bytearray(stride)
    for y in range(height):
        start = y * (stride + 1)
        row = bytearray(raw[start + 1:start + 1 + stride])
        _unfilter(raw[start], row, above, channels)
        rows.append(row)
        above = row
    return Picture(width, height, channels, rows)


def _unfilter(kind: int, row: bytearray, above: bytearray, step: int) -> None:
    if kind == 1:
        for i in range(step, len(row)):
            row[i] = (row[i] + row[i - step]) & 255
    elif kind == 2:
        for i, up in enumerate(above):
            row[i] = (row[i] + up) & 255
    elif kind == 3:
        for i, up in enumerate(above):
            row[i] = (row[i] + ((row[i - step] if i >= step else 0) + up) // 2) & 255
    elif kind == 4:
        for i, up in enumerate(above):
            left, corner = (row[i - step], above[i - step]) if i >= step else (0, 0)
            guess = left + up - corner
            a, b, c = abs(guess - left), abs(guess - up), abs(guess - corner)
            row[i] = (row[i] + (left if a <= b and a <= c else up if b <= c else corner)) & 255


def ink(picture: Picture) -> list[bytearray]:
    """1 où un point se détache du fond, qui est la couleur la plus fréquente du bord."""
    step, last = picture.channels, picture.width - 1
    edge = [bytes(row[x * step:x * step + 3]) for row in picture.rows for x in (0, last)]
    for row in (picture.rows[0], picture.rows[-1]):
        edge += [bytes(row[i:i + 3]) for i in range(0, len(row), step)]
    red, green, blue = max(set(edge), key=edge.count)
    return [bytearray(abs(r - red) + abs(g - green) + abs(b - blue) > _FAR
                      for r, g, b in zip(row[::step], row[1::step], row[2::step])) for row in picture.rows]


def shape_of(marks: Sequence[bytearray], right: Optional[int] = None) -> Optional[Shape]:
    """La forme de l'encre avant une colonne, ramenée à `SIDE` x `SIDE` quelles que soient ses dimensions."""
    lines = [row[:right] for row in marks]
    tall = [y for y, row in enumerate(lines) if any(row)]
    if not tall:
        return None
    lines = lines[tall[0]:tall[-1] + 1]
    wide = [x for x, column in enumerate(zip(*lines)) if any(column)]
    lines = [row[wide[0]:wide[-1] + 1] for row in lines]
    height, width = len(lines), len(lines[0])
    if height < 8 or width < 8:
        return None
    # Sommes cumulées : chaque case est la moyenne exacte de sa part de l'image, bords partagés compris.
    across = [_shares(row, SIDE) for row in lines]
    cells = [cell for column in zip(*(_shares(column, SIDE) for column in zip(*across))) for cell in column]
    return _centred(width / height, cells)


def _centred(ratio: float, cells: Sequence[float]) -> Optional[Shape]:
    mean = sum(cells) / len(cells)
    norm = math.sqrt(sum((c - mean) ** 2 for c in cells))
    return Shape(ratio, tuple((c - mean) / norm for c in cells)) if norm > 1e-6 else None


def written(shape: Shape) -> list:
    """Telle que `logo_shapes.json` la garde : seize niveaux par case."""
    low, high = min(shape.cells), max(shape.cells)
    return [round(shape.ratio, 3), "".join(f"{round(15 * (c - low) / (high - low)):x}" for c in shape.cells)]


def _shares(values: Sequence[float], parts: int) -> list[float]:
    size = len(values)
    total, sums = 0.0, [0.0]
    for value in values:
        total += value
        sums.append(total)

    def until(at: float) -> float:
        whole = min(int(at), size)
        return sums[whole] + (at - whole) * (values[whole] if whole < size else 0)

    bounds = [until(i * size / parts) for i in range(parts + 1)]
    return [(high - low) * parts / size for low, high in zip(bounds, bounds[1:])]


def likeness(one: Shape, other: Shape) -> float:
    """1 : la même forme."""
    return sum(a * b for a, b in zip(one.cells, other.cells))


def _symbol_end(marks: Sequence[bytearray]) -> Optional[int]:
    """Où finit le symbole d'un logo suivi de son nom, s'il en a un."""
    tall = [y for y, row in enumerate(marks) if any(row)]
    height = tall[-1] - tall[0] + 1 if tall else 0
    inked = [any(column) for column in zip(*marks)]
    start = next((x for x, full in enumerate(inked) if full), len(inked))
    empty = 0
    for x in range(start, len(inked)):
        empty = 0 if inked[x] else empty + 1
        # Un vide plus tôt sépare les morceaux du symbole.
        if empty > _GAP * height and x - empty - start >= 0.5 * height:
            return x if any(inked[x:]) else None
    return None


def _four_colours(picture: Picture, marks: Sequence[bytearray], right: Optional[int]) -> bool:
    """Rouge, vert, bleu, jaune : chacun son coin."""
    spots = [(x, y) for y, row in enumerate(marks) for x, full in enumerate(row[:right]) if full]
    middle = (min(x for x, _ in spots) + max(x for x, _ in spots)) / 2, (min(y for _, y in spots) + max(y for _, y in spots)) / 2
    sums = {corner: [0, 0, 0] for corner in ((False, False), (True, False), (False, True), (True, True))}
    for x, y in spots:
        at = x * picture.channels
        total = sums[x > middle[0], y > middle[1]]
        for i in range(3):
            total[i] += picture.rows[y][at + i]
    red, green, blue, yellow = sums.values()
    return (red[0] > 1.5 * max(red[1:]) and green[1] > 1.3 * max(green[0], green[2]) and blue[2] > 1.3 * max(blue[:2])
            and min(yellow[:2]) > 1.5 * yellow[2])


@lru_cache(maxsize=1)
def _known() -> tuple[tuple[str, Shape], ...]:
    listed = json.loads(Path(__file__).with_name("logo_shapes.json").read_text("utf-8"))
    return tuple((name, _centred(ratio, [int(c, 16) for c in cells])) for name, shapes in listed.items() for ratio, cells in shapes)


def recognise(png: bytes) -> Optional[str]:
    """Le nom (cf. `engine.brands`) de la marque dont l'image est le logo, seul ou suivi de son nom."""
    picture = read_png(png)
    if picture is None:
        return None
    marks = ink(picture)
    for right in dict.fromkeys((None, _symbol_end(marks))):
        shape = shape_of(marks, right)
        if shape is None:
            continue
        name, likest = max(((name, likeness(shape, known)) for name, known in _known()
                            if abs(math.log(shape.ratio / known.ratio)) < _RATIO), key=lambda found: found[1], default=("", 0.0))
        if likest >= _ALIKE and (name != "Microsoft" or shape.ratio > 2 or _four_colours(picture, marks, right)):
            return name
    return None


if __name__ == "__main__":
    image = read_png(Path(sys.argv[1]).read_bytes())
    found = shape_of(ink(image)) if image else None
    print(json.dumps(written(found)) if found else "image illisible : PNG de 8 bits par couleur, 480 x 200 au plus")
