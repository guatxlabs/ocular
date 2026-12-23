# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Règles YARA sur ce qu'une page montre et remet : documents, scripts, fichiers.

Le balayage a lieu DANS le conteneur jetable : un fichier n'en sort toujours pas. Le moteur
est `yara-x`, écrit en Rust, parce qu'il lit du contenu hostile.

Deux jeux de règles : celui d'Ocular (`engine/yara/`), et celui de l'exploitant, monté en
lecture seule. Une règle dit son poids par `meta: verdict = "info" | "suspicious" |
"malicious"` ; une règle de l'exploitant qui n'en dit rien vaut `suspicious`.

Pendant un balayage, Python est arrêté : la durée est bornée par contenu et par page. Ce qui
n'a pas été examiné est compté, jamais tu."""
from __future__ import annotations

import argparse
import contextlib
import functools
import os
import shutil
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal, NamedTuple, Optional, get_args

from engine.result import YaraLevel, YaraMatch, YaraReport
from ocular_logging import get_logger

log = get_logger("yara")

Content = Literal["document", "script", "download"]

BUILTIN_DIR = Path(__file__).parent / "yara"
_LOCAL_DIR = "/yara-rules"        # où `sandbox` monte les règles de l'exploitant
_RULESETS = ("ocular", "local")
_SUFFIXES = (".yar", ".yara")
_MAX_RULES_BYTES = 64 * 1024 * 1024
MAX_MATCHES = 100
BUDGET_S = 3.0      # par jeu et par nature : des scripts coûteux n'empêchent pas de lire un fichier
_MAX_FILE_BYTES = 64 * 1024 * 1024       # le moteur charge le fichier en mémoire
_TAIL_BYTES = 4 * 1024 * 1024
_SCAN_TIMEOUT_S = 2      # le moteur compte en tics : entre 1 et 2 s. À 1, il abandonne au hasard
_MAX_DESCRIPTION = 300
_LEVELS: tuple[YaraLevel, ...] = get_args(YaraLevel)
# `filename`, `filepath`, `extension`, `filetype`, `owner` : noms que beaucoup de règles
# publiées supposent définis. `content` est propre à Ocular.
_GLOBALS = ("content", "filename", "filepath", "extension", "filetype", "owner")


class RuleSet(NamedTuple):
    """Les deux jeux sont balayés l'un après l'autre : une règle lente de l'exploitant ne
    fait pas perdre ce que celles d'Ocular reconnaissent."""
    rules: dict[str, Any]     # `ocular`, `local` -> `yara_x.Rules`
    count: int = 0        # règles privées comprises
    ignored: int = 0      # erreurs : une règle fausse, un fichier illisible, un `include`
    problems: tuple[str, ...] = ()


def _engine() -> Any:
    try:
        import yara_x
    except ImportError:
        return None
    return yara_x


def _rule_files(directory: Path) -> list[Path]:
    return sorted(p for p in directory.rglob("*") if p.suffix.lower() in _SUFFIXES and p.is_file())


def _compile(paths: list[Path]) -> tuple[Any, tuple[str, ...]]:
    """Chaque fichier a son espace de noms : deux jeux publiés peuvent nommer une règle
    pareil. Une règle fausse n'emporte qu'elle-même."""
    engine = _engine()
    if engine is None:
        return None, ("moteur yara-x absent",)
    compiler = engine.Compiler()
    compiler.enable_includes(False)       # une règle n'a pas à lire le disque
    for name in _GLOBALS:
        compiler.define_global(name, "")
    problems, room, known = [], _MAX_RULES_BYTES, 0
    for number, path in enumerate(paths):
        try:
            room -= path.stat().st_size
            if room < 0:
                raise OSError("trop de règles, fichier non lu")
            text = path.read_text("utf-8", "replace")
        except OSError as exc:
            problems.append(f"{path.name} : {exc}")
            continue
        compiler.new_namespace(str(number))
        # L'erreur n'annule que la règle fausse : les autres du fichier sont gardées.
        with contextlib.suppress(engine.CompileError):
            compiler.add_source(text)
        errors = compiler.errors()
        problems += [f"{path.name}, ligne {e.get('line')} : {e.get('title')}" for e in errors[known:]]
        known = len(errors)
    return compiler.build(), tuple(problems)


@functools.lru_cache(maxsize=1)
def load_rules() -> RuleSet:
    local = Path(os.environ.get("OCULAR_YARA_RULES_DIR", "").strip() or _LOCAL_DIR)
    rules, problems = {}, []
    for name, directory in zip(_RULESETS, (BUILTIN_DIR, local)):
        compiled, refused = _compile(_rule_files(directory))
        problems += refused
        if compiled is not None:
            rules[name] = compiled
    for problem in problems[:20]:
        log.warning("yara rule skipped: %s", problem)
    return RuleSet(rules, sum(1 for compiled in rules.values() for _ in compiled), len(problems), tuple(problems))


class YaraScan:
    """Balayages d'une page, sous un budget de temps commun."""

    def __init__(self) -> None:
        self._lock = threading.Lock()       # les scripts sont lus depuis plusieurs threads
        self._matches: dict[tuple[str, ...], YaraMatch] = {}
        self._unscanned = self._dropped = 0
        self._exhausted = False
        self.renew()
        load_rules()       # maintenant, pas pendant que la page s'exécute

    def renew(self) -> None:
        self._left = {(ruleset, content): BUDGET_S for ruleset in _RULESETS for content in get_args(Content)}

    def read(self, data: bytes, *, content: Content, source: str, sha256: Optional[str] = None) -> None:
        self._scan(lambda scanner: scanner.scan(data), content, source, sha256)

    def read_file(self, path: str, *, filename: str, source: str, sha256: Optional[str] = None) -> None:
        """D'un fichier énorme, seuls le début et la fin sont lus : c'est là que sont sa
        signature et la table d'une archive. Le grossir n'est pas un moyen d'être innocenté."""
        def run(scanner: Any) -> Any:
            if os.path.getsize(path) <= _MAX_FILE_BYTES:
                return scanner.scan_file(path)
            with open(path, "rb") as file:
                head = file.read(_MAX_FILE_BYTES - _TAIL_BYTES)
                file.seek(-_TAIL_BYTES, os.SEEK_END)
                return scanner.scan(head + file.read())
        with contextlib.suppress(OSError), self._lock:
            if os.path.getsize(path) > _MAX_FILE_BYTES:
                self._unscanned += 1
                self._exhausted = True
        self._scan(run, "download", source, sha256, filename)

    def skip(self) -> None:
        """Un fichier ou un script abandonné avant d'avoir été lu : le noyer, l'alourdir ou le
        faire traîner n'est pas un moyen d'être innocenté."""
        with self._lock:
            self._unscanned += 1
            self._exhausted = True

    def fork(self) -> YaraScan:
        """Les mêmes reconnaissances, un budget neuf : une session se lit plusieurs fois."""
        copy = YaraScan()
        with self._lock:
            copy._matches = dict(self._matches)
            copy._unscanned, copy._dropped, copy._exhausted = self._unscanned, self._dropped, self._exhausted
        return copy

    def report(self) -> YaraReport:
        with self._lock:
            loaded = load_rules()
            return YaraReport(
                rules=loaded.count, ignored=loaded.ignored, unscanned=self._unscanned, exhausted=self._exhausted,
                dropped=self._dropped,
                matches=[m.model_copy() for m in sorted(self._matches.values(), key=_severity, reverse=True)])

    def _scan(self, run: Callable[[Any], Any], content: Content, source: str,
              sha256: Optional[str], filename: str = "") -> None:
        known = {"content": content, "filename": filename, "filepath": filename,
                 "extension": os.path.splitext(filename.rstrip(". "))[1].lower()}
        with self._lock:
            rules, complete = load_rules().rules, True
            for ruleset, compiled in rules.items():
                read = self._left[ruleset, content] > 0 and self._scan_with(compiled, ruleset, run, known, source, sha256)
                complete &= read
                self._exhausted |= not read and ruleset == "ocular"
            self._unscanned += not (rules and complete)

    def _scan_with(self, rules: Any, ruleset: str, run: Callable[[Any], Any], known: dict[str, str],
                   source: str, sha256: Optional[str]) -> bool:
        started = time.monotonic()
        try:
            # Un par balayage : il ne se partage pas entre threads, et ne coûte rien.
            scanner = _engine().Scanner(rules)
            scanner.fast_scan(True)
            scanner.set_timeout(_SCAN_TIMEOUT_S)
            for name, value in known.items():
                scanner.set_global(name, value)
            for rule in run(scanner).matching_rules:
                self._keep(_match(rule, ruleset, known["content"], source, sha256))
            return True
        except Exception as exc:  # noqa: BLE001 - délai dépassé, fichier disparu
            log.warning("yara scan incomplete ruleset=%s content=%s err=%s", ruleset, known["content"], type(exc).__name__)
            return False
        finally:
            self._left[ruleset, known["content"]] -= time.monotonic() - started

    def _keep(self, match: YaraMatch) -> None:
        """Au-delà du plafond, la moins grave cède sa place : une page ne noie pas une
        détection sous des anodines."""
        key = (match.ruleset, match.rule, match.content, match.source)
        if key in self._matches:
            return
        self._matches[key] = match
        if len(self._matches) > MAX_MATCHES:
            self._dropped += 1
            del self._matches[min(self._matches, key=lambda k: _severity(self._matches[k]))]


def _severity(match: YaraMatch) -> int:
    return _LEVELS.index(match.level)


def _match(rule: Any, ruleset: Any, content: Any, source: str, sha256: Optional[str]) -> YaraMatch:
    meta = dict(rule.metadata)
    level = meta.get("verdict")
    return YaraMatch(
        rule=rule.identifier, ruleset=ruleset,
        level=level if level in _LEVELS else "suspicious",
        description=str(meta.get("description") or "")[:_MAX_DESCRIPTION],
        content=content, source=source, sha256=sha256)


def install(source: str, target: str) -> int:
    """Remplace les règles de l'exploitant par celles de `source`, après les avoir
    compilées. Aucune règle valable : rien n'est touché."""
    files, out = _rule_files(Path(source)), Path(target)
    compiled, problems = _compile(files)
    count = sum(1 for _ in compiled or ())
    for problem in problems:
        print(f"ignoré : {problem}")
    if not count:
        print("Aucune règle valable : les règles en place sont conservées.")
        return 1
    previous = list(out.iterdir())
    staging = out / ".nouvelles"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir()
    names = set()
    for number, path in enumerate(files):
        new = staging / f"{number:05d}-{path.name}"
        shutil.copyfile(path, new)
        new.chmod(0o444)
        names.add(new.name)
    # Les nouvelles d'abord : une capture qui démarre maintenant ne se retrouve pas sans règle.
    for name in names:
        (staging / name).rename(out / name)
    for old in previous:
        if old.suffix.lower() in _SUFFIXES and old.name not in names:
            old.unlink()
    staging.rmdir()
    print(f"{count} règles installées depuis {len(files)} fichiers, {len(problems)} problèmes.")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Installe des règles YARA pour les captures.")
    parser.add_argument("source")
    parser.add_argument("target")
    sys.exit(install(**vars(parser.parse_args())))
