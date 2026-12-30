# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from typing import Optional

_SCHEMA = """
CREATE TABLE IF NOT EXISTS saved_analysis (
  id INTEGER PRIMARY KEY,
  input_hash TEXT NOT NULL UNIQUE,
  input_kind TEXT NOT NULL,
  job_id TEXT,
  verdict TEXT,
  label TEXT,
  result_json TEXT NOT NULL,
  saved_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS saved_artifact (
  saved_id INTEGER NOT NULL REFERENCES saved_analysis(id) ON DELETE CASCADE,
  ref TEXT NOT NULL,
  bytes BLOB NOT NULL,
  PRIMARY KEY (saved_id, ref)
);
"""


# Colonnes ajoutées après le schéma initial (Phase 3e). Ajoutées via ALTER TABLE
# idempotent dans connect() : couvre à la fois les bases neuves (le CREATE TABLE
# IF NOT EXISTS reste minimal) et les bases existantes créées à l'ancien schéma.
_NEW_COLUMNS = [
    ("saved_by", "TEXT"),
    ("turnstile_solved", "INTEGER"),
    ("analyst_verdict", "TEXT"),
    ("analyst", "TEXT"),
    ("analyst_at", "TEXT"),
    ("analyst_note", "TEXT"),
    ("triage_score", "INTEGER"),
    ("triage_band", "TEXT"),
]

_ANALYST_VERDICTS = {"legitimate", "suspicious", "malicious"}


def _migrate(conn: sqlite3.Connection) -> None:
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(saved_analysis)")}
    for name, col_type in _NEW_COLUMNS:
        if name not in existing:
            try:
                conn.execute(f"ALTER TABLE saved_analysis ADD COLUMN {name} {col_type}")
            except sqlite3.OperationalError:
                # course au 1er upgrade sous accès concurrents : une autre connexion
                # a déjà ajouté la colonne entre notre PRAGMA et cet ALTER
                # (« duplicate column name »). Idempotent -> on ignore.
                pass
    # Index UNIQUE partiel sur `label` : garantit l'unicité du nom au niveau BASE
    # (le SELECT de `save()` seul était un TOCTOU sous écrivains concurrents).
    # `WHERE label IS NOT NULL` : plusieurs sauvegardes sans nom OK.
    # try/except : si une base existante contient déjà des doublons (créés avant
    # cet index), on n'échoue pas le démarrage — le SELECT reste le filet.
    try:
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_saved_label "
            "ON saved_analysis(label) WHERE label IS NOT NULL AND label != ''"
        )
    except sqlite3.IntegrityError:
        pass
    conn.commit()


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(_SCHEMA)
    _migrate(conn)
    return conn


def connect_readonly(path: str) -> sqlite3.Connection:
    """Connexion LECTURE SEULE (`mode=ro`) : ne crée pas la base et ne migre
    PAS le schéma (contrairement à `connect()`, qui exécute `_SCHEMA` + `_migrate`
    donc peut écrire). Utilisée par la calibration hors-ligne
    (`tools/calibrate_triage.py`) pour garantir qu'analyser la base des
    sauvegardes ne la mute jamais — toute tentative d'écriture lève
    `sqlite3.OperationalError` (« attempt to write a readonly database »). La
    base DOIT exister (mode=ro ne la crée pas)."""
    # pathname2url échappe ?/#/% dans le chemin -> pas d'injection de paramètres
    # d'URI (le chemin vient de --db, arg opérateur, mais on reste robuste).
    from urllib.request import pathname2url
    conn = sqlite3.connect(f"file:{pathname2url(path)}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


class DuplicateLabelError(ValueError):
    """Levée quand un `label` (nom) non vide est déjà utilisé par une sauvegarde
    portant un `input_hash` différent. Le re-save du MÊME `input_hash` (UPSERT)
    n'est jamais bloqué, même avec un label identique."""


class NotYoursError(ValueError):
    """La même page est déjà sauvegardée par un autre : la remplacer effacerait son
    travail, verdict et note compris."""


def refs_of(result: dict) -> list[str]:
    refs: list[str] = []
    for s in result.get("screenshots", []) or []:
        if s.get("image_ref"):
            refs.append(s["image_ref"])
    for st in result.get("dynamic_steps", []) or []:
        if st.get("screenshot_ref"):
            refs.append(st["screenshot_ref"])
    art = result.get("artifacts") or {}
    for k in ("dom_html_ref", "har_ref"):
        if art.get(k):
            refs.append(art[k])
    return list(dict.fromkeys(refs))  # dédup en gardant l'ordre


def save(
    conn: sqlite3.Connection,
    result: dict,
    blobs: dict,
    label: Optional[str],
    now_iso: str,
    saved_by: Optional[str] = None,
    may_replace: Callable[[dict], bool] = lambda meta: True,
) -> int:
    """Une seule sauvegarde par page : la nouvelle remplace l'ancienne, si `may_replace`
    l'accepte."""
    input_hash = result["input_hash"]
    kind = "url" if result.get("profile") == "capture" else "html"
    stealth = result.get("stealth")
    # Tri-état préservé jusqu'en base : True->1 (résolu), False->0 (challenge non
    # résolu), None->NULL (aucun challenge / N.A.). Un `stealth` présent avec
    # turnstile_solved=None (session interactive sans Turnstile, analyse HTML)
    # donne donc NULL — pas 0 — pour ne PAS afficher « Turnstile non passé ».
    _ts = (stealth or {}).get("turnstile_solved") if stealth is not None else None
    turnstile_solved = None if _ts is None else (1 if _ts else 0)
    triage = result.get("triage") or {}
    triage_score = triage.get("score")
    triage_band = triage.get("band")
    with conn:  # transaction atomique
        conn.execute("BEGIN IMMEDIATE")      # dès la lecture : personne n'écrit entre les deux
        existing = get_by_hash(conn, input_hash)
        if existing and not may_replace(existing):
            raise NotYoursError(input_hash)
        if label:
            # unicité du nom : un label non vide ne peut pas être réutilisé par un
            # input_hash différent. Vérifié DANS la transaction (pas de round-trip
            # séparé) pour éviter un TOCTOU entre le check et l'INSERT ci-dessous ;
            # le re-save du MÊME input_hash (UPSERT) est explicitement exclu.
            dup = conn.execute(
                "SELECT 1 FROM saved_analysis WHERE label = ? AND input_hash != ?",
                (label, input_hash),
            ).fetchone()
            if dup:
                raise DuplicateLabelError(f"label déjà utilisé: {label!r}")
        conn.execute("DELETE FROM saved_analysis WHERE input_hash = ?", (input_hash,))  # UPSERT
        try:
            cur = conn.execute(
                "INSERT INTO saved_analysis"
                " (input_hash, input_kind, job_id, verdict, label, result_json, saved_at,"
                "  saved_by, turnstile_solved, triage_score, triage_band)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (input_hash, kind, result.get("job_id"), result.get("verdict"),
                 label, json.dumps(result), now_iso, saved_by, turnstile_solved,
                 triage_score, triage_band),
            )
        except sqlite3.IntegrityError as exc:
            # filet atomique contre la course perdue par le SELECT ci-dessus :
            # l'index UNIQUE sur `label` rejette un nom déjà pris (input_hash A
            # déjà supprimé, donc seule la collision de label est possible ici).
            raise DuplicateLabelError(f"label déjà utilisé: {label!r}") from exc
        sid = cur.lastrowid
        for ref in refs_of(result):
            if ref in blobs:
                conn.execute(
                    "INSERT INTO saved_artifact (saved_id, ref, bytes) VALUES (?,?,?)",
                    (sid, ref, sqlite3.Binary(blobs[ref])),
                )
    return sid


_META_COLUMNS = (
    "id, input_hash, verdict, label, saved_at, saved_by, turnstile_solved,"
    " analyst_verdict, analyst, analyst_at, triage_score, triage_band"
)


def get_by_hash(conn, input_hash: str) -> Optional[dict]:
    row = conn.execute(
        f"SELECT {_META_COLUMNS} FROM saved_analysis WHERE input_hash = ?",
        (input_hash,),
    ).fetchone()
    return dict(row) if row else None


def get_result(conn, sid: int) -> Optional[dict]:
    row = conn.execute("SELECT result_json FROM saved_analysis WHERE id = ?", (sid,)).fetchone()
    return json.loads(row["result_json"]) if row else None


def get_meta(conn, sid: int) -> Optional[dict]:
    row = conn.execute(
        f"SELECT {_META_COLUMNS}, analyst_note FROM saved_analysis WHERE id = ?",
        (sid,),
    ).fetchone()
    return dict(row) if row else None


def set_analyst_verdict(
    conn: sqlite3.Connection,
    sid: int,
    analyst_verdict: str,
    analyst: Optional[str],
    analyst_at: str,
    note: Optional[str] = None,
) -> bool:
    if analyst_verdict not in _ANALYST_VERDICTS:
        raise ValueError(f"analyst_verdict invalide: {analyst_verdict!r}")
    if note is not None:
        note = note[:2000]
    with conn:
        cur = conn.execute(
            "UPDATE saved_analysis SET analyst_verdict=?, analyst=?, analyst_at=?, analyst_note=? WHERE id=?",
            (analyst_verdict, analyst, analyst_at, note, sid),
        )
    return cur.rowcount > 0


_SORTABLE = {"saved_at", "triage_score"}
_ORDERS = {"asc", "desc"}
_BANDS = {"low", "medium", "high"}
_BAND_RANK = {"low": 0, "medium": 1, "high": 2}


def list_all(conn, *, sort: str = "saved_at", order: str = "desc",
             min_band: Optional[str] = None) -> list[dict]:
    if sort not in _SORTABLE or order not in _ORDERS:
        raise ValueError("tri invalide")
    if min_band is not None and min_band not in _BANDS:
        raise ValueError("bande invalide")
    where, params = "", []
    if min_band is not None:
        allowed = [b for b, rank in _BAND_RANK.items() if rank >= _BAND_RANK[min_band]]
        where = " WHERE triage_band IN (%s)" % ",".join("?" * len(allowed))
        params = allowed
    # `({sort} IS NULL)` en tête -> les lignes sans triage (triage_score NULL)
    # finissent TOUJOURS en bas, quel que soit le sens (SQLite classe sinon les
    # NULL en premier en ASC). Sans effet sur `saved_at` (colonne NOT NULL).
    # tri secondaire par id desc pour un ordre stable.
    direction = "DESC" if order == "desc" else "ASC"
    order_sql = f"({sort} IS NULL), {sort} {direction}, id DESC"
    rows = conn.execute(
        f"SELECT {_META_COLUMNS} FROM saved_analysis{where} ORDER BY {order_sql}",
        params,
    ).fetchall()
    return [dict(r) for r in rows]


def get_artifact(conn, sid: int, ref: str) -> Optional[bytes]:
    row = conn.execute(
        "SELECT bytes FROM saved_artifact WHERE saved_id = ? AND ref = ?", (sid, ref)
    ).fetchone()
    return bytes(row["bytes"]) if row else None


def delete(conn, sid: int) -> bool:
    with conn:
        cur = conn.execute("DELETE FROM saved_analysis WHERE id = ?", (sid,))
    return cur.rowcount > 0


def flush(conn) -> int:
    with conn:
        cur = conn.execute("DELETE FROM saved_analysis")
    return cur.rowcount
