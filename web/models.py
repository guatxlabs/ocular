# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

from bus.queue import Priority

MAX_BATCH_URLS = 100
MAX_URL_CHARS = 2048
_MAX_AGE = 7 * 86400


# `light` : premier regard sous Chromium, trois fois moins cher. Une page douteuse est revue
# d'office en capture complète ; sinon le résultat reste « unknown », non confirmé.
Mode = Literal["full", "light"]


class JobRequest(BaseModel):
    profile: Literal["analysis", "capture"] = "analysis"
    html: Optional[str] = None
    url: Optional[str] = Field(default=None, max_length=MAX_URL_CHARS)
    steps: Optional[list] = None
    priority: Priority = "normal"
    # Âge maximal (s) d'une capture existante qu'on accepte à la place. 0 = toujours
    # une capture neuve : la page a pu changer, et c'est ce qu'attend un clic.
    max_age: int = Field(default=0, ge=0, le=_MAX_AGE)
    same_page: bool = False
    mode: Mode = "full"


class JobResponse(BaseModel):
    job_id: str
    status: Literal["queued", "pending", "done"] = "queued"
    # `same_page` : la capture est celle d'un AUTRE lien vers la même page, jugée
    # malveillante. Son `target` n'est donc pas l'URL demandée.
    reused: Optional[Literal["same_url", "same_page"]] = None


class BatchRequest(BaseModel):
    # Longueur jugée URL par URL (`submit_batch`) : un lien trop long ne doit pas faire
    # rejeter les 99 autres.
    urls: list[str] = Field(min_length=1, max_length=MAX_BATCH_URLS)
    priority: Priority = "low"
    max_age: Optional[int] = Field(default=None, ge=0, le=_MAX_AGE)   # None : OCULAR_REUSE_SECONDS
    same_page: bool = False
    mode: Mode = "full"


class BatchItem(BaseModel):
    url: str
    status: Literal["queued", "pending", "done", "rejected"]
    job_id: Optional[str] = None
    reused: Optional[Literal["same_url", "same_page"]] = None
    error: Optional[str] = None
    retry: bool = False


class BatchResponse(BaseModel):
    items: list[BatchItem]


class SessionRequest(BaseModel):
    url: Optional[str] = Field(default=None, max_length=2048)
    html: Optional[str] = None


class SessionResponse(BaseModel):
    session_id: str
    token: str
    # Au-delà, le serveur renonce et détruit la session : un client attend un peu plus.
    ready_timeout_s: float


class AnalystVerdictRequest(BaseModel):
    analyst_verdict: str
    note: Optional[str] = None
