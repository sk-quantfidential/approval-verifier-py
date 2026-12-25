"""Who is calling. Callers are workloads (P5): the BFF for registration, performing services for the rest."""

from __future__ import annotations

from typing import Protocol

from fastapi import Request

from ..application.ports import StandIn

REGISTRATION = "registration"  # registry endpoints: the BFF
PERFORMING = "performing"  # challenges, verifications, grant use: performing services
RECONCILIATION = "reconciliation"


class CallerResolver(Protocol):
    def caller(self, request: Request) -> str | None: ...


class DevelopmentHeaderResolver:
    """DEVELOPMENT only: the workload id from X-Dev-Caller. Outside DEVELOPMENT it comes from the mTLS certificate."""

    stand_in = StandIn("Caller from X-Dev-Caller header", "Caller workload identity from its mTLS certificate (P5)")

    def caller(self, request: Request) -> str | None:
        value = request.headers.get("x-dev-caller", "").strip()
        return value or None
