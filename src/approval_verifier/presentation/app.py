"""HTTP interface (spec §4). Errors follow the standard's common.v1.ErrorResponse."""

import logging
import uuid
from collections.abc import Awaitable, Callable
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from ..application.ports import StandIn
from ..application.service import VerifierService
from ..domain.model import ACTIVATION, Grant, RegistryEntry, VerifierError
from .callers import CALLERS, PERFORMING, PERFORMS, RECONCILIATION, REGISTRATION, CallerResolver

PSAS_P21 = "OP-0507"

_log = logging.getLogger(__name__)


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegistrationOptionsIn(_In):
    user_id: str = Field(min_length=1, max_length=64)
    user_name: str = Field(min_length=1, max_length=128)
    operations: list[str] = Field(min_length=1)


class RegistrationIn(_In):
    registration_id: str
    user_id: str = Field(min_length=1, max_length=64)
    credential: dict[str, Any]


class ActivateIn(_In):
    challenge_id: str
    assertion: dict[str, Any]


class ChallengeIn(_In):
    operation: str
    instruction_ref: str = Field(min_length=1, max_length=128)
    digest: str | None = None
    requester: str = Field(min_length=1, max_length=64)
    approver: str = Field(min_length=1, max_length=64)


class VerificationIn(_In):
    challenge_id: str
    assertion: dict[str, Any]


class GrantUseIn(_In):
    operation: str
    instruction_ref: str
    digest: str


def _entry_out(e: RegistryEntry) -> dict[str, Any]:
    # Public key and credential id are not secrets, but nothing calls for them on the wire: leave them out.
    return {
        "entry_id": e.entry_id,
        "user_id": e.user_id,
        "aaguid": e.aaguid,
        "operations": list(e.operations),
        "status": e.status.value,
        "recorded_at": e.recorded_at.isoformat(),
        "activated_by": e.activated_by,
        "revoked_by": e.revoked_by,
    }


def _grant_out(g: Grant) -> dict[str, Any]:
    return {
        "grant_id": g.grant_id,
        "operation": g.operation,
        "instruction_ref": g.instruction_ref,
        "digest": g.digest,
        "approver": g.approver,
        "requester": g.requester,
        "issued_at": g.issued_at.isoformat(),
        "expires_at": g.expires_at.isoformat(),
        "used_at": g.used_at.isoformat() if g.used_at else None,
        "used_by": g.used_by,
    }


class _Refused(Exception):
    def __init__(self, status: int, error: str, message: str) -> None:
        self.status, self.error, self.message = status, error, message


def create_app(
    service: VerifierService,
    resolver: CallerResolver,
    stand_ins: list[StandIn],
) -> FastAPI:
    app = FastAPI(title="Approval Verifier", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.stand_ins = stand_ins

    def body(request: Request, error: str, message: str, **extra: Any) -> dict[str, Any]:
        return {
            "error": error,
            "message": message,
            "psas_op": PSAS_P21,
            "correlation_id": request.state.correlation_id,
            "retryable": error in {"DEPENDENCY_UNAVAILABLE", "INTERNAL"},
            "field_violations": extra.get("field_violations", []),
        }

    def respond(request: Request, status: int, content: dict[str, Any]) -> JSONResponse:
        return JSONResponse(content, status_code=status, headers={"X-Correlation-ID": request.state.correlation_id})

    @app.middleware("http")
    async def correlation(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        supplied = request.headers.get("x-correlation-id", "")
        request.state.correlation_id = supplied if 0 < len(supplied) <= 64 else uuid.uuid4().hex
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = request.state.correlation_id
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(VerifierError)
    async def refused(request: Request, exc: VerifierError) -> JSONResponse:
        return respond(request, exc.status, body(request, exc.error, exc.message))

    @app.exception_handler(_Refused)
    async def caller_refused(request: Request, exc: _Refused) -> JSONResponse:
        return respond(request, exc.status, body(request, exc.error, exc.message))

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError) -> JSONResponse:
        violations = [
            {"field": ".".join(str(p) for p in e["loc"][1:]) or "body", "reason": str(e["msg"])} for e in exc.errors()
        ]
        return respond(
            request, 400, body(request, "INVALID_REQUEST", "The request is not valid", field_violations=violations)
        )

    @app.exception_handler(Exception)
    async def failed(request: Request, exc: Exception) -> JSONResponse:
        # Store unwritable or tampered: nothing is issued (spec §5). Never echo the cause.
        return respond(request, 503, body(request, "DEPENDENCY_UNAVAILABLE", "The verifier cannot act now"))

    def caller_in(group: str) -> Callable[[Request], str]:
        def check(request: Request) -> str:
            caller = resolver.caller(request)
            if caller is None:
                raise _Refused(401, "UNAUTHENTICATED", "The caller is not identified")
            if caller not in CALLERS[group]:
                _log.warning("Refused caller %r at %s %r", caller, request.method, request.url.path)
                raise _Refused(403, "FORBIDDEN", "The caller may not use this endpoint")
            return caller

        return check

    def performs(caller: str, operation: str) -> None:
        if operation not in PERFORMS[caller]:
            _log.warning("Refused caller %r asking about operation %r", caller, operation)
            raise _Refused(403, "FORBIDDEN", "The caller does not perform this operation")

    Registration = Annotated[str, Depends(caller_in(REGISTRATION))]
    Performing = Annotated[str, Depends(caller_in(PERFORMING))]
    Reconciling = Annotated[str, Depends(caller_in(RECONCILIATION))]

    @app.post("/v1/registrations/options")
    def registration_options(req: RegistrationOptionsIn, _: Registration) -> dict[str, Any]:
        registration_id, options = service.registration_options(req.user_id, req.user_name, req.operations)
        return {"registration_id": registration_id, "options": options}

    @app.post("/v1/registrations", status_code=201)
    def register(req: RegistrationIn, _: Registration) -> dict[str, Any]:
        return _entry_out(service.register(req.registration_id, req.user_id, req.credential))

    @app.post("/v1/registrations/{entry_id}/activate")
    def activate(entry_id: str, req: ActivateIn, _: Registration) -> dict[str, Any]:
        return _entry_out(service.activate(entry_id, req.challenge_id, req.assertion))

    @app.post("/v1/challenges", status_code=201)
    def challenge(req: ChallengeIn, request: Request) -> dict[str, Any]:
        # Activation challenges come from the BFF (registry work); instruction challenges from performing services.
        if req.operation == ACTIVATION:
            caller_in(REGISTRATION)(request)
        else:
            performs(caller_in(PERFORMING)(request), req.operation)
        made, options = service.challenge(req.operation, req.instruction_ref, req.digest, req.requester, req.approver)
        return {
            "challenge_id": made.challenge_id,
            "digest": made.digest,
            "expires_at": made.expires_at.isoformat(),
            "options": options,
        }

    @app.post("/v1/verifications", status_code=201)
    def verify(req: VerificationIn, _: Performing) -> dict[str, Any]:
        grant, token = service.verify(req.challenge_id, req.assertion)
        return {"grant": token, **_grant_out(grant)}

    @app.post("/v1/grants/{grant_id}/use")
    def use(grant_id: str, req: GrantUseIn, caller: Performing) -> dict[str, Any]:
        performs(caller, req.operation)
        return _grant_out(service.use_grant(grant_id, req.operation, req.instruction_ref, req.digest, caller))

    @app.get("/v1/grants")
    def grants(
        _: Reconciling,
        start: Annotated[AwareDatetime, Query(alias="from")],
        end: Annotated[AwareDatetime, Query(alias="to")],
    ) -> dict[str, Any]:
        found = service.grants(start, end)
        return {
            "grants": [_grant_out(g) for g in found],
            "issued": len(found),
            "used": sum(1 for g in found if g.used_at),
        }

    @app.get("/v1/keys")
    def keys(_: Performing) -> dict[str, Any]:
        return service.jwks()

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "stand_ins": [{"name": s.name, "replaces": s.replaces} for s in stand_ins]}

    return app
