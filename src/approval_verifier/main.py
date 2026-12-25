"""Run the verifier, or perform a host ceremony (bootstrap, revoke). Outside DEVELOPMENT: mTLS only, no stand-ins."""

from __future__ import annotations

import argparse
import hmac
import ssl
import sys
from datetime import UTC, datetime

import uvicorn

from .adapters.signer import EPHEMERAL_KEY_STAND_IN, Ed25519Signer
from .adapters.sqlite_store import SqliteStore
from .application.ports import Lifetimes, RelyingParty, StandIn
from .application.service import VerifierService
from .config import Settings
from .domain.model import VerifierError
from .presentation.app import create_app
from .presentation.callers import PERFORMING, RECONCILIATION, REGISTRATION, CallerResolver, DevelopmentHeaderResolver


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


def build(settings: Settings) -> tuple[VerifierService, list[StandIn]]:
    stand_ins: list[StandIn] = []
    if settings.grant_signing_key_path is not None:
        signer = Ed25519Signer.from_pem_file(settings.grant_signing_key_path)
    else:
        # DEVELOPMENT only (config refuses this elsewhere). Registry signatures die with the key too, so a
        # development store is only usable for the life of one process.
        signer = Ed25519Signer.ephemeral()
        stand_ins.append(EPHEMERAL_KEY_STAND_IN)
    service = VerifierService(
        store=SqliteStore(settings.db_path, signer),
        signer=signer,
        clock=SystemClock(),
        rp=RelyingParty(settings.rp_id, settings.rp_name, tuple(settings.origins)),
        operations=frozenset(settings.operations),
        lifetimes=Lifetimes(settings.challenge_ttl_s, settings.grant_ttl_s, settings.registration_ttl_s),
        allowed_aaguids=frozenset(settings.allowed_aaguids) if settings.allowed_aaguids is not None else None,
    )
    return service, stand_ins


def serve(settings: Settings) -> None:
    service, stand_ins = build(settings)
    resolver: CallerResolver
    if settings.dev_trust_headers:
        header_resolver = DevelopmentHeaderResolver()
        stand_ins.append(header_resolver.stand_in)
        resolver = header_resolver
    else:
        # Reading the caller's workload id from its mTLS certificate is not built yet.
        raise SystemExit(
            "Caller identity from mTLS certificates is not built: run in DEVELOPMENT with AV_DEV_TRUST_HEADERS"
        )
    callers = {
        REGISTRATION: frozenset(settings.registration_callers),
        PERFORMING: frozenset(settings.performing_callers),
        RECONCILIATION: frozenset(settings.reconciliation_callers),
    }
    app = create_app(service, resolver, callers, stand_ins)
    tls: dict[str, object] = {}
    if settings.tls_cert_path and settings.tls_key_path and settings.client_ca_path:
        tls = {
            "ssl_certfile": str(settings.tls_cert_path),
            "ssl_keyfile": str(settings.tls_key_path),
            "ssl_ca_certs": str(settings.client_ca_path),
            "ssl_cert_reqs": ssl.CERT_REQUIRED,
        }
    uvicorn.run(app, host=settings.host, port=settings.port, **tls)  # type: ignore[arg-type]


def bootstrap(settings: Settings, entry_id: str, operator: str, code: str) -> str:
    """OD-13 (Proposed): activate the first entry with the one-time code, on the verifier host."""
    expected = settings.bootstrap_code
    if expected is None or not hmac.compare_digest(code.encode(), expected.get_secret_value().encode()):
        raise SystemExit("Bootstrap refused")
    service, _ = build(settings)
    entry = service.bootstrap(entry_id, operator)
    return f"{entry.entry_id} ACTIVE for {entry.user_id} ({', '.join(entry.operations)}), {entry.activated_by}"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="approval-verifier")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve")
    boot = sub.add_parser("bootstrap", help="activate the first approver (one-time code)")
    boot.add_argument("entry_id")
    boot.add_argument("--operator", required=True)
    revoke = sub.add_parser("revoke", help="revoke a registry entry at once")
    revoke.add_argument("entry_id")
    revoke.add_argument("--operator", required=True)
    sub.add_parser("entries", help="list the registry")
    args = parser.parse_args(argv)
    settings = Settings()
    try:
        if args.command in (None, "serve"):
            serve(settings)
        elif args.command == "bootstrap":
            code = sys.stdin.readline().strip()  # read, never an argument: it would sit in shell history
            print(bootstrap(settings, args.entry_id, args.operator, code))
        elif args.command == "revoke":
            entry = build(settings)[0].revoke(args.entry_id, f"host:{args.operator}")
            print(f"{entry.entry_id} {entry.status.value}")
        elif args.command == "entries":
            for e in build(settings)[0].entries():
                print(e.entry_id, e.user_id, e.status.value, ",".join(e.operations), e.activated_by or "")
    except VerifierError as exc:
        raise SystemExit(f"{exc.error}: {exc.message}") from exc


if __name__ == "__main__":
    main()
