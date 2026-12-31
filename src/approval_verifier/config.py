"""Settings from AV_* environment variables. No secret has a default; none belongs in a file in this repo."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Environment(StrEnum):
    DEVELOPMENT = "DEVELOPMENT"
    STAGING = "STAGING"
    PRODUCTION = "PRODUCTION"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AV_", extra="forbid")

    environment: Environment = Environment.DEVELOPMENT
    host: str = "127.0.0.1"
    port: int = 8300
    db_path: Path = Path("approval-verifier.sqlite3")
    # Workload certificate, key and the CA that issues caller certificates (mTLS, P5/P9).
    tls_cert_path: Path | None = None
    tls_key_path: Path | None = None
    client_ca_path: Path | None = None
    # The SPIFFE trust domain of this deployment's workload certificates. Each deployment has its own, so a certificate
    # from another one is refused. Who may call is fixed in presentation/callers.py.
    trust_domain: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    # The relying party is the app: its id (registrable domain) and the origins the browser reports.
    rp_id: str = "localhost"
    rp_name: str = "Crypto Credit"
    origins: list[str] = ["http://localhost:3000"]
    # HC operations this verifier approves for.
    operations: list[str] = ["OP-0507"]
    # AV-Q-01 (Proposed): challenge 2 minutes, grant 24 hours.
    challenge_ttl_s: int = 120
    grant_ttl_s: int = 86_400
    registration_ttl_s: int = 300
    # AV-Q-04: unset accepts any passkey; set to an AAGUID allow-list to accept only those authenticators.
    allowed_aaguids: list[str] | None = None
    # Mounted from the secret store: PEM Ed25519 private key (TOK-SIG).
    grant_signing_key_path: Path | None = None
    # OD-13 (Proposed): one-time bootstrap code, refused once any approver is active.
    bootstrap_code: SecretStr | None = None
    # DEVELOPMENT only: take the caller's workload id from X-Dev-Caller instead of its certificate.
    dev_trust_headers: bool = False

    @model_validator(mode="after")
    def _guard(self) -> Settings:
        if self.challenge_ttl_s <= 0 or self.grant_ttl_s <= 0 or self.registration_ttl_s <= 0:
            raise ValueError("Lifetimes must be positive")
        if self.environment is not Environment.DEVELOPMENT:
            if not (self.tls_cert_path and self.tls_key_path and self.client_ca_path):
                raise ValueError("Outside DEVELOPMENT the verifier serves only over mTLS")
            if self.dev_trust_headers:
                raise ValueError("Development stand-ins are refused outside DEVELOPMENT")
            if self.grant_signing_key_path is None:
                raise ValueError("Outside DEVELOPMENT the grant-signing key comes from the secret store")
            if any(o.startswith("http://") for o in self.origins):
                raise ValueError("Outside DEVELOPMENT every allowed origin is https")
        return self

    @model_validator(mode="after")
    def _callers_are_known(self) -> Settings:
        if self.client_ca_path and self.trust_domain is None:
            raise ValueError("mTLS needs AV_TRUST_DOMAIN: a certificate from the CA does not say who may call")
        tls = (self.tls_cert_path, self.tls_key_path, self.client_ca_path)
        if (any(tls) or self.trust_domain) and not all(tls):
            # Otherwise the service would start on plain HTTP, with no caller check, for someone who asked for one.
            raise ValueError("mTLS needs all of the certificate, the key and the client CA")
        if self.client_ca_path and self.dev_trust_headers:
            raise ValueError("Use either mTLS or AV_DEV_TRUST_HEADERS: a header must not stand in for a certificate")
        return self
