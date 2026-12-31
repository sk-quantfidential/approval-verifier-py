from __future__ import annotations

import sqlite3
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from approval_verifier.adapters.signer import Ed25519Signer
from approval_verifier.adapters.sqlite_store import SqliteStore, StoreTampered
from approval_verifier.config import Environment, Settings
from approval_verifier.main import bootstrap
from approval_verifier.presentation.app import create_app
from approval_verifier.presentation.callers import DevelopmentHeaderResolver

from .conftest import World, digest
from .softauthn import SoftPasskey

BFF = {"X-Dev-Caller": "crypto-credit-bff"}
MM = {"X-Dev-Caller": "margin-monitor"}
D = digest("proposal")


@pytest.fixture
def client(world: World) -> TestClient:
    resolver = DevelopmentHeaderResolver()
    return TestClient(create_app(world.service, resolver, [resolver.stand_in]))


def _register(client: TestClient, user: str) -> tuple[str, SoftPasskey]:
    r = client.post(
        "/v1/registrations/options", json={"user_id": user, "user_name": user, "operations": ["OP-0507"]}, headers=BFF
    )
    assert r.status_code == 200, r.text
    key = SoftPasskey()
    body: dict[str, Any] = r.json()
    r = client.post(
        "/v1/registrations",
        json={"registration_id": body["registration_id"], "user_id": user, "credential": key.create(body["options"])},
        headers=BFF,
    )
    assert r.status_code == 201, r.text
    assert set(r.json()) == {
        "entry_id", "user_id", "aaguid", "operations", "status", "recorded_at", "activated_by", "revoked_by"
    }  # fmt: skip
    return r.json()["entry_id"], key


def test_full_flow_over_http(world: World, client: TestClient) -> None:
    alice_entry, alice = _register(client, "alice")
    world.service.bootstrap(alice_entry, "kingo")
    bob_entry, bob = _register(client, "bob")
    r = client.post(
        "/v1/challenges",
        json={
            "operation": "APPROVER_ACTIVATION",
            "instruction_ref": bob_entry,
            "requester": "bob",
            "approver": "alice",
        },
        headers=BFF,
    )
    assert r.status_code == 201, r.text
    ch = r.json()
    r = client.post(
        f"/v1/registrations/{bob_entry}/activate",
        json={"challenge_id": ch["challenge_id"], "assertion": alice.get(ch["options"])},
        headers=BFF,
    )
    assert r.json()["status"] == "ACTIVE"

    req = {"operation": "OP-0507", "instruction_ref": "LT-PROP-0001", "digest": D, "requester": "alice"}
    r = client.post("/v1/challenges", json={**req, "approver": "bob"}, headers=MM)
    ch = r.json()
    assert ch["options"]["userVerification"] == "required"
    r = client.post(
        "/v1/verifications", json={"challenge_id": ch["challenge_id"], "assertion": bob.get(ch["options"])}, headers=MM
    )
    assert r.status_code == 201, r.text
    grant = r.json()
    assert grant["grant"].count(".") == 2
    use = {"operation": "OP-0507", "instruction_ref": "LT-PROP-0001", "digest": D}
    assert client.post(f"/v1/grants/{grant['grant_id']}/use", json=use, headers=MM).status_code == 200
    r = client.post(f"/v1/grants/{grant['grant_id']}/use", json=use, headers=MM)
    assert r.status_code == 409 and r.json()["error"] == "GRANT_USED"

    r = client.get(
        "/v1/grants",
        params={"from": "2026-12-25T00:00:00Z", "to": "2026-12-26T00:00:00Z"},
        headers={"X-Dev-Caller": "reconciliation"},
    )
    assert r.json()["issued"] == 1 and r.json()["used"] == 1
    assert client.get("/v1/keys", headers=MM).json()["keys"][0]["crv"] == "Ed25519"


def test_callers_are_checked_per_endpoint(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    body = {"user_id": "a", "user_name": "a", "operations": ["OP-0507"]}
    assert client.post("/v1/registrations/options", json=body).status_code == 401
    assert client.post("/v1/registrations/options", json=body, headers=MM).status_code == 403
    req = {"operation": "OP-0507", "instruction_ref": "X", "digest": D, "requester": "a", "approver": "b"}
    assert client.post("/v1/challenges", json=req, headers=BFF).status_code == 403
    period = {"from": "2026-12-25T00:00:00Z", "to": "2026-12-26T00:00:00Z"}
    assert client.get("/v1/grants", params=period, headers=MM).status_code == 403
    assert client.get("/v1/keys").status_code == 401
    assert client.get("/v1/keys", headers=BFF).status_code == 403
    assert caplog.text.count("Refused caller") == 4


def test_a_performing_service_asks_only_about_its_own_operations(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    """PSAS §7 lists the Margin Monitor for OP-0507 only, whatever AV_OPERATIONS says this verifier approves."""
    other = {"operation": "OP-0408", "instruction_ref": "X", "digest": D}
    asks = {**other, "requester": "a", "approver": "b"}
    for path, body in (("/v1/challenges", asks), ("/v1/grants/GRT-1/use", other)):
        r = client.post(path, json=body, headers=MM)
        assert (r.status_code, r.json()["error"]) == (403, "FORBIDDEN")
    assert caplog.text.count("Refused caller") == 2


def test_errors_use_the_common_error_response(client: TestClient) -> None:
    req = {"operation": "OP-0507", "instruction_ref": "X", "digest": D, "requester": "a", "approver": "a"}
    r = client.post("/v1/challenges", json=req, headers=MM)
    assert r.status_code == 403
    assert r.json()["error"] == "FOUR_EYES_VIOLATION"
    assert set(r.json()) == {"error", "message", "psas_op", "correlation_id", "retryable", "field_violations"}
    r = client.post("/v1/challenges", json={**req, "extra": 1}, headers=MM)
    assert r.status_code == 400 and r.json()["error"] == "INVALID_REQUEST"


def test_tampered_registry_entry_is_refused(tmp_path: Any) -> None:
    path = tmp_path / "av.sqlite3"
    signer = Ed25519Signer.ephemeral()
    store = SqliteStore(path, signer)
    world_store = store
    from datetime import UTC, datetime

    from approval_verifier.domain.model import EntryStatus, RegistryEntry

    entry = RegistryEntry("APV-1", "bob", b"c", b"k", "x", ("OP-0507",), EntryStatus.PENDING, datetime.now(UTC))
    world_store.append_entry(entry)
    raw = sqlite3.connect(path)
    # Forge an ACTIVE version with a signature that does not check.
    body = raw.execute("SELECT body FROM registry").fetchone()[0].replace("PENDING", "ACTIVE")
    raw.execute(
        "INSERT INTO registry (entry_id, credential_id, body, signature) VALUES ('APV-1', '63', ?, x'00')", (body,)
    )
    raw.commit()
    with pytest.raises(StoreTampered):
        store.entry("APV-1")


def test_store_is_append_only(tmp_path: Any) -> None:
    store = SqliteStore(tmp_path / "av.sqlite3", Ed25519Signer.ephemeral())
    store._db.execute("INSERT INTO grant_uses (grant_id, at, by) VALUES ('g', 't', 'b')")
    with pytest.raises(sqlite3.IntegrityError):
        store._db.execute("DELETE FROM grant_uses")
    with pytest.raises(sqlite3.IntegrityError):
        store._db.execute("UPDATE grant_uses SET by = 'x'")


def test_synced_passkeys_with_zero_counter_are_accepted(world: World) -> None:
    world.approver("alice")
    world.approver("bob")
    world.keys["bob"].counter, world.keys["bob"].step = 0, 0
    # Registration stored counter 0 for bob; a synced passkey keeps reporting 0.
    for ref in ("P1", "P2"):
        ch, options = world.service.challenge("OP-0507", ref, D, "alice", "bob")
        world.service.verify(ch.challenge_id, world.assertion("bob", options))


def test_settings_refuse_stand_ins_outside_development(tmp_path: Any) -> None:
    tls = {"tls_cert_path": tmp_path, "tls_key_path": tmp_path, "client_ca_path": tmp_path, "trust_domain": "a.example"}
    with pytest.raises(ValidationError):
        Settings(environment=Environment.STAGING, grant_signing_key_path=tmp_path, origins=["https://app"])
    with pytest.raises(ValidationError):
        Settings(environment=Environment.STAGING, **tls, origins=["https://app"])  # no signing key
    with pytest.raises(ValidationError):
        Settings(environment=Environment.STAGING, **tls, grant_signing_key_path=tmp_path, dev_trust_headers=True)
    with pytest.raises(ValidationError):
        Settings(environment=Environment.STAGING, **tls, grant_signing_key_path=tmp_path)  # http origin
    ok = Settings(environment=Environment.STAGING, **tls, grant_signing_key_path=tmp_path, origins=["https://app"])
    assert ok.challenge_ttl_s == 120 and ok.grant_ttl_s == 86_400


def test_bootstrap_needs_the_one_time_code(tmp_path: Any) -> None:
    settings = Settings(db_path=tmp_path / "av.sqlite3", bootstrap_code=SecretStr("correct horse"))
    with pytest.raises(SystemExit):
        bootstrap(settings, "APV-x", "kingo", "wrong")
    with pytest.raises(SystemExit):
        bootstrap(Settings(db_path=tmp_path / "b.sqlite3"), "APV-x", "kingo", "")
