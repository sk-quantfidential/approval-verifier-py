"""PSAS §13 *Unlisted service caller*: a valid internal certificate is not enough. Real TLS, throwaway certificates."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from approval_verifier import main as entry_point
from approval_verifier.config import Settings
from approval_verifier.presentation import callers
from approval_verifier.presentation.app import create_app
from approval_verifier.presentation.callers import CALLERS, PERFORMS, CertificateResolver, mtls_options

from .conftest import World, digest

DOMAIN = "staging.example"
DEV_HEADER = "X-Dev-Caller"
CA_USAGE = x509.KeyUsage(
    key_cert_sign=True,
    crl_sign=True,
    digital_signature=False,
    content_commitment=False,
    key_encipherment=False,
    data_encipherment=False,
    key_agreement=False,
    encipher_only=False,
    decipher_only=False,
)


def uri(workload: str, domain: str = DOMAIN) -> x509.GeneralName:
    return x509.UniformResourceIdentifier(f"spiffe://{domain}/{workload}")


class Authority:
    def __init__(self, folder: Path, name: str) -> None:
        self.folder, self.name = folder, x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        self.key = ec.generate_private_key(ec.SECP384R1())
        self.path = folder / f"{name}.pem"
        cert = self._sign(self.name, self.key.public_key(), x509.BasicConstraints(ca=True, path_length=None), CA_USAGE)
        self.path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self._issued = 0

    def _sign(self, subject: x509.Name, key: Any, *extensions: x509.ExtensionType) -> x509.Certificate:
        now = datetime.now(UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.name)
            .public_key(key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                critical=False,
            )
        )
        for extension in extensions:
            builder = builder.add_extension(extension, critical=not isinstance(extension, x509.SubjectAlternativeName))
        return builder.sign(self.key, hashes.SHA384())

    def issue(self, *names: x509.GeneralName, common_name: str = "workload") -> tuple[Path, Path]:
        self._issued += 1
        key = ec.generate_private_key(ec.SECP384R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        cert = self._sign(subject, key.public_key(), *([x509.SubjectAlternativeName(names)] if names else []))
        stem = self.folder / f"{self.path.stem}-{self._issued}"
        cert_path, key_path = stem.with_suffix(".crt"), stem.with_suffix(".key")
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        return cert_path, key_path


class Service:
    """A running server with this service's mTLS options, which counts the requests that reach the app."""

    def __init__(self, ca: Authority, app: Any = None) -> None:
        self.ca, self.reached, self.inner = ca, 0, app
        self.cert, self.key = ca.issue(x509.IPAddress(ip_address("127.0.0.1")))
        options = mtls_options(self.cert, self.key, ca.path, DOMAIN)
        self.server = uvicorn.Server(
            uvicorn.Config(self.app, interface="asgi3", host="127.0.0.1", port=0, lifespan="off", **options)
        )
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            assert self.thread.is_alive() and time.monotonic() < deadline, "the server did not start"
            time.sleep(0.01)
        self.port: int = self.server.servers[0].sockets[0].getsockname()[1]

    async def app(
        self, scope: Any, receive: Callable[[], Awaitable[Any]], send: Callable[[Any], Awaitable[None]]
    ) -> None:
        self.reached += 1
        if scope["path"] == "/stream":
            await send({"type": "http.response.start", "status": 200, "headers": []})
            while not self.server.should_exit:
                await send({"type": "http.response.body", "body": b"x", "more_body": True})
                await asyncio.sleep(0.01)
            return
        if self.inner is not None:
            return await self.inner(scope, receive, send)
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"0")]})
        await send({"type": "http.response.body", "body": b""})

    def context(self, client: tuple[Path, Path] | None) -> ssl.SSLContext:
        context = ssl.create_default_context(cafile=str(self.ca.path))
        if client:
            context.load_cert_chain(*client)
        return context

    def get(self, client: tuple[Path, Path] | None, path: str = "/v1/anything") -> int:
        with httpx.Client(verify=self.context(client), trust_env=False, timeout=5) as http:
            return http.get(f"https://127.0.0.1:{self.port}{path}").status_code

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(10)


@pytest.fixture(scope="module")
def ca(tmp_path_factory: pytest.TempPathFactory) -> Authority:
    return Authority(tmp_path_factory.mktemp("ca"), "internal-ca")


@pytest.fixture
def service(ca: Authority) -> Iterator[Service]:
    running = Service(ca)
    yield running
    running.stop()


@pytest.mark.parametrize("workload", ["crypto-credit-bff", "margin-monitor", "reconciliation"])
def test_a_listed_caller_is_served(service: Service, ca: Authority, workload: str) -> None:
    assert service.get(ca.issue(uri(workload))) == 200
    assert service.reached == 1


def test_a_dns_name_beside_the_uri_changes_nothing(service: Service, ca: Authority) -> None:
    assert service.get(ca.issue(x509.DNSName("bff.internal"), uri("crypto-credit-bff"))) == 200


@pytest.mark.parametrize(
    "names",
    [
        pytest.param([uri("pricing-oracle")], id="a service that is not listed"),
        pytest.param([uri("crypto-credit-bff", "production.example")], id="another deployment"),
        pytest.param([uri("crypto-credit-bff/extra")], id="a longer name"),
        pytest.param([uri("Crypto-Credit-BFF")], id="another spelling"),
        pytest.param([uri("crypto-credit-bff"), uri("pricing-oracle")], id="two names"),
        pytest.param([x509.DNSName("crypto-credit-bff")], id="a DNS name only"),
        pytest.param([], id="a common name only"),
    ],
)
def test_any_other_internal_certificate_is_refused_and_logged(
    service: Service, ca: Authority, caplog: pytest.LogCaptureFixture, names: list[x509.GeneralName]
) -> None:
    client = ca.issue(*names, common_name="crypto-credit-bff")
    for path in ("/v1/anything", "/healthz"):
        with pytest.raises((httpx.NetworkError, httpx.RemoteProtocolError)):
            service.get(client, path)
    assert service.reached == 0
    assert caplog.text.count("Refused a caller") == 2


def test_no_certificate_or_one_from_another_ca_is_refused(service: Service, tmp_path: Path) -> None:
    stranger = Authority(tmp_path, "other-ca").issue(uri("crypto-credit-bff"))
    for client in (None, stranger):
        with pytest.raises((httpx.NetworkError, httpx.RemoteProtocolError)):
            service.get(client)
    assert service.reached == 0


def test_a_request_sent_with_the_handshake_is_not_read(service: Service, ca: Authority) -> None:
    """The client writes at once, so its request can be waiting when the server looks at the certificate."""
    context = service.context(ca.issue(uri("pricing-oracle")))
    for _ in range(20):
        with (
            socket.create_connection(("127.0.0.1", service.port), timeout=5) as raw,
            context.wrap_socket(raw, server_hostname="127.0.0.1") as tls,
        ):
            try:
                tls.sendall(b"GET /v1/anything HTTP/1.1\r\nHost: x\r\n\r\n")
                assert tls.recv(1) == b""
            except ConnectionError:
                pass  # Reset: refused. A timeout is not a refusal.
    assert service.reached == 0


class Clock:
    """The service's clock, which a test can move. The TLS library keeps the real time and still accepts the caller."""

    def __init__(self) -> None:
        self.shift = 0.0

    def time(self) -> float:
        return time.time() + self.shift


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    moved = Clock()
    monkeypatch.setattr(callers, "time", moved)
    return moved


def connect(service: Service, context: ssl.SSLContext, session: ssl.SSLSession | None = None) -> ssl.SSLSocket:
    raw = socket.create_connection(("127.0.0.1", service.port), timeout=5)
    return context.wrap_socket(raw, server_hostname="127.0.0.1", session=session)


def ask(tls: ssl.SSLSocket, path: str = "/v1/anything") -> bytes:
    def request() -> bytes:
        try:
            tls.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            return tls.recv(4096)
        except ConnectionError:
            return b""  # Reset: refused. A timeout is not a refusal.

    # In its own thread: Python 3.14 before 3.14.11 reports one connection's error on the thread's next one
    # (CPython issue 158313).
    with ThreadPoolExecutor(1) as thread:
        return thread.submit(request).result()


def test_an_expired_caller_is_refused_on_resumed_and_open_connections(
    service: Service, ca: Authority, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    """TLS checks the expiry only in a full handshake, so the service must check it itself."""
    context = service.context(ca.issue(uri("crypto-credit-bff")))
    with connect(service, context) as kept_open:
        assert ask(kept_open).startswith(b"HTTP/1.1 200")
        clock.shift = 2 * 3600  # The certificate lives an hour. No timer is due yet.
        # Resumed first: cutting a connection spoils its session.
        with connect(service, context, kept_open.session) as resumed:
            assert resumed.session_reused  # The TLS library let it in.
            assert ask(resumed) == b""
        assert ask(kept_open) == b""
    assert service.reached == 1
    assert caplog.text.count("its certificate has expired") == 2


def test_a_response_in_progress_is_cut_at_expiry(
    service: Service, ca: Authority, clock: Clock, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(callers, "RECHECK_S", 0.02)
    context = service.context(ca.issue(uri("crypto-credit-bff")))
    with connect(service, context) as closed_early:
        assert ask(closed_early).startswith(b"HTTP/1.1 200")
    with connect(service, context) as streaming:
        assert ask(streaming, "/stream").startswith(b"HTTP/1.1 200")
        until = time.monotonic() + 0.2
        while time.monotonic() < until:  # Several checks pass while the certificate is valid.
            assert streaming.recv(4096)
        clock.shift = 2 * 3600
        deadline = time.monotonic() + 5
        with contextlib.suppress(ConnectionError):
            while streaming.recv(4096):
                assert time.monotonic() < deadline, "the stream went on after expiry"
    # Once: the connection that had closed by then is no longer watched.
    assert caplog.text.count("its certificate has expired") == 1
    assert "Exception in callback" not in caplog.text


def test_a_refused_connection_passes_nothing_on(ca: Authority, tmp_path: Path) -> None:
    """The same without the network: bytes that arrive after the refusal go nowhere."""

    class Transport(asyncio.Transport):
        aborted = False

        def get_extra_info(self, name: str, default: Any = None) -> Any:
            return (
                {"subjectAltName": (("URI", f"spiffe://{DOMAIN}/pricing-oracle"),)} if name == "peercert" else default
            )

        def abort(self) -> None:
            self.aborted = True

    async def refuse() -> None:
        reached = []

        async def app(scope: Any, receive: Any, send: Any) -> None:
            reached.append(1)

        options = mtls_options(*ca.issue(), ca.path, DOMAIN)
        config = uvicorn.Config(app, **options)
        config.load()
        protocol = options["http"](config, uvicorn.Server(config).server_state, {})
        transport = Transport()
        protocol.connection_made(transport)
        protocol.data_received(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        await asyncio.sleep(0)
        assert transport.aborted and not reached and protocol.cycle is None

    asyncio.run(refuse())


def test_a_client_ca_needs_a_trust_domain(monkeypatch: pytest.MonkeyPatch) -> None:
    staging(monkeypatch)
    monkeypatch.delenv("AV_TRUST_DOMAIN")
    with pytest.raises(ValueError, match="AV_TRUST_DOMAIN"):
        Settings()
    monkeypatch.setenv("AV_TRUST_DOMAIN", "a.example/b")
    with pytest.raises(ValueError, match="trust_domain"):
        Settings()


@pytest.mark.parametrize("missing", ["TLS_CERT_PATH", "TLS_KEY_PATH", "CLIENT_CA_PATH"])
def test_half_an_mtls_setup_never_falls_back_to_plain_http(monkeypatch: pytest.MonkeyPatch, missing: str) -> None:
    staging(monkeypatch)
    monkeypatch.setenv("AV_ENVIRONMENT", "DEVELOPMENT")
    monkeypatch.delenv(f"AV_{missing}")
    with pytest.raises(ValueError, match="mTLS needs all"):
        Settings()


def test_the_service_starts_with_the_caller_check(
    monkeypatch: pytest.MonkeyPatch, ca: Authority, tmp_path: Path
) -> None:
    staging(monkeypatch)
    cert, key = ca.issue()
    monkeypatch.setenv("AV_TLS_CERT_PATH", str(cert))
    monkeypatch.setenv("AV_TLS_KEY_PATH", str(key))
    monkeypatch.chdir(tmp_path)
    started: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **options: started.update(options))
    signing = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    (tmp_path / "signing.pem").write_bytes(signing)
    resolvers: list[Any] = []

    def spy(service: Any, resolver: Any, stand_ins: Any) -> Any:
        resolvers.append(resolver)
        assert stand_ins == []
        return create_app(service, resolver, stand_ins)

    monkeypatch.setattr(entry_point, "create_app", spy)
    entry_point.main(["serve"])
    assert isinstance(resolvers[0], CertificateResolver)
    assert started["ssl_cert_reqs"] is ssl.CERT_REQUIRED and started["ws"] == "none"
    assert started["http"].__name__ == "CallerCheckedProtocol"


def test_the_development_header_is_refused_beside_mtls(monkeypatch: pytest.MonkeyPatch) -> None:
    staging(monkeypatch)
    monkeypatch.setenv("AV_ENVIRONMENT", "DEVELOPMENT")
    monkeypatch.setenv("AV_DEV_TRUST_HEADERS", "true")
    with pytest.raises(ValueError, match="either mTLS or"):
        Settings()


def test_the_service_does_not_start_when_it_cannot_identify_callers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(uvicorn, "run", lambda *_, **__: pytest.fail("started"))
    with pytest.raises(SystemExit, match="cannot be identified"):
        entry_point.main(["serve"])


def test_each_caller_reaches_only_its_own_endpoints(world: World, ca: Authority) -> None:
    """The real app over mTLS. 403 is a refused caller; the other answers come from behind that check."""
    bff, monitor, job = "crypto-credit-bff", "margin-monitor", "reconciliation"
    period = {"from": "2026-12-25T00:00:00Z", "to": "2026-12-26T00:00:00Z"}
    ask = {"instruction_ref": "X", "digest": digest("x"), "requester": "a", "approver": "b"}
    calls: list[tuple[str, str, dict[str, Any], str]] = [
        ("POST", "/v1/registrations/options", {"user_id": "a", "user_name": "a", "operations": ["OP-0507"]}, bff),
        ("POST", "/v1/registrations", {"registration_id": "r", "user_id": "a", "credential": {}}, bff),
        ("POST", "/v1/registrations/APV-1/activate", {"challenge_id": "c", "assertion": {}}, bff),
        ("POST", "/v1/challenges", {**ask, "operation": "APPROVER_ACTIVATION"}, bff),
        ("POST", "/v1/challenges", {**ask, "operation": "OP-0507"}, monitor),
        ("POST", "/v1/verifications", {"challenge_id": "c", "assertion": {}}, monitor),
        ("POST", "/v1/grants/g/use", {"operation": "OP-0507", "instruction_ref": "X", "digest": "d"}, monitor),
        ("GET", "/v1/keys", {}, monitor),
        ("GET", "/v1/grants", {}, job),
    ]
    running = Service(ca, create_app(world.service, CertificateResolver(), []))
    try:
        for workload in (bff, monitor, job):
            # The header names the right caller each time: over mTLS it must change nothing.
            with httpx.Client(verify=running.context(ca.issue(uri(workload))), trust_env=False, timeout=5) as http:
                for method, path, body, owner in calls:
                    r = http.request(
                        method,
                        f"https://127.0.0.1:{running.port}{path}",
                        json=body or None,
                        params=period if path == "/v1/grants" else None,
                        headers={DEV_HEADER: owner},
                    )
                    caller_refused = r.status_code == 403 and r.json()["message"].startswith("The caller")
                    assert caller_refused is (workload != owner), (workload, method, path, r.text)
                    assert r.status_code != 401
    finally:
        running.stop()


def test_open_connections_keep_their_own_caller(world: World, ca: Authority) -> None:
    running = Service(ca, create_app(world.service, CertificateResolver(), []))
    url = f"https://127.0.0.1:{running.port}/v1/keys"
    try:
        with (
            httpx.Client(verify=running.context(ca.issue(uri("margin-monitor"))), trust_env=False) as monitor,
            httpx.Client(verify=running.context(ca.issue(uri("crypto-credit-bff"))), trust_env=False) as bff,
        ):
            assert [c.get(url).status_code for c in (monitor, bff, monitor, bff)] == [200, 403, 200, 403]
    finally:
        running.stop()


def test_the_caller_list_is_the_one_in_the_psas() -> None:
    """PSAS §7 *Service callers*. Change the list there first."""
    assert PERFORMS == {"margin-monitor": {"OP-0507"}}
    assert CALLERS == {
        "registration": {"crypto-credit-bff"},
        "performing": {"margin-monitor"},
        "reconciliation": {"reconciliation"},
    }


def test_a_trust_domain_alone_never_means_plain_http(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AV_TRUST_DOMAIN", DOMAIN)
    monkeypatch.setenv("AV_DEV_TRUST_HEADERS", "true")
    with pytest.raises(ValueError, match="mTLS needs all"):
        Settings()


def test_a_grant_records_the_caller_named_in_the_certificate(world: World, ca: Authority) -> None:
    world.approver("alice")
    world.approver("bob")
    running = Service(ca, create_app(world.service, CertificateResolver(), []))
    ask = {"operation": "OP-0507", "instruction_ref": "LT-PROP-0001", "digest": digest("proposal")}
    try:
        with httpx.Client(
            base_url=f"https://127.0.0.1:{running.port}",
            verify=running.context(ca.issue(uri("margin-monitor"))),
            trust_env=False,
            timeout=5,
        ) as http:
            made = http.post("/v1/challenges", json={**ask, "requester": "alice", "approver": "bob"}).json()
            assertion = world.assertion("bob", made["options"])
            body = {"challenge_id": made["challenge_id"], "assertion": assertion}
            grant = http.post("/v1/verifications", json=body).json()
            used = http.post(f"/v1/grants/{grant['grant_id']}/use", json=ask, headers={DEV_HEADER: "someone"})
    finally:
        running.stop()
    assert used.status_code == 200 and used.json()["used_by"] == "margin-monitor"


def staging(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in STAGING.items():
        monkeypatch.setenv(f"AV_{name}", value)


STAGING = {
    "ENVIRONMENT": "STAGING",
    "TLS_CERT_PATH": "cert.pem",
    "TLS_KEY_PATH": "key.pem",
    "CLIENT_CA_PATH": "ca.pem",
    "TRUST_DOMAIN": DOMAIN,
    "GRANT_SIGNING_KEY_PATH": "signing.pem",
    "ORIGINS": '["https://app.invalid"]',
    "DB_PATH": ":memory:",
}
