"""PSAS §13 *Workload certificate renewal*: a renewed certificate, key or CA is used without a restart. Real TLS."""

from __future__ import annotations

import logging
import os
import ssl
from collections.abc import Iterator
from ipaddress import ip_address
from pathlib import Path

import httpx
import pytest
from cryptography import x509

from .test_callers import Authority, Service, uri

LOOPBACK = x509.IPAddress(ip_address("127.0.0.1"))
REFUSED = (httpx.NetworkError, httpx.RemoteProtocolError)


def put(content: bytes, target: Path) -> None:
    """Replace a file in one step, as the renewing agent does."""
    fresh = target.with_suffix(".new")
    fresh.write_bytes(content)
    os.replace(fresh, target)


def renew(service: Service, ca: Authority) -> bytes:
    """Give the service a new certificate and key, and return the certificate."""
    cert, key = ca.issue(LOOPBACK)
    put(cert.read_bytes(), service.cert)
    put(key.read_bytes(), service.key)
    return cert.read_bytes()


def served(service: Service) -> bytes:
    """The certificate a new connection is shown."""
    return ssl.get_server_certificate(("127.0.0.1", service.port), timeout=5).encode()


@pytest.fixture
def ca(tmp_path: Path) -> Authority:
    return Authority(tmp_path, "internal-ca")


@pytest.fixture
def service(ca: Authority) -> Iterator[Service]:
    running = Service(ca)
    yield running
    running.stop()


def test_new_connections_get_the_renewed_certificate_and_open_ones_go_on(service: Service, ca: Authority) -> None:
    caller = ca.issue(uri("crypto-credit-bff"))
    url = f"https://127.0.0.1:{service.port}/"
    with httpx.Client(verify=service.context(caller), trust_env=False, timeout=5) as http:
        before = http.get(url).extensions["network_stream"]
        renewed = renew(service, ca)
        after = http.get(url)
        assert after.status_code == 200 and after.extensions["network_stream"].get_extra_info(
            "socket"
        ) is before.get_extra_info("socket")
    assert served(service).split() == renewed.split()
    assert service.get(caller) == 200


def test_the_caller_check_still_holds_after_a_renewal(service: Service, ca: Authority) -> None:
    renew(service, ca)
    with pytest.raises(REFUSED):
        service.get(ca.issue(uri("not-listed")))
    with pytest.raises(REFUSED):
        service.get(None)
    assert service.reached == 0


def test_a_new_ca_is_trusted_and_a_removed_one_is_not(service: Service, ca: Authority, tmp_path: Path) -> None:
    folder = tmp_path / "next"
    folder.mkdir()
    old_caller = ca.issue(uri("crypto-credit-bff"))
    next_ca = Authority(folder, "next-ca")
    new_caller = next_ca.issue(uri("crypto-credit-bff"))
    old_context, new_context = service.context(old_caller), service.context(new_caller)
    old_ca = ca.path.read_bytes()

    def status(context: ssl.SSLContext) -> int:
        with httpx.Client(verify=context, trust_env=False, timeout=5) as http:
            return http.get(f"https://127.0.0.1:{service.port}/").status_code

    with pytest.raises(REFUSED):
        status(new_context)
    put(old_ca + next_ca.path.read_bytes(), ca.path)  # P4: both during the change
    assert status(old_context) == status(new_context) == 200
    put(next_ca.path.read_bytes(), ca.path)
    assert status(new_context) == 200
    with pytest.raises(REFUSED):
        status(old_context)


@pytest.mark.parametrize("fault", ["key not renewed yet", "half a certificate", "no certificate", "empty CA"])
def test_files_that_cannot_be_used_do_not_stop_the_service(
    service: Service, ca: Authority, caplog: pytest.LogCaptureFixture, fault: str
) -> None:
    caplog.set_level(logging.INFO)
    caller, before, bundle = service.context(ca.issue(uri("crypto-credit-bff"))), served(service), ca.path.read_bytes()
    cert, key = ca.issue(LOOPBACK)
    if fault == "key not renewed yet":
        put(cert.read_bytes(), service.cert)
    elif fault == "half a certificate":
        put(cert.read_bytes()[:200], service.cert)
    elif fault == "no certificate":
        service.cert.unlink()
    else:
        put(b"", ca.path)
    for _ in range(3):
        assert served(service) == before
    assert caplog.text.count("Still using the previous workload certificate") == 1

    put(bundle, ca.path)
    put(cert.read_bytes(), service.cert)
    put(key.read_bytes(), service.key)
    assert served(service).split() == cert.read_bytes().split()
    assert "Reloaded the workload certificate" in caplog.text
    with httpx.Client(verify=caller, trust_env=False, timeout=5) as http:
        assert http.get(f"https://127.0.0.1:{service.port}/").status_code == 200
