import asyncio
import datetime
import ssl

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from yaqith import checks
from yaqith.config import Config, PortScan, Service

SITE = Service("a", "A", "https://a.test/")


def answer(handler, service=SITE):
    return asyncio.run(checks.check_http(service, 1, httpx.MockTransport(handler)))


def test_a_healthy_site():
    result = answer(lambda _: httpx.Response(200, headers={
        "Strict-Transport-Security": "max-age=1", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "frame-ancestors 'none'"}))
    assert result.ok and result.status == 200 and result.ms is not None
    assert [k for k, on in result.headers.items() if not on] == [
        "Referrer-Policy", "Permissions-Policy"]


def test_an_error_page_is_down():
    result = answer(lambda _: httpx.Response(503))
    assert not result.ok and "503" in result.error


def test_an_accepted_error_code_is_up():
    service = Service("a", "A", "https://a.test/", accept=(401,))
    assert answer(lambda _: httpx.Response(401), service).ok


@pytest.mark.parametrize("error, words", [
    (httpx.ConnectTimeout("slow"), "in time"),
    (httpx.ConnectError("[Errno -2] Name or service not known"), "DNS"),
    (httpx.ConnectError("certificate verify failed: certificate has expired"), "expired"),
    (httpx.ConnectError("[Errno 111] Connection refused"), "refused"),
])
def test_errors_are_explained(error, words):
    def fail(_):
        raise error
    assert words in answer(fail).error


def test_one_failure_is_tried_again(monkeypatch):
    answers = [checks.Result("a", False, error="x"), checks.Result("a", True, 5)]

    async def fake(*_):
        return answers.pop(0)
    monkeypatch.setattr(checks, "check_http", fake)
    assert asyncio.run(checks.check(SITE, Config((SITE,), retry_wait=0))).ok
    assert not answers


def test_tcp_and_port_scan_on_a_real_socket():
    async def go():
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            up = await checks.check_tcp(Service("t", "T", f"tcp://127.0.0.1:{port}"), 2)
            found = await checks.scan_ports(PortScan("s", "S", "127.0.0.1", ports=(1, port)))
        down = await checks.check_tcp(Service("t", "T", f"tcp://127.0.0.1:{port}"), 2)
        return port, up, found, down
    port, up, found, down = asyncio.run(go())
    assert up.ok and not down.ok
    assert found.open == [port] and found.checked == [1, port]


def test_an_untrusted_certificate_is_reported_and_still_read(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Nobody")])
    then = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1).not_valid_before(then)
            .not_valid_after(then + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    pem = tmp_path / "c.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))

    async def go():
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(pem)
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=context)
        async with server:
            port = server.sockets[0].getsockname()[1]
            return await asyncio.to_thread(checks.read_certificate, "127.0.0.1", port, 3)
    result = asyncio.run(go())
    assert not result.valid and "certificate" in result.problem
    assert result.expires == int(then.timestamp()) + 86400
    assert result.issuer == "Nobody" and result.protocol == "TLSv1.3"


@pytest.mark.parametrize("status, body, up", [(200, "ok", True), (400, "", False),
                                              (200, "<html>Zzzz</html>", False)])
def test_an_app_that_sleeps_behind_a_working_page_is_down(status, body, up):
    service = Service("a", "A", "https://a.test/", health="https://a.test/health")

    def handler(request):
        if request.url.path == "/health":
            return httpx.Response(status, text=body)
        return httpx.Response(200, text="a page")
    result = answer(handler, service)
    assert result.ok is up
    assert up or "not running" in result.error


def test_silence_is_not_the_same_as_closed():
    assert not checks.Scan([], [22, 80], [22, 80]).answered
    assert checks.Scan([], [22, 80], [22]).answered
