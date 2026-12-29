"""The checks themselves. Nothing here touches the database."""

import asyncio
import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx
from cryptography import x509
from cryptography.x509.oid import NameOID

from .config import Config, PortScan, Service

USER_AGENT = "Yaqith/1.0 (+https://github.com/sattam-alshmlany/yaqith)"


@dataclass
class Result:
    service: str
    ok: bool
    ms: int | None = None
    status: int | None = None
    error: str | None = None
    headers: dict[str, bool] | None = None


@dataclass
class Certificate:
    valid: bool
    expires: int | None = None  # Unix time
    issuer: str | None = None
    protocol: str | None = None
    problem: str | None = None


@dataclass
class Scan:
    open: list[int] = field(default_factory=list)
    checked: list[int] = field(default_factory=list)
    silent: list[int] = field(default_factory=list)  # neither accepted nor refused

    @property
    def answered(self) -> bool:
        """If every port is silent the host may be off or blocking us, so nothing is known."""
        return len(self.silent) < len(self.checked)


def security_headers(headers) -> dict[str, bool]:
    """Which of the six headers that protect visitors does the site send?"""
    policy = headers.get("content-security-policy", "")
    return {
        "Strict-Transport-Security": "strict-transport-security" in headers,
        "Content-Security-Policy": bool(policy),
        "X-Content-Type-Options": headers.get("x-content-type-options", "").lower() == "nosniff",
        "Clickjacking protection": "x-frame-options" in headers or "frame-ancestors" in policy,
        "Referrer-Policy": "referrer-policy" in headers,
        "Permissions-Policy": "permissions-policy" in headers,
    }


def explain(error: Exception) -> str:
    """Turn a library error into words a person can act on."""
    text = f"{error} {error.__cause__ or ''}".lower()
    if "certificate has expired" in text:
        return "The certificate has expired"
    if "certificate" in text:
        return "The certificate is not trusted"
    if isinstance(error, (httpx.TimeoutException, TimeoutError)):
        return "No answer in time"
    if any(x in text for x in ("name or service", "getaddrinfo", "nodename", "name resolution")):
        return "The address was not found (DNS)"
    if "refused" in text:
        return "The connection was refused"
    return "The connection failed"


async def check_http(service: Service, timeout: float, transport=None) -> Result:
    # A new client each time, so the time includes DNS and the TLS handshake,
    # as it would for a first visitor.
    try:
        async with httpx.AsyncClient(
            timeout=timeout, follow_redirects=True, transport=transport,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            start = time.perf_counter()
            async with client.stream("GET", service.url) as reply:
                ms = round((time.perf_counter() - start) * 1000)
            ok = reply.status_code < 400 or reply.status_code in service.accept
            error = None if ok else f"The server answered with error {reply.status_code}"
            headers = security_headers(reply.headers) if ok else None
            if ok and service.health:
                # Some hosts answer 200 with a page of their own while the app is asleep.
                health = await client.get(service.health)
                if health.status_code != 200 or health.text.strip().lower() != "ok":
                    ok, error = False, "The page opens, but the app behind it is not running"
            return Result(service.id, ok, ms, reply.status_code, error, headers)
    except (httpx.HTTPError, httpx.InvalidURL, OSError) as error:
        return Result(service.id, False, error=explain(error))


async def check_tcp(service: Service, timeout: float) -> Result:
    start = time.perf_counter()
    try:
        async with asyncio.timeout(timeout):
            _, writer = await asyncio.open_connection(service.host, service.port)
        ms = round((time.perf_counter() - start) * 1000)
        writer.close()
        return Result(service.id, True, ms)
    except (OSError, TimeoutError) as error:
        return Result(service.id, False, error=explain(error))


async def check(service: Service, config: Config) -> Result:
    """Check once, and again before calling it down. One lost packet is not an outage."""
    result = None
    for attempt in range(config.retries):
        if attempt:
            await asyncio.sleep(config.retry_wait)
        if service.scheme == "tcp":
            result = await check_tcp(service, config.timeout)
        else:
            result = await check_http(service, config.timeout)
        if result.ok:
            break
    return result


def _handshake(host: str, port: int, timeout: float, verify: bool) -> tuple[bytes, str]:
    context = ssl.create_default_context()
    if not verify:
        # Used only to read the dates of a certificate that already failed.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True), tls.version()


def read_certificate(host: str, port: int = 443, timeout: float = 15) -> Certificate:
    problem = None
    try:
        try:
            der, protocol = _handshake(host, port, timeout, verify=True)
        except ssl.SSLCertVerificationError as error:
            problem = explain(error)
            der, protocol = _handshake(host, port, timeout, verify=False)
    except OSError as error:
        return Certificate(False, problem=problem or explain(error))
    certificate = x509.load_der_x509_certificate(der)
    names = certificate.issuer.get_attributes_for_oid(
        NameOID.ORGANIZATION_NAME
    ) or certificate.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    return Certificate(
        valid=problem is None,
        expires=int(certificate.not_valid_after_utc.timestamp()),
        issuer=str(names[0].value) if names else None,
        protocol=protocol,
        problem=problem,
    )


async def scan_ports(scan: PortScan, timeout: float = 4) -> Scan | None:
    """A plain connect scan, a few ports at a time. Returns None if the host is not found."""
    loop = asyncio.get_running_loop()
    try:
        address = (await loop.getaddrinfo(scan.host, None, type=socket.SOCK_STREAM))[0][4][0]
    except OSError:
        return None
    gate = asyncio.Semaphore(5)

    async def knock(port: int) -> str:
        async with gate:
            try:
                async with asyncio.timeout(timeout):
                    _, writer = await asyncio.open_connection(address, port)
                writer.close()
                return "open"
            except ConnectionRefusedError:
                return "closed"
            except (OSError, TimeoutError):
                return "silent"

    states = await asyncio.gather(*(knock(p) for p in scan.ports))
    return Scan([p for p, s in zip(scan.ports, states) if s == "open"], list(scan.ports),
                [p for p, s in zip(scan.ports, states) if s == "silent"])


async def check_all(config: Config) -> tuple[list[Result], dict[str, Certificate]]:
    secure = [s for s in config.services if s.scheme == "https"]
    results, certificates = await asyncio.gather(
        asyncio.gather(*(check(s, config) for s in config.services)),
        asyncio.gather(
            *(asyncio.to_thread(read_certificate, s.host, s.port, config.timeout) for s in secure)
        ),
    )
    return list(results), {s.id: c for s, c in zip(secure, certificates)}


def days_left(expires: int, now: int) -> int:
    return (expires - now) // 86400


def utc(moment: int) -> str:
    return datetime.fromtimestamp(moment, timezone.utc).strftime("%d %b %Y, %H:%M UTC")
