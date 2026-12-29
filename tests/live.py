"""Tests Yaqith against the outside world, on sites made for testing.

Every answer is compared with an independent tool: curl, OpenSSL, Nmap, or the CVE database itself.
Run it from the project folder: python tests/live.py
"""

import asyncio
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).parent.parent))

from yaqith import checks, monitor, report, vulnerabilities
from yaqith.config import Config, Service, load
from yaqith.store import Store

rows, failed = [], 0


def expect(what: str, ours, theirs, ok: bool | None = None):
    global failed
    ok = ours == theirs if ok is None else ok
    failed += not ok
    rows.append(f"| {'pass' if ok else '**FAIL**'} | {what} | {ours} | {theirs} |")
    print(rows[-1], flush=True)


def run(*command: str, text: str = "") -> str:
    done = subprocess.run(command, input=text, capture_output=True, text=True, timeout=200)
    return done.stdout.strip()


def certificate_end(host: str) -> int:
    shown = run("openssl", "s_client", "-connect", f"{host}:443", "-servername", host)
    end = run("openssl", "x509", "-noout", "-enddate", text=shown).removeprefix("notAfter=")
    return int(datetime.strptime(end, "%b %d %H:%M:%S %Y %Z").timestamp())


async def broken_sites():
    for host, reason in (
        ("expired.badssl.com", "The certificate has expired"),
        ("self-signed.badssl.com", "The certificate is not trusted"),
        ("wrong.host.badssl.com", "The certificate is not trusted"),
        ("untrusted-root.badssl.com", "The certificate is not trusted"),
        ("no-such-site.invalid", "The address was not found (DNS)"),
    ):
        result = await checks.check_http(Service("x", "X", f"https://{host}/"), 15)
        expect(f"{host} is down", result.error, reason)


async def real_sites(config: Config):
    for s in (s for s in config.services if not s.drill):
        ours = await checks.check(s, config)
        shown = run("curl", "-sL", "-A", checks.USER_AGENT, "-c", "/dev/null", "-o", "/dev/null",
                    "-D", "-", "-w", "\n%{http_code} %{time_starttransfer}", s.url)
        *_, last = shown.splitlines()
        status, seconds = last.split()
        expect(f"{s.name}: status", ours.status, int(status))
        blocks = [b for b in shown.replace("\r", "").split("\n\n") if b.lstrip().startswith("HTTP")]
        final = httpx.Headers([tuple(line.split(": ", 1)) for line in blocks[-1].splitlines()[1:]
                               if ": " in line])
        if ours.headers:
            expect(f"{s.name}: headers", sum(ours.headers.values()),
                   sum(checks.security_headers(final).values()))
        rows.append(f"| info | {s.name}: time | {ours.ms} ms | {float(seconds) * 1000:.0f} ms |")
        mine = await asyncio.to_thread(checks.read_certificate, s.host)
        expect(f"{s.name}: certificate end", mine.expires, certificate_end(s.host))
        if s.health:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                await client.get(s.url)
                awake = (await client.get(s.health)).text.strip() == "ok"
            expect(f"{s.name}: the app itself runs", ours.ok, awake)


async def an_outage():
    """A small server goes down and comes back. The incident must open and close."""
    async def reply(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        await writer.drain()
        writer.close()
    server = await asyncio.start_server(reply, "127.0.0.1", 0)
    other = await asyncio.start_server(reply, "127.0.0.1", 0)
    port, second = (s.sockets[0].getsockname()[1] for s in (server, other))
    config = Config((Service("a", "Mine", f"http://127.0.0.1:{port}/"),
                     Service("b", "Other", f"http://127.0.0.1:{second}/")),
                    retry_wait=0.1, names={"a": "Mine", "b": "Other"})
    start = int(time.time()) - 900
    with Store(path=":memory:") as store:
        await monitor.one_round(store, config, start)
        server.close()
        await server.wait_closed()
        await monitor.one_round(store, config, start + 300)
        expect("Outage: noticed", list(store.open_incidents()), ["a"])
        server = await asyncio.start_server(reply, "127.0.0.1", port)
        await monitor.one_round(store, config, start + 600)
        data = report.build(store, config, start + 600)
        expect("Outage: closed again", len(store.open_incidents()), 0)
        uptime = data["services"][0]["views"]["day"]["uptime"]
        expect("Outage: 1 of 3 checks failed", uptime, 66.667)
        expect("Outage: lasted 5 minutes", data["recovery"], 300)
        expect("Outage: alerts", len(store.waiting_alerts()), 2)
        server.close()
        other.close()


async def scans(config: Config):
    for scan in config.scans:
        found = await checks.scan_ports(scan)
        ports = ",".join(map(str, scan.ports))
        shown = run("nmap", "-Pn", "-sT", "-p", ports, "-oG", "-", scan.host)
        theirs = [p for p in scan.ports if f" {p}/open/" in shown or f"\t{p}/open/" in shown]
        expect(f"{scan.name}: open ports", found.open, theirs)
        rows.append(f"| info | {scan.name}: answered | {found.answered} | |")
        if not found.open:
            continue
        for s in await vulnerabilities.assess(scan.host, found.open) or []:
            name, total = f"{s['name']} {s['version']}", sum(s["counts"].values())
            raw = []
            if s["cpe"]:
                await asyncio.sleep(6)
                raw = httpx.get(f"{vulnerabilities.NVD}?cpeName={s['cpe']}&isVulnerable&noRejected",
                                timeout=60).json()["vulnerabilities"]
            named = [v for v in raw if vulnerabilities.names_a_version(v["cve"], s["cpe"])]
            expect(f"{name}: vulnerabilities", total, f"{len(named)} of {len(raw)} listed",
                   total == len(named) > 0)
            expect(f"{name}: used in real attacks", s["exploited"],
                   sum("cisaExploitAdd" in v["cve"] for v in named))
            if s["version"].startswith("2.4.49"):
                # The best known one of this version, seen in real attacks in 2021.
                expect(f"{name}: CVE-2021-41773 found", "CVE-2021-41773" in s["serious"], True)
            rows.append(f"| info | {name}: worst | {s['worst'][0]['id']} | {s['counts']} |")


async def main() -> int:
    config = load()
    await broken_sites()
    await real_sites(config)
    await an_outage()
    await scans(config)
    table = "\n".join(["| Result | Check | Yaqith | The other tool |", "|---|---|---|---|", *rows])
    print("\n" + table)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        Path(summary).write_text(table + "\n", encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
