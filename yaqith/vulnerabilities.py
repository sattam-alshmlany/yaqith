"""What runs behind an open port, and which known vulnerabilities its version may have.

Nmap reads the name and version that a server announces. The National Vulnerability Database
(NVD) says which published vulnerabilities affect that version. Nothing here tries to use one.
"""

import asyncio
import ipaddress
import os
import re
from dataclasses import asdict, dataclass, field

import httpx
from defusedxml import ElementTree

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAUSE = 6  # seconds between requests, as NVD asks
SEVERITIES = ("critical", "high", "medium", "low", "unscored")
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
CPES = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
# Nmap still uses the first owner's name for some programs. NVD knows them by the second.
RENAMED = {("igor_sysoev", "nginx"): ("f5", "nginx"), ("nginx", "nginx"): ("f5", "nginx"),
           ("redislabs", "redis"): ("redis", "redis")}
HOST = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.:-]*[A-Za-z0-9])?")


@dataclass
class Software:
    port: int
    name: str
    version: str
    cpe: str | None = None
    listed: bool = True  # False if NVD does not know this version, so nothing can be said
    counts: dict[str, int] = field(default_factory=lambda: dict.fromkeys(SEVERITIES, 0))
    exploited: int = 0
    years: dict[str, int] = field(default_factory=dict)  # by the year in the CVE number
    worst: list[dict] = field(default_factory=list)
    serious: list[str] = field(default_factory=list)  # critical, or used in real attacks


def may_scan(host: str, listed: set[str]) -> bool:
    """Only hosts listed in targets.toml, or private addresses such as a home network."""
    if host in listed:
        return True
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return host == "localhost"


def to_cpe23(cpe: str) -> str | None:
    """cpe:/a:vendor:product:version, from Nmap, in the form that NVD reads.

    Without a version every vulnerability the product ever had would match, so that is refused.
    """
    parts = cpe.removeprefix("cpe:/").split(":")
    if not cpe.startswith("cpe:/a:") or len(parts) < 4 or not parts[3]:
        return None
    kind, vendor, product, version, *rest = parts
    vendor, product = RENAMED.get((vendor, product), (vendor, product))
    update = rest[0] if rest and rest[0] else "*"
    # OpenSSH 6.6.1p1 is version 6.6.1, update p1.
    patched = re.fullmatch(r"(\d[\d.]*)(p\d+)", version)
    if patched and update == "*":
        version, update = patched.groups()
    if not all(re.fullmatch(r"[A-Za-z0-9._~*-]+", p) for p in (vendor, product, version, update)):
        return None
    return f"cpe:2.3:{kind}:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"


def read_nmap(xml: str) -> list[Software]:
    found = []
    for port in ElementTree.fromstring(xml).iter("port"):
        service, state = port.find("service"), port.find("state")
        if service is None or state is None or state.get("state") != "open":
            continue
        cpes = [to_cpe23(c.text or "") for c in service.iter("cpe")]
        found.append(Software(
            port=int(port.get("portid")),
            name=service.get("product") or service.get("name", "unknown"),
            version=service.get("version", ""),
            cpe=next((c for c in cpes if c), None),
        ))
    return found


async def identify(host: str, ports: list[int]) -> list[Software] | None:
    """Ask Nmap what is running. None if Nmap is missing or fails."""
    if not ports:
        return []
    if not HOST.fullmatch(host):
        raise ValueError(f"not a host name: {host!r}")
    try:
        process = await asyncio.create_subprocess_exec(
            "nmap", "-sT", "-sV", "--version-light", "-Pn", "--host-timeout", "120s",
            "-p", ",".join(map(str, ports)), "-oX", "-", host,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
        async with asyncio.timeout(150):
            output, _ = await process.communicate()
        return read_nmap(output.decode("utf-8", "replace"))
    except (OSError, TimeoutError, ElementTree.ParseError):
        return None


def names_a_version(cve: dict, cpe: str) -> bool:
    """False for old entries that blame every version of a product. They match everything."""
    product = cpe.split(":")[3:5]
    for configuration in cve.get("configurations", []):
        for node in configuration.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if match.get("vulnerable") and parts[3:5] == product and (
                    parts[5] not in ("*", "-") or any(k.startswith("version") for k in match)
                ):
                    return True
    return False


def score(cve: dict) -> tuple[float | None, str]:
    """The newest kind of score that the entry has."""
    metrics = cve.get("metrics", {})
    for kind in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        entries = sorted(metrics.get(kind, []), key=lambda m: m.get("type") != "Primary")
        if entries:
            data = entries[0]["cvssData"]
            severity = data.get("baseSeverity") or entries[0].get("baseSeverity") or "unscored"
            severity = severity.lower()
            return data["baseScore"], severity if severity in SEVERITIES else "low"
    return None, "unscored"


def judge(software: Software, cves: list[dict], keep: int = 5) -> Software:
    """Count and rank. Those used in real attacks come first, then the highest scores."""
    ranked = []
    for cve in cves:
        if not CVE_ID.fullmatch(cve.get("id", "")) or cve.get("vulnStatus") == "Rejected":
            continue
        if not names_a_version(cve, software.cpe):
            continue
        points, severity = score(cve)
        exploited = "cisaExploitAdd" in cve
        software.counts[severity] += 1
        software.exploited += exploited
        year = cve["id"][4:8]
        software.years[year] = software.years.get(year, 0) + 1
        if exploited or severity == "critical":
            software.serious.append(cve["id"])
        text = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
        text = " ".join(text.split())
        ranked.append({
            "id": cve["id"], "score": points, "severity": severity, "exploited": exploited,
            "text": text if len(text) <= 220 else text[:217].rsplit(" ", 1)[0] + "...",
        })
    ranked.sort(key=lambda c: (not c["exploited"], -(c["score"] or 0), c["id"]))
    software.worst = ranked[:keep]
    return software


async def ask_nvd(cpe: str, transport=None, pause: float = PAUSE) -> list[dict]:
    key = os.environ.get("NVD_API_KEY")
    async with httpx.AsyncClient(
        timeout=60, transport=transport, headers={"apiKey": key} if key else None,
    ) as client:
        # The flag has no value in NVD's own examples, so the address is written by hand.
        url, found, start = f"{NVD}?cpeName={cpe}&isVulnerable&noRejected", [], 0
        for attempt in range(8):
            if attempt:
                await asyncio.sleep(pause)
            reply = await client.get(f"{url}&startIndex={start}")
            if reply.status_code in (403, 429, 503):
                await asyncio.sleep(pause * 5)
                continue
            reply.raise_for_status()
            page = reply.json()
            found += [v["cve"] for v in page["vulnerabilities"]]
            start += len(page["vulnerabilities"])
            if start >= page["totalResults"] or not page["vulnerabilities"]:
                return found
    raise httpx.HTTPError("NVD did not answer")


async def is_listed(cpe: str, transport=None) -> bool:
    """Does NVD know this exact version? If not, "no vulnerabilities" would mean nothing."""
    key = os.environ.get("NVD_API_KEY")
    async with httpx.AsyncClient(
        timeout=60, transport=transport, headers={"apiKey": key} if key else None,
    ) as client:
        reply = await client.get(f"{CPES}?cpeMatchString={cpe}&resultsPerPage=1")
        reply.raise_for_status()
        return reply.json()["totalResults"] > 0


async def assess(host: str, ports: list[int], transport=None, pause: float = PAUSE):
    """The software behind each port with its known vulnerabilities. None if it cannot be told."""
    found = await identify(host, ports)
    if found is None:
        return None
    try:
        for number, software in enumerate(s for s in found if s.cpe):
            if number:
                await asyncio.sleep(pause)
            cves = await ask_nvd(software.cpe, transport, pause)
            if not cves:
                await asyncio.sleep(pause)
                software.listed = await is_listed(software.cpe, transport)
            judge(software, cves)
    except (httpx.HTTPError, KeyError, ValueError):
        return None  # A half answer would look like good news.
    return [asdict(s) for s in found]
