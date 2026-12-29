import asyncio

import httpx
import pytest

from yaqith import monitor, vulnerabilities
from yaqith.checks import Scan
from yaqith.config import PortScan

APACHE = "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*"
XML = """<nmaprun><host><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"
 version="6.6.1p1 Ubuntu 2ubuntu2.13"><cpe>cpe:/a:openbsd:openssh:6.6.1p1</cpe>
 <cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx">
 <cpe>cpe:/a:igor_sysoev:nginx</cpe></service></port>
<port protocol="tcp" portid="81"><state state="closed"/><service name="x"/></port>
</ports></host></nmaprun>"""


def cve(number, base=9.8, severity="CRITICAL", version="2.4.7", **more):
    return {
        "id": f"CVE-2024-{number}", "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Something\n  bad."}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": base, "baseSeverity": severity}}]},
        "configurations": [{"nodes": [{"cpeMatch": [{
            "vulnerable": True, "criteria": f"cpe:2.3:a:apache:http_server:{version}:*:*"}]}]}],
        **more,
    }


def apache():
    return vulnerabilities.Software(80, "Apache httpd", "2.4.7", APACHE)


def test_reading_nmap():
    ssh, web = vulnerabilities.read_nmap(XML)
    assert ssh.port == 22 and ssh.cpe == "cpe:2.3:a:openbsd:openssh:6.6.1:p1:*:*:*:*:*:*"
    assert web.name == "nginx" and web.cpe is None  # no version, so nothing to compare


@pytest.mark.parametrize("bad", ["cpe:/o:linux:linux_kernel:5", "cpe:/a:x:y", "cpe:/a:x:y:1&z=2"])
def test_cpes_that_are_refused(bad):
    assert vulnerabilities.to_cpe23(bad) is None


def test_a_program_that_changed_owner_is_asked_about_by_its_new_name():
    assert vulnerabilities.to_cpe23("cpe:/a:igor_sysoev:nginx:1.18.0").startswith(
        "cpe:2.3:a:f5:nginx:1.18.0:")


@pytest.mark.parametrize("known", [0, 1])
def test_no_results_for_an_unknown_version_is_not_good_news(monkeypatch, known):
    async def fake(*_):
        return [apache()]

    def nvd(request):
        total = known if "cpes" in request.url.path else 0
        return httpx.Response(200, json={"totalResults": total, "vulnerabilities": []})
    monkeypatch.setattr(vulnerabilities, "identify", fake)
    found = asyncio.run(vulnerabilities.assess("x", [80], httpx.MockTransport(nvd), 0))
    assert found[0]["listed"] is bool(known)


def test_a_silent_host_keeps_its_last_answer_and_says_so(store):
    scan = PortScan("s", "Server", "s.test", expected=(80,), ports=(80,))
    monitor.record_scan(store, scan, Scan([80], [80]), 1000, [])
    monitor.record_scan(store, scan, Scan([], [80], [80]), 2000)
    kept = store.findings()["s"]
    assert kept["answered"] is False and kept["open"] == [80] and kept["seen"] == 1000


def test_ranking_and_counting():
    result = vulnerabilities.judge(apache(), [
        cve(1000, 5.3, "MEDIUM"), cve(1001), cve(1002, 7.5, "HIGH", cisaExploitAdd="2024-01-01"),
        cve(1003, version="*"),  # blames every version
        cve(1004, vulnStatus="Rejected"), cve(1005, metrics={}),
    ])
    assert result.counts == {"critical": 1, "high": 1, "medium": 1, "low": 0, "unscored": 1}
    assert [c["id"][-4:] for c in result.worst] == ["1002", "1001", "1000", "1005"]
    assert result.years == {"2024": 4}
    assert result.exploited == 1 and result.serious == ["CVE-2024-1001", "CVE-2024-1002"]
    assert result.worst[0]["text"] == "Something bad."


def test_a_version_range_counts_and_old_scores_are_read():
    entry = cve(1000, version="*", metrics={"cvssMetricV2": [
        {"type": "Primary", "baseSeverity": "HIGH", "cvssData": {"baseScore": 7.5}}]})
    entry["configurations"][0]["nodes"][0]["cpeMatch"][0]["versionEndExcluding"] = "2.4.10"
    assert vulnerabilities.judge(apache(), [entry]).counts["high"] == 1


def test_nvd_pages_are_joined_and_a_busy_answer_is_tried_again():
    seen = []

    def nvd(request):
        seen.append(str(request.url))
        if len(seen) == 1:
            return httpx.Response(429)
        start = int(request.url.params["startIndex"])
        page = [{"cve": {"id": i}} for i in range(3)][start:][:2]
        return httpx.Response(200, json={"totalResults": 3, "vulnerabilities": page})
    found = asyncio.run(vulnerabilities.ask_nvd(APACHE, httpx.MockTransport(nvd), pause=0))
    assert [c["id"] for c in found] == [0, 1, 2]
    assert "isVulnerable&noRejected" in seen[0]


def test_no_answer_is_not_good_news(monkeypatch):
    async def fake(*_):
        return [apache()]
    monkeypatch.setattr(vulnerabilities, "identify", fake)
    broken = httpx.MockTransport(lambda _: httpx.Response(500))
    assert asyncio.run(vulnerabilities.assess("x", [80], broken, 0)) is None


def test_only_allowed_hosts():
    listed = {"scanme.nmap.org"}
    for host in ("scanme.nmap.org", "192.168.1.1", "127.0.0.1", "localhost"):
        assert vulnerabilities.may_scan(host, listed)
    for host in ("8.8.8.8", "example.com"):
        assert not vulnerabilities.may_scan(host, listed)
    with pytest.raises(ValueError):
        asyncio.run(vulnerabilities.identify("-iL/etc/passwd", [80]))


def test_new_serious_ones_alert_once_and_a_failed_lookup_keeps_the_last_answer(store):
    scan = PortScan("s", "Server", "s.test", expected=(80,), ports=(80,), mine=True)
    found = Scan([80], [80])

    def software(*numbers):
        s = vulnerabilities.judge(apache(), [cve(n) for n in numbers])
        return [vulnerabilities.asdict(s)]
    monitor.record_scan(store, scan, found, 1000, software(1000))
    monitor.record_scan(store, scan, found, 2000, software(1000, 1001))
    monitor.record_scan(store, scan, found, 3000, None)
    assert [a["message"] for a in store.waiting_alerts()] == [
        "VULNERABLE: Apache httpd 2.4.7 on Server: CVE-2024-1000.",
        "VULNERABLE: Apache httpd 2.4.7 on Server: CVE-2024-1001."]
    kept = store.findings()["s"]
    assert kept["software_at"] == 2000 and kept["at"] == 3000
