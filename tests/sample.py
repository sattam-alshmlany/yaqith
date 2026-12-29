"""Fills a local database with made-up checks, to work on the page: python tests/sample.py FOLDER"""

import json
import random
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from yaqith import monitor, report, vulnerabilities
from yaqith.checks import Certificate, Result, Scan
from yaqith.config import load
from yaqith.store import Store

DAYS = float(sys.argv[2]) if len(sys.argv) > 2 else 30


def software() -> list[dict]:
    text = "Made-up text for the design. It stands where NVD's description of the problem goes."
    rows = []
    for port, name, version, counts, scores in (
        (22, "OpenSSH", "6.6.1p1 Ubuntu 2ubuntu2.13", (2, 9, 24, 3, 0), (9.8, 9.8, 8.1)),
        (80, "Apache httpd", "2.4.7", (11, 27, 38, 2, 4), (9.0, 9.8, 9.8)),
    ):
        s = vulnerabilities.Software(port, name, version, "cpe")
        s.counts = dict(zip(vulnerabilities.SEVERITIES, counts))
        s.worst = [{"id": f"CVE-2000-{port}0{i}", "score": n, "text": text,
                    "severity": "critical" if n >= 9 else "high",
                    "exploited": port == 80 and i == 0}
                   for i, n in enumerate(scores)]
        total = sum(counts)
        shape = (3, 4, 6, 5, 8, 7, 11, 9, 12, 10, 14, 7)
        s.years = {str(2014 + i): round(total * n / sum(shape)) for i, n in enumerate(shape)}
        s.exploited = sum(c["exploited"] for c in s.worst)
        rows.append(vulnerabilities.asdict(s))
    return rows


def build(folder: str):
    random.seed(4)
    config, now = load(), int(time.time()) - 130
    base = {"wasl": 640, "streamlit": 310, "supabase": 180, "github": 120, "pypi": 70}
    headers = dict.fromkeys(
        ["Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options",
         "Clickjacking protection", "Referrer-Policy", "Permissions-Policy"], True)
    with Store(path=":memory:") as store:
        t = now - int(DAYS * 86400)
        while t < now:
            results = []
            for s in config.services:
                if s.drill:
                    results.append(Result(s.id, False, error="The certificate has expired"))
                    continue
                age = (now - t) / 3600
                broken = 9.1 < age < 10.3 if s.id == "wasl" else s.id == "pypi" and 200 < age < 201
                slow = 3 if random.random() < .012 else 1
                ms = int(base[s.id] * random.lognormvariate(0, 0.16) * slow)
                results.append(Result(s.id, False, None, 503, "The server answered with error 503")
                               if broken else Result(s.id, True, ms, 200, headers=None))
            monitor.record_results(store, config, results, t)
            t += random.choice([300, 300, 300, 420, 660])
        final = [Result(s.id, True, headers={k: i > n for n, k in enumerate(headers)})
                 for i, s in enumerate(config.services, 1) if not s.drill]
        certificates = {
            s.id: Certificate(not s.drill, now + (d * 86400), "Let's Encrypt", "TLSv1.3",
                              "The certificate has expired" if s.drill else None)
            for s, d in zip(config.services, [61, 74, 12, 203, 88, -4200])}
        monitor.record_security(store, config, final, certificates, now)
        lab, public = config.scans
        monitor.record_scan(store, lab, Scan([80, 8080], list(lab.ports)), now, software())
        monitor.record_scan(store, public, Scan([], list(public.ports), list(public.ports)), now)
        data = report.build(store, config, now)
    shutil.copytree("site", folder, dirs_exist_ok=True)
    Path(folder, "status.json").write_text(json.dumps(data, separators=(",", ":")))


if __name__ == "__main__":
    build(sys.argv[1])
