"""Checks every service in targets.toml once, and can write the status page."""

import argparse
import asyncio
import json
import os
import shutil
import sys
import time
from pathlib import Path

from . import alerts, checks, monitor, report, vulnerabilities
from .config import PortScan, load
from .store import Store


def scan_one(host: str, listed: set[str]) -> int:
    """Look at one machine on my own network and print what was found. Saves nothing."""
    if not vulnerabilities.may_scan(host, listed):
        print(f"{host} is not a private address and is not in targets.toml. "
              "Only scan machines you own or have permission to scan.")
        return 2

    async def go():
        found = await checks.scan_ports(PortScan("one", host, host))
        if not found:
            return None
        return found, await vulnerabilities.assess(host, found.open) if found.open else []

    answer = asyncio.run(go())
    if not answer:
        print(f"{host} was not found.")
        return 1
    found, software = answer
    if not found.answered:
        print(f"{host} did not answer on any port. It may be off, or a firewall may be hiding it.")
        return 1
    print(f"{host}: {len(found.open)} of {len(found.checked)} common ports are open.")
    if software is None:
        print("Open: " + ", ".join(map(str, found.open)))
        print("The versions could not be checked. Is Nmap installed, and is NVD reachable?")
        return 1
    for s in software:
        print(f"\n{s['port']}  {s['name']} {s['version']}".rstrip())
        if not s["cpe"]:
            print("    No version announced, so nothing to compare.")
            continue
        if not s["listed"]:
            print("    The vulnerability database does not list this version.")
            continue
        print("    Possible: " + ", ".join(f"{n} {k}" for k, n in s["counts"].items() if n)
              if any(s["counts"].values()) else "    No known vulnerabilities.")
        for c in s["worst"]:
            note = ", used in real attacks" if c["exploited"] else ""
            print(f"    {c['id']}  {c['score'] or 'unscored'}{note}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="yaqith", description=__doc__)
    parser.add_argument("--targets", default="targets.toml")
    parser.add_argument("--site", help="write the status page to this folder")
    parser.add_argument("--report-only", action="store_true",
                        help="build the page without checking")
    parser.add_argument("--scan", metavar="HOST", help="scan one machine on your own network")
    parser.add_argument("--scan-due", action="store_true",
                        help="only answer if a scan is due: exit code 0 for yes, 1 for no")
    options = parser.parse_args()

    config = load(options.targets)
    now = int(time.time())
    if options.scan:
        return scan_one(options.scan, {s.host for s in config.scans})
    if options.scan_due:
        with Store(os.environ.get("DATABASE_URL")) as store:
            return 0 if monitor.scans_due(store, config, now) else 1
    with Store(os.environ.get("DATABASE_URL")) as store:
        if not options.report_only:
            if monitor.run(store, config, now):
                sent = alerts.deliver(store)
                down = [config.names[s] for s in store.open_incidents()]
                print(f"Checked {len(config.services)} services. "
                      f"Down: {', '.join(down) or 'none'}. Alerts sent: {sent}.")
            else:
                print("Every service failed at once, so this machine is probably offline. "
                      "Nothing was recorded.")
        data = report.build(store, config, now)

    if options.site:
        site = Path(options.site)
        shutil.copytree("site", site, dirs_exist_ok=True)
        (site / "status.json").write_text(
            json.dumps(data, separators=(",", ":")), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
