"""One round: check everything, compare with last time, write down what changed."""

import asyncio
from dataclasses import asdict

from . import checks, vulnerabilities
from .config import COMMON_PORTS, Config
from .store import Store


def duration(seconds: int) -> str:
    minutes = max(1, round(seconds / 60))
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h {minutes} min" if minutes else f"{hours} h"
    return f"{hours // 24} days"


def record_results(store: Store, config: Config, results, now: int) -> bool:
    """Save the checks and open or close incidents. False if the round cannot be trusted."""
    real = {s.id for s in config.services if not s.drill}
    if len(real) > 1 and not any(r.ok for r in results if r.service in real):
        # Everything down at once is almost always our own connection.
        return False
    down = store.open_incidents()
    for r in results:
        store.add_check(r, now)
        name = config.names[r.service]
        if not r.ok and r.service not in down:
            store.open_incident(r.service, now, r.error)
            if r.service in real:
                store.add_alert(r.service, now, f"DOWN: {name}. {r.error}.")
        elif r.ok and r.service in down:
            lasted = duration(now - down[r.service]["started_at"])
            store.close_incident(r.service, now)
            if r.service in real:
                store.add_alert(r.service, now, f"UP: {name} is back after about {lasted}.")
    return True


def record_security(store: Store, config: Config, results, certificates, now: int):
    known = store.findings()
    headers = {r.service: r.headers for r in results}
    for s in config.services:
        before = known.get(s.id, {})
        data = {k: v for k, v in before.items() if k != "at"}
        if headers.get(s.id) is not None:
            data["headers"] = headers[s.id]
        c = certificates.get(s.id)
        if c and c.expires:
            data["certificate"] = asdict(c)
            left = checks.days_left(c.expires, now)
            # Warn once for each certificate, not once in every round.
            if left <= config.certificate_warning and data.get("warned") != c.expires:
                data["warned"] = c.expires
                if not s.drill:
                    when = f"expires in {left} days" if left >= 0 else "has expired"
                    store.add_alert(s.id, now, f"CERTIFICATE: {s.name}'s certificate {when}.")
        if data:
            store.save_finding(s.id, now, data)


def record_scan(store: Store, scan, found, now: int, software: list[dict] | None = None):
    last = store.findings().get(scan.id, {})
    if not found.answered:
        # Keep what was known, and say that this time there was no answer.
        store.save_finding(scan.id, now, {**last, "answered": False, "checked": found.checked})
        return
    before = last.get("open", scan.expected)
    for port in found.open:
        if port not in scan.expected and port not in before:
            label = COMMON_PORTS.get(port, "unknown service")
            store.add_alert(scan.id, now, f"PORT: {port} ({label}) is now open on {scan.name}.")
    data = {"answered": True, "seen": now, "open": found.open, "checked": found.checked,
            "silent": found.silent,
            "software": last.get("software"), "software_at": last.get("software_at")}
    if software is not None:
        known = {i for s in last.get("software") or [] for i in s["serious"]}
        for s in software:
            new = [i for i in s["serious"] if i not in known]
            if new and scan.mine:
                more = f" and {len(new) - 3} more" if len(new) > 3 else ""
                store.add_alert(scan.id, now, f"VULNERABLE: {s['name']} {s['version']} on "
                                              f"{scan.name}: {', '.join(new[:3])}{more}.")
        data |= {"software": software, "software_at": now}
    store.save_finding(scan.id, now, data)


def scans_due(store: Store, config: Config, now: int) -> list:
    # 10 minutes of slack, so a daily scan does not drift later every day.
    known = store.findings()
    return [s for s in config.scans
            if now - known.get(s.id, {}).get("at", 0) >= s.every_hours * 3600 - 600]


async def one_round(store: Store, config: Config, now: int) -> bool:
    results, certificates = await checks.check_all(config)
    trusted = record_results(store, config, results, now)
    if not trusted:
        return False
    record_security(store, config, results, certificates, now)
    for scan in scans_due(store, config, now):
        found = await checks.scan_ports(scan)
        if found:
            software = None
            if found.open:  # with no open port there is nothing to ask, so the last answer stays
                software = await vulnerabilities.assess(scan.host, found.open)
            record_scan(store, scan, found, now, software)
    store.forget_before(now - config.keep_days * 86400)
    return True


def run(store: Store, config: Config, now: int) -> bool:
    return asyncio.run(one_round(store, config, now))
