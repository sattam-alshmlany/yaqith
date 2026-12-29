"""Turns the history into the one file that the status page reads."""

from collections import defaultdict

from .config import COMMON_PORTS, Config
from .store import Store

DAY = 86400
RIYADH = 3 * 3600  # days start at midnight in Riyadh
# How far back each view goes, and how wide one step on its chart is.
VIEWS = {"day": (DAY, 600), "week": (7 * DAY, 3600), "month": (30 * DAY, 4 * 3600)}


def percentile(values: list[int], share: float) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * share))]


def summarise(rows: list[dict], start: int, step: int) -> dict:
    """Group checks into steps of [time, typical ms, failed checks, all checks]."""
    steps = defaultdict(list)
    for r in rows:
        steps[(r["at"] - start) // step].append(r)
    points = []
    for index, group in sorted(steps.items()):
        good = [r["ms"] for r in group if r["ok"]]
        points.append([start + index * step, percentile(good, 0.5),
                       sum(not r["ok"] for r in group), len(group)])
    good = [r["ms"] for r in rows if r["ok"]]
    return {
        "points": points,
        "checks": len(rows),
        "uptime": round(100 * sum(r["ok"] for r in rows) / len(rows), 3) if rows else None,
        "typical": percentile(good, 0.5),
        "slow": percentile(good, 0.95),
    }


def daily(rows: list[dict], now: int) -> list[list[int]]:
    """The last 30 calendar days as [start of day, failed checks, all checks]."""
    today = (now + RIYADH) // DAY
    days = {d: [d * DAY - RIYADH, 0, 0] for d in range(today - 29, today + 1)}
    for r in rows:
        day = days.get((r["at"] + RIYADH) // DAY)
        if day:
            day[1] += not r["ok"]
            day[2] += 1
    return list(days.values())


def port_state(finding: dict, port: int) -> str | None:
    """open, closed or silent. None if the host has never answered."""
    if "open" not in finding:
        return None
    if port in finding["open"]:
        return "open"
    return "silent" if port in finding.get("silent", ()) else "closed"


def build(store: Store, config: Config, now: int) -> dict:
    rows = store.checks_since(now - 30 * DAY)
    by_service = defaultdict(list)
    for r in rows:
        by_service[r["service"]].append(r)
    findings, down = store.findings(), store.open_incidents()

    services = []
    for s in config.services:
        mine, found = by_service[s.id], findings.get(s.id, {})
        services.append({
            "id": s.id, "name": s.name, "about": s.about, "about_ar": s.about_ar,
            "drill": s.drill, "mine": s.mine,
            "url": s.url if s.scheme != "tcp" else None, "host": s.host,
            "up": s.id not in down if mine else None,
            "reason": down[s.id]["reason"] if s.id in down else None,
            "ms": mine[-1]["ms"] if mine else None,
            "views": {
                name: summarise([r for r in mine if r["at"] >= now - span], now - span, step)
                for name, (span, step) in VIEWS.items()
            },
            "days": daily(mine, now),
            "certificate": found.get("certificate"),
            "headers": found.get("headers"),
        })

    drills = {s.id for s in config.services if s.drill}
    month_ago = now - 30 * DAY
    incidents = [
        {
            "name": config.names.get(i["service"], i["service"]), "service": i["service"],
            "start": i["started_at"], "end": i["ended_at"], "reason": i["reason"],
            "failed": sum(not r["ok"] for r in by_service[i["service"]]
                          if i["started_at"] <= r["at"] <= (i["ended_at"] or now)),
        }
        for i in store.incidents(since=month_ago) if i["service"] not in drills
    ]
    repaired = [i["end"] - i["start"] for i in incidents if i["end"]]
    return {
        "generated": now,
        "checked": max((r["at"] for r in rows), default=None),
        "since": store.first_check(),
        "views": {name: {"span": span, "step": step} for name, (span, step) in VIEWS.items()},
        "certificate_warning": config.certificate_warning,
        "services": services,
        "scans": [
            {
                "id": s.id, "name": s.name, "host": s.host, "at": findings[s.id]["at"],
                "about": s.about, "about_ar": s.about_ar, "mine": s.mine,
                "answered": findings[s.id].get("answered", True),
                "seen": findings[s.id].get("seen"),
                "software_at": findings[s.id].get("software_at"),
                "software": findings[s.id].get("software"),
                "ports": [
                    {"port": p, "label": COMMON_PORTS.get(p, ""),
                     "state": port_state(findings[s.id], p), "expected": p in s.expected}
                    for p in findings[s.id]["checked"]
                ],
            }
            for s in config.scans if s.id in findings
        ],
        "incidents": incidents,
        "recovery": round(sum(repaired) / len(repaired)) if repaired else None,
    }
