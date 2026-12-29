"""Reads targets.toml and refuses mistakes early."""

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

# The ports attackers look for first: remote access, databases, file sharing.
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 80: "HTTP", 443: "HTTPS",
    445: "SMB", 1433: "SQL Server", 3306: "MySQL", 3389: "Remote Desktop",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP alt", 27017: "MongoDB",
}


@dataclass(frozen=True)
class Service:
    id: str
    name: str
    url: str  # https://..., http://... or tcp://host:port
    about: str = ""
    about_ar: str = ""
    drill: bool = False  # meant to fail, to prove that the alarms work
    mine: bool = False  # my own site, so its missing headers are mine to fix
    health: str = ""  # an address that answers "ok" only while the app itself runs
    accept: tuple[int, ...] = ()  # extra status codes that count as up

    @property
    def scheme(self) -> str:
        return urlsplit(self.url).scheme

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def port(self) -> int:
        return urlsplit(self.url).port or (80 if self.scheme == "http" else 443)


@dataclass(frozen=True)
class PortScan:
    id: str
    name: str
    host: str
    about: str = ""
    about_ar: str = ""
    expected: tuple[int, ...] = ()
    ports: tuple[int, ...] = tuple(COMMON_PORTS)
    every_hours: int = 24
    mine: bool = False  # my own server, so its problems are mine to fix


@dataclass(frozen=True)
class Config:
    services: tuple[Service, ...]
    scans: tuple[PortScan, ...] = ()
    retries: int = 3
    retry_wait: float = 4
    timeout: float = 15
    certificate_warning: int = 14
    keep_days: int = 90
    names: dict[str, str] = field(default_factory=dict)


def load(path: str | Path = "targets.toml") -> Config:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    services = tuple(
        Service(**{**s, "accept": tuple(s.get("accept", ()))}) for s in data.get("service", [])
    )
    scans = tuple(
        PortScan(**{k: tuple(v) if isinstance(v, list) else v for k, v in s.items()})
        for s in data.get("port_scan", [])
    )
    if not services:
        raise ValueError("targets.toml has no services")
    ids = [x.id for x in (*services, *scans)]
    if len(ids) != len(set(ids)):
        raise ValueError("every id in targets.toml must be different")
    for s in services:
        if s.scheme not in ("http", "https", "tcp") or not s.host:
            raise ValueError(f"{s.id}: the url must start with https://, http:// or tcp://")
        if s.scheme == "tcp" and not urlsplit(s.url).port:
            raise ValueError(f"{s.id}: a tcp:// url needs a port")
    names = {x.id: x.name for x in (*services, *scans)}
    return Config(services, scans, names=names, **data.get("settings", {}))
