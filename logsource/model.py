"""Loading: the log sources with their SIEM, type, asset, collector and last event (sources.csv), one row per source
and day with events, volume, parsing errors, ingestion delay and clock skew (daily.csv), the collectors and their
last heartbeat (collectors.csv), the assets that must send logs (assets.csv) and the review settings
(settings.json). Forgiving column names. sources.csv is required."""
from __future__ import annotations

import csv
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

SOURCE_ALIASES = {
    "name": ["Source", "Name", "DataSource", "Host"], "siem": ["SIEM", "Platform", "Workspace"], "type": ["Type", "SourceType", "Category"],
    "asset": ["Asset", "Computer", "Device", "HostName"], "site": ["Site", "Location", "Office"], "collector": ["Collector", "Forwarder", "Agent", "Gateway"],
    "critical": ["Critical", "Tier"], "table": ["Table", "Index", "LogType", "Sourcetype", "DataType"], "last": ["LastEvent", "Last event", "LastSeen", "LastLog"],
    "silence": ["SilenceMin", "Max silence (min)", "ExpectedEveryMin"], "owner": ["Owner", "Team"],
}
DAILY_ALIASES = {
    "date": ["Date", "Day"], "source": ["Source", "Name", "Host"], "events": ["Events", "Count", "Rows"], "gb": ["GB", "BillableGB", "Volume (GB)", "SizeGB"],
    "parse": ["ParseErrors", "Unparsed", "Parse errors"], "lag": ["LagP95Min", "IngestionDelayP95Min", "Lag p95 (min)", "Lag"],
    "skew": ["SkewMin", "ClockSkewMin", "Clock skew (min)"],
}
COLLECTOR_ALIASES = {"name": ["Collector", "Name", "Forwarder", "Computer"], "siem": ["SIEM", "Platform"], "site": ["Site", "Location"],
                     "last": ["LastHeartbeat", "Last heartbeat", "LastSeen"], "version": ["Version", "AgentVersion"]}
ASSET_ALIASES = {"name": ["Asset", "Name", "Computer", "Device"], "type": ["Type", "Category"], "site": ["Site", "Location"],
                 "critical": ["Critical", "Tier"], "logs": ["Logs", "MustLog", "Must log", "SIEM"]}
FILES = {"sources.csv": "Log sources", "daily.csv": "Daily ingestion", "collectors.csv": "Collectors", "assets.csv": "Assets that must log"}


def _norm(s) -> str:
    s = unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode().lower()
    return re.sub(r"\s+", " ", s).strip()


def yes(v) -> bool:
    return _norm(v) in {"yes", "y", "true", "1", "x", "on", "critical", "tier 0", "tier 1", "tier0", "tier1"}


def parse_dt(v) -> datetime | None:
    s = str(v or "").strip().replace("Z", "")
    if "." in s and ("T" in s or ":" in s):
        s = s.split(".")[0]
    s = re.sub(r"[+-]\d\d:?\d\d$", "", s) if "T" in s else s
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d", "%d/%m/%Y",
                "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def num(v) -> float | None:
    s = str(v or "").strip().replace(" ", "")
    if not s:
        return None
    if s.count(",") == 1 and "." not in s and not re.fullmatch(r"-?\d{1,3},\d{3}", s):
        s = s.replace(",", ".")
    try:
        return float(s.replace(",", ""))
    except ValueError:
        return None


def siem(v) -> str:
    """'Microsoft Sentinel', 'Log Analytics' -> 'Sentinel'; 'Splunk Cloud' -> 'Splunk'; 'Chronicle', 'Google SecOps' -> 'SecOps'."""
    n = _norm(v)
    if "sentinel" in n or "log analytics" in n or "azure" in n:
        return "Sentinel"
    if "splunk" in n:
        return "Splunk"
    if "secops" in n or "chronicle" in n or "google" in n:
        return "SecOps"
    return str(v or "").strip() or "SIEM"


@dataclass
class Source:
    name: str
    siem: str = "SIEM"
    kind: str = ""
    asset: str = ""
    site: str = ""
    collector: str = ""
    critical: bool = False
    table: str = ""
    last: datetime | None = None
    silence: float | None = None   # minutes without an event before it is silent; empty: by type in settings
    owner: str = ""

    @property
    def label(self) -> str:
        return f"{self.name} ({self.kind}{', ' + self.table if self.table else ''})" if self.kind or self.table else self.name


@dataclass
class Day:
    day: date
    source: str
    events: int = 0
    gb: float = 0.0
    parse: int = 0
    lag: float | None = None
    skew: float | None = None


@dataclass
class Collector:
    name: str
    siem: str = "SIEM"
    site: str = ""
    last: datetime | None = None
    version: str = ""


@dataclass
class Asset:
    name: str
    kind: str = ""
    site: str = ""
    critical: bool = False


@dataclass
class Settings:
    organisation: str = "Your organisation"
    review: datetime = field(default_factory=datetime.now)
    silence_min: float = 60.0                 # default for any type not in silence_by_type
    silence_by_type: dict = field(default_factory=lambda: {"Domain controller": 30, "Firewall": 15, "Identity": 60, "EDR": 60, "Cloud": 120})
    collector_stale_min: float = 30.0
    baseline_days: int = 7                    # the first days of daily.csv, for the volume baseline
    recent_days: int = 2                      # the last days compared with the baseline
    drop_pct: float = 50.0                    # recent volume under this % of the baseline
    spike_x: float = 3.0                      # recent volume over this many times the baseline
    parse_amber_pct: float = 5.0
    parse_red_pct: float = 20.0               # on a critical source
    lag_amber_min: float = 15.0
    lag_red_min: float = 60.0                 # on a critical source
    skew_min: float = 5.0
    gb_price: float = 0.0                     # price per GB ingested, for the cost of spikes; 0: not shown
    currency: str = "€"
    score_amber: float = 95.0
    score_red: float = 90.0
    previous_score: float | None = None
    owners: dict = field(default_factory=lambda: {"soc": "SOC lead", "siem": "SIEM engineering", "infra": "Infrastructure team"})


@dataclass
class Data:
    sources: list[Source]
    days: list[Day] = field(default_factory=list)
    collectors: list[Collector] = field(default_factory=list)
    assets: list[Asset] = field(default_factory=list)
    settings: Settings = field(default_factory=Settings)
    files: dict = field(default_factory=dict)


def _read(path: Path) -> list[dict]:
    raw = path.read_bytes()
    text = raw.decode("utf-16") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8-sig")
    lines = [ln for ln in text.splitlines() if not ln.startswith("#TYPE")]
    head = lines[0] if lines else ""
    delim = "," if head.count(",") >= head.count(";") else ";"
    return list(csv.DictReader(lines, delimiter=delim))


def _rows(path: Path, aliases: dict) -> list[dict]:
    rows = _read(path)
    fields = list(rows[0].keys()) if rows else []
    lower = {_norm(f): f for f in fields if f}
    pick = {}
    for k, names in aliases.items():
        for n in names:
            if _norm(n) in lower:
                pick[k] = lower[_norm(n)]
                break
    return [{k: str(r.get(col) or "").strip() for k, col in pick.items()} for r in rows]


def _settings(path: Path) -> Settings:
    s = Settings()
    if not path.exists():
        return s
    for k, v in json.loads(path.read_text(encoding="utf-8")).items():
        if k == "review":
            s.review = parse_dt(v) or s.review
        elif k in ("owners", "silence_by_type") and isinstance(v, dict):
            getattr(s, k).update(v)
        elif hasattr(s, k):
            setattr(s, k, v)
    return s


def load(folder: Path) -> Data:
    folder = Path(folder)
    if not (folder / "sources.csv").exists():
        raise FileNotFoundError(f"{folder / 'sources.csv'} not found: see docs/data-format.md")
    d = Data(sources=[], settings=_settings(folder / "settings.json"))
    for r in _rows(folder / "sources.csv", SOURCE_ALIASES):
        r["name"] = r.get("name") or r.get("asset", "")
        if r.get("name"):
            d.sources.append(Source(r["name"], siem(r.get("siem")), r.get("type", ""), r.get("asset", "") or r["name"], r.get("site", ""), r.get("collector", ""),
                                    yes(r.get("critical")), r.get("table", ""), parse_dt(r.get("last")), num(r.get("silence")), r.get("owner", "")))
    d.files = {"sources.csv": len(d.sources)}
    f = folder / "daily.csv"
    if f.exists():
        for r in _rows(f, DAILY_ALIASES):
            dt = parse_dt(r.get("date"))
            if dt and r.get("source"):
                d.days.append(Day(dt.date(), r["source"], int(num(r.get("events")) or 0), num(r.get("gb")) or 0.0, int(num(r.get("parse")) or 0),
                                  num(r.get("lag")), num(r.get("skew"))))
        d.files["daily.csv"] = len(d.days)
    f = folder / "collectors.csv"
    if f.exists():
        for r in _rows(f, COLLECTOR_ALIASES):
            if r.get("name"):
                d.collectors.append(Collector(r["name"], siem(r.get("siem")), r.get("site", ""), parse_dt(r.get("last")), r.get("version", "")))
        d.files["collectors.csv"] = len(d.collectors)
    f = folder / "assets.csv"
    if f.exists():
        for r in _rows(f, ASSET_ALIASES):
            if r.get("name") and (not r.get("logs") or yes(r.get("logs"))):
                d.assets.append(Asset(r["name"], r.get("type", ""), r.get("site", ""), yes(r.get("critical"))))
        d.files["assets.csv"] = len(d.assets)
    return d
