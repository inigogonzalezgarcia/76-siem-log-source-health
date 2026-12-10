"""The review. First what has stopped: log sources with no event for longer than their type allows, and collectors
(agents, forwarders) with no heartbeat, which silence every source behind them. Then coverage: critical assets that
must log and have no source, and sites whose sources all depend on one collector. Then volume: sources whose daily
volume has dropped (a lost table or category) or jumped (debug logging, a loop, cost). Then quality: events the SIEM
cannot parse, ingestion delay and clock skew. Each finding has a severity, an owner and a due date; a score;
decisions."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta
from statistics import median

from .model import Data, Source, _norm

AREAS = {"silent": "Silent sources and collectors", "coverage": "Coverage", "volume": "Ingestion volume", "quality": "Parsing, delay and time"}
SEV = {"RED": 0, "AMBER": 1}


@dataclass
class Finding:
    code: str
    severity: str
    area: str
    subject: str
    text: str
    owner: str = ""
    due: datetime | None = None
    action: str = ""


@dataclass
class Review:
    findings: list[Finding] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)
    collectors: list[dict] = field(default_factory=list)
    sites: list[dict] = field(default_factory=list)
    decisions: list[dict] = field(default_factory=list)
    score: float = 0.0
    status: str = "GREEN"
    clean: int = 0
    total: int = 0
    days: list = field(default_factory=list)


def pl(n: float, word: str, plural: str | None = None) -> str:
    return f"{n:g} {word if n == 1 else plural or word + 's'}"


def _list(xs, n: int = 6) -> str:
    xs = list(xs)
    return ", ".join(xs[:n]) + (f" and {len(xs) - n} more" if len(xs) > n else "")


def pct(a: float, b: float) -> float:
    return round(100 * a / b, 1) if b else 0.0


def workday(x: datetime) -> datetime:
    while x.weekday() >= 5:
        x += timedelta(days=1)
    return x


def ago(minutes: float) -> str:
    m = round(minutes)
    if m < 120:
        return f"{m} min"
    if m < 48 * 60:
        return f"{m // 60} h"
    return f"{m // 1440} days {m % 1440 // 60} h"


def review(d: Data) -> Review:
    s, own = d.settings, d.settings.owners
    rv = Review()
    now = s.review
    today = now.date()
    bad = defaultdict(set)
    by_name = {x.name: x for x in d.sources}
    days = defaultdict(list)
    for x in d.days:
        if x.source in by_name:
            days[x.source].append(x)
    for v in days.values():
        v.sort(key=lambda x: x.day)
    rv.days = sorted({x.day for x in d.days})
    base_days = set(rv.days[:s.baseline_days])
    recent = set(rv.days[-s.recent_days:]) if len(rv.days) > s.baseline_days else set()

    def add(f: Finding, names=(), days: int | None = None):
        f.due = workday(datetime.combine(today + timedelta(days=days if days is not None else 1 if f.severity == "RED" else 7), time(17, 0)))
        rv.findings.append(f)
        for n in names:
            bad[n].add(f.code)

    def owner(x: Source, default: str = "siem") -> str:
        return x.owner or own[default]

    def limit(x: Source) -> float:
        if x.silence:
            return x.silence
        for k, v in s.silence_by_type.items():
            if _norm(k) == _norm(x.kind):
                return float(v)
        return s.silence_min

    # --- collectors and silent sources
    coll = {c.name: c for c in d.collectors}
    stale = {}
    for c in d.collectors:
        if c.last and (now - c.last).total_seconds() / 60 > s.collector_stale_min:
            stale[c.name] = c
    silent = {}
    for x in d.sources:
        if x.last is None:
            continue
        gap = (now - x.last).total_seconds() / 60
        if gap > limit(x):
            silent[x.name] = gap
    for name, c in sorted(stale.items()):
        behind = [x for x in d.sources if x.collector == name]
        crit = [x for x in behind if x.critical]
        add(Finding("COLL-STALE", "RED" if crit else "AMBER", "silent", name,
                    f"{c.siem} collector{' at ' + c.site if c.site else ''} with no heartbeat for {ago((now - c.last).total_seconds() / 60)} (last {c.last:%a %d %b %H:%M})"
                    + (f": {pl(len(behind), 'source')} behind it, {len(crit)} critical: {_list(x.name for x in behind)}" if behind else ": no sources mapped to it"),
                    own["infra"], None, "Check the service, the disk and the certificate on the collector, restart it, and confirm the sources behind it send again"),
            [x.name for x in behind])
    for x in sorted(d.sources, key=lambda x: (not x.critical, x.name)):
        if x.name not in silent:
            continue
        via = f"; it goes through {x.collector}, which has no heartbeat either" if x.collector in stale else ""
        add(Finding("SRC-SILENT", "RED" if x.critical else "AMBER", "silent", x.name,
                    f"{x.label}, {x.siem}{', ' + x.site if x.site else ''}{', critical' if x.critical else ''}: no event for {ago(silent[x.name])} "
                    f"(last {x.last:%a %d %b %H:%M}; the limit for {x.kind or 'this source'} is {ago(limit(x))}){via}",
                    owner(x), None, "Find out whether the device stopped logging or the path to the SIEM broke (agent, data collection rule, "
                    "forwarder, syslog destination, API credentials), reconnect it, and look in the gap for what the alerts could not see"), [x.name])

    # --- coverage
    have = {_norm(x.asset) for x in d.sources} | {_norm(x.name) for x in d.sources}
    missing = [a for a in d.assets if _norm(a.name) not in have]
    for sev, xs in (("RED", [a for a in missing if a.critical]), ("AMBER", [a for a in missing if not a.critical])):
        if xs:
            add(Finding("COV-MISSING", sev, "coverage", "Assets that must log", f"{pl(len(xs), 'asset')}{' (critical)' if sev == 'RED' else ''} that must send logs and have no "
                        "source in any SIEM: " + _list(f"{a.name} ({a.kind}{', ' + a.site if a.site else ''})" for a in xs),
                        own["siem"], None, "Connect them, or record why they do not need to log; add the step to the build checklist so new assets "
                        "arrive connected"), days=5 if sev == "RED" else 14)
    by_site = defaultdict(list)
    for x in d.sources:
        if x.collector and x.site:
            by_site[x.site].append(x)
    for site, xs in sorted(by_site.items()):
        cs = {x.collector for x in xs}
        crit = [x for x in xs if x.critical]
        if len(cs) == 1 and len(xs) >= 3 and crit:
            add(Finding("COV-SINGLE", "AMBER", "coverage", site, f"All {len(xs)} sources at {site} that use a collector ({len(crit)} critical) go through one, "
                        f"{next(iter(cs))}: when it stops, they all go dark", own["infra"], None,
                        "Add a second collector and split or duplicate the critical sources across both"), days=30)

    # --- volume
    for x in d.sources:
        if x.name in silent:
            continue
        xs = days.get(x.name, [])
        base = [y.gb for y in xs if y.day in base_days]
        rec = [y for y in xs if y.day in recent]
        if len(base) < 3 or len(rec) < s.recent_days:
            continue
        b = median(base)
        if b <= 0:
            continue
        if all(y.gb < b * s.drop_pct / 100 for y in rec):
            r = sum(y.gb for y in rec) / len(rec)
            add(Finding("VOL-DROP", "RED" if x.critical else "AMBER", "volume", x.name,
                        f"{x.label}, {x.siem}{', critical' if x.critical else ''}: {r:,.2f} GB a day on the last {pl(s.recent_days, 'day')}, {round(100 - 100 * r / b)} % under "
                        f"its usual {b:,.2f} GB: still sending, but part of the data is missing",
                        owner(x), None, "Compare which tables, categories or event types stopped (a diagnostic setting, a data collection rule, an "
                        "audit policy or a filter changed), and restore them"), [x.name], 2 if x.critical else 7)
        elif all(y.gb > b * s.spike_x for y in rec):
            r = sum(y.gb for y in rec) / len(rec)
            cost = f", about {s.currency}{(r - b) * s.gb_price * 30:,.0f} more a month" if s.gb_price else ""
            add(Finding("VOL-SPIKE", "AMBER", "volume", x.name,
                        f"{x.label}, {x.siem}: {r:,.2f} GB a day on the last {pl(s.recent_days, 'day')}, {r / b:.1f} times its usual {b:,.2f} GB{cost}",
                        owner(x), None, "Find what changed (debug logging, a new rule logging everything, a loop) and turn it back; filter what "
                        "no detection uses before it reaches the SIEM"), [x.name])

    # --- quality
    for x in d.sources:
        rec = [y for y in days.get(x.name, []) if y.day in recent and y.events]
        if not rec or x.name in silent:
            continue
        p = pct(sum(y.parse for y in rec), sum(y.events for y in rec))
        if p >= s.parse_amber_pct:
            add(Finding("PARSE-ERRORS", "RED" if x.critical and p >= s.parse_red_pct else "AMBER", "quality", x.name,
                        f"{x.label}, {x.siem}{', critical' if x.critical else ''}: {p:g} % of the events on the last {pl(s.recent_days, 'day')} cannot be parsed, "
                        "so the fields the detections read are empty", owner(x), None,
                        "Look at the unparsed events: a firmware or format change usually needs the parser or the add-on updated"), [x.name], 2 if x.critical else 7)
        lags = [y.lag for y in rec if y.lag is not None]
        if lags and min(lags) >= s.lag_amber_min:
            red = x.critical and min(lags) >= s.lag_red_min
            add(Finding("LAG-HIGH", "RED" if red else "AMBER", "quality", x.name,
                        f"{x.label}, {x.siem}{', critical' if x.critical else ''}: 95 % of events arrive within {max(lags):g} min, not {s.lag_amber_min:g}: "
                        "an alert on it fires that late", owner(x), None,
                        "Check the collection interval, the queue on the collector or the cloud connector's polling; for critical sources, "
                        "move to streaming or a shorter interval"), [x.name], 3 if red else 7)
    skew = []
    for x in d.sources:
        ys = [y for y in days.get(x.name, []) if y.skew is not None and abs(y.skew) >= s.skew_min]
        if ys and x.name not in silent:
            skew.append((x, max(ys, key=lambda y: abs(y.skew)).skew))
    if skew:
        add(Finding("CLOCK-SKEW", "AMBER", "quality", "Clocks", f"{pl(len(skew), 'source')} whose events are stamped {s.skew_min:g} min or more off the time they arrive: "
                    + _list(f"{x.name} {'+' if k > 0 else ''}{k:g} min" for x, k in skew) + "; correlation across sources and time windows in rules go wrong",
                    own["infra"], None, "Point them to the NTP servers and check their time zone; a whole hour off is usually a wrong time zone or summer time"),
            [x.name for x, _ in skew])

    # --- tables, score and decisions
    for x in sorted(d.sources, key=lambda x: (not bad[x.name], x.siem, x.site, x.name)):
        ys = days.get(x.name, [])
        base = [y.gb for y in ys if y.day in base_days]
        rec = [y for y in ys if y.day in recent]
        rv.sources.append({"source": x.name, "siem": x.siem, "type": x.kind, "table": x.table, "asset": x.asset, "site": x.site, "collector": x.collector,
                           "critical": "yes" if x.critical else "no", "last_event": f"{x.last:%Y-%m-%d %H:%M}" if x.last else "",
                           "silent_min": round(silent[x.name]) if x.name in silent else "",
                           "baseline_gb": round(median(base), 3) if base else "", "recent_gb": round(sum(y.gb for y in rec) / len(rec), 3) if rec else "",
                           "parse_pct": pct(sum(y.parse for y in rec), sum(y.events for y in rec)) if rec and sum(y.events for y in rec) else "",
                           "lag_p95_min": max((y.lag for y in rec if y.lag is not None), default=""), "owner": owner(x), "findings": " ".join(sorted(bad[x.name]))})
    for c in sorted(d.collectors, key=lambda c: (c.name not in stale, c.siem, c.name)):
        behind = [x for x in d.sources if x.collector == c.name]
        rv.collectors.append({"collector": c.name, "siem": c.siem, "site": c.site, "version": c.version, "last_heartbeat": f"{c.last:%Y-%m-%d %H:%M}" if c.last else "",
                              "sources": len(behind), "critical": sum(1 for x in behind if x.critical), "findings": "COLL-STALE" if c.name in stale else ""})
    for site in sorted({x.site for x in d.sources if x.site} | {a.site for a in d.assets if a.site}):
        mine = [x for x in d.sources if x.site == site]
        rv.sites.append({"site": site, "sources": len(mine), "critical": sum(1 for x in mine if x.critical), "silent": sum(1 for x in mine if x.name in silent),
                         "with_findings": sum(1 for x in mine if bad[x.name]), "missing": sum(1 for a in missing if a.site == site),
                         "collectors": " ".join(sorted({x.collector for x in mine if x.collector}))})
    rv.total = len(d.sources)
    rv.clean = sum(1 for x in d.sources if not bad[x.name])
    rv.score = pct(rv.clean, rv.total) if rv.total else 100.0

    def has(*codes):
        return [f for f in rv.findings if f.code in codes]

    def dec(t, detail, owner_, days_):
        rv.decisions.append({"decision": t, "detail": detail, "owner": owner_, "due": workday(datetime.combine(today + timedelta(days=days_), time(17, 0)))})
    if has("SRC-SILENT", "COLL-STALE"):
        xs = has("COLL-STALE") + [f for f in has("SRC-SILENT") if f.severity == "RED"]
        am = [f for f in has("SRC-SILENT") if f.severity == "AMBER"]
        dec("Reconnect the silent sources and collectors today, and look in the gap", "; ".join(
            f"{f.subject}: " + ("collector silent" if f.code == "COLL-STALE" else "silent " + f.text.split("no event for ")[1].split(" (")[0]) for f in xs)
            + (f"; {pl(len(am), 'other source')} silent" if am else ""), own["soc"], 1)
    if has("COV-MISSING"):
        dec("Connect the assets that send nothing, the critical ones first", "; ".join(f.text.split(":", 1)[1].strip() for f in has("COV-MISSING")), own["siem"], 5)
    if has("PARSE-ERRORS", "VOL-DROP"):
        dec("Fix the parsing and the data that stopped arriving", "; ".join(f"{f.subject}: " + ("events not parsed" if f.code == "PARSE-ERRORS" else "volume dropped")
            + (" (critical)" if f.severity == "RED" else "") for f in has("PARSE-ERRORS", "VOL-DROP")), own["siem"], 2)
    if has("LAG-HIGH", "CLOCK-SKEW"):
        dec("Bring ingestion delay and clocks back in line", "; ".join(f"{f.subject}: late" if f.code == "LAG-HIGH" else f"clock off on {f.text.split(' ')[0]} sources" for f in has("LAG-HIGH", "CLOCK-SKEW")),
            own["siem"], 7)
    if has("VOL-SPIKE", "COV-SINGLE"):
        dec("Turn off the noise and add a second collector where a site depends on one", "; ".join(f"{f.subject}: " + ("volume spike" if f.code == "VOL-SPIKE" else "single collector")
            for f in has("VOL-SPIKE", "COV-SINGLE")), own["infra"], 14)

    red = any(f.severity == "RED" for f in rv.findings)
    amber = any(f.severity == "AMBER" for f in rv.findings)
    rv.status = "RED" if red or rv.score < s.score_red else "AMBER" if amber or rv.score < s.score_amber else "GREEN"
    rv.findings.sort(key=lambda f: (SEV[f.severity], list(AREAS).index(f.area), f.code, f.subject))
    return rv


def summary(d: Data, rv: Review) -> dict:
    codes = [set(r["findings"].split()) for r in rv.sources]
    return {"status": rv.status, "score": rv.score, "previous": d.settings.previous_score, "sources": rv.total, "clean": rv.clean,
            "critical": sum(1 for x in d.sources if x.critical), "siems": sorted({x.siem for x in d.sources}), "days": len(rv.days),
            "silent": sum(1 for c in codes if "SRC-SILENT" in c), "collectors_stale": sum(1 for c in rv.collectors if c["findings"]),
            "missing": sum(int(f.text.split(" ")[0]) for f in rv.findings if f.code == "COV-MISSING"),
            "volume": sum(1 for c in codes if c & {"VOL-DROP", "VOL-SPIKE"}), "quality": sum(1 for c in codes if c & {"PARSE-ERRORS", "LAG-HIGH", "CLOCK-SKEW"}),
            "red": sum(1 for f in rv.findings if f.severity == "RED"), "amber": sum(1 for f in rv.findings if f.severity == "AMBER"), "decisions": len(rv.decisions)}
