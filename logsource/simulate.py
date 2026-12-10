"""The fictional demo: Fabrikam Logistics, with its head office and data centre in Madrid, warehouses in Valencia and
Zaragoza and a new one in Sevilla, reviewing the health of its log sources on Thursday 10 December 2026 at 09:00:
cloud, identity and Windows logs in Microsoft Sentinel, network, Linux and application logs in Splunk through heavy
forwarders, 14 days of daily ingestion, the collectors and the assets that must log. Every company, host and figure
is made up; the problems are placed on purpose. The output is deterministic: the same files every run."""
from __future__ import annotations

import csv
import json
import random
from datetime import date, datetime, timedelta
from pathlib import Path

REVIEW = datetime(2026, 12, 10, 9, 0)
DAYS = [date(2026, 11, 26) + timedelta(days=n) for n in range(14)]   # Thu 26 Nov to Wed 9 Dec

SETTINGS = {
    "organisation": "Fabrikam Logistics",
    "review": REVIEW.strftime("%Y-%m-%d %H:%M:%S"),
    "silence_min": 60.0,
    "silence_by_type": {"Domain controller": 30, "Firewall": 15, "Identity": 60, "EDR": 60, "Cloud": 120, "Email": 120},
    "collector_stale_min": 30.0,
    "baseline_days": 7,
    "recent_days": 2,
    "drop_pct": 50.0,
    "spike_x": 3.0,
    "parse_amber_pct": 5.0,
    "parse_red_pct": 20.0,
    "lag_amber_min": 15.0,
    "lag_red_min": 60.0,
    "skew_min": 5.0,
    "score_amber": 95.0,
    "score_red": 90.0,
    "previous_score": 81.8,
    "owners": {"soc": "SOC lead", "siem": "SIEM engineering", "infra": "Infrastructure team"},
}

# name, SIEM, type, table, site, collector, critical, GB a day, owner
SOURCES = [
    ("Entra ID sign-ins", "Sentinel", "Identity", "SigninLogs", "Cloud", "", True, 2.4, "Identity team"),
    ("Entra ID audit", "Sentinel", "Identity", "AuditLogs", "Cloud", "", True, 0.35, "Identity team"),
    ("Microsoft 365 audit", "Sentinel", "Cloud", "OfficeActivity", "Cloud", "", False, 1.1, "Microsoft 365 team"),
    ("Defender for Endpoint", "Sentinel", "EDR", "DeviceEvents", "Cloud", "", True, 7.8, "Security engineering"),
    ("Defender for Office 365", "Sentinel", "Email", "EmailEvents", "Cloud", "", False, 0.9, "Security engineering"),
    ("Azure activity", "Sentinel", "Cloud", "AzureActivity", "Cloud", "", True, 0.25, "Cloud team"),
    ("AWS CloudTrail", "Sentinel", "Cloud", "AWSCloudTrail", "Cloud", "", True, 1.6, "Cloud team"),
    ("Key Vault diagnostics", "Sentinel", "Cloud", "AzureDiagnostics", "Cloud", "", False, 0.08, "Cloud team"),
    ("dc-mad-01", "Sentinel", "Domain controller", "SecurityEvent", "Madrid", "", True, 1.6, ""),
    ("dc-mad-02", "Sentinel", "Domain controller", "SecurityEvent", "Madrid", "", True, 1.5, ""),
    ("dc-val-01", "Sentinel", "Domain controller", "SecurityEvent", "Valencia", "", True, 0.9, ""),
    ("dc-val-02", "Sentinel", "Domain controller", "SecurityEvent", "Valencia", "", True, 0.8, ""),
    ("dc-zgz-01", "Sentinel", "Domain controller", "SecurityEvent", "Zaragoza", "", True, 0.7, ""),
    ("fs-mad-01", "Sentinel", "Windows Server", "SecurityEvent", "Madrid", "", False, 0.6, ""),
    ("fs-val-01", "Sentinel", "Windows Server", "SecurityEvent", "Valencia", "", False, 0.3, ""),
    ("erp-mad-01", "Sentinel", "Windows Server", "SecurityEvent", "Madrid", "", True, 0.5, ""),
    ("erp-mad-02", "Sentinel", "Windows Server", "SecurityEvent", "Madrid", "", True, 0.5, ""),
    ("rds-mad-01", "Sentinel", "Windows Server", "SecurityEvent", "Madrid", "", False, 0.7, ""),
    ("rds-mad-02", "Sentinel", "Windows Server", "SecurityEvent", "Madrid", "", False, 0.7, ""),
    ("app-mad-01", "Sentinel", "Windows Server", "SecurityEvent", "Madrid", "", False, 0.2, ""),
    ("app-mad-02", "Sentinel", "Windows Server", "SecurityEvent", "Madrid", "", False, 0.2, ""),
    ("app-mad-03", "Sentinel", "Windows Server", "SecurityEvent", "Madrid", "", False, 0.2, ""),
    ("prn-val-01", "Sentinel", "Windows Server", "SecurityEvent", "Valencia", "", False, 0.1, ""),
    ("fw-mad-01", "Splunk", "Firewall", "fortigate_traffic", "Madrid", "hf-mad-01", True, 8.6, "Network team"),
    ("fw-mad-02", "Splunk", "Firewall", "fortigate_traffic", "Madrid", "hf-mad-02", True, 8.2, "Network team"),
    ("sw-mad-core-01", "Splunk", "Switch", "cisco:ios", "Madrid", "hf-mad-01", False, 0.15, "Network team"),
    ("sw-mad-core-02", "Splunk", "Switch", "cisco:ios", "Madrid", "hf-mad-02", False, 0.15, "Network team"),
    ("sw-mad-acc-01", "Splunk", "Switch", "cisco:ios", "Madrid", "hf-mad-01", False, 0.05, "Network team"),
    ("sw-mad-acc-02", "Splunk", "Switch", "cisco:ios", "Madrid", "hf-mad-02", False, 0.05, "Network team"),
    ("proxy-mad-01", "Splunk", "Proxy", "squid:access", "Madrid", "hf-mad-01", False, 3.2, "Network team"),
    ("vpn-mad-01", "Splunk", "VPN", "fortigate_event", "Madrid", "hf-mad-02", True, 0.4, "Network team"),
    ("lnx-mad-web-01", "Splunk", "Linux", "linux_secure", "Madrid", "hf-mad-01", False, 0.12, "Platform team"),
    ("lnx-mad-web-02", "Splunk", "Linux", "linux_secure", "Madrid", "hf-mad-01", False, 0.12, "Platform team"),
    ("lnx-mad-web-03", "Splunk", "Linux", "linux_secure", "Madrid", "hf-mad-02", False, 0.11, "Platform team"),
    ("lnx-mad-api-01", "Splunk", "Linux", "linux_secure", "Madrid", "hf-mad-02", False, 0.09, "Platform team"),
    ("db-mad-01", "Splunk", "Database", "mysql:audit", "Madrid", "hf-mad-01", True, 0.8, "Platform team"),
    ("db-mad-02", "Splunk", "Database", "mysql:audit", "Madrid", "hf-mad-02", False, 0.6, "Platform team"),
    ("tms-mad-01", "Splunk", "Application", "tms:app", "Madrid", "hf-mad-02", False, 0.3, "Applications team"),
    ("fw-val-01", "Splunk", "Firewall", "fortigate_traffic", "Valencia", "hf-val-01", True, 2.9, "Network team"),
    ("sw-val-01", "Splunk", "Switch", "cisco:ios", "Valencia", "hf-val-01", False, 0.04, "Network team"),
    ("wms-val-01", "Splunk", "Application", "wms:app", "Valencia", "hf-val-01", False, 0.4, "Applications team"),
    ("fw-zgz-01", "Splunk", "Firewall", "fortigate_traffic", "Zaragoza", "hf-zgz-01", True, 2.4, "Network team"),
    ("sw-zgz-01", "Splunk", "Switch", "cisco:ios", "Zaragoza", "hf-zgz-01", False, 0.04, "Network team"),
    ("wms-zgz-01", "Splunk", "Application", "wms:app", "Zaragoza", "hf-zgz-01", False, 0.35, "Applications team"),
]
COLLECTORS = [("hf-mad-01", "Splunk", "Madrid", "2026-12-10 08:59", "9.4.1"), ("hf-mad-02", "Splunk", "Madrid", "2026-12-10 08:58", "9.4.1"),
              ("hf-val-01", "Splunk", "Valencia", "2026-12-10 08:59", "9.4.1"), ("hf-zgz-01", "Splunk", "Zaragoza", "2026-12-08 23:41", "9.2.3")]
ASSETS_EXTRA = [("fw-sev-01", "Firewall", "Sevilla", True), ("sw-sev-01", "Switch", "Sevilla", False), ("bkp-mad-01", "Backup server", "Madrid", False)]
LAST = {"dc-val-01": "2026-12-05 02:14", "dc-val-02": "2026-12-05 02:14", "prn-val-01": "2026-12-07 18:20",
        "fw-zgz-01": "2026-12-08 23:40", "sw-zgz-01": "2026-12-08 23:39", "wms-zgz-01": "2026-12-08 23:40"}


def write(folder: Path) -> None:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(76)
    srcs, daily = [], []
    for name, siem, kind, table, site, coll, crit, gb, owner in SOURCES:
        lag_base = {"Cloud": 6.0, "Identity": 4.0, "Email": 5.0, "EDR": 3.0}.get(kind, 1.0)
        if name in LAST:
            last = LAST[name]
        else:
            delay = lag_base * rnd.uniform(0.5, 1.2) + rnd.uniform(0, 3)
            if name == "AWS CloudTrail":
                delay = 92
            last = (REVIEW - timedelta(minutes=round(delay))).strftime("%Y-%m-%d %H:%M")
        srcs.append({"Source": name, "SIEM": siem, "Type": kind, "Asset": name if site != "Cloud" else "", "Site": site, "Collector": coll,
                     "Critical": "yes" if crit else "no", "Table": table, "LastEvent": last, "Owner": owner})
        stop = datetime.strptime(LAST[name], "%Y-%m-%d %H:%M").date() if name in LAST else None
        for n, d in enumerate(DAYS):
            g = gb * rnd.uniform(0.85, 1.15) * (0.6 if d.weekday() >= 5 and site != "Cloud" else 1.0)
            if stop and d > stop:
                g = 0.0
            elif stop and d == stop:
                g *= {"dc-val-01": 0.1, "dc-val-02": 0.1}.get(name, 0.97)
            if name == "Entra ID sign-ins" and d >= date(2026, 12, 3):
                g *= 0.29
            if name == "proxy-mad-01" and d >= date(2026, 12, 8):
                g *= 4.2
            events = int(g * 1_000_000 / 1.1)
            parse = int(events * rnd.uniform(0, 0.004))
            if name == "fw-mad-01" and d >= date(2026, 12, 1):
                parse = int(events * rnd.uniform(0.31, 0.37))
            if name == "lnx-mad-web-02" and d >= date(2026, 12, 6):
                parse = int(events * rnd.uniform(0.07, 0.095))
            lag = round(lag_base * rnd.uniform(0.6, 1.4), 1)
            if name == "AWS CloudTrail" and d >= date(2026, 12, 4):
                lag = round(rnd.uniform(84, 112), 1)
            if name == "Microsoft 365 audit" and d >= date(2026, 12, 6):
                lag = round(rnd.uniform(24, 33), 1)
            skew = round(rnd.uniform(-0.6, 0.6), 1)
            if name in ("sw-mad-core-01", "sw-mad-acc-01"):
                skew = 60.0
            daily.append({"Date": d.isoformat(), "Source": name, "Events": events if g else 0, "GB": round(g, 3), "ParseErrors": parse if g else 0,
                          "LagP95Min": lag if g else "", "SkewMin": skew if g else ""})
    assets = [{"Asset": s["Source"], "Type": s["Type"], "Site": s["Site"], "Critical": s["Critical"], "Logs": "yes"} for s in srcs if s["Asset"]]
    assets += [{"Asset": a, "Type": t, "Site": st, "Critical": "yes" if c else "no", "Logs": "yes"} for a, t, st, c in ASSETS_EXTRA]
    assets += [{"Asset": "prn-zgz-01", "Type": "Printer", "Site": "Zaragoza", "Critical": "no", "Logs": "no"}]
    _csv(folder / "sources.csv", srcs)
    _csv(folder / "daily.csv", daily)
    _csv(folder / "collectors.csv", [{"Collector": a, "SIEM": b, "Site": c, "LastHeartbeat": dt, "Version": v} for a, b, c, dt, v in COLLECTORS])
    _csv(folder / "assets.csv", assets)
    (folder / "settings.json").write_text(json.dumps(SETTINGS, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _csv(path: Path, rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
