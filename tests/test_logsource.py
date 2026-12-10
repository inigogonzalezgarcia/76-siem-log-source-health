import csv
import hashlib
import json
from datetime import date, datetime, timedelta
from pathlib import Path

from logsource import simulate
from logsource.checks import ago, review, summary
from logsource.cli import OUTPUTS, run
from logsource.model import load, num, parse_dt, siem

NOW = datetime(2026, 12, 10, 9, 0)
DAYS = [(date(2026, 11, 26) + timedelta(days=n)).isoformat() for n in range(14)]
SH = ["Source", "SIEM", "Type", "Asset", "Site", "Collector", "Critical", "Table", "LastEvent"]
DH = ["Date", "Source", "Events", "GB", "ParseErrors", "LagP95Min", "SkewMin"]


def src(name, kind="Windows Server", critical=False, site="Madrid", collector="", last="2026-12-10 08:55", siem_="Sentinel"):
    return [name, siem_, kind, name, site, collector, "yes" if critical else "no", "SecurityEvent", last]


def days(name, gb=1.0, parse=0.0, lag=2.0, skew=0.0, recent=None):
    out = []
    for n, d in enumerate(DAYS):
        g, p, l = gb, parse, lag
        if recent and n >= 12:
            g, p, l = recent.get("gb", g), recent.get("parse", p), recent.get("lag", l)
        ev = int(g * 1000)
        out.append([d, name, ev, g, int(ev * p), l, skew])
    return out


def write(folder: Path, sources, daily=None, collectors=None, assets=None, settings=None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    files = (("sources.csv", SH, sources), ("daily.csv", DH, daily), ("collectors.csv", ["Collector", "SIEM", "Site", "LastHeartbeat"], collectors),
             ("assets.csv", ["Asset", "Type", "Site", "Critical", "Logs"], assets))
    for name, header, rows in files:
        if rows is None:
            continue
        with (folder / name).open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(rows)
    (folder / "settings.json").write_text(json.dumps({"organisation": "Test", "review": NOW.strftime("%Y-%m-%d %H:%M:%S"), **(settings or {})}), encoding="utf-8")
    return folder


def codes(rv):
    return [(f.code, f.severity, f.subject) for f in rv.findings]


def test_helpers():
    assert siem("Microsoft Sentinel") == "Sentinel" and siem("Log Analytics workspace") == "Sentinel" and siem("Splunk Cloud") == "Splunk"
    assert siem("Chronicle") == "SecOps" and siem("Google SecOps") == "SecOps"
    assert num("1,5") == 1.5 and num("1,240") == 1240 and parse_dt("2026-12-10T08:55:01.123Z") == datetime(2026, 12, 10, 8, 55, 1)
    assert ago(45) == "45 min" and ago(150) == "2 h" and ago(3 * 1440 + 125) == "3 days 2 h"


def test_clean_sources_have_no_findings(tmp_path):
    rv = review(load(write(tmp_path, [src("dc-01", "Domain controller", True), src("fw-01", "Firewall", True, collector="hf-1")],
                           days("dc-01") + days("fw-01", 5), [["hf-1", "Splunk", "Madrid", "2026-12-10 08:59"]], [["dc-01", "Domain controller", "Madrid", "yes", "yes"]])))
    assert rv.findings == [] and rv.status == "GREEN" and rv.score == 100.0 and not rv.decisions


def test_silent_sources_by_type_and_own_limit(tmp_path):
    s = [src("dc-01", "Domain controller", True, last="2026-12-10 08:20"),   # 40 min, over 30 for a DC
         src("app-01", last="2026-12-10 08:20"),                              # 40 min, under the 60 default
         src("app-02", last="2026-12-09 09:00")]                              # a day
    c = codes(review(load(write(tmp_path / "a", s))))
    assert ("SRC-SILENT", "RED", "dc-01") in c and ("SRC-SILENT", "AMBER", "app-02") in c and not [x for x in c if x[2] == "app-01"]
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "sources.csv").write_text("Source,Type,LastEvent,SilenceMin\nbatch-01,Application,2026-12-09 09:00,1800\n", encoding="utf-8")
    (tmp_path / "b" / "settings.json").write_text(json.dumps({"review": NOW.strftime("%Y-%m-%d %H:%M:%S")}), encoding="utf-8")
    assert review(load(tmp_path / "b")).findings == []


def test_stale_collector_and_the_sources_behind_it(tmp_path):
    s = [src("fw-zgz", "Firewall", True, "Zaragoza", "hf-zgz", "2026-12-08 23:40", "Splunk"), src("sw-zgz", "Switch", False, "Zaragoza", "hf-zgz", "2026-12-08 23:39", "Splunk"),
         src("wms-zgz", "Application", False, "Zaragoza", "hf-zgz", "2026-12-08 23:40", "Splunk")]
    rv = review(load(write(tmp_path, s, collectors=[["hf-zgz", "Splunk", "Zaragoza", "2026-12-08 23:41"], ["hf-mad", "Splunk", "Madrid", "2026-12-10 08:59"]])))
    c = codes(rv)
    assert ("COLL-STALE", "RED", "hf-zgz") in c and ("SRC-SILENT", "RED", "fw-zgz") in c and ("COV-SINGLE", "AMBER", "Zaragoza") in c
    f = [x for x in rv.findings if x.subject == "fw-zgz"][0]
    assert "hf-zgz, which has no heartbeat either" in f.text and "33 h" in f.text
    assert [x["collector"] for x in rv.collectors][0] == "hf-zgz" and rv.collectors[0]["sources"] == 3


def test_assets_that_must_log(tmp_path):
    a = [["dc-01", "Domain controller", "Madrid", "yes", "yes"], ["fw-sev", "Firewall", "Sevilla", "yes", "yes"], ["sw-sev", "Switch", "Sevilla", "no", "yes"],
         ["prn-01", "Printer", "Madrid", "no", "no"]]
    rv = review(load(write(tmp_path, [src("DC-01", "Domain controller", True)], assets=a)))
    c = codes(rv)
    assert ("COV-MISSING", "RED", "Assets that must log") in c and ("COV-MISSING", "AMBER", "Assets that must log") in c
    assert "fw-sev" in rv.findings[0].text and not any("prn-01" in f.text for f in rv.findings) and summary(load(tmp_path), rv)["missing"] == 2
    assert {x["site"]: x["missing"] for x in rv.sites}["Sevilla"] == 2


def test_volume_drop_and_spike(tmp_path):
    s = [src("signins", "Identity", True), src("proxy", "Proxy"), src("app", "Application")]
    d = days("signins", 2.4, recent={"gb": 0.7}) + days("proxy", 3.0, recent={"gb": 13.0}) + days("app", 1.0, recent={"gb": 0.8})
    rv = review(load(write(tmp_path, s, d, settings={"gb_price": 5.0})))
    c = codes(rv)
    assert ("VOL-DROP", "RED", "signins") in c and ("VOL-SPIKE", "AMBER", "proxy") in c and not [x for x in c if x[2] == "app"]
    sp = [f for f in rv.findings if f.code == "VOL-SPIKE"][0]
    assert "4.3 times" in sp.text and "€1,500 more a month" in sp.text


def test_silent_source_is_not_also_a_volume_drop(tmp_path):
    rv = review(load(write(tmp_path, [src("dc-01", "Domain controller", True, last="2026-12-05 02:14")], days("dc-01", 1.0, recent={"gb": 0.0}))))
    assert [x[0] for x in codes(rv)] == ["SRC-SILENT"]


def test_parsing_and_delay(tmp_path):
    s = [src("fw-01", "Firewall", True, siem_="Splunk"), src("lnx-01", "Linux", siem_="Splunk"), src("aws", "Cloud", True), src("m365", "Cloud")]
    d = (days("fw-01", 5, recent={"parse": 0.34}) + days("lnx-01", 1, recent={"parse": 0.08}) + days("aws", 1, recent={"lag": 95})
         + days("m365", 1, recent={"lag": 30}))
    c = codes(review(load(write(tmp_path, s, d))))
    assert ("PARSE-ERRORS", "RED", "fw-01") in c and ("PARSE-ERRORS", "AMBER", "lnx-01") in c
    assert ("LAG-HIGH", "RED", "aws") in c and ("LAG-HIGH", "AMBER", "m365") in c


def test_clock_skew(tmp_path):
    s = [src("sw-01", "Switch"), src("sw-02", "Switch"), src("sw-03", "Switch")]
    rv = review(load(write(tmp_path, s, days("sw-01", 0.1, skew=60) + days("sw-02", 0.1, skew=-7) + days("sw-03", 0.1, skew=2))))
    f = rv.findings[0]
    assert codes(rv) == [("CLOCK-SKEW", "AMBER", "Clocks")] and "sw-01 +60 min" in f.text and "sw-02 -7 min" in f.text and "sw-03" not in f.text


def test_other_column_names(tmp_path):
    (tmp_path / "sources.csv").write_text("Computer;Workspace;Category;Tier;LastSeen\nDC-01;Log Analytics;Domain controller;Tier 0;10/12/2026 07:00\n", encoding="utf-8")
    d = load(tmp_path)
    assert d.sources[0].siem == "Sentinel" and d.sources[0].critical and d.sources[0].asset == "DC-01"
    assert codes(review(d)) == [("SRC-SILENT", "RED", "DC-01")]


def test_demo_end_to_end(tmp_path):
    simulate.write(tmp_path / "data")
    sm = run(tmp_path / "data", tmp_path / "out")
    assert all((tmp_path / "out" / f).exists() for f in OUTPUTS)
    assert sm["status"] == "RED" and sm["sources"] == 44 and sm["clean"] == 30 and sm["score"] == 68.2
    assert (sm["silent"], sm["collectors_stale"], sm["missing"], sm["volume"], sm["quality"]) == (6, 1, 3, 2, 6)
    assert (sm["red"], sm["amber"], sm["decisions"]) == (8, 10, 5)
    pack = (tmp_path / "out" / "log-pack.md").read_text(encoding="utf-8")
    assert "dc-val-01: silent 5 days 6 h" in pack and "hf-zgz-01" in pack


def test_demo_is_deterministic(tmp_path):
    def digest(folder):
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.iterdir())}
    simulate.write(tmp_path / "a")
    simulate.write(tmp_path / "b")
    assert digest(tmp_path / "a") == digest(tmp_path / "b")
    assert digest(tmp_path / "a") == digest(Path(__file__).parent.parent / "sample_data")
