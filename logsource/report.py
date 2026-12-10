"""Outputs: report.html (score and tiles, decisions, every finding by area, the collectors, the sites and the sources with a
finding), log-pack.md (one page for the review) and the CSVs: sources, collectors, sites, findings and actions."""
from __future__ import annotations

import csv
import html
from pathlib import Path

from .checks import AREAS, Review, ago, pl, summary
from .model import FILES, Data

e = html.escape


def write_csv(path: Path, rows: list[dict], header: list[str]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=header, lineterminator="\n", extrasaction="ignore")
        w.writeheader()
        w.writerows([{k: ("" if r.get(k) is None else r.get(k)) for k in header} for r in rows])


def _when(x) -> str:
    return "" if not x else f"{x:%a %d %b %Y}"


def write_findings(rv: Review, path: Path) -> None:
    write_csv(path, [{"severity": f.severity, "area": AREAS[f.area], "code": f.code, "subject": f.subject, "finding": f.text, "owner": f.owner,
                      "due": f.due.strftime("%Y-%m-%d") if f.due else "", "action": f.action} for f in rv.findings],
              ["severity", "area", "code", "subject", "finding", "owner", "due", "action"])


def write_actions(rv: Review, path: Path) -> None:
    write_csv(path, [{"ref": f"A{n:03d}", "severity": f.severity, "action": f.action, "subject": f.subject, "owner": f.owner,
                      "due": f.due.strftime("%Y-%m-%d") if f.due else "", "done": ""} for n, f in enumerate(rv.findings, 1)],
              ["ref", "severity", "action", "subject", "owner", "due", "done"])


def _trend(d: Data, rv: Review) -> str:
    p = d.settings.previous_score
    if p is None:
        return ""
    diff = round(rv.score - p, 1)
    return f"{'+' if diff >= 0 else ''}{diff} points on the last review ({p} %)"


def _period(rv: Review) -> str:
    return "" if not rv.days else f"{rv.days[0]:%a %d %b} to {rv.days[-1]:%a %d %b %Y}"


def pack_md(d: Data, rv: Review, title: str) -> str:
    s, sm = d.settings, summary(d, rv)
    out = [f"# {title}", "", f"Review of {s.review:%a %d %b %Y %H:%M} · {pl(sm['sources'], 'log source')} in {' and '.join(sm['siems'])} ({sm['critical']} critical) · "
           f"{pl(len(d.collectors), 'collector')} · {pl(sm['days'], 'day')} of ingestion ({_period(rv)})", "",
           f"**Result: {rv.status}** · sources with nothing to fix **{rv.score} %** ({sm['clean']} of {sm['sources']})"
           + (f" · {_trend(d, rv)}" if _trend(d, rv) else ""), "", "## Decisions", ""]
    out += [f"{n}. **{x['decision']}** — {x['detail']} · {x['owner']} · by {_when(x['due'])}" for n, x in enumerate(rv.decisions, 1)] or ["None this time."]
    out += ["", "## Red findings", ""]
    out += [f"- **{f.code}** · {f.subject}: {f.text} → {f.action} · {f.owner} · by {_when(f.due)}" for f in rv.findings if f.severity == "RED"] or ["None."]
    out += ["", "## Amber findings", ""]
    out += [f"- **{f.code}** · {f.subject}: {f.text}" for f in rv.findings if f.severity == "AMBER"] or ["None."]
    out += ["", "## Collectors", "", "| Collector | SIEM | Site | Last heartbeat | Sources | Critical | Findings |", "|---|---|---|---|---:|---:|---|"]
    out += [f"| {c['collector']} | {c['siem']} | {c['site']} | {c['last_heartbeat']} | {c['sources']} | {c['critical']} | {c['findings']} |" for c in rv.collectors] or ["| none | | | | | | |"]
    out += ["", "## Sites", "", "| Site | Sources | Critical | Silent | With a finding | Assets not connected | Collectors |", "|---|---:|---:|---:|---:|---:|---|"]
    out += [f"| {x['site']} | {x['sources']} | {x['critical']} | {x['silent']} | {x['with_findings']} | {x['missing']} | {x['collectors']} |" for x in rv.sites]
    out += ["", "## Headlines", "",
            f"- {pl(sm['silent'], 'source')} silent and {pl(sm['collectors_stale'], 'collector')} with no heartbeat.",
            f"- {pl(sm['missing'], 'asset')} that must log with no source in any SIEM.",
            f"- {pl(sm['volume'], 'source')} with a volume drop or spike, {sm['quality']} with parsing, delay or clock problems.",
            f"- {sm['red']} red and {sm['amber']} amber findings, {pl(sm['decisions'], 'decision')}."]
    out += ["", "## Sources", ""] + [f"- {FILES[k]} ({k}): {v} rows" for k, v in d.files.items()]
    out += ["", "## Notes", "", "- The score is the share of log sources with no finding: silent, behind a silent collector, volume, parsing, delay or clock.",
            "- Assets with no source and sites with a single collector do not count in the score but set the result. Every finding and action: findings.csv and actions.csv.", ""]
    return "\n".join(out)


CSS = """
:root{--bg:#f2eee6;--card:#fbf8f3;--ink:#0e1a24;--muted:#5d6670;--line:#e2dccf;--ok:#1e7a4c;--warn:#a46200;--bad:#b42318;--track:#e8e2d6}
@media (prefers-color-scheme:dark){:root{--bg:#0e1a24;--card:#142331;--ink:#f2eee6;--muted:#a9b3bb;--line:#24364a;--ok:#4cc38a;
--warn:#f0a83a;--bad:#f2685c;--track:#2b333b}}
*{box-sizing:border-box}body{border-top:4px solid #c4672b}h1{font-weight:800;letter-spacing:-.025em;text-transform:uppercase;line-height:1.05}h1::before{content:"IGG · IT Ops toolkit";display:block;font:600 11px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase;color:#c4672b;margin-bottom:10px}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 18px 60px}h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:34px 0 12px}
.muted{color:var(--muted)}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:20px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}.tile b{display:block;font-size:24px;white-space:nowrap}
.overall{display:inline-block;margin-top:14px;padding:6px 14px;border-radius:99px;font-weight:700;border:2px solid currentColor}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}tr:last-child td{border-bottom:0}.wrap{overflow-x:auto}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.pill{display:inline-block;white-space:nowrap;padding:1px 8px;border-radius:99px;font-size:12px;font-weight:600;border:1px solid currentColor}
.red{color:var(--bad)}.amber{color:var(--warn)}.green{color:var(--ok)}.grey{color:var(--muted)}td.fix{font-size:13px;color:var(--muted);min-width:200px;max-width:340px}
.bar{display:inline-block;width:90px;height:8px;border-radius:4px;background:var(--track);vertical-align:middle;margin-right:8px;overflow:hidden}
.code{white-space:nowrap;font-size:13px}.subj{min-width:120px;overflow-wrap:normal}.bar i{display:block;height:100%}.brk{overflow-wrap:anywhere;word-break:break-word}footer{margin-top:40px;font-size:13px}
"""
COLOUR = {"RED": "red", "AMBER": "amber", "GREEN": "green", "yes": "green", "no": "red"}


def _pill(x: str) -> str:
    return f"<span class='pill {COLOUR.get(x, 'grey')}'>{e(x)}</span>"


def _table(head: list[str], rows: list[str], empty: str = "Nothing to show.") -> str:
    if not rows:
        rows = [f"<tr><td colspan='{len(head)}'>{e(empty)}</td></tr>"]
    return "<div class='wrap'><table><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr>" + "".join(rows) + "</table></div>"


def _bar(v: float, top: float, cls: str) -> str:
    w = 0 if not top else max(2, min(100, round(100 * v / top)))
    return f"<span class='bar'><i class='{cls}' style='width:{w}%;background:currentColor'></i></span>"


def render_html(d: Data, rv: Review, title: str) -> str:
    s, sm = d.settings, summary(d, rv)
    h = ["<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>{e(title)}</title><style>{CSS}</style></head><body><main>",
         f"<h1>{e(title)}</h1><p class='muted'>Review of {s.review:%a %d %b %Y %H:%M} · {e(' and '.join(sm['siems']))} · {e(_period(rv))} · "
         + ", ".join(f"{FILES[k]} ({v})" for k, v in d.files.items()) + "</p>",
         f"<span class='overall {rv.status.lower()}'>{rv.status} · {rv.score} % of log sources with nothing to fix</span>"
         + (f" <span class='muted'>{e(_trend(d, rv))}</span>" if _trend(d, rv) else ""), "<div class='tiles'>"]
    tiles = [("Log sources", sm["sources"]), ("Nothing to fix", sm["clean"]), ("Critical", sm["critical"]), ("Silent", sm["silent"]),
             ("Collectors down", sm["collectors_stale"]), ("Not connected", sm["missing"]), ("Volume / quality", f"{sm['volume']} / {sm['quality']}"),
             ("Red / amber", f"{sm['red']} / {sm['amber']}"), ("Decisions", sm["decisions"])]
    h += [f"<div class='tile'><span class='muted'>{e(k)}</span><b>{e(str(v))}</b></div>" for k, v in tiles] + ["</div>"]
    h.append("<h2>Decisions</h2>")
    h.append(_table(["Decision", "Detail", "Owner", "Due"], [f"<tr><td><b>{e(x['decision'])}</b></td><td class='brk'>{e(x['detail'])}</td>"
                    f"<td>{e(x['owner'])}</td><td class='num'>{e(_when(x['due']))}</td></tr>" for x in rv.decisions], "No decisions this time."))
    for area, label in AREAS.items():
        fs = [f for f in rv.findings if f.area == area]
        h.append(f"<h2>{e(label)} <span class='muted'>({len(fs)})</span></h2>")
        h.append(_table(["", "Code", "Subject", "Finding", "Action", "Owner", "Due"], [f"<tr><td>{_pill(f.severity)}</td><td class='code'>{e(f.code)}</td>"
                        f"<td class='subj brk'><b>{e(f.subject)}</b></td><td class='brk'>{e(f.text)}</td><td class='fix'>{e(f.action)}</td><td>{e(f.owner)}</td>"
                        f"<td class='num'>{e(_when(f.due))}</td></tr>" for f in fs], "Nothing to report."))
    h.append("<h2>Collectors</h2>")
    h.append(_table(["Collector", "SIEM", "Site", "Last heartbeat", "Sources", "Critical", "Findings"],
                    [f"<tr><td><b>{e(c['collector'])}</b><br><span class='muted'>{e(c['version'])}</span></td><td>{e(c['siem'])}</td><td>{e(c['site'])}</td>"
                     f"<td class='num {'red' if c['findings'] else 'green'}'>{e(c['last_heartbeat'])}</td><td class='num'>{c['sources']}</td><td class='num'>{c['critical']}</td>"
                     f"<td>{e(c['findings'])}</td></tr>" for c in rv.collectors], "No collectors."))
    h.append("<h2>Sites</h2>")
    top = max((x["sources"] for x in rv.sites), default=0)
    h.append(_table(["Site", "Sources", "Critical", "Silent", "With a finding", "Assets not connected", "Collectors"],
                    [f"<tr><td><b>{e(x['site'])}</b></td><td class='num'>{_bar(x['sources'], top, 'grey')}{x['sources']}</td><td class='num'>{x['critical']}</td>"
                     f"<td class='num {'red' if x['silent'] else ''}'>{x['silent']}</td><td class='num {'amber' if x['with_findings'] else 'green'}'>{x['with_findings']}</td>"
                     f"<td class='num {'red' if x['missing'] else ''}'>{x['missing']}</td><td class='brk'>{e(x['collectors'])}</td></tr>" for x in rv.sites]))
    flagged = [x for x in rv.sources if x["findings"]]
    h.append(f"<h2>Sources with a finding <span class='muted'>({len(flagged)})</span></h2>")
    rows = []
    for x in flagged:
        vol = "—" if x["baseline_gb"] == "" else f"{x['recent_gb'] if x['recent_gb'] != '' else '—'} / {x['baseline_gb']} GB"
        rows.append(f"<tr><td class='brk'><b>{e(x['source'])}</b><br><span class='muted'>{e(x['type'])}{' · ' + e(x['table']) if x['table'] else ''}</span></td>"
                    f"<td>{e(x['siem'])}<br><span class='muted'>{e(x['site'])}</span></td><td>{'critical' if x['critical'] == 'yes' else ''}</td>"
                    f"<td class='num {'red' if x['silent_min'] != '' else ''}'>{e(x['last_event'])}" + (f"<br><span class='muted'>{e(ago(x['silent_min']))} ago</span>" if x['silent_min'] != '' else "") + "</td>"
                    f"<td class='num'>{e(vol)}</td><td class='num'>{'' if x['parse_pct'] == '' else str(x['parse_pct']) + ' %'}</td>"
                    f"<td class='num'>{'' if x['lag_p95_min'] == '' else format(x['lag_p95_min'], 'g') + ' min'}</td><td class='brk'>{e(x['findings'])}</td></tr>")
    h.append(_table(["Source", "SIEM", "", "Last event", "GB a day (recent / usual)", "Unparsed", "Delay p95", "Findings"], rows, "Every source is clean."))
    h.append("<p class='muted'>Every source is in sources.csv, every collector in collectors.csv and every site in sites.csv.</p>")
    h.append("<footer class='muted'>Read from SIEM exports. The limits, the assets that must log and the owners are this organisation's own (settings.json).</footer></main></body></html>")
    return "\n".join(h)
