# SIEM Log Source Health

The question for the weekly review of a SIEM: is every source that should be sending logs still sending them, all of
them, on time and in a form the detections can read? It reads the log sources of Microsoft Sentinel, Splunk and
Google SecOps with their last event, two weeks of daily ingestion, the collectors and the list of assets that must
log, and puts together:

- **Silent sources and collectors:** sources with no event for longer than their type allows, and collectors (forwarders, gateways) with no heartbeat, which silence every source behind them.
- **Coverage:** critical assets that must log and have no source in any SIEM, and sites whose sources all depend on one collector.
- **Ingestion volume:** sources that still send but have lost part of their data, and sources whose volume has jumped.
- **Parsing, delay and time:** events the SIEM cannot parse, ingestion delay, and devices whose clock is off.

Every finding has an owner and a due date, the share of sources with nothing to fix is the **score**, the choices
(reconnect the silent sources and collectors today, connect the assets that send nothing, fix the parsing and the
data that stopped arriving, bring delay and clocks back in line, turn off the noise and add a second collector)
become **decisions**, and `log-pack.md` is the page for the review.

Python 3.10+, standard library only. It runs with fictional demo data out of the box. A read-only PowerShell
exporter runs KQL against a Sentinel workspace, and [docs/splunk-and-secops.md](docs/splunk-and-secops.md) has the
searches for Splunk and Google SecOps.

It sits next to [63-sentinel-detection-coverage](https://github.com/inigogonzalezgarcia/63-sentinel-detection-coverage),
for whether the rules cover the techniques that matter, and [25-security-controls-evidence](https://github.com/inigogonzalezgarcia/25-security-controls-evidence),
for the evidence that controls work.

![Report generated from the demo data](docs/report.webp)

## Why

A detection rule is only as good as the logs under it, and logs rarely stop loudly:

- a data collection rule is edited on a Friday night and two domain controllers stop sending security events, while every rule that reads them stays green because it simply finds nothing;
- a forwarder at a warehouse stops, and the firewall, the switch and the warehouse application behind it go quiet at the same minute;
- a new site opens with its firewall in production and nobody connects it to the SIEM;
- a diagnostic setting loses a category, and the sign-in logs keep arriving at a quarter of their volume;
- a firmware upgrade changes the log format, and a third of the firewall's events arrive with empty fields.

The review reads all of it together, and turns it into a short list of decisions. The limits are in
`settings.json`; the rules are in `logsource/checks.py`.

## What it checks

| Area | Code | Finding | Severity |
|---|---|---|---|
| Silent sources and collectors | SRC-SILENT | No event for longer than the source's limit (30 min for a domain controller, 15 for a firewall, 60 by default) | RED on a critical source |
| Silent sources and collectors | COLL-STALE | A collector with no heartbeat for 30 minutes, with the sources behind it | RED with a critical source behind it |
| Coverage | COV-MISSING | An asset that must log with no source in any SIEM | RED for critical assets |
| Coverage | COV-SINGLE | A site whose sources all go through one collector | AMBER |
| Ingestion volume | VOL-DROP | The last two days under half of the usual volume, while still sending | RED on a critical source |
| Ingestion volume | VOL-SPIKE | The last two days over three times the usual volume | AMBER |
| Parsing, delay and time | PARSE-ERRORS | 5 % or more of the events cannot be parsed | RED on a critical source at 20 % |
| Parsing, delay and time | LAG-HIGH | 95 % of the events take more than 15 minutes to arrive | RED on a critical source over 60 minutes |
| Parsing, delay and time | CLOCK-SKEW | A device's clock 5 minutes or more off | AMBER |

The limits are this tool's example of an organisation's own, not a standard. [docs/data-format.md](docs/data-format.md) has every rule, column, setting and how the score is calculated.

## Outputs

| File | What |
|---|---|
| `report.html` | Score with its trend, tiles, decisions, every finding by area, the collectors, the sites and the sources with a finding |
| `log-pack.md` | One page for the review: result, decisions, red and amber findings, collectors, sites, headlines |
| `sources.csv` | Each source with its SIEM, type, table, site, collector, last event, usual and recent volume, unparsed share, delay and findings |
| `collectors.csv`, `sites.csv` | Each collector with its last heartbeat and the sources behind it; each site with its sources, silent ones and assets not connected |
| `findings.csv`, `actions.csv` | Every finding with severity, owner and due date; the same as actions with a reference and a done column |

## Try it

```bash
git clone https://github.com/inigogonzalezgarcia/76-siem-log-source-health.git
cd 76-siem-log-source-health
python -m logsource demo
```

Open `output/report.html` and `output/log-pack.md`.

### The demo data

The demo is a made-up logistics company, Fabrikam Logistics, with its head office and data centre in Madrid,
warehouses in Valencia and Zaragoza and a new one in Sevilla, reviewing its log sources on Thursday 10 December 2026
at 09:00: 44 sources, 18 of them critical, 23 in Microsoft Sentinel (cloud, identity, email, endpoint and Windows
servers through the agent) and 21 in Splunk (firewalls, switches, proxy, VPN, Linux, databases and applications
through 4 heavy forwarders); 14 days of daily ingestion, from 26 November to 9 December; and 39 assets that must log.

Everything is fictional: the company, the hosts and the figures. The problems are placed on purpose:

- **Silent sources and collectors:** the two domain controllers in Valencia have sent nothing since Saturday at 02:14; the Zaragoza forwarder has had no heartbeat since Tuesday at 23:41, and the firewall, switch and warehouse application behind it went quiet at the same minute; a print server in Valencia since Monday.
- **Coverage:** the firewall and the switch of the new Sevilla warehouse, and a backup server in Madrid, are not connected to any SIEM; Valencia and Zaragoza each depend on a single forwarder.
- **Ingestion volume:** the Entra ID sign-in logs arrive at a quarter of their usual volume since 3 December; the proxy sends four and a half times its usual volume.
- **Parsing, delay and time:** a third of the events of the Madrid firewall cannot be parsed since its firmware upgrade on 1 December; 8 % on a Linux web server; AWS CloudTrail arrives with more than an hour of delay and the Microsoft 365 audit with about half an hour; two switches stamp their events an hour ahead.

The result: **RED**; 30 of 44 sources (68.2 %) with nothing to fix, 13.6 points down on the last review; 8 red and
10 amber findings and 5 decisions.

## Use it with your own data

1. Export (read-only). For Sentinel, with Log Analytics Reader on the workspace:
   ```powershell
   Connect-AzAccount
   .\scripts\export_sentinel.ps1 -WorkspaceId <workspace GUID> -Out data
   ```
   For Splunk and Google SecOps, the searches in [docs/splunk-and-secops.md](docs/splunk-and-secops.md).
2. Add the type, site, critical and owner of each source to `data/sources.csv`, write `data/assets.csv` from your CMDB (the assets that must log), and `data/settings.json` with your limits. Then build the outputs:
   ```bash
   python -m logsource review data/
   ```

The exporter only runs KQL queries, but it has not been run against every workspace (table names, connectors and
volumes differ, and a query over two weeks of a busy workspace takes time): compare a few rows with the workspace
before relying on it. [docs/source-runbook.md](docs/source-runbook.md) has the weekly cycle and what to do with a
silent source, an asset that never connected, a volume drop, parsing errors, delay, clocks and spikes.

The exports contain host names, sites and the shape of your security monitoring. Keep them inside your organisation:

- real files at the top level (`sources*.csv`, `daily*.csv`, `collectors*.csv`, `assets*.csv`, `settings.json`, `data/`) and the `output/` folder are excluded from Git by `.gitignore`;
- only the fictional files in `sample_data/` are committed;
- the exporter uses the session of the person who connected and writes no credentials to disk.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

GitHub Actions runs them on Python 3.10 and 3.12 on every push, checks that the committed sample data is what the simulator writes, and keeps the demo report and a screenshot as build artifacts.

12 tests: SIEM names, numbers, times and durations; clean sources with no findings; silent sources by type and with their own limit; a stale collector and the sources behind it; assets that must log; volume drops and spikes, with their cost; a silent source that is not also a volume drop; parsing errors and delay; clock skew; other column names; the demo end to end; and a deterministic demo.

## Next steps

- Run it every week, and keep the score as `previous_score`.
- Send each owner their part of `actions.csv`.
- Turn the silence limits into alerts in the SIEM itself, so a critical source that stops raises an incident the same hour.
- Join it with [63-sentinel-detection-coverage](https://github.com/inigogonzalezgarcia/63-sentinel-detection-coverage), to list the detections each silent source leaves blind.

## Background

Built from my work in security operations:

- Microsoft Sentinel, Azure Monitor and Log Analytics, Splunk and Google SecOps;
- Microsoft Defender and Entra ID, with Conditional Access configured and managed;
- Fortinet FortiGate firewalls and Cisco networks;
- leading the technical response to major incidents and the post-mortems.

Written from scratch with fictional data; no employer data, systems or exports are used.

## Customisation and contact

Want this adapted to your environment? For example:

- your own source types, limits, sites and owners;
- the assets that must log straight from your CMDB;
- the detections each silent source leaves blind;
- the pack in your team's wiki or ticketing tool.

Get in touch:

- Website (contact form): [inigogonzalezgarcia.github.io](https://inigogonzalezgarcia.github.io/about.html#contacto)
- LinkedIn: [linkedin.com/in/igonzalez93](https://www.linkedin.com/in/igonzalez93)

## License

MIT
