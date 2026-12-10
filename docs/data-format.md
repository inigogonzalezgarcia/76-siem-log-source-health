# Data format

Everything is read from CSV files (comma or semicolon, UTF-8 or UTF-16) in one folder. Column names are matched
case-insensitively, and the usual alternatives are accepted. Only `sources.csv` is required: each other file adds
its checks. The SIEM can be written as the product: `Microsoft Sentinel` and `Log Analytics` are Sentinel; `Splunk`
and `Splunk Cloud` are Splunk; `Google SecOps` and `Chronicle` are SecOps. Times can be `2026-12-10 08:55`,
`2026-12-10T08:55:01Z` or `10/12/2026 08:55`.

## sources.csv: one row per log source

| Column | Also accepted | Notes |
|---|---|---|
| Source | Name, DataSource, Host | Required (or Asset). A host, or a cloud table or connector such as `Entra ID sign-ins` |
| SIEM | Platform, Workspace | |
| Type | SourceType, Category | `Domain controller`, `Firewall`, `Identity`, `Cloud`, `Linux`...: sets how long it may be silent |
| Asset | Computer, Device | Joined to assets.csv; empty: the source name |
| Site | Location | |
| Collector | Forwarder, Agent, Gateway | The heavy forwarder, syslog collector or gateway it goes through; empty for agents and cloud connectors |
| Critical | Tier | `yes`, `Tier 0` or `Tier 1`: its findings are red |
| Table | Index, LogType, Sourcetype | |
| LastEvent | LastSeen | Time of the last event received |
| SilenceMin | Max silence (min) | Minutes without an event before it is silent; empty: `silence_by_type`, then `silence_min` |
| Owner | Team | Who gets its findings; empty: SIEM engineering |

## daily.csv: one row per source and day (optional)

| Column | Also accepted | Notes |
|---|---|---|
| Date | Day | |
| Source | Name, Host | Joined to sources.csv |
| Events | Count, Rows | |
| GB | BillableGB, Volume (GB) | |
| ParseErrors | Unparsed | Events the SIEM could not parse: the parser failed, a fallback sourcetype or an empty key field |
| LagP95Min | IngestionDelayP95Min | 95th percentile of the time between the event and its arrival, in minutes |
| SkewMin | ClockSkewMin | How far the device's clock is from the time the event arrives (positive: ahead) |

The first `baseline_days` days are the usual volume (their median); the last `recent_days` days are compared with
it. Parsing and delay are read on the last `recent_days` days; clock skew on any day.

## collectors.csv: one row per collector (optional)

| Column | Also accepted | Notes |
|---|---|---|
| Collector | Name, Forwarder, Computer | Joined to the Collector column of sources.csv |
| SIEM | Platform | |
| Site | Location | |
| LastHeartbeat | LastSeen | |
| Version | AgentVersion | |

## assets.csv: the assets that must send logs (optional)

| Column | Also accepted | Notes |
|---|---|---|
| Asset | Name, Computer, Device | Compared with the Asset and Source of sources.csv, ignoring case |
| Type | Category | |
| Site | Location | |
| Critical | Tier | |
| Logs | MustLog | `no` leaves the asset out; empty or `yes` keeps it |

## settings.json

| Setting | Default | Meaning |
|---|---|---|
| organisation, review | | Name and date and time of the review |
| silence_min | 60 | Minutes without an event before a source is silent |
| silence_by_type | DC 30, firewall 15, identity 60, EDR 60, cloud 120 | The same by type |
| collector_stale_min | 30 | A collector with no heartbeat for this long |
| baseline_days, recent_days | 7, 2 | Days for the usual volume and the days compared with it |
| drop_pct, spike_x | 50, 3 | A drop under 50 % of the usual volume; a spike over 3 times |
| parse_amber_pct, parse_red_pct | 5, 20 | Unparsed events; red only on critical sources |
| lag_amber_min, lag_red_min | 15, 60 | Ingestion delay at p95; red only on critical sources |
| skew_min | 5 | Clock skew |
| gb_price, currency | 0, € | Price per GB, to show what a spike costs a month; 0 hides it |
| score_amber, score_red | 95, 90 | |
| previous_score | | For the trend |
| owners | | `soc`, `siem` and `infra` |

## The score and the result

The score is the share of log sources with no finding of their own: SRC-SILENT, a stale collector in front of them
(COLL-STALE), VOL-DROP, VOL-SPIKE, PARSE-ERRORS, LAG-HIGH or CLOCK-SKEW. COV-MISSING and COV-SINGLE do not count in
the score. The result is RED with any red finding or a score under `score_red`, AMBER with any amber finding or a
score under `score_amber`, and GREEN otherwise.

## Codes

| Code | Severity | When |
|---|---|---|
| SRC-SILENT | RED on a critical source | No event for longer than its limit |
| COLL-STALE | RED with a critical source behind it | No heartbeat for `collector_stale_min` |
| COV-MISSING | RED for critical assets | An asset in assets.csv with no source |
| COV-SINGLE | AMBER | Three or more sources at a site, one critical, all through one collector |
| VOL-DROP | RED on a critical source | Every recent day under `drop_pct` of the usual volume; not for silent sources |
| VOL-SPIKE | AMBER | Every recent day over `spike_x` times the usual volume |
| PARSE-ERRORS | RED on a critical source over `parse_red_pct` | Unparsed events over `parse_amber_pct` |
| LAG-HIGH | RED on a critical source over `lag_red_min` | p95 delay over `lag_amber_min` on every recent day |
| CLOCK-SKEW | AMBER | A device's clock off by `skew_min` or more |
