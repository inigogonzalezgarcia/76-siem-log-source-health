# Running the log source review

## Every week (30 minutes, with the SOC lead, SIEM engineering and infrastructure)

1. Export the sources, the daily ingestion and the collectors (`scripts/export_sentinel.ps1`, the Splunk searches in [splunk-and-secops.md](splunk-and-secops.md)), keep `assets.csv` up to date from the CMDB, and run `python -m logsource review data/`.
2. Open `log-pack.md`: the result, the decisions and the red findings first.
3. Silent critical sources and stale collectors first: every hour they stay silent is an hour no detection sees.
4. Then the critical assets that never connected, then volume drops and parsing errors, then delay, clocks and spikes.
5. Send each owner their part of `actions.csv` and keep `previous_score` in `settings.json` for the next review.

## A silent source

- Find out where it stopped: the device (logging disabled, disk full, reboot), the path (agent, data collection rule, syslog destination, firewall rule, forwarder) or the SIEM side (connector credentials, an expired secret, a table that changed).
- When a whole site goes quiet at the same minute, look at the collector first.
- Once it sends again, look in the gap: what happened on that device while no alert could see it.
- Set an alert on the silence of every critical source, with the same limits as this review.

## A critical asset that never connected

- New sites and new devices are the usual gap: add "connected to the SIEM" to the build checklist and to the change that puts them in production.
- If an asset really does not need to log, set Logs to `no` in assets.csv with the reason, so the decision is written down.

## Volume, parsing and delay

- A volume drop on a source that still sends is usually a lost table or category: a diagnostic setting, a data collection rule, an audit policy or a filter changed.
- Parsing errors after a firmware upgrade need the parser or the add-on updated; until then, the detections that read those fields see nothing.
- A delay of more than an hour on a critical source means its alerts arrive more than an hour late: move it to streaming or a shorter polling interval.
- A clock an hour off is usually a time zone or summer time setting; point the device to NTP.

## Spikes and single collectors

- A spike is usually debug logging left on or a loop: turn it back and filter what no detection uses before it reaches the SIEM.
- A site whose sources all go through one collector goes dark with it: add a second one and split the critical sources.
