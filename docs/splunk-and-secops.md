# Exporting from Splunk and Google SecOps

The exporter in `scripts/` reads Microsoft Sentinel. For Splunk and Google SecOps, these searches give the same
columns; save each result as CSV and merge them into the files described in [data-format.md](data-format.md).
They are starting points: index names, sourcetypes and field names change between installations, so compare a few
rows with what you see in the SIEM before relying on them.

## Splunk

Sources and their last event (sources.csv: `host` is the Source, `sourcetype` the Table):

```
| tstats latest(_time) as LastEvent where index=* earliest=-14d by host sourcetype
| eval LastEvent=strftime(LastEvent, "%Y-%m-%d %H:%M:%S"), SIEM="Splunk"
| rename host as Source, sourcetype as Table
```

Events and delay per host and day (daily.csv):

```
index=* earliest=-14d
| eval LagMin=(_indextime-_time)/60
| bin _time span=1d
| stats count as Events perc95(LagMin) as LagP95Min by _time host
| eval Date=strftime(_time, "%Y-%m-%d")
| rename host as Source
```

On a busy installation, run it per index or with `tstats` on `_indextime` where your version allows it.

Licence volume per host and day (the GB column of daily.csv):

```
index=_internal source=*license_usage.log* type=Usage earliest=-14d
| bin _time span=1d
| stats sum(b) as bytes by _time h
| eval GB=round(bytes/1024/1024/1024, 3), Date=strftime(_time, "%Y-%m-%d")
| rename h as Source
```

Forwarders and their last connection (collectors.csv):

```
index=_internal sourcetype=splunkd group=tcpin_connections earliest=-2d
| stats latest(_time) as LastHeartbeat latest(version) as Version by hostname
| eval LastHeartbeat=strftime(LastHeartbeat, "%Y-%m-%d %H:%M:%S"), SIEM="Splunk"
| rename hostname as Collector
```

Parsing errors depend on the add-on: count the events of a sourcetype where the field your detections need is
empty, for example `sourcetype=fortigate_traffic NOT srcip=*`, per host and day.

## Google SecOps

The ingestion and health dashboard, and the ingestion metrics (in the `ingestion_metrics` table where the BigQuery
export is enabled), give the last event, the volume and the parsing errors per log type and collector. Check the
names in your tenant; they are not exported by a script here:

- last event and volume: per `log_type` and `collector_id`, the latest event time and the bytes per day;
- parsing errors: the normalisation failures per log type;
- collectors: the forwarders and their last heartbeat.

Map `log_type` (and the hostname, where the log type carries one) to Source, and the forwarder to Collector.
