<#
.SYNOPSIS
    Exports from a Microsoft Sentinel (Log Analytics) workspace what SIEM Log Source Health reads: the sources with
    their last event (sources.csv), one row per source and day (daily.csv) and the agents' heartbeats
    (collectors.csv). Read-only: it only runs KQL queries.

.DESCRIPTION
    Needs the Az.Accounts and Az.OperationalInsights modules and Log Analytics Reader on the workspace:
        Connect-AzAccount
        .\export_sentinel.ps1 -WorkspaceId <workspace GUID> -Out data

    Per-host tables (SecurityEvent, Syslog, CommonSecurityLog, Event, WindowsEvent) give one source per computer;
    cloud tables (SigninLogs, AuditLogs, OfficeActivity, AzureActivity...) give one source per table. Billed size
    comes from _BilledSize; the delay from ingestion_time(). The type, site, owner and critical columns cannot be read
    from the workspace: fill them in sources.csv afterwards (or keep them in a file you merge every month).
    Queries over 14 days of a busy workspace take time: try -Days 7 first. Not tested against every workspace;
    compare a few rows with the workspace before relying on it.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $WorkspaceId,
    [int] $Days = 14,
    [string] $Out = 'data',
    [string[]] $HostTables = @('SecurityEvent', 'Syslog', 'CommonSecurityLog', 'Event', 'WindowsEvent'),
    [string[]] $CloudTables = @('SigninLogs', 'AADNonInteractiveUserSignInLogs', 'AuditLogs', 'OfficeActivity', 'AzureActivity',
                                'DeviceEvents', 'EmailEvents', 'AWSCloudTrail', 'AzureDiagnostics')
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Out | Out-Null

function Invoke-Kql([string] $Query) {
    (Invoke-AzOperationalInsightsQuery -WorkspaceId $WorkspaceId -Query $Query -Timespan (New-TimeSpan -Days ($Days + 1))).Results
}

$hosts = ($HostTables | ForEach-Object { $_ }) -join ', '
$clouds = ($CloudTables | ForEach-Object { $_ }) -join ', '

Write-Host 'Sources and their last event...'
$q1 = @"
union isfuzzy=true $hosts
| where TimeGenerated > ago(${Days}d)
| summarize LastEvent = max(TimeGenerated) by Source = Computer, Table = Type
| union (union isfuzzy=true $clouds
    | where TimeGenerated > ago(${Days}d)
    | summarize LastEvent = max(TimeGenerated) by Source = Type, Table = Type)
"@
Invoke-Kql $q1 | Select-Object Source, @{n = 'SIEM'; e = { 'Sentinel' } }, Table, LastEvent,
    @{n = 'Type'; e = { '' } }, @{n = 'Site'; e = { '' } }, @{n = 'Critical'; e = { '' } }, @{n = 'Owner'; e = { '' } } |
    Export-Csv -Path (Join-Path $Out 'sources.csv') -NoTypeInformation -Encoding UTF8

Write-Host 'Daily events, volume and delay...'
$q2 = @"
let perHost = union isfuzzy=true $hosts
| where TimeGenerated > ago(${Days}d)
| summarize Events = count(), GB = sum(_BilledSize) / 1e9,
    LagP95Min = percentile(datetime_diff('second', ingestion_time(), TimeGenerated), 95) / 60.0
    by Date = startofday(TimeGenerated), Source = Computer;
let perTable = union isfuzzy=true $clouds
| where TimeGenerated > ago(${Days}d)
| summarize Events = count(), GB = sum(_BilledSize) / 1e9,
    LagP95Min = percentile(datetime_diff('second', ingestion_time(), TimeGenerated), 95) / 60.0
    by Date = startofday(TimeGenerated), Source = Type;
union perHost, perTable
"@
Invoke-Kql $q2 | Select-Object @{n = 'Date'; e = { ([datetime]$_.Date).ToString('yyyy-MM-dd') } }, Source, Events,
    @{n = 'GB'; e = { [math]::Round([double]$_.GB, 3) } }, @{n = 'LagP95Min'; e = { [math]::Round([double]$_.LagP95Min, 1) } } |
    Export-Csv -Path (Join-Path $Out 'daily.csv') -NoTypeInformation -Encoding UTF8

Write-Host 'Agent heartbeats...'
$q3 = @"
Heartbeat
| where TimeGenerated > ago(${Days}d)
| summarize arg_max(TimeGenerated, Version) by Computer, Category
| project Collector = Computer, Category, LastHeartbeat = TimeGenerated, Version
"@
Invoke-Kql $q3 | Select-Object Collector, @{n = 'SIEM'; e = { 'Sentinel' } }, LastHeartbeat, Version, Category |
    Export-Csv -Path (Join-Path $Out 'collectors.csv') -NoTypeInformation -Encoding UTF8

Write-Host "Written to ${Out}: sources.csv, daily.csv, collectors.csv. Add Type, Site, Critical and Owner to sources.csv, and write assets.csv."
