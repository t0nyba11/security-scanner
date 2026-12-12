<#
.SYNOPSIS
Looks up a dependency inventory in OSV.dev and saves full advisory details for packages that have any.

.DESCRIPTION
Uses only what ships with PowerShell (5.1 on Windows, or 7+ on Windows or Linux). Nothing is kept
between runs: every run queries OSV, so results are always current.

The inventory is a UTF-8 text file with one package per line, four tab-separated columns:
    ecosystem<TAB>name<TAB>version<TAB>visibility
Use OSV ecosystem names (see references/cve-databases.md). Leave the version empty to fetch every
advisory for the package (for example a GitHub Action pinned only to a major tag). A line can
instead be a single package URL with its version, such as pkg:npm/lodash@4.17.20; qualifiers and
subpaths (anything from ? or #) are removed, because OSV finds nothing when they are present.
Blank lines and lines starting with # are skipped.

For purls use purl<TAB>visibility. Public (standalone default) sends only public rows.
-Mode all sends public, private and unknown coordinates to OSV.dev. Private mode
sends those same rows only to a trusted internal OSV mirror. Offline skips all rows.
Missing or invalid visibility is skipped in every mode.

Eligible packages are sent to OSV /v1/querybatch, up to -BatchSize per request. Packages with advisories
are then fetched one by one from /v1/query, and each full response is saved in -OutDir. Requests
that fail with a network error, HTTP 429, or HTTP 5xx are retried up to 3 times.

Output: one tab-separated line per package, in inventory order:
    status  vuln_ids  ecosystem  name  version  details_file
status is one of:
    ok       looked up; vuln_ids lists the advisories (- for none)
    partial  incomplete advisory coverage, including interrupted pagination
    skipped  excluded by mode or missing classification
    failed   the lookup failed: list the package as not checked
details_file is the saved /v1/query response with the full advisories, or - when there is none.
The same lines are saved to lookup.tsv in -OutDir. advisories.tsv in -OutDir has one compact line per
advisory, with severity and fixed versions (see osv-summary.ps1): read that instead of the details files.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File osv-lookup.ps1 -Inventory C:\scratch\inventory.tsv -OutDir C:\scratch\osv
#>
param(
  [Parameter(Mandatory = $true)][string]$Inventory,
  [Parameter(Mandatory = $true)][string]$OutDir,
  [int]$BatchSize = 1000,
  [ValidateSet('all','public','private','offline')][string]$Mode = 'public',
  [string]$InternalUrl
)

$ErrorActionPreference = 'Stop'
if ($BatchSize -lt 1 -or $BatchSize -gt 1000) { throw 'BatchSize must be between 1 and 1000.' }

# OSV_API_URL is only for tests, to simulate an unreachable server.
$api = if ($env:OSV_API_URL) { $env:OSV_API_URL.TrimEnd('/') } else { 'https://api.osv.dev' }

if ($Mode -eq 'all') {
  if ($InternalUrl) { throw 'Use -Mode private with -InternalUrl.' }
  $api = 'https://api.osv.dev'
}
if ($Mode -eq 'private') {
  if ($InternalUrl -notmatch '^https://[a-zA-Z0-9.-]+(:[0-9]+)?(/[a-zA-Z0-9._/-]*)?$' -or
      ([uri]$InternalUrl).Host.TrimEnd('.') -eq 'api.osv.dev') { throw 'Private mode requires a trusted internal HTTPS OSV endpoint.' }
  $api = $InternalUrl.TrimEnd('/')
}

# Windows PowerShell 5.1 may not enable TLS 1.2 by default.
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

$utf8 = New-Object System.Text.UTF8Encoding($false)
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path

function ConvertTo-OsvQuery($Entry) {
  if ($Entry.Eco -eq 'purl') { return @{ package = @{ purl = $Entry.Name } } }
  $q = @{ package = @{ ecosystem = $Entry.Eco; name = $Entry.Name } }
  if ($Entry.Ver) { $q.version = $Entry.Ver }
  $q
}

function Assert-OsvPage($Page) {
  if ($Page -isnot [pscustomobject] -or $Page.PSObject.Properties['error'] -or
      ($Page.PSObject.Properties['vulns'] -and $Page.vulns -isnot [array]) -or
      ($Page.PSObject.Properties['next_page_token'] -and $Page.next_page_token -isnot [string])) {
    throw 'Invalid OSV page'
  }
  foreach ($item in $Page.vulns) {
    if ($item.id -isnot [string] -or $item.id -notmatch '^[a-zA-Z0-9._:-]+$') { throw 'Invalid OSV advisory ID' }
  }
}

# POST JSON to OSV and return the response text. Retries network errors, 429, and 5xx.
function Invoke-OsvPost([string]$Uri, [string]$Json) {
  $attempts = 4
  for ($i = 1; $i -le $attempts; $i++) {
    try {
      $resp = Invoke-WebRequest -UseBasicParsing -Method Post -Uri $Uri -ContentType 'application/json' `
        -Body $utf8.GetBytes($Json) -TimeoutSec 120 -MaximumRedirection 0
      if ([int]$resp.StatusCode -ne 200) { throw 'Unexpected OSV HTTP status' }
      return $utf8.GetString($resp.RawContentStream.ToArray())
    } catch {
      $code = 0
      if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) {
        try { $code = [int]$_.Exception.Response.StatusCode } catch {}
      }
      $retryable = $code -eq 0 -or $code -eq 429 -or $code -ge 500
      if (-not $retryable -or $i -eq $attempts) { throw }
      Start-Sleep -Seconds (2 * $i)
    }
  }
}

# Read the inventory.
$entries = New-Object System.Collections.ArrayList
foreach ($line in [IO.File]::ReadAllLines((Resolve-Path $Inventory).Path, $utf8)) {
  if ($line.Trim() -eq '' -or $line.TrimStart().StartsWith('#')) { continue }
  $cols = $line.TrimEnd("`r").Split("`t")
  $eco = $cols[0].Trim()
  $name = if ($cols.Count -gt 1) { $cols[1].Trim() } else { '' }
  $ver = if ($cols.Count -gt 2) { $cols[2].Trim() } else { '' }
  $visibility = if ($cols.Count -eq 4) { $cols[3] } else { '' }
  if ($eco -like 'pkg:*') {
    $visibility = if ($cols.Count -eq 2) { $cols[1] } else { '' }
    $name = ($eco -split '[?#]')[0]; $eco = 'purl'; $ver = ''
  }
  if (-not $eco -or -not $name) { Write-Warning 'Skipping malformed inventory row'; continue }
  $eligible = $Mode -ne 'offline' -and $visibility -cin @('public','private','unknown') -and
    ($Mode -ne 'public' -or $visibility -ceq 'public')
  [void]$entries.Add([pscustomobject]@{
    Eco = $eco; Name = $name; Ver = $ver; Index = $entries.Count + 1
    Status = if ($eligible) { 'failed' } else { 'skipped' }; Ids = '-'; File = '-'
  })
}

# Batch query eligible entries, then fetch full details only for packages with advisories.
$pending = @($entries | Where-Object { $_.Status -ne 'skipped' })
for ($start = 0; $start -lt $pending.Count; $start += $BatchSize) {
  $chunk = @($pending[$start..([Math]::Min($start + $BatchSize, $pending.Count) - 1)])
  $queries = @($chunk | ForEach-Object { ConvertTo-OsvQuery $_ })
  try {
    $text = Invoke-OsvPost "$api/v1/querybatch" (@{ queries = $queries } | ConvertTo-Json -Depth 6 -Compress)
    $results = ($text | ConvertFrom-Json).results
    if ($results -isnot [array]) { throw 'Invalid OSV batch response' }
    foreach ($result in $results) { Assert-OsvPage $result }
    if ($results.Count -ne $chunk.Count) { throw "expected $($chunk.Count) results, got $($results.Count)" }
  } catch {
    Write-Warning ("OSV batch query failed for {0} packages: {1}" -f $chunk.Count, $_.Exception.Message)
    continue
  }
  for ($i = 0; $i -lt $chunk.Count; $i++) {
    $entry = $chunk[$i]
    $r = $results[$i]
    if (-not $r.vulns.Count -and -not $r.next_page_token) { $entry.Status = 'ok'; continue }
    $entry.Status = 'partial'
    $ids = [ordered]@{}
    foreach ($item in $r.vulns) { $ids[$item.id] = $true }
    $details = [ordered]@{}
    $tokens = [Collections.Generic.HashSet[string]]::new()
    $query = ConvertTo-OsvQuery $entry
    try {
      do {
        $text = Invoke-OsvPost "$api/v1/query" ($query | ConvertTo-Json -Depth 4 -Compress)
        $page = $text | ConvertFrom-Json
        Assert-OsvPage $page
        foreach ($item in $page.vulns) {
          $ids[$item.id] = $true
          $details[$item.id] = $item
        }
        $query.page_token = $page.next_page_token
        if ($query.page_token -and -not $tokens.Add($query.page_token)) { throw 'Repeated OSV page token' }
      } while ($query.page_token)
      if ($details.Count -eq $ids.Count) { $entry.Status = 'ok' }
    } catch {
      Write-Warning ("Incomplete OSV lookup at inventory row {0}" -f $entry.Index)
    }
    if ($ids.Count) { $entry.Ids = $ids.Keys -join ',' }
    if ($details.Count) {
      $file = Join-Path $OutDir ('{0:D5}.json' -f $entry.Index)
      $merged = @{ vulns = @($details.Values) } | ConvertTo-Json -Depth 100 -Compress
      [IO.File]::WriteAllText($file, $merged, $utf8)
      $entry.File = $file
    }
  }
}

$rows = @(foreach ($entry in $entries) {
  $ver = if ($entry.Ver) { $entry.Ver } else { '-' }
  @($entry.Status, $entry.Ids, $entry.Eco, $entry.Name, $ver, $entry.File) -join "`t"
})
$lookupFile = Join-Path $OutDir 'lookup.tsv'
[IO.File]::WriteAllText($lookupFile, (($rows | ForEach-Object { "$_`n" }) -join ''), $utf8)
$rows
$advisories = @(& (Join-Path $PSScriptRoot 'osv-summary.ps1') -Lookup $lookupFile)
[IO.File]::WriteAllText((Join-Path $OutDir 'advisories.tsv'), (($advisories | ForEach-Object { "$_`n" }) -join ''), $utf8)
