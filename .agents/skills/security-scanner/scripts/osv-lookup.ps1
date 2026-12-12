<#
.SYNOPSIS
Looks up a dependency inventory in OSV.dev and saves full advisory details for packages that have any.

.DESCRIPTION
Uses only what ships with PowerShell (5.1 on Windows, or 7+ on Windows or Linux). Nothing is kept
between runs: every run queries OSV, so results are always current.

The inventory is a UTF-8 text file with one package per line, three tab-separated columns:
    ecosystem<TAB>name<TAB>version
Use OSV ecosystem names (see references/cve-databases.md). Leave the version empty to fetch every
advisory for the package (for example a GitHub Action pinned only to a major tag). A line can
instead be a single package URL with its version, such as pkg:npm/lodash@4.17.20; qualifiers and
subpaths (anything from ? or #) are removed, because OSV finds nothing when they are present.
Blank lines and lines starting with # are skipped.

Every line is sent to api.osv.dev, private package names included.

All packages are sent to OSV /v1/querybatch, up to -BatchSize per request. Packages with advisories
are then fetched one by one from /v1/query, and each full response is saved in -OutDir. Requests
that fail with a network error, HTTP 429, or HTTP 5xx are retried up to 3 times.

Output: one tab-separated line per package, in inventory order:
    status  vuln_ids  ecosystem  name  version  details_file
status is one of:
    ok       looked up; vuln_ids lists the advisories (- for none)
    partial  advisory IDs are known, but the details are missing or incomplete; fetch each one
             with GET https://api.osv.dev/v1/vulns/<id>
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
  [int]$BatchSize = 1000
)

$ErrorActionPreference = 'Stop'
if ($BatchSize -lt 1 -or $BatchSize -gt 1000) { throw 'BatchSize must be between 1 and 1000.' }

# OSV_API_URL is only for tests, to simulate an unreachable server.
$api = if ($env:OSV_API_URL) { $env:OSV_API_URL.TrimEnd('/') } else { 'https://api.osv.dev' }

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

function Get-VulnIds($Object) {
  $ids = @()
  if ($Object -and $Object.PSObject.Properties['vulns']) { $ids = @($Object.vulns | ForEach-Object { $_.id }) }
  if ($ids.Count -eq 0) { '-' } else { $ids -join ',' }
}

# POST JSON to OSV and return the response text. Retries network errors, 429, and 5xx.
function Invoke-OsvPost([string]$Uri, [string]$Json) {
  $attempts = 4
  for ($i = 1; $i -le $attempts; $i++) {
    try {
      $resp = Invoke-WebRequest -UseBasicParsing -Method Post -Uri $Uri -ContentType 'application/json' `
        -Body $utf8.GetBytes($Json) -TimeoutSec 120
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
  if ($eco -like 'pkg:*') { $name = ($eco -split '[?#]')[0]; $eco = 'purl'; $ver = '' }
  if (-not $eco -or -not $name) { Write-Warning "Skipping malformed line: $line"; continue }
  [void]$entries.Add([pscustomobject]@{
    Eco = $eco; Name = $name; Ver = $ver; Status = 'failed'; Ids = '-'; File = '-'
  })
}

# Batch query everything, then fetch full details only for packages with advisories.
for ($start = 0; $start -lt $entries.Count; $start += $BatchSize) {
  $chunk = @($entries[$start..([Math]::Min($start + $BatchSize, $entries.Count) - 1)])
  $queries = @($chunk | ForEach-Object { ConvertTo-OsvQuery $_ })
  try {
    $text = Invoke-OsvPost "$api/v1/querybatch" (@{ queries = $queries } | ConvertTo-Json -Depth 6 -Compress)
    $results = @(($text | ConvertFrom-Json).results)
    if ($results.Count -ne $chunk.Count) { throw "expected $($chunk.Count) results, got $($results.Count)" }
  } catch {
    Write-Warning ("OSV batch query failed for {0} packages: {1}" -f $chunk.Count, $_.Exception.Message)
    continue
  }
  for ($i = 0; $i -lt $chunk.Count; $i++) {
    $entry = $chunk[$i]
    $r = $results[$i]
    $entry.Ids = Get-VulnIds $r
    $hit = $r -and ($r.PSObject.Properties['vulns'] -or $r.PSObject.Properties['next_page_token'])
    if (-not $hit) { $entry.Status = 'ok'; continue }
    $entry.Status = 'partial'
    try {
      $text = Invoke-OsvPost "$api/v1/query" (ConvertTo-OsvQuery $entry | ConvertTo-Json -Depth 4 -Compress)
      $data = $text | ConvertFrom-Json   # throws on a truncated or non-JSON response
      $file = Join-Path $OutDir ('{0:D5}.json' -f ($start + $i + 1))
      [IO.File]::WriteAllText($file, $text, $utf8)
      $entry.File = $file
      $entry.Ids = Get-VulnIds $data
      if (-not ($data.PSObject.Properties['next_page_token'] -and $data.next_page_token)) { $entry.Status = 'ok' }
    } catch {
      Write-Warning ("OSV query failed for {0} {1} {2}: {3}" -f $entry.Eco, $entry.Name, $entry.Ver, $_.Exception.Message)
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
