<#
.SYNOPSIS
Checks a dependency inventory against the local OSV cache, querying OSV.dev only for packages
that are not cached or whose cached result is out of date.

.DESCRIPTION
Uses only what ships with PowerShell (5.1 on Windows, or 7+ on Windows or Linux).

The inventory is a UTF-8 text file with one package per line, three tab-separated columns:
    ecosystem<TAB>name<TAB>version
Use OSV ecosystem names (see references/cve-databases.md). Leave the version empty to fetch every
advisory for the package (for example a GitHub Action pinned only to a major tag). A line can
instead be a single package URL with its version, such as pkg:npm/lodash@4.17.20; qualifiers and
subpaths (anything from ? or #) are removed, because OSV finds nothing when they are present.
Blank lines and lines starting with # are skipped.

Every line is sent to api.osv.dev, private package names included.

Packages that need a query are first sent to OSV /v1/querybatch, up to -BatchSize per request.
Packages with no advisories are cached as {} straight away; only packages with advisories are then
fetched one by one from /v1/query. Requests that fail with a network error, HTTP 429, or HTTP 5xx
are retried up to 3 times.

Each cache file holds the raw OSV /v1/query response, so it contains the full advisories (summary,
aliases, severity, affected and fixed ranges). An empty object {} means OSV knows no advisories for
that version. The file's modified time is the time the data was fetched.

Output: one tab-separated line per package, in inventory order:
    status  fetched_utc  vuln_ids  ecosystem  name  version  cache_file
status is one of:
    cached   fresh cached result used, no query sent
    fetched  queried OSV now and saved the result
    stale    query failed or -Offline was set, so an older cached result was used
    partial  OSV returned more results than fit in one page; query the rest manually
    missing  no cached result and none could be fetched: list the package as not checked
vuln_ids is a comma-separated list of advisory IDs, or - when there are none.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File osv-cache.ps1 -Inventory C:\scratch\inventory.tsv
#>
param(
  [Parameter(Mandatory = $true)][string]$Inventory,
  [string]$CacheDir,
  [int]$MaxAgeHours = 24,
  [int]$BatchSize = 1000,
  [switch]$Refresh,
  [switch]$Offline
)

$ErrorActionPreference = 'Stop'

if (-not $CacheDir) {
  if ($env:LOCALAPPDATA) {
    $CacheDir = Join-Path $env:LOCALAPPDATA 'security-scanner\cve-cache'
  } else {
    $CacheDir = Join-Path $HOME '.cache/security-scanner/cve-cache'
  }
}
if ($BatchSize -lt 1 -or $BatchSize -gt 1000) { throw 'BatchSize must be between 1 and 1000.' }

# Windows PowerShell 5.1 may not enable TLS 1.2 by default.
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

$utf8 = New-Object System.Text.UTF8Encoding($false)

# Percent-encode every byte outside A-Z a-z 0-9 . _ - so any package name is a safe file name.
function ConvertTo-CacheName([string]$Value) {
  $sb = New-Object System.Text.StringBuilder
  foreach ($b in [Text.Encoding]::UTF8.GetBytes($Value)) {
    $safe = ($b -ge 0x30 -and $b -le 0x39) -or ($b -ge 0x41 -and $b -le 0x5A) -or
            ($b -ge 0x61 -and $b -le 0x7A) -or $b -eq 0x2E -or $b -eq 0x5F -or $b -eq 0x2D
    if ($safe) { [void]$sb.Append([char]$b) } else { [void]$sb.Append(('%{0:X2}' -f $b)) }
  }
  $sb.ToString()
}

function Get-VulnIds($Object) {
  $ids = @()
  if ($Object -and $Object.PSObject.Properties['vulns']) { $ids = @($Object.vulns | ForEach-Object { $_.id }) }
  if ($ids.Count -eq 0) { '-' } else { $ids -join ',' }
}

function ConvertTo-OsvQuery($Entry) {
  if ($Entry.Eco -eq 'purl') { return @{ package = @{ purl = $Entry.Name } } }
  $q = @{ package = @{ ecosystem = $Entry.Eco; name = $Entry.Name } }
  if ($Entry.Ver) { $q.version = $Entry.Ver }
  $q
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

function Save-CacheFile($Entry, [string]$Text) {
  if (-not (Test-Path -LiteralPath $Entry.Dir)) { New-Item -ItemType Directory -Path $Entry.Dir -Force | Out-Null }
  $tmp = "$($Entry.File).tmp"
  [IO.File]::WriteAllText($tmp, $Text, $utf8)
  Move-Item -LiteralPath $tmp -Destination $Entry.File -Force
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

  $dir = Join-Path (Join-Path $CacheDir 'osv') (ConvertTo-CacheName $eco)
  $leaf = if ($ver) { '{0}@{1}.json' -f (ConvertTo-CacheName $name), (ConvertTo-CacheName $ver) } else { '{0}.json' -f (ConvertTo-CacheName $name) }
  $file = Join-Path $dir $leaf
  $existing = if (Test-Path -LiteralPath $file) { Get-Item -LiteralPath $file } else { $null }
  $fresh = $existing -and -not $Refresh -and ((Get-Date) - $existing.LastWriteTime).TotalHours -lt $MaxAgeHours
  [void]$entries.Add([pscustomobject]@{
    Eco = $eco; Name = $name; Ver = $ver; Dir = $dir; File = $file
    Status = $(if ($fresh) { 'cached' } else { $null }); Data = $null
  })
}

# Query OSV for everything that is not fresh: batch first, then full details only for hits.
if (-not $Offline) {
  $pending = @($entries | Where-Object { -not $_.Status })
  for ($start = 0; $start -lt $pending.Count; $start += $BatchSize) {
    $chunk = @($pending[$start..([Math]::Min($start + $BatchSize, $pending.Count) - 1)])
    $queries = @($chunk | ForEach-Object { ConvertTo-OsvQuery $_ })
    try {
      $text = Invoke-OsvPost 'https://api.osv.dev/v1/querybatch' (@{ queries = $queries } | ConvertTo-Json -Depth 6 -Compress)
      $results = @(($text | ConvertFrom-Json).results)
      if ($results.Count -ne $chunk.Count) { throw "expected $($chunk.Count) results, got $($results.Count)" }
    } catch {
      Write-Warning ("OSV batch query failed for {0} packages: {1}" -f $chunk.Count, $_.Exception.Message)
      continue
    }
    for ($i = 0; $i -lt $chunk.Count; $i++) {
      $entry = $chunk[$i]
      $r = $results[$i]
      $hit = $r -and ($r.PSObject.Properties['vulns'] -or $r.PSObject.Properties['next_page_token'])
      if (-not $hit) {
        Save-CacheFile $entry '{}'
        $entry.Status = 'fetched'
        continue
      }
      try {
        $text = Invoke-OsvPost 'https://api.osv.dev/v1/query' (ConvertTo-OsvQuery $entry | ConvertTo-Json -Depth 4 -Compress)
        $entry.Data = $text | ConvertFrom-Json   # throws on a truncated or non-JSON response
        Save-CacheFile $entry $text
        $entry.Status = if ($entry.Data.PSObject.Properties['next_page_token'] -and $entry.Data.next_page_token) { 'partial' } else { 'fetched' }
      } catch {
        Write-Warning ("OSV query failed for {0} {1} {2}: {3}" -f $entry.Eco, $entry.Name, $entry.Ver, $_.Exception.Message)
      }
    }
  }
}

# Report, in inventory order.
foreach ($entry in $entries) {
  $status = $entry.Status
  if (-not $status) { $status = if (Test-Path -LiteralPath $entry.File) { 'stale' } else { 'missing' } }
  $ver = if ($entry.Ver) { $entry.Ver } else { '-' }
  if ($status -eq 'missing') {
    @($status, '-', '-', $entry.Eco, $entry.Name, $ver, '-') -join "`t"
    continue
  }
  $item = Get-Item -LiteralPath $entry.File
  $data = $entry.Data
  if (-not $data) { $data = [IO.File]::ReadAllText($entry.File, $utf8) | ConvertFrom-Json }
  @($status, $item.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'), (Get-VulnIds $data),
    $entry.Eco, $entry.Name, $ver, $entry.File) -join "`t"
}
