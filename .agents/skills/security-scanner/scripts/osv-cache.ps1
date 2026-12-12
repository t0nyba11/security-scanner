<#
.SYNOPSIS
Checks a dependency inventory against the local OSV cache, querying OSV.dev only for packages
that are not cached or whose cached result is out of date.

.DESCRIPTION
Uses only what ships with PowerShell (5.1 on Windows, or 7+ on any OS).

The inventory is a UTF-8 text file with one package per line, three tab-separated columns:
    ecosystem<TAB>name<TAB>version
Use OSV ecosystem names (see references/cve-databases.md). Leave the version empty to fetch every
advisory for the package (for example a GitHub Action pinned only to a major tag). Blank lines and
lines starting with # are skipped.

Put only public package coordinates in the inventory. Never include private or internal packages:
this script sends every line to api.osv.dev.

Each cache file holds the raw OSV /v1/query response, so it contains the full advisories (summary,
aliases, severity, affected and fixed ranges). An empty object {} means OSV knows no advisories for
that version. The file's modified time is the time the data was fetched.

Output: one tab-separated line per package:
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

# Windows PowerShell 5.1 may not enable TLS 1.2 by default.
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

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

$utf8 = New-Object System.Text.UTF8Encoding($false)

foreach ($line in [IO.File]::ReadAllLines((Resolve-Path $Inventory).Path, $utf8)) {
  if ($line.Trim() -eq '' -or $line.TrimStart().StartsWith('#')) { continue }
  $cols = $line.TrimEnd("`r").Split("`t")
  $eco = $cols[0].Trim()
  $name = if ($cols.Count -gt 1) { $cols[1].Trim() } else { '' }
  $ver = if ($cols.Count -gt 2) { $cols[2].Trim() } else { '' }
  if (-not $eco -or -not $name) { Write-Warning "Skipping malformed line: $line"; continue }

  $dir = Join-Path (Join-Path $CacheDir 'osv') (ConvertTo-CacheName $eco)
  $leaf = if ($ver) { '{0}@{1}.json' -f (ConvertTo-CacheName $name), (ConvertTo-CacheName $ver) } else { '{0}.json' -f (ConvertTo-CacheName $name) }
  $file = Join-Path $dir $leaf

  $existing = $null
  if (Test-Path -LiteralPath $file) { $existing = Get-Item -LiteralPath $file }
  $fresh = $existing -and -not $Refresh -and ((Get-Date) - $existing.LastWriteTime).TotalHours -lt $MaxAgeHours

  $status = $null
  $data = $null
  if ($fresh) {
    $status = 'cached'
  } elseif (-not $Offline) {
    try {
      $body = @{ package = @{ ecosystem = $eco; name = $name } }
      if ($ver) { $body.version = $ver }
      $json = $body | ConvertTo-Json -Depth 4 -Compress
      $resp = Invoke-WebRequest -UseBasicParsing -Method Post -Uri 'https://api.osv.dev/v1/query' `
        -ContentType 'application/json' -Body $utf8.GetBytes($json) -TimeoutSec 60
      $text = $utf8.GetString($resp.RawContentStream.ToArray())
      $data = $text | ConvertFrom-Json   # throws on a truncated or non-JSON response
      if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
      $tmp = "$file.tmp"
      [IO.File]::WriteAllText($tmp, $text, $utf8)
      Move-Item -LiteralPath $tmp -Destination $file -Force
      $existing = Get-Item -LiteralPath $file
      $status = if ($data.PSObject.Properties['next_page_token'] -and $data.next_page_token) { 'partial' } else { 'fetched' }
    } catch {
      Write-Warning ("OSV query failed for {0} {1} {2}: {3}" -f $eco, $name, $ver, $_.Exception.Message)
    }
  }
  if (-not $status) { $status = if ($existing) { 'stale' } else { 'missing' } }

  if ($status -eq 'missing') {
    $fetched = '-'; $ids = '-'; $file = '-'
  } else {
    $fetched = $existing.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    if (-not $data) { $data = [IO.File]::ReadAllText($file, $utf8) | ConvertFrom-Json }
    $ids = Get-VulnIds $data
  }
  @($status, $fetched, $ids, $eco, $name, $(if ($ver) { $ver } else { '-' }), $file) -join "`t"
}
