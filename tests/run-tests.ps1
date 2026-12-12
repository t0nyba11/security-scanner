<#
.SYNOPSIS
Tests the skill's PowerShell code: the redaction filter, the search patterns (.NET regex), and
osv-cache.ps1. Runs on Windows PowerShell 5.1 and PowerShell 7.

.DESCRIPTION
The cache tests query api.osv.dev with the public packages in tests/fixtures/inventory.tsv.
If the SHARED_CACHE environment variable names a cache that tests/run-tests.sh filled, this also
checks that osv-cache.ps1 reads what osv-cache.sh wrote.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run-tests.ps1
#>
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$skill = Join-Path $root '.agents/skills/security-scanner'
$fixtures = Join-Path $root 'tests/fixtures'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('sstest-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
$script:failures = 0

function Write-Pass([string]$Name) { "ok   $Name" }
function Write-Fail([string]$Name) { "FAIL $Name"; $script:failures++ }

"PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"

try {
  # --- Redaction filter -----------------------------------------------------------------------

  $doc = Get-Content -LiteralPath (Join-Path $skill 'references/secrets.md')
  $first = [Array]::FindIndex([string[]]$doc, [Predicate[string]] { param($l) $l -like 'function Format-Redacted*' })
  $last = [Array]::FindIndex([string[]]$doc, [Predicate[string]] { param($l) $l -like '# Whole file: Get-Content*' })
  if ($first -lt 0 -or $last -lt $first) { throw 'Could not find the PowerShell redaction filter in secrets.md' }
  . ([scriptblock]::Create(($doc[$first..$last] -join "`n")))

  $out = @(Get-Content -LiteralPath (Join-Path $fixtures 'redact-input.txt') | Format-RedactedText)
  $expected = @(Get-Content -LiteralPath (Join-Path $fixtures 'redact-expected.txt'))
  $leaks = @($out | Where-Object { $_ -like '*Hunter2pw*' })
  if ($leaks.Count) { $leaks | ForEach-Object { "  $_" }; Write-Fail 'redaction: fake secret leaked (lines above)' }
  else { Write-Pass 'redaction: no fake secret in output' }

  $diff = @()
  for ($i = 0; $i -lt [Math]::Max($out.Count, $expected.Count); $i++) {
    if ($out[$i] -cne $expected[$i]) { $diff += "  line $($i + 1): expected '$($expected[$i])', got '$($out[$i])'" }
  }
  if ($diff.Count) { $diff; Write-Fail 'redaction: output differs from expected (lines above)' }
  else { Write-Pass 'redaction: output matches expected' }

  $shown = @(Show-Redacted (Join-Path $fixtures 'redact-input.txt') 6)
  if (@($shown | Where-Object { $_ -like '*Hunter2pw*' }).Count) { Write-Fail 'redaction: Show-Redacted leaked inside a YAML block' }
  else { Write-Pass 'redaction: Show-Redacted hides YAML block values' }

  # --- Search patterns ------------------------------------------------------------------------

  $patterns = foreach ($f in 'source-review.md', 'secrets.md', 'ci-cd.md') {
    foreach ($line in Get-Content -LiteralPath (Join-Path $skill "references/$f")) {
      if ($line -match '^ *`([^`]+)`$') { $Matches[1] }
      elseif ($line -match '^\* .*: `([^`]+)`$') { $Matches[1] }
    }
  }
  $patterns = @($patterns)
  $samples = @(Get-Content -LiteralPath (Join-Path $fixtures 'pattern-samples.txt') | ForEach-Object { $_ -replace '~', '' })
  $bad = 0
  foreach ($p in $patterns) {
    try { $re = New-Object System.Text.RegularExpressions.Regex($p, 'IgnoreCase') }
    catch { "  does not compile in .NET: $p"; $bad++; continue }
    if (-not @($samples | Where-Object { $re.IsMatch($_) }).Count) { "  no sample matches: $p"; $bad++ }
  }
  if ($patterns.Count -lt 90) { Write-Fail "patterns: only $($patterns.Count) extracted, expected 90 or more" }
  elseif ($bad) { Write-Fail "patterns: $bad of $($patterns.Count) failed (listed above)" }
  else { Write-Pass "patterns: all $($patterns.Count) compile in .NET and match a sample" }

  # --- osv-cache.ps1 --------------------------------------------------------------------------

  $cacheScript = Join-Path $skill 'scripts/osv-cache.ps1'
  $inventory = Join-Path $fixtures 'inventory.tsv'
  $cache = Join-Path $tmp 'cache'

  function ConvertFrom-CacheOutput($Lines) {
    @($Lines | ForEach-Object {
      $c = $_ -split "`t"
      [pscustomobject]@{ Status = $c[0]; Ids = $c[2]; Name = $c[4] }
    })
  }

  function Test-Statuses([string]$Label, [string]$Want, $Rows) {
    $wrong = @($Rows | Where-Object { $_.Status -ne $Want })
    if ($Rows.Count -ne 5) { "  expected 5 lines, got $($Rows.Count)" }
    $wrong | ForEach-Object { "  $($_.Name): $($_.Status)" }
    if ($Rows.Count -eq 5 -and -not $wrong.Count) { Write-Pass "${Label}: all $Want" } else { Write-Fail "${Label}: expected all $Want" }
  }

  function Test-Ids($Rows, [string]$Name, [string]$Want) {
    $ids = ($Rows | Where-Object { $_.Name -eq $Name }).Ids
    if (",$ids," -like "*,$Want,*") { Write-Pass "osv-cache.ps1: $Name lists $Want" }
    else { Write-Fail "osv-cache.ps1: $Name lists '$ids', expected $Want" }
  }

  $run1 = ConvertFrom-CacheOutput (& $cacheScript -Inventory $inventory -CacheDir $cache -BatchSize 2)
  Test-Statuses 'osv-cache.ps1 first run (batches of 2)' 'fetched' $run1
  Test-Ids $run1 'lodash' 'GHSA-35jh-r3h4-6jhm'
  Test-Ids $run1 'Newtonsoft.Json' 'GHSA-5crp-9r3c-p9vr'
  Test-Ids $run1 'security-scanner-test-no-such-package' '-'
  Test-Ids $run1 'actions/download-artifact' 'GHSA-cxww-7g56-2vh6'
  $encoded = (Test-Path -LiteralPath (Join-Path $cache 'osv/npm/%40types%2Fnode@20.0.0.json')) -and
             (Test-Path -LiteralPath (Join-Path $cache 'osv/GitHub%20Actions/actions%2Fdownload-artifact.json'))
  if ($encoded) { Write-Pass 'osv-cache.ps1: cache file names are percent-encoded' }
  else { Write-Fail 'osv-cache.ps1: expected percent-encoded cache file names' }

  $run2 = ConvertFrom-CacheOutput (& $cacheScript -Inventory $inventory -CacheDir $cache)
  Test-Statuses 'osv-cache.ps1 second run' 'cached' $run2

  $run3 = ConvertFrom-CacheOutput (& $cacheScript -Inventory $inventory -CacheDir $cache -Offline -MaxAgeHours 0)
  Test-Statuses 'osv-cache.ps1 offline with expired cache' 'stale' $run3

  $run4 = ConvertFrom-CacheOutput (& $cacheScript -Inventory $inventory -CacheDir (Join-Path $tmp 'empty-cache') -Offline)
  Test-Statuses 'osv-cache.ps1 offline with no cache' 'missing' $run4

  if ($env:SHARED_CACHE -and (Test-Path -LiteralPath $env:SHARED_CACHE)) {
    $shared = ConvertFrom-CacheOutput (& $cacheScript -Inventory $inventory -CacheDir $env:SHARED_CACHE -Offline)
    Test-Statuses 'osv-cache.ps1 reading the osv-cache.sh cache' 'cached' $shared
    Test-Ids $shared 'lodash' 'GHSA-35jh-r3h4-6jhm'
  } else {
    'skip osv-cache.ps1 reading the osv-cache.sh cache (SHARED_CACHE not set)'
  }
} finally {
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

''
if ($script:failures) { "$($script:failures) PowerShell test(s) failed."; exit 1 }
'All PowerShell tests passed.'
