<#
.SYNOPSIS
Tests the skill's PowerShell code: the redaction filter, the search patterns (.NET regex), osv-lookup.ps1, and
osv-summary.ps1. Runs on Windows PowerShell 5.1 and PowerShell 7.

.DESCRIPTION
The lookup tests query api.osv.dev with the public packages in tests/fixtures/inventory.tsv.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run-tests.ps1
#>
param([switch]$Offline)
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

  # --- Repository file walk -------------------------------------------------------------------

  $skillDoc = Get-Content -LiteralPath (Join-Path $skill 'SKILL.md')
  $first = [Array]::FindIndex([string[]]$skillDoc, [Predicate[string]] { param($l) $l -like '$skipDirs = *' })
  $last = [Array]::FindIndex([string[]]$skillDoc, [Predicate[string]] { param($l) $l -like '$repoFiles = @(Get-RepoFiles)*' })
  if ($first -lt 0 -or $last -lt $first) { throw 'Could not find the PowerShell file walk in SKILL.md' }
  $walkCode = ($skillDoc[($first)..($last - 1)] -join "`n")

  $tree = Join-Path $tmp 'tree'
  foreach ($d in 'src', 'node_modules/pkg', 'sub/bin', '.github/workflows') { New-Item -ItemType Directory -Force (Join-Path $tree $d) | Out-Null }
  foreach ($f in 'src/a.cs', 'node_modules/pkg/b.cs', 'sub/bin/c.cs', 'sub/d.cs', '.github/workflows/w.yml', 'appsettings.Development.json') {
    Set-Content -LiteralPath (Join-Path $tree $f) -Value 'x'
  }
  $loop = $false
  try {
    $type = if ($IsLinux) { 'SymbolicLink' } else { 'Junction' }
    New-Item -ItemType $type -Path (Join-Path $tree 'src/loop') -Target $tree -ErrorAction Stop | Out-Null
    $loop = $true
  } catch { "  could not create a folder link, so the loop check is skipped: $($_.Exception.Message)" }

  Push-Location $tree
  try {
    . ([scriptblock]::Create($walkCode))
    $example = Join-Path $tree 'src/a.cs'
    Set-Content -LiteralPath $example -Value 'client.Connect("Hunter2pw");'
    $repoFiles = @(Get-RepoFiles)
    $first = [Array]::FindIndex([string[]]$skillDoc, [Predicate[string]] { param($l) $l -like "Find-RepoFiles '*.cs',*" })
    $search = ($skillDoc[$first..($first+2)] -join [Environment]::NewLine).Replace('PATTERN','Connect')
    $location = & ([scriptblock]::Create($search))
    $context = Show-Redacted $example 1
    if ($location -eq ($example + ":1") -and $context -like '*REDACTED*' -and $context -notlike '*Hunter2pw*') {
      Write-Pass 'ordinary source search shows only location and redacted context'
    } else { Write-Fail 'ordinary source search' }
    $relative = { param($files) @($files | ForEach-Object { $_.FullName.Substring($tree.Length + 1).Replace('\', '/') } | Sort-Object) }
    $cs = & $relative (Find-RepoFiles '*.cs')
    $json = & $relative (Find-RepoFiles 'appsettings*.json')
    $all = & $relative (Find-RepoFiles)
  } finally { Pop-Location }

  if (($cs -join ',') -eq 'src/a.cs,sub/d.cs') { Write-Pass 'file walk: skips excluded folders' }
  else { Write-Fail "file walk: expected src/a.cs,sub/d.cs, got $($cs -join ',')" }
  if (($json -join ',') -eq 'appsettings.Development.json') { Write-Pass 'file walk: name patterns such as appsettings*.json work' }
  else { Write-Fail "file walk: appsettings*.json matched $($json -join ',')" }
  if ($all -contains '.github/workflows/w.yml') { Write-Pass 'file walk: includes hidden folders such as .github' }
  else { Write-Fail 'file walk: .github/workflows/w.yml not found' }
  if ($loop) {
    if ($all.Count -eq 4) { Write-Pass 'file walk: does not follow folder links' }
    else { Write-Fail "file walk: expected 4 files with a looping folder link, got $($all.Count)" }
    [IO.Directory]::Delete((Join-Path $tree 'src/loop'))   # remove only the link, before the cleanup
  }

  $recurse = @(Select-String -Path (Join-Path $skill 'SKILL.md'), (Join-Path $skill 'references/*.md') -Pattern 'Get-ChildItem.*-Recurse' |
    Where-Object { $_.Line -notmatch 'Do not use' })
  if ($recurse.Count) { $recurse | ForEach-Object { "  $($_.Filename):$($_.LineNumber)" }; Write-Fail 'file walk: a search still uses Get-ChildItem -Recurse' }
  else { Write-Pass 'file walk: no search uses Get-ChildItem -Recurse' }

  # --- Search patterns ------------------------------------------------------------------------

  $patterns = foreach ($f in 'source-review.md', 'secrets.md', 'ci-cd.md', 'containers-iac.md') {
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

  # --- osv-lookup.ps1 -------------------------------------------------------------------------

  $lookupScript = Join-Path $skill 'scripts/osv-lookup.ps1'
  $inventory = Join-Path $fixtures 'inventory.tsv'
  $packages = @(Get-Content -LiteralPath $inventory | Where-Object { $_ -and -not $_.StartsWith('#') }).Count

  function ConvertFrom-LookupOutput($Lines) {
    @($Lines | ForEach-Object {
      $c = $_ -split "`t"
      [pscustomobject]@{ Status = $c[0]; Ids = $c[1]; Name = $c[3]; File = $c[5] }
    })
  }

  function Test-Statuses([string]$Label, [string]$Want, $Rows) {
    $wrong = @($Rows | Where-Object { $_.Status -ne $Want })
    if ($Rows.Count -ne $packages) { "  expected $packages lines, got $($Rows.Count)" }
    $wrong | ForEach-Object { "  $($_.Name): $($_.Status)" }
    if ($Rows.Count -eq $packages -and -not $wrong.Count) { Write-Pass "${Label}: all $Want" } else { Write-Fail "${Label}: expected all $Want" }
  }

  function Test-Ids($Rows, [string]$Name, [string]$Want) {
    $ids = ($Rows | Where-Object { $_.Name -eq $Name }).Ids
    if (",$ids," -like "*,$Want,*") { Write-Pass "osv-lookup.ps1: $Name lists $Want" }
    else { Write-Fail "osv-lookup.ps1: $Name lists '$ids', expected $Want" }
  }

  # Scope the mock to this function. No mixed inventory reaches the network.
  function Test-MockLookup([string]$Scenario, [hashtable]$Options = @{}) {
    $requests = New-Object System.Collections.ArrayList
    function Invoke-WebRequest {
      param($Uri, $Body, [switch]$UseBasicParsing, $Method, $ContentType, $TimeoutSec, $MaximumRedirection)
      $payload = [Text.Encoding]::UTF8.GetString($Body)
      [void]$requests.Add("$Uri $payload")
      $json = if ($Scenario -eq 'mirror') { '{"results":[{},{},{}]}' }
        elseif ($Scenario -eq 'all' -and $Uri -like '*/querybatch') { '{"results":[{"vulns":[{"id":"TEST-A"}]},{},{"vulns":[{"id":"TEST-A"}]}]}' }
        elseif ($Scenario -eq 'malformed') { '{"results":[{]}' }
        elseif ($Uri -like '*/querybatch') { Get-Content (Join-Path $fixtures 'batch.json') -Raw }
        elseif (($payload | ConvertFrom-Json).page_token -ne 'page2=' -or $Scenario -eq 'loop') { Get-Content (Join-Path $fixtures 'first.json') -Raw }
        elseif ($Scenario -eq 'interrupted') { throw 'Interrupted request' }
        else { Get-Content (Join-Path $fixtures 'last.json') -Raw }
      [pscustomobject]@{StatusCode=200; RawContentStream=[IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($json))}
    }
    function Start-Sleep($Seconds) {}
    $dest = Join-Path $tmp $Scenario
    $rows = ConvertFrom-LookupOutput (& $lookupScript -Inventory (Join-Path $fixtures 'mixed.tsv') -OutDir $dest @Options -WarningAction SilentlyContinue)
    $summary = @(Get-Content (Join-Path $dest 'advisories.tsv'))
    $sent = $requests -join ' '
    $statuses = $rows.Status -join ','
    $ok = switch ($Scenario) {
      'complete' {
        $sent -notmatch 'internal-parent|legacy|unknown' -and $sent -match 'lodash' -and
          $statuses -eq 'skipped,ok,skipped,skipped' -and $rows[1].Ids -eq 'TEST-A,TEST-B' -and
          $summary.Count -eq 3 -and $summary[2] -match 'CVE-2000-1234'
      }
      { $_ -in 'mirror','all' } {
        $endpoint = if ($Scenario -eq 'mirror') { 'https://mirror.example.org' } else { 'https://api.osv.dev' }
        $expectedRequests = if ($Scenario -eq 'mirror') { 1 } else { 5 }
        $matched = @($summary | Where-Object { $_ -match 'CVE-2000-1234' })
        $requests.Count -eq $expectedRequests -and $sent.StartsWith("$endpoint/v1/querybatch ") -and
          ($Scenario -eq 'mirror' -or ($matched.Count -eq 2 -and $matched[0] -match 'internal-parent' -and $matched[1] -match 'unknown')) -and
          $sent -match 'internal-parent' -and $sent -match 'lodash' -and $sent -match 'pkg:npm/unknown@1' -and
          $sent -notmatch 'legacy' -and $statuses -eq 'ok,ok,skipped,ok'
      }
      'offline' { $requests.Count -eq 0 -and $statuses -eq 'skipped,skipped,skipped,skipped' }
      'malformed' { $rows[1].Status -eq 'failed' }
      default { $rows[1].Status -eq 'partial' -and $rows[1].Ids -eq 'TEST-A' -and $summary[1] -match 'TEST-A' }
    }
    if ($ok) { Write-Pass "mock lookup $Scenario" } else { Write-Fail "mock lookup $Scenario ($statuses)" }
  }
  Test-MockLookup complete
  Test-MockLookup all @{Mode='all'}
  Test-MockLookup mirror @{Mode='private'; InternalUrl='https://mirror.example.org'}
  Test-MockLookup offline @{Mode='offline'}
  Test-MockLookup interrupted
  Test-MockLookup loop
  Test-MockLookup malformed

  if (-not $Offline) {
    $run1 = ConvertFrom-LookupOutput (& $lookupScript -Inventory $inventory -OutDir (Join-Path $tmp 'osv') -BatchSize 2)
    Test-Statuses 'osv-lookup.ps1 (batches of 2)' 'ok' $run1
    Test-Ids $run1 'lodash' 'GHSA-35jh-r3h4-6jhm'
    Test-Ids $run1 'Newtonsoft.Json' 'GHSA-5crp-9r3c-p9vr'
    Test-Ids $run1 'security-scanner-test-no-such-package' '-'
    Test-Ids $run1 'actions/download-artifact' 'GHSA-cxww-7g56-2vh6'
    Test-Ids $run1 'pkg:npm/lodash@4.17.20' 'GHSA-35jh-r3h4-6jhm'
    Test-Ids $run1 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' 'GHSA-jfh8-c2jp-5v3q'

    # Packages with advisories have a details file with the full advisories; the others have none.
    $details = ($run1 | Where-Object { $_.Name -eq 'lodash' }).File
    $clean = ($run1 | Where-Object { $_.Name -eq '@types/node' }).File
    if ((Test-Path -LiteralPath $details) -and (Select-String -LiteralPath $details -Pattern '"affected"' -Quiet) -and $clean -eq '-') {
      Write-Pass 'osv-lookup.ps1: saves full details only for packages with advisories'
    } else { Write-Fail "osv-lookup.ps1: details file for lodash '$details', for @types/node '$clean'" }

    $env:OSV_API_URL = 'http://127.0.0.1:9'
    try {
      $run2 = ConvertFrom-LookupOutput (& $lookupScript -Inventory $inventory -OutDir (Join-Path $tmp 'osv-down') -WarningAction SilentlyContinue)
    } finally { Remove-Item Env:OSV_API_URL }
    Test-Statuses 'osv-lookup.ps1 with OSV unreachable' 'failed' $run2

    # The lookup wrote a compact summary with severity and fixed versions.
    $summaryFile = Join-Path $tmp 'osv/advisories.tsv'
    $log4shell = (Test-Path -LiteralPath $summaryFile) -and
      @(Get-Content -LiteralPath $summaryFile | Where-Object { $_ -like "*`tGHSA-jfh8-c2jp-5v3q`tCVE-2021-44228`tCritical`tghsa`t*" }).Count
    if ($log4shell -and (Test-Path -LiteralPath (Join-Path $tmp 'osv/lookup.tsv'))) { Write-Pass 'osv-lookup.ps1: writes lookup.tsv and advisories.tsv' }
    else { Write-Fail 'osv-lookup.ps1: advisories.tsv is missing Log4Shell as Critical' }

  }

  # --- osv-summary.ps1 ------------------------------------------------------------------------

  # Offline: the same fixtures and expected file as osv-summary.sh, so the two must agree exactly.
  Push-Location $fixtures
  try { $summary = @(& (Join-Path $skill 'scripts/osv-summary.ps1') -Lookup 'summary-lookup.tsv') }
  finally { Pop-Location }
  $expected = @(Get-Content -LiteralPath (Join-Path $fixtures 'summary-expected.tsv'))
  $diff = @()
  for ($i = 0; $i -lt [Math]::Max($summary.Count, $expected.Count); $i++) {
    if ($summary[$i] -cne $expected[$i]) { $diff += "  line $($i + 1): expected '$($expected[$i])'"; $diff += "  line $($i + 1): got      '$($summary[$i])'" }
  }
  if ($diff.Count) { $diff; Write-Fail 'osv-summary.ps1: output differs from expected (lines above)' }
  else { Write-Pass 'osv-summary.ps1: output matches expected' }
} finally {
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

''
if ($script:failures) { "$($script:failures) PowerShell test(s) failed."; exit 1 }
'All PowerShell tests passed.'
