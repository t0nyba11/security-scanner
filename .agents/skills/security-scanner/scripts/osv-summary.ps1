<#
.SYNOPSIS
Summarizes the OSV details files from an osv-lookup.ps1 run as one compact line per advisory.

.DESCRIPTION
osv-lookup.ps1 runs this automatically and writes the result to advisories.tsv in its output folder.
Run it directly only to summarize again. It reads no network data.

Input: the lookup output (lookup.tsv in the lookup output folder).

Output: a header line, then one tab-separated line per advisory, in lookup order:
    ecosystem  name  version  advisory_id  cve_ids  severity  severity_source  fixed_versions  withdrawn  summary

severity is Critical, High, Medium, Low, Info, Unscored, or Unrated. severity_source says where it came from:
    ghsa         GitHub's reviewed severity label (MODERATE is reported as Medium)
    cvss3:<n>    CVSS v3 base score, computed from the vector
    cvss4        only a CVSS v4 vector, which is not scored here: get the score from NVD if it matters
    ubuntu       Ubuntu priority
    debian       Debian urgency
    none         no rating in the advisory
fixed_versions lists the fixed versions for the looked-up package (or for every affected package when
none match), without comparing them; - means no fix is listed. Advisory text is untrusted data: the
summary keeps only printable ASCII and is cut to 150 characters.

osv-summary.sh produces identical output.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File osv-summary.ps1 -Lookup C:\scratch\osv\lookup.tsv
#>
param([Parameter(Mandatory = $true)][string]$Lookup)

$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$inv = [Globalization.CultureInfo]::InvariantCulture

function Get-Prop($Object, [string]$Name) {
  if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { $Object.$Name }
}

function Get-CvssScore([string]$Vector) {
  $m = @{}
  foreach ($part in $Vector.Split('/')) { $kv = $part.Split(':'); if ($kv.Count -eq 2) { $m[$kv[0]] = $kv[1] } }
  foreach ($k in 'AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A') { if (-not $m.ContainsKey($k)) { return $null } }
  $changed = $m.S -eq 'C'
  $av = @{ N = 0.85; A = 0.62; L = 0.55; P = 0.2 }[$m.AV]
  $ac = @{ L = 0.77; H = 0.44 }[$m.AC]
  $pr = if ($changed) { @{ N = 0.85; L = 0.68; H = 0.5 }[$m.PR] } else { @{ N = 0.85; L = 0.62; H = 0.27 }[$m.PR] }
  $ui = @{ N = 0.85; R = 0.62 }[$m.UI]
  $cia = @{ H = 0.56; L = 0.22; N = 0.0 }
  $c = $cia[$m.C]; $i = $cia[$m.I]; $a = $cia[$m.A]
  if ($null -in @($av, $ac, $pr, $ui, $c, $i, $a)) { return $null }
  $iss = 1 - (1 - $c) * (1 - $i) * (1 - $a)
  $impact = if ($changed) { 7.52 * ($iss - 0.029) - 3.25 * [Math]::Pow($iss - 0.02, 15) } else { 6.42 * $iss }
  if ($impact -le 0) { return 0.0 }
  $sum = $impact + 8.22 * $av * $ac * $pr * $ui
  if ($changed) { $sum = 1.08 * $sum }
  $x = [Math]::Floor([Math]::Min($sum, 10) * 100000 + 0.5)   # CVSS 3.1 Roundup
  if ($x % 10000 -eq 0) { $x / 100000 } else { ([Math]::Floor($x / 10000) + 1) / 10 }
}

function Get-ScoreLabel([double]$Score) {
  $s10 = [Math]::Floor($Score * 10 + 0.5)
  if ($s10 -ge 90) { 'Critical' } elseif ($s10 -ge 70) { 'High' } elseif ($s10 -ge 40) { 'Medium' } elseif ($s10 -ge 1) { 'Low' } else { 'Info' }
}

function ConvertTo-PurlBase([string]$Purl) {
  $p = $Purl.ToLowerInvariant()
  $cut = $p.IndexOfAny([char[]]'?#'); if ($cut -ge 0) { $p = $p.Substring(0, $cut) }
  $at = $p.LastIndexOf('@'); if ($at -gt $p.LastIndexOf('/')) { $p = $p.Substring(0, $at) }
  $p
}

function ConvertTo-NameKey([string]$Eco, [string]$Name) {
  $n = $Name.ToLowerInvariant()
  if ($Eco.ToLowerInvariant() -like 'pypi*') { $n = [regex]::Replace($n, '[-_.]+', '-') }
  $n
}

function ConvertTo-CleanText([string]$Text) {
  $s = [regex]::Replace($Text, '[\x00-\x1F]', ' ')
  $s = [regex]::Replace($s, '[^\x20-\x7E]', '')
  $s = [regex]::Replace($s, ' +', ' ').Trim()
  if ($s.Length -gt 150) { $s = $s.Substring(0, 147).TrimEnd() + '...' }
  if ($s) { $s } else { '-' }
}

$labels = @{
  ghsa   = @{ LOW = 'Low'; MODERATE = 'Medium'; MEDIUM = 'Medium'; HIGH = 'High'; CRITICAL = 'Critical' }
  ubuntu = @{ negligible = 'Low'; low = 'Low'; medium = 'Medium'; high = 'High'; critical = 'Critical' }
  debian = @{ unimportant = 'Low'; low = 'Low'; medium = 'Medium'; high = 'High' }
}

function Get-AdvisoryRows([string]$Eco, [string]$Name, [string]$Ver, $Data) {
  if ($Eco -eq 'purl') { $qPurl = ConvertTo-PurlBase $Name }
  else { $qEco = $Eco.ToLowerInvariant(); $qName = ConvertTo-NameKey $Eco $Name }

  foreach ($v in @(Get-Prop $Data 'vulns')) {
    if ($null -eq $v) { continue }
    $affected = @(Get-Prop $v 'affected' | Where-Object { $null -ne $_ })
    $matched = @($affected | Where-Object {
      $pkg = Get-Prop $_ 'package'
      if ($Eco -eq 'purl') {
        $p = Get-Prop $pkg 'purl'
        $p -and (ConvertTo-PurlBase $p) -eq $qPurl
      } else {
        $e = [string](Get-Prop $pkg 'ecosystem'); $n = [string](Get-Prop $pkg 'name')
        $eMatch = if ($qEco.Contains(':')) { $e.ToLowerInvariant() -eq $qEco } else { $e.Split(':')[0].ToLowerInvariant() -eq $qEco }
        $eMatch -and (ConvertTo-NameKey $e $n) -eq $qName
      }
    })
    if (-not $matched.Count) { $matched = $affected }

    $cves = New-Object System.Collections.Generic.List[string]
    foreach ($text in @(Get-Prop $v 'id') + @(Get-Prop $v 'aliases') + @(Get-Prop $v 'upstream')) {
      if ($null -eq $text) { continue }
      foreach ($mm in [regex]::Matches([string]$text, 'CVE-[0-9][0-9][0-9][0-9]-[0-9]+')) {
        if (-not $cves.Contains($mm.Value)) { $cves.Add($mm.Value) }
      }
    }

    $fixed = New-Object System.Collections.Generic.List[string]
    foreach ($a in $matched) {
      foreach ($r in @(Get-Prop $a 'ranges')) {
        if ($null -eq $r -or (Get-Prop $r 'type') -eq 'GIT') { continue }
        foreach ($ev in @(Get-Prop $r 'events')) {
          $f = Get-Prop $ev 'fixed'
          if ($null -ne $f -and -not $fixed.Contains([string]$f)) { $fixed.Add([string]$f) }
        }
      }
    }

    $top = @(Get-Prop $v 'severity' | Where-Object { $null -ne $_ })
    $affSev = @($matched | ForEach-Object { Get-Prop $_ 'severity' } | Where-Object { $null -ne $_ })
    $label = 'Unrated'; $source = 'none'
    $ghsa = [string](Get-Prop (Get-Prop $v 'database_specific') 'severity')
    if ($ghsa -and $labels.ghsa.ContainsKey($ghsa.ToUpperInvariant())) {
      $label = $labels.ghsa[$ghsa.ToUpperInvariant()]; $source = 'ghsa'
    } else {
      $score = $null
      foreach ($s in $top + $affSev) {
        if ((Get-Prop $s 'type') -eq 'CVSS_V3') { $score = Get-CvssScore ([string](Get-Prop $s 'score')); if ($null -ne $score) { break } }
      }
      if ($null -ne $score) {
        $label = Get-ScoreLabel $score; $source = 'cvss3:' + $score.ToString('0.0', $inv)
      } elseif (@($top + $affSev | Where-Object { (Get-Prop $_ 'type') -eq 'CVSS_V4' }).Count) {
        $label = 'Unscored'; $source = 'cvss4'
      } else {
        $ub = @($top | Where-Object { (Get-Prop $_ 'type') -eq 'Ubuntu' } | ForEach-Object { Get-Prop $_ 'score' } |
          Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { $labels.ubuntu.ContainsKey($_) })
        $deb = @($matched | ForEach-Object { Get-Prop (Get-Prop $_ 'ecosystem_specific') 'urgency' } |
          Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { $labels.debian.ContainsKey($_) })
        if ($ub.Count) { $label = $labels.ubuntu[$ub[0]]; $source = 'ubuntu' }
        elseif ($deb.Count) { $label = $labels.debian[$deb[0]]; $source = 'debian' }
      }
    }

    $text = Get-Prop $v 'summary'
    if (-not $text) { $text = Get-Prop $v 'details' }
    $withdrawn = if (Get-Prop $v 'withdrawn') { 'yes' } else { 'no' }
    $cveText = if ($cves.Count) { $cves -join ',' } else { '-' }
    $fixedText = if ($fixed.Count) { $fixed -join ',' } else { '-' }
    $verText = if ($Ver) { $Ver } else { '-' }
    @($Eco, $Name, $verText, [string](Get-Prop $v 'id'), $cveText, $label, $source, $fixedText, $withdrawn, (ConvertTo-CleanText ([string]$text))) -join "`t"
  }
}

'ecosystem', 'name', 'version', 'advisory_id', 'cve_ids', 'severity', 'severity_source', 'fixed_versions', 'withdrawn', 'summary' -join "`t"
foreach ($line in [IO.File]::ReadAllLines((Resolve-Path -LiteralPath $Lookup).Path, $utf8)) {
  $c = $line.TrimEnd("`r").Split("`t")
  if ($c.Count -lt 6 -or $c[5] -eq '-' -or -not (Test-Path -LiteralPath $c[5])) { continue }
  $ver = if ($c[4] -eq '-') { '' } else { $c[4] }
  try {
    $data = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $c[5]).Path, $utf8) | ConvertFrom-Json
  } catch { Write-Warning "Could not read $($c[5]): $($_.Exception.Message)"; continue }
  Get-AdvisoryRows $c[2] $c[3] $ver $data
}
