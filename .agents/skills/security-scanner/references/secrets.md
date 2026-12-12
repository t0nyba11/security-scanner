# Secrets Review

Use this reference when looking for exposed credentials, keys, tokens, and connection strings in the working tree and in git history. Follow the Evidence Handling rules in `SKILL.md`: never repeat a secret value in output, reports, or comments.

Secret values must not enter the session at all, not only the report. Anything printed by a command or opened with a file-reading tool is in the agent's context before any redaction rule can apply. So in this review:

* Never open a matched file, or a file listed under Files to Check, with a plain file read, `cat`, `Get-Content`, `type`, or an editor tool.
* View credential-bearing lines only through the redaction filter below, which replaces values before they are printed.
* Never open private key, certificate, keystore, or Terraform state files, even through the filter. Their presence and git status are the evidence.

## Approach

1. Search the working tree with the patterns below. The commands print only `file:line`, so secret values are not echoed into the session.
2. Classify each match from its redacted context (see Redacted View): the file path, the key name, the pattern that matched, and whether the value is a placeholder. Do not open the file directly.
3. If git is installed and the target is a git repository, check history (see below). If not, record "git history not checked" under Coverage.
4. For each credible secret, decide whether it was exposed: committed, pushed to a remote, shipped in a build artifact or image, or printed in logs.

## Redacted View

Use this filter for every look at a matched line, a config file, or a file at an old commit. It prints key names and structure, and replaces values with `[REDACTED]`, or with `[PLACEHOLDER]` when the whole value is an environment-variable reference (`${VAR}`, `$VAR`, `%VAR%`), a template (`{{ ... }}`), an angle-bracket placeholder (`<your-key>`), `changeme`, or `xxxx`. It also redacts any run of 20 or more token characters, quoted strings on lines that are not assignments, XML element text (`<password>...</password>`), the word after `password` or `passwd` (`.netrc` style), credentials in URLs, and the indented lines of a YAML block value (`key: |` or `key: >`) under a key whose name suggests a secret.

The filter keeps track of YAML blocks across lines, so always run it over the whole file or whole piped text, even when you only need a few lines. `Show-Redacted` and `show_redacted` do this for you.

The filter is deliberately aggressive: long key names and some code may also show as `[REDACTED]`. Do not weaken it, and do not work around it to see a value. If the redacted view is not enough to classify a match, report it as a potential issue and ask the owner to confirm.

PowerShell (define once per session):

```powershell
function Format-Redacted([string]$Line) {
  $Line = $Line -replace '[A-Za-z0-9+/_-]{20,}', '[REDACTED]'
  $key = '^([ \t-]*(export[ \t]+)?["'']?[A-Za-z_][A-Za-z0-9_.-]*["'']?[ \t]*[:=][ \t]*)'
  $placeholder = '["'']?(\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|<[^>]*>|\{\{[^}]*\}\}|changeme|x{4,}|your[-_A-Za-z]*)["'']?[,;]?[ \t]*$'
  if ($Line -match ($key + $placeholder)) { return $Matches[1] + '[PLACEHOLDER]' }
  if ($Line -match $key) { return $Matches[1] + '[REDACTED]' }
  $Line -replace '>[^<]+</', '>[REDACTED]</' -replace '(password|passwd)[ \t]+[^ \t]+', '$1 [REDACTED]' `
    -replace '"[^"]*"', '"[REDACTED]"' -replace "'[^']*'", "'[REDACTED]'" -replace '://[^/@ \t]+@', '://[REDACTED]@'
}

# Whole file or piped text: also hides YAML block values under secret-like keys
function Format-RedactedText {
  begin {
    $block = -1
    $blockKey = '^[ \t-]*["'']?[A-Za-z0-9_.-]*(pass|pwd|secret|token|key|cred|auth|cert|private|conn|dsn|sig)[A-Za-z0-9_.-]*["'']?[ \t]*:[ \t]*[|>][-+0-9]*[ \t]*$'
  }
  process {
    $text = [string]$_
    $indent = $text.Length - $text.TrimStart(' ').Length
    if ($block -ge 0) {
      if ($text.Trim() -eq '') { return $text }
      if ($indent -gt $block) { return (' ' * $indent) + '[REDACTED]' }
      $block = -1
    }
    if ($text -match $blockKey) { $block = $indent }
    Format-Redacted $text
  }
}

# Two lines either side of a match
function Show-Redacted([string]$Path, [int]$Line, [int]$Context = 2) {
  $lines = @(Get-Content -LiteralPath $Path | Format-RedactedText)
  $from = [Math]::Max(1, $Line - $Context); $to = [Math]::Min($lines.Count, $Line + $Context)
  foreach ($n in $from..$to) { '{0}:{1}: {2}' -f $Path, $n, $lines[$n - 1] }
}

# Whole file: Get-Content -LiteralPath <file> | Format-RedactedText
```

Bash (define once per session):

```bash
REDACT_AWK=$(cat <<'EOF'
{
  match($0, /^ */); ind = RLENGTH
  if (inblock) {
    if ($0 ~ /^[ \t]*$/) { print; next }
    if (ind > hdr) { printf "%s[REDACTED]\n", substr($0, 1, ind); next }
    inblock = 0
  }
  if (tolower($0) ~ /^[ \t-]*["']?[a-z0-9_.-]*(pass|pwd|secret|token|key|cred|auth|cert|private|conn|dsn|sig)[a-z0-9_.-]*["']?[ \t]*:[ \t]*[|>][-+0-9]*[ \t]*$/) { inblock = 1; hdr = ind }
  print
}
EOF
)
REDACT_SED=$(cat <<'EOF'
s#[A-Za-z0-9+/_-]{20,}#[REDACTED]#g
t reset
:reset
s#^([[:blank:]-]*(export[[:blank:]]+)?["']?[A-Za-z_][A-Za-z0-9_.-]*["']?[[:blank:]]*[:=][[:blank:]]*)["']?(\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|<[^>]*>|\{\{[^}]*\}\}|changeme|xxxx+|your[-_A-Za-z]*)["']?[,;]?[[:blank:]]*$#\1[PLACEHOLDER]#
t
s#^([[:blank:]-]*(export[[:blank:]]+)?["']?[A-Za-z_][A-Za-z0-9_.-]*["']?[[:blank:]]*[:=][[:blank:]]*).*$#\1[REDACTED]#
t
s#>[^<]+</#>[REDACTED]</#g
s#(password|passwd)[[:blank:]]+[^[:blank:]]+#\1 [REDACTED]#g
s#"[^"]*"#"[REDACTED]"#g
s#'[^']*'#'[REDACTED]'#g
s#://[^/@[:blank:]]+@#://[REDACTED]@#g
EOF
)
redact() { awk "$REDACT_AWK" | sed -E "$REDACT_SED"; }

# Two lines either side of a match: show_redacted FILE LINE
show_redacted() {
  from=$(( $2 > 2 ? $2 - 2 : 1 ))
  redact < "$1" | sed -n "${from},$(( $2 + 2 ))p"
}

# Whole file: redact < FILE
```

The Bash filter is case-sensitive, so `CHANGEME` shows as `[REDACTED]`; treat that as a placeholder only if the key and file also suggest it. Its `.netrc` rule matches lowercase `password` and `passwd` only, which is how `.netrc` files are written.

### Check the Filter

After defining the filter, run it once on these fake lines. No output line may contain `Hunter2pw`. If one does, the filter is broken in this shell: stop, do not view credential-bearing files, and record the secrets review as not completed in Coverage.

```
password: Hunter2pw
key=Hunter2pw;other=abcdefghijklmnopqrstuvwxyz
<password>Hunter2pw</password>
machine example.com login bob password Hunter2pw
db_password: |
  Hunter2pw
```

PowerShell: `$t = @(<the lines above, quoted>); $t | Format-RedactedText`. Bash: `printf '%s\n' <the lines above, quoted> | redact`.

## Search Commands

The patterns are portable: they work with both PowerShell `Select-String` (.NET regex) and `grep -E`. They avoid `\d`, `\b`, `\s`, POSIX classes, and lookarounds. Patterns marked *case-insensitive* need `-i` in grep, and no `-CaseSensitive` in PowerShell.

PowerShell (prints `file:line` only):

```powershell
$skip = '[\\/](\.git|node_modules|bin|obj|dist|build|out|target|vendor|\.venv|venv|__pycache__)[\\/]'
$binary = '.png','.jpg','.jpeg','.gif','.ico','.pdf','.zip','.gz','.dll','.exe','.so','.dylib','.jar','.class','.woff','.woff2','.ttf'
Get-ChildItem -Path . -Recurse -File -Force |
  Where-Object { $_.FullName -notmatch $skip -and $_.Extension -notin $binary } |
  Select-String -CaseSensitive -Pattern 'PATTERN' |
  ForEach-Object { '{0}:{1}' -f $_.Path, $_.LineNumber }
```

Bash (prints `file:line` only):

```bash
grep -rnIE --exclude-dir={.git,node_modules,bin,obj,dist,build,out,target,vendor,.venv,venv,__pycache__} \
  -e 'PATTERN' . | cut -d: -f1,2
```

## Patterns

Each pattern is on its own line so it can be copied as is.

* **Private key.** Also look for `.pem`, `.key`, `.pfx`, `.p12`, and `id_rsa` files.
  `-----BEGIN ([A-Z]+ )?PRIVATE KEY-----`
* **AWS access key ID.** Look for a matching secret access key nearby.
  `(AKIA|ASIA)[A-Z0-9]{16}`
* **GitHub token**
  `(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}`
* **Slack token**
  `xox[abprs]-[A-Za-z0-9-]{10,}`
* **Google API key**
  `AIza[0-9A-Za-z_-]{35}`
* **Stripe live key**
  `(sk|rk)_live_[0-9A-Za-z]{20,}`
* **Azure Storage account key.** Usually part of a connection string.
  `AccountKey=[A-Za-z0-9+/=]{40,}`
* **Shared access signature.** Check the `se=` expiry.
  `[?&]sig=[A-Za-z0-9%+/=]{20,}`
* **JWT.** Often a test token. Check the expiry and audience.
  `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`
* **Credentials in a URL.** Database, broker, and git remote URLs.
  `[a-zA-Z][a-zA-Z0-9+.-]*://[^/ :@]+:[^/ :@]+@`
* **Password in a connection string.** *Case-insensitive.*
  `(password|pwd)=[^;"<>{}$]{4,}`
* **Secret assigned in code or config.** *Case-insensitive.* Matches double-quoted values only; read single-quoted and unquoted values in config files directly.
  `(password|passwd|secret|api_?key|access_?token|auth_?token|client_?secret)[A-Za-z0-9_]*"?[ \t]*[:=][ \t]*"[^"${}<>]{8,}"`
* **Package registry credentials.** In `.npmrc`, `.yarnrc.yml`, and `NuGet.config`.
  `_authToken=|_auth=|ClearTextPassword`

## Files to Check

Check these files even if no pattern matched, because secrets in them are often unquoted or in formats the patterns miss. View them only through the redaction filter (whole file), which shows which keys hold literal values and which read from the environment:

* `.env`, `.env.*`, `*.env`
* `appsettings*.json`, `web.config`, `app.config`, `*.config`, `launchSettings.json`
* `application*.properties`, `application*.yml`, `settings.py`, `config/*.yml`
* `*.tfvars`
* `docker-compose*.yml`, Kubernetes `Secret` manifests (base64 is encoding, not encryption), Helm `values*.yaml`
* `.npmrc`, `.yarnrc.yml`, `NuGet.config`, `pip.conf`, `.pypirc`, `settings.xml` (Maven)
* `.netrc`, `_netrc`, `.git-credentials`
* CI files: `.github/workflows/*.yml`, `.gitlab-ci.yml`, `Jenkinsfile`

Do not open these at all; record only that they exist and whether git tracks them (`git ls-files -- <path>`):

* `terraform.tfstate`, `*.tfstate.backup` (state files contain resource secrets in plaintext, so a tracked state file is a finding by itself)
* `.pem`, `.key`, `.pfx`, `.p12`, `.jks`, `.keystore`, and `id_rsa*` files

Check `.gitignore` to confirm that local secret files are excluded. A secret file that is ignored and not tracked is not a repository finding.

## Classifying a Match

Report as a confirmed secret only when the redacted context shows it is real:

* **Likely real:** a key format with a live prefix (the pattern that matched tells you this), a literal value (`[REDACTED]`, not `[PLACEHOLDER]`) in deployed configuration or a production-named file or key, or a file that is not test-only.
* **Not a finding:** placeholders (`changeme`, `<your-key>`, `xxxx`, `${VAR}`, `%VAR%`), values read from environment variables or a secret store, documented example keys (for example AWS's `AKIAIOSFODNN7EXAMPLE`), and fixtures that are clearly fake and are not shipped.
* **Potential issue:** cannot tell whether the value is live. Say so and ask the owner to confirm.

Do not try to use a credential to test whether it is valid, and do not decode tokens (JWT, base64 Kubernetes secrets) to inspect them. For a shared access signature, the expiry can be read on its own without the signature:

```powershell
Select-String -LiteralPath <file> -Pattern '[?&]se=[0-9TZ:%-]+' -AllMatches | ForEach-Object { $_.Matches.Value }
```

```bash
grep -oE '[?&]se=[0-9TZ:%-]+' <file>
```

## Git History

Use these only when `git` is installed. They list commits and file names, not secret values.

Commits that added or removed a matching string:

```
git log --all --oneline -G "PATTERN"
```

Sensitive files ever committed, including ones since deleted:

```
git log --all --oneline --name-status -- "*.pem" "*.key" "*.pfx" "*.p12" "*id_rsa*" ".env" "*.env" "*.tfvars" "*.tfstate"
```

Whether a commit has been pushed (it appears on a remote branch):

```
git branch -r --contains <commit>
```

Inspect a flagged commit with `git show <commit> --stat` first. Do not run `git show <commit>` or `git log -p` unfiltered: they print the secret. To see the relevant file at that commit, pipe it through the redaction filter:

```powershell
git show "<commit>:<path>" | Format-RedactedText
```

```bash
git show "<commit>:<path>" | redact
```

## Remediation

* A secret that was committed and pushed, shipped, or logged is exposed: recommend rotating or revoking it first. Removing it from the code does not undo the exposure.
* Recommend moving the value to environment variables or the platform's secret store, and loading it at runtime.
* Recommend rewriting git history only when the repository is public or widely shared, and only after rotation. Rewriting history alone does not make a secret safe.
* Recommend adding the file to `.gitignore` when a local secret file is at risk of being committed.
