# Secrets Review

Use this reference when looking for exposed credentials, keys, tokens, and connection strings in the working tree and in git history. Follow the Evidence Handling rules in `SKILL.md`: never repeat a secret value in output, reports, or comments.

## Approach

1. Search the working tree with the patterns below. The commands print only `file:line`, so secret values are not echoed into the session.
2. Open each match and read the surrounding lines to classify it. Do not repeat the value.
3. If git is installed and the target is a git repository, check history (see below). If not, record "git history not checked" under Coverage.
4. For each credible secret, decide whether it was exposed: committed, pushed to a remote, shipped in a build artifact or image, or printed in logs.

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

## Files to Inspect Directly

Read these files even if no pattern matched, because secrets in them are often unquoted or in formats the patterns miss:

* `.env`, `.env.*`, `*.env`
* `appsettings*.json`, `web.config`, `app.config`, `*.config`, `launchSettings.json`
* `application*.properties`, `application*.yml`, `settings.py`, `config/*.yml`
* `*.tfvars`, `terraform.tfstate`, `*.tfstate.backup` (state files contain resource secrets in plaintext)
* `docker-compose*.yml`, Kubernetes `Secret` manifests (base64 is encoding, not encryption), Helm `values*.yaml`
* `.npmrc`, `.yarnrc.yml`, `NuGet.config`, `pip.conf`, `.pypirc`, `settings.xml` (Maven)
* CI files: `.github/workflows/*.yml`, `.gitlab-ci.yml`, `Jenkinsfile`
* Check `.gitignore` to confirm that local secret files are excluded. A secret file that is ignored and not tracked is not a repository finding.

## Classifying a Match

Report as a confirmed secret only when the surrounding context shows it is real:

* **Likely real:** production-looking hostnames, a key format with a live prefix, used by deployed configuration, or a file that is not test-only.
* **Not a finding:** placeholders (`changeme`, `<your-key>`, `xxxx`, `${VAR}`, `%VAR%`), values read from environment variables or a secret store, documented example keys (for example AWS's `AKIAIOSFODNN7EXAMPLE`), and fixtures that are clearly fake and are not shipped.
* **Potential issue:** cannot tell whether the value is live. Say so and ask the owner to confirm.

Do not try to use a credential to test whether it is valid.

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

Inspect a flagged commit with `git show <commit> --stat` first, then open only the relevant file at that commit.

## Remediation

* A secret that was committed and pushed, shipped, or logged is exposed: recommend rotating or revoking it first. Removing it from the code does not undo the exposure.
* Recommend moving the value to environment variables or the platform's secret store, and loading it at runtime.
* Recommend rewriting git history only when the repository is public or widely shared, and only after rotation. Rewriting history alone does not make a secret safe.
* Recommend adding the file to `.gitignore` when a local secret file is at risk of being committed.
