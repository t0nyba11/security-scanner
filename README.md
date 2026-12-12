# security-scanner

An agent skill for evidence-based security reviews of source code, dependencies, secrets, containers, and infrastructure-as-code (IaC) in a git repository and its history. It produces findings developers can act on, each with a severity, a confidence rating, affected files, evidence, a risk explanation, and suggested remediation.

The skill is a set of instructions for an AI coding agent, plus two small scripts for vulnerability lookups. It ships no scanners. The agent reads the repository directly, and it checks for known vulnerabilities by querying public CVE databases (OSV.dev, GitHub Advisory Database, NVD, CISA KEV, FIRST EPSS) with the HTTP client built into the OS. It builds a full dependency inventory first, then checks it against a local cache of vulnerability data in the user's profile, so it queries online only for what the cache does not already hold or holds out of date.

## What it does

- **Source review:** authentication and authorization gaps, injection, path traversal, SSRF, XSS, unsafe deserialization, token handling, sensitive data exposure, and insecure configuration. Includes lists of untrusted inputs and dangerous operations to search for in C#/.NET, JavaScript/TypeScript, Python, Java, Go, and PHP.
- **Secrets review:** credentials, keys, tokens, and connection strings in the working tree and in git history, with guidance on telling real secrets from placeholders and when rotation is needed. Values are viewed only through a redaction filter, so they never enter the agent's context.
- **Dependency and supply-chain review:** vulnerable direct and transitive packages for .NET, Java, JavaScript/TypeScript, Python, Go, PHP, Ruby, Rust, Docker images, GitHub Actions, and SBOMs (CycloneDX and SPDX), plus lockfile drift, unpinned versions, and unsafe package sources.
- **Container and IaC review:** Dockerfiles, base images, Kubernetes, Terraform, ARM/Bicep, CloudFormation, and Helm.
- **CI/CD pipeline review:** GitHub Actions, GitLab CI, Jenkins, and build scripts: untrusted code running with secrets, script injection, unpinned actions, over-broad tokens, and secrets in logs.
- **Commit range review:** new or worsened risk introduced between two commits or branches (for example, a branch against `main`), kept separate from pre-existing issues. Dependencies are compared between the two commits, so only added or upgraded packages are looked up, and newly added packages are checked for install scripts, typosquatting, and dependency confusion. Uses local git only.

Scanner-style matches are treated as leads, not findings. A finding is reported as confirmed only when it is tied to repository-specific evidence: a reachable source-to-sink path, a resolved dependency version inside an affected range, or a directly exposed configuration. Uncertain items are reported as potential issues, and areas the review did not cover are listed explicitly.

## Repository layout

```
.agents/skills/security-scanner/
├── SKILL.md                    # Main instructions: workflow, evidence standard, severity, report format
├── agents/openai.yaml          # Display name and invocation policy for agents that read this file
├── scripts/                    # OSV lookups through the local cache (PowerShell and Bash, OS tools only)
│   ├── osv-cache.ps1
│   └── osv-cache.sh
└── references/                 # Loaded only when the review scope needs them
    ├── source-review.md        # Application code: sources and sinks to search for, per language
    ├── secrets.md              # Secret patterns, files to inspect, git history checks
    ├── dependencies.md         # Dependency inventory per ecosystem
    ├── cve-databases.md        # Public CVE database lookups: local cache, endpoints, commands, applicability checks
    ├── containers-iac.md       # Containers, Kubernetes, and IaC
    ├── ci-cd.md                # GitHub Actions, GitLab CI, Jenkins, and build scripts
    └── mappings.md             # CWE, OWASP Top 10:2025, and NIST SP 800-53 Rev. 5 mappings
tests/                          # Tests for the scripts, redaction filter, and search patterns (not installed)
.github/workflows/test.yml      # Runs the tests on Ubuntu and Windows
```

## Installation

### With `npx skills` (recommended)

The [`skills` CLI](https://github.com/vercel-labs/skills) installs skills straight from this repository. It finds the skill under `.agents/skills/security-scanner/` automatically.

It needs Node.js 22.20 or later, but only to install. The skill itself still uses only tools that ship with the OS.

Quickest way: run this and answer the prompts, which ask which agents (harnesses) to install for and where to install:

```
npx skills add t0nyba11/security-scanner
```

Or skip the agent prompt by naming the agent. This installs into the current project for Claude Code:

```
npx skills add t0nyba11/security-scanner --skill security-scanner -a claude-code
```

Common variations:

| Goal | Command |
| --- | --- |
| Install for your user account (all projects) | `npx skills add t0nyba11/security-scanner --skill security-scanner -a claude-code -g` |
| Install for Codex | `npx skills add t0nyba11/security-scanner --skill security-scanner -a codex` |
| Install for more than one agent | `npx skills add t0nyba11/security-scanner --skill security-scanner -a claude-code -a codex` |
| Skip the prompts | Add `-y` |
| Copy the files instead of symlinking them | Add `--copy` |
| Pin a tag or commit | `npx skills add t0nyba11/security-scanner@<tag-or-commit> --skill security-scanner -a claude-code` |
| See what the repository contains without installing | `npx skills add t0nyba11/security-scanner --list` |

Where it installs:

| Agent | Project install | Global install (`-g`) |
| --- | --- | --- |
| Claude Code | `.claude/skills/security-scanner/` | `~/.claude/skills/security-scanner/` |
| Codex | `.agents/skills/security-scanner/` | `~/.agents/skills/security-scanner/` |

Manage the installed skill:

```
npx skills list                       # list skills installed in this project (add -g for global)
npx skills check                      # check for updates without changing anything
npx skills update security-scanner    # update to the latest version (add -g for global)
npx skills remove security-scanner    # uninstall (add -g for global)
```

Project installs are recorded in `skills-lock.json`. Commit that file so teammates can restore the same version with `npx skills install`.

Notes:

- If this repository is private, the CLI uses your existing git credentials (Git credential helper, GitHub CLI, or SSH keys). No extra flags are needed.
- For public GitHub sources, `add` and `update` run a skills.sh security audit and send telemetry. Set `DO_NOT_TRACK=1` to turn both off.

### Manually

Copy (or symlink) the `.agents/skills/security-scanner` folder to where your agent loads skills:

| Agent | Project-level location | User-level location |
| --- | --- | --- |
| Claude Code | `<project>/.claude/skills/security-scanner/` | `~/.claude/skills/security-scanner/` |
| Codex and other agents that read `.agents/skills/` | `<project>/.agents/skills/security-scanner/` | `~/.agents/skills/security-scanner/` |

## Usage

The skill never runs on its own. `SKILL.md` sets `disable-model-invocation: true` and `agents/openai.yaml` sets `allow_implicit_invocation: false`, so you have to invoke it explicitly.

In Claude Code, type the skill name as a slash command, followed by what you want reviewed:

```
/security-scanner review the dependencies in this repo
/security-scanner review the changes on this branch against main
/security-scanner check src/api for injection and authorization issues
/security-scanner review the Dockerfile and Kubernetes manifests
/security-scanner full review and write a Markdown report
```

Narrow the scope when you can. The agent loads only the reference files the scope needs, and a focused review gives more thorough coverage than a full one.

## Requirements

The skill uses only tools that ship with the operating system, and it never installs anything. The only files it writes outside the scratch directory are its vulnerability data cache, at `$env:LOCALAPPDATA\security-scanner\cve-cache` on Windows and `~/.cache/security-scanner/cve-cache` on Linux. Delete that folder at any time to clear the cache.

Supported platforms are Windows and Linux. macOS is not supported.

- **Required:** tools that ship with the OS:
  - Windows: PowerShell (`Get-ChildItem`, `Select-String`, `Invoke-RestMethod`). The lookup script runs with `-ExecutionPolicy Bypass`; if Group Policy blocks scripts, the agent makes the API calls directly instead.
  - Linux: `bash`, `curl`, `grep`, `sed`, `awk`, `cut`, `paste`, `stat`, and `date` (GNU versions).
  - Outbound HTTPS access to the public vulnerability databases. No API keys are needed.
- **Optional:** used only when already installed. Each has a fallback, and the report's Coverage section lists anything the fallback could not check.
  - `git`, for commit range reviews and for checking git history for secrets. Without it, neither is done.
  - The project's package manager (`dotnet`, `npm`, `pnpm`, `yarn`, `mvn`, `gradle`, `pip`, `poetry`, `uv`, `go`, `composer`, `bundle`, `cargo`), to resolve exact dependency versions. Without one, the agent reads lockfiles directly. Built-in audits (`npm audit`, `yarn npm audit`, `pnpm audit`, `composer audit`, `dotnet list package --vulnerable`) are used as an optional cross-check.
  - `docker`, to read installed OS packages from a local container image. Files are copied out with `docker create` and `docker cp`; the image is never run. Without Docker, only the `FROM` tag and digest are checked.
  - A `GITHUB_TOKEN` environment variable, for a higher GitHub Advisory API rate limit.

All search patterns in the skill are written to work with both PowerShell `Select-String` and `grep -E`.

## Data sent to public databases

Only package coordinates (ecosystem, name, version) and advisory IDs are sent. Source code, file paths, and other repository content are never sent. Every package name is looked up, including private packages (packages not published on a public registry). Private package names are also checked against the public registry for dependency confusion: whether the name is unclaimed or owned by someone else. The optional built-in audits (`npm audit`, `yarn npm audit`, `pnpm audit`, and `composer audit`) also send the project's full package list. They run against the configured registry first, and fall back to the public registry when a private registry cannot answer audit requests. If outbound network calls are not allowed, the online lookups are skipped and only the local cache is used. Packages missing from the cache are listed as not checked, and the report records the gap.

The cache holds package coordinates and the public advisory data returned for them, as the raw responses from each database in a fixed folder layout (see `references/cve-databases.md`). It is never stored in, or read from, the repository being scanned.

## Sensitive data in reports

Reports never reproduce secret values. A secret is shown only by its type and a short prefix (for example `AKIA****`), with the file and line. Personal data found in code, fixtures, logs, or data files is described by field type, never copied. Code quoted as evidence has embedded secrets or personal data replaced with `<REDACTED>`.

## Output

Reports follow this order:

1. Executive summary
2. Confirmed findings, highest severity first
3. Dependency upgrades: one table row per package upgrade, listing the advisories it fixes
4. Potential issues needing confirmation
5. Coverage: what was reviewed, which lookups and searches ran, and what was not reviewed
6. Recommended next steps

Each finding includes a title, severity (Critical, High, Medium, Low, Info), confidence (High, Medium, Low), CWE / OWASP / NIST category, affected files and lines, evidence, a potential exploit scenario, suggested remediation, and how to validate the fix. See `SKILL.md` for the full format.

Dependency advisories get a full finding only when they are confirmed to apply (shipped and reachable). The rest appear in the upgrades table, grouped by the upgrade that fixes them, with the reason each is not confirmed (for example, dev-only or feature not used).

Findings are mapped to CWE, OWASP Top 10:2025, and NIST SP 800-53 Rev. 5, using the table in `references/mappings.md`.

Reports are written in Markdown, or HTML on request, to a path you name or to the agent's scratch directory. They are not written into the scanned repository unless you ask.

## Testing

`tests/` checks the cache scripts against OSV.dev, the redaction filters against fake secrets, and that every search pattern compiles in `grep -E` and .NET regex and matches a sample. GitHub Actions runs it on every push and pull request, and weekly, on Ubuntu and Windows (Git Bash, PowerShell 5.1, and PowerShell 7). To run it locally:

```
bash tests/run-tests.sh
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run-tests.ps1
```

## Limitations

- Known-vulnerability checks need a known resolved version. Vendored code and binaries are not checked. Private packages are checked, but public databases rarely have advisories for them.
- OS packages in RHEL-based images (UBI, Rocky, Alma) are not checked unless you approve running `rpm -qa` inside the image.
- There is no static analysis tool. Code review relies on pattern searches and manual tracing, so it can miss issues that a dedicated SAST tool would find, and the agent assesses whether a vulnerable function is actually used by searching the code, not by full reachability analysis.
- Unauthenticated rate limits apply (for example, NVD allows about 5 requests per 30 seconds). Large dependency trees take longer on the first run; later runs reuse the local cache.
- Advisory data changes over time. Cached package results are refreshed after a day, and the report states how old the cached data from each source was.
- The review is AI-assisted and is not a substitute for a professional security assessment or penetration test.
