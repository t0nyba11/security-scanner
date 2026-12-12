# security-scanner

An agent skill for evidence-based security reviews of source code, dependencies, secrets, containers, and infrastructure-as-code (IaC) in a git repository and its history. It produces findings developers can act on, each with a severity, a confidence rating, affected files, evidence, a risk explanation, and suggested remediation.

The skill is a set of instructions for an AI coding agent, plus small scripts for vulnerability lookups. It ships no scanners. The agent reads the repository directly, builds a full dependency inventory, and by default checks confirmed public packages in public CVE databases (OSV.dev, GitHub Advisory Database, NVD, CISA KEV, FIRST EPSS) with the HTTP client built into the OS. Online reviews fetch fresh advisory data.

## What it does

- **Source review:** authentication and authorization gaps, injection, path traversal, SSRF, XSS, unsafe deserialization, token handling, sensitive data exposure, and insecure configuration. Includes lists of untrusted inputs and dangerous operations to search for in C#/.NET, JavaScript/TypeScript, Python, Java, Go, and PHP.
- **Secrets review:** credentials, keys, tokens, and connection strings in the working tree and in git history, with guidance on telling real secrets from placeholders and when rotation is needed. All repository searches return locations only. Source context is viewed through a redaction filter, which keeps secret values out of the agent's context.
- **Dependency and supply-chain review:** vulnerable direct and transitive packages for .NET, Java, JavaScript/TypeScript, Python, Go, PHP, Ruby, Rust, Docker images, GitHub Actions, and SBOMs (CycloneDX and SPDX), plus lockfile drift, unpinned versions, and unsafe package sources.
- **Container and IaC review:** Dockerfiles, base images, Kubernetes, Helm, Terraform, ARM/Bicep, and CloudFormation: running as root, privileged workloads, resources open to the internet, wildcard permissions, disabled encryption or TLS, and unpinned images.
- **CI/CD pipeline review:** GitHub Actions, GitLab CI, Jenkins, and build scripts: untrusted code running with secrets, script injection, unpinned actions, over-broad tokens, and secrets in logs.
- **Commit range review:** new or worsened risk introduced between two commits or branches (for example, a branch against `main`), kept separate from pre-existing issues. Dependencies are compared between the two commits, so only added or upgraded packages are looked up, and newly added packages are checked for install scripts, typosquatting, and dependency confusion. Uses local git only.

Scanner-style matches are treated as leads, not findings. A finding is reported as confirmed only when it is tied to repository-specific evidence: a reachable source-to-sink path, a resolved dependency version inside an affected range, or a directly exposed configuration. Uncertain items are reported as potential issues, and areas the review did not cover are listed explicitly.

## Repository layout

```
.agents/skills/security-scanner/
├── SKILL.md                    # Main instructions: workflow, evidence standard, severity, report format
├── agents/openai.yaml          # Display name and invocation policy for agents that read this file
├── scripts/                    # OSV lookups (PowerShell and Bash, OS tools only)
│   ├── osv-lookup.ps1          # Batch lookup; saves full advisories and a compact summary
│   ├── osv-lookup.sh
│   ├── osv-response.awk        # Parse OSV batch and detail pages for Bash
│   ├── osv-summary.ps1         # One line per advisory: CVEs, severity, fixed versions
│   └── osv-summary.sh
└── references/                 # Loaded only when the review scope needs them
    ├── source-review.md        # Application code: sources and sinks to search for, per language
    ├── secrets.md              # Secret patterns, files to inspect, git history checks
    ├── dependencies.md         # Dependency inventory per ecosystem, SBOMs, commit comparisons
    ├── cve-databases.md        # CVE database lookups, rate limits, and applicability checks
    ├── containers-iac.md       # Dockerfiles, Kubernetes, Helm, Terraform, ARM/Bicep, CloudFormation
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

Supported platforms are Windows and Linux. macOS is not supported. The skill uses only tools that ship with the OS and never installs anything. Working files, including lookup results, go in the agent's scratch directory and are not kept between reviews.

- **Required:**
  - Windows: PowerShell 5.1 or 7. The lookup script runs with `-ExecutionPolicy Bypass`; if Group Policy blocks scripts, the agent makes the API calls directly instead.
  - Linux: `bash`, `curl`, and the GNU versions of `grep`, `sed`, `awk`, and coreutils.
  - For online lookups, outbound HTTPS access to the selected advisory source. No API keys are needed.
- **Optional:** used only when already installed. Each has a fallback, and the report's Coverage section lists anything the fallback could not check.
  - `git`, for commit range reviews and for checking git history for secrets. Without it, neither is done.
  - The project's package manager (`dotnet`, `npm`, `pnpm`, `yarn`, `mvn`, `gradle`, `pip`, `poetry`, `uv`, `go`, `composer`, `bundle`, `cargo`), to resolve exact dependency versions. Without one, the agent reads lockfiles directly. Built-in audits (`npm audit`, `yarn npm audit`, `pnpm audit`, `composer audit`, `dotnet list package --vulnerable`) are used as an optional cross-check.
  - `docker`, to read installed OS packages from a local container image. Files are copied out with `docker create` and `docker cp`; the image is never run. Without Docker, only the `FROM` tag and digest are checked.
  - `GITHUB_TOKEN` and `NVD_API_KEY` environment variables, used if already set for higher rate limits. Neither is needed: those sources are called only for a few advisories per review.

## Data sent to public databases

Build the complete dependency graph first. Public dependencies of private packages remain eligible for CVE checks. Classification uses local evidence and applies to each package independently.

| Mode | Lookup destination |
| --- | --- |
| Public (default) | Only confirmed public coordinates and advisory IDs go to public services. Skip whole-project audits if any dependencies are private or unclassified. |
| Private | Send public and private coordinates only to a trusted internal OSV mirror that includes public advisories. No public fallback. |
| Offline | Inventory and review locally without network requests. |

For direct script users, **the inventory format has changed**. Use `ecosystem<TAB>name<TAB>version<TAB>visibility` or `purl<TAB>visibility`. Use lowercase `public`, `private` or `unknown`. Unknown and legacy unlabeled entries are skipped. Reports distinguish skipped, failed and incomplete lookups from completed checks.

Select `-Mode offline` or `-Mode private -InternalUrl https://mirror.example.org` in PowerShell, or `--mode offline` or `--mode private --internal-url https://mirror.example.org` in Bash. Supply your own trusted mirror URL. Public mode requires no flags.

## Sensitive data in reports

Reports never reproduce secret values. A secret is shown only by its type and a short prefix (for example `AKIA****`), with the file and line. Personal data found in code, fixtures, logs, or data files is described by field type, never copied. Code quoted as evidence has embedded secrets or personal data replaced with `<REDACTED>`.

## Output

Reports follow this order:

1. Executive summary
2. Confirmed findings, highest severity first
3. Dependency upgrades: one table row per package upgrade, listing the advisories it fixes and their severity
4. Potential issues needing confirmation
5. Coverage: what was reviewed, which lookups and searches ran, and what was not reviewed
6. Recommended next steps

Each finding includes a title, severity (Critical, High, Medium, Low, Info), confidence (High, Medium, Low), CWE, OWASP Top 10:2025, and NIST SP 800-53 Rev. 5 categories (from `references/mappings.md`), affected files and lines, evidence, a potential exploit scenario, suggested remediation, and how to validate the fix. See `SKILL.md` for the full format.

Dependency advisories get a full finding only when they are confirmed to apply (shipped and reachable). The rest appear in the upgrades table with the reason each is not confirmed (for example, dev-only or feature not used). The table shows each advisory's own severity (from GitHub's rating, the CVSS v3 score, or the distro's rating, or Unrated); a confirmed finding's severity is adjusted to the codebase.

Reports are written in Markdown, or HTML on request, to a path you name or to the agent's scratch directory. They are not written into the scanned repository unless you ask.

## Testing

`tests/` checks the lookup scripts against OSV.dev, the advisory summaries (severity, CVSS scores, fixed versions) against offline fixtures in both shells, the redaction filters against fake secrets, the PowerShell file walk, and that every search pattern compiles in `grep -E` and .NET regex and matches a sample. GitHub Actions runs it on every push and pull request, and weekly, on Ubuntu and Windows (Git Bash, PowerShell 5.1, and PowerShell 7). To run it locally:

```
bash tests/run-tests.sh
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run-tests.ps1
```

For offline tests, append `--offline` in Bash or `-Offline` in PowerShell. Both suites simulate mixed package visibility, pagination, malformed responses and interrupted requests without sending the mixed inventory to a live service.

## Limitations

- Known-vulnerability checks need a known resolved version. Vendored code and binaries are not checked. Private packages require a configured internal mirror.
- OS packages in RHEL-based images (UBI, Rocky, Alma) are not checked unless you approve running `rpm -qa` inside the image.
- There is no static analysis tool. Code review relies on pattern searches and manual tracing, so it can miss issues a dedicated SAST tool would find. Whether a vulnerable function is used is judged by searching the code, not by full reachability analysis.
- Dependency results need the public databases to be reachable. A package whose lookup fails is listed as not checked.
- The review is AI-assisted and is not a substitute for a professional security assessment or penetration test.
