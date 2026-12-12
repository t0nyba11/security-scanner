# security-scanner

An AI coding agent skill for reviewing repository security. It combines local searches, manual code tracing and OSV advisory lookups. Reports separate confirmed findings from potential issues and show which checks the agent completed or missed.

## Quick start

From the project you want to review, install the skill with the [skills CLI](https://github.com/vercel-labs/skills) and select your agent when prompted.

```sh
npx skills add t0nyba11/security-scanner
```

To install manually, copy the entire [.agents/skills/security-scanner](.agents/skills/security-scanner/) directory into the project's `.agents/skills/` for Codex or `.claude/skills/` for Claude Code. Keep the scripts and references together.

**Codex**

```text
$security-scanner
```

**Claude Code**

```text
/security-scanner
```

With no arguments, the skill requests a full scan and written report across all projects in the target. **By default, it sends package names and versions to OSV.dev, including private packages and packages of unknown origin.** See [lookup modes](#privacy-and-advisory-lookups) to change this. Full scans include secret checks in Git history. To compare branches or commits, include the base and head in your request.

### More examples

```text
$security-scanner run a full scan in public mode
$security-scanner review dependencies in offline mode
$security-scanner review changes from main to HEAD
$security-scanner review authorization in src/api and save an HTML report to review.html
```

## What a full scan covers

| Area | Checks |
| --- | --- |
| Source code | Authentication, authorization, input handling, sensitive data and configuration. Language guides cover C#/.NET, JavaScript/TypeScript, Python, Java, Go and PHP. |
| Secrets | Credentials, tokens, keys and connection strings in the working tree and available Git history, including deleted files. |
| Dependencies | Direct and transitive packages, lockfiles, software bills of materials (SBOMs), package sources, integrity and known vulnerabilities. |
| Containers and infrastructure | Dockerfiles, base images, image packages, Kubernetes, Helm, Terraform, ARM/Bicep and CloudFormation. |
| CI/CD | GitHub Actions, GitLab CI, Jenkins and build scripts, including permissions, secret handling and untrusted inputs. |

For a commit comparison, the agent uses local Git history to distinguish new or worsened risks from existing issues. It checks added packages and compares both versions of changed packages.

## Reports and coverage

The agent writes Markdown by default or HTML on request. It uses its scratch directory and returns the report path unless you specify a destination. It writes inside the reviewed repository only on request.

Every report requires a [coverage matrix](.agents/skills/security-scanner/SKILL.md#required-coverage-matrix), including focused reviews and reviews with no confirmed findings. Each row records scope, evidence and one status. **Complete** requires evidence. **Partial**, **Not run**, **Not applicable** and **Out of scope** each require a reason. The executive summary and final response show totals across 15 review areas, the percentage of resolved versions checked and distinct CVE matches. Any incomplete check requires a reason code, evidence and a next step. The agent must revisit unfinished work before reporting **Coverage incomplete**.

Confirmed findings include severity, confidence, affected locations, evidence, impact, remediation and validation steps. A dependency advisory requires an affected version, a shipped package and a reachable vulnerable feature to qualify as confirmed. The report groups other matches by recommended upgrade and explains the uncertainty.

The [completion checklist](.agents/skills/security-scanner/SKILL.md#mandatory-completion-checklist) guides the agent. No automated validator checks the finished report. Complete coverage means the agent performed the requested checks. Pattern searches and manual tracing can still miss issues.

## Privacy and advisory lookups

The agent builds the dependency inventory before classifying each package using local evidence. Public dependencies of private packages remain eligible for checks. A proxy URL alone does not prove where a package originated.

| Mode | Where the skill sends lookup data |
| --- | --- |
| All (skill default) | OSV.dev receives public, private and unknown package coordinates. A same-name match needs verification. An empty result gives no assurance about unpublished code. |
| Public | Only confirmed public package coordinates and public advisory IDs go to public services. The agent skips whole-project audits for mixed or unclassified inventories. |
| Private | Public, private and unknown coordinates go only to a trusted internal OSV-compatible HTTPS mirror you specify. The mirror needs public advisory data to cover public packages. There is no public fallback. |
| Offline | The skill runs local checks without network lookups. The report records gaps in advisory coverage. |

An explicit mode or configured internal mirror takes precedence over the default. All and public modes use OSV for package lookups. The agent consults the GitHub Advisory Database, NVD, CISA KEV and FIRST EPSS as needed for advisory details and prioritization.

The skill instructs the agent to return file locations from searches, redact source before displaying context and omit secret values and personal data from reports. Redaction relies on patterns and can miss unfamiliar formats.

### Using the lookup scripts directly

The [PowerShell and Bash helpers](.agents/skills/security-scanner/scripts/) accept a UTF-8 inventory with one tab-separated entry per line. Use `ecosystem<TAB>name<TAB>version<TAB>visibility` or `purl<TAB>visibility`. Visibility must be `public`, `private` or `unknown`. Standalone scripts default to public mode. The skill passes `-Mode all` (PowerShell) or `--mode all` (Bash) for the broader default. All modes skip unlabeled entries, including older inventories without visibility.

See [lookup instructions](.agents/skills/security-scanner/references/cve-databases.md#lookup-scripts) for commands and output formats. Only `ok` rows count as checked. Report `partial`, `failed`, `skipped` and unresolved packages as gaps.

## Requirements

- On **Windows**, use PowerShell 5.1 or 7. On **Linux**, use Bash, curl and GNU versions of grep, sed, awk and coreutils. macOS is unsupported.
- Git and locally available history are required for history and range checks. Installed package managers can help resolve versions. Docker enables inspection of supported local image package databases.
- Online lookups require HTTPS access to the selected source. Public lookups work without API keys. The skill requires no third-party scanner.

## Tests

Run the offline suite for your shell from this repository's root.

```sh
bash tests/run-tests.sh --offline
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run-tests.ps1 -Offline
```

Omit the offline flag to include live OSV checks using public test packages. Both suites test redaction, search patterns, lookup modes, pagination, error handling and advisory summaries. [GitHub Actions](.github/workflows/test.yml) runs tests on Ubuntu and Windows.
