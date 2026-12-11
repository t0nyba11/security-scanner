# security-scanner

An agent skill for evidence-based security reviews of source code, dependencies, secrets, containers, infrastructure-as-code (IaC), and pull requests. It produces findings developers can act on, each with a severity, a confidence rating, affected files, evidence, a risk explanation, and suggested remediation.

The skill is a set of instructions for an AI coding agent. It ships no scanners. The agent reads the repository directly, and it checks for known vulnerabilities by querying public CVE databases (OSV.dev, GitHub Advisory Database, NVD, CISA KEV, FIRST EPSS) with the HTTP client built into the OS.

## What it does

- **Source and secrets review:** authentication and authorization gaps, injection, path traversal, SSRF, XSS, unsafe deserialization, token handling, sensitive data exposure, insecure configuration, and exposed credentials.
- **Dependency and supply-chain review:** vulnerable direct and transitive packages for .NET, Java, JavaScript/TypeScript, Python, and Docker, plus lockfile drift, unpinned versions, and unsafe package sources.
- **Container and IaC review:** Dockerfiles, base images, Kubernetes, Terraform, ARM/Bicep, CloudFormation, and Helm.
- **Pull request review:** new or worsened risk introduced by the change, kept separate from pre-existing issues. Inline comments are preferred for localized, actionable issues. Speculative or low-confidence concerns do not get blocking comments.

Scanner-style matches are treated as leads, not findings. A finding is reported as confirmed only when it is tied to repository-specific evidence: a reachable source-to-sink path, a resolved dependency version inside an affected range, or a directly exposed configuration. Uncertain items are reported as potential issues, and areas the review did not cover are listed explicitly.

## Repository layout

```
.agents/skills/security-scanner/
├── SKILL.md                    # Main instructions: workflow, evidence standard, severity, report format
├── agents/openai.yaml          # Display name and invocation policy for agents that read this file
└── references/                 # Loaded only when the review scope needs them
    ├── source-review.md        # Application code and secrets
    ├── dependencies.md         # Dependency inventory per ecosystem
    ├── cve-databases.md        # Public CVE database lookups: endpoints, commands, applicability checks
    └── containers-iac.md       # Containers, Kubernetes, and IaC
```

## Installation

Copy (or symlink) the `.agents/skills/security-scanner` folder to where your agent loads skills:

| Agent | Project-level location | User-level location |
| --- | --- | --- |
| Claude Code | `<project>/.claude/skills/security-scanner/` | `~/.claude/skills/security-scanner/` |
| Agents that read `.agents/skills/` | `<project>/.agents/skills/security-scanner/` | See your agent's documentation |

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

- **Required:** an HTTP client (`Invoke-RestMethod` in PowerShell, or `curl` in Bash) and outbound HTTPS access to the public vulnerability databases. No API keys are needed.
- **Recommended:** [ripgrep](https://github.com/BurntSushi/ripgrep) (`rg`) for fast repository search. It is not installed by default on most systems.
- **Optional:** used only when already installed:
  - The project's package manager (`dotnet`, `npm`, `pnpm`, `yarn`, `mvn`, `gradle`, `pip`, `poetry`, `uv`), to resolve exact dependency versions. Without one, the agent reads lockfiles directly.
  - `docker`, to read installed OS packages inside a container image. Without it, only the `FROM` tag and digest are checked.
  - `git`, for pull request reviews.
  - A `GITHUB_TOKEN` environment variable, for a higher GitHub Advisory API rate limit.

The skill does not install tools.

## Data sent to public databases

Only package coordinates (ecosystem, name, version) and advisory IDs are sent. Source code, file paths, and other repository content are never sent. Private or internal package names are not sent either, because they can reveal internal project names and invite dependency-confusion attacks. The report lists them as not checked. If outbound network calls are not allowed, the lookups are skipped and the report records the gap.

## Output

Reports follow this order:

1. Executive summary
2. Confirmed findings, highest severity first
3. Potential issues needing confirmation
4. Coverage: what was reviewed, which lookups and searches ran, and what was not reviewed
5. Recommended next steps

Each finding includes a title, severity (Critical, High, Medium, Low, Info), confidence (High, Medium, Low), CWE / OWASP category, affected files and lines, evidence, a potential exploit scenario, suggested remediation, and how to validate the fix. See `SKILL.md` for the full format.

Findings are mapped to OWASP Top 10, CWE, and NIST controls. Reports can be written as Markdown or HTML.


## Limitations

- Known-vulnerability checks cover only packages with a known resolved version that are published to public registries. Vendored code, binaries, and private packages are not checked.
- The agent assesses whether a vulnerable function is actually used by searching the code, not by full reachability analysis.
- Unauthenticated rate limits apply (for example, NVD allows about 5 requests per 30 seconds). Large dependency trees take longer.
- Advisory data changes over time, so results reflect the date of the review.
- The review is AI-assisted and is not a substitute for a professional security assessment or penetration test.
