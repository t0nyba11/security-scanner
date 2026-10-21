# Security Scanner Skill Summary

The `security-scanner` skill guides evidence-based security reviews of source code, dependencies, secrets, containers, infrastructure-as-code (IaC), and pull requests. It produces developer-focused findings and practical remediation guidance.

## How it works

1. Establish the review scope.
2. Inventory the project's languages, frameworks, package managers, lockfiles, build and deployment files, authentication boundaries, data stores, and exposed entry points.
3. Search the repository and inspect relevant code and configuration directly.
4. Run appropriate local scanners when available and useful.
5. Manually validate suspected issues against repository-specific evidence.
6. Report confirmed findings separately from potential issues and coverage gaps.

Scanner output and advisory matches are investigation leads. A confirmed finding needs enough evidence for an owner to fix the issue without repeating the investigation.

## Tools it may use

The skill does not require a fixed scanner suite. It guides selection of tools appropriate to the project and review scope from those available locally; it does not bundle scanners or guarantee they are installed.

| Tool or category | Role |
| --- | --- |
| Package audit tools | Check dependencies for known vulnerability advisories. |
| Static application security testing (SAST) linters | Identify potentially insecure source-code patterns. |
| Secret scanners | Detect possible exposed credentials or tokens. |
| Software bill of materials (SBOM) generators, such as `syft` | Inventory software components for dependency and supply-chain analysis. |
| `osv-scanner`, `trivy`, and `grype` | Named examples of cross-platform security scanners that may be used when appropriate. |
| Container and IaC scanners | Check container images and deployment configuration for vulnerabilities and insecure settings. |
| `rg` and direct file inspection | Discover relevant code and configuration and investigate suspected issues. |

Commands must suit the current operating system and shell. The skill prefers cross-platform tools and PowerShell-native commands on Windows rather than assuming Unix utilities exist.

### When tools are unavailable

The skill explicitly permits manual review but does not define a procedure for missing tools. When scanners are unavailable, repository searches and direct inspection of code, dependencies, and configuration can still provide useful findings. Document any resulting coverage gaps.

The skill does not instruct the agent to automatically install missing scanners. The report records the tools and searches actually used and identifies important areas not reviewed or requiring further confirmation. Manual review does not imply equivalent coverage to every automated scan.

## What it checks

Review areas include:

- Injection, command execution, path traversal, XSS, and SSRF.
- Weak authentication or authorization, privilege escalation, and trust-boundary failures.
- Exposed credentials, secrets, and sensitive information.
- Vulnerable dependencies and supply-chain risks.
- Excessive permissions, weak isolation, and insecure container or infrastructure configuration.
- Missing or weak controls such as validation, sanitization, escaping, encryption, dependency pinning, and runtime hardening.

For a confirmed finding, the reviewer establishes the source of the risk, the sensitive operation or boundary affected, the missing control, exploitation conditions, and security impact.

The skill loads only the reference files relevant to the requested scope. Their focus areas are summarized below.

### Source code and secrets

[source-review.md](references/source-review.md) covers application code, secrets, and pull request source changes:

- **Authentication and authorization:** missing authentication, insecure direct object references (IDOR), missing ownership checks, privilege escalation, and tenant isolation.
- **Input handling:** SQL and command injection, path traversal, SSRF, XSS, and unsafe deserialization.
- **Tokens and sessions:** JSON Web Token (JWT) validation, token leakage to logs, and insecure token storage or handling.
- **Sensitive data:** exposure of personally identifiable information (PII) or protected health information (PHI), sensitive logging, and weak cryptography.
- **File handling:** unrestricted uploads, unsafe parsing, dangerous path construction, and missing file type validation.
- **Web security:** missing security headers, insecure cookies, and cross-origin resource sharing (CORS) misconfiguration.
- **Configuration:** debug mode, disabled certificate validation or security controls, and missing production hardening.

The review must establish credible source-to-sink paths for suspected injection, traversal, XSS, SSRF, and authorization issues. Suspected secrets require contextual inspection to distinguish production credentials from fixtures, examples, and test-only values.

### Dependencies and supply chain

[dependencies.md](references/dependencies.md) covers package manifests, lockfiles, SBOMs, build systems, and supply-chain risk:

- Vulnerable direct and transitive dependencies, plus outdated packages with security-relevant fixes.
- SBOM generation, dependency inventory, and whether vulnerability advisories apply to the codebase.
- Dependency integrity, lockfile drift, missing hashes, and unpinned versions.
- Unsafe package sources or install scripts, typosquatting, dependency confusion, and broad version ranges.

It provides ecosystem-specific guidance for **C#/.NET, Docker, Java, JavaScript/TypeScript, and Python**, including package sources, resolved dependency trees, runtime versus development dependencies, and relevant local tools. Examples include .NET package commands, Docker Scout, Maven OWASP Dependency-Check, npm/yarn/pnpm audits, `pip-audit`, and `safety`.

Version-specific claims should use authoritative resolved dependencies from lockfiles, dependency trees, SBOMs, or built images rather than manifest constraints alone. Each advisory requires checking the affected version and whether the vulnerable feature, endpoint, or code path is used. Unused dependencies or unknown applicability are treated separately from confirmed exploitable risk. For containers, the review checks whether vulnerable build-time dependencies reach the final image.

### Containers and infrastructure-as-code

[containers-iac.md](references/containers-iac.md) covers Dockerfiles, container images, Kubernetes manifests, Terraform, ARM/Bicep, CloudFormation, Helm, and other IaC:

- **Docker:** vulnerable base images, root users, secrets in images, unsafe build steps, and missing digest pinning.
- **Kubernetes:** excessive role-based access control (RBAC), privileged pods, host mounts, broad ingress, missing network policies, and weak pod security.
- **Cloud/IaC:** public exposure, excessive permissions, unencrypted storage, logs, queues, or databases, and weak identity boundaries.
- **Runtime hardening:** missing resource limits or workload identity, permissive security contexts, and disabled controls.

Issues should connect to a deployed resource, reachable exposure, or permission boundary when possible. Recommended permission, network, encryption, and runtime changes should fit the existing deployment model.

## Avoiding false positives

The reviewer checks that flagged dependencies are actually present and that affected versions or features apply. Suspected code vulnerabilities need a credible, reachable path from the source of the risk to a sensitive operation.

Test fixtures, examples, mocks, documentation snippets, secrets-looking strings, and generic best-practice gaps are not automatically vulnerabilities. Their production context and actual risk must be established. Uncertain observations belong under potential issues or coverage gaps.

For pull requests, the review focuses on new or worsened risk, separates existing issues from regressions, and prefers localized, actionable inline comments. Speculative or low-confidence concerns should not produce blocking comments.

## How it reports

The skill calls for Markdown and HTML reports, Azure DevOps work items, and mappings to OWASP Top 10, CWE, and NIST controls. It does not provide an Azure DevOps integration or specify how work items are created.

The default report order is:

1. Executive summary.
2. Confirmed findings, highest severity first.
3. Potential issues or items needing confirmation.
4. Coverage: reviewed paths, tools and searches used, and important areas not reviewed.
5. Recommended next steps.

If no confirmed findings are found, the report says so explicitly and still documents coverage.

### Finding details

Each finding includes:

- A short, specific title.
- Severity and confidence.
- Security category or framework mapping.
- Affected files and line numbers.
- Specific code, configuration, dependency, or scanner evidence.
- A potential exploit scenario and impact.
- Remediation tailored to the affected code or configuration.
- Suggested validation steps to verify the fix or show the issue is not exploitable.

Severity measures security impact and exploitability in the project. Its levels are **Critical**, **High**, **Medium**, **Low**, and **Info**; **Info** denotes a non-vulnerable observation or recommendation. Confidence measures evidence quality and is rated **High**, **Medium**, or **Low**. Low-confidence observations normally remain potential issues.

Remediation should be concrete and scoped: for example, parameterized queries, specific permission reductions, applicable dependency upgrades, or deployment configuration changes. Secret rotation and history cleanup are recommended only when exposure is credible. Validation guidance should help catch regressions.

## Invocation setting

The skill sets `disable-model-invocation: true`, preventing automatic invocation by the model.
