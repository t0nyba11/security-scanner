# Framework Mappings

Use this reference to fill in the `Category` line of each finding. Use these editions only:

* **CWE:** the most specific weakness that fits the evidence.
* **OWASP Top 10:2025:** write it as `A05:2025 Injection`. Do not use 2021 numbering.
* **NIST SP 800-53 Rev. 5:** list one to three controls that the missing or weak control falls under.

The NIST controls show which control family a finding relates to. They are not a compliance assessment, so do not say a system "fails" a control.

## Common Findings

| Finding type | CWE | OWASP Top 10:2025 | NIST SP 800-53 Rev. 5 |
| --- | --- | --- | --- |
| SQL injection | CWE-89 | A05:2025 Injection | SI-10 |
| OS command injection | CWE-78 | A05:2025 Injection | SI-10, CM-7 |
| Code or expression injection (including CI/CD script injection) | CWE-94 | A05:2025 Injection | SI-10 |
| Cross-site scripting (XSS) | CWE-79 | A05:2025 Injection | SI-10, SI-15 |
| Path traversal | CWE-22 | A01:2025 Broken Access Control | AC-3, SI-10 |
| Server-side request forgery (SSRF) | CWE-918 | A01:2025 Broken Access Control | SC-7, SI-10 |
| Missing authorization | CWE-862 | A01:2025 Broken Access Control | AC-3, AC-6 |
| Incorrect authorization | CWE-863 | A01:2025 Broken Access Control | AC-3 |
| Insecure direct object reference (IDOR) | CWE-639 | A01:2025 Broken Access Control | AC-3 |
| Open redirect | CWE-601 | A01:2025 Broken Access Control | SI-10 |
| Missing authentication for a critical function | CWE-306 | A07:2025 Authentication Failures | IA-2, AC-3 |
| Hard-coded credentials or secrets | CWE-798 | A07:2025 Authentication Failures | IA-5, IA-5(7) |
| Disabled or improper certificate validation | CWE-295 | A07:2025 Authentication Failures | SC-8, SC-23 |
| Weak or broken cryptography | CWE-327 | A04:2025 Cryptographic Failures | SC-13 |
| Cleartext storage of sensitive data (including unencrypted storage in IaC) | CWE-312 | A06:2025 Insecure Design | SC-28 |
| Unrestricted file upload | CWE-434 | A06:2025 Insecure Design | SI-10, SI-3 |
| Sensitive data written to logs | CWE-532 | A09:2025 Security Logging and Alerting Failures | AU-3(3), AU-9 |
| Sensitive data exposed in error messages | CWE-209 | A10:2025 Mishandling of Exceptional Conditions | SI-11 |
| Unsafe deserialization | CWE-502 | A08:2025 Software or Data Integrity Failures | SI-10 |
| Download or execution without integrity check (for example `curl \| sh`, unpinned image digest) | CWE-494 | A08:2025 Software or Data Integrity Failures | SI-7, CM-14 |
| Untrusted code in build or CI (unpinned third-party actions, `pull_request_target` checkout of PR code) | CWE-829 | A08:2025 Software or Data Integrity Failures | SR-3, SI-7 |
| Dependency confusion (internal package name unclaimed, or owned by someone else, on the public registry) | CWE-829 | A08:2025 Software or Data Integrity Failures | SR-3, SR-11 |
| XML external entity (XXE) | CWE-611 | A02:2025 Security Misconfiguration | SI-10, CM-6 |
| Permissive CORS | CWE-942 | A02:2025 Security Misconfiguration | AC-4, CM-6 |
| Cookie without `Secure` flag | CWE-614 | A02:2025 Security Misconfiguration | SC-8, CM-6 |
| Debug mode or debug endpoints enabled in production | CWE-489 | A02:2025 Security Misconfiguration | CM-6, CM-7 |
| Dependency with a known vulnerability | CWE-1395 | A03:2025 Software Supply Chain Failures | SI-2, RA-5 |
| Unmaintained or end-of-life component | CWE-1104 | A03:2025 Software Supply Chain Failures | SA-22 |
| Excessive privilege (root container, privileged pod, over-broad CI token or cloud role) | CWE-250 | Not mapped | AC-6, CM-7 |
| Resource exposed to the internet (public storage or database, management port open to `0.0.0.0/0`, public Kubernetes service) | CWE-668 | A01:2025 Broken Access Control | AC-3, SC-7 |
| Cleartext or weak transport (TLS disabled, or a minimum below TLS 1.2) | CWE-319 | A04:2025 Cryptographic Failures | SC-8 |
| Audit or access logging disabled | CWE-778 | A09:2025 Security Logging and Alerting Failures | AU-2, AU-12 |
| Missing resource limits (CPU, memory, request size) | CWE-770 | Not mapped | SC-6 |

## When a CWE Is Not in This Table

1. Pick the most specific CWE that fits the evidence.
2. Check which OWASP Top 10:2025 category lists that CWE among its mapped CWEs (https://owasp.org/Top10/2025/). If none does, write `OWASP: not mapped` instead of picking the closest category.
3. Pick NIST controls by the control that is missing: input validation (SI-10), access enforcement (AC-3), least privilege (AC-6), authenticators (IA-5), cryptography (SC-8, SC-13, SC-28), configuration (CM-6, CM-7), flaw remediation (SI-2), integrity (SI-7), supply chain (SR-3).
