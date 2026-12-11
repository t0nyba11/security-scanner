# Containers And IaC Review

Use this reference when reviewing Dockerfiles, container images, Kubernetes manifests, Terraform, ARM/Bicep, CloudFormation, Helm, or other infrastructure-as-code.

## Focus Areas

* Docker: vulnerable base images, root users, secrets in images, unsafe build steps, missing digest pinning
* Kubernetes: excessive RBAC, privileged pods, host mounts, broad ingress, missing network policies, weak pod security
* Cloud/IaC: public exposure, excessive permissions, unencrypted storage/logs/queues/databases, weak identity boundaries
* Runtime hardening: missing resource limits, missing workload identity, permissive security contexts, disabled controls
* Build and release pipelines: see `references/ci-cd.md`

## Review Notes

Check base images and installed OS packages for known vulnerabilities using `references/cve-databases.md`, with the distro ecosystem (for example `Debian:12` or `Alpine:v3.19`) so that distro backports are respected. If the image cannot be pulled or inspected, review the `FROM` tag and digest only, and record the OS package check as a coverage gap. Review misconfigurations by reading the manifests and templates directly; no IaC scanner is required.

Connect each issue to a deployed resource, reachable exposure, or permission boundary when possible. Prefer specific least-privilege, network, encryption, and runtime-hardening changes that fit the existing deployment model.
