# Containers And IaC Review

Use this reference when reviewing Dockerfiles, container images, Kubernetes manifests, Helm charts, Terraform, ARM/Bicep, CloudFormation, or other infrastructure-as-code. Build and release pipelines are covered in `references/ci-cd.md`.

Run the searches with the Repository Search commands in `SKILL.md`, limited to the file types listed for each platform. Each pattern is on its own line so it can be copied as is, and works with both `Select-String` and `grep -E`. Unless a pattern says otherwise, search case-sensitively. A match is a lead: read the resource around it before reporting, and view any line that may hold a credential only through the redaction filter in `references/secrets.md`.

## Known Vulnerabilities in Images

Check base images and installed OS packages for known vulnerabilities using `references/cve-databases.md`, with the distro ecosystem (for example `Debian:12` or `Alpine:v3.19`) so that distro backports are respected. If the image cannot be pulled or inspected, review the `FROM` tag and digest only, and record the OS package check as a coverage gap.

## Dockerfiles

File types: `Dockerfile`, `Dockerfile.*`, `*.dockerfile`, `Containerfile`

* **Runs as root (CWE-250)**
  `^USER +(root|0)( |:|$)`
* **Remote file added without an integrity check (CWE-494)**
  `^ADD +https?://`
* **Downloaded script piped to a shell (CWE-494)**
  `(curl|wget)[^|]*\| *(ba|z)?sh`
* **Base image not pinned by digest (CWE-494)** *(case-insensitive; `FROM scratch` and `FROM <earlier stage>` are fine)*
  `^FROM +[^@ ]+( +AS +[A-Za-z0-9_.-]+)? *$`
* **Secret in a build argument or environment variable (CWE-798)** *(case-insensitive)*
  `^(ARG|ENV) +[A-Za-z0-9_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)`
* **Credential files copied into the image (CWE-312)**
  `^(COPY|ADD) .*(\.env|id_rsa|id_ed25519|\.npmrc|\.pypirc|\.netrc|credentials|\.pem|\.pfx|\.p12)( |$)`
* **TLS or signature checks turned off during the build (CWE-295)**
  `--no-check-certificate|--insecure|--allow-unauthenticated|--nogpgcheck|--trusted-host|strict-ssl +false|NODE_TLS_REJECT_UNAUTHORIZED=0|GIT_SSL_NO_VERIFY`

Missing settings: a Dockerfile with no `USER` instruction runs as root. List those files with a "files without a match" search:

```powershell
Find-RepoFiles 'Dockerfile*', '*.dockerfile', 'Containerfile' |
  Where-Object { -not (Select-String -LiteralPath $_.FullName -Pattern '^USER ' -Quiet) } |
  ForEach-Object { $_.FullName }
```

```bash
grep -rLE --exclude-dir={.git,node_modules,bin,obj,dist,build,out,target,vendor,.venv,venv,__pycache__} \
  --include='Dockerfile*' --include='*.dockerfile' --include='Containerfile' -e '^USER ' .
```

In a multi-stage build only the final stage ships: a `USER` line in an earlier stage does not count, and root in a builder stage is not a finding.

## Kubernetes and Helm

File types: `*.yaml`, `*.yml`, `*.tpl`

* **Privileged container or privilege escalation (CWE-250)**
  `privileged: *true|allowPrivilegeEscalation: *true`
* **Host namespaces or host filesystem (CWE-250)**
  `host(Network|PID|IPC): *true|hostPath:`
* **Runs as root (CWE-250)**
  `runAsUser: *0( |$)|runAsNonRoot: *false`
* **Dangerous added capabilities (CWE-250)** (confirm they are under `capabilities.add`)
  `SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH`
* **Over-broad RBAC (CWE-250)**
  `(verbs|resources|apiGroups): *\[ *["']?\*|cluster-admin|^ *- +["']\*["'] *$`
* **Service exposed outside the cluster (CWE-668)**
  `type: *(LoadBalancer|NodePort)|kind: *Ingress( |$)`
* **Secret stored in a manifest (CWE-798)** (base64 in `data:` is encoding, not encryption)
  `kind: *Secret( |$)`
* **Image not pinned by digest (CWE-494)**
  `image: *["']?[^@"' ]+["']? *$`

Missing settings: check each workload that is exposed or handles sensitive data for `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, dropped capabilities (`drop: ["ALL"]`), and CPU and memory `limits` (CWE-770). Check whether the namespace has any `kind: NetworkPolicy`; without one, every pod can reach every other pod.

For Helm, the template is only half the answer. Read `values.yaml` and any environment values files (for example `values-prod.yaml`) to find the effective setting, and do not report a template default that every deployed values file overrides. If `helm` is already installed, `helm template <chart> -f <values file>` renders the manifests locally without contacting a cluster.

## Terraform

File types: `*.tf`, `*.tfvars`

* **Open to the internet (CWE-668)** (serious for management ports such as 22, 3389, and database ports)
  `0\.0\.0\.0/0|::/0`
* **Public database or storage (CWE-668)**
  `publicly_accessible *= *true|acl *= *"public-read|block_public_(acls|policy) *= *false|restrict_public_buckets *= *false|public_network_access_enabled *= *true|allow_nested_items_to_be_public *= *true`
* **Encryption disabled (CWE-312)**
  `(encrypted|storage_encrypted|encryption_enabled|enable_encryption) *= *false`
* **Weak transport (CWE-319)**
  `min(imum)?_tls_version *= *"(TLS1_0|TLS1_1|1\.0|1\.1)"|ssl_enforcement_enabled *= *false|https_only *= *false|enable_https_traffic_only *= *false`
* **Wildcard IAM (CWE-250)**
  `"Action" *: *"\*"|"Resource" *: *"\*"|"Principal" *: *"\*"|(actions|identifiers) *= *\[ *"\*"|AdministratorAccess`
* **Logging disabled (CWE-778)**
  `(enable_logging|enable_log_file_validation|access_logs_enabled) *= *false`

Variables: a resource that reads `var.x` gets its value from a `default` or from `*.tfvars`. Check both before reporting, and report the value the deployed environment uses. Never open `*.tfstate` files (see Evidence Handling in `SKILL.md`).

## ARM Templates and Bicep

File types: `*.bicep`, `*.bicepparam`, `*.json` (ARM templates have a `$schema` ending in `deploymentTemplate.json#`)

* **Public network access (CWE-668)**
  `publicNetworkAccess.*Enabled|allowBlobPublicAccess.*true|sourceAddressPrefix"? *: *["'](\*|Internet|0\.0\.0\.0/0)`
* **Weak transport (CWE-319)**
  `minimumTlsVersion.*TLS1_[01]|minTlsVersion.*1\.[01]|supportsHttpsTrafficOnly.*false|httpsOnly.*false`
* **Owner or Contributor role assignment (CWE-250)**
  `8e3af657-a8ff-443c-a75c-2fe8c4bcb635|b24988ac-6180-42a0-ab88-20f7382dd24c`

## CloudFormation

File types: `*.yaml`, `*.yml`, `*.json`, `*.template` (templates have `AWSTemplateFormatVersion` or a top-level `Resources:`)

* **Open to the internet (CWE-668)**
  `CidrIp(v6)?"? *: *["']?(0\.0\.0\.0/0|::/0)`
* **Public database or storage (CWE-668)**
  `PubliclyAccessible"? *: *["']?true|AccessControl"? *: *["']?Public|BlockPublic(Acls|Policy)"? *: *["']?false|RestrictPublicBuckets"? *: *["']?false`
* **Encryption disabled (CWE-312)**
  `(StorageEncrypted|Encrypted)"? *: *["']?false`
* **Wildcard IAM (CWE-250)**
  `(Action|Resource|Principal|AWS)"? *: *["']?\*["']? *,? *$`

## Confirming a Finding

Report an IaC or container issue as confirmed only when both hold:

* **It is deployed.** The resource is in a root module, stack, chart, or manifest that an environment or pipeline actually deploys, and no override (tfvars, parameters file, values file, Kustomize overlay) changes the setting. Example, test, and module-default files are not deployed on their own.
* **The exposure is real.** For network exposure, the resource is reachable from the network named (a public subnet, an internet-facing load balancer or ingress). For privilege, the workload or identity can reach something that matters (secrets, the node, other tenants, production data).

Report it as a potential issue when an override, a module input, or the deployment target cannot be seen from the repository, and say what would confirm it. Prefer specific least-privilege, network, encryption, and runtime-hardening changes that fit the existing deployment model.
