# Dependency Review

Use this reference when reviewing package manifests, lockfiles, SBOMs, build systems, or supply chain risk.

## Focus Areas

* Vulnerable direct and transitive dependencies
* Outdated packages with security-relevant fixes
* SBOM generation and dependency inventory
* CVE applicability to the codebase
* Dependency integrity issues, lockfile drift, missing hashes, or unpinned versions
* Unsafe package sources, install scripts, typosquatting, dependency confusion, or broad version ranges

## Build the Inventory First

Before looking up any vulnerabilities, build one complete inventory of every dependency in scope: all ecosystems, all sub-projects, and the OS packages of any container images. For each package, record its ecosystem, name, exact resolved version, whether it is a runtime or dev/test dependency, the file it came from, and whether it comes from a public or private source. Remove duplicates. Keep the inventory in a scratch location, not the repository. Then hand the whole inventory to `references/cve-databases.md` for lookup in one pass.

## Review Notes

Inspect lockfiles before making version-specific claims. For each advisory, assess whether the vulnerable package, version range, feature, endpoint, or code path is actually used. Treat unused or applicability-unknown vulnerabilities separately from confirmed exploitable dependency risk.

For each ecosystem, identify the authoritative dependency source first: lockfile, resolved dependency tree, SBOM, or built image. Prefer resolved versions over manifest constraints when assessing vulnerability applicability.

Check the finished inventory for known vulnerabilities using the local cache and public databases as described in `references/cve-databases.md`. Do not install third-party scanners. The commands below are for building the resolved inventory. Commands marked *built-in audit* ship with the toolchain and query public advisory data themselves. Use them as an optional cross-check when the toolchain is already installed.

When listing commands, prefer language-native commands that are the same across Windows and Linux. If a command uses shell-specific syntax, provide separate PowerShell and Bash examples.

## Language Ecosystems

### C# / .NET

Review:

* `*.csproj`, `*.fsproj`, `*.vbproj`, `Directory.Packages.props`, `packages.config`, `packages.lock.json`, `global.json`, `NuGet.config`
* Direct and transitive NuGet packages
* Central package management, floating versions, private feeds, package source mapping, and restore lock mode
* SDK/runtime versions and container base images for deployed .NET apps

Inventory commands when the toolchain is present:

* `dotnet list package --include-transitive` (resolved versions)
* `dotnet list package --vulnerable --include-transitive` (*built-in audit*)
* `dotnet list package --outdated`
* `dotnet restore --locked-mode`
* Without the SDK, read `packages.lock.json` or `obj/project.assets.json` directly

### Docker

Review:

* `Dockerfile`, `docker-compose.yml`, image tags, base image digests
* OS package installs: `apt`, `apk`, `yum`, `dnf`, `pip`, `npm`, `mvn`, `gradle`
* Multi-stage builds and whether vulnerable build-time dependencies ship in the final image

Inventory commands when the toolchain is present:

* Base image name, tag, and digest from the `FROM` lines
* Installed OS packages, if the image is available locally: `docker run --rm --entrypoint cat <image> /var/lib/dpkg/status` (Debian/Ubuntu), `/lib/apk/db/installed` (Alpine), or `rpm -qa` (RHEL-based)
* `/etc/os-release` from the image, to pick the OSV distro ecosystem (e.g. `Debian:12`, `Alpine:v3.19`)
* Language packages copied into the final stage: inspect their lockfiles as for the matching ecosystem

### Java

Review:

* `pom.xml`, `mvnw`, `gradle.lockfile`, `build.gradle`, `build.gradle.kts`, `settings.gradle`
* Maven/Gradle dependency trees and lockfiles where present
* Parent BOMs, plugin versions, repository sources, and transitive dependencies

Inventory commands when the toolchain is present:

* `mvn dependency:tree`
* `gradle dependencies`
* `gradle dependencyInsight`
* Without Maven or Gradle, read `gradle.lockfile`, or treat `pom.xml` versions as unresolved and say so in Coverage

### JavaScript / TypeScript

Review:

* `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`
* `dependencies` vs `devDependencies`
* Install scripts, package manager config, registry overrides, resolutions/overrides

Inventory commands when the toolchain is present:

* `npm ls --all`
* `pnpm list --depth Infinity`
* Without Node.js, read `package-lock.json`, `yarn.lock`, or `pnpm-lock.yaml` directly
* `npm audit`, `yarn npm audit`, `pnpm audit` (*built-in audit*)

### Python

Review:

* `requirements.txt`, `requirements-*.txt`, `pyproject.toml`, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `setup.py`, `setup.cfg`
* Runtime vs dev/test dependency groups
* Unpinned or broadly pinned packages

Inventory commands when the toolchain is present:

* `pip freeze` (in the project's environment)
* `poetry show --tree`
* `uv pip tree`
* Without these, read `poetry.lock`, `Pipfile.lock`, `uv.lock`, or fully pinned `requirements*.txt` directly
