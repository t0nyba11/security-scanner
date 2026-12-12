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

Before looking up any vulnerabilities, build one complete inventory of every dependency in scope: all ecosystems, all sub-projects, and the OS packages of any container images. For each package, record its ecosystem, name, exact resolved version, whether it is a runtime or dev/test dependency, the file it came from, and whether it is public or private (see below). Remove duplicates. Keep the inventory in a scratch location, not the repository. Then hand the whole inventory to `references/cve-databases.md` for lookup in one pass.

### Public or Private

Every package goes through the vulnerability lookup, public or private. Record which it is anyway, because private packages need the dependency-confusion check below and their lookup results mean something different.

Decide by whether the package is published on the public registry, not by which feed served it. Company feeds (Artifactory, Azure Artifacts, Nexus, GitHub Packages) usually proxy the public registry, so most packages installed through them are public.

* **Public:** any package published on the ecosystem's public registry (npmjs.com, nuget.org, PyPI, Maven Central, crates.io, rubygems.org, Packagist, proxy.golang.org), including ones installed through a proxy or mirror.
* **Private:** packages in a scope or namespace that only the company publishes (for example an npm scope mapped to a private registry in `.npmrc`, or a Go module path matching `GOPRIVATE`), workspace and path dependencies, `git` dependencies, and packages from a registry that hosts only internal packages.

A private package with no OSV results has "no public advisories", not "no known vulnerabilities": public databases rarely cover code that was never published.

### Dependency Confusion

A private package is at risk when a build could install a public package with the same name instead of the internal one. For each private package from npm, PyPI, NuGet, RubyGems, crates.io, or Packagist, check whether the name exists on the public registry:

| Ecosystem | Public registry check (HTTP 404 means the name is unclaimed) |
| --- | --- |
| npm | `https://registry.npmjs.org/<name>` (scoped: `https://registry.npmjs.org/@scope%2Fname`) |
| PyPI | `https://pypi.org/pypi/<name>/json` |
| NuGet | `https://api.nuget.org/v3-flatcontainer/<lowercase id>/index.json` |
| RubyGems | `https://rubygems.org/api/v1/gems/<name>.json` |
| crates.io | `https://crates.io/api/v1/crates/<name>` (send a `User-Agent` header) |
| Packagist | `https://repo.packagist.org/p2/<vendor>/<package>.json` |

Use `Invoke-WebRequest -Method Head` in PowerShell or `curl -s -o /dev/null -w '%{http_code}'` in Bash. Skip Maven (group IDs on Maven Central require proof of domain ownership), Go (module paths are URLs), and workspace or path packages that are never resolved from a registry.

Then decide whether the build could pick the public package, and report:

* **Name exists publicly and the package there is not the company's:** potential issue, High. Someone else owns the name, and any resolver that checks the public registry may install their code. Say who publishes it if the registry shows it.
* **Name unclaimed, and the build could fall back to the public registry** (an unscoped name served through a proxy that merges public and internal packages, a `pip --extra-index-url`, a NuGet config without package source mapping, or a Bundler `source` block missing): potential issue, Medium. Anyone can publish that name and have it installed. Recommend claiming the name with a placeholder package, a scope the company owns, or package source mapping.
* **Scoped or mapped so it can only come from the private registry** (an npm scope mapped in `.npmrc` to a scope the company also owns on npmjs.com, NuGet package source mapping, a Composer repository with `canonical: true`): not a finding. Note it in Coverage.

Map these findings with the "Dependency confusion" row in `references/mappings.md`.

## Review Notes

Inspect lockfiles before making version-specific claims. For each advisory, assess whether the vulnerable package, version range, feature, endpoint, or code path is actually used. Treat unused or applicability-unknown vulnerabilities separately from confirmed exploitable dependency risk.

For each ecosystem, identify the authoritative dependency source first: lockfile, resolved dependency tree, SBOM, or built image. Prefer resolved versions over manifest constraints when assessing vulnerability applicability.

Check the finished inventory for known vulnerabilities using the local cache and public databases as described in `references/cve-databases.md`. Do not install third-party scanners. The commands below are for building the resolved inventory. Commands marked *built-in audit* ship with the toolchain and query public advisory data themselves. Use them as an optional cross-check when the toolchain is already installed. If an audit reports an advisory that the database lookup missed, check it the same way as any other match before reporting it.

Run each audit against the project's configured registry first. If the project installs from a private registry and the audit fails or returns no audit data (many private registries do not support audit requests), run it again against the public source:

| Tool | Audit against the public source |
| --- | --- |
| npm | `npm audit --registry=https://registry.npmjs.org/` |
| pnpm | `pnpm audit --registry=https://registry.npmjs.org/` |
| yarn (v2+) | `YARN_NPM_AUDIT_REGISTRY=https://registry.npmjs.org yarn npm audit` (Bash) or `$env:YARN_NPM_AUDIT_REGISTRY = 'https://registry.npmjs.org'; yarn npm audit` (PowerShell) |
| .NET | `dotnet list package --vulnerable --include-transitive --source https://api.nuget.org/v3/index.json` |
| Composer | `composer audit` uses packagist.org advisories unless the project disables packagist.org; if it does, record the audit as skipped |

Private packages usually get no results from the public source, which is expected. Do not edit the project's registry configuration files to do this; use the command-line options above. Record in Coverage which source each audit used.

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
* Installed OS packages, if the image is already available locally (see below)
* Language packages copied into the final stage: inspect their lockfiles as for the matching ecosystem

Read the image's files without running it. Never use `docker run` on the image under review: that executes code from the image, which may be untrusted. `docker create` makes a stopped container without starting it, and `docker cp` copies files out of it. The trailing `none` is a placeholder command that never runs; it lets `docker create` work on images that define no command. Copy into a scratch directory, not the repository.

PowerShell:

```powershell
$out = '<scratch>\image-files'
New-Item -ItemType Directory -Force $out | Out-Null
$id = docker create <image> none
docker cp -L "${id}:/etc/os-release" "$out\os-release"
docker cp "${id}:/var/lib/dpkg/status" "$out\dpkg-status"           # Debian/Ubuntu
docker cp "${id}:/var/lib/dpkg/status.d" "$out\dpkg-status.d"       # distroless (one file per package)
docker cp "${id}:/lib/apk/db/installed" "$out\apk-installed"        # Alpine
docker rm $id
```

Bash:

```bash
out=<scratch>/image-files
mkdir -p "$out"
id=$(docker create <image> none)
docker cp -L "$id:/etc/os-release" "$out/os-release"
docker cp "$id:/var/lib/dpkg/status" "$out/dpkg-status"             # Debian/Ubuntu
docker cp "$id:/var/lib/dpkg/status.d" "$out/dpkg-status.d"         # distroless (one file per package)
docker cp "$id:/lib/apk/db/installed" "$out/apk-installed"          # Alpine
docker rm "$id"
```

* Only the copy that matches the image's distro will succeed; errors for the others are expected.
* Use `os-release` (`ID` and `VERSION_ID`) to pick the OSV distro ecosystem, for example `Debian:12` or `Alpine:v3.19`.
* In dpkg status files, take `Package`, `Version`, and `Source` (when present, the source package name is what OSV expects). In the apk database, take the `P:` (name) and `V:` (version) lines.
* RHEL-based images keep installed packages in an RPM database that OS tools cannot read. Listing them needs `rpm -qa` run inside the image, which executes the image's code. Ask the user before doing that; otherwise record the OS packages as not checked in Coverage.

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

### Go

Review:

* `go.mod`, `go.sum`, `go.work`, `vendor/modules.txt`
* `replace` directives, especially those pointing to local paths or forks
* `GOPRIVATE`, `GONOSUMDB`, and `GOFLAGS` settings in CI files or documentation, which show which module paths are private
* The `go` and `toolchain` lines, which set the Go version whose standard library is compiled in

Inventory commands when the toolchain is present:

* `go list -m all`, with the module proxy turned off so it uses only the local module cache and sends no module paths over the network: `$env:GOPROXY = 'off'; go list -m all` (PowerShell) or `GOPROXY=off go list -m all` (Bash). If it fails because modules are not in the local cache, use the fallback below.
* `go version`, for the toolchain version when `go.mod` has no `toolchain` line
* Without Go, read the `require` blocks in `go.mod`. For modules declaring `go 1.17` or later, `go.mod` lists every module the build needs, including indirect ones. For older modules, record transitive dependencies as unresolved in Coverage.
* Do not build the inventory from `go.sum`: it also lists versions that the build does not select, which causes false positives.
* Add the standard library as package `stdlib` with the Go version from the `toolchain` line, or from `go version`, without the `v` prefix.
* Treat modules matching `GOPRIVATE` patterns, and `replace` targets that are local paths, as private.

### PHP

Review:

* `composer.json`, `composer.lock`
* `packages` (runtime) vs `packages-dev` in the lockfile
* `repositories` entries (`vcs`, `path`, `composer` pointing at a private Satis or Private Packagist server), which mark packages as private

Inventory commands when the toolchain is present:

* `composer show --locked` (add `--no-dev` to see runtime packages only)
* Without Composer, read `composer.lock` directly: each entry in `packages` and `packages-dev` has `name` and `version`
* `composer audit --locked` (*built-in audit*)

### Ruby

Review:

* `Gemfile`, `Gemfile.lock`, `*.gemspec`
* `GEM` sections with `remote: https://rubygems.org/` or a mirror of it (public) vs a gem server that hosts only internal gems, `GIT` sections, and `PATH` sections (private or local)
* Gem groups (`:development`, `:test`) in the `Gemfile`

Inventory commands when the toolchain is present:

* `bundle list`
* Without Bundler, read the `specs:` lists under each `GEM` section of `Gemfile.lock` directly
* Remove platform suffixes from versions before lookup, for example `1.15.4-x86_64-linux` becomes `1.15.4`

### Rust

Review:

* `Cargo.toml`, `Cargo.lock`, `.cargo/config.toml`
* `[dev-dependencies]` and `[build-dependencies]` vs `[dependencies]`
* Alternative registries and `git` or `path` dependencies

Inventory commands when the toolchain is present:

* `cargo tree --locked -e normal` (runtime dependencies only; drop `-e normal` to include build and dev dependencies)
* Without Cargo, read the `[[package]]` entries in `Cargo.lock` directly: each has `name`, `version`, and `source`
* A `source` of `registry+https://github.com/rust-lang/crates.io-index` (or `sparse+https://index.crates.io/`) is public crates.io; so is a crates.io mirror. Treat entries from a registry that hosts only internal crates, or with a `git+` source, as private. Entries with no `source` are workspace or path crates: do not look them up.

### GitHub Actions

Third-party actions referenced by workflows are dependencies too, and OSV has advisories for them.

* Collect every `uses: owner/repo@ref` and `uses: owner/repo/path@ref` from `.github/workflows/*.yml` and `.github/actions/*/action.yml`. Skip local actions (`uses: ./...`) and container actions (`uses: docker://...`, which are checked as images).
* Add each to the inventory with ecosystem `GitHub Actions`, name `owner/repo`, and the version rules in `references/cve-databases.md`.
* Pinning and other pipeline risks are covered in `references/ci-cd.md`.

### SBOMs

An SBOM (software bill of materials) lists the packages in a built application or image. Look for `bom.json`, `*.cdx.json`, `*.cdx.xml`, `*.spdx.json`, and `sbom*.json` in the repository or its build output. When one exists for a deployed artifact, use it as the inventory for that artifact: it often includes packages that lockfiles do not show, such as OS packages and compiled-in libraries.

Both CycloneDX and SPDX identify packages by package URL (purl), for example `pkg:npm/lodash@4.17.20`. Extract every purl, in either JSON or XML:

```powershell
Select-String -LiteralPath <sbom> -Pattern 'pkg:[a-zA-Z0-9.+-]+/[^"<> ]+' -AllMatches |
  ForEach-Object { $_.Matches.Value } | Sort-Object -Unique
```

```bash
grep -oE 'pkg:[a-zA-Z0-9.+-]+/[^"<> ]+' <sbom> | sort -u
```

* Put each purl on its own line in the inventory file for the cache scripts; they accept purls directly and remove qualifiers (`?arch=...`) and subpaths, because OSV finds nothing when those are present.
* OSV matches purls for npm, PyPI, Maven, NuGet, Go (`pkg:golang`), Cargo, RubyGems (`pkg:gem`), Composer, Debian (`pkg:deb`), and Red Hat (`pkg:rpm/redhat`).
* OSV does not match `pkg:apk` (Alpine) or `pkg:github` (GitHub Actions) purls, and returns nothing rather than an error. Convert those to ecosystem lines (`Alpine:v3.19`, `GitHub Actions`), using the OSV Ecosystem Names table in `references/cve-databases.md`. Treat any other purl type that returns nothing as not checked, and say so in Coverage.
* Purls without a version (`pkg:npm/lodash`) cannot be matched; record them as unresolved.

## Comparing Two Commits

When reviewing a commit range (see Reviewing a Commit Range in `SKILL.md`), compare dependencies between the two commits instead of reporting the whole inventory.

1. List the dependency files changed in the range: `git diff --name-only <base>...<head>`, keeping lockfiles, manifests, SBOMs, Dockerfiles, and workflow files.
2. Read each one at both commits without checking anything out: `git show <base>:<path>` and `git show <head>:<path>`. Build the inventory from the lockfile text directly (the toolchain commands above read the working tree, not an old commit).
3. Compare the two inventories by ecosystem and name: **added** (only at head), **changed** (version differs), and **removed** (only at base).
4. Look up added and changed packages at their head versions, and changed packages at their base versions too.

Report three groups:

* **New risk:** advisories on added packages, and advisories on changed packages that the base version did not have. Apply the usual applicability checks before calling any of them confirmed.
* **Fixed in this range:** advisories the base version had and the head version does not. These are worth stating; they show the upgrade did its job.
* **New dependency checks**, for every added package:
  * Install scripts: `"hasInstallScript": true` in `package-lock.json`, `install`/`postinstall` scripts in the package's `package.json`, or a `setup.py` source distribution with no wheel in a Python lock. They run code at install time, so note who publishes the package.
  * Typosquatting: a name one or two characters away from a popular package (`lodahs`, `reqeusts`), or a popular name under an unexpected scope. Report as a potential issue.
  * Dependency confusion: run the check in Dependency Confusion above for added private packages.

Leave packages that did not change out of the report; they are not part of the range.
