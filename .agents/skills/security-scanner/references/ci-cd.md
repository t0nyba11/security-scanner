# CI/CD Pipeline Review

Use this reference when reviewing build and release pipelines: GitHub Actions (`.github/workflows/*.yml`, `.github/actions/*/action.yml`), GitLab CI (`.gitlab-ci.yml` and included files), Jenkins (`Jenkinsfile`), and build scripts they call. Pipelines often hold deployment credentials and write access to the repository, so a pipeline weakness can be a supply-chain compromise.

Run the secret searches in `references/secrets.md` on the pipeline files first. Read files with no matches directly; they are short enough to review in full. View files with matches through the redaction filter in `references/secrets.md`, which keeps the structure but hides literal values. Use the search patterns (with the commands in `SKILL.md`) to find the riskiest lines first in large repositories.

## Questions to Answer First

* Which events trigger each workflow or job, and can someone outside the project trigger them (a fork pull request, an issue comment, a public merge request)?
* Which secrets, tokens, and cloud identities can each job reach?
* Does any job that can be triggered from outside run code or read data from the pull request, branch name, title, or comment?

A finding needs both parts: untrusted input or code, and a job with secrets or write access.

## GitHub Actions

| Risk | What to look for |
| --- | --- |
| Untrusted code with secrets (CWE-829) | `pull_request_target` or `workflow_run` workflows that check out the pull request head (`ref: ${{ github.event.pull_request.head.sha }}` or `head.ref`) and then build, test, or run scripts from it. These run with repository secrets and a write token. |
| Script injection (CWE-94) | Untrusted `${{ }}` expressions placed directly in `run:` scripts or `actions/github-script`. Risky fields: `github.event.issue.title`/`body`, `github.event.pull_request.title`/`body`/`head.ref`, `github.event.comment.body`, `github.event.review.body`, `github.event.head_commit.message`, `github.head_ref`. The fix is to pass the value through `env:` and quote it as a shell variable. |
| Writing untrusted data to `GITHUB_ENV` or `GITHUB_PATH` (CWE-94) | Untrusted values written to these files can change later steps' environment. |
| Unpinned third-party actions (CWE-829) | `uses: owner/action@v3` or `@main` instead of a full 40-character commit SHA. Actions from `actions/*` and `github/*` are lower risk; third-party actions in jobs with secrets are the priority. |
| Over-broad token (CWE-250) | No top-level `permissions:` block, `permissions: write-all`, or write scopes the job does not need. Whether a missing block means read or write depends on a repository setting the files do not show; report it as a potential issue unless the setting is known. |
| Secrets in logs (CWE-532) | `echo` of secrets or of values built from them, `set -x` in steps with secrets, secrets passed as command-line arguments, debug logging enabled. |
| Self-hosted runners (CWE-250) | `runs-on: self-hosted` in workflows that fork pull requests can trigger. Untrusted code can persist on the runner. |
| Poisoned caches and artifacts (CWE-829) | `actions/cache` or `download-artifact` in privileged workflows that restore data produced by pull request runs, then execute or trust it. |
| Cloud OIDC trust (CWE-863) | `id-token: write` jobs, and cloud trust policies in IaC that accept any repository, branch, or environment (wildcard `sub` claim such as `repo:org/*`). |

Actions with published advisories are vulnerable dependencies. Add every `uses:` action to the dependency inventory as described under GitHub Actions in `references/dependencies.md`, so they are checked against OSV with everything else.

Search patterns for GitHub Actions, to use with the search commands in `SKILL.md`:

* Privileged triggers: `pull_request_target|workflow_run`
* Untrusted expressions: `\$\{\{ *github\.(event\.(issue|pull_request|comment|review|head_commit|commits)|head_ref)`
* Environment file writes: `GITHUB_ENV|GITHUB_PATH`
* Action references (then check for a 40-character SHA): `uses: *[^ ]+@`
* Token scope: `permissions:`
* Secrets in logs: `echo .*secrets\.|set -x|ACTIONS_STEP_DEBUG`
* Self-hosted runners: `self-hosted`
* Caches and artifacts: `actions/cache|download-artifact`
* OIDC: `id-token: *write|token\.actions\.githubusercontent\.com`

## GitLab CI

| Risk | What to look for |
| --- | --- |
| Script injection (CWE-94) | Merge-request-controlled variables used unquoted in `script:`: `$CI_MERGE_REQUEST_TITLE`, `$CI_MERGE_REQUEST_DESCRIPTION`, `$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`, `$CI_COMMIT_MESSAGE`, `$CI_COMMIT_BRANCH`. |
| Unpinned includes (CWE-829) | `include: remote:` URLs, and `include: project:` without a fixed `ref:` (tag or commit SHA). |
| Secrets exposure (CWE-532, CWE-798) | Secret values in `variables:` in the file itself, `echo` of secret variables, and protected variables used in jobs that run for unprotected branches. |
| Privileged runners (CWE-250) | `services: docker:dind` with privileged runners in jobs triggered by merge requests from forks. |

## Jenkins

| Risk | What to look for |
| --- | --- |
| Script injection (CWE-94, CWE-78) | `sh "... ${params.X} ..."` or `sh "... ${env.BRANCH_NAME} ..."` with double quotes: Groovy interpolates the value into the shell command. Single-quoted `sh '...'` with shell variables is safe. |
| Secrets in logs (CWE-532) | Values from `withCredentials` that are echoed or interpolated with Groovy double quotes. |
| Untrusted Jenkinsfile (CWE-829) | Multibranch or pull request jobs that run the `Jenkinsfile` from the pull request with access to production credentials. |

## Build Scripts (Any CI)

| Risk | What to look for |
| --- | --- |
| Download and execute (CWE-494) | `curl ... \| sh`, `wget ... \| bash`, `iex (iwr ...)`, and downloads of tools or binaries without a checksum or signature check. |
| Unpinned images (CWE-494) | Job `image:` or `container:` with `:latest` or no tag. |
| Remote state and deploy credentials (CWE-798) | Long-lived cloud keys stored as CI secrets when OIDC is available. Report as a potential issue or Info, not a vulnerability, unless the key is exposed. |

Search patterns for build scripts:

* Download and execute: `(curl|wget)[^|]*[|] *(sudo +)?(ba)?sh|iex *\(|Invoke-Expression`
* Images that use `latest` or have no tag: `image: *[^ :]+(:latest)? *$`

## Remediation

* Keep `pull_request_target` workflows free of pull request code: label, comment, or triage only. Build and test pull requests with `pull_request`, which has no secrets for forks.
* Pass untrusted values to scripts through environment variables, quoted, never through `${{ }}` or Groovy interpolation.
* Pin third-party actions to a full commit SHA, with the version in a comment.
* Add a top-level `permissions: contents: read` and grant write scopes per job only where needed.
* Restrict OIDC trust conditions to the specific repository, branch, and environment.
* Verify checksums or signatures for downloaded tools.
