# Rules

| ID | Trigger | Severity | CI | Fixtures |
|---|---|---|---|---|
| SK006-R01 | No `permissions:` block at top level or on any job, or `permissions: write-all` | medium | github | no-perms, write-all (positive); hardened (negative) |
| SK006-R02 | `uses:` not pinned to a 40 character SHA (local and docker references skipped); Jenkins `@Library` without a SHA | medium | github, jenkins | tag-pinned, Jenkinsfile-inject (positive); hardened, Jenkinsfile-hardened (negative) |
| SK006-R03 | `pull_request_target` plus `ref:` or `repository:` taken from the PR head | critical | github | prt-checkout (positive); prt-safe (negative) |
| SK006-R04 | Event data expanded in a script: `${{ github.event.* }}` or `github.head_ref` in `run:`; GitLab MR and commit variables in script lines; Azure PR and branch variables; Jenkins `env.CHANGE_*`, `env.BRANCH_NAME` or `params.*` in a double-quoted `sh` | high | all | inject-title, gitlab-inject, azure-inject, Jenkinsfile-inject (positive); env-safe, azure-hardened, Jenkinsfile-hardened (negative) |
| SK006-R05 | In a step that runs an agent: a secret other than the model key, or a literal credential (shown masked) | high | github | agent-secret (positive); agent-clean (negative) |
| SK006-R06 | `--dangerously-skip-permissions`, `--dangerously-bypass-approvals-and-sandbox`, `--yolo`, `--approval-mode yolo`, `bypassPermissions` or `danger-full-access` | high | all | agent-yolo (positive); agent-clean (negative) |
| SK006-R07 | GitLab: no `tags:` (shared runner); secret-like variable with no protected ref gate | medium | gitlab | gitlab-shared (positive); gitlab-hardened (negative) |

Findings are ordered by file, line and rule id. A comment line is never reported. Output never
shows a secret value: literals are cut to 4 characters plus `****`; secret names are shown.

## Patch

`--patch` emits a zero-context unified diff for edits that cannot change meaning:

- R01 inserts `permissions: contents: read` before `jobs:`, or rewrites `write-all`.
- R02 appends a `# TODO pin to a full commit SHA` comment (the SHA is not resolved).
- R06 removes the flag from the command line.

R03, R04, R05 and R07 need a design decision and are reported without a patch. Apply with
`git apply --unidiff-zero`. The patch only inserts or rewrites whole lines, so indentation and
YAML structure are kept.

## Out of scope

Resolving SHAs against a remote, running pipelines and auditing runners.
