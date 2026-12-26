# sk006-agent-ci-hardening

Scan CI configuration for the risks that appear when coding agents read, edit or run inside
pipelines: token permissions, unpinned actions, `pull_request_target` checkouts, untrusted
expressions in scripts, secrets and disabled approvals. It reads files only. Deterministic,
offline, stdlib-only Go. It never resolves action references against a remote.

## Install

```
go install github.com/Trysac/sk006-agent-ci-hardening/cmd/agent-ci-hardening@latest
# or from a clone
go build -o agent-ci-hardening ./cmd/agent-ci-hardening
```

## Use it in an agent

The skill is the folder `skill/agent-ci-hardening/`. Copy it to where your agent looks for skills; for Claude Code:

```sh
git clone --depth 1 https://github.com/Trysac/sk006-agent-ci-hardening.git
mkdir -p ~/.claude/skills
cp -r sk006-agent-ci-hardening/skill/agent-ci-hardening ~/.claude/skills/
```

Start a new session and ask for the task ("Review this workflow before the agent edits it.") or call it by name: `/agent-ci-hardening`.

## Usage

```
agent-ci-hardening scan <path> [--ci github|gitlab|azure|jenkins|auto] [--format json|md] [--patch]
```

`<path>` is a repository directory or one file. A directory is searched for
`.github/workflows/*.yml`, `.gitlab-ci.yml`, `azure-pipelines.yml` and `Jenkinsfile`.
`--patch` adds a unified diff with the mechanical fixes.

```
$ agent-ci-hardening scan testdata/prt-checkout.yml
| Rule | Severity | Location | Problem |
|---|---|---|---|
| SK006-R03 | critical | testdata/prt-checkout.yml:12 | pull_request_target checks out code from the pull request |
```

## Exit codes

0 no findings, 1 findings, 2 input or usage error (including a path with no CI files).

## Rules

R01 no explicit permissions or write-all. R02 action not pinned to a SHA. R03
pull_request_target with PR checkout (critical). R04 event expression in a script. R05 secret
exposed to an agent step. R06 agent with approvals disabled. R07 GitLab shared runner or
unprotected variables. Details in `docs/rules.md`.

## Skill

`skill/agent-ci-hardening/` is the free Agensi skill: GitHub Actions rules R01 to R04 with an
awk script and fix patterns. The paid edition adds GitLab, Azure and Jenkins, patches, ten
before and after workflows and a report template.

## Check

```
sh scripts/check.sh
```

Docs: `docs/usage.md`, `docs/rules.md`, `docs/process-log.md`. License: see `LICENSE`.
