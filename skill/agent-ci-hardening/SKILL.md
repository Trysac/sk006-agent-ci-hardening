---
name: agent-ci-hardening
description: "Harden CI workflows used by coding agents: GITHUB_TOKEN permissions, action pinning by SHA, pull_request_target risks, untrusted inputs in run steps. Covers GitHub Actions, GitLab CI and Azure Pipelines. Use when an agent edits or runs CI workflows, or before enabling agent-driven pull requests."
metadata:
  version: "1.0.0"
---

# Agent CI hardening (lite)

Review and harden CI workflows that coding agents read, write or run inside. The lite edition checks GitHub Actions against four rules with a small awk script and gives you the fix pattern for each.

## When to use

- "Review this workflow before the agent edits it."
- "Why is pull_request_target dangerous here?"
- "Pin all actions and cut the token permissions."
- "Can an issue title run code in this job?"

It reads files only. It never runs a pipeline, never calls the network and never looks up what a tag points to.

## When NOT to use

- GitLab CI, Azure Pipelines or Jenkins files with the lite edition: the script reads GitHub Actions workflows only, so a clean run on other formats proves nothing.
- Checking whether a pinned SHA or tag is itself compromised: the scan never calls the network; verify the action upstream or with a supply chain tool such as OpenSSF Scorecard.
- Permission rules of the coding agent itself (`.claude/settings.json`): use agent-config-audit.
- Secrets already committed to the repo or stored in CI variables: use a secret scanner such as gitleaks and rotate the values.
- Debugging a failing or slow pipeline: this is a security review, not a CI optimizer; for speed and cost use gitlab-azure-pipelines-optimizer.

## Flow

1. Run the scan: `sh scripts/scan-workflows.sh <repo-dir or workflow.yml>`. Each line is `RULE file:line message`.
2. Read the rule in `references/rules.md` for every finding.
3. Fix in this order: R03 (critical) first, then R04, then R02, then R01.
4. Start from `templates/hardened-workflow.yml` when a workflow is easier to rewrite than to patch.
5. Run the scan again until it exits 0.

## Rules in the lite edition

- R01 no explicit `permissions:` block, or `write-all`.
- R02 action pinned by tag or branch instead of a full commit SHA.
- R03 `pull_request_target` that checks out the pull request code (critical).
- R04 `${{ github.event.* }}` or `github.head_ref` expanded inside a `run:` script.

## Rules of the road

- Pin to the 40 character SHA and keep the human tag in a trailing comment. Look the SHA up yourself, the script does not.
- Give the workflow `contents: read` and widen per job only where a step needs it.
- Pass event data to scripts through `env:` and quote the shell variable.
- Never give an agent step secrets beyond its own model key.

## Limits

Lite covers GitHub Actions and rules R01 to R04. The pro edition adds GitLab CI, Azure Pipelines and Jenkins, rules R05 to R07, generated patches, ten before and after workflows and a report template.
