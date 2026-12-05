# Project record

## Objective

Scan CI configuration for the risks that appear when coding agents read, edit or run inside pipelines: token permissions, unpinned actions, `pull_request_target` checkouts, untrusted expressions in scripts, secrets and disabled approvals. It reads files only. Deterministic, offline, stdlib-only Go. It never resolves action references against a remote.

## Scope

- In scope: the commands documented in [README.md](../README.md) and [usage.md](usage.md), tested.
- Out of scope: anything that needs dependencies, network or code execution without an accepted ADR.

## Timeline

| Date | Event |
|---|---|
| 2026 | Repository created as a skill utility. |
| 2026-12-05 | Standard gate program and central CI added (ADR 0002). |

## Effort metrics

Measured values only; a value that has not been measured stays "pending measurement".

| Metric | Value |
|---|---|
| Tokens (input / output) | pending measurement |
| Hours (human) | pending measurement |
| Cost (USD) | pending measurement |
