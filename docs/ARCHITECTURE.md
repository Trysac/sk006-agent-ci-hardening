# Architecture

## Overview

`agent-ci-hardening` (`sk006`) is a zero-dependency Go command-line tool. Scan CI configuration for the risks that appear when coding agents read, edit or run inside pipelines: token permissions, unpinned actions, `pull_request_target` checkouts, untrusted expressions in scripts, secrets and disabled approvals. It reads files only. Deterministic, offline, stdlib-only Go. It never resolves action references against a remote.

## Components

| Path | Role |
|---|---|
| `cmd/agent-ci-hardening/` | Thin `main` package for the `agent-ci-hardening` binary: passes `os.Args` to the CLI and exits with its code. |
| `internal/scan/` | Package scan finds hardening problems in CI configuration files. |
| `e2e/` | End-to-end tests that drive the CLI over `testdata/` fixtures. |
| `testdata/` | Fixtures for unit and end-to-end tests. |
| `skill/` | Agent skill (`SKILL.md` and helper scripts) that wraps the CLI. |

Rules are identified as `SK006-Rnn`; [rules.md](rules.md) lists them and [usage.md](usage.md) shows
the commands, flags and exit codes.
