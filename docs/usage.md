# Usage

## Command

```
agent-ci-hardening scan <path> [--ci github|gitlab|azure|jenkins|auto] [--format json|md] [--patch]
agent-ci-hardening --version
agent-ci-hardening --help
```

- `<path>` is a directory or a file. In a directory the tool reads `.github/workflows/*.yml`
  and `*.yaml`, `.gitlab-ci.yml`, `azure-pipelines.yml` and `Jenkinsfile`. With no CI file found
  it exits 2.
- `--ci auto` (default) uses every file found. For a single file it guesses from the name:
  `Jenkinsfile*` is Jenkins, a name with `gitlab` is GitLab, with `azure` is Azure, anything else
  is GitHub Actions. An explicit `--ci` forces the type, and in a directory restricts the files.
- `--format md` (default) prints a table, a list of fixes and, with `--patch`, a diff block.
  `--format json` prints `summary`, `findings` and, with `--patch`, a `patch` string.
- `--patch` adds the mechanical fixes as a unified diff. See `docs/rules.md`.

The tool is line based. It does not parse YAML or Groovy, so unusual layouts can hide a finding.
It does not use the network, read the environment or look up what a tag points to.

## JSON shape

```
{ "tool": "agent-ci-hardening", "version": "1.0.0", "files": [...],
  "summary": {"total": 1, "critical": 0, "high": 1, "medium": 0},
  "findings": [{"id": "SK006-R04", "severity": "high", "ci": "github",
                "file": "...", "line": 10, "message": "...", "fix": "..."}] }
```

## Exit codes

0 no findings, 1 findings, 2 unknown command or flag, bad `--ci` or `--format`, missing path,
no CI files, or an unreadable or non UTF-8 file.

## Related repositories

None directly. This repository stands alone.
