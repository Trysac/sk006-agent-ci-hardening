#!/bin/sh
# Local validation: build, unit + e2e tests, lite skill scripts, determinism.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
bin="$tmp/agent-ci-hardening"

echo "== build and vet"
go build -o "$bin" ./cmd/agent-ci-hardening
go vet ./...
test -z "$(gofmt -l .)" || { echo "gofmt needed" >&2; exit 1; }

echo "== unit and e2e tests"
go test ./... -count=1

echo "== lite skill scripts"
skill=skill/agent-ci-hardening/scripts
for f in $skill/*.sh; do sh -n "$f"; done
sh $skill/scan-workflows.sh testdata/inject-title.yml | grep -q "SK006-R04" || { echo "lite: R04 missing" >&2; exit 1; }
sh $skill/scan-workflows.sh testdata/hardened.yml >/dev/null || { echo "lite: hardened must be clean" >&2; exit 1; }
for f in no-perms tag-pinned prt-checkout inject-title; do
  want=$(sh $skill/scan-workflows.sh testdata/$f.yml | awk '{print $1}' | sort -u | paste -sd, -)
  have=$("$bin" scan testdata/$f.yml --format json | grep '"id"' | sed 's/.*"\(SK006-R0[0-9]\)".*/\1/' | sort -u | paste -sd, -)
  [ "$want" = "$have" ] || { echo "lite and Go differ on $f: $want vs $have" >&2; exit 1; }
done

echo "== determinism"
for f in testdata/inject-title.yml testdata/agent-secret.yml testdata/gitlab-shared.yml; do
  "$bin" scan "$f" --format json --patch > "$tmp/a.json" || true
  "$bin" scan "$f" --format json --patch > "$tmp/b.json" || true
  cmp -s "$tmp/a.json" "$tmp/b.json" || { echo "non-deterministic json for $f" >&2; exit 1; }
  "$bin" scan "$f" > "$tmp/a.md" || true
  "$bin" scan "$f" > "$tmp/b.md" || true
  cmp -s "$tmp/a.md" "$tmp/b.md" || { echo "non-deterministic markdown for $f" >&2; exit 1; }
done

echo "== exit codes"
set +e
"$bin" scan testdata/hardened.yml >/dev/null; [ $? -eq 0 ] || { echo "expected exit 0" >&2; exit 1; }
"$bin" scan testdata/no-perms.yml >/dev/null; [ $? -eq 1 ] || { echo "expected exit 1" >&2; exit 1; }
"$bin" scan testdata/nope.yml >/dev/null 2>&1; [ $? -eq 2 ] || { echo "expected exit 2" >&2; exit 1; }
set -e
echo "check.sh: OK"
