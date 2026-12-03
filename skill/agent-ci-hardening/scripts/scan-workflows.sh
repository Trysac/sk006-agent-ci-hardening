#!/bin/sh
# Lite scan of GitHub Actions workflows for rules R01-R04.
# Usage: scan-workflows.sh <workflow.yml | repo-dir>...
# Prints "RULE file:line message". Exit 0 clean, 1 findings, 2 usage.
set -eu
[ $# -ge 1 ] || { echo "usage: scan-workflows.sh <workflow.yml | repo-dir>..." >&2; exit 2; }
rc=0
scan_one() {
  [ -f "$1" ] || { echo "error: cannot read $1" >&2; exit 2; }
  out=$(LC_ALL=C awk -v file="$1" '
function emit(id, n, msg) { printf "%s %s:%d %s\n", id, file, n, msg }
function inject(s) { return s ~ /\$\{\{[ ]*(github\.event\.|github\.head_ref)/ }
FNR == NR {
  if ($0 ~ /^[ ]*#/) next
  if ($0 ~ /^permissions:/) top = 1
  if ($0 ~ /^jobs:/ && !jobs) jobs = FNR
  if ($0 ~ /^[ ]+permissions:/) anyperm = 1
  if ($0 ~ /pull_request_target/) prt = 1
  next
}
{
  line = $0
  t = line; sub(/^[ ]+/, "", t)
  ind = length(line) - length(t)
  if (t ~ /^#/) next
  if (inrun) {
    if (t == "") next
    if (ind <= runkey) inrun = 0
    else { if (inject(line)) emit("SK006-R04", FNR, "expression from the event is expanded inside a run script"); next }
  }
  if (line ~ /^[ ]*permissions:[ ]*write-all[ ]*$/) emit("SK006-R01", FNR, "permissions write-all gives the token full write access")
  if (match(t, /^(- +)?uses:[ ]*/)) {
    v = substr(t, RLENGTH + 1)
    gsub(/["\047]/, "", v); sub(/[ #].*$/, "", v)
    if (v !~ /^\.\// && v !~ /^docker:\/\//) {
      at = 0
      for (i = length(v); i > 0; i--) if (substr(v, i, 1) == "@") { at = i; break }
      ref = substr(v, at + 1)
      if (at == 0 || length(ref) != 40 || ref ~ /[^0-9a-f]/) emit("SK006-R02", FNR, "action " v " is not pinned to a full commit SHA")
    }
  }
  if (prt && t ~ /^(- +)?(ref|repository):/ && line ~ /(github\.event\.pull_request\.head\.|github\.head_ref|refs\/pull\/)/) emit("SK006-R03", FNR, "pull_request_target checks out code from the pull request")
  if (match(t, /^(- +)?run:[ ]*/)) {
    rest = substr(t, RLENGTH + 1)
    p = t; key = ind
    if (p ~ /^- +/) { sub(/^- +/, "", p); key = ind + length(t) - length(p) }
    if (rest ~ /^[|>]/) { inrun = 1; runkey = key }
    else if (inject(rest)) emit("SK006-R04", FNR, "expression from the event is expanded inside a run script")
  }
}
END {
  if (!top && !anyperm && jobs) emit("SK006-R01", jobs, "no permissions block, so the token keeps the default scopes")
}
' "$1" "$1")
  if [ -n "$out" ]; then printf '%s\n' "$out" | sort -t: -k2,2n; rc=1; fi
}
for a in "$@"; do
  if [ -d "$a" ]; then
    for f in "$a"/.github/workflows/*.yml "$a"/.github/workflows/*.yaml; do
      [ -f "$f" ] && scan_one "$f"
    done
  else
    scan_one "$a"
  fi
done
exit $rc
