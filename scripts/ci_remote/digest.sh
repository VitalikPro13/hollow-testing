#!/usr/bin/env bash
# Waits for the newest run of a ci_remote.sh run name and prints only what needs reading.
#   bash scripts/ci_remote/digest.sh <run name> [--now]     --now = the state, without waiting
# Exit 0 = green, 1 = not green, 2 = no such run, 3 = still running (--now).
set -euo pipefail
name=${1:?run name}; repo=VitalikPro13/hollow-testing
want=$(git ls-remote "https://github.com/$repo.git" "refs/heads/run/$name" | cut -f1)
[ -n "$want" ] || { echo "digest: no branch run/$name" >&2; exit 2; }
id=
for _ in $(seq 12); do
  id=$(gh run list -R "$repo" --branch "run/$name" --workflow Suite -L 5 --json databaseId,headSha -q ".[] | select(.headSha == \"$want\") | .databaseId" | head -n 1)
  [ -z "$id" ] || break; sleep 5
done
[ -n "$id" ] || { echo "digest: no run for $want yet" >&2; exit 2; }
state() { gh run view "$id" -R "$repo" --json status -q .status || echo unknown; }
if [ "${2:-}" != --now ]; then until [ "$(state)" = completed ]; do sleep 20; done; fi
jobs=$(gh run view "$id" -R "$repo" --json status,conclusion,jobs)
jq -r '"run \(.status) \(.conclusion): " + ([.jobs[] | if .conclusion == "" then .status else .conclusion end] | group_by(.) | map("\(length) \(.[0])") | join(", "))' <<< "$jobs"
echo "https://github.com/$repo/actions/runs/$id"
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
# Whole logs stay beside the work when the caller stands in a worktree with a .team folder.
keep=; [ ! -d .team ] || { keep=$PWD/.team/ci; rm -rf "$keep"; mkdir -p "$keep"; }
jq -r '.jobs[] | select(.conclusion != "" and .conclusion != "skipped") | "\(.databaseId)\t\(.conclusion)\t\(.name)"' <<< "$jobs" > "$dir/jobs"
read_job() { # job end title
  local log=$dir/$1.log
  if ! gh api --allow-escape-sequences "repos/$repo/actions/jobs/$1/logs" > "$dir/$1.raw" 2>/dev/null; then
    echo "--- $3: $2, its log could not be read"; return 0
  fi
  perl -pe 's/^\xEF\xBB\xBF//; s/^\d{4}-\d\d-\d\dT[\d:.]+Z //; s/\e\[[0-9;]*[A-Za-z]//g' "$dir/$1.raw" > "$log"
  [ -z "$keep" ] || cp "$log" "$keep/${3//[^a-zA-Z0-9]/_}.log"
  [ "$2" = success ] || echo "--- $3: $2"
  grep -E '^ +Summary \[|^MUT ' "$log" | sort -u || true
  [ "$2" != success ] || return 0
  # Compiler errors as whole blocks, up to their blank line; then failed tests and panics.
  awk '/^##\[|^$/ { if (on && NF == 0) print ""; on = 0 } /^error/ && !/^error: test run failed/ { on = 1; n++ } on && n <= 60 { print; lines++ } lines > 700 { exit }' "$log"
  grep -E '^ +(FAIL|ABORT|TIMEOUT|SIGABRT|SIGSEGV) \[|❌|panicked at|##\[error\]' "$log" | sed -E 's/^ +(FAIL|ABORT|TIMEOUT|SIGABRT|SIGSEGV) \[[^]]*\]/  \1/' | sort -u | head -80 || true
}
while IFS=$'\t' read -r job end title; do
  case "$end:$title" in success:rust\ *|failure:*|timed_out:*) read_job "$job" "$end" "$title" > "$dir/$job.out" & ;; esac
done < "$dir/jobs"
wait
while IFS=$'\t' read -r job _ _; do [ ! -s "$dir/$job.out" ] || cat "$dir/$job.out"; done < "$dir/jobs"
[ -z "$keep" ] || echo "whole logs: $keep"
[ "$(jq -r .status <<< "$jobs")" = completed ] || exit 3
[ "$(jq -r .conclusion <<< "$jobs")" = success ]
