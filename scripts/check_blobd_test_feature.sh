#!/usr/bin/env bash
# The storage box has a feature for tests, `test-servers`, that lets in everybody. This proves
# that no optimized program can be built with it, which no test of the crate can show: the build
# has to FAIL, and with the crate's own words, so that no other error passes for it.
set -euo pipefail
cd "$(dirname "$0")/../rust/hollow_blobd"
cargo check --release --locked
if out=$(cargo check --release --locked --features test-servers 2>&1); then
  echo "FAIL: an optimized storage box builds with test-servers" >&2
  exit 1
fi
grep -q 'the feature test-servers is for tests' <<<"$out" || { echo "$out" >&2; echo "FAIL: it does not build, and for another reason" >&2; exit 1; }
echo "ok: test-servers does not build optimized"
