#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
report_script="$repo_root/scripts/scrydon/upstream-report.sh"
sync_workflow="$repo_root/.github/workflows/scrydon-upstream-sync.yml"
foundation_workflow="$repo_root/.github/workflows/scrydon-fork-foundation.yml"
ledger="$repo_root/.scrydon/patch-ledger.yaml"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

assert_contains() {
  local source_file="$1"
  local expected="$2"
  awk -v expected="$expected" 'index($0, expected) { found = 1 } END { exit !found }' \
    "$source_file" || fail "$source_file does not contain: $expected"
}

assert_not_contains() {
  local source_file="$1"
  local forbidden="$2"
  if awk -v forbidden="$forbidden" 'index($0, forbidden) { found = 1 } END { exit !found }' \
    "$source_file"; then
    fail "$source_file contains forbidden text: $forbidden"
  fi
}

for required_file in "$report_script" "$sync_workflow" "$foundation_workflow" "$ledger"; do
  [[ -f "$required_file" ]] || fail "missing $required_file"
done
[[ -x "$report_script" ]] || fail "$report_script is not executable"

assert_contains "$sync_workflow" "github.repository == 'scrydon/buzz'"
assert_contains "$sync_workflow" "git merge --no-ff --signoff"
assert_contains "$sync_workflow" "upstream/main:refs/heads/upstream-main"
assert_contains "$sync_workflow" "actions: write"
assert_contains "$sync_workflow" "pull-requests: write"
assert_contains "$sync_workflow" "User approval and every downstream gate remain mandatory"
assert_contains "$sync_workflow" "gh workflow run scrydon-fork-foundation.yml"
assert_not_contains "$sync_workflow" "gh pr merge"
assert_not_contains "$sync_workflow" "--auto"
assert_contains "$foundation_workflow" "scripts/test-scrydon-upstream-foundation.sh"
assert_contains "$foundation_workflow" "upstream-report.sh --check"
assert_contains "$ledger" "reviewed_baseline: e8172b5baccd0f4a711f5e19a3bc4313708f1c78"

if awk '/uses: actions\// && $0 !~ /@[0-9a-f]{40}/ { bad = 1 } END { exit bad ? 0 : 1 }' \
  "$sync_workflow" "$foundation_workflow"; then
  fail "Scrydon workflows must pin every GitHub-maintained action to a full commit SHA"
fi

fixture_root="$(mktemp -d)"
trap 'rm -rf "$fixture_root"' EXIT
git -C "$fixture_root" init --quiet
git -C "$fixture_root" config user.name "Scrydon foundation test"
git -C "$fixture_root" config user.email "foundation-test@users.noreply.github.com"

printf 'base\n' >"$fixture_root/README.md"
git -C "$fixture_root" add README.md
git -C "$fixture_root" commit --quiet -m "base"
base_sha="$(git -C "$fixture_root" rev-parse HEAD)"

git -C "$fixture_root" switch --quiet --create upstream
mkdir -p "$fixture_root/migrations" "$fixture_root/crates/buzz-auth/src" \
  "$fixture_root/crates/buzz-provider/src"
printf '%s\n' 'CREATE TABLE fixture (id integer);' >"$fixture_root/migrations/9999_fixture.sql"
printf 'auth change\n' >"$fixture_root/crates/buzz-auth/src/provider.rs"
printf 'provider seam change\n' >"$fixture_root/crates/buzz-provider/src/lib.rs"
git -C "$fixture_root" add migrations crates
git -C "$fixture_root" commit --quiet -m "upstream changes"

git -C "$fixture_root" switch --quiet --create downstream "$base_sha"
printf 'distribution change\n' >"$fixture_root/SCRYDON.md"
git -C "$fixture_root" add SCRYDON.md
git -C "$fixture_root" commit --quiet -m "downstream change"

cat >"$fixture_root/ledger.yaml" <<EOF
schema_version: 1
upstream:
  reviewed_baseline: $base_sha
limits:
  max_downstream_commits: 2
  max_downstream_files: 2
  max_upstream_overlap_files: 1
patches:
  - id: TEST-1
    touched_paths:
      - path: SCRYDON.md
EOF

git -C "$fixture_root" branch baseline "$base_sha"
(
  cd "$fixture_root"
  "$report_script" --check downstream upstream ledger.yaml >report.md
)
assert_contains "$fixture_root/report.md" "New upstream commits | 1"
assert_contains "$fixture_root/report.md" "Downstream patch commits | 1"
assert_contains "$fixture_root/report.md" 'migrations/9999_fixture.sql'
assert_contains "$fixture_root/report.md" 'crates/buzz-auth/src/provider.rs'
assert_contains "$fixture_root/report.md" 'crates/buzz-provider/src/lib.rs'
assert_contains "$fixture_root/report.md" "Ledger coverage | 0 undocumented | 0 | **PASS**"

printf 'not in ledger\n' >"$fixture_root/UNTRACKED_PATCH"
git -C "$fixture_root" add UNTRACKED_PATCH
git -C "$fixture_root" commit --quiet -m "undocumented downstream change"
if (
  cd "$fixture_root"
  "$report_script" --check downstream upstream ledger.yaml >failed-report.md
); then
  fail "patch-budget check accepted an undocumented downstream file"
fi
assert_contains "$fixture_root/failed-report.md" "Ledger coverage | 1 undocumented | 0 | **EXCEEDED**"
assert_contains "$fixture_root/failed-report.md" 'UNTRACKED_PATCH'

echo "PASS: Scrydon fork foundation contracts"
