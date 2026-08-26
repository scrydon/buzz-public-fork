#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "usage: $0 [--check] [downstream-ref] [upstream-ref] [ledger]" >&2
}

check_budget=false
if [[ "${1:-}" == "--check" ]]; then
  check_budget=true
  shift
fi

if (( $# > 3 )); then
  usage
  exit 2
fi

downstream_ref="${1:-origin/main}"
upstream_ref="${2:-upstream/main}"
ledger="${3:-.scrydon/patch-ledger.yaml}"

for required_command in git awk sort comm mktemp; do
  if ! command -v "$required_command" >/dev/null 2>&1; then
    echo "missing required command: $required_command" >&2
    exit 2
  fi
done

git rev-parse --verify "${downstream_ref}^{commit}" >/dev/null
git rev-parse --verify "${upstream_ref}^{commit}" >/dev/null
if [[ ! -f "$ledger" ]]; then
  echo "patch ledger not found: $ledger" >&2
  exit 2
fi

reviewed_baseline="$(awk '$1 == "reviewed_baseline:" { print $2; exit }' "$ledger")"
if [[ -z "$reviewed_baseline" ]]; then
  echo "patch ledger is missing upstream.reviewed_baseline" >&2
  exit 2
fi
git rev-parse --verify "${reviewed_baseline}^{commit}" >/dev/null
if ! git merge-base --is-ancestor "$reviewed_baseline" "$upstream_ref"; then
  echo "reviewed baseline $reviewed_baseline is not an ancestor of $upstream_ref" >&2
  exit 2
fi

report_root="$(mktemp -d)"
trap 'rm -rf "$report_root"' EXIT

merge_base="$(git merge-base "$downstream_ref" "$upstream_ref")"
downstream_sha="$(git rev-parse "$downstream_ref")"
upstream_sha="$(git rev-parse "$upstream_ref")"

git diff --name-only "$merge_base..$upstream_ref" -- | LC_ALL=C sort -u >"$report_root/upstream-files"
git diff --name-only "$merge_base..$downstream_ref" -- | LC_ALL=C sort -u >"$report_root/downstream-files"
comm -12 "$report_root/upstream-files" "$report_root/downstream-files" >"$report_root/overlap-files"
awk '$1 == "-" && $2 == "path:" { print $3 }' "$ledger" | LC_ALL=C sort -u >"$report_root/ledger-files"
comm -23 "$report_root/downstream-files" "$report_root/ledger-files" >"$report_root/undocumented-files"

count_lines() {
  awk 'END { print NR + 0 }' "$1"
}

emit_file_list() {
  local heading="$1"
  local source_file="$2"
  local limit="${3:-40}"
  local total

  total="$(count_lines "$source_file")"
  printf '### %s (%s)\n\n' "$heading" "$total"
  if (( total == 0 )); then
    printf '_None._\n\n'
    return
  fi

  awk -v limit="$limit" 'NR <= limit { print "- `" $0 "`" }' "$source_file"
  if (( total > limit )); then
    printf -- '- _%s additional paths omitted from this summary._\n' "$((total - limit))"
  fi
  printf '\n'
}

emit_matching_paths() {
  local heading="$1"
  local pattern="$2"
  local destination="$3"

  awk -v pattern="$pattern" '$0 ~ pattern { print }' "$report_root/upstream-files" >"$destination"
  emit_file_list "$heading" "$destination" 60
}

upstream_commit_count="$(git rev-list --count "$merge_base..$upstream_ref")"
downstream_commit_count="$(git rev-list --count "$merge_base..$downstream_ref")"
upstream_file_count="$(count_lines "$report_root/upstream-files")"
downstream_file_count="$(count_lines "$report_root/downstream-files")"
overlap_file_count="$(count_lines "$report_root/overlap-files")"
undocumented_file_count="$(count_lines "$report_root/undocumented-files")"

max_downstream_commits="$(awk '$1 == "max_downstream_commits:" { print $2; exit }' "$ledger")"
max_downstream_files="$(awk '$1 == "max_downstream_files:" { print $2; exit }' "$ledger")"
max_overlap_files="$(awk '$1 == "max_upstream_overlap_files:" { print $2; exit }' "$ledger")"
for configured_limit in "$max_downstream_commits" "$max_downstream_files" "$max_overlap_files"; do
  if [[ ! "$configured_limit" =~ ^[0-9]+$ ]]; then
    echo "patch ledger limits must be non-negative integers" >&2
    exit 2
  fi
done

budget_failed=false
commit_budget="PASS"
file_budget="PASS"
overlap_budget="PASS"
ledger_budget="PASS"
if (( downstream_commit_count > max_downstream_commits )); then
  commit_budget="EXCEEDED"
  budget_failed=true
fi
if (( downstream_file_count > max_downstream_files )); then
  file_budget="EXCEEDED"
  budget_failed=true
fi
if (( overlap_file_count > max_overlap_files )); then
  overlap_budget="EXCEEDED"
  budget_failed=true
fi
if (( undocumented_file_count > 0 )); then
  ledger_budget="EXCEEDED"
  budget_failed=true
fi

cat <<EOF
## Scrydon upstream sync report

| Field | Value |
| --- | --- |
| Reviewed baseline | \`$reviewed_baseline\` |
| Merge base | \`$merge_base\` |
| Downstream | \`$downstream_ref\` / \`$downstream_sha\` |
| Upstream | \`$upstream_ref\` / \`$upstream_sha\` |
| New upstream commits | $upstream_commit_count |
| New upstream files | $upstream_file_count |
| Downstream patch commits | $downstream_commit_count |
| Downstream patch files | $downstream_file_count |
| Files changed on both sides | $overlap_file_count |
| Downstream files absent from ledger | $undocumented_file_count |

### Patch budget

| Gate | Current | Limit | Result |
| --- | ---: | ---: | --- |
| Downstream commits | $downstream_commit_count | $max_downstream_commits | **$commit_budget** |
| Downstream files | $downstream_file_count | $max_downstream_files | **$file_budget** |
| Upstream/downstream overlap | $overlap_file_count | $max_overlap_files | **$overlap_budget** |
| Ledger coverage | $undocumented_file_count undocumented | 0 | **$ledger_budget** |

EOF

printf '### Upstream commits\n\n'
if (( upstream_commit_count == 0 )); then
  printf '_None._\n\n'
else
  # The single-quoted Git format intentionally contains literal Markdown backticks.
  # shellcheck disable=SC2016
  git log --no-merges --format='- `%h` %s' "$merge_base..$upstream_ref" -- | awk 'NR <= 100 { print }'
  if (( upstream_commit_count > 100 )); then
    printf -- '- _Commit list truncated; inspect the full range locally._\n'
  fi
  printf '\n'
fi

emit_file_list "Files changed on both sides" "$report_root/overlap-files" 80
emit_file_list "Downstream files absent from the patch ledger" "$report_root/undocumented-files" 80
emit_matching_paths "Migration and persistence changes" '(^|/)(migrations?|schema)(/|\.|$)|\.sql$' "$report_root/migration-files"
emit_matching_paths "Dependency and toolchain changes" '(^|/)(Cargo\.(toml|lock)|package\.json|pnpm-lock\.yaml|pubspec\.(yaml|lock)|hermit\.hcl)$' "$report_root/dependency-files"
emit_matching_paths "Protocol, identity, authorization, and cryptography changes" '(buzz-auth|buzz-provider|handlers/(auth|event|req)|connection\.rs|kind\.rs|nip[-_0-9]*|crypto|signature|SECURITY\.md)' "$report_root/security-files"
emit_matching_paths "Egress, media, network, and deployment changes" '(media|webhook|link.preview|egress|network|Dockerfile|docker|deploy|helm|\.github/workflows)' "$report_root/egress-files"

cat <<'EOF'
### Required reviewer disposition

- [ ] Review every migration and prove expand/contract plus rollback compatibility.
- [ ] Review dependency, license, vulnerability, protocol, identity, auth, crypto, and egress deltas.
- [ ] Resolve every overlap semantically; textual conflict freedom is insufficient.
- [ ] Run upstream CI, Scrydon contract/security tests, migration/restore, browser E2E, load, SBOM, provenance, and air-gap gates.
- [ ] Record the paired `scrydon/buzz` and `scrydon/main` candidate SHAs.
- [ ] Obtain user approval before merge or deployment.
EOF

if [[ "$check_budget" == true && "$budget_failed" == true ]]; then
  exit 1
fi
