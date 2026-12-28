#!/usr/bin/env bash
# Host diagnostic regression: compare immutable trees across gate retirement.
set -euo pipefail
cd -- "$(git rev-parse --show-toplevel)"
query=coordination/scripts/health.sh
bash "$query" 'fc74318^' | jq -e '
  (.tracked_python | index("coordination/scripts/heavy_job.py") != null)
  and (.profile_generator_missing == false)' >/dev/null
bash "$query" 0edc41d | jq -e '
  .profile_generator_missing and .tracked_python==[] and
  (.missing_manifest_files | index("coordination/scripts/heavy_job.py") != null)
  and any(.components[]; .path=="components/keyboard" and .incomplete_index)
  and any(.components[]; .path=="components/elf" and
    (.missing_test_files | index("components/elf/tests/test_extract_fixtures.py") != null))' >/dev/null
if bash "$query" 'HEAD:does-not-exist' >/dev/null 2>&1; then
    echo "invalid revision accepted" >&2
    exit 1
fi
rev=$(git rev-parse HEAD)
report=$(bash "$query" "$rev")
jq -e --arg rev "$rev" '
  .revision==$rev and .tracked_python==[] and .missing_local_roots==[] and
  .missing_manifest_files==[] and .unregistered_component_packages==[] and
  .duplicate_nodes==[] and .dangling_edges==[] and
  any(.components[]; .path=="components/keyboard" and (.incomplete_index|not)) and
  any(.retired_manifest_files[]; .path=="coordination/scripts/heavy_job.py")
' <<<"$report" >/dev/null
while IFS=$'\t' read -r commit path; do
    [[ $commit =~ ^[0-9a-f]{7,64}$ && -n $path ]] || exit 1
    git cat-file -e "$commit^:$path"
    if git cat-file -e "$commit:$path" 2>/dev/null; then
        echo "wrong retirement revision for $path" >&2
        exit 1
    fi
done < <(jq -r '.retired_manifest_files[] | [.retired_in,.path] | @tsv' <<<"$report")
echo "PASS: revision and retirement checks only; see health.sh for open evidence gaps"
