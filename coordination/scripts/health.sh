#!/usr/bin/env bash
# Read-only host inspection. Never run a checked-out build or interpret registry
# paths as commands. Use one commit for both file names and register contents.
set -euo pipefail
cd -- "$(git rev-parse --show-toplevel)"
revision=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
registers=(manifest repositories status dependency-graph root-causes \
    temporary-dependencies release-criteria evidence/orchestration/input-profiles)
{
    git ls-tree -rz --name-only "$revision" | jq -Rsc 'split("\u0000") | map(select(length>0)) | INDEX(.)'
    for name in "${registers[@]}"; do
        git show "$revision:coordination/$name.json"
        printf '\n'
    done
} | jq -es --arg revision "$revision" '
    if length != 9 then error("incomplete snapshot") else . end |
    . as [$files,$manifest,$repos,$status,$graph,$causes,$temp,$release,$profiles] |
    def missing: . as $p | $files | has($p) | not;
    def absent_paths: [.. | objects | .path? | strings | select(missing)] | unique;
    ($graph.nodes | INDEX(.id)) as $nodes |
    ([$repos.entries[] | select(.kind=="actual_local") | .path]) as $local |
    ([$files | keys[] | select(test("^components/[^/]+/package\\.blood$"))
        | sub("/package\\.blood$";"")]) as $packages |
    {
      revision: $revision, scope:"tracked paths only; no execution or acceptance",
      recorded_release_decision:$release.current_release_decision,
      profile_base:$profiles.published_git_head,
      profile_generator_missing:(($profiles.generator // "") | missing),
      tracked_python:[$files | keys[] | select(endswith(".py"))],
      missing_manifest_files:([$manifest.artifacts[] | select(.retired_in==null)] | absent_paths),
      retired_manifest_files:[$manifest.artifacts[] | select(.retired_in) | {path,retired_in}],
      unregistered_component_packages:($packages - $local),
      missing_repository_evidence:([$repos.entries[] | select(.kind=="actual_local") | .evidence] | absent_paths),
      missing_local_roots:[$local[] as $p | select($p!="." and
          (any($files[]; .==$p or startswith($p+"/")) | not)) | $p],
      duplicate_nodes:[$graph.nodes | group_by(.id)[] | select(length>1) | .[0].id],
      dangling_edges:[$graph.edges[] | select($nodes[.from]==null or $nodes[.to]==null)],
      components:[$packages[] as $path |
        ($status.component_models[$path|split("/")|last] | if type=="object" then . else {} end) as $record |
        {path:$path, recorded_status:$record.status, node:$record.workstream_node,
         incomplete_index:($record.source_path!=$path or $record.status==null or
            $nodes[$record.workstream_node // ""]==null or
            ($record.tests|length)==0 or ($record.evidence|length)==0),
         missing_test_files:($record.tests | absent_paths),
         missing_evidence_files:($record.evidence | absent_paths)}],
      root_cause_gaps:[$causes.entries[] |
        {id,status, missing_evidence:(.evidence|absent_paths),
         missing_tests:[.tests[]? | select(.path and (.path|missing)) | {path,state}] | unique}
        | select(.missing_evidence!=[] or .missing_tests!=[])],
      missing_dependency_evidence:([$temp.entries[].evidence] | absent_paths)
    }'
