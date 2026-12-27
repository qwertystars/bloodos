# pipe-close-lineage fixture

Tiny isolated deterministic fixture converted from
`.bloodos/work/team-pipe-close-triage/STATUS.md`.

- `input.json` — root(Manage) -> A(Manage, holder alice) -> B(Read, holder bob);
  events: alice closes A (local close), root revokes B (ancestor revoke).
- `expected-current.json` — current frozen `pipe.blood` semantics: close A clears
  B.parent; root revoke(B) returns NotAuthorized, B stays Live.
- `expected-intended.json` — intended lineage-preserving semantics: B.parent
  remains linked; root revoke(B) revokes B (count 1, state Revoked).

Status: UNEXECUTED fixture / expected-state only. No builds, scopes, native
execution, Git writes, worktrees, external scratch, or delegation performed.
Preserve current vs intended policy distinction; do not claim native test pass.
