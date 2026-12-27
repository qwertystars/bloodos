# Earlier failed warm-only host run receipts (preserved, not retried)

This directory preserves sanitized real receipts from the earlier warm-only
host run of the pre-fix stage (manifest
`8c447b2666ffa2bf93331bc1c15c84faf95333284652ea442ad7040d09a5979d`), plus
its failed `demo.blood`
(`b4001cb45feef3e4f067fb332fd7fcdd242af020c3df1741e67f18ab98360b09`) and
the correction patch
(`f81eb238f056283425e4ab5326078439ea6a1288840b2bd9515162e3415ca7d0`).

It passed `check`, lint (same actual published `unmarked_copy` advice), exact
8 identities, and VM 8/8, then stopped at standalone direct-x64 build rc 1:
`requires provider symbol ... std.Eq_for_Option ...` caused by
`demo.blood` comparing `a.deadline(due) == Option.None`. The corrected owner
demo uses verified explicit `match a.deadline(due) { .None => {},
.Some(_) => need(false)?, }` and passed the single corrected run under
`../warm-only/`.

Sanitization: `run.txt` lane/review tokens only; all other receipt bytes
(including the exact failure line and verbatim scope line) are unchanged.
