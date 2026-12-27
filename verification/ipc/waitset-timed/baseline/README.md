# Baseline fixtures (read-only reproduction inputs)

- `review-corrected-pins.json` is a byte-identical preserved copy of
  `.bloodos/work/team-waitset-deadlines-review/corrected/pins.json` used only to
  reproduce stale internal-lane pins against published 905bbda waitset and
  corrected scheduler paths.
- `published-905bbda-waitset-demo.blood` is a byte-identical preserved copy of
  `verification/ipc/waitset/demo.blood` at published commit 905bbda
  (sha256 5dd532df1f1b5f3429efaf30e96a6ce2d6922b87b5f232b8225c8889405a32fa),
  used to reproduce the missing `scheduler.SchedulerError.DeadlineOverflow`
  exhaustive-catch typing failure when paired with corrected scheduler 81b6c3ad.
