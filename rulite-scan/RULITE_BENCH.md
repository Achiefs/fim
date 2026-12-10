# Optional rullite snapshot backend for FIM scan queries — bench report

**Status: experimental adapter crate (`rulite-scan/`), not wired
into the FIM daemon. FIM's SQLite database (rusqlite, `src/db.rs`)
remains the default and the source of truth.**

## What this is

FIM's integrity check repeatedly scans its `files` table. This
crate snapshots that table into
[rullite](https://github.com/AIKitLLC/rul-sqlite) columns and
answers the scan-side queries with columnar kernels:

- **W1 — directory inventory**: FIM runs
  `SELECT * FROM files WHERE path LIKE '<root>%'`
  (`DB::get_file_list`) and compares every stored hash against
  the filesystem. The snapshot assigns path-dictionary codes in
  **sorted path order**, turning the prefix scan into a
  code-range predicate. (Only the database side is measured;
  filesystem hashing is unchanged and excluded.)
- **W2 — whole-table stats**: COUNT / SUM / AVG / MIN / MAX(size).
- **W3 — per-department group-by**: the SQL form needs
  `substr`/`instr` per row; the snapshot derives the top
  directory as a dictionary column at load.
- **W4 — point lookup by path** (control): SQLite has a UNIQUE
  index here and is expected to be strong.

The crate is standalone (its own `Cargo.toml`, rusqlite 0.37 to
match FIM) so the experiment builds in seconds and touches none
of the daemon's code. Wiring it into the daemon behind a config
flag is the follow-up step if the numbers justify it.

## Results (200,000 files, medians of 7, two runs)

Machine: shared sandbox VM, 1.5 vCPU class, other tenants
active. Exact-equality gate **PASS** (W1–W4 vs FIM's own SQL,
including a hash-byte checksum over W1's matched rows) before
any timing, in both runs.

| Workload | SQLite | rullite | Speedup |
|---|---|---|---|
| Snapshot load (one-time) | — | 1177–1317 ms | — |
| W1 prefix inventory (`/srv/data/dept-7/`, ~10k files) | 86–97 ms | 4.9–14.2 ms | **6.9–17.6×** |
| W2 table stats | 96–98 ms | 1.6–1.7 ms | **58–60×** |
| W3 per-dept group-by | 394–403 ms | 3.8–6.0 ms | **66–106×** |
| W4 point lookup | 0.015–0.021 ms | <0.001 ms | **no claim** — both at/below useful timer resolution |

Reading the numbers honestly:

- W4 is included as a control and shows what it should: on a
  single indexed lookup there is nothing to win — both sides are
  effectively instant, and any ratio at this scale is noise.
- The snapshot load (~1.2 s at 200k files) is the price of the
  scan wins; a daemon that snapshots once at startup and then
  runs many integrity scans amortises it, a one-shot scan does
  not. FIM's live monitoring/insert path is untouched either way.
- W1's rullite variance (4.9 vs 14.2 ms across runs) tracks the
  shared VM's contention; the range, not the best run, is the
  claim.

Reproduce: `cd rulite-scan && cargo run --release -- bench --rows 200000`
