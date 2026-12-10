//! fim-rulite-scan — EXPERIMENTAL optional snapshot backend for
//! FIM's file-inventory queries, built on rullite
//! (AIKitLLC/rul-sqlite).
//!
//! FIM's SQLite database (rusqlite, `src/db.rs`) remains the
//! default and the source of truth. This crate snapshots the
//! `files` table into rullite columns and answers the *scan*
//! queries FIM runs during integrity checks:
//!
//!   W1  directory inventory — FIM: `SELECT * FROM files WHERE
//!       path LIKE '<root>%'` (`DB::get_file_list`), then compares
//!       every stored hash against the filesystem.
//!   W2  whole-table inventory stats (count / sum / avg / min /
//!       max of `size`).
//!   W3  per-top-directory counts and size sums.
//!   W4  point lookup by exact path — the control case, where
//!       SQLite's UNIQUE index is expected to be strong; included
//!       so the comparison is honest in both directions.
//!
//! The snapshot's path dictionary assigns codes in SORTED path
//! order, so a `LIKE 'prefix%'` scan becomes a code-range
//! predicate over the size column. Filesystem hashing itself is
//! unchanged and is NOT part of the measured workload — only the
//! database side of the scan is compared.
//!
//! Modes:
//!   bench [--rows N] [--runs K]   synthetic files table, exact
//!                                 gate vs FIM's own SQL, then timing
//!   scan <db-path> <root-prefix>  W1 against a real FIM database

use std::collections::HashMap;
use std::time::Instant;

use rulite_columns::{Dictionary, SplitMix64};
use rulite_kernels::{cmp_ge, cmp_lt, filter_agg_multi, group_by_codes, AggSet, PredSpec};
use rusqlite::{params, Connection};

struct Snapshot {
    n: usize,
    /// path codes, assigned in sorted-path order (see crate docs)
    path_code: Vec<f64>,
    /// sorted distinct paths; index == code
    paths_sorted: Vec<String>,
    path_index: HashMap<String, u32>,
    /// inverse of the sorted-code assignment: code -> row index
    row_of_code: Vec<u32>,
    hash_code: Vec<f64>,
    hash_dict: Dictionary,
    size: Vec<f64>,
    topdir: Vec<f64>,
    topdir_dict: Dictionary,
    ones: Vec<f64>,
}

fn load_snapshot(conn: &Connection) -> rusqlite::Result<Snapshot> {
    let mut stmt = conn.prepare("SELECT path, hash, size FROM files")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<i64>>(2)?,
        ))
    })?;
    let mut raw: Vec<(String, String, i64)> = Vec::new();
    for row in rows {
        let (p, h, s) = row?;
        raw.push((p, h, s.unwrap_or(0)));
    }
    // Sorted-path code assignment: sort row indices by path.
    let mut order: Vec<u32> = (0..raw.len() as u32).collect();
    order.sort_by(|&a, &b| raw[a as usize].0.cmp(&raw[b as usize].0));
    let mut paths_sorted = Vec::with_capacity(raw.len());
    let mut path_index = HashMap::with_capacity(raw.len());
    let mut code_of_row = vec![0u32; raw.len()];
    let mut row_of_code = vec![0u32; raw.len()];
    for (code, &row_idx) in order.iter().enumerate() {
        path_index.insert(raw[row_idx as usize].0.clone(), code as u32);
        paths_sorted.push(raw[row_idx as usize].0.clone());
        code_of_row[row_idx as usize] = code as u32;
        row_of_code[code] = row_idx;
    }
    let mut hash_dict = Dictionary::new();
    let mut topdir_dict = Dictionary::new();
    let mut s = Snapshot {
        n: raw.len(),
        path_code: Vec::with_capacity(raw.len()),
        paths_sorted,
        path_index,
        row_of_code,
        hash_code: Vec::with_capacity(raw.len()),
        hash_dict: Dictionary::new(),
        size: Vec::with_capacity(raw.len()),
        topdir: Vec::with_capacity(raw.len()),
        topdir_dict: Dictionary::new(),
        ones: vec![1.0; raw.len()],
    };
    for (i, (path, hash, size)) in raw.iter().enumerate() {
        s.path_code.push(code_of_row[i] as f64);
        s.hash_code.push(hash_dict.intern(hash) as f64);
        s.size.push(*size as f64);
        let top = path.split('/').nth(3).unwrap_or("");
        s.topdir.push(topdir_dict.intern(top) as f64);
    }
    s.hash_dict = hash_dict;
    s.topdir_dict = topdir_dict;
    Ok(s)
}

/// Code range [lo, hi) covering all paths with the given prefix,
/// via binary search over the sorted dictionary.
fn prefix_range(s: &Snapshot, prefix: &str) -> (f64, f64) {
    let lo = s.paths_sorted.partition_point(|p| p.as_str() < prefix);
    // Successor bound: every string starting with `prefix` sorts
    // before prefix + U+10FFFF, and everything after the prefix
    // block sorts at or after it.
    let mut succ = prefix.to_string();
    succ.push('\u{10FFFF}');
    let hi = s.paths_sorted.partition_point(|p| p.as_str() < succ.as_str());
    (lo as f64, hi as f64)
}

/// W1: count + size sum + hash-byte checksum over a path prefix.
fn w1_rulite(s: &Snapshot, prefix: &str) -> (i64, f64, u64) {
    let (lo, hi) = prefix_range(s, prefix);
    let preds = [
        PredSpec { col: &s.path_code, cmp: cmp_ge, thr: lo },
        PredSpec { col: &s.path_code, cmp: cmp_lt, thr: hi },
    ];
    let agg: AggSet = filter_agg_multi(&preds, &s.size);
    // checksum over matched rows' hash bytes (gate material)
    let idx = rulite_kernels::select_indices(&preds, s.n);
    let mut bytes: u64 = 0;
    for &i in &idx {
        let h = s.hash_dict.value(s.hash_code[i as usize] as u32).unwrap_or("");
        bytes += h.bytes().map(|b| b as u64).sum::<u64>();
    }
    (agg.count, agg.sum, bytes)
}

/// W2: whole-table stats.
fn w2_rulite(s: &Snapshot) -> AggSet {
    filter_agg_multi(&[], &s.size)
}

/// W3: count + size sum per top-level directory.
fn w3_rulite(s: &Snapshot) -> Vec<(String, i64, f64)> {
    group_by_codes(&s.topdir, &s.size)
        .into_iter()
        .map(|(c, n, sum)| (s.topdir_dict.value(c).unwrap_or("?").to_string(), n, sum))
        .collect()
}

/// W4: point lookup — returns (size, hash) for an exact path.
fn w4_rulite(s: &Snapshot, path: &str) -> Option<(f64, String)> {
    let &code = s.path_index.get(path)?;
    let i = s.row_of_code[code as usize] as usize;
    Some((
        s.size[i],
        s.hash_dict.value(s.hash_code[i] as u32).unwrap_or("").to_string(),
    ))
}

fn gen_dataset(conn: &Connection, rows: usize) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS files (id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, \
         hash TEXT NOT NULL, path TEXT NOT NULL UNIQUE, size INTEGER, permissions INTEGER);",
    )?;
    let mut rng = SplitMix64(0xF11D);
    let tx = conn.unchecked_transaction()?;
    {
        let mut ins = tx.prepare(
            "INSERT INTO files (id, timestamp, hash, path, size, permissions) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for i in 0..rows {
            let r = rng.next_u64();
            let dept = r % 20;
            let proj = (r >> 8) % 200;
            let path = format!("/srv/data/dept-{dept}/proj-{proj}/file-{i}.dat");
            let hash = format!("{:016x}{:016x}{:016x}{:016x}", r, r.rotate_left(13), r.rotate_left(29), r ^ 0xA5A5_A5A5_A5A5_A5A5);
            ins.execute(params![
                format!("id-{i}"),
                "2026-01-01T00:00:00Z",
                hash,
                path,
                ((r >> 16) % 1_000_000) as i64,
                0o644
            ])?;
        }
    }
    tx.commit()
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("scan") {
        let conn = Connection::open(&args[2]).expect("open db");
        let snap = load_snapshot(&conn).expect("snapshot");
        let (count, sum, _) = w1_rulite(&snap, &args[3]);
        println!("{{\"files\": {}, \"prefix\": \"{}\", \"count\": {}, \"total_size\": {}}}", snap.n, args[3], count, sum);
        return;
    }
    let mut rows = 200_000usize;
    let mut runs = 7usize;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--rows" => rows = it.next().unwrap().parse().unwrap(),
            "--runs" => runs = it.next().unwrap().parse().unwrap(),
            _ => {}
        }
    }
    let dir = std::env::temp_dir().join(format!("fim-rulite-bench-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("fim.db");
    let _ = std::fs::remove_file(&db_path);
    let conn = Connection::open(&db_path).unwrap();
    let t = Instant::now();
    gen_dataset(&conn, rows).unwrap();
    println!("dataset: {rows} files generated in {:?}", t.elapsed());

    let prefix = "/srv/data/dept-7/";
    // ---------- baseline: FIM's own SQL ----------
    let w1_sql = |conn: &Connection| -> (i64, f64, u64) {
        let mut stmt = conn
            .prepare("SELECT hash, size FROM files WHERE path LIKE ?1")
            .unwrap();
        let rows = stmt
            .query_map([format!("{prefix}%")], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?))
            })
            .unwrap();
        let mut count = 0i64;
        let mut sum = 0f64;
        let mut bytes = 0u64;
        for row in rows {
            let (h, s) = row.unwrap();
            count += 1;
            sum += s.unwrap_or(0) as f64;
            bytes += h.bytes().map(|b| b as u64).sum::<u64>();
        }
        (count, sum, bytes)
    };
    let w2_sql = |conn: &Connection| -> (i64, f64, f64, f64, f64) {
        conn.query_row(
            "SELECT COUNT(*), SUM(size), AVG(size), MIN(size), MAX(size) FROM files",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get::<_, Option<f64>>(1)?.unwrap_or(0.0),
                    r.get::<_, Option<f64>>(2)?.unwrap_or(0.0),
                    r.get::<_, Option<f64>>(3)?.unwrap_or(0.0),
                    r.get::<_, Option<f64>>(4)?.unwrap_or(0.0),
                ))
            },
        )
        .unwrap()
    };
    let w3_sql = |conn: &Connection| -> Vec<(String, i64, f64)> {
        let mut stmt = conn
            .prepare("SELECT substr(path, 11, instr(substr(path, 11), '/') - 1) AS dept, COUNT(*), SUM(size) FROM files GROUP BY dept")
            .unwrap();
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<f64>>(2)?.unwrap_or(0.0),
                ))
            })
            .unwrap();
        let mut out: Vec<_> = rows.map(|r| r.unwrap()).collect();
        out.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.partial_cmp(&b.2).unwrap()));
        out
    };
    let probe_path = {
        let mut stmt = conn.prepare("SELECT path FROM files LIMIT 1 OFFSET 12345").unwrap();
        stmt.query_row([], |r| r.get::<_, String>(0)).unwrap()
    };
    let w4_sql = |conn: &Connection, path: &str| -> (f64, String) {
        conn.query_row("SELECT size, hash FROM files WHERE path = ?1 LIMIT 1", [path], |r| {
            Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0) as f64, r.get::<_, String>(1)?))
        })
        .unwrap()
    };

    // ---------- snapshot ----------
    let t = Instant::now();
    let snap = load_snapshot(&conn).unwrap();
    let load_ms = t.elapsed().as_secs_f64() * 1e3;

    // ================= EXACT-EQUALITY GATE =================
    assert_eq!(w1_sql(&conn), w1_rulite(&snap, prefix), "W1 prefix inventory");
    let b2 = w2_sql(&conn);
    let r2 = w2_rulite(&snap);
    assert_eq!(
        (b2.0, b2.1, b2.2, b2.3, b2.4),
        (r2.count, r2.sum, r2.avg().unwrap(), r2.min.unwrap(), r2.max.unwrap()),
        "W2 stats"
    );
    let mut b3 = w3_sql(&conn);
    let mut r3 = w3_rulite(&snap);
    let by_all = |a: &(String, i64, f64), b: &(String, i64, f64)| {
        a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.partial_cmp(&b.2).unwrap())
    };
    b3.sort_by(by_all);
    r3.sort_by(by_all);
    assert_eq!(b3, r3, "W3 per-dept");
    assert_eq!(w4_sql(&conn, &probe_path), w4_rulite(&snap, &probe_path).unwrap(), "W4 point lookup");
    println!("EXACT-EQUALITY GATE: PASS (W1..W4 vs FIM's own SQL)");

    // ================= TIMING =================
    let time_it = |mut f: Box<dyn FnMut() + '_>| -> f64 {
        f();
        let mut ts = Vec::new();
        for _ in 0..runs {
            let t = Instant::now();
            f();
            ts.push(t.elapsed().as_secs_f64() * 1e3);
        }
        median(ts)
    };
    let out = [
        ("W1 prefix inventory ", time_it(Box::new(|| { w1_sql(&conn); })), time_it(Box::new(|| { w1_rulite(&snap, prefix); }))),
        ("W2 table stats      ", time_it(Box::new(|| { w2_sql(&conn); })), time_it(Box::new(|| { w2_rulite(&snap); }))),
        ("W3 per-dept group-by", time_it(Box::new(|| { w3_sql(&conn); })), time_it(Box::new(|| { w3_rulite(&snap); }))),
        ("W4 point lookup     ", time_it(Box::new(|| { w4_sql(&conn, &probe_path); })), time_it(Box::new(|| { w4_rulite(&snap, &probe_path); }))),
    ];
    println!("\nmedian of {runs} runs, ms (snapshot load excluded):");
    println!("  snapshot load (one-time): {load_ms:9.3}");
    for (name, b, r) in out {
        println!("  {name} SQLite {b:9.3} | rullite {r:9.3} | {:.2}x", b / r);
    }
}
