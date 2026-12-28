//! History's SQLite database (feature `disk`): Raw results and Pauses, the Archives' Rows and
//! Paused seconds, and how far each Archive is written; and what reads it for an export.

use crate::archive::Row;
use crate::pause::Pause;
use crate::sketch::Sketch;
use crate::store::RawWrite;
use crate::{ExportNames, Filter, Format, Key, Span, archive_name};
use model::Aggregate;
use rusqlite::{Connection, params};
use std::collections::BTreeMap;
use std::path::Path;

/// Bumped when the tables change; an older file is dropped rather than migrated (#40: History
/// starts empty when it moves to Raw and Archives).
const SCHEMA: i64 = 2;

pub(crate) struct Disk {
    db: Connection,
    /// Arrival order of Raw results that share an `at`.
    seq: i64,
}

/// Whether SQLite says the file itself is bad, rather than that it can't be read now.
fn is_damage(e: &rusqlite::Error) -> bool {
    use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
    matches!(e.sqlite_error_code(), Some(DatabaseCorrupt | NotADatabase))
}

/// Moves a damaged database out of the way, replacing one moved before.
fn set_aside(path: &Path) -> std::io::Result<()> {
    let with = |p: &Path, end: &str| {
        let mut s = p.as_os_str().to_owned();
        s.push(end);
        std::path::PathBuf::from(s)
    };
    let aside = path.with_extension("damaged.db");
    std::fs::rename(path, &aside)?;
    // Its log is of no use to a new file, which would try to replay it.
    for end in ["-wal", "-shm"] {
        let _ = std::fs::rename(with(path, end), with(&aside, end));
    }
    Ok(())
}

impl Disk {
    /// A damaged file is set aside and a new one started, or nothing would be saved again.
    pub fn open(p: &Path) -> Option<Disk> {
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).ok()?;
        }
        let db = match Self::connect(p) {
            Err(e) if is_damage(&e) => {
                set_aside(p).ok()?;
                Self::connect(p).ok()?
            }
            c => c.ok()?,
        };
        let seq = db
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM raw", [], |r| r.get(0))
            .unwrap_or(0);
        Some(Disk { db, seq })
    }

    fn connect(path: &Path) -> rusqlite::Result<Connection> {
        let c = Connection::open(path)?;
        let version: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version < SCHEMA {
            c.execute_batch(
                "DROP TABLE IF EXISTS minute; DROP TABLE IF EXISTS recent;
                     DROP TABLE IF EXISTS rollup; DROP TABLE IF EXISTS key;",
            )?;
        }
        // NORMAL: a commit survives a crash or kill; power loss costs at most the last few
        // (win research 07 §5).
        c.execute_batch(&format!(
                "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=NORMAL;
                 CREATE TABLE IF NOT EXISTS key (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
                 CREATE TABLE IF NOT EXISTS raw (
                   key INTEGER NOT NULL, at INTEGER NOT NULL, seq INTEGER NOT NULL, v REAL,
                   PRIMARY KEY (key, at, seq)) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS pause (begin REAL PRIMARY KEY, end REAL NOT NULL);
                 CREATE TABLE IF NOT EXISTS row (
                   archive INTEGER NOT NULL, key INTEGER NOT NULL, m INTEGER NOT NULL,
                   n INTEGER NOT NULL, lost INTEGER NOT NULL,
                   sum REAL, min REAL, max REAL, sk BLOB NOT NULL,
                   PRIMARY KEY (archive, key, m)) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS paused (
                   archive INTEGER NOT NULL, m INTEGER NOT NULL, secs REAL NOT NULL,
                   PRIMARY KEY (archive, m)) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS cursor (archive INTEGER PRIMARY KEY, m INTEGER NOT NULL);
                 CREATE TABLE IF NOT EXISTS mark (one INTEGER PRIMARY KEY CHECK (one = 1), at INTEGER NOT NULL);
                 CREATE TABLE IF NOT EXISTS hop (
                   series TEXT NOT NULL, at INTEGER NOT NULL, ttl INTEGER NOT NULL,
                   addr TEXT, rtt REAL, reached INTEGER NOT NULL);
                 CREATE INDEX IF NOT EXISTS hop_at ON hop (at);
                 CREATE TABLE IF NOT EXISTS link_change (at INTEGER NOT NULL, link TEXT);
                 CREATE TABLE IF NOT EXISTS episode (
                   rule TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER NOT NULL,
                   body TEXT NOT NULL, PRIMARY KEY (rule, start)) WITHOUT ROWID;
                 PRAGMA user_version = {SCHEMA};"
            ))
            ?;
        // Damage past the first page shows only when it is read, and a write then fails for good.
        let check: String = c.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        if check != "ok" {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
                Some(check),
            ));
        }
        Ok(c)
    }

    /// Deletes everything recorded; the schema stays.
    pub fn clear(&mut self) {
        let db = &mut self.db;
        let Ok(tx) = db.transaction() else { return };
        for t in [
            "raw",
            "pause",
            "row",
            "paused",
            "cursor",
            "mark",
            "hop",
            "link_change",
            "episode",
        ] {
            let _ = tx.execute(&format!("DELETE FROM {t}"), []);
        }
        let _ = tx.commit();
    }

    /// Raw results with `since < at ≤ until`, by key, in `at` then arrival order.
    pub fn load_raw(&self, since: u64, until: u64) -> Vec<(String, u64, Option<f32>)> {
        let c = &self.db;
        c.prepare(
            "SELECT k.name, r.at, r.v FROM raw r JOIN key k ON k.id = r.key
             WHERE r.at > ?1 AND r.at <= ?2 ORDER BY r.at, r.seq",
        )
        .and_then(|mut s| {
            s.query_map(params![since as i64, until as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, Option<f64>>(2)?.map(|v| v as f32),
                ))
            })
            .map(|rows| {
                rows.flatten()
                    .filter(|r: &(_, _, Option<f32>)| r.2.is_none_or(f32::is_finite))
                    .collect()
            })
        })
        .unwrap_or_default()
    }

    /// Pauses that end after `since` and began by `until`. One still open ends at infinity.
    pub fn load_pauses(&self, since: f64, until: f64) -> Vec<Pause> {
        let c = &self.db;
        c.prepare(
            "SELECT begin, end FROM pause
             WHERE end > ?1 AND begin >= 0 AND begin <= ?2 AND end > begin
               AND (end <= ?2 OR end = 9e999) ORDER BY begin",
        )
        .and_then(|mut s| {
            s.query_map(params![since, until], |r| {
                Ok(Pause {
                    begin: r.get(0)?,
                    end: r.get(1)?,
                })
            })
            .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default()
    }

    /// Appends one write's worth of Raw in one transaction: results, Pauses, Hop results and
    /// Link changes, plus a mark at `now`, then drops what is older than `oldest`. The mark
    /// says measuring went on even when nothing else is in the write (spec `rules/history.md`,
    /// Raw); only the newest matters, so one row holds it.
    pub fn write_raw(&mut self, w: &RawWrite) {
        let c = &mut self.db;
        let Ok(tx) = c.transaction() else { return };
        let _ = tx.execute(
            "INSERT OR REPLACE INTO mark VALUES (1, ?1)",
            params![w.now as i64],
        );
        for (key, at, v) in w.results {
            self.seq += 1;
            let _ = tx.execute("INSERT OR IGNORE INTO key (name) VALUES (?1)", params![key]);
            let _ = tx.execute(
                "INSERT OR IGNORE INTO raw SELECT id, ?2, ?3, ?4 FROM key WHERE name = ?1",
                params![key, *at as i64, self.seq, v.map(f64::from)],
            );
        }
        for p in w.pauses {
            let _ = tx.execute(
                "INSERT OR REPLACE INTO pause VALUES (?1, ?2)",
                params![p.begin, p.end],
            );
        }
        for (series, h) in w.hops {
            let _ = tx.execute(
                "INSERT INTO hop VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    series,
                    h.at as i64,
                    h.ttl as i64,
                    h.addr.map(|a| a.to_string()),
                    h.rtt_ms.map(f64::from),
                    h.reached as i64
                ],
            );
        }
        for (at, link) in w.links {
            let _ = tx.execute(
                "INSERT INTO link_change VALUES (?1, ?2)",
                params![*at as i64, link.as_ref().map(|l| l.to_string())],
            );
        }
        for (rule, start, end, body) in w.episodes {
            let _ = tx.execute(
                "INSERT OR REPLACE INTO episode VALUES (?1, ?2, ?3, ?4)",
                params![rule, *start as i64, *end as i64, body],
            );
        }
        let _ = tx.execute(
            "DELETE FROM episode WHERE end <= ?1",
            params![w.episodes_oldest as i64],
        );
        let oldest = w.oldest as i64;
        let _ = tx.execute("DELETE FROM raw WHERE at <= ?1", params![oldest]);
        let _ = tx.execute("DELETE FROM pause WHERE end <= ?1", params![oldest as f64]);
        let _ = tx.execute("DELETE FROM hop WHERE at <= ?1", params![oldest]);
        // Keep the change that set the oldest Raw's Link.
        let _ = tx.execute(
            "DELETE FROM link_change WHERE at < (SELECT MAX(at) FROM link_change WHERE at <= ?1)",
            params![oldest],
        );
        let _ = tx.commit();
    }

    /// Every stored Episode, as JSON.
    pub fn load_episodes(&self) -> Vec<String> {
        let c = &self.db;
        let Ok(mut q) = c.prepare("SELECT body FROM episode ORDER BY start, rule") else {
            return vec![];
        };
        q.query_map([], |r| r.get(0))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    /// Hop results with `since < at ≤ until`, oldest first, by series (a Probe key's id).
    pub fn load_hops(&self, since: u64, until: u64) -> Vec<(String, model::HopResult)> {
        let c = &self.db;
        c.prepare(
            "SELECT series, at, ttl, addr, rtt, reached FROM hop
             WHERE at > ?1 AND at <= ?2 AND ttl BETWEEN 1 AND 255 ORDER BY at, rowid",
        )
        .and_then(|mut s| {
            s.query_map(params![since as i64, until as i64], |r| {
                let addr: Option<String> = r.get(3)?;
                Ok((
                    r.get::<_, String>(0)?,
                    model::HopResult {
                        trace: model::Probe::trace(model::Target::Gateway),
                        at: r.get::<_, i64>(1)? as u64,
                        ttl: r.get::<_, i64>(2)? as u8,
                        addr: addr.and_then(|a| a.parse().ok()),
                        rtt_ms: r.get::<_, Option<f64>>(4)?.map(|v| v as f32),
                        reached: r.get::<_, i64>(5)? != 0,
                    },
                ))
            })
            .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default()
    }

    /// Link changes by `until`, oldest first.
    pub fn load_link_changes(&self, until: u64) -> Vec<(u64, Option<model::LinkId>)> {
        let c = &self.db;
        c.prepare("SELECT at, link FROM link_change WHERE at BETWEEN 0 AND ?1 ORDER BY at, rowid")
            .and_then(|mut s| {
                s.query_map(params![until as i64], |r| {
                    let link: Option<String> = r.get(1)?;
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        link.and_then(|l| l.parse().ok()),
                    ))
                })
                .map(|rows| rows.flatten().collect())
            })
            .unwrap_or_default()
    }

    /// The newest mark: when measuring was last known to go on.
    pub fn alive(&self) -> Option<u64> {
        let c = &self.db;
        c.query_row("SELECT at FROM mark WHERE one = 1", [], |r| {
            r.get::<_, i64>(0)
        })
        .ok()
        .and_then(|at| at.try_into().ok())
    }

    pub fn cursor(&self, archive: usize) -> Option<u64> {
        let c = &self.db;
        c.query_row(
            "SELECT m FROM cursor WHERE archive = ?1",
            params![archive as i64],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .and_then(|m| m.try_into().ok())
    }

    /// Writes one step of one Archive: its Rows, its Paused seconds, and the cursor past it.
    pub fn write_step(
        &mut self,
        archive: usize,
        m: u64,
        rows: &[(String, Row)],
        paused: f64,
        next: u64,
    ) {
        let c = &mut self.db;
        let Ok(tx) = c.transaction() else { return };
        for (key, r) in rows {
            let _ = tx.execute("INSERT OR IGNORE INTO key (name) VALUES (?1)", params![key]);
            let some = |v: f64| (r.n > 0).then_some(v);
            let _ = tx.execute(
                "INSERT OR REPLACE INTO row SELECT ?1, id, ?3, ?4, ?5, ?6, ?7, ?8, ?9
                     FROM key WHERE name = ?2",
                params![
                    archive as i64,
                    key,
                    m as i64,
                    r.n as i64,
                    r.lost as i64,
                    some(r.sum),
                    some(r.min),
                    some(r.max),
                    r.sketch.encode()
                ],
            );
        }
        if paused > 0.0 {
            let _ = tx.execute(
                "INSERT OR REPLACE INTO paused VALUES (?1, ?2, ?3)",
                params![archive as i64, m as i64, paused],
            );
        }
        let _ = tx.execute(
            "INSERT OR REPLACE INTO cursor VALUES (?1, ?2)",
            params![archive as i64, next as i64],
        );
        let _ = tx.commit();
    }

    /// One Archive's Rows in `[from, to)`, by key, each ascending.
    pub fn rows_in(&self, archive: usize, from: u64, to: u64) -> BTreeMap<String, Vec<(u64, Row)>> {
        let mut out: BTreeMap<String, Vec<(u64, Row)>> = BTreeMap::new();
        let c = &self.db;
        let rows = c
            .prepare_cached(
                "SELECT k.name, r.m, r.n, r.lost, r.sum, r.min, r.max, r.sk FROM row r
                         JOIN key k ON k.id = r.key
                         WHERE r.archive = ?1 AND r.m >= ?2 AND r.m < ?3 ORDER BY r.m",
            )
            .and_then(|mut s| {
                s.query_map(params![archive as i64, from as i64, to as i64], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)? as u64,
                        row(r, 2)?,
                    ))
                })
                .map(|rows| rows.flatten().collect::<Vec<_>>())
            })
            .unwrap_or_default();
        for (k, m, r) in rows {
            out.entry(k).or_default().push((m, r));
        }
        out
    }

    /// One key's Rows in one Archive from `from` on, ascending.
    pub fn rows(&self, archive: usize, key: &str, from: u64) -> Vec<(u64, Row)> {
        let c = &self.db;
        c.prepare_cached(
            "SELECT r.m, r.n, r.lost, r.sum, r.min, r.max, r.sk FROM row r
                     JOIN key k ON k.id = r.key
                     WHERE r.archive = ?1 AND k.name = ?2 AND r.m >= ?3 ORDER BY r.m",
        )
        .and_then(|mut s| {
            s.query_map(params![archive as i64, key, from as i64], |r| {
                Ok((r.get::<_, i64>(0)? as u64, row(r, 1)?))
            })
            .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default()
    }

    /// The keys with a Row in one Archive from `from` on.
    pub fn names_since(&self, archive: usize, from: u64) -> Vec<String> {
        let c = &self.db;
        c.prepare_cached(
            "SELECT DISTINCT k.name FROM row r JOIN key k ON k.id = r.key
                     WHERE r.archive = ?1 AND r.m >= ?2",
        )
        .and_then(|mut s| {
            s.query_map(params![archive as i64, from as i64], |r| r.get(0))
                .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default()
    }

    /// One Archive's Paused seconds per step from `from` on, ascending.
    pub fn paused(&self, archive: usize, from: u64) -> Vec<(u64, f64)> {
        let c = &self.db;
        c.prepare_cached("SELECT m, secs FROM paused WHERE archive = ?1 AND m >= ?2 ORDER BY m")
            .and_then(|mut s| {
                s.query_map(params![archive as i64, from as i64], |r| {
                    Ok((r.get::<_, i64>(0)? as u64, r.get::<_, f64>(1)?))
                })
                .map(|rows| {
                    // No step is longer than a day.
                    rows.flatten()
                        .filter(|p: &(u64, f64)| (0.0..=86_400.0).contains(&p.1))
                        .collect()
                })
            })
            .unwrap_or_default()
    }

    /// The first step at or after `from` that has a Row or Paused seconds in `archive`.
    pub fn next_step(&self, archive: usize, from: u64) -> Option<u64> {
        let c = &self.db;
        c.query_row(
            "SELECT MIN(m) FROM (SELECT MIN(m) AS m FROM row WHERE archive = ?1 AND m >= ?2
                     UNION ALL SELECT MIN(m) FROM paused WHERE archive = ?1 AND m >= ?2)",
            params![archive as i64, from as i64],
            |r| r.get::<_, Option<i64>>(0),
        )
        .ok()
        .flatten()
        .map(|m| m as u64)
    }

    /// Drops an Archive's Rows and Paused seconds that start before `before`.
    pub fn retain(&mut self, archive: usize, before: u64) {
        let c = &self.db;
        let _ = c.execute(
            "DELETE FROM row WHERE archive = ?1 AND m < ?2",
            params![archive as i64, before as i64],
        );
        let _ = c.execute(
            "DELETE FROM paused WHERE archive = ?1 AND m < ?2",
            params![archive as i64, before as i64],
        );
    }

    /// The oldest step any of an Archive's Rows starts at.
    pub fn oldest(&self, archive: usize) -> Option<u64> {
        let c = &self.db;
        c.query_row(
            "SELECT MIN(m) FROM row WHERE archive = ?1 AND m >= 0",
            params![archive as i64],
            |r| r.get::<_, Option<i64>>(0),
        )
        .ok()
        .flatten()
        .map(|m| m as u64)
    }

    /// Bytes in use and Rows held, across every Archive.
    pub fn measure(&self) -> Option<(u64, u64)> {
        let c = &self.db;
        let one = |sql: &str| c.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0) as u64;
        Some((
            one("PRAGMA page_count").saturating_sub(one("PRAGMA freelist_count"))
                * one("PRAGMA page_size"),
            one("SELECT COUNT(*) FROM row"),
        ))
    }
}

/// A Row from columns `n, lost, sum, min, max, sk` starting at `i`; an error when it holds what
/// no Row can (`Row::is_sound`).
fn row(r: &rusqlite::Row, i: usize) -> rusqlite::Result<Row> {
    let sk: Vec<u8> = r.get(i + 5)?;
    let row = Row {
        n: r.get::<_, i64>(i)? as u64,
        lost: r.get::<_, i64>(i + 1)? as u64,
        sum: r.get::<_, Option<f64>>(i + 2)?.unwrap_or(0.0),
        min: r.get::<_, Option<f64>>(i + 3)?.unwrap_or(f64::INFINITY),
        max: r.get::<_, Option<f64>>(i + 4)?.unwrap_or(f64::NEG_INFINITY),
        sketch: Sketch::decode(&sk).unwrap_or_default(),
    };
    if row.is_sound() {
        Ok(row)
    } else {
        Err(rusqlite::Error::IntegralValueOutOfRange(i, row.n as i64))
    }
}

/// Every stored Row `filter` admits as an Export Row (spec `rules/records.md`), in key,
/// interface, gateway, archive and start order. Reads through its own read-only connection
/// so it never waits on the writer (WAL). Returns how many Rows it wrote.
pub fn export(
    db: &Path,
    filter: &Filter,
    format: Format,
    names: &ExportNames,
    out: &mut dyn std::io::Write,
) -> std::io::Result<u64> {
    use std::io::Write;
    let err = |e: rusqlite::Error| std::io::Error::other(e);
    let c =
        Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(err)?;
    let mut stmt = c
        .prepare(
            "SELECT k.name, r.archive, r.m, r.n, r.lost, r.sum, r.min, r.max, r.sk FROM row r
             JOIN key k ON k.id = r.key
             WHERE r.m >= ?1 AND r.m <= ?2 AND (?3 < 0 OR r.archive = ?3)",
        )
        .map_err(err)?;
    let mut rows = stmt
        .query(rusqlite::params![
            filter.since.unwrap_or(0) as i64,
            filter.until.map_or(i64::MAX, |u| u as i64),
            filter.archive.map_or(-1, |a| a as i64),
        ])
        .map_err(err)?;
    let mut out_rows = Vec::new();
    while let Some(r) = rows.next().map_err(err)? {
        let name: String = r.get(0).map_err(err)?;
        // Rows written before a key's naming changed can't be named; they are left out.
        let Some(key) = Key::from_id(&name) else {
            continue;
        };
        let (series, link, network) = match &key {
            Key::Metric(m) => (format!("{}#{}", m.url(), m.series()), None, false),
            Key::Probe(l, p) => (format!("{p}#latency"), l.as_ref(), true),
            Key::LinkMetric(l, m) => (format!("{}#{}", m.url(), m.series()), Some(l), false),
        };
        if !filter.names(&series) {
            continue;
        }
        let Ok(m) = row(r, 3) else {
            continue;
        };
        let archive = r.get::<_, i64>(1).map_err(err)? as usize;
        out_rows.push(records::Row {
            key: series,
            interface: link
                .map(|l| (names.interface)(l.luid).unwrap_or_else(|| format!("{:016x}", l.luid))),
            gateway: link.and_then(|l| l.gateway).map(|g| g.to_string()),
            archive: archive_name(archive).into(),
            start: r.get::<_, i64>(2).map_err(err)? as u64,
            step_s: names.steps.get(archive).copied().unwrap_or(0),
            n: m.n,
            lost: network.then_some(m.lost),
            sum: m.sum,
            min: m.min,
            max: m.max,
            avg: m.value(Aggregate::Avg),
            p50: m.value(Aggregate::P50),
            p95: m.value(Aggregate::P95),
            p99: m.value(Aggregate::P99),
        });
    }
    out_rows.sort_by(|a, b| {
        (&a.key, &a.interface, &a.gateway, &a.archive, a.start).cmp(&(
            &b.key,
            &b.interface,
            &b.gateway,
            &b.archive,
            b.start,
        ))
    });
    let mut w = std::io::BufWriter::new(out);
    if format == Format::Csv {
        writeln!(w, "{}", records::ROW_COLUMNS.join(","))?;
    }
    for r in &out_rows {
        match format {
            Format::Csv => w.write_all(r.csv().as_bytes())?,
            Format::Jsonl => writeln!(w, "{}", r.json())?,
        }
    }
    w.flush()?;
    Ok(out_rows.len() as u64)
}

/// What History holds, per series and archive, within `filter`.
pub fn spans(db: &Path, filter: &Filter) -> std::io::Result<Vec<Span>> {
    let err = |e: rusqlite::Error| std::io::Error::other(e);
    let c =
        Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(err)?;
    let mut stmt = c
        .prepare(
            "SELECT k.name, r.archive, MIN(r.m), MAX(r.m), COUNT(*) FROM row r
             JOIN key k ON k.id = r.key
             WHERE r.m >= ?1 AND r.m <= ?2 AND (?3 < 0 OR r.archive = ?3)
             GROUP BY k.name, r.archive ORDER BY k.name, r.archive",
        )
        .map_err(err)?;
    let rows = stmt
        .query_map(
            rusqlite::params![
                filter.since.unwrap_or(0) as i64,
                filter.until.map_or(i64::MAX, |u| u as i64),
                filter.archive.map_or(-1, |a| a as i64),
            ],
            |r| {
                Ok(Span {
                    series: r.get(0)?,
                    archive: archive_name(r.get::<_, i64>(1)? as usize),
                    first: r.get::<_, i64>(2)? as u64,
                    last: r.get::<_, i64>(3)? as u64,
                    rows: r.get::<_, i64>(4)? as u64,
                })
            },
        )
        .map_err(err)?;
    let mut out = Vec::new();
    for s in rows {
        let s = s.map_err(err)?;
        if filter.names(&s.series) {
            out.push(s);
        }
    }
    Ok(out)
}
