//! History opened on a database that is damaged, or that a wrong clock wrote. It may lose what is
//! damaged; it may not stop the program, hang it, or stop recording.

use history::{History, Key, Limits, Range};
use model::Aggregate;
use rusqlite::{Connection, params};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const T0: u64 = 1_800_000_000;

fn limits() -> Limits {
    Limits {
        raw_s: 7200,
        archives: [(300, 288), (3600, 168), (86_400, 365)],
        hop_window: 60,
        hop_latency_window: 10,
        recent_window_s: 30,
        latency_window_s: 10,
        grace_s: 2,
        settle_s: 2.0,
        wake_delay_s: 10.0,
    }
}

struct Db(PathBuf);

impl Db {
    fn new(name: &str) -> Db {
        let dir = std::env::temp_dir().join(format!("bg-damaged-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Db(dir.join("history.db"))
    }
    fn sql(&self) -> Connection {
        Connection::open(&self.0).unwrap()
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

/// The same numbers every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn int(&mut self) -> i64 {
        let t = T0 as i64;
        let near = t - self.below(400_000) as i64;
        [
            i64::MIN,
            i64::MAX,
            -1,
            0,
            1,
            t,
            t * 2,
            near,
            near,
            near,
            near,
        ][self.below(11)]
    }
    fn real(&mut self) -> Option<f64> {
        let x = [
            f64::INFINITY,
            f64::NEG_INFINITY,
            1e300,
            -1e300,
            0.0,
            -1.0,
            12.5,
            40.0,
            T0 as f64,
        ];
        let i = self.below(10);
        x.get(i).copied()
    }
}

fn probe() -> model::Probe {
    "icmp://1.1.1.1".parse().unwrap()
}

fn record(h: &mut History, at: u64, rtt_ms: Option<f32>) {
    h.record_probe(&model::ProbeResult {
        probe: probe(),
        at,
        rtt_ms,
    });
}

/// A day of one Probe, with hops, a Pause and an Episode.
fn fill(db: &Db) {
    let start = T0 - 90_000;
    let mut h = History::open_at(Some(&db.0), limits(), start as f64, false);
    let trace: model::Probe = "trace://1.1.1.1".parse().unwrap();
    for i in 0..30_000 {
        let at = start + 3 + i * 3;
        record(&mut h, at, Some(12.0 + (i % 40) as f32));
        if i % 100 == 0 {
            h.record_hop(&model::HopResult {
                trace: trace.clone(),
                at,
                ttl: 1 + (i / 100 % 5) as u8,
                addr: Some([10, 0, 0, 1].into()),
                rtt_ms: Some(3.0),
                reached: false,
            });
        }
        if i == 9000 {
            h.begin_pause(at as f64);
            h.end_pause(at as f64 + 2.0);
        }
    }
    h.save_episode("5", T0 - 500, T0 - 400, "{}".into());
    h.close(T0 - 1);
}

/// Everything the Panel, the Verdict and the commands read, then an hour more of measuring.
fn use_all(db: &Db) {
    let mut h = History::open_at(Some(&db.0), limits(), T0 as f64, false);
    let key = Key::Probe(None, probe());
    let read = |h: &History, now: u64| {
        for range in Range::ALL {
            for agg in [
                Aggregate::Avg,
                Aggregate::Max,
                Aggregate::P50,
                Aggregate::P95,
                Aggregate::P99,
            ] {
                let points = h.series(&key, range, now, agg);
                assert!(points.len() < 2000, "{} points in {range:?}", points.len());
            }
            h.probe_keys(range, now);
        }
        h.hops(&"trace://1.1.1.1".parse().unwrap());
        h.now(&probe(), now);
        h.oldest();
        h.stored_episodes();
        h.pauses();
        h.link_changes();
        h.storage();
    };
    read(&h, T0);
    for i in 0..1200 {
        record(&mut h, T0 + 3 + i * 3, Some(20.0));
    }
    read(&h, T0 + 3600);
    // What is measured now shows, whatever came before it.
    let hour = h.series(&key, Range::Hour, T0 + 3600, Aggregate::Avg);
    assert!(
        hour.iter().filter(|p| p.value == Some(20.0)).count() > 200,
        "{} points",
        hour.len()
    );
    let day = h.series(&key, Range::Day, T0 + 3600, Aggregate::Max);
    assert!(
        day.iter()
            .filter(|p| p.at >= T0 && p.value == Some(20.0))
            .count()
            >= 10,
        "{day:?}"
    );
    h.close(T0 + 3601);
    let mut out = Vec::new();
    let names = history::ExportNames {
        interface: &|_| None,
        steps: [300, 3600, 86_400],
    };
    let _ = history::export(
        &db.0,
        &history::Filter::default(),
        history::Format::Csv,
        &names,
        &mut out,
    );
    let _ = history::spans(&db.0, &history::Filter::default());
}

fn within(limit: Duration, name: &str, f: impl FnOnce()) {
    let began = Instant::now();
    f();
    let took = began.elapsed();
    assert!(took < limit, "{name} took {took:?}");
}

#[test]
fn rows_of_nonsense() {
    let full = Db::new("nonsense-full");
    fill(&full);
    for seed in 0..12 {
        let db = Db::new(&format!("nonsense-{seed}"));
        std::fs::copy(&full.0, &db.0).unwrap();
        let mut r = Rng(seed);
        {
            let c = db.sql();
            let keys: Vec<i64> = c
                .prepare("SELECT id FROM key")
                .unwrap()
                .query_map([], |x| x.get(0))
                .unwrap()
                .flatten()
                .collect();
            for i in 0..40 {
                let key = keys[r.below(keys.len())];
                let sk: Vec<u8> = (0..r.below(12))
                    .map(|_| [0, 1, 0x7f, 0x80, 0xff][r.below(5)])
                    .collect();
                let _ = c.execute(
                    "INSERT OR REPLACE INTO row VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![
                        r.below(4) as i64,
                        key,
                        r.int() / 300 * 300,
                        r.int(),
                        r.int(),
                        r.real(),
                        r.real(),
                        r.real(),
                        sk
                    ],
                );
                let _ = c.execute(
                    "INSERT OR REPLACE INTO raw VALUES (?1,?2,?3,?4)",
                    params![key, r.int(), i, r.real()],
                );
                let _ = c.execute(
                    "INSERT OR REPLACE INTO paused VALUES (?1,?2,?3)",
                    params![r.below(4) as i64, r.int(), r.real()],
                );
                let _ = c.execute(
                    "INSERT INTO hop VALUES ('trace://1.1.1.1#latency',?1,?2,'x',?3,?4)",
                    params![r.int(), r.int(), r.real(), r.int()],
                );
                let _ = c.execute(
                    "INSERT INTO link_change VALUES (?1,'nonsense')",
                    params![r.int()],
                );
                let _ = c.execute(
                    "INSERT OR REPLACE INTO episode VALUES (?1,?2,?3,'[')",
                    params![i.to_string(), r.int(), r.int()],
                );
            }
            if seed % 2 == 0 {
                let _ = c.execute(
                    "INSERT OR REPLACE INTO pause VALUES (?1,?2)",
                    params![r.real(), r.real()],
                );
                let _ = c.execute(
                    "INSERT OR REPLACE INTO mark VALUES (1,?1)",
                    params![r.int()],
                );
                let _ = c.execute(
                    "INSERT OR REPLACE INTO cursor VALUES (?1,?2)",
                    params![r.below(3) as i64, r.int()],
                );
            }
        }
        within(Duration::from_secs(20), &format!("seed {seed}"), || {
            use_all(&db)
        });
    }
}

#[test]
fn bytes_of_nonsense() {
    let full = Db::new("bytes-full");
    fill(&full);
    let good = std::fs::read(&full.0).unwrap();
    for seed in 0..24 {
        let db = Db::new(&format!("bytes-{seed}"));
        let mut r = Rng(1000 + seed);
        let mut bytes = good.clone();
        match seed % 4 {
            // A few bytes, a page of zeros as a failed write leaves, a file cut short, and no database at all.
            0 => (0..20).for_each(|_| {
                let i = r.below(bytes.len());
                bytes[i] = r.next() as u8
            }),
            1 => {
                let i = r.below(bytes.len() / 4096) * 4096;
                bytes[i..i + 4096].fill(0)
            }
            2 => bytes.truncate(r.below(good.len())),
            _ => bytes = (0..r.below(9000)).map(|_| r.next() as u8).collect(),
        }
        std::fs::write(&db.0, bytes).unwrap();
        within(Duration::from_secs(20), &format!("seed {seed}"), || {
            use_all(&db)
        });
        // Recording went on, to disk.
        let c = db.sql();
        let kept: i64 = c
            .query_row("SELECT COUNT(*) FROM raw WHERE at > ?1", [T0 as i64], |x| {
                x.get(0)
            })
            .unwrap_or(0);
        assert!(kept > 1000, "seed {seed} kept {kept}");
    }
}

#[test]
fn a_clock_that_was_wrong() {
    // Started in 1970, as with a dead battery, and a year ahead.
    for (name, at) in [("1970", 1000), ("ahead", T0 + 365 * 86_400)] {
        let db = Db::new(name);
        {
            let mut h = History::open_at(Some(&db.0), limits(), at as f64, false);
            for i in 0..1200 {
                record(&mut h, at + 3 + i, Some(9.0));
            }
            h.close(at + 1300);
        }
        within(Duration::from_secs(10), name, || use_all(&db));
    }
}

#[test]
fn a_damaged_file_is_kept_beside_the_new_one() {
    let db = Db::new("aside");
    std::fs::write(&db.0, "not a database, but someone may want it").unwrap();
    History::open_at(Some(&db.0), limits(), T0 as f64, false).close(T0);
    let aside = std::fs::read_to_string(db.0.with_extension("damaged.db")).unwrap();
    assert_eq!(aside, "not a database, but someone may want it");
}

#[test]
fn a_long_absence_loses_no_step() {
    // Ten minutes, two hours into a day, then a month away: A1 keeps a day, A2 a week.
    let db = Db::new("absence");
    let start = T0 / 86_400 * 86_400 - 30 * 86_400 + 7200;
    let mut h = History::open_at(Some(&db.0), limits(), start as f64, false);
    for i in 0..600 {
        record(&mut h, start + 3 + i, Some(7.0));
    }
    h.close(start + 610);
    let mut h = History::open_at(Some(&db.0), limits(), T0 as f64, false);
    record(&mut h, T0 + 3, Some(7.0));
    h.close(T0 + 4);
    // A2 has dropped the hour by now, after A3 took it in.
    let day: i64 = db
        .sql()
        .query_row("SELECT n FROM row WHERE archive = 2", [], |r| r.get(0))
        .unwrap();
    assert_eq!(day, 600);
}
