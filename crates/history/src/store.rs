//! Where History lives: on disk (`Disk`), or without a database the Archives in memory.

use crate::archive::Row;
use crate::disk::Disk;
use crate::pause::Pause;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// One write of Raw (`Store::write_raw`).
#[cfg_attr(not(feature = "disk"), allow(dead_code))]
pub(crate) struct RawWrite<'a> {
    pub results: &'a [(String, u64, Option<f32>)],
    pub pauses: &'a [Pause],
    /// Hop results by series, a Probe key's id naming the trace and its Link.
    pub hops: &'a [(String, model::HopResult)],
    pub links: &'a [(u64, Option<model::LinkId>)],
    /// Episodes as (rule id, start, end, the Episode as JSON), replacing any of the same rule
    /// and start.
    pub episodes: &'a [(String, u64, u64, String)],
    /// Episodes that ended at or before this go (spec `rules/episodes.md`, Keeping).
    pub episodes_oldest: u64,
    pub oldest: u64,
    pub now: u64,
}

pub(crate) struct Store {
    disk: Option<Disk>,
    /// In-memory Rows, `(archive, key) → m → Row`, when there is no database.
    mem: HashMap<(usize, String), BTreeMap<u64, Row>>,
    mem_paused: [BTreeMap<u64, f64>; 3],
}

impl Store {
    pub fn open(path: Option<&Path>) -> Store {
        Store {
            disk: path.and_then(Disk::open),
            mem: HashMap::new(),
            mem_paused: Default::default(),
        }
    }

    /// Deletes everything recorded; the schema stays.
    pub fn clear(&mut self) {
        if let Some(d) = &mut self.disk {
            d.clear();
        }
    }

    pub fn persistent(&self) -> bool {
        self.disk.is_some()
    }

    /// Raw results with `since < at ≤ until`, by key, in `at` then arrival order.
    pub fn load_raw(&self, since: u64, until: u64) -> Vec<(String, u64, Option<f32>)> {
        self.disk
            .as_ref()
            .map_or_else(Vec::new, |d| d.load_raw(since, until))
    }

    /// Pauses that end after `since` and began by `until`. One still open ends at infinity.
    pub fn load_pauses(&self, since: f64, until: f64) -> Vec<Pause> {
        self.disk
            .as_ref()
            .map_or_else(Vec::new, |d| d.load_pauses(since, until))
    }

    /// Appends one write's worth of Raw in one transaction: results, Pauses, Hop results and
    /// Link changes, plus a mark at `now`, then drops what is older than `oldest`. The mark
    /// says measuring went on even when nothing else is in the write (spec `rules/history.md`,
    /// Raw); only the newest matters, so one row holds it.
    pub fn write_raw(&mut self, w: &RawWrite) {
        if let Some(d) = &mut self.disk {
            d.write_raw(w);
        }
    }

    /// Every stored Episode, as JSON.
    pub fn load_episodes(&self) -> Vec<String> {
        self.disk
            .as_ref()
            .map_or_else(Vec::new, |d| d.load_episodes())
    }

    /// Hop results with `since < at ≤ until`, oldest first, by series (a Probe key's id).
    pub fn load_hops(&self, since: u64, until: u64) -> Vec<(String, model::HopResult)> {
        self.disk
            .as_ref()
            .map_or_else(Vec::new, |d| d.load_hops(since, until))
    }

    /// Link changes by `until`, oldest first.
    pub fn load_link_changes(&self, until: u64) -> Vec<(u64, Option<model::LinkId>)> {
        self.disk
            .as_ref()
            .map_or_else(Vec::new, |d| d.load_link_changes(until))
    }

    /// The newest mark: when measuring was last known to go on.
    pub fn alive(&self) -> Option<u64> {
        self.disk.as_ref()?.alive()
    }

    pub fn cursor(&self, archive: usize) -> Option<u64> {
        self.disk.as_ref()?.cursor(archive)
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
        if let Some(d) = &mut self.disk {
            return d.write_step(archive, m, rows, paused, next);
        }
        for (key, r) in rows {
            self.mem
                .entry((archive, key.clone()))
                .or_default()
                .insert(m, r.clone());
        }
        if paused > 0.0 {
            self.mem_paused[archive].insert(m, paused);
        }
    }

    /// One Archive's Rows in `[from, to)`, by key, each ascending.
    pub fn rows_in(&self, archive: usize, from: u64, to: u64) -> BTreeMap<String, Vec<(u64, Row)>> {
        if let Some(d) = &self.disk {
            return d.rows_in(archive, from, to);
        }
        let mut out: BTreeMap<String, Vec<(u64, Row)>> = BTreeMap::new();
        for ((a, k), rows) in &self.mem {
            if *a == archive {
                let v: Vec<_> = rows.range(from..to).map(|(m, r)| (*m, r.clone())).collect();
                if !v.is_empty() {
                    out.insert(k.clone(), v);
                }
            }
        }
        out
    }

    /// One key's Rows in one Archive from `from` on, ascending.
    pub fn rows(&self, archive: usize, key: &str, from: u64) -> Vec<(u64, Row)> {
        if let Some(d) = &self.disk {
            return d.rows(archive, key, from);
        }
        self.mem
            .get(&(archive, key.to_string()))
            .map(|rows| rows.range(from..).map(|(m, r)| (*m, r.clone())).collect())
            .unwrap_or_default()
    }

    /// The keys with a Row in one Archive from `from` on.
    pub fn names_since(&self, archive: usize, from: u64) -> Vec<String> {
        if let Some(d) = &self.disk {
            return d.names_since(archive, from);
        }
        self.mem
            .iter()
            .filter(|((a, _), rows)| *a == archive && rows.range(from..).next().is_some())
            .map(|((_, k), _)| k.clone())
            .collect()
    }

    /// One Archive's Paused seconds per step from `from` on, ascending.
    pub fn paused(&self, archive: usize, from: u64) -> Vec<(u64, f64)> {
        if let Some(d) = &self.disk {
            return d.paused(archive, from);
        }
        self.mem_paused[archive]
            .range(from..)
            .map(|(m, s)| (*m, *s))
            .collect()
    }

    /// The first step at or after `from` that has a Row or Paused seconds in `archive`.
    pub fn next_step(&self, archive: usize, from: u64) -> Option<u64> {
        if let Some(d) = &self.disk {
            return d.next_step(archive, from);
        }
        let rows = self
            .mem
            .iter()
            .filter(|((a, _), _)| *a == archive)
            .filter_map(|(_, rows)| rows.range(from..).next().map(|r| *r.0));
        let paused = self.mem_paused[archive].range(from..).next().map(|p| *p.0);
        rows.chain(paused).min()
    }

    /// Drops an Archive's Rows and Paused seconds that start before `before`.
    pub fn retain(&mut self, archive: usize, before: u64) {
        if let Some(d) = &mut self.disk {
            return d.retain(archive, before);
        }
        for ((a, _), rows) in self.mem.iter_mut() {
            if *a == archive {
                *rows = rows.split_off(&before);
            }
        }
        self.mem_paused[archive] = self.mem_paused[archive].split_off(&before);
    }

    /// The oldest step any of an Archive's Rows starts at.
    pub fn oldest(&self, archive: usize) -> Option<u64> {
        if let Some(d) = &self.disk {
            return d.oldest(archive);
        }
        self.mem
            .iter()
            .filter(|((a, _), _)| *a == archive)
            .filter_map(|(_, rows)| rows.keys().next().copied())
            .min()
    }

    /// Bytes in use and Rows held, across every Archive.
    pub fn measure(&self) -> Option<(u64, u64)> {
        self.disk.as_ref()?.measure()
    }
}
