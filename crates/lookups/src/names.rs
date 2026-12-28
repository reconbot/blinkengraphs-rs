//! The hostnames under a domain that public certificates name (spec `rules/certificate-names.md`).
//! The index came over the internet, so every count and length is checked before it is used.

use crate::{Day, each};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::Read,
    ops::{Bound, Range},
};

/// A name, reversed: see [`key`].
type Key = Vec<u8>;

/// Reads a file of the index: the bytes in the range, or as many of them as there are, and all of
/// it without one.
pub type Fetch<'a> = dyn Fn(&str, Option<Range<u64>>) -> Option<Vec<u8>> + Sync + 'a;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CertificateName {
    pub name: String,
    /// Empty where the issuer gives none.
    pub organization: String,
    pub issuer: String,
    pub created: Day,
    pub expires: Day,
}

impl CertificateName {
    /// The day it was seen, where that is all that is known of it: its certificate wasn't read.
    pub fn seen(&self) -> Option<Day> {
        (self.created == Day::since_1970(0)).then_some(self.expires)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CertificateNames {
    /// In the order of their labels from the right, so a name comes before those under it.
    pub names: Vec<CertificateName>,
    /// Whether there are names after the last one here.
    pub more: bool,
}

/// `blocks` is the most to open in one file: up to 1,024 names in each. `None` when a file can't
/// be had, or is damaged.
pub fn search(domain: &str, blocks: usize, fetch: &Fetch) -> Option<CertificateNames> {
    #[derive(Deserialize)]
    struct Current {
        indexes: Vec<Listed>,
    }
    #[derive(Deserialize)]
    struct Listed {
        path: String,
    }
    let domain = key(domain)?;
    let current: Current = serde_json::from_slice(&fetch("current.json", None)?).ok()?;
    if current.indexes.len() > FILES_MAX {
        return None;
    }
    let found = each(&current.indexes, |file| {
        let read = |range| fetch(&file.path, Some(range));
        search_one(&read, &domain, blocks.max(1))
    });
    let found: Option<Vec<Found>> = found.into_iter().collect();
    let found = found?;
    // A name past where one file was cut could have a newer certificate in what wasn't read.
    let cut = found.iter().filter_map(|f| f.cut.clone()).min();
    let mut newest: BTreeMap<Key, CertificateName> = BTreeMap::new();
    for (key, name) in found.into_iter().flat_map(|f| f.names) {
        let old = newest.get(&key);
        if old.is_none_or(|old| (old.created, old.expires) < (name.created, name.expires)) {
            newest.insert(key, name);
        }
    }
    let end = cut.as_ref().map_or(Bound::Unbounded, Bound::Excluded);
    let names = newest.range::<Key, _>((Bound::Unbounded, end));
    Some(CertificateNames {
        names: names.map(|(_, name)| name.clone()).collect(),
        more: cut.is_some(),
    })
}

const FILES_MAX: usize = 16;
const HEADER: usize = 28;
/// Names in a block, and blocks in a page.
const FULL: usize = 1024;
/// Holds the start of most files, and all of a small one's pages.
const FIRST_READ: u64 = 65_536;
const KEY_MAX: usize = 253;
/// The most a block or a page unpacks to: a key and its lengths, a five-byte issuer, a two-byte day
/// and a three-byte lifetime for each name.
const PART_MAX: usize = FULL * (KEY_MAX + 2 + 5 + 2 + 3);
const TABLE_MAX: usize = 16 << 20;
/// Far above what a search reads, and far below what would trouble a small machine.
const READ_MAX: u64 = 1 << 28;

/// A page or a block: the shortest key that comes after everything before it, and where it is.
struct Place {
    separator: Key,
    bytes: Range<u64>,
}

#[derive(Default)]
struct Found {
    names: Vec<(Key, CertificateName)>,
    /// Where reading stopped short.
    cut: Option<Key>,
}

fn search_one(
    fetch: &dyn Fn(Range<u64>) -> Option<Vec<u8>>,
    domain: &[u8],
    most: usize,
) -> Option<Found> {
    let whole = |range: Range<u64>| {
        let length = range.end - range.start;
        let bytes = (length <= READ_MAX).then(|| fetch(range)).flatten()?;
        (bytes.len() as u64 == length).then_some(bytes)
    };
    let mut start = fetch(0..FIRST_READ)?;
    let header = start.get(..HEADER)?;
    let number = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap()) as usize;
    let names = u64::from_le_bytes(header[8..16].try_into().unwrap());
    let (blocks, issuers, root) = (number(16), number(20), number(24));
    let known = header[..8] == *b"CTNI\x01\0\0\x04";
    if !known || names.div_ceil(FULL as u64) != blocks as u64 || issuers.max(root) > TABLE_MAX {
        return None;
    }
    let root_start = HEADER + issuers;
    let end = root_start + root;
    if end > start.len() {
        start = whole(0..end as u64)?;
    }

    let table = unpack(&start[root_start..end], TABLE_MAX)?;
    let mut table = Reader(&table);
    let (mut pages, mut page_blocks, mut separator) = (vec![], vec![], vec![]);
    let (mut at, mut block) = (end as u64, 0);
    for _ in 0..blocks.div_ceil(FULL) {
        table.key(&mut separator)?;
        let bytes = table.length(at)?;
        at = bytes.end;
        pages.push(Place {
            separator: separator.clone(),
            bytes,
        });
        let blocks = table.length(block)?;
        block = blocks.end;
        page_blocks.push(blocks);
    }
    table.finish()?;
    // Those are counted from the first block, which follows the last page.
    block.checked_add(at)?;

    // Two pages hold more blocks than are read, and a domain can start at the end of the first.
    let near = covering(&pages, domain);
    let first = near.start;
    let mut places = vec![];
    for page in near.take(2 + most / FULL) {
        let range = pages[page].bytes.clone();
        let packed = match start.get(range.start as usize..range.end as usize) {
            Some(bytes) => bytes.to_vec(),
            None => whole(range)?,
        };
        let table = unpack(&packed, PART_MAX)?;
        let mut table = Reader(&table);
        let mut from = at + page_blocks[page].start;
        let mut separator = vec![];
        for _ in 0..(blocks - page * FULL).min(FULL) {
            table.key(&mut separator)?;
            let bytes = table.length(from)?;
            from = bytes.end;
            places.push(Place {
                separator: separator.clone(),
                bytes,
            });
        }
        table.finish()?;
        // The next page's blocks start where the root says these end.
        if from != at + page_blocks[page].end {
            return None;
        }
    }

    let all = covering(&places, domain);
    let chosen = all.start..all.end.min(all.start.saturating_add(most));
    if chosen.is_empty() {
        return Some(Found::default());
    }
    let mut found = Found {
        cut: (chosen.end < all.end).then(|| places[chosen.end].separator.clone()),
        ..Found::default()
    };
    let from = places[chosen.start].bytes.start;
    let packed = whole(from..places[chosen.end - 1].bytes.end)?;
    let lines = unpack(&start[HEADER..root_start], TABLE_MAX)?;
    let lines: Vec<&[u8]> = lines.split(|b| *b == b'\n').collect();
    for i in chosen {
        let range = &places[i].bytes;
        let part = &packed[(range.start - from) as usize..(range.end - from) as usize];
        let before = ((first * FULL + i) * FULL) as u64;
        let count = (names - before).min(FULL as u64) as usize;
        read_block(&unpack(part, PART_MAX)?, count, domain, &lines, &mut found)?;
    }
    Some(found)
}

fn read_block(
    raw: &[u8],
    count: usize,
    domain: &[u8],
    issuers: &[&[u8]],
    found: &mut Found,
) -> Option<()> {
    let mut raw = Reader(raw);
    let mut key = vec![];
    let keys: Option<Vec<Key>> = (0..count)
        .map(|_| raw.key(&mut key).map(|()| key.clone()))
        .collect();
    let lines: Option<Vec<u64>> = (0..count).map(|_| raw.varint()).collect();
    let (lines, low, high) = (lines?, raw.take(count)?, raw.take(count)?);
    for (i, key) in keys?.into_iter().enumerate() {
        let lasts = u32::try_from(raw.varint()?).ok()?;
        if !key.starts_with(domain) || !matches!(key.get(domain.len()), None | Some(1)) {
            continue;
        }
        let line = String::from_utf8_lossy(issuers.get(usize::try_from(lines[i]).ok()?)?);
        let (organization, issuer) = line.split_once('\t').unwrap_or((&line, ""));
        let created = i64::from(u16::from_le_bytes([low[i], high[i]]));
        let name = CertificateName {
            name: hostname(&key),
            organization: organization.into(),
            issuer: issuer.into(),
            created: Day::since_1970(created),
            expires: Day::since_1970(created + i64::from(lasts)),
        };
        found.names.push((key, name));
    }
    raw.finish()
}

/// The places that can hold `domain` or a name under it.
fn covering(places: &[Place], domain: &[u8]) -> Range<usize> {
    let past = [domain, &[2]].concat();
    let upto = places.iter().filter(|p| p.separator[..] <= *domain).count();
    let end = places.iter().filter(|p| p.separator < past).count();
    upto.saturating_sub(1)..end
}

/// In lower case with the labels reversed and byte 1 between them, which sorts below every byte of
/// a hostname: a domain and all under it are one run.
fn key(name: &str) -> Option<Key> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let fits = |(i, label): (usize, &str)| {
        (1..=63).contains(&label.len()) && (label.bytes().all(plain) || i == 0 && label == "*")
    };
    if name.len() > KEY_MAX || !name.contains('.') || !name.split('.').enumerate().all(fits) {
        return None;
    }
    let labels: Vec<&str> = name.rsplit('.').collect();
    Some(labels.join("\x01").to_ascii_lowercase().into_bytes())
}

fn hostname(key: &[u8]) -> String {
    let labels = key.rsplit(|b| *b == 1).map(String::from_utf8_lossy);
    labels.collect::<Vec<_>>().join(".")
}

fn unpack(packed: &[u8], most: usize) -> Option<Vec<u8>> {
    let mut out = vec![];
    let unpacked = brotli_decompressor::Decompressor::new(packed, 4096);
    unpacked.take(most as u64 + 1).read_to_end(&mut out).ok()?;
    (out.len() <= most).then_some(out)
}

/// Reads what a part unpacked to, from front to back.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(count)?;
        self.0 = tail;
        Some(head)
    }

    /// Seven bits a byte, the low ones first.
    fn varint(&mut self) -> Option<u64> {
        let mut n = 0;
        for shift in (0..56).step_by(7) {
            let byte = self.take(1)?[0];
            n |= u64::from(byte & 127) << shift;
            if byte < 128 {
                return Some(n);
            }
        }
        None
    }

    /// Turns `key` from the one before into the next: how many bytes to keep, how many follow, and
    /// those.
    fn key(&mut self, key: &mut Key) -> Option<()> {
        let lengths = self.take(2)?;
        let (kept, rest) = (lengths[0] as usize, lengths[1] as usize);
        if kept > key.len() || kept + rest > KEY_MAX {
            return None;
        }
        key.truncate(kept);
        key.extend_from_slice(self.take(rest)?);
        Some(())
    }

    fn length(&mut self, from: u64) -> Option<Range<u64>> {
        Some(from..from.checked_add(self.varint()?)?)
    }

    fn finish(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}
