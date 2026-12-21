//! Xray-core matchergroup_mph.go (MPL-2.0). Hash suffixes right to left,
//! displace buckets with a 16-bit seed, and check bytes after the fingerprint.
use crate::common::errors::{Error, Result};
const DOMAIN: u32 = 1 << 31;
const FULL: u32 = 1 << 30;
const PARENT: u32 = 1 << 29;
const OFFSET: u32 = PARENT - 1;
const KINDS: [u32; 3] = [FULL, PARENT, DOMAIN];
const MULTIPLIERS: [u64; 4] = [
    0x9e3779b97f4a7c15,
    0xc2b2ae3d27d4eb4f,
    0x165667b19e3779f9,
    0x27d4eb2f165667c5,
];

#[derive(Debug, Default)]
pub struct MphMatcherGroup {
    arena: Vec<u8>,
    level0: Vec<u16>,
    level1: Vec<u32>,
    fp: Vec<u8>,
    mul: u64,
    single: Option<u32>,
    buf: Vec<u8>,
    entries: Vec<Entry>,
}
#[derive(Debug)]
struct Entry {
    start: usize,
    end: usize,
    kind: usize,
    value: u32,
}
fn mix(h: u64) -> u64 {
    let h = (h ^ (h >> 32)).wrapping_mul(0xd6e8feb86659fd93);
    h ^ (h >> 32)
}
fn scale(x: u64, n: usize) -> usize {
    ((x * n as u64) >> 32) as usize
}
fn slot(f: u64, seed: u16, n: usize) -> usize {
    let x = (f ^ (seed as u64).wrapping_mul(MULTIPLIERS[0])).wrapping_mul(0xc4ceb9fe1a85ec53);
    scale(x >> 32, n)
}
fn varint(buf: &mut Vec<u8>, mut x: u32) {
    while x >= 128 {
        buf.push(x as u8 | 128);
        x >>= 7;
    }
    buf.push(x as u8);
}
fn read(data: &mut &[u8]) -> u32 {
    let mut x = 0;
    let mut shift = 0;
    loop {
        let b = data[0];
        *data = &data[1..];
        x |= u32::from(b & 127) << shift;
        if b < 128 {
            return x;
        }
        shift += 7;
    }
}

// The combiner reuses these hashes across sites. Most names fit on the stack.
pub(super) struct SuffixHashes<'a> {
    input: &'a str,
    parents: [(usize, u64); 16],
    count: usize,
    overflow: Vec<(usize, u64)>,
    hash: u64,
}
impl<'a> SuffixHashes<'a> {
    pub(super) fn new(input: &'a str) -> Self {
        let mut hashes = Self {
            input,
            parents: [(0, 0); 16],
            count: 0,
            overflow: Vec::new(),
            hash: 0,
        };
        for (i, b) in input.bytes().enumerate().rev() {
            if b == b'.' {
                let pair = (i + 1, hashes.hash);
                if let Some(slot) = hashes.parents.get_mut(hashes.count) {
                    *slot = pair;
                    hashes.count += 1;
                } else {
                    hashes.overflow.push(pair);
                }
            }
            hashes.hash = hashes
                .hash
                .wrapping_mul(MULTIPLIERS[0])
                .wrapping_add(u64::from(b));
        }
        hashes
    }
}
impl MphMatcherGroup {
    pub(super) fn match_any_hashed(&self, hashes: &SuffixHashes<'_>) -> bool {
        if self.mul != MULTIPLIERS[0] {
            return self.match_any(hashes.input);
        }
        let bytes = hashes.input.as_bytes();
        hashes.parents[..hashes.count]
            .iter()
            .chain(&hashes.overflow)
            .any(|&(offset, hash)| self.lookup(hash, &bytes[offset..]) & (DOMAIN | PARENT) != 0)
            || self.lookup(hashes.hash, bytes) & (FULL | DOMAIN) != 0
    }
}
impl MphMatcherGroup {
    pub fn add_full_matcher(&mut self, key: &str, value: u32) {
        self.add(key, 0, value)
    }
    pub fn add_domain_matcher(&mut self, key: &str, value: u32) {
        self.add(key, 2, value)
    }
    fn add(&mut self, key: &str, kind: usize, value: u32) {
        assert!(self.arena.is_empty(), "MphMatcherGroup already built");
        let start = self.buf.len();
        self.buf.extend_from_slice(super::lowercase(key).as_bytes());
        let end = self.buf.len();
        self.entries.push(Entry {
            start,
            end,
            kind,
            value,
        });
        if key.starts_with('.') {
            self.entries.push(Entry {
                start: start + 1,
                end,
                kind: 1,
                value,
            });
        }
    }
    fn write_records(&mut self) -> Vec<u32> {
        let buf = std::mem::take(&mut self.buf);
        let mut entries = std::mem::take(&mut self.entries);
        self.single = entries
            .first()
            .map(|e| e.value)
            .filter(|v| entries.iter().all(|e| e.value == *v));
        let key = |e: &Entry| &buf[e.start..e.end];
        entries.sort_by(|a, b| key(a).cmp(key(b)));
        let mut records = Vec::with_capacity(entries.len());
        let mut values: [Vec<u32>; 3] = Default::default();
        let arena = &mut self.arena;
        for chunk in entries.chunk_by(|a, b| key(a) == key(b)) {
            let k = key(&chunk[0]);
            let mut record = arena.len() as u32;
            arena.push(k.len().min(255) as u8);
            if k.len() >= 255 {
                varint(arena, k.len() as u32);
            }
            arena.extend_from_slice(k);
            for entry in chunk {
                let list = &mut values[entry.kind];
                if !list.contains(&entry.value) {
                    list.push(entry.value);
                }
            }
            for (flag, list) in KINDS.into_iter().zip(&mut values) {
                if list.is_empty() {
                    continue;
                }
                record |= flag;
                if self.single.is_none() {
                    varint(arena, list.len() as u32);
                    for &v in list.iter() {
                        varint(arena, v);
                    }
                }
                list.clear();
            }
            records.push(record);
        }
        arena.push(0);
        if records.is_empty() {
            arena.push(0);
        }
        arena.shrink_to_fit();
        records
    }
    fn record(&self, rec: u32) -> (&[u8], &[u8]) {
        let bytes = &self.arena[(rec & OFFSET) as usize..];
        let mut rest = &bytes[1..];
        let n = if bytes[0] == 255 {
            read(&mut rest) as usize
        } else {
            bytes[0] as usize
        };
        rest.split_at(n)
    }
    pub fn build(&mut self) -> Result<()> {
        self.build_with(&MULTIPLIERS)
    }
    fn build_with(&mut self, multipliers: &[u64]) -> Result<()> {
        if !self.arena.is_empty() {
            return Err(Error::Config("MphMatcherGroup already built".into()));
        }
        if self.buf.len() > u32::MAX as usize {
            return Err(Error::Config("too many rules for MphMatcherGroup".into()));
        }
        let records = self.write_records();
        if self.arena.len() > OFFSET as usize {
            return Err(Error::Config("too many rules for MphMatcherGroup".into()));
        }
        for &mul in multipliers {
            self.mul = mul;
            let hashes: Vec<_> = records
                .iter()
                .map(|&rec| {
                    mix(self
                        .record(rec)
                        .0
                        .iter()
                        .rev()
                        .fold(0u64, |h, &b| h.wrapping_mul(mul).wrapping_add(u64::from(b))))
                })
                .collect();
            if self.place(&records, &hashes)? {
                return Ok(());
            }
        }
        Err(Error::Config(
            "suffix hash collision in MphMatcherGroup".into(),
        ))
    }
    fn place(&mut self, records: &[u32], hashes: &[u64]) -> Result<bool> {
        let n = records.len();
        let n0 = (n / 3).max(1);
        let n1 = (n + n / 99).max(1);
        self.level0 = vec![0; n0];
        self.level1 = vec![0; n1];
        self.fp = vec![0; n1];
        let mut start = vec![0; n0 + 1];
        for &f in hashes {
            start[scale(f >> 32, n0) + 1] += 1;
        }
        for i in 0..n0 {
            start[i + 1] += start[i];
        }
        let mut fill = start[..n0].to_vec();
        let mut members = vec![0; n];
        for (i, &f) in hashes.iter().enumerate() {
            let b = scale(f >> 32, n0);
            members[fill[b]] = i;
            fill[b] += 1;
        }
        drop(fill);
        let mut buckets: Vec<_> = (0..n0).collect();
        buckets.sort_by_key(|&b| std::cmp::Reverse(start[b + 1] - start[b]));
        let mut slots = Vec::new();
        'bucket: for b in buckets {
            let indices = &members[start[b]..start[b + 1]];
            if indices.is_empty() {
                break;
            }
            for (i, &a) in indices.iter().enumerate() {
                if indices[..i].iter().any(|&j| hashes[j] == hashes[a]) {
                    return Ok(false);
                }
            }
            'search: for seed in 0..=u16::MAX {
                slots.clear();
                for &i in indices {
                    let idx = slot(hashes[i], seed, n1);
                    if self.level1[idx] != 0 || slots.contains(&idx) {
                        continue 'search;
                    }
                    slots.push(idx);
                }
                for (&i, &idx) in indices.iter().zip(&slots) {
                    self.level1[idx] = records[i];
                    self.fp[idx] = hashes[i] as u8;
                }
                self.level0[b] = seed;
                continue 'bucket;
            }
            return Err(Error::Config(
                "no seed found for a bucket in MphMatcherGroup".into(),
            ));
        }
        Ok(true)
    }
    fn lookup(&self, h: u64, key: &[u8]) -> u32 {
        let f = mix(h);
        let seed = self.level0[scale(f >> 32, self.level0.len())];
        let idx = slot(f, seed, self.level1.len());
        if self.fp[idx] != f as u8 {
            return 0;
        }
        let rec = self.level1[idx];
        if rec != 0 && self.record(rec).0 == key {
            rec
        } else {
            0
        }
    }
    fn append(&self, out: &mut Vec<u32>, rec: u32, want: u32) {
        if rec & want == 0 {
            return;
        }
        let mut data = self.record(rec).1;
        for flag in KINDS {
            if rec & flag == 0 {
                continue;
            }
            if let Some(value) = self.single {
                if want & flag != 0 {
                    out.push(value);
                }
            } else {
                for _ in 0..read(&mut data) {
                    let v = read(&mut data);
                    if want & flag != 0 {
                        out.push(v);
                    }
                }
            }
        }
    }
    fn scan(&self, input: &str, mut parent: impl FnMut(u32) -> bool) -> u32 {
        let mut h = 0u64;
        for (i, b) in input.bytes().enumerate().rev() {
            if b == b'.' {
                let rec = self.lookup(h, &input.as_bytes()[i + 1..]);
                if rec & (DOMAIN | PARENT) != 0 && parent(rec) {
                    return rec;
                }
            }
            h = h.wrapping_mul(self.mul).wrapping_add(u64::from(b));
        }
        let exact = self.lookup(h, input.as_bytes());
        if exact & (FULL | DOMAIN) != 0 {
            exact
        } else {
            0
        }
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.scan(input, |_| true) & !OFFSET != 0
    }
    pub fn matches(&self, input: &str) -> Vec<u32> {
        let mut parents = Vec::new();
        let exact = self.scan(input, |rec| {
            parents.push(rec);
            false
        });
        let mut out = Vec::new();
        self.append(&mut out, exact, FULL | DOMAIN);
        for rec in parents.into_iter().rev() {
            self.append(&mut out, rec, PARENT | DOMAIN);
        }
        out
    }
}

#[cfg(test)]
#[path = "matchergroup_mph_internal_test.rs"]
mod internal_test;
