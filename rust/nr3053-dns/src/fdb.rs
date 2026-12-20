use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::ptr;
use std::slice;

use crate::hash::{crc32_ieee, sha256};

pub const MAGIC: &[u8; 8] = b"NR53DNS1";
pub const VERSION: u32 = 1;
pub const HEADER_LEN: usize = 64;
const ENTRY_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterDecision {
    Allowed,
    Blocked,
    NoMatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    Allow,
    Block,
}

#[derive(Debug, Clone)]
pub struct DbMeta {
    pub compiled_ts: u64,
    pub allow_count: u32,
    pub block_count: u32,
    pub file_bytes: usize,
    pub sha256_prefix: String,
}

pub struct MmapFilterDb {
    ptr: *const u8,
    len: usize,
    compiled_ts: u64,
    allow_count: usize,
    block_count: usize,
    blob_off: usize,
    blob_len: usize,
    sha256_prefix: String,
}

unsafe impl Send for MmapFilterDb {}
unsafe impl Sync for MmapFilterDb {}

impl Drop for MmapFilterDb {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn read_entry(buf: &[u8], base: usize, idx: usize) -> (usize, usize) {
    let p = base + idx * ENTRY_LEN;
    let off = read_u32_le(buf, p) as usize;
    let len = u16::from_le_bytes([buf[p + 4], buf[p + 5]]) as usize;
    (off, len)
}

impl MmapFilterDb {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        let len = usize::try_from(meta.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "file too large"))?;
        if len < HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "filter.bin shorter than 64-byte header",
            ));
        }

        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        let db = Self::from_mapped(ptr as *const u8, len);
        if db.is_err() {
            unsafe {
                libc::munmap(ptr, len);
            }
        }
        db
    }

    fn from_mapped(ptr: *const u8, len: usize) -> io::Result<Self> {
        let buf = unsafe { slice::from_raw_parts(ptr, len) };
        if &buf[0..8] != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid NR53DNS1 magic",
            ));
        }
        let ver = read_u32_le(buf, 8);
        if ver != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported filter.bin version {ver}"),
            ));
        }
        let compiled_ts = read_u64_le(buf, 16);
        let allow_count = read_u32_le(buf, 24) as usize;
        let block_count = read_u32_le(buf, 28) as usize;
        let blob_len = read_u32_le(buf, 32) as usize;
        let expected_crc = read_u32_le(buf, 36);
        let expected_sha = &buf[40..64];

        let table_bytes = allow_count
            .checked_add(block_count)
            .and_then(|c| c.checked_mul(ENTRY_LEN))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "entry count overflow"))?;
        let expected_len = HEADER_LEN
            .checked_add(table_bytes)
            .and_then(|x| x.checked_add(blob_len))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "size overflow"))?;
        if expected_len != len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "filter.bin length mismatch",
            ));
        }

        let body = &buf[HEADER_LEN..];
        if crc32_ieee(body) != expected_crc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "filter.bin CRC32 mismatch",
            ));
        }
        let digest = sha256(body);
        if &digest[0..24] != expected_sha {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "filter.bin SHA256 mismatch",
            ));
        }

        let allow_off = HEADER_LEN;
        let block_off = HEADER_LEN + allow_count * ENTRY_LEN;
        let blob_off = block_off + block_count * ENTRY_LEN;

        Self::verify_table(buf, allow_off, allow_count, blob_off, blob_len)?;
        Self::verify_table(buf, block_off, block_count, blob_off, blob_len)?;

        let sha256_prefix: String = digest[0..8].iter().map(|b| format!("{b:02x}")).collect();

        Ok(Self {
            ptr,
            len,
            compiled_ts,
            allow_count,
            block_count,
            blob_off,
            blob_len,
            sha256_prefix,
        })
    }

    fn verify_table(
        buf: &[u8],
        table_off: usize,
        count: usize,
        blob_off: usize,
        blob_len: usize,
    ) -> io::Result<()> {
        let mut prev: Option<&[u8]> = None;
        for i in 0..count {
            let (off, slen) = read_entry(buf, table_off, i);
            let end = off
                .checked_add(slen)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "blob offset overflow"))?;
            if end > blob_len || slen == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "entry out of blob bounds",
                ));
            }
            let s = &buf[blob_off + off..blob_off + end];
            if let Some(p) = prev {
                if p >= s {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "entries not strictly sorted",
                    ));
                }
            }
            prev = Some(s);
        }
        Ok(())
    }

    #[inline]
    fn bytes(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.ptr, self.len) }
    }

    fn contains_exact(&self, table_off: usize, count: usize, needle: &[u8]) -> bool {
        if count == 0 {
            return false;
        }
        let buf = self.bytes();
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (off, slen) = read_entry(buf, table_off, mid);
            let cand = &buf[self.blob_off + off..self.blob_off + off + slen];
            match cand.cmp(needle) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }

    /// Zero-allocation hierarchical domain lookup (`a.b.c.com` -> `b.c.com` -> `c.com`).
    pub fn lookup(&self, qname_lower: &[u8]) -> FilterDecision {
        let trimmed = qname_lower.strip_suffix(b".").unwrap_or(qname_lower);
        if trimmed.is_empty() {
            return FilterDecision::NoMatch;
        }

        let allow_off = HEADER_LEN;
        let block_off = HEADER_LEN + self.allow_count * ENTRY_LEN;

        let mut cur = trimmed;
        loop {
            if self.contains_exact(allow_off, self.allow_count, cur) {
                return FilterDecision::Allowed;
            }
            if self.contains_exact(block_off, self.block_count, cur) {
                return FilterDecision::Blocked;
            }
            match cur.iter().position(|&b| b == b'.') {
                Some(dot) => cur = &cur[dot + 1..],
                None => break,
            }
        }
        FilterDecision::NoMatch
    }

    pub fn meta(&self) -> DbMeta {
        DbMeta {
            compiled_ts: self.compiled_ts,
            allow_count: self.allow_count as u32,
            block_count: self.block_count as u32,
            file_bytes: self.len,
            sha256_prefix: self.sha256_prefix.clone(),
        }
    }
}

pub fn normalize_domain(raw: &str) -> Option<String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return None;
    }
    if s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return None;
    }
    if !s.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.' || b == b'_'
    }) {
        return None;
    }
    if s.parse::<std::net::Ipv4Addr>().is_ok() {
        return None;
    }
    Some(s)
}

fn modifiers_ok_for_dns(mods: &str) -> bool {
    if mods.is_empty() {
        return true;
    }
    for m in mods.split(',') {
        let m = m.trim();
        if m.is_empty() {
            continue;
        }
        if m != "important" && m != "all" {
            return false;
        }
    }
    true
}

/// Parse a single line from Adblock, hosts, or plain domain list into `(RuleKind, normalized_domain)`.
pub fn parse_filter_line(raw_line: &str) -> Option<(RuleKind, String)> {
    let line = raw_line.trim();
    if line.is_empty()
        || line.starts_with('!')
        || line.starts_with('#')
        || line.starts_with('[')
        || line.contains("##")
        || line.contains("#@#")
        || line.contains("#?#")
        || line.contains("$@$")
    {
        return None;
    }

    // Adblock exception: @@||domain^ or @@||domain^$important
    if let Some(rest) = line.strip_prefix("@@||") {
        let (dom_part, mods) = match rest.split_once('$') {
            Some((d, m)) => (d, m),
            None => (rest, ""),
        };
        if !modifiers_ok_for_dns(mods) {
            return None;
        }
        let dom = dom_part.strip_suffix('^')?;
        if dom.contains('/') || dom.contains('*') || dom.contains(':') {
            return None;
        }
        return normalize_domain(dom).map(|d| (RuleKind::Allow, d));
    }

    // Adblock block: ||domain^ or ||domain^$important
    if let Some(rest) = line.strip_prefix("||") {
        let (dom_part, mods) = match rest.split_once('$') {
            Some((d, m)) => (d, m),
            None => (rest, ""),
        };
        if !modifiers_ok_for_dns(mods) {
            return None;
        }
        let dom = dom_part.strip_suffix('^')?;
        if dom.contains('/') || dom.contains('*') || dom.contains(':') {
            return None;
        }
        return normalize_domain(dom).map(|d| (RuleKind::Block, d));
    }

    // Reject regex, URL path rules, or non-domain adblock syntax
    if line.starts_with('/') || line.contains('*') || line.contains('$') || line.contains('|') {
        return None;
    }

    // Strip inline hosts comment
    let no_comment = line.split('#').next().unwrap_or("").trim();
    if no_comment.is_empty() {
        return None;
    }

    let mut cols = no_comment.split_whitespace();
    let first = cols.next()?;
    if let Some(second) = cols.next() {
        if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1" {
            if second == "localhost"
                || second == "localhost.localdomain"
                || second == "broadcasthost"
            {
                return None;
            }
            return normalize_domain(second).map(|d| (RuleKind::Block, d));
        }
        return None;
    }

    normalize_domain(first).map(|d| (RuleKind::Block, d))
}

/// Remove redundant subdomains when an ancestor domain is already blocked and no intermediate allow rule exists.
pub fn prune_subdomains(allow: &HashSet<String>, block: &mut HashSet<String>) -> usize {
    let snapshot: Vec<String> = block.iter().cloned().collect();
    let mut removed = 0usize;

    for dom in snapshot {
        let mut cur = dom.as_str();
        let mut blocked_by_parent = false;
        while let Some(dot) = cur.find('.') {
            if allow.contains(cur) {
                blocked_by_parent = false;
                break;
            }
            let parent = &cur[dot + 1..];
            if allow.contains(parent) {
                blocked_by_parent = false;
                break;
            }
            if block.contains(parent) {
                blocked_by_parent = true;
                break;
            }
            cur = parent;
        }
        if blocked_by_parent && block.remove(&dom) {
            removed += 1;
        }
    }
    removed
}

pub fn build_binary_db(
    allow: &HashSet<String>,
    block: &HashSet<String>,
    compiled_ts: u64,
) -> io::Result<Vec<u8>> {
    let mut allow_vec: Vec<&str> = allow.iter().map(String::as_str).collect();
    allow_vec.sort_unstable();

    let mut block_vec: Vec<&str> = block
        .iter()
        .filter(|d| !allow.contains(d.as_str()))
        .map(String::as_str)
        .collect();
    block_vec.sort_unstable();

    let mut blob = Vec::new();
    let mut body = Vec::with_capacity((allow_vec.len() + block_vec.len()) * ENTRY_LEN + 1024);

    for s in allow_vec.iter().chain(block_vec.iter()) {
        let off = u32::try_from(blob.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "blob > 4GiB"))?;
        let slen = u16::try_from(s.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "domain > 64KiB"))?;
        blob.extend_from_slice(s.as_bytes());
        body.extend_from_slice(&off.to_le_bytes());
        body.extend_from_slice(&slen.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
    }
    body.extend_from_slice(&blob);

    let crc = crc32_ieee(&body);
    let sha = sha256(&body);

    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&compiled_ts.to_le_bytes());
    out.extend_from_slice(&(allow_vec.len() as u32).to_le_bytes());
    out.extend_from_slice(&(block_vec.len() as u32).to_le_bytes());
    out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&sha[0..24]);
    out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parser_accepts_dns_rules_and_rejects_cosmetic_modifiers() {
        assert_eq!(
            parse_filter_line("||ads.example.vn^"),
            Some((RuleKind::Block, "ads.example.vn".to_string()))
        );
        assert_eq!(
            parse_filter_line("@@||good.example.vn^$important"),
            Some((RuleKind::Allow, "good.example.vn".to_string()))
        );
        assert_eq!(
            parse_filter_line("0.0.0.0 tracker.vn # comment"),
            Some((RuleKind::Block, "tracker.vn".to_string()))
        );
        assert_eq!(parse_filter_line("||cdn.site.com^$third-party"), None);
        assert_eq!(parse_filter_line("||site.com/ads.js^"), None);
        assert_eq!(parse_filter_line("example.com##.banner"), None);
    }

    #[test]
    fn subsumption_prunes_redundant_subdomains_respecting_allowlist() {
        let mut allow = HashSet::new();
        allow.insert("safe.evil.com".to_string());

        let mut block = HashSet::new();
        block.insert("evil.com".to_string());
        block.insert("sub.evil.com".to_string());
        block.insert("deep.safe.evil.com".to_string());

        let pruned = prune_subdomains(&allow, &mut block);
        assert_eq!(pruned, 1);
        assert!(block.contains("evil.com"));
        assert!(!block.contains("sub.evil.com"));
        assert!(block.contains("deep.safe.evil.com"));
    }

    #[test]
    fn binary_db_roundtrip_and_mmap_lookup() {
        let mut allow = HashSet::new();
        allow.insert("safe.ads.vn".to_string());

        let mut block = HashSet::new();
        block.insert("ads.vn".to_string());
        block.insert("doubleclick.net".to_string());

        let bytes = build_binary_db(&allow, &block, 1_797_840_000).unwrap();
        let tmp = std::env::temp_dir().join("nr53_test_filter.bin");
        fs::write(&tmp, &bytes).unwrap();

        let db = MmapFilterDb::open(&tmp).unwrap();
        assert_eq!(db.lookup(b"doubleclick.net"), FilterDecision::Blocked);
        assert_eq!(db.lookup(b"ad.doubleclick.net."), FilterDecision::Blocked);
        assert_eq!(db.lookup(b"safe.ads.vn"), FilterDecision::Allowed);
        assert_eq!(db.lookup(b"sub.safe.ads.vn"), FilterDecision::Allowed);
        assert_eq!(db.lookup(b"sub.ads.vn"), FilterDecision::Blocked);
        assert_eq!(db.lookup(b"google.com"), FilterDecision::NoMatch);

        drop(db);
        let _ = fs::remove_file(&tmp);
    }
}
