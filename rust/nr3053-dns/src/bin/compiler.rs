use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use nr3053_dns::fdb::{
    build_binary_db, normalize_domain, parse_filter_line, prune_subdomains, FilterDecision,
    MmapFilterDb, RuleKind,
};
use nr3053_dns::hash::sha256;

const PROTECTED_ALLOW: &[&str] = &[
    "localhost",
    "api.telegram.org",
    "logs.bobabliss.io.vn",
    "bobabliss.io.vn",
    "dns.google",
    "cloudflare-dns.com",
    "dns.quad9.net",
    "one.one.one.one",
];

const SANITY_GOOD_DOMAINS: &[&str] = &[
    "google.com",
    "www.google.com",
    "api.telegram.org",
    "github.com",
    "cloudflare.com",
    "vnexpress.net",
    "zalo.me",
    "youtube.com",
    "facebook.com",
    "apple.com",
];

struct Config {
    sources: PathBuf,
    allow: PathBuf,
    block: PathBuf,
    cache_dir: PathBuf,
    out: PathBuf,
    min_domains: usize,
}

fn parse_args() -> Config {
    let mut cfg = Config {
        sources: PathBuf::from("/etc/nr3053-dns/sources.conf"),
        allow: PathBuf::from("/etc/nr3053-dns/allow.txt"),
        block: PathBuf::from("/etc/nr3053-dns/block.txt"),
        cache_dir: PathBuf::from("/var/lib/nr3053-dns/cache"),
        out: PathBuf::from("/var/lib/nr3053-dns/filter.bin"),
        min_domains: 50_000,
    };

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--sources" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.sources = PathBuf::from(v);
                }
            }
            "--allow" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.allow = PathBuf::from(v);
                }
            }
            "--block" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.block = PathBuf::from(v);
                }
            }
            "--cache-dir" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.cache_dir = PathBuf::from(v);
                }
            }
            "--out" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.out = PathBuf::from(v);
                }
            }
            "--min-domains" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.min_domains = v.parse().unwrap_or(50_000);
                }
            }
            "--version" | "-V" => {
                println!("nr3053-dns-compiler {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            _ => {}
        }
        i += 1;
    }
    cfg
}

fn cache_file_for_url(cache_dir: &Path, url: &str) -> PathBuf {
    let d = sha256(url.as_bytes());
    let name: String = d[0..8].iter().map(|b| format!("{b:02x}")).collect();
    cache_dir.join(format!("list_{name}.txt"))
}

fn download_or_cached(url: &str, cache_dir: &Path) -> Result<PathBuf, String> {
    let cached = cache_file_for_url(cache_dir, url);
    let tmp = cached.with_extension("tmp");

    let status = Command::new("curl")
        .args([
            "-fsSL",
            "--compressed",
            "--connect-timeout",
            "15",
            "--max-time",
            "90",
            "-o",
            &tmp.to_string_lossy(),
            url,
        ])
        .status();

    if status.map(|s| s.success()).unwrap_or(false)
        && fs::metadata(&tmp).map(|m| m.len() > 64).unwrap_or(false)
    {
        fs::rename(&tmp, &cached).map_err(|e| format!("rename cache failed: {e}"))?;
        return Ok(cached);
    }
    let _ = fs::remove_file(&tmp);

    if fs::metadata(&cached).map(|m| m.len() > 64).unwrap_or(false) {
        eprintln!(
            "warn: fetch failed for {url}, using cached {}",
            cached.display()
        );
        return Ok(cached);
    }
    Err(format!("failed to fetch {url} and no cache available"))
}

fn ingest_file(path: &Path, allow: &mut HashSet<String>, block: &mut HashSet<String>) {
    let Ok(f) = File::open(path) else {
        return;
    };
    let reader = BufReader::new(f);
    for line in reader.lines().map_while(Result::ok) {
        if let Some((kind, dom)) = parse_filter_line(&line) {
            match kind {
                RuleKind::Allow => {
                    allow.insert(dom);
                }
                RuleKind::Block => {
                    block.insert(dom);
                }
            }
        }
    }
}

fn ingest_plain_override(path: &Path, target: &mut HashSet<String>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(d) = normalize_domain(line) {
            target.insert(d);
        } else if let Some((_, d)) = parse_filter_line(line) {
            target.insert(d);
        }
    }
}

fn main() {
    let cfg = parse_args();
    if let Err(e) = fs::create_dir_all(&cfg.cache_dir) {
        eprintln!("error: cannot create cache dir: {e}");
        std::process::exit(1);
    }
    if let Some(parent) = cfg.out.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let sources_txt = match fs::read_to_string(&cfg.sources) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: cannot read sources {}: {e}", cfg.sources.display());
            std::process::exit(1);
        }
    };

    let urls: Vec<String> = sources_txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect();

    if urls.is_empty() {
        eprintln!("error: no URLs in {}", cfg.sources.display());
        std::process::exit(1);
    }

    let queue = Arc::new(Mutex::new(urls));
    let paths = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));

    let workers: Vec<_> = (0..4)
        .map(|_| {
            let q = Arc::clone(&queue);
            let p = Arc::clone(&paths);
            let errs = Arc::clone(&errors);
            let cdir = cfg.cache_dir.clone();
            thread::spawn(move || loop {
                let url = {
                    let mut lock = q.lock().unwrap();
                    lock.pop()
                };
                let Some(u) = url else { break };
                match download_or_cached(&u, &cdir) {
                    Ok(file_path) => p.lock().unwrap().push(file_path),
                    Err(msg) => errs.lock().unwrap().push(msg),
                }
            })
        })
        .collect();

    for w in workers {
        let _ = w.join();
    }

    let err_list = errors.lock().unwrap();
    if !err_list.is_empty() {
        for e in err_list.iter() {
            eprintln!("error: {e}");
        }
        std::process::exit(1);
    }

    let mut allow = HashSet::new();
    let mut block = HashSet::new();

    for &d in PROTECTED_ALLOW {
        if let Some(norm) = normalize_domain(d) {
            allow.insert(norm);
        }
    }

    for list_path in paths.lock().unwrap().iter() {
        ingest_file(list_path, &mut allow, &mut block);
    }

    ingest_plain_override(&cfg.allow, &mut allow);
    ingest_plain_override(&cfg.block, &mut block);

    let raw_block_count = block.len();
    let pruned = prune_subdomains(&allow, &mut block);

    if block.len() < cfg.min_domains {
        eprintln!(
            "error: sanity gate failed: only {} blocked domains (< min {})",
            block.len(),
            cfg.min_domains
        );
        std::process::exit(1);
    }

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let db_bytes = match build_binary_db(&allow, &block, now_ts) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: build_binary_db failed: {e}");
            std::process::exit(1);
        }
    };

    let tmp_out = cfg.out.with_extension("bin.tmp");
    {
        let mut f = match File::create(&tmp_out) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("error: create {} failed: {e}", tmp_out.display());
                std::process::exit(1);
            }
        };
        if let Err(e) = f.write_all(&db_bytes).and_then(|_| f.sync_all()) {
            eprintln!("error: write {} failed: {e}", tmp_out.display());
            std::process::exit(1);
        }
    }

    let db = match MmapFilterDb::open(&tmp_out) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: self-verify mmap failed: {e}");
            let _ = fs::remove_file(&tmp_out);
            std::process::exit(1);
        }
    };

    for &good in SANITY_GOOD_DOMAINS {
        if db.lookup(good.as_bytes()) == FilterDecision::Blocked {
            eprintln!("error: sanity gate failed: protected domain {good} is blocked!");
            drop(db);
            let _ = fs::remove_file(&tmp_out);
            std::process::exit(1);
        }
    }
    let meta = db.meta();
    drop(db);

    if let Err(e) = fs::rename(&tmp_out, &cfg.out) {
        eprintln!("error: atomic rename failed: {e}");
        std::process::exit(1);
    }

    println!(
        "{{\"ok\":true,\"raw_block\":{raw_block_count},\"pruned\":{pruned},\"allow_count\":{},\"block_count\":{},\"bytes\":{},\"sha256_prefix\":\"{}\"}}",
        meta.allow_count, meta.block_count, meta.file_bytes, meta.sha256_prefix
    );
}
