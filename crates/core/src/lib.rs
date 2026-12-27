//! Static inspection. No child processes, target loading, or network access in scan().
#[cfg(not(target_arch = "wasm32"))]
pub mod ai;
mod apk;
mod binary;
mod indicators;
#[cfg(not(target_arch = "wasm32"))]
pub mod worker;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
#[cfg(not(target_arch = "wasm32"))]
use std::{fs, io::Read, path::Path};

const MB: u64 = 1024 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Fact {
    pub group: String,
    pub value: String,
    pub at: String,
    pub points: u8,
}
#[derive(Default, Debug, Serialize, Deserialize)]
pub struct Report {
    pub name: String,
    pub kind: String,
    pub bytes: u64,
    pub sha256: String,
    pub files: usize,
    pub facts: Vec<Fact>,
    pub score: u8,
    pub tier: String,
    pub truncated: bool,
    pub limits: BTreeSet<String>,
    #[serde(skip)]
    archive_entries: usize,
    #[serde(skip)]
    seen: BTreeSet<(&'static str, String)>,
    #[serde(skip)]
    weighted: BTreeSet<&'static str>,
    #[serde(skip)]
    expanded: u64,
    #[serde(skip)]
    entropy_bytes: u64,
}
fn short(s: &str, n: usize) -> String {
    let mut v: String = s
        .chars()
        .take(n)
        .map(|c| {
            if c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
                '�'
            } else {
                c
            }
        })
        .collect();
    if v.len() < s.len() && s.chars().nth(n).is_some() {
        v.push('…')
    }
    v
}
impl Report {
    fn partial(&mut self, reason: &'static str) {
        self.truncated = true;
        self.limits.insert(reason.to_owned());
    }
    fn add(&mut self, group: &'static str, value: &str, at: &str, weight: u8) {
        let value = short(value, 240);
        let unique = matches!(group, "URL" | "IP" | "Path" | "Webhook");
        let at = short(at, 320);
        let key = if unique {
            value.clone()
        } else {
            format!("{at}\0{value}")
        };
        if self.facts.len() >= 8192 && (weight == 0 || self.weighted.contains(group)) {
            self.partial("evidence limit");
            return;
        }
        if !self.seen.insert((group, key)) {
            return;
        }
        let points = if weight != 0 && self.weighted.insert(group) {
            weight
        } else {
            0
        };
        self.score = self.score.saturating_add(points).min(100);
        self.facts.push(Fact {
            group: group.into(),
            value,
            at,
            points,
        });
    }
    /// The analyst never needs file names, paths, hashes or arbitrary strings.
    /// Only engine-defined categories, evidence IDs and numeric scores leave.
    pub fn analyst_dossier(&self) -> String {
        let mut summary = json!({"type":self.kind,"score":self.score,"tier":self.tier,"partial":self.truncated,"limits":self.limits,"evidence":[]});
        let mut categories = std::collections::BTreeMap::new();
        for (id, f) in self.facts.iter().enumerate() {
            let entry = categories.entry(f.group.as_str()).or_insert((id, 0, 0));
            if f.points > 0 {
                entry.0 = id;
                entry.1 = f.points
            }
            entry.2 += 1;
        }
        let mut groups: Vec<_> = categories.into_iter().collect();
        groups.sort_by_key(|(_, (_, points, _))| std::cmp::Reverse(*points));
        for (kind, (id, points, count)) in groups {
            summary["evidence"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id":id,"kind":kind,"points":points,"count":count}));
            if summary.to_string().len() > 4096 {
                summary["evidence"].as_array_mut().unwrap().pop();
                break;
            }
        }
        summary.sort_all_objects();
        summary.to_string()
    }
    pub fn dossier(&self) -> String {
        let mut x = json!({"name":short(&self.name,64),"type":self.kind,"bytes":self.bytes,"files":self.files,"sha256":self.sha256,"tier":self.tier,"score":self.score,"partial":self.truncated,"limits":self.limits,"total":self.facts.len(),"evidence":[]});
        let mut seen = BTreeSet::new();
        let mut sorted: Vec<_> = self.facts.iter().enumerate().collect();
        sorted.sort_by_key(|(_, f)| std::cmp::Reverse(f.points));
        // Never rely on the order in which a sort calls its key function.
        let (mut first, rest): (Vec<_>, Vec<_>) = sorted
            .into_iter()
            .partition(|(_, f)| seen.insert(f.group.as_str()));
        first.sort_by_key(|(_, f)| f.group == "Section");
        for (i, f) in first.into_iter().chain(rest).take(64) {
            let value = if matches!(f.group.as_str(), "URL" | "Webhook") {
                // Keep URL credentials, query strings and webhook tokens local.
                url::Url::parse(&f.value)
                    .map(|u| u.origin().ascii_serialization())
                    .unwrap_or_else(|_| "redacted endpoint".into())
            } else {
                f.value.clone()
            };
            let row = json!({"id":i,"kind":f.group,"value":short(&value,90),"at":short(&f.at,96),"points":f.points});
            let a = x["evidence"].as_array_mut().unwrap();
            a.push(row);
            if x.to_string().len() > 4096 {
                x["evidence"].as_array_mut().unwrap().pop();
                break;
            }
        }
        // GPUI enables serde_json/preserve_order. Keep the wire format canonical.
        x.sort_all_objects();
        x.to_string()
    }
    fn inspect(&mut self, data: &[u8], path: &str, depth: u8) -> Result<String> {
        if data.is_empty() {
            if depth == 0 && self.kind.is_empty() {
                self.partial("empty input");
            }
            return Ok("EMPTY".into());
        }
        if binary::magic(data) {
            return binary::inspect(self, data, path);
        }
        if data.starts_with(b"PK\x03\x04")
            || data.starts_with(b"PK\x05\x06")
            || path.to_lowercase().ends_with(".apk")
        {
            ensure!(depth < 3, "nested archive depth exceeded");
            return apk::inspect(self, data, path, depth);
        }
        let ext = path
            .rsplit_once('.')
            .map(|(_, s)| s.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(ext.as_str(), "exe" | "dll" | "elf" | "so" | "dylib" | "zip") {
            self.partial("file format unrecognized");
            self.add("Format", "Expected header missing", path, 0);
        }
        let script = !data.iter().take(4096).any(|b| *b == 0);
        indicators::scan(self, data, path, script);
        if !script {
            binary::section(self, "raw", data, path);
        }
        Ok(if script { "SOURCE" } else { "DATA" }.into())
    }
}
#[cfg(not(target_arch = "wasm32"))]
fn read(path: &Path, remaining: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_file() && !link(&meta), "expected regular file");
    let limit = remaining.min(250 * MB);
    ensure!(meta.len() <= limit, "input exceeds scan budget");
    let mut bytes = Vec::new();
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = opts.open(path)?;
    let opened = file.metadata()?;
    ensure!(
        opened.is_file() && !link(&opened) && opened.len() <= limit,
        "file changed before opening"
    );
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == opened.len(),
        "input changed during scan"
    );
    Ok(bytes)
}
#[cfg(not(target_arch = "wasm32"))]
fn link(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        m.is_symlink()
    }
}
#[cfg(not(target_arch = "wasm32"))]
pub fn scan(path: impl AsRef<Path>) -> Result<Report> {
    let p = path.as_ref();
    let meta = fs::symlink_metadata(p)?;
    ensure!(!link(&meta), "links are unsupported");
    let name = p
        .file_name()
        .unwrap_or(p.as_os_str())
        .to_string_lossy()
        .into_owned();
    let mut r = Report {
        name: short(&name, 180),
        ..Default::default()
    };
    let mut hash = Sha256::new();
    if meta.is_dir() {
        r.kind = if name.ends_with(".app") {
            "APP"
        } else {
            "REPO"
        }
        .into();
        let mut paths = Vec::new();
        let entries = walkdir::WalkDir::new(p)
            .follow_links(false)
            .max_depth(65)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || e.file_name() != ".git");
        for (index, entry) in entries.enumerate() {
            if index > 12000 {
                anyhow::bail!("directory exceeds 12000 entries; select a smaller folder");
            }
            let item = entry?;
            if item.depth() == 0 {
                continue;
            }
            let m = fs::symlink_metadata(item.path())?;
            if link(&m) || item.depth() > 64 {
                r.partial("links or deep entries skipped");
                continue;
            }
            if m.is_dir() {
                continue;
            }
            let rel = item
                .path()
                .strip_prefix(p)?
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            paths.push((rel, item.into_path()));
        }
        paths.sort_by(|a, b| a.0.split('/').cmp(b.0.split('/')));
        for (rel, path) in paths {
            let Ok(data) = read(&path, 512 * MB - r.bytes) else {
                r.partial("file unreadable or over budget");
                r.add("Skipped", "Unreadable or over budget", &rel, 0);
                continue;
            };
            add_file(&mut r, &mut hash, &rel, &data);
        }
    } else {
        return scan_bytes(&name, &read(p, 250 * MB)?);
    }
    Ok(finish(r, hash))
}
fn add_file(r: &mut Report, hash: &mut Sha256, rel: &str, data: &[u8]) {
    hash.update((rel.len() as u64).to_le_bytes());
    hash.update(rel.as_bytes());
    hash.update(Sha256::digest(data));
    r.bytes += data.len() as u64;
    r.files += 1;
    if let Err(e) = r.inspect(data, rel, 0) {
        r.partial("member parsing failed");
        r.add("Skipped", &e.to_string(), rel, 0)
    }
}
pub fn scan_bytes(name: &str, data: &[u8]) -> Result<Report> {
    ensure!(data.len() as u64 <= 250 * MB, "file exceeds 250 MiB");
    let mut r = Report {
        name: short(name, 180),
        bytes: data.len() as u64,
        files: 1,
        ..Default::default()
    };
    let mut hash = Sha256::new();
    hash.update(data);
    r.kind = r.inspect(data, name, 0).context("cannot inspect file")?;
    Ok(finish(r, hash))
}
pub fn scan_virtual_files(name: &str, mut files: Vec<(String, Vec<u8>)>) -> Result<Report> {
    let mut r = Report {
        name: short(name, 180),
        kind: if name.ends_with(".app") {
            "APP"
        } else {
            "REPO"
        }
        .into(),
        ..Default::default()
    };
    let mut hash = Sha256::new();
    ensure!(files.len() <= 12000, "too many files");
    files.sort_by(|a, b| a.0.split('/').cmp(b.0.split('/')));
    ensure!(
        files.windows(2).all(|w| w[0].0 != w[1].0),
        "duplicate relative path"
    );
    for (path, data) in files {
        if path.split('/').any(|s| s == ".git") {
            continue;
        }
        ensure!(
            !path.split('/').any(|s| matches!(s, "" | "." | "..")),
            "invalid virtual file name"
        );
        if r.files >= 12000
            || path.split('/').count() > 64
            || data.len() as u64 > 250 * MB
            || r.bytes + data.len() as u64 > 512 * MB
        {
            r.partial("virtual input limit");
            continue;
        }
        add_file(&mut r, &mut hash, &path, &data)
    }
    Ok(finish(r, hash))
}
fn finish(mut r: Report, hash: Sha256) -> Report {
    r.sha256 = format!("{:x}", hash.finalize());
    if r.files == 0 {
        r.partial("no files inspected")
    }
    r.tier = match r.score {
        75.. => "CRITICAL",
        45.. => "HIGH",
        15.. => "REVIEW",
        _ if r.truncated => "REVIEW",
        _ => "LOW",
    }
    .into();
    r
}
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in bytes {
        counts[*b as usize] += 1
    }
    counts
        .into_iter()
        .filter(|&n| n > 0)
        .map(|n| {
            let p = n as f64 / bytes.len() as f64;
            -p * p.log2()
        })
        .sum()
}
#[cfg(test)]
mod test {
    #[test]
    fn entropy_extremes() {
        assert_eq!(super::entropy(&[]), 0.);
        assert_eq!(super::entropy(&(0..=255).collect::<Vec<u8>>()), 8.);
    }
}
