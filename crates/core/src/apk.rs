use super::{MB, Report, indicators};
use anyhow::{Result, ensure};
use std::io::{Cursor, Read};
const MAX_ENTRIES: usize = 10_000;
const EXPANSION: u64 = 256 * MB;

// Debit the shared budget as we read, even if a member later fails CRC.
fn member(r: &mut Report, entry: impl Read, size: u64, cap: u64) -> Result<Vec<u8>> {
    let limit = cap.min(EXPANSION.saturating_sub(r.expanded));
    ensure!(size <= limit, "archive member exceeds budget");
    let mut data = Vec::new();
    let result = entry.take(limit + 1).read_to_end(&mut data);
    r.expanded += data.len() as u64;
    result?;
    ensure!(
        data.len() as u64 == size && size <= limit,
        "archive size mismatch"
    );
    Ok(data)
}
pub fn inspect(r: &mut Report, b: &[u8], path: &str, depth: u8) -> Result<String> {
    let mut z = zip::ZipArchive::new(Cursor::new(b))?;
    ensure!(
        z.len() <= MAX_ENTRIES.saturating_sub(r.archive_entries),
        "aggregate archive entry limit exceeded"
    );
    r.archive_entries += z.len();
    if z.index_for_name("AndroidManifest.xml").is_none() {
        ensure!(
            !path.to_lowercase().ends_with(".apk"),
            "missing Android manifest"
        );
        let mut has_content = false;
        for i in 0..z.len() {
            let Ok(entry) = z.by_index(i) else {
                r.partial("unreadable archive member");
                r.add("Skipped", "Unreadable member", &format!("{path}!#{i}"), 0);
                continue;
            };
            if entry.is_dir() {
                continue;
            }
            let at = format!("{path}!{}", entry.name());
            let size = entry.size();
            has_content |= size > 0;
            let result =
                member(r, entry, size, 64 * MB).and_then(|bytes| r.inspect(&bytes, &at, depth + 1));
            if let Err(e) = result {
                r.partial("archive members skipped");
                r.add("Skipped", &e.to_string(), &at, 0)
            }
        }
        if !has_content {
            r.partial("empty archive");
        }
        return Ok("ZIP".into());
    }
    let mut found = false;
    for i in 0..z.len() {
        let entry = z.by_index(i)?;
        let name = entry.name().to_owned();
        let at = format!("{path}!{name}");
        let native = name.ends_with(".so");
        if native {
            r.add("Native library", &name, &at, 5)
        }
        let manifest = name == "AndroidManifest.xml";
        if !manifest && !name.ends_with(".dex") && !native {
            continue;
        }
        let limit = if manifest { 2 * MB } else { 64 * MB };
        let size = entry.size();
        let data = match member(r, entry, size, limit) {
            Ok(bytes) => bytes,
            Err(e) if !manifest => {
                r.partial("APK members skipped");
                r.add("Skipped", &e.to_string(), &at, 0);
                continue;
            }
            Err(e) => return Err(e),
        };
        if native {
            if let Err(e) = r.inspect(&data, &at, depth + 1) {
                r.partial("native library parsing failed");
                r.add("Skipped", &e.to_string(), &at, 0);
            }
            continue;
        }
        if manifest {
            ensure!(!found, "ambiguous manifest");
            found = true;
            let xml = if data.starts_with(&[3, 0]) {
                apk_info_axml::AXML::new(&mut data.as_slice(), None)?.get_xml_string()
            } else {
                String::from_utf8(data)?
            };
            ensure!(xml.len() <= 8 * MB as usize, "manifest XML too large");
            let opts = roxmltree::ParsingOptions {
                nodes_limit: 50_000,
                ..Default::default()
            };
            let doc = roxmltree::Document::parse_with_options(&xml, opts)?;
            ensure!(
                doc.root_element().has_tag_name("manifest"),
                "invalid manifest"
            );
            for node in doc.descendants().filter(|n| n.is_element()) {
                let tag = node.tag_name().name();
                let loc = format!("{at}@0x{:x}", node.range().start);
                for a in node.attributes() {
                    let key = a.name();
                    let v = a.value();
                    if (tag == "manifest" && key == "package")
                        || (tag == "uses-sdk" && key.ends_with("SdkVersion"))
                    {
                        r.add("Android", &format!("{key}={v}"), &loc, 0)
                    } else if (tag.starts_with("uses-permission") && key == "name")
                        || key == "permission"
                    {
                        let perm = v.rsplit('.').next().unwrap_or(v);
                        let dangerous = matches!(
                            perm,
                            "READ_SMS"
                                | "SEND_SMS"
                                | "RECEIVE_SMS"
                                | "BIND_ACCESSIBILITY_SERVICE"
                                | "SYSTEM_ALERT_WINDOW"
                                | "REQUEST_INSTALL_PACKAGES"
                                | "QUERY_ALL_PACKAGES"
                                | "RECORD_AUDIO"
                                | "READ_CONTACTS"
                                | "CAMERA"
                                | "READ_CALL_LOG"
                                | "ACCESS_FINE_LOCATION"
                                | "MANAGE_EXTERNAL_STORAGE"
                                | "BIND_DEVICE_ADMIN"
                                | "READ_PHONE_STATE"
                        );
                        r.add(
                            if dangerous {
                                "Sensitive permission"
                            } else {
                                "Permission"
                            },
                            v,
                            &loc,
                            if dangerous { 25 } else { 0 },
                        );
                    }
                }
            }
        } else {
            indicators::scan(r, &data, &at, false);
            if data.windows(19).any(|w| w == b"Ljava/lang/Runtime;")
                && data.split(|b| *b == 0).any(|s| s.ends_with(b"\x04exec"))
            {
                r.add(
                    "Dynamic execution",
                    "Runtime and exec strings co-occur",
                    &at,
                    20,
                )
            }
        }
    }
    ensure!(found, "ZIP has no AndroidManifest.xml");
    Ok("APK".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expansion_is_shared_even_after_a_size_mismatch() {
        let mut r = Report {
            expanded: EXPANSION - 3,
            ..Report::default()
        };
        assert!(member(&mut r, &b"ab"[..], 1, 64 * MB).is_err());
        assert_eq!(r.expanded, EXPANSION - 1);
        assert!(member(&mut r, &b"cd"[..], 2, 64 * MB).is_err());
        assert_eq!(member(&mut r, &b"e"[..], 1, 64 * MB).unwrap(), b"e");
        assert_eq!(r.expanded, EXPANSION);
    }
}
