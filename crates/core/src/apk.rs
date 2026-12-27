use super::{MB, Report, indicators};
use anyhow::{Result, ensure};
use std::io::{Cursor, Read};
pub fn inspect(r: &mut Report, b: &[u8], path: &str, depth: u8) -> Result<String> {
    let mut z = zip::ZipArchive::new(Cursor::new(b))?;
    ensure!(z.len() <= 10000, "APK entry limit exceeded");
    if z.index_for_name("AndroidManifest.xml").is_none() {
        ensure!(
            !path.to_lowercase().ends_with(".apk"),
            "missing Android manifest"
        );
        for i in 0..z.len() {
            let entry = z.by_index(i)?;
            if entry.is_dir() {
                continue;
            }
            let at = format!("{path}!{}", entry.name());
            let limit = (256 * MB).saturating_sub(r.expanded).min(64 * MB);
            if entry.size() > limit {
                r.truncated = true;
                continue;
            }
            let mut data = Vec::new();
            entry.take(limit + 1).read_to_end(&mut data)?;
            ensure!(
                data.len() as u64 <= limit,
                "archive expansion budget exceeded"
            );
            r.expanded += data.len() as u64;
            if let Err(e) = r.inspect(&data, &at, depth + 1) {
                r.truncated = true;
                r.add("Skipped", &e.to_string(), &at, 0)
            }
        }
        return Ok("ZIP".into());
    }
    let mut found = false;
    for i in 0..z.len() {
        let entry = z.by_index(i)?;
        let name = entry.name().to_owned();
        let at = format!("{path}!{name}");
        if name.ends_with(".so") {
            r.add("Native library", &name, &at, 5)
        }
        let manifest = name == "AndroidManifest.xml";
        if !manifest && !name.ends_with(".dex") {
            continue;
        }
        let limit = if manifest { 2 * MB } else { 64 * MB };
        ensure!(entry.size() <= limit, "APK member too large");
        let mut data = Vec::new();
        entry.take(limit + 1).read_to_end(&mut data)?;
        r.expanded += data.len() as u64;
        ensure!(
            data.len() as u64 <= limit && r.expanded <= 256 * MB,
            "APK decompression budget exceeded"
        );
        if manifest {
            ensure!(!found, "ambiguous manifest");
            found = true;
            let xml = if data.starts_with(&[3, 0]) {
                apk_info_axml::AXML::new(&mut data.as_slice(), None)?.get_xml_string()
            } else {
                String::from_utf8(data)?
            };
            let doc = roxmltree::Document::parse(&xml)?;
            ensure!(
                doc.root_element().has_tag_name("manifest"),
                "invalid manifest"
            );
            for node in doc.descendants().filter(|n| n.is_element()) {
                let tag = node.tag_name().name();
                let loc = format!("{at}:{}", doc.text_pos_at(node.range().start).row);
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
