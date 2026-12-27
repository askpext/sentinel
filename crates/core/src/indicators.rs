use super::Report;
use regex::bytes::Regex;
use std::{net::IpAddr, sync::LazyLock};
static WIDE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u)(?:[\x20-\x7e]\x00){4,}").unwrap());
static SIGNAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i-u)https?://[^\x00-\x20"'<>]{1,512}|\b(?:\d{1,3}\.){3}\d{1,3}\b|[a-f0-9:]*:[a-f0-9:]*:[a-f0-9:]*|(?:~|/|\\)?\.ssh\b|\.env\b|chrome[/\\]user data|login data|firefox[/\\]profiles|logins\.json|discord[/\\]local storage|systemd/user|launchagents|currentversion[/\\]run(?:once)?|hooks\.slack\.com|discord(?:app)?\.com/api/webhooks|dexclassloader|runtime\.exec|classloader;->loadclass"#).unwrap()
});
static HOOK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i-u)\b(?:preinstall|postinstall|prepare|cmdclass|build-backend)\b["']?\s*[:=]|\b(?:eval|exec)\s*[( ]|\b(?:curl|wget)\b[^\r\n|]{0,512}\|\s*(?:/bin/)?(?:ba|z)?sh\b|[A-Za-z0-9+/]{128,}={0,2}"#).unwrap()
});
pub fn scan(r: &mut Report, b: &[u8], path: &str, source: bool) {
    let filename = path.rsplit(['/', '\\', '!']).next().unwrap_or("");
    if source && filename.eq_ignore_ascii_case("package.json") {
        if b.len() <= 2 * 1024 * 1024
            && let Ok(mut package) = serde_json::from_slice::<serde_json::Value>(b)
            && package.is_object()
        {
            package.sort_all_objects();
            // Lifecycle commands can contain JSON escapes. Scan decoded values and
            // cite their JSON path. Descriptions and metadata are not commands.
            if let Some(scripts) = package["scripts"].as_object() {
                for (i, (name, v)) in scripts.iter().enumerate() {
                    if i >= 2048 {
                        r.partial("script count limit");
                        break;
                    }
                    let Some(command) = v.as_str() else { continue };
                    let location = format!("{path}@/scripts/{}", super::short(name, 80));
                    if matches!(
                        name.as_str(),
                        "preinstall"
                            | "install"
                            | "postinstall"
                            | "prepare"
                            | "prepublish"
                            | "preprepare"
                            | "postprepare"
                    ) && !command.trim().is_empty()
                    {
                        r.add("Install hook", name, &location, 18);
                    }
                    detect(r, command.as_bytes(), &location, true, false);
                }
            }
            signals(r, b, path, 0, 1, false);
            return;
        }
        r.partial("package metadata could not be parsed");
    }
    let documentation = matches!(
        filename
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "md" | "mdx" | "rst"
    );
    detect(r, b, path, source && !documentation, true);
}
fn detect(r: &mut Report, b: &[u8], path: &str, source: bool, metadata: bool) {
    let binary = super::binary::magic(b);
    signals(r, b, path, 0, 1, binary);
    for (n, m) in WIDE.find_iter(b).enumerate() {
        if n >= 100000 {
            r.partial("indicator search limit");
            break;
        }
        let decoded: Vec<_> = m.as_bytes().iter().step_by(2).copied().collect();
        signals(r, &decoded, path, m.start(), 2, binary);
    }
    if !source {
        return;
    }
    for (i, m) in HOOK.find_iter(b).enumerate() {
        if i >= 4096 {
            r.partial("indicator search limit");
            break;
        }
        let v = String::from_utf8_lossy(m.as_bytes()).to_ascii_lowercase();
        let (group, points, label) =
            if v.starts_with("curl ") || v.starts_with("wget ") || v.contains('|') {
                ("Pipe to shell", 45, "download | shell")
            } else if v.starts_with("exec") || v.starts_with("eval") {
                ("Dynamic execution", 20, v.trim())
            } else if v.len() >= 128 {
                let hex = m.as_bytes().iter().all(|b| b.is_ascii_hexdigit());
                if super::entropy(m.as_bytes()) < if hex { 3.3 } else { 4.6 } {
                    continue;
                }
                (
                    "Encoded blob",
                    20,
                    if hex {
                        "high entropy hex"
                    } else {
                        "high entropy base64"
                    },
                )
            } else {
                if !metadata {
                    continue;
                }
                (
                    "Install hook",
                    18,
                    v.trim_end_matches(['"', '\'', ':', '=', ' ']),
                )
            };
        r.add(group, label, &format!("{path}@0x{:x}", m.start()), points)
    }
}
fn signals(r: &mut Report, b: &[u8], path: &str, base: usize, step: usize, binary: bool) {
    for (i, m) in SIGNAL.find_iter(b).enumerate() {
        if i >= 8192 {
            r.partial("indicator search limit");
            break;
        }
        let s = String::from_utf8_lossy(m.as_bytes());
        let lower = s.to_ascii_lowercase();
        // JavaScript process.env is an environment object, not a file path.
        if s == ".env"
            && b[..m.start()].ends_with(b"process")
            && (m.start() == 7
                || matches!(
                    b[m.start() - 8],
                    b' ' | b'\n' | b'\t' | b'(' | b'=' | b'{' | b',' | b';'
                ))
        {
            r.add(
                "Environment reference",
                "process.env",
                &format!("{path}@0x{:x}", base + (m.start() - 7) * step),
                0,
            );
            continue;
        }
        let webhook = lower.starts_with("https://hooks.slack.com/")
            || lower.starts_with("http://hooks.slack.com/")
            || ["discord.com", "discordapp.com"].iter().any(|host| {
                lower
                    .strip_prefix("https://")
                    .or_else(|| lower.strip_prefix("http://"))
                    .is_some_and(|v| v.starts_with(&format!("{host}/api/webhooks/")))
            });
        let (group, w) = if webhook
            || lower == "hooks.slack.com"
            || matches!(
                lower.as_str(),
                "discord.com/api/webhooks" | "discordapp.com/api/webhooks"
            ) {
            ("Webhook", 28)
        } else if lower.starts_with("http") {
            ("URL", 4)
        } else if lower.contains("classloader") || lower == "runtime.exec" {
            ("Dynamic loading", 25)
        } else if s.parse::<IpAddr>().is_ok() {
            // Reject namespace fragments such as std::fs and the bare unspecified address.
            let identifier = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
            let prefix = &b[m.start().saturating_sub(24)..m.start()];
            if prefix.to_ascii_lowercase().ends_with(b"version=\"")
                || prefix.to_ascii_lowercase().ends_with(b"version='")
            {
                continue;
            }
            if s == "::"
                || b.get(m.end()).is_some_and(identifier)
                || (step == 1 && m.start() > 0 && identifier(&b[m.start() - 1]))
            {
                continue;
            }
            // A single hex digit followed by :: is also common in symbol
            // fragments. Preserve the observation without letting it claim
            // the IP weight before an unambiguous address appears.
            if s.len() == 3
                && s.ends_with("::")
                && !(prefix.ends_with(b"[") && b.get(m.end()) == Some(&b']'))
            {
                ("Ambiguous address", 0)
            } else {
                ("IP", 12)
            }
        } else if lower.contains(':') || lower.as_bytes()[0].is_ascii_digit() {
            continue;
        } else if lower.contains("systemd")
            || lower.contains("currentversion")
            || lower.contains("launchagents")
        {
            ("Persistence", 24)
        } else if binary
            && lower == ".env"
            && !b[..m.start()].ends_with(b"/")
            && !b[..m.start()].ends_with(b"\\")
        {
            // A compiled-in default filename alone cannot establish file access.
            ("Environment filename", 6)
        } else {
            ("Path", 18)
        };
        r.add(
            group,
            &s,
            &format!("{path}@0x{:x}", base + step * m.start()),
            w,
        )
    }
}
