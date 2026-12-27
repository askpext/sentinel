use super::{Report, entropy, indicators};
use anyhow::{Result, bail, ensure};
use goblin::{
    Object,
    mach::{Mach, MachO, load_command::CommandVariant},
};
pub fn magic(b: &[u8]) -> bool {
    b.starts_with(b"MZ")
        || b.starts_with(b"\x7fELF")
        || matches!(
            b.get(..4),
            Some(
                b"\xfe\xed\xfa\xce"
                    | b"\xce\xfa\xed\xfe"
                    | b"\xfe\xed\xfa\xcf"
                    | b"\xcf\xfa\xed\xfe"
                    | b"\xca\xfe\xba\xbe"
            )
        )
}
pub fn section(r: &mut Report, name: &str, data: &[u8], at: &str) {
    r.entropy_bytes += data.len() as u64;
    if r.entropy_bytes > 512 * super::MB {
        r.truncated = true;
        return;
    }
    let e = entropy(data);
    let packed = e > 7.;
    r.add(
        if packed { "Entropy" } else { "Section" },
        &format!("{e:.3}  {name}"),
        at,
        if packed { 20 } else { 0 },
    );
}
fn region(b: &[u8], start: u64, size: u64) -> Result<&[u8]> {
    ensure!(
        start <= b.len() as u64 && size <= b.len() as u64 - start,
        "section exceeds file"
    );
    Ok(&b[start as usize..(start + size) as usize])
}
fn import(r: &mut Report, s: &str, p: &str) {
    let name = s.trim_start_matches('_').to_ascii_lowercase();
    for (group, w, terms) in [
        (
            "Memory / injection",
            32,
            &[
                "virtualalloc",
                "virtualprotect",
                "writeprocessmemory",
                "createremotethread",
                "ptrace",
                "mprotect",
                "mach_vm_write",
            ][..],
        ),
        (
            "Network",
            8,
            &[
                "connect",
                "socket",
                "sendto",
                "wsastartup",
                "winhttp",
                "internetopen",
                "getaddrinfo",
                "curl_easy",
            ][..],
        ),
        (
            "Credentials",
            28,
            &[
                "credread",
                "credenumerate",
                "cryptunprotectdata",
                "secitemcopymatching",
                "seckeychain",
                "secret_password",
            ][..],
        ),
        ("Registry write", 8, &["regsetvalue", "regcreatekey"][..]),
        (
            "Persistence",
            24,
            &["createservice", "launchd", "smjobbless", "sd_bus"][..],
        ),
        (
            "Shell",
            22,
            &[
                "shellexecute",
                "createprocess",
                "winexec",
                "system",
                "popen",
                "execv",
                "posix_spawn",
            ][..],
        ),
    ] {
        if terms.iter().any(|&t| match t {
            "system" | "connect" | "socket" | "sendto" | "popen" | "ptrace" | "mprotect" => {
                name.split('@').next() == Some(t)
            }
            _ => name.starts_with(t),
        }) {
            r.add(group, s, &format!("{p}:imports"), w);
            break;
        }
    }
}
fn mach(r: &mut Report, obj: MachO<'_>, p: &str) -> Result<()> {
    let signed = obj
        .load_commands
        .iter()
        .any(|c| matches!(c.command, CommandVariant::CodeSignature(_)));
    r.add(
        "Signature",
        if signed {
            "LC_CODE_SIGNATURE present"
        } else {
            "No signature command"
        },
        p,
        0,
    );
    for seg in &obj.segments {
        for (s, bytes) in seg.sections()? {
            section(r, s.name()?, bytes, &format!("{p}@0x{:x}", s.offset))
        }
    }
    for sym in obj.imports()? {
        import(r, sym.name, p)
    }
    Ok(())
}
pub fn inspect(r: &mut Report, b: &[u8], path: &str) -> Result<String> {
    let kind = match Object::parse(b)? {
        Object::PE(pe) => {
            let signed = pe
                .header
                .optional_header
                .and_then(|h| h.data_directories.get_certificate_table().copied())
                .is_some_and(|c| c.size > 0 && c.virtual_address > 0);
            r.add(
                "Signature",
                if signed {
                    "Certificate directory present"
                } else {
                    "No certificate directory"
                },
                path,
                0,
            );
            for s in pe.sections {
                let offset = s.pointer_to_raw_data as u64;
                section(
                    r,
                    s.name()?,
                    region(b, offset, s.size_of_raw_data as u64)?,
                    &format!("{path}@0x{offset:x}"),
                )
            }
            for i in pe.imports {
                import(r, &i.name, path)
            }
            if pe.is_64 { "PE64" } else { "PE32" }
        }
        Object::Elf(elf) => {
            for (index, s) in elf.section_headers.iter().enumerate() {
                if s.sh_type != goblin::elf::section_header::SHT_NOBITS
                    && s.sh_type != goblin::elf::section_header::SHT_NULL
                {
                    section(
                        r,
                        elf.shdr_strtab
                            .get_at(s.sh_name)
                            .filter(|v| !v.is_empty())
                            .unwrap_or(&format!("section {index}")),
                        region(b, s.sh_offset, s.sh_size)?,
                        &format!("{path}@0x{:x}", s.sh_offset),
                    )
                }
            }
            for sym in elf.dynsyms.iter().filter(|s| s.st_shndx == 0) {
                if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                    import(r, name, path)
                }
            }
            "ELF"
        }
        Object::Mach(Mach::Binary(obj)) => {
            mach(r, obj, path)?;
            "MACH-O"
        }
        Object::Mach(Mach::Fat(fat)) => {
            for (n, arch) in fat.iter_arches().enumerate() {
                ensure!(n < 16, "too many architectures");
                mach(r, MachO::parse(arch?.slice(b), 0)?, &format!("{path}[{n}]"))?
            }
            "MACH-O"
        }
        _ => bail!("unsupported executable format"),
    };
    indicators::scan(r, b, path, false);
    Ok(kind.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguish_api_names_from_prefixes() {
        let mut r = Report::default();
        for v in [
            "SystemParametersInfoForDpi",
            "ConnectNamedPipe",
            "SystemTimeToFileTime",
        ] {
            import(&mut r, v, "a")
        }
        assert!(r.facts.is_empty());
        import(&mut r, "RegSetValueExW", "a");
        assert_eq!(r.facts[0].group, "Registry write");
        import(&mut r, "_system", "a");
        assert_eq!(r.facts[1].group, "Shell");
    }
}
