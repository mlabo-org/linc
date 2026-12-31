use std::fs;
use std::path::{Path, PathBuf};

use crate::ir::json_str;
use crate::stamp::LINC_META_MAGIC;

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const FAT_MAGIC: u32 = 0xCAFE_BABE;
const FAT_CIGAM: u32 = 0xBEBA_FECA;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const LC_SEGMENT_64: u32 = 0x19;
const LC_SYMTAB: u32 = 0x02;
const LC_BUILD_VERSION: u32 = 0x32;

#[derive(Debug, Clone)]
pub struct InspectResult {
    pub input_path: String,
    pub exists: bool,
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub resolved_path: Option<String>,
    pub is_app_bundle: bool,
    pub app_bundle_path: Option<String>,
    pub binary_path: Option<String>,
    pub binary_bytes: u64,
    pub status: String, // "linc_stamped" | "linc_unstamped" | "other_macho" | "script" | "other_file" | "missing"
    pub stamped: bool,
    pub stamp_json: Option<String>,
    pub bundle_id: Option<String>,
    pub app_name: Option<String>,
    pub has_linc_mangled_syms: bool,
    pub macho_ntools: Option<u32>,
}

impl InspectResult {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push('{');
        out.push_str("\"ok\":true");
        out.push_str(&format!(",\"input_path\":{}", json_str(&self.input_path)));
        out.push_str(&format!(",\"exists\":{}", self.exists));
        out.push_str(&format!(",\"is_symlink\":{}", self.is_symlink));
        push_opt(&mut out, "symlink_target", self.symlink_target.as_deref());
        push_opt(&mut out, "resolved_path", self.resolved_path.as_deref());
        out.push_str(&format!(",\"is_app_bundle\":{}", self.is_app_bundle));
        push_opt(&mut out, "app_bundle_path", self.app_bundle_path.as_deref());
        push_opt(&mut out, "binary_path", self.binary_path.as_deref());
        out.push_str(&format!(",\"binary_bytes\":{}", self.binary_bytes));
        out.push_str(&format!(",\"status\":{}", json_str(&self.status)));
        out.push_str(&format!(",\"stamped\":{}", self.stamped));
        out.push_str(",\"stamp\":");
        match &self.stamp_json {
            Some(raw) => out.push_str(raw),
            None => out.push_str("null"),
        }
        push_opt(&mut out, "bundle_id", self.bundle_id.as_deref());
        push_opt(&mut out, "app_name", self.app_name.as_deref());
        out.push_str(&format!(
            ",\"has_linc_mangled_syms\":{}",
            self.has_linc_mangled_syms
        ));
        match self.macho_ntools {
            Some(n) => out.push_str(&format!(",\"macho_ntools\":{}", n)),
            None => out.push_str(",\"macho_ntools\":null"),
        }
        out.push('}');
        out
    }
}

fn push_opt(out: &mut String, key: &str, val: Option<&str>) {
    out.push_str(&format!(",\"{}\":", key));
    match val {
        Some(s) => out.push_str(&json_str(s)),
        None => out.push_str("null"),
    }
}

pub fn inspect_path(target: &Path) -> InspectResult {
    let input_path = target.display().to_string();
    let lmeta = fs::symlink_metadata(target).ok();
    let is_symlink = lmeta
        .as_ref()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let symlink_target = if is_symlink {
        fs::read_link(target).ok().map(|p| p.display().to_string())
    } else {
        None
    };

    let canon = fs::canonicalize(target).ok();
    let Some(resolved) = canon else {
        return InspectResult {
            input_path,
            exists: false,
            is_symlink,
            symlink_target,
            resolved_path: None,
            is_app_bundle: false,
            app_bundle_path: None,
            binary_path: None,
            binary_bytes: 0,
            status: "missing".to_string(),
            stamped: false,
            stamp_json: None,
            bundle_id: None,
            app_name: None,
            has_linc_mangled_syms: false,
            macho_ntools: None,
        };
    };

    let resolved_path = Some(resolved.display().to_string());
    let mut is_app_bundle = false;
    let mut app_bundle_path: Option<String> = None;
    let mut bundle_id: Option<String> = None;
    let mut app_name: Option<String> = None;

    let bin_path: Option<PathBuf> = if resolved.is_dir()
        && resolved.join("Contents/Info.plist").is_file()
    {
        is_app_bundle = true;
        app_bundle_path = Some(resolved.display().to_string());
        let plist_str = fs::read_to_string(resolved.join("Contents/Info.plist")).ok();
        if let Some(ref ps) = plist_str {
            bundle_id = extract_plist_string(ps, "CFBundleIdentifier");
            app_name = extract_plist_string(ps, "CFBundleName");
            if let Some(exec_name) = extract_plist_string(ps, "CFBundleExecutable") {
                Some(resolved.join("Contents/MacOS").join(exec_name))
            } else {
                first_file_in_dir(&resolved.join("Contents/MacOS"))
            }
        } else {
            first_file_in_dir(&resolved.join("Contents/MacOS"))
        }
    } else if resolved.is_file() {
        // Also detect if caller passed `Foo.app/Contents/MacOS/foo` directly
        if let Some(macos_dir) = resolved.parent() {
            if macos_dir.file_name().and_then(|s| s.to_str()) == Some("MacOS") {
                if let Some(contents_dir) = macos_dir.parent() {
                    if contents_dir.file_name().and_then(|s| s.to_str()) == Some("Contents") {
                        if let Some(app_dir) = contents_dir.parent() {
                            if contents_dir.join("Info.plist").is_file() {
                                is_app_bundle = true;
                                app_bundle_path = Some(app_dir.display().to_string());
                                if let Ok(ps) = fs::read_to_string(contents_dir.join("Info.plist")) {
                                    bundle_id = extract_plist_string(&ps, "CFBundleIdentifier");
                                    app_name = extract_plist_string(&ps, "CFBundleName");
                                }
                            }
                        }
                    }
                }
            }
        }
        Some(resolved.clone())
    } else {
        None
    };

    let Some(bin) = bin_path.filter(|p| p.is_file()) else {
        return InspectResult {
            input_path,
            exists: true,
            is_symlink,
            symlink_target,
            resolved_path,
            is_app_bundle,
            app_bundle_path,
            binary_path: None,
            binary_bytes: 0,
            status: "other_file".to_string(),
            stamped: false,
            stamp_json: None,
            bundle_id,
            app_name,
            has_linc_mangled_syms: false,
            macho_ntools: None,
        };
    };

    let bytes = match fs::read(&bin) {
        Ok(b) => b,
        Err(_) => {
            return InspectResult {
                input_path,
                exists: true,
                is_symlink,
                symlink_target,
                resolved_path,
                is_app_bundle,
                app_bundle_path,
                binary_path: Some(bin.display().to_string()),
                binary_bytes: 0,
                status: "other_file".to_string(),
                stamped: false,
                stamp_json: None,
                bundle_id,
                app_name,
                has_linc_mangled_syms: false,
                macho_ntools: None,
            };
        }
    };

    let binary_bytes = bytes.len() as u64;
    let binary_path = Some(bin.display().to_string());

    if bytes.starts_with(b"#!") {
        return InspectResult {
            input_path,
            exists: true,
            is_symlink,
            symlink_target,
            resolved_path,
            is_app_bundle,
            app_bundle_path,
            binary_path,
            binary_bytes,
            status: "script".to_string(),
            stamped: false,
            stamp_json: None,
            bundle_id,
            app_name,
            has_linc_mangled_syms: false,
            macho_ntools: None,
        };
    }

    if let Some(parsed) = parse_macho_arm64(&bytes) {
        let stamped = parsed.stamp_json.is_some();
        let status = if stamped {
            "linc_stamped"
        } else if parsed.has_linc_mangled_syms {
            "linc_unstamped"
        } else {
            "other_macho"
        };
        return InspectResult {
            input_path,
            exists: true,
            is_symlink,
            symlink_target,
            resolved_path,
            is_app_bundle,
            app_bundle_path,
            binary_path,
            binary_bytes,
            status: status.to_string(),
            stamped,
            stamp_json: parsed.stamp_json,
            bundle_id,
            app_name,
            has_linc_mangled_syms: parsed.has_linc_mangled_syms,
            macho_ntools: parsed.ntools,
        };
    }

    InspectResult {
        input_path,
        exists: true,
        is_symlink,
        symlink_target,
        resolved_path,
        is_app_bundle,
        app_bundle_path,
        binary_path,
        binary_bytes,
        status: "other_file".to_string(),
        stamped: false,
        stamp_json: None,
        bundle_id,
        app_name,
        has_linc_mangled_syms: false,
        macho_ntools: None,
    }
}

struct MachoInspect {
    stamp_json: Option<String>,
    has_linc_mangled_syms: bool,
    ntools: Option<u32>,
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let sl = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]))
}

fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let sl = data.get(off..off + 4)?;
    Some(u32::from_be_bytes([sl[0], sl[1], sl[2], sl[3]]))
}

fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let sl = data.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7],
    ]))
}

fn parse_macho_arm64(bytes: &[u8]) -> Option<MachoInspect> {
    let magic = read_u32_le(bytes, 0)?;
    let slice: &[u8] = if magic == MH_MAGIC_64 {
        bytes
    } else if magic == FAT_CIGAM || magic == FAT_MAGIC {
        // Fat/universal binary (big-endian fat_header): locate ARM64 slice.
        let nfat = read_u32_be(bytes, 4)? as usize;
        let mut found: Option<&[u8]> = None;
        for i in 0..nfat {
            let arch_off = 8 + i * 20;
            let cputype = read_u32_be(bytes, arch_off)?;
            let offset = read_u32_be(bytes, arch_off + 8)? as usize;
            let size = read_u32_be(bytes, arch_off + 12)? as usize;
            if cputype == CPU_TYPE_ARM64 {
                found = bytes.get(offset..offset.checked_add(size)?);
                break;
            }
        }
        let s = found?;
        if read_u32_le(s, 0)? != MH_MAGIC_64 {
            return None;
        }
        s
    } else {
        return None;
    };

    let ncmds = read_u32_le(slice, 16)? as usize;
    let sizeofcmds = read_u32_le(slice, 20)? as usize;
    if 32 + sizeofcmds > slice.len() {
        return None;
    }

    let mut stamp_json: Option<String> = None;
    let mut has_linc_mangled_syms = false;
    let mut ntools: Option<u32> = None;

    let mut off = 32usize;
    let end = 32 + sizeofcmds;
    for _ in 0..ncmds {
        if off + 8 > end {
            break;
        }
        let cmd = read_u32_le(slice, off)?;
        let cmdsize = read_u32_le(slice, off + 4)? as usize;
        if cmdsize < 8 || off + cmdsize > end {
            break;
        }
        match cmd {
            LC_SEGMENT_64 if cmdsize >= 72 => {
                let segname = cstr16(&slice[off + 8..off + 24]);
                let nsects = read_u32_le(slice, off + 64)? as usize;
                if segname == "__TEXT" {
                    for sidx in 0..nsects {
                        let soff = off + 72 + sidx * 80;
                        if soff + 80 > off + cmdsize {
                            break;
                        }
                        let sectname = cstr16(&slice[soff..soff + 16]);
                        if sectname == "__linc_meta" {
                            let sect_size = read_u64_le(slice, soff + 40)? as usize;
                            let sect_file_off = read_u32_le(slice, soff + 48)? as usize;
                            if let Some(raw) = slice.get(sect_file_off..sect_file_off.saturating_add(sect_size)) {
                                if let Some(json_bytes) = raw.strip_prefix(LINC_META_MAGIC) {
                                    // Trim any trailing NUL padding just in case.
                                    let trimmed = match json_bytes.iter().position(|&b| b == 0) {
                                        Some(idx) => &json_bytes[..idx],
                                        None => json_bytes,
                                    };
                                    if let Ok(js) = std::str::from_utf8(trimmed) {
                                        let t = js.trim();
                                        if t.starts_with('{') && t.ends_with('}') {
                                            stamp_json = Some(t.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            LC_BUILD_VERSION if cmdsize >= 24 => {
                ntools = read_u32_le(slice, off + 20);
            }
            LC_SYMTAB if cmdsize >= 24 => {
                let stroff = read_u32_le(slice, off + 16)? as usize;
                let strsize = read_u32_le(slice, off + 20)? as usize;
                if let Some(strtab) = slice.get(stroff..stroff.saturating_add(strsize)) {
                    for entry in strtab.split(|&b| b == 0) {
                        if is_linc_mangled_sym(entry) {
                            has_linc_mangled_syms = true;
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
        off += cmdsize;
    }

    Some(MachoInspect {
        stamp_json,
        has_linc_mangled_syms,
        ntools,
    })
}

/// Detects `linc`'s bijective module symbol mangling: `_L<digits>_<digits><ident>...__<fn>`.
fn is_linc_mangled_sym(s: &[u8]) -> bool {
    if !s.starts_with(b"_L") || s.len() < 8 {
        return false;
    }
    let mut i = 2;
    let d_start = i;
    while i < s.len() && s[i].is_ascii_digit() {
        i += 1;
    }
    if i == d_start || i >= s.len() || s[i] != b'_' {
        return false;
    }
    i += 1;
    let d2_start = i;
    while i < s.len() && s[i].is_ascii_digit() {
        i += 1;
    }
    if i == d2_start || i >= s.len() {
        return false;
    }
    s[i..].windows(2).any(|w| w == b"__")
}

fn cstr16(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

fn first_file_in_dir(dir: &Path) -> Option<PathBuf> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_file())
        .collect();
    entries.sort();
    entries.into_iter().next()
}

fn extract_plist_string(plist_xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{}</key>", key);
    let idx = plist_xml.find(&needle)?;
    let rest = &plist_xml[idx + needle.len()..];
    let s_start = rest.find("<string>")?;
    let after = &rest[s_start + "<string>".len()..];
    let s_end = after.find("</string>")?;
    Some(after[..s_end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{arm64, bundle, frontend, macho, opt, project, stamp};
    use std::process::Command;

    #[test]
    fn meta_manifest_and_macho_stamp_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "linc_stamp_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");

        let main_linc = r#"module stamp_demo
import "std/sys.linc" as sys

fn @main() -> i64 eff[io]
  block @entry
    %pid:i64 = call @sys::c_getpid()
    %zero:i64 = const.i64 0
    %ok:bool = gt.i64 %pid %zero
    cbr %ok @good @bad
  block @good
    %r42:i64 = const.i64 42
    ret.i64 %r42
  block @bad
    %r1:i64 = const.i64 1
    ret.i64 %r1
end
"#;
        fs::write(tmp.join("main.linc"), main_linc).expect("write main.linc");

        let manifest = r#"[package]
name = "stamp-demo"
version = "0.2.0"
entry = "main.linc"
kind = "gui"
min_macos = "14.0"

[bundle]
app_name = "StampDemo"
bundle_id = "org.mlabo.stamp-demo"

[meta]
capability = "demo-slot"
description = "Stamp verification demo"
role = "ab"
replaces = "rust"
switch_cmd = "~/.local/bin/demo-switch"
switch_modes = ["linc", "rust"]
switch_usage = "demo-switch status|linc|rust"
switch_notes = "Test note"
"#;
        let manifest_path = tmp.join("linc.toml");
        fs::write(&manifest_path, manifest).expect("write linc.toml");

        let spec = project::resolve_project_input(&manifest_path).expect("resolve manifest");
        assert_eq!(spec.meta.capability.as_deref(), Some("demo-slot"));
        assert_eq!(spec.meta.role.as_deref(), Some("ab"));
        assert_eq!(spec.meta.switch_modes, vec!["linc", "rust"]);

        // Invalid role must fail cleanly
        assert!(project::parse_manifest_str(
            "[package]\nname = \"x\"\nentry = \"main.linc\"\n[meta]\nrole = \"invalid\"\n",
            &tmp
        )
        .is_err());

        let prog = frontend::load_program_with_roots(&spec.entry_path, &spec.module_roots)
            .expect("load prog");
        let rep = crate::check_program_full(&prog);
        assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);

        let build_prog = opt::optimize_program_with_options(&prog, false);
        let st = stamp::BuildStamp::from_build(
            &spec,
            "gui",
            "release",
            true,
            false,
            "-",
            Some("org.mlabo.stamp-demo"),
        );
        let meta_bytes = st.to_section_bytes();

        let img = arm64::compile_program_with_options(
            &build_prog,
            arm64::CompileOptions {
                debug_checks: false,
                rpaths: Vec::new(),
                dylib_install_name: None,
                meta_len: meta_bytes.len(),
            },
        )
        .expect("compile");

        let bin_path = tmp.join("stamp-demo");
        macho::write_macho_arm64_stamped(
            &bin_path,
            &img.bytes,
            Some(&meta_bytes),
            &img.imports,
            &img.symbols,
            img.bss_size,
            spec.min_macos,
            &[],
            macho::SignOptions::default(),
        )
        .expect("emit stamped macho");

        // Verify emitted binary with GOT import actually runs and returns 42!
        let status = Command::new(&bin_path).status().expect("run stamped bin");
        assert_eq!(status.code(), Some(42));

        // Verify inspect reads __TEXT,__linc_meta cleanly
        let ins = inspect_path(&bin_path);
        assert_eq!(ins.status, "linc_stamped");
        assert!(ins.stamped);
        let sjson = ins.stamp_json.expect("stamp json");
        assert!(sjson.contains("\"capability\":\"demo-slot\""));
        assert!(sjson.contains("\"switch_usage\":\"demo-switch status|linc|rust\""));

        // Verify bundle emits Info.plist LincMetadata AND inspect resolves .app bundle
        let app_path = tmp.join("StampDemo.app");
        let art = bundle::package_app_bundle_with_stamp(&spec, &bin_path, &app_path, Some(&st))
            .expect("bundle");
        let plist = fs::read_to_string(&art.plist_path).expect("read plist");
        assert!(plist.contains("<key>LincMetadata</key>"));
        assert!(plist.contains("<string>demo-slot</string>"));

        let app_ins = inspect_path(&app_path);
        assert!(app_ins.is_app_bundle);
        assert_eq!(app_ins.status, "linc_stamped");
        assert!(app_ins.stamped);
        assert_eq!(app_ins.bundle_id.as_deref(), Some("org.mlabo.stamp-demo"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
