mod exports;
pub mod layout;
mod fixups;
mod symtab;

use layout::{
    align_up, compute_macho_layout_with_meta, MachoImport, MachoKind, BASE_VMADDR, PAGE_SIZE,
};

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use exports::build_export_trie;
use fixups::{build_got_and_fixups, push_chained_fixups_load_cmd, push_exports_trie_load_cmd};
use symtab::{append_symtab, is_exported_symbol, macho_symbol_name, push_symtab_load_cmds};

/// Convenience wrapper for binaries with no external dynamic imports.
#[cfg(test)]
pub fn write_macho_arm64(out_path: &Path, code_and_rodata: &[u8], bss_size: usize) -> Result<usize, String> {
    write_macho_arm64_ex(out_path, code_and_rodata, &[], &[], bss_size)
}

/// Emits a zero-dependency macOS ARM64 64-bit Mach-O executable (`MH_EXECUTE`)
/// directly from raw ARM64 machine-code bytes, with optional:
/// - `__DATA_CONST,__got` + `LC_DYLD_CHAINED_FIXUPS` + `LC_LOAD_DYLIB` for dynamic C/ObjC FFI
/// - zero-fill `__DATA,__bss` for buffered stdout / static global buffers
/// - `LC_SYMTAB` + `LC_DYSYMTAB` 64-bit symbol table (`nm`, `otool -tV`, `sample`, CrashReporter)
/// then applies ad-hoc signature via `/usr/bin/codesign -s - --force`.
#[allow(dead_code)]
pub fn write_macho_arm64_ex(
    out_path: &Path,
    code_and_rodata: &[u8],
    imports: &[MachoImport],
    symbols: &[(String, usize)],
    bss_size: usize,
) -> Result<usize, String> {
    write_macho_arm64_with_minos(out_path, code_and_rodata, imports, symbols, bss_size, (14, 0))
}

/// Emits a zero-dependency macOS ARM64 64-bit Mach-O executable (`MH_EXECUTE`)
/// with a configurable minimum macOS version (`min_macos = (major, minor)`) in `LC_BUILD_VERSION`.
#[allow(dead_code)]
pub fn write_macho_arm64_with_minos(
    out_path: &Path,
    code_and_rodata: &[u8],
    imports: &[MachoImport],
    symbols: &[(String, usize)],
    bss_size: usize,
    min_macos: (u16, u16),
) -> Result<usize, String> {
    write_macho_arm64_with_options(
        out_path,
        code_and_rodata,
        imports,
        symbols,
        bss_size,
        min_macos,
        &[],
    )
}

#[derive(Debug, Clone, Copy)]
pub struct SignOptions<'a> {
    pub identity: &'a str,
    pub identifier: Option<&'a str>,
}

impl Default for SignOptions<'static> {
    fn default() -> Self {
        Self {
            identity: "-",
            identifier: None,
        }
    }
}

/// Emits a zero-dependency macOS ARM64 64-bit Mach-O executable (`MH_EXECUTE`)
/// with configurable minimum macOS version (`min_macos`) and deduplicated `LC_RPATH` entries.
pub fn write_macho_arm64_with_options(
    out_path: &Path,
    code_and_rodata: &[u8],
    imports: &[MachoImport],
    symbols: &[(String, usize)],
    bss_size: usize,
    min_macos: (u16, u16),
    rpaths: &[String],
) -> Result<usize, String> {
    write_macho_arm64_signed(
        out_path,
        code_and_rodata,
        imports,
        symbols,
        bss_size,
        min_macos,
        rpaths,
        SignOptions::default(),
    )
}

/// Emits a zero-dependency macOS ARM64 64-bit Mach-O executable (`MH_EXECUTE`) with custom
/// `codesign` identity and optional signing identifier (`--identifier`).
#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
pub fn write_macho_arm64_signed(
    out_path: &Path,
    code_and_rodata: &[u8],
    imports: &[MachoImport],
    symbols: &[(String, usize)],
    bss_size: usize,
    min_macos: (u16, u16),
    rpaths: &[String],
    sign: SignOptions<'_>,
) -> Result<usize, String> {
    write_macho_arm64_stamped(
        out_path,
        code_and_rodata,
        None,
        imports,
        symbols,
        bss_size,
        min_macos,
        rpaths,
        sign,
    )
}

/// Emits a signed ARM64 Mach-O executable (`MH_EXECUTE`) with optional `__TEXT,__linc_meta` stamp.
#[allow(clippy::too_many_arguments)]
pub fn write_macho_arm64_stamped(
    out_path: &Path,
    code_and_rodata: &[u8],
    meta_bytes: Option<&[u8]>,
    imports: &[MachoImport],
    symbols: &[(String, usize)],
    bss_size: usize,
    min_macos: (u16, u16),
    rpaths: &[String],
    sign: SignOptions<'_>,
) -> Result<usize, String> {
    write_macho_arm64_inner(
        out_path,
        code_and_rodata,
        meta_bytes,
        imports,
        symbols,
        bss_size,
        min_macos,
        rpaths,
        &MachoKind::Execute,
        sign,
    )
}

/// Emits a zero-dependency macOS ARM64 64-bit Mach-O shared library (`MH_DYLIB`)
/// with `LC_ID_DYLIB`, deterministic `LC_DYLD_EXPORTS_TRIE`, optional chained fixups/BSS,
/// `LC_SYMTAB` + `LC_DYSYMTAB`, `LC_RPATH`, and ad-hoc `/usr/bin/codesign -s - --force`.
#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
pub fn write_macho_dylib_arm64(
    out_path: &Path,
    code_and_rodata: &[u8],
    imports: &[MachoImport],
    symbols: &[(String, usize)],
    bss_size: usize,
    min_macos: (u16, u16),
    rpaths: &[String],
    install_name: &str,
) -> Result<usize, String> {
    write_macho_dylib_arm64_signed(
        out_path,
        code_and_rodata,
        imports,
        symbols,
        bss_size,
        min_macos,
        rpaths,
        install_name,
        SignOptions::default(),
    )
}

/// Emits a zero-dependency macOS ARM64 64-bit Mach-O shared library (`MH_DYLIB`) with custom
/// `codesign` identity and optional signing identifier.
#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
pub fn write_macho_dylib_arm64_signed(
    out_path: &Path,
    code_and_rodata: &[u8],
    imports: &[MachoImport],
    symbols: &[(String, usize)],
    bss_size: usize,
    min_macos: (u16, u16),
    rpaths: &[String],
    install_name: &str,
    sign: SignOptions<'_>,
) -> Result<usize, String> {
    write_macho_dylib_arm64_stamped(
        out_path,
        code_and_rodata,
        None,
        imports,
        symbols,
        bss_size,
        min_macos,
        rpaths,
        install_name,
        sign,
    )
}

/// Emits a signed ARM64 Mach-O shared library (`MH_DYLIB`) with optional `__TEXT,__linc_meta` stamp.
#[allow(clippy::too_many_arguments)]
pub fn write_macho_dylib_arm64_stamped(
    out_path: &Path,
    code_and_rodata: &[u8],
    meta_bytes: Option<&[u8]>,
    imports: &[MachoImport],
    symbols: &[(String, usize)],
    bss_size: usize,
    min_macos: (u16, u16),
    rpaths: &[String],
    install_name: &str,
    sign: SignOptions<'_>,
) -> Result<usize, String> {
    write_macho_arm64_inner(
        out_path,
        code_and_rodata,
        meta_bytes,
        imports,
        symbols,
        bss_size,
        min_macos,
        rpaths,
        &MachoKind::Dylib {
            install_name: install_name.to_string(),
        },
        sign,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_macho_arm64_inner(
    out_path: &Path,
    code_and_rodata: &[u8],
    meta_bytes: Option<&[u8]>,
    imports: &[MachoImport],
    symbols: &[(String, usize)],
    bss_size: usize,
    min_macos: (u16, u16),
    rpaths: &[String],
    kind: &MachoKind,
    sign: SignOptions<'_>,
) -> Result<usize, String> {
    let meta_slice = meta_bytes.filter(|b| !b.is_empty());
    let meta_len = meta_slice.map(|b| b.len()).unwrap_or(0);
    let layout = compute_macho_layout_with_meta(
        code_and_rodata.len(),
        meta_len,
        imports,
        bss_size,
        rpaths,
        kind,
    );
    let is_dylib = layout.is_dylib;
    let has_got = !imports.is_empty();
    let has_bss = layout.data_vmsize > 0;

    // Build __DATA_CONST,__got bytes and LC_DYLD_CHAINED_FIXUPS payload when imports exist.
    let fixups = build_got_and_fixups(&layout, imports, has_bss)?;
    let got_bytes = fixups.got_bytes;
    let mut linkedit_payload = fixups.linkedit_bytes;
    let fixups_size = fixups.fixups_size;

    // Append LC_DYLD_EXPORTS_TRIE payload for MH_DYLIB before LC_SYMTAB (ascending __LINKEDIT order).
    let export_trie = if is_dylib {
        let exported: Vec<(String, u64)> = symbols
            .iter()
            .filter(|(name, _)| is_exported_symbol(name, true))
            .map(|(name, off)| (macho_symbol_name(name), (layout.text_offset + off) as u64))
            .collect();
        build_export_trie(&exported)
    } else {
        Vec::new()
    };
    let exports_rel = align_up(linkedit_payload.len(), 8);
    if !export_trie.is_empty() {
        linkedit_payload.resize(exports_rel, 0);
        linkedit_payload.extend_from_slice(&export_trie);
    }
    let exports_size = export_trie.len();

    // Append real 64-bit Mach-O symbol table (nlist_64 + string table) to __LINKEDIT.
    let symtab_info = append_symtab(&mut linkedit_payload, &layout, symbols);
    if linkedit_payload.len() < 16 {
        linkedit_payload.resize(16, 0);
    }

    let linkedit_off = layout.text_seg_size + layout.got_seg_size;
    let linkedit_size = linkedit_payload.len();
    let linkedit_vmsize = align_up(linkedit_size, PAGE_SIZE);
    let linkedit_vmaddr = layout.bss_vmaddr + layout.data_vmsize as u64;

    let uuid = deterministic_uuid(code_and_rodata);

    let mut load_cmds = Vec::with_capacity(layout.text_offset);
    let mut ncmds: u32 = 0;

    // 1. LC_SEGMENT_64 __PAGEZERO (MH_EXECUTE only)
    if !is_dylib {
        push_segment_64(
            &mut load_cmds,
            "__PAGEZERO",
            0,
            BASE_VMADDR,
            0,
            0,
            0,
            0,
            0,
            0,
        );
        ncmds += 1;
    }

    // 2. LC_SEGMENT_64 __TEXT + section __text (+ optional __linc_meta)
    push_segment_64_with_text(
        &mut load_cmds,
        layout.base_vmaddr,
        layout.text_seg_size as u64,
        0,
        layout.text_seg_size as u64,
        5, // VM_PROT_READ | VM_PROT_EXECUTE
        5,
        layout.base_vmaddr + layout.text_offset as u64,
        code_and_rodata.len() as u64,
        layout.text_offset as u32,
        if layout.meta_len > 0 {
            Some((
                layout.base_vmaddr + layout.meta_offset as u64,
                layout.meta_len as u64,
                layout.meta_offset as u32,
            ))
        } else {
            None
        },
    );
    ncmds += 1;

    // 3. Optional LC_SEGMENT_64 __DATA_CONST + section __got (dynamic symbol pointers)
    if has_got {
        push_segment_64_with_got(
            &mut load_cmds,
            layout.got_vmaddr,
            layout.got_seg_size as u64,
            layout.text_seg_size as u64,
            layout.got_seg_size as u64,
            (imports.len() * 8) as u64,
        );
        ncmds += 1;
    }

    // 4. Optional LC_SEGMENT_64 __DATA + zero-fill section __bss (0 bytes on disk!)
    if has_bss {
        push_segment_64_with_bss(
            &mut load_cmds,
            layout.bss_vmaddr,
            layout.data_vmsize as u64,
        );
        ncmds += 1;
    }

    // 5. LC_SEGMENT_64 __LINKEDIT
    push_segment_64(
        &mut load_cmds,
        "__LINKEDIT",
        linkedit_vmaddr,
        linkedit_vmsize as u64,
        linkedit_off as u64,
        linkedit_size as u64,
        1, // VM_PROT_READ
        1,
        0,
        0,
    );
    ncmds += 1;

    // 5b. LC_ID_DYLIB (MH_DYLIB only)
    if let MachoKind::Dylib { install_name } = kind {
        push_dylib_cmd(&mut load_cmds, 0x0D, install_name); // LC_ID_DYLIB
        ncmds += 1;
    }

    // 6. Optional LC_DYLD_CHAINED_FIXUPS + LC_DYLD_EXPORTS_TRIE
    if has_got {
        push_chained_fixups_load_cmd(&mut load_cmds, linkedit_off, fixups_size);
        ncmds += 1;
    }
    if has_got || is_dylib {
        let (trie_off, trie_size) = if exports_size > 0 {
            (linkedit_off + exports_rel, exports_size)
        } else {
            (linkedit_off + fixups_size, 0)
        };
        push_exports_trie_load_cmd(&mut load_cmds, trie_off, trie_size);
        ncmds += 1;
    }

    // 7 & 8. LC_SYMTAB + LC_DYSYMTAB
    push_symtab_load_cmds(&mut load_cmds, linkedit_off, &symtab_info);
    ncmds += 2;

    // 9. LC_LOAD_DYLINKER ("/usr/lib/dyld", MH_EXECUTE only)
    if !is_dylib {
        push_load_dylinker(&mut load_cmds, "/usr/lib/dyld");
        ncmds += 1;
    }

    // 10. LC_UUID (deterministic hash of machine code)
    push_u32(&mut load_cmds, 0x1B); // LC_UUID
    push_u32(&mut load_cmds, 24);
    load_cmds.extend_from_slice(&uuid);
    ncmds += 1;

    // 11. LC_BUILD_VERSION
    let minos = ((min_macos.0 as u32) << 16) | ((min_macos.1 as u32) << 8);
    push_u32(&mut load_cmds, 0x32); // LC_BUILD_VERSION
    push_u32(&mut load_cmds, 24);
    push_u32(&mut load_cmds, 1);     // PLATFORM_MACOS
    push_u32(&mut load_cmds, minos); // minos
    push_u32(&mut load_cmds, minos); // sdk
    push_u32(&mut load_cmds, 0);     // ntools
    ncmds += 1;

    // 12. LC_MAIN (MH_EXECUTE only)
    if !is_dylib {
        push_u32(&mut load_cmds, 0x8000_0028); // LC_MAIN
        push_u32(&mut load_cmds, 24);
        push_u64(&mut load_cmds, layout.text_offset as u64); // entryoff
        push_u64(&mut load_cmds, 0);                         // stacksize
        ncmds += 1;
    }

    // 13. LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB (ordinal 1 = libSystem.B.dylib)
    for (dylib, &weak) in layout.dylibs.iter().zip(layout.dylib_is_weak.iter()) {
        let cmd = if weak { 0x8000_0018 } else { 0x0C };
        push_dylib_cmd(&mut load_cmds, cmd, dylib);
        ncmds += 1;
    }

    // 14. LC_RPATH (deduplicated runpath entries)
    for rpath in &layout.rpaths {
        push_rpath(&mut load_cmds, rpath);
        ncmds += 1;
    }

    let header_and_cmds = 32 + load_cmds.len();
    if header_and_cmds + 16 > layout.text_offset {
        return Err(format!(
            "load commands ({} + 16 B codesign slack) exceed text_offset ({})",
            header_and_cmds, layout.text_offset
        ));
    }

    let total_file_size = linkedit_off + linkedit_size;
    let mut file_buf = Vec::with_capacity(total_file_size);

    // mach_header_64 (32 bytes)
    let filetype: u32 = if is_dylib { 6 } else { 2 }; // MH_DYLIB : MH_EXECUTE
    let flags: u32 = if is_dylib {
        0x0010_0085 // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_NO_REEXPORTED_DYLIBS
    } else {
        0x0020_0085 // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE
    };
    push_u32(&mut file_buf, 0xFEED_FACF); // MH_MAGIC_64
    push_u32(&mut file_buf, 0x0100_000C); // CPU_TYPE_ARM64
    push_u32(&mut file_buf, 0);           // CPU_SUBTYPE_ARM64_ALL
    push_u32(&mut file_buf, filetype);
    push_u32(&mut file_buf, ncmds);
    push_u32(&mut file_buf, load_cmds.len() as u32);
    push_u32(&mut file_buf, flags);
    push_u32(&mut file_buf, 0);           // reserved

    file_buf.extend_from_slice(&load_cmds);
    file_buf.resize(layout.text_offset, 0);
    file_buf.extend_from_slice(code_and_rodata);
    if let Some(mb) = meta_slice {
        file_buf.resize(layout.meta_offset, 0);
        file_buf.extend_from_slice(mb);
    }
    file_buf.resize(layout.text_seg_size, 0);
    if has_got {
        file_buf.extend_from_slice(&got_bytes);
    }
    file_buf.extend_from_slice(&linkedit_payload);

    // Atomic write via temp file + rename (avoids macOS kernel vnode signature cache stale bugs!)
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {}", e))?;
        }
    }
    let tmp_path = out_path.with_extension("linc.tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("failed to open {}: {}", tmp_path.display(), e))?;
        f.write_all(&file_buf)
            .map_err(|e| format!("failed to write Mach-O bytes: {}", e))?;
    }
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod failed: {}", e))?;

    // Sign emitted Mach-O so Apple Silicon macOS kernel allows immediate execution
    // (defaults to ad-hoc `-`, or custom identity/identifier from `linc.toml` [sign] / CLI).
    let mut cs_cmd = Command::new("/usr/bin/codesign");
    cs_cmd.args(["-s", sign.identity, "--force"]);
    if let Some(ident) = sign.identifier {
        cs_cmd.args(["--identifier", ident]);
    }
    let status = cs_cmd
        .arg(&tmp_path)
        .output()
        .map_err(|e| format!("failed to invoke codesign: {}", e))?;
    if !status.status.success() {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "codesign failed: {}",
            String::from_utf8_lossy(&status.stderr)
        ));
    }

    fs::rename(&tmp_path, out_path)
        .map_err(|e| format!("failed to move signed binary to {}: {}", out_path.display(), e))?;

    let final_size = fs::metadata(out_path)
        .map(|m| m.len() as usize)
        .unwrap_or(file_buf.len());
    Ok(final_size)
}

#[allow(clippy::too_many_arguments)]
fn push_segment_64(
    buf: &mut Vec<u8>,
    segname: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
    nsects: u32,
    flags: u32,
) {
    let cmdsize = 72 + nsects * 80;
    push_u32(buf, 0x19); // LC_SEGMENT_64
    push_u32(buf, cmdsize);
    push_fixed_str16(buf, segname);
    push_u64(buf, vmaddr);
    push_u64(buf, vmsize);
    push_u64(buf, fileoff);
    push_u64(buf, filesize);
    push_u32(buf, maxprot);
    push_u32(buf, initprot);
    push_u32(buf, nsects);
    push_u32(buf, flags);
}

#[allow(clippy::too_many_arguments)]
fn push_segment_64_with_text(
    buf: &mut Vec<u8>,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
    sect_addr: u64,
    sect_size: u64,
    sect_off: u32,
    meta_sect: Option<(u64, u64, u32)>,
) {
    let nsects = if meta_sect.is_some() { 2 } else { 1 };
    push_segment_64(
        buf, "__TEXT", vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, 0,
    );
    // section_64 __text (80 bytes)
    push_fixed_str16(buf, "__text");
    push_fixed_str16(buf, "__TEXT");
    push_u64(buf, sect_addr);
    push_u64(buf, sect_size);
    push_u32(buf, sect_off);
    push_u32(buf, 2);           // align = 2^2 = 4 bytes
    push_u32(buf, 0);           // reloff
    push_u32(buf, 0);           // nreloc
    push_u32(buf, 0x8000_0400); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
    push_u32(buf, 0);           // reserved1
    push_u32(buf, 0);           // reserved2
    push_u32(buf, 0);           // reserved3
    if let Some((m_addr, m_size, m_off)) = meta_sect {
        // section_64 __linc_meta (80 bytes): read-only S_REGULAR metadata payload
        push_fixed_str16(buf, "__linc_meta");
        push_fixed_str16(buf, "__TEXT");
        push_u64(buf, m_addr);
        push_u64(buf, m_size);
        push_u32(buf, m_off);
        push_u32(buf, 4); // align = 2^4 = 16 bytes
        push_u32(buf, 0); // reloff
        push_u32(buf, 0); // nreloc
        push_u32(buf, 0); // S_REGULAR
        push_u32(buf, 0); // reserved1
        push_u32(buf, 0); // reserved2
        push_u32(buf, 0); // reserved3
    }
}

fn push_segment_64_with_got(
    buf: &mut Vec<u8>,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    got_size: u64,
) {
    // SG_READ_ONLY (0x10): dyld binds pointers then protects __DATA_CONST read-only.
    push_segment_64(buf, "__DATA_CONST", vmaddr, vmsize, fileoff, filesize, 3, 3, 1, 0x10);
    // section_64 (80 bytes)
    push_fixed_str16(buf, "__got");
    push_fixed_str16(buf, "__DATA_CONST");
    push_u64(buf, vmaddr);
    push_u64(buf, got_size);
    push_u32(buf, fileoff as u32);
    push_u32(buf, 3);           // align = 2^3 = 8 bytes
    push_u32(buf, 0);           // reloff
    push_u32(buf, 0);           // nreloc
    push_u32(buf, 0x0000_0006); // S_NON_LAZY_SYMBOL_POINTERS
    push_u32(buf, 0);           // reserved1
    push_u32(buf, 0);           // reserved2
    push_u32(buf, 0);           // reserved3
}

fn push_segment_64_with_bss(buf: &mut Vec<u8>, vmaddr: u64, vmsize: u64) {
    // VM_PROT_READ | VM_PROT_WRITE = 3, fileoff = 0, filesize = 0 (pure zero-fill BSS)
    push_segment_64(buf, "__DATA", vmaddr, vmsize, 0, 0, 3, 3, 1, 0);
    // section_64 (80 bytes)
    push_fixed_str16(buf, "__bss");
    push_fixed_str16(buf, "__DATA");
    push_u64(buf, vmaddr);
    push_u64(buf, vmsize);
    push_u32(buf, 0);           // offset = 0 for S_ZEROFILL
    push_u32(buf, 4);           // align = 2^4 = 16 bytes
    push_u32(buf, 0);           // reloff
    push_u32(buf, 0);           // nreloc
    push_u32(buf, 0x0000_0001); // S_ZEROFILL
    push_u32(buf, 0);           // reserved1
    push_u32(buf, 0);           // reserved2
    push_u32(buf, 0);           // reserved3
}

fn push_load_dylinker(buf: &mut Vec<u8>, path: &str) {
    let str_bytes = path.as_bytes();
    let raw_len = 12 + str_bytes.len() + 1;
    let cmdsize = align_up(raw_len, 8);
    push_u32(buf, 0x0E); // LC_LOAD_DYLINKER
    push_u32(buf, cmdsize as u32);
    push_u32(buf, 12);   // name offset
    buf.extend_from_slice(str_bytes);
    buf.resize(buf.len() + (cmdsize - 12 - str_bytes.len()), 0);
}

fn push_dylib_cmd(buf: &mut Vec<u8>, cmd: u32, path: &str) {
    let str_bytes = path.as_bytes();
    let raw_len = 24 + str_bytes.len() + 1;
    let cmdsize = align_up(raw_len, 8);
    push_u32(buf, cmd); // LC_LOAD_DYLIB (0x0C), LC_ID_DYLIB (0x0D), or LC_LOAD_WEAK_DYLIB (0x8000_0018)
    push_u32(buf, cmdsize as u32);
    push_u32(buf, 24);          // name offset
    push_u32(buf, 2);           // timestamp
    push_u32(buf, 0x0001_0000); // current_version 1.0.0
    push_u32(buf, 0x0001_0000); // compatibility_version 1.0.0
    buf.extend_from_slice(str_bytes);
    buf.resize(buf.len() + (cmdsize - 24 - str_bytes.len()), 0);
}

fn push_rpath(buf: &mut Vec<u8>, path: &str) {
    let str_bytes = path.as_bytes();
    let raw_len = 12 + str_bytes.len() + 1;
    let cmdsize = align_up(raw_len, 8);
    push_u32(buf, 0x8000_001C); // LC_RPATH (0x1C | LC_REQ_DYLD)
    push_u32(buf, cmdsize as u32);
    push_u32(buf, 12);          // path offset
    buf.extend_from_slice(str_bytes);
    buf.resize(buf.len() + (cmdsize - 12 - str_bytes.len()), 0);
}

fn push_fixed_str16(buf: &mut Vec<u8>, s: &str) {
    let mut b = [0u8; 16];
    let bytes = s.as_bytes();
    let len = bytes.len().min(16);
    b[..len].copy_from_slice(&bytes[..len]);
    buf.extend_from_slice(&b);
}

pub(crate) fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Deterministic 16-byte FNV-1a derived UUID so repeated builds of the same code are byte-identical.
fn deterministic_uuid(data: &[u8]) -> [u8; 16] {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0xaf63_dc4c_8601_ec8c;
    for (i, &b) in data.iter().enumerate() {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 ^= (b as u64).wrapping_add(i as u64);
        h2 = h2.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&h1.to_le_bytes());
    out[8..].copy_from_slice(&h2.to_le_bytes());
    out[6] = (out[6] & 0x0f) | 0x40;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}
