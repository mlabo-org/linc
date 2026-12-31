pub const PAGE_SIZE: usize = 0x4000; // 16 KiB Apple Silicon page size
pub const TEXT_OFFSET: usize = 0x400; // Minimum code start offset after Mach-O header + load commands
pub const BASE_VMADDR: u64 = 0x1_0000_0000;
/// Explicit marker prefix on `CompiledImage.symbols` entries exported by `MH_DYLIB`.
/// `$` never appears in `.linc` identifiers or internal labels, avoiding prefix heuristics.
pub const DYLIB_EXPORT_PREFIX: &str = "pub$";
const LIBSYSTEM_PATH: &str = "/usr/lib/libSystem.B.dylib";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachoKind {
    Execute,
    Dylib { install_name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachoImport {
    pub dylib_path: String,
    pub symbol: String,
    pub weak: bool,
}

#[derive(Debug, Clone)]
pub struct MachoLayout {
    pub base_vmaddr: u64,
    pub text_offset: usize,
    pub meta_offset: usize,
    pub meta_len: usize,
    pub text_seg_size: usize,
    pub got_vmaddr: u64,
    pub got_seg_size: usize,
    pub bss_vmaddr: u64,
    pub data_vmsize: usize,
    pub dylibs: Vec<String>,
    pub dylib_is_weak: Vec<bool>,
    pub rpaths: Vec<String>,
    pub is_dylib: bool,
}

pub fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

fn load_dylib_cmdsize(path: &str) -> usize {
    align_up(24 + path.len() + 1, 8)
}

fn rpath_cmdsize(path: &str) -> usize {
    align_up(12 + path.len() + 1, 8)
}

/// Computes the exact Mach-O header/segment layout shared as SSOT between `arm64` and `macho`.
#[allow(dead_code)]
pub fn compute_macho_layout(
    code_and_rodata_len: usize,
    imports: &[MachoImport],
    bss_size: usize,
) -> MachoLayout {
    compute_macho_layout_with_rpaths(code_and_rodata_len, imports, bss_size, &[])
}

/// Computes the exact Mach-O header/segment layout including deduplicated `LC_RPATH` commands.
#[allow(dead_code)]
pub fn compute_macho_layout_with_rpaths(
    code_and_rodata_len: usize,
    imports: &[MachoImport],
    bss_size: usize,
    rpaths: &[String],
) -> MachoLayout {
    compute_macho_layout_for_kind(
        code_and_rodata_len,
        imports,
        bss_size,
        rpaths,
        &MachoKind::Execute,
    )
}

/// Computes the exact Mach-O header/segment layout for either `MH_EXECUTE` or `MH_DYLIB`.
#[allow(dead_code)]
pub fn compute_macho_layout_for_kind(
    code_and_rodata_len: usize,
    imports: &[MachoImport],
    bss_size: usize,
    rpaths: &[String],
    kind: &MachoKind,
) -> MachoLayout {
    compute_macho_layout_with_meta(code_and_rodata_len, 0, imports, bss_size, rpaths, kind)
}

/// Computes the exact Mach-O header/segment layout including optional `__TEXT,__linc_meta`.
pub fn compute_macho_layout_with_meta(
    code_and_rodata_len: usize,
    meta_len: usize,
    imports: &[MachoImport],
    bss_size: usize,
    rpaths: &[String],
    kind: &MachoKind,
) -> MachoLayout {
    let mut dylibs = vec![LIBSYSTEM_PATH.to_string()];
    let mut dylib_is_weak = vec![false];
    for imp in imports {
        if let Some(idx) = dylibs.iter().position(|d| d == &imp.dylib_path) {
            if !imp.weak {
                dylib_is_weak[idx] = false;
            }
        } else {
            dylibs.push(imp.dylib_path.clone());
            dylib_is_weak.push(imp.weak);
        }
    }

    let mut dedup_rpaths: Vec<String> = Vec::new();
    for r in rpaths {
        if !dedup_rpaths.iter().any(|x| x == r) {
            dedup_rpaths.push(r.clone());
        }
    }

    let is_dylib = matches!(kind, MachoKind::Dylib { .. });
    let base_vmaddr = if is_dylib { 0 } else { BASE_VMADDR };
    let has_got = !imports.is_empty();
    let has_bss = bss_size > 0;

    // Exact load-command size accounting (must match `write_macho_arm64_inner` byte-for-byte).
    let mut cmds_size = 0usize;
    if !is_dylib {
        cmds_size += 72; // LC_SEGMENT_64 __PAGEZERO
    }
    cmds_size += 72 + 80; // LC_SEGMENT_64 __TEXT + __text
    if meta_len > 0 {
        cmds_size += 80; // section_64 __linc_meta inside __TEXT
    }
    if has_got {
        cmds_size += 72 + 80; // LC_SEGMENT_64 __DATA_CONST + __got
    }
    if has_bss {
        cmds_size += 72 + 80; // LC_SEGMENT_64 __DATA + __bss
    }
    cmds_size += 72; // LC_SEGMENT_64 __LINKEDIT
    if let MachoKind::Dylib { install_name } = kind {
        cmds_size += load_dylib_cmdsize(install_name); // LC_ID_DYLIB
    }
    if has_got {
        cmds_size += 16; // LC_DYLD_CHAINED_FIXUPS
    }
    if has_got || is_dylib {
        cmds_size += 16; // LC_DYLD_EXPORTS_TRIE
    }
    cmds_size += 24; // LC_SYMTAB
    cmds_size += 80; // LC_DYSYMTAB
    if !is_dylib {
        cmds_size += align_up(12 + "/usr/lib/dyld".len() + 1, 8); // LC_LOAD_DYLINKER
    }
    cmds_size += 24; // LC_UUID
    cmds_size += 24; // LC_BUILD_VERSION
    if !is_dylib {
        cmds_size += 24; // LC_MAIN
    }
    for d in &dylibs {
        cmds_size += load_dylib_cmdsize(d);
    }
    for r in &dedup_rpaths {
        cmds_size += rpath_cmdsize(r);
    }

    // Reserve 64 bytes of header slack so `/usr/bin/codesign -s -` can append LC_CODE_SIGNATURE (16 B)
    // without ever overlapping the start of `__TEXT,__text`.
    let text_offset = align_up(32 + cmds_size + 64, 16).max(TEXT_OFFSET);
    let (meta_offset, text_end) = if meta_len > 0 {
        let moff = align_up(text_offset + code_and_rodata_len, 16);
        (moff, moff + meta_len)
    } else {
        (0, text_offset + code_and_rodata_len)
    };
    let text_seg_size = align_up(text_end, PAGE_SIZE);
    let got_vmaddr = base_vmaddr + text_seg_size as u64;
    let got_seg_size = if has_got {
        align_up(imports.len() * 8, PAGE_SIZE)
    } else {
        0
    };
    let bss_vmaddr = got_vmaddr + got_seg_size as u64;
    let data_vmsize = if has_bss {
        align_up(bss_size, PAGE_SIZE)
    } else {
        0
    };

    MachoLayout {
        base_vmaddr,
        text_offset,
        meta_offset,
        meta_len,
        text_seg_size,
        got_vmaddr,
        got_seg_size,
        bss_vmaddr,
        data_vmsize,
        dylibs,
        dylib_is_weak,
        rpaths: dedup_rpaths,
        is_dylib,
    }
}
