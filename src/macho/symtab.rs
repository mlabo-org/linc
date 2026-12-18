use super::layout::{align_up, MachoLayout, DYLIB_EXPORT_PREFIX};
use super::{push_u16, push_u32, push_u64};

pub(crate) struct SymtabInfo {
    pub(crate) symtab_rel: usize,
    pub(crate) strtab_rel: usize,
    pub(crate) n_local: u32,
    pub(crate) n_ext: u32,
    pub(crate) nsyms: u32,
    pub(crate) strsize: u32,
}

/// Returns `true` when `name` is an external defined symbol (`N_SECT | N_EXT`).
/// Shared as SSOT between `LC_SYMTAB` and `MH_DYLIB` `LC_DYLD_EXPORTS_TRIE`.
pub(crate) fn is_exported_symbol(name: &str, is_dylib: bool) -> bool {
    if is_dylib {
        name.starts_with(DYLIB_EXPORT_PREFIX)
    } else {
        name == "_linc_entry" || name == "fn_main"
    }
}

/// Formats a symbol label with the required Mach-O leading underscore.
/// For `DYLIB_EXPORT_PREFIX`-tagged `MH_DYLIB` exports, strips the tag and always prepends `_`
/// so leading `_` / `__` names (`_under`, `__dunder`) match `dlsym` and default `extern` symbols.
pub(crate) fn macho_symbol_name(name: &str) -> String {
    if let Some(raw) = name.strip_prefix(DYLIB_EXPORT_PREFIX) {
        format!("_{}", raw)
    } else if name.starts_with('_') {
        name.to_string()
    } else {
        format!("_{}", name)
    }
}

/// Appends the 64-bit Mach-O symbol table (`nlist_64` entries + string table) to `__LINKEDIT`.
///
/// Mach-O `LC_DYSYMTAB` requires local symbols (`N_SECT = 0x0E`, including mangled module functions
/// `_L<k>_<len><seg>...__<sym>`) before external defined symbols (`N_SECT | N_EXT = 0x0F`).
pub(crate) fn append_symtab(
    linkedit_payload: &mut Vec<u8>,
    layout: &MachoLayout,
    symbols: &[(String, usize)],
) -> SymtabInfo {
    let mut local_syms: Vec<(&str, usize)> = Vec::new();
    let mut ext_syms: Vec<(&str, usize)> = Vec::new();
    for (name, off) in symbols {
        if is_exported_symbol(name, layout.is_dylib) {
            ext_syms.push((name.as_str(), *off));
        } else {
            local_syms.push((name.as_str(), *off));
        }
    }
    let n_local = local_syms.len() as u32;
    let n_ext = ext_syms.len() as u32;
    let nsyms = n_local + n_ext;

    let symtab_aligned = align_up(linkedit_payload.len(), 8);
    linkedit_payload.resize(symtab_aligned, 0);
    let symtab_rel = linkedit_payload.len();

    let mut strtab: Vec<u8> = vec![0]; // Mach-O string table starts with NUL byte (index 0 = "")
    for &(name, off) in local_syms.iter().chain(ext_syms.iter()) {
        let is_ext = is_exported_symbol(name, layout.is_dylib);
        let n_strx = strtab.len() as u32;
        let mname = macho_symbol_name(name);
        strtab.extend_from_slice(mname.as_bytes());
        strtab.push(0);
        let n_type: u8 = if is_ext { 0x0F } else { 0x0E }; // N_SECT | N_EXT or N_SECT
        let n_sect: u8 = 1; // __TEXT,__text is always section 1
        let n_value: u64 = layout.base_vmaddr + (layout.text_offset + off) as u64;
        push_u32(linkedit_payload, n_strx);
        linkedit_payload.push(n_type);
        linkedit_payload.push(n_sect);
        push_u16(linkedit_payload, 0); // n_desc
        push_u64(linkedit_payload, n_value);
    }

    let strtab_rel = linkedit_payload.len();
    if nsyms > 0 {
        let strtab_padded_len = align_up(strtab.len(), 8);
        strtab.resize(strtab_padded_len, 0);
        linkedit_payload.extend_from_slice(&strtab);
    }
    let strsize = if nsyms > 0 { strtab.len() as u32 } else { 0 };

    SymtabInfo {
        symtab_rel,
        strtab_rel,
        n_local,
        n_ext,
        nsyms,
        strsize,
    }
}

/// Emits `LC_SYMTAB` and `LC_DYSYMTAB` load commands (2 commands).
pub(crate) fn push_symtab_load_cmds(
    load_cmds: &mut Vec<u8>,
    linkedit_off: usize,
    info: &SymtabInfo,
) {
    // LC_SYMTAB
    push_u32(load_cmds, 0x02); // LC_SYMTAB
    push_u32(load_cmds, 24);
    push_u32(load_cmds, (linkedit_off + info.symtab_rel) as u32);
    push_u32(load_cmds, info.nsyms);
    push_u32(load_cmds, (linkedit_off + info.strtab_rel) as u32);
    push_u32(load_cmds, info.strsize);

    // LC_DYSYMTAB (local symbols [0..n_local), external defined symbols [n_local..n_local+n_ext))
    push_u32(load_cmds, 0x0B); // LC_DYSYMTAB
    push_u32(load_cmds, 80);
    push_u32(load_cmds, 0);            // ilocalsym
    push_u32(load_cmds, info.n_local); // nlocalsym
    push_u32(load_cmds, info.n_local); // iextdefsym
    push_u32(load_cmds, info.n_ext);   // nextdefsym
    push_u32(load_cmds, info.nsyms);   // iundefsym
    push_u32(load_cmds, 0);            // nundefsym
    for _ in 0..12 {
        push_u32(load_cmds, 0);
    }
}
