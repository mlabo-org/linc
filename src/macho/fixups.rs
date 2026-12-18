use std::collections::HashMap;

use super::layout::{align_up, MachoImport, MachoLayout, PAGE_SIZE};
use super::{push_u16, push_u32, push_u64};

pub(crate) struct FixupsPayload {
    pub(crate) got_bytes: Vec<u8>,
    pub(crate) linkedit_bytes: Vec<u8>,
    pub(crate) fixups_size: usize,
}

/// Builds `__DATA_CONST,__got` bind pointers and the `LC_DYLD_CHAINED_FIXUPS` `__LINKEDIT` payload.
pub(crate) fn build_got_and_fixups(
    layout: &MachoLayout,
    imports: &[MachoImport],
    has_bss: bool,
) -> Result<FixupsPayload, String> {
    if imports.is_empty() {
        return Ok(FixupsPayload {
            got_bytes: Vec::new(),
            linkedit_bytes: Vec::new(),
            fixups_size: 0,
        });
    }

    let mut dylib_ordinal: HashMap<&str, u32> = HashMap::new();
    for (idx, d) in layout.dylibs.iter().enumerate() {
        dylib_ordinal.insert(d.as_str(), (idx + 1) as u32);
    }

    let mut got_bytes: Vec<u8> = vec![0; layout.got_seg_size];
    let slots_per_page = PAGE_SIZE / 8; // 2048 8-byte GOT entries per 16 KiB page
    for i in 0..imports.len() {
        let has_next_on_page =
            (i + 1 < imports.len()) && ((i + 1) / slots_per_page == i / slots_per_page);
        let next_stride: u64 = if has_next_on_page { 2 } else { 0 }; // 4-byte stride -> +8 bytes = 2
        let bind_entry: u64 = (1u64 << 63) | (next_stride << 51) | (i as u64);
        let off = i * 8;
        got_bytes[off..off + 8].copy_from_slice(&bind_entry.to_le_bytes());
    }

    // Build LC_DYLD_CHAINED_FIXUPS payload per <mach-o/fixup-chains.h>
    // MH_EXECUTE: __PAGEZERO(0), __TEXT(1), __DATA_CONST(2), [__DATA(3),] __LINKEDIT
    // MH_DYLIB:   __TEXT(0), __DATA_CONST(1), [__DATA(2),] __LINKEDIT
    let mut linkedit_payload: Vec<u8> = Vec::new();
    let seg_count: u32 = if layout.is_dylib { 3 } else { 4 } + u32::from(has_bss);
    let got_seg_idx: u32 = if layout.is_dylib { 1 } else { 2 };
    let starts_offset: u32 = 32; // header (28 B) padded to 32 B
    linkedit_payload.resize(starts_offset as usize, 0);

    // dyld_chained_starts_in_image
    let starts_img_pos = linkedit_payload.len();
    push_u32(&mut linkedit_payload, seg_count);
    let seg_info_rel_off = align_up(4 + (seg_count as usize) * 4, 8) as u32;
    for seg_idx in 0..seg_count {
        if seg_idx == got_seg_idx {
            push_u32(&mut linkedit_payload, seg_info_rel_off);
        } else {
            push_u32(&mut linkedit_payload, 0);
        }
    }
    linkedit_payload.resize(starts_img_pos + seg_info_rel_off as usize, 0);

    // dyld_chained_starts_in_segment for __DATA_CONST (index 2)
    let page_count = (layout.got_seg_size / PAGE_SIZE) as u16;
    let seg_struct_size = align_up(22 + (page_count as usize) * 2, 4) as u32;
    let seg_struct_pos = linkedit_payload.len();
    push_u32(&mut linkedit_payload, seg_struct_size);
    push_u16(&mut linkedit_payload, PAGE_SIZE as u16); // 0x4000
    push_u16(&mut linkedit_payload, 6); // DYLD_CHAINED_PTR_64_OFFSET
    push_u64(&mut linkedit_payload, layout.text_seg_size as u64); // segment_offset from image base
    push_u32(&mut linkedit_payload, 0); // max_valid_pointer (64-bit unused)
    push_u16(&mut linkedit_payload, page_count);
    for p in 0..page_count {
        let first_slot_on_page = (p as usize) * slots_per_page;
        if first_slot_on_page < imports.len() {
            push_u16(&mut linkedit_payload, 0); // chain starts at offset 0 of this page
        } else {
            push_u16(&mut linkedit_payload, 0xFFFF); // DYLD_CHAINED_PTR_START_NONE
        }
    }
    linkedit_payload.resize(seg_struct_pos + seg_struct_size as usize, 0);

    // dyld_chained_import table + uncompressed NUL-terminated symbol strings
    let imports_aligned = align_up(linkedit_payload.len(), 4);
    linkedit_payload.resize(imports_aligned, 0);
    let imports_offset = linkedit_payload.len() as u32;

    let mut sym_pool: Vec<u8> = vec![0]; // leading NUL byte per dyld convention
    for imp in imports {
        let ord = *dylib_ordinal
            .get(imp.dylib_path.as_str())
            .ok_or_else(|| format!("internal dylib ordinal missing for `{}`", imp.dylib_path))?;
        if ord > 240 {
            return Err("too many imported dylibs (max 240)".to_string());
        }
        let name_off = sym_pool.len();
        if name_off >= (1 << 23) {
            return Err("imported symbol table exceeds 8 MiB limit".to_string());
        }
        sym_pool.extend_from_slice(imp.symbol.as_bytes());
        sym_pool.push(0);
        // `struct dyld_chained_import` (<mach-o/fixup-chains.h>):
        // lib_ordinal:8 (bits 0..=7), weak_import:1 (bit 8), name_offset:23 (bits 9..=31).
        let weak_bit = u32::from(imp.weak) << 8;
        let import_word: u32 = (ord & 0xFF) | weak_bit | ((name_off as u32) << 9);
        push_u32(&mut linkedit_payload, import_word);
    }

    let symbols_offset = linkedit_payload.len() as u32;
    linkedit_payload.extend_from_slice(&sym_pool);
    let padded_fixups = align_up(linkedit_payload.len(), 8);
    linkedit_payload.resize(padded_fixups, 0);
    let fixups_size = linkedit_payload.len();

    // Patch dyld_chained_fixups_header at offset 0..28
    let hdr_words: [u32; 7] = [
        0,                    // fixups_version
        starts_offset,        // starts_offset
        imports_offset,       // imports_offset
        symbols_offset,       // symbols_offset
        imports.len() as u32, // imports_count
        1,                    // DYLD_CHAINED_IMPORT
        0,                    // symbols_format (uncompressed)
    ];
    for (i, w) in hdr_words.iter().enumerate() {
        linkedit_payload[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }

    Ok(FixupsPayload {
        got_bytes,
        linkedit_bytes: linkedit_payload,
        fixups_size,
    })
}

/// Emits `LC_DYLD_CHAINED_FIXUPS` load command.
pub(crate) fn push_chained_fixups_load_cmd(
    load_cmds: &mut Vec<u8>,
    linkedit_off: usize,
    fixups_size: usize,
) {
    push_u32(load_cmds, 0x8000_0034); // LC_DYLD_CHAINED_FIXUPS
    push_u32(load_cmds, 16);
    push_u32(load_cmds, linkedit_off as u32);
    push_u32(load_cmds, fixups_size as u32);
}

/// Emits `LC_DYLD_EXPORTS_TRIE` load command.
pub(crate) fn push_exports_trie_load_cmd(
    load_cmds: &mut Vec<u8>,
    dataoff: usize,
    datasize: usize,
) {
    push_u32(load_cmds, 0x8000_0033); // LC_DYLD_EXPORTS_TRIE
    push_u32(load_cmds, 16);
    push_u32(load_cmds, dataoff as u32);
    push_u32(load_cmds, datasize as u32);
}
