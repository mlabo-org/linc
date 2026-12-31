pub mod disasm;
mod encode;
mod frame_abi;
mod isel;
mod regalloc;
mod runtime;

pub use disasm::format_disasm;

use std::collections::{HashMap, HashSet};

use crate::ir::{is_mangled_symbol, ExternFn, ExternStatic, Function, InstKind, Program};
use crate::macho::layout::{align_up, MachoImport, MachoKind, DYLIB_EXPORT_PREFIX, PAGE_SIZE};
use crate::sema::abi::{plan_fn_abi, AbiFnPlan, MAX_STACK_ARG_BYTES};
use crate::sema::layout::compute_struct_layouts;

use encode::{
    Emitter, BSS_OUT_BUF_OFF, DBG_ALLOC_BSS_LEN, OUT_BUF_CAP, R0, R1, R16, R19, R2, R9, X29,
};
use frame_abi::{AbiTables, VariadicExternSig};
use isel::emit_function;
use runtime::{emit_runtime_helpers, scan_runtime_needs};

pub(super) const TRAP_PRE_FAILED: u32 = 0;
pub(super) const TRAP_POST_FAILED: u32 = 1;
pub(super) const TRAP_DIV_ZERO: u32 = 2;
pub(super) const TRAP_NULL_PTR: u32 = 3;
pub(super) const TRAP_BOUNDS: u32 = 4;
pub(super) const TRAP_DOUBLE_FREE: u32 = 5;
pub(super) const TRAP_INVALID_FREE: u32 = 6;
pub(super) const TRAP_FREE_SIZE_MISMATCH: u32 = 7;

#[derive(Debug, Clone, Default)]
pub struct CompileOptions {
    pub debug_checks: bool,
    pub rpaths: Vec<String>,
    pub dylib_install_name: Option<String>,
    pub meta_len: usize,
}

pub(super) struct DebugPcEntry {
    pub(super) pc_start: usize,
    pub(super) pc_end: usize,
    pub(super) file_off: u32,
    pub(super) line: u32,
    pub(super) fn_off: u32,
}

pub(super) struct DebugCollector {
    strings: Vec<u8>,
    string_map: HashMap<String, u32>,
    call_sites: Vec<DebugPcEntry>,
    fn_ranges: Vec<DebugPcEntry>,
    trap_sites: Vec<(u32, u32, u32)>,
}

impl DebugCollector {
    fn new() -> Self {
        Self {
            strings: Vec::new(),
            string_map: HashMap::new(),
            call_sites: Vec::new(),
            fn_ranges: Vec::new(),
            trap_sites: Vec::new(),
        }
    }

    pub(super) fn intern_json_escaped(&mut self, s: &str) -> u32 {
        let mut esc = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '"' => esc.push_str("\\\""),
                '\\' => esc.push_str("\\\\"),
                '\n' => esc.push_str("\\n"),
                '\r' => esc.push_str("\\r"),
                '\t' => esc.push_str("\\t"),
                c if (c as u32) < 0x20 => esc.push_str(&format!("\\u{:04x}", c as u32)),
                c => esc.push(c),
            }
        }
        if let Some(&off) = self.string_map.get(&esc) {
            return off;
        }
        let off = self.strings.len() as u32;
        self.strings.extend_from_slice(esc.as_bytes());
        self.strings.push(0);
        self.string_map.insert(esc, off);
        off
    }

    pub(super) fn record_call_site(&mut self, pc: usize, file_off: u32, line: u32, fn_off: u32) {
        self.call_sites.push(DebugPcEntry {
            pc_start: pc,
            pc_end: pc + 4,
            file_off,
            line,
            fn_off,
        });
    }

    pub(super) fn record_fn_range(
        &mut self,
        pc_start: usize,
        pc_end: usize,
        file_off: u32,
        line: u32,
        fn_off: u32,
    ) {
        self.fn_ranges.push(DebugPcEntry {
            pc_start,
            pc_end,
            file_off,
            line,
            fn_off,
        });
    }

    pub(super) fn record_trap_site(&mut self, file_off: u32, line: u32, fn_off: u32) -> u32 {
        let idx = self.trap_sites.len() as u32;
        self.trap_sites.push((file_off, line, fn_off));
        idx
    }

    fn emit_into_rodata(
        &self,
        user_code_start: usize,
        rodata: &mut Vec<u8>,
        rodata_labels: &mut Vec<(String, usize)>,
    ) {
        while rodata.len() % 4 != 0 {
            rodata.push(0);
        }
        rodata_labels.push(("__linc_dbg_table".to_string(), rodata.len()));
        let total = (self.call_sites.len() + self.fn_ranges.len()) as u32;
        rodata.extend_from_slice(&total.to_le_bytes());
        for e in self.call_sites.iter().chain(self.fn_ranges.iter()) {
            let s_off = e.pc_start.saturating_sub(user_code_start) as u32;
            let e_off = e.pc_end.saturating_sub(user_code_start) as u32;
            rodata.extend_from_slice(&s_off.to_le_bytes());
            rodata.extend_from_slice(&e_off.to_le_bytes());
            rodata.extend_from_slice(&e.file_off.to_le_bytes());
            rodata.extend_from_slice(&e.line.to_le_bytes());
            rodata.extend_from_slice(&e.fn_off.to_le_bytes());
        }

        while rodata.len() % 4 != 0 {
            rodata.push(0);
        }
        rodata_labels.push(("__linc_dbg_sites".to_string(), rodata.len()));
        if self.trap_sites.is_empty() {
            rodata.extend_from_slice(&[0u8; 12]);
        } else {
            for &(file_off, line, fn_off) in &self.trap_sites {
                rodata.extend_from_slice(&file_off.to_le_bytes());
                rodata.extend_from_slice(&line.to_le_bytes());
                rodata.extend_from_slice(&fn_off.to_le_bytes());
            }
        }

        rodata_labels.push(("__linc_dbg_strings".to_string(), rodata.len()));
        if self.strings.is_empty() {
            rodata.push(0);
        } else {
            rodata.extend_from_slice(&self.strings);
        }

        let static_frags: &[(&str, &[u8])] = &[
            ("__dbg_code_0", b"E_PRE_FAILED\0"),
            ("__dbg_code_1", b"E_POST_FAILED\0"),
            ("__dbg_code_2", b"E_DIV_ZERO\0"),
            ("__dbg_code_3", b"E_NULL_PTR\0"),
            ("__dbg_code_4", b"E_BOUNDS\0"),
            ("__dbg_code_5", b"E_DOUBLE_FREE\0"),
            ("__dbg_code_6", b"E_INVALID_FREE\0"),
            ("__dbg_code_7", b"E_FREE_SIZE_MISMATCH\0"),
            ("__dbg_j_prefix", b"{\"linc_trap\":\"\0"),
            ("__dbg_j_file", b"\",\"file\":\"\0"),
            ("__dbg_j_line", b"\",\"line\":\0"),
            ("__dbg_j_fn", b",\"fn\":\"@\0"),
            ("__dbg_j_bt_start", b"\",\"backtrace\":[\"\0"),
            ("__dbg_j_at", b" @\0"),
            ("__dbg_j_comma_q", b",\"\0"),
            ("__dbg_j_end", b"]}\n\0"),
            ("__dbg_leak_prefix", b"{\"linc_leak\":{\"live_allocs\":\0"),
            ("__dbg_leak_bytes", b",\"live_bytes\":\0"),
            ("__dbg_leak_end", b"}}\n\0"),
            ("__dbg_lsite_prefix", b"{\"linc_leak_site\":{\"file\":\"\0"),
            ("__dbg_lsite_bytes", b"\",\"bytes\":\0"),
        ];
        for &(lbl, bytes) in static_frags {
            rodata_labels.push((lbl.to_string(), rodata.len()));
            rodata.extend_from_slice(bytes);
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledImage {
    /// Complete machine code + trailing read-only string pool (placed in __TEXT,__text).
    pub bytes: Vec<u8>,
    /// Instruction-level assembly listing for `linc disasm`.
    pub listing: Vec<(usize, u32, String)>,
    /// Function start offsets (in bytes from start of image).
    pub symbols: Vec<(String, usize)>,
    /// Required zero-fill `__DATA,__bss` segment size in bytes (0 if no BSS is needed).
    pub bss_size: usize,
    /// Dynamic symbol imports to emit into `__DATA_CONST,__got` & `LC_DYLD_CHAINED_FIXUPS`.
    pub imports: Vec<MachoImport>,
}

/// Maps an IR function name to its ARM64/Mach-O symbol label (before `symtab`'s leading `_`).
/// - Entry `main` -> `fn_main` (Mach-O `_fn_main`, `N_SECT | N_EXT`)
/// - Bijectively mangled `L<k>_<len><seg>...__<sym>` -> `L<k>_...__<sym>` (Mach-O `_L<k>_...`, local `N_SECT`)
/// - Unmangled single-file helper -> `fn_<name>` (Mach-O `_fn_<name>`, local `N_SECT`)
pub(super) fn fn_symbol_label(name: &str) -> String {
    if is_mangled_symbol(name) {
        name.to_string()
    } else {
        format!("fn_{}", name)
    }
}

#[allow(dead_code)]
pub fn compile_program(prog: &Program) -> Result<CompiledImage, String> {
    compile_program_with_options(prog, CompileOptions::default())
}

pub fn compile_program_with_options(
    prog: &Program,
    opts: CompileOptions,
) -> Result<CompiledImage, String> {
    let macho_kind = match &opts.dylib_install_name {
        Some(name) => MachoKind::Dylib {
            install_name: name.clone(),
        },
        None => MachoKind::Execute,
    };
    let is_dylib = matches!(macho_kind, MachoKind::Dylib { .. });
    if !is_dylib && !prog.functions.iter().any(|f| f.name == "main") {
        return Err("missing `@main` function for native compilation".to_string());
    }

    let mut needs = scan_runtime_needs(prog);
    needs.debug_checks = opts.debug_checks;
    let track_leaks = opts.debug_checks && (needs.alloc || needs.free || needs.mmap_ro);
    let needs_runtime_bss = needs.io_buf || needs.os_args || needs.os_env || track_leaks;
    let struct_layouts = compute_struct_layouts(&prog.structs).map_err(|ds| {
        ds.into_iter()
            .map(|d| d.message)
            .collect::<Vec<_>>()
            .join("; ")
    })?;

    // Lay out user `static @name:bytes[N]` buffers in `__DATA,__bss` (16-byte aligned).
    let mut cur_bss_off = if needs_runtime_bss {
        let base = align_up((BSS_OUT_BUF_OFF + OUT_BUF_CAP) as usize, 16);
        if track_leaks {
            align_up(base + DBG_ALLOC_BSS_LEN, 16)
        } else {
            base
        }
    } else {
        0
    };
    let mut static_layout: HashMap<String, (usize, usize)> = HashMap::new();
    for sd in &prog.statics {
        cur_bss_off = align_up(cur_bss_off, 16);
        static_layout.insert(sd.name.clone(), (cur_bss_off, sd.size));
        cur_bss_off += sd.size;
    }
    let bss_size = if cur_bss_off > 0 {
        align_up(cur_bss_off, PAGE_SIZE)
    } else {
        0
    };

    let mut em = Emitter::new();

    if !is_dylib {
        em.bind_symbol("_linc_entry");
        if needs.os_args || needs.os_env {
            // Save LC_MAIN incoming x0 (argc), x1 (argv), x2 (envp) into BSS slots 1, 2, and 3.
            em.adrp_bss(R9);
            em.str_uoff(R0, R9, 1);
            em.str_uoff(R1, R9, 2);
            em.str_uoff(R2, R9, 3);
        }
        if needs.io_buf || track_leaks {
            em.stp_fp_lr_pre();
            em.mov_from_sp(X29);
            em.str_pre16(R19);
            if opts.debug_checks {
                // Terminate x29 frame chain at 0 before entering `main`.
                em.movz(X29, 0, 0);
            }
            em.bl("fn_main");
            em.mov_reg(R19, R0);
            if needs.io_buf {
                em.bl("__linc_flush");
            }
            if track_leaks {
                em.bl("__linc_leak_report");
            }
            em.mov_reg(R0, R19);
            em.ldr_post16(R19);
            if !opts.debug_checks {
                em.mov_to_sp(X29);
            }
            em.ldp_fp_lr_post();
            em.ret();
        } else {
            if opts.debug_checks {
                em.movz(X29, 0, 0);
            }
            em.b("fn_main");
        }
    }

    let mut rodata: Vec<u8> = Vec::new();
    let mut rodata_labels: Vec<(String, usize)> = Vec::new();
    let mut str_lens: HashMap<String, usize> = HashMap::new();

    if needs.io_buf {
        rodata_labels.push(("__str_nl".to_string(), rodata.len()));
        rodata.push(b'\n');
    }

    for sc in &prog.strings {
        let lbl = format!("__str_{}", sc.name);
        rodata_labels.push((lbl, rodata.len()));
        rodata.extend_from_slice(sc.value.as_bytes());
        // Always NUL-terminate string pool entries so `str.ptr @label` works directly with Darwin syscalls.
        rodata.push(0);
        str_lens.insert(sc.name.clone(), sc.value.len());
    }

    let reachable_fns = collect_reachable_functions(prog, is_dylib);

    // Collect only reachable `extern fn` and `extern static` symbols and deduplicate by `(dylib, symbol)` into GOT slots.
    let extern_by_name: HashMap<&str, &ExternFn> =
        prog.externs.iter().map(|e| (e.name.as_str(), e)).collect();
    let extern_static_by_name: HashMap<&str, &ExternStatic> = prog
        .extern_statics
        .iter()
        .map(|es| (es.name.as_str(), es))
        .collect();
    let mut imports: Vec<MachoImport> = Vec::new();
    let mut import_needs_stub: Vec<bool> = Vec::new();
    let mut import_key_to_idx: HashMap<(&str, &str), usize> = HashMap::new();
    let mut extern_stub_map: HashMap<String, String> = HashMap::new();
    let mut extern_static_got_map: HashMap<String, usize> = HashMap::new();

    for f in &prog.functions {
        if !reachable_fns.contains(f.name.as_str()) {
            continue;
        }
        for b in &f.blocks {
            for inst in &b.insts {
                match &inst.kind {
                    InstKind::Call { callee, .. }
                    | InstKind::CallVoid { callee, .. }
                    | InstKind::CallSret { callee, .. }
                    | InstKind::FnPtr { callee, .. } => {
                        if let Some(ext) = extern_by_name.get(callee.as_str()) {
                            if !extern_stub_map.contains_key(callee.as_str()) {
                                let key = (ext.dylib.as_str(), ext.symbol.as_str());
                                let idx = if let Some(&existing) = import_key_to_idx.get(&key) {
                                    import_needs_stub[existing] = true;
                                    if !ext.is_weak {
                                        imports[existing].weak = false;
                                    }
                                    existing
                                } else {
                                    let new_idx = imports.len();
                                    imports.push(MachoImport {
                                        dylib_path: ext.dylib.clone(),
                                        symbol: ext.symbol.clone(),
                                        weak: ext.is_weak,
                                    });
                                    import_needs_stub.push(true);
                                    import_key_to_idx.insert(key, new_idx);
                                    new_idx
                                };
                                extern_stub_map
                                    .insert(ext.name.clone(), format!("__ext_stub_{}", idx));
                            }
                        }
                    }
                    InstKind::ExternAddr { name, .. } => {
                        if let Some(es) = extern_static_by_name.get(name.as_str()) {
                            if !extern_static_got_map.contains_key(name.as_str()) {
                                let key = (es.dylib.as_str(), es.symbol.as_str());
                                let idx = if let Some(&existing) = import_key_to_idx.get(&key) {
                                    if !es.is_weak {
                                        imports[existing].weak = false;
                                    }
                                    existing
                                } else {
                                    let new_idx = imports.len();
                                    imports.push(MachoImport {
                                        dylib_path: es.dylib.clone(),
                                        symbol: es.symbol.clone(),
                                        weak: es.is_weak,
                                    });
                                    import_needs_stub.push(false);
                                    import_key_to_idx.insert(key, new_idx);
                                    new_idx
                                };
                                extern_static_got_map.insert(es.name.clone(), idx * 8);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // Build SSOT Darwin ARM64 `AbiFnPlan` tables for all functions, externs, and `fn.type` decls.
    let mut fn_plans: HashMap<String, AbiFnPlan> = HashMap::new();
    for f in &prog.functions {
        let plan = plan_fn_abi(&f.params, &f.ret_abi, &struct_layouts).map_err(|e| {
            format!("function `@{}` ABI planning failed: {}", f.display_name(), e)
        })?;
        if plan.stack_bytes_aligned16 > MAX_STACK_ARG_BYTES {
            return Err(format!(
                "function `@{}` requires {} stack argument bytes (max {})",
                f.display_name(),
                plan.stack_bytes_aligned16,
                MAX_STACK_ARG_BYTES
            ));
        }
        fn_plans.insert(f.name.clone(), plan);
    }
    let mut variadic_externs: HashMap<String, VariadicExternSig> = HashMap::new();
    for ext in &prog.externs {
        let plan = plan_fn_abi(&ext.params, &ext.ret_abi, &struct_layouts)
            .map_err(|e| format!("extern `@{}` ABI planning failed: {}", ext.name, e))?;
        if plan.stack_bytes_aligned16 > MAX_STACK_ARG_BYTES {
            return Err(format!(
                "extern `@{}` requires {} stack argument bytes (max {})",
                ext.name, plan.stack_bytes_aligned16, MAX_STACK_ARG_BYTES
            ));
        }
        fn_plans.insert(ext.name.clone(), plan);
        if ext.is_variadic {
            variadic_externs.insert(
                ext.name.clone(),
                VariadicExternSig {
                    params: ext.params.clone(),
                    ret_abi: ext.ret_abi.clone(),
                },
            );
        }
    }
    let mut fn_type_plans: HashMap<String, AbiFnPlan> = HashMap::new();
    for ft in &prog.fn_types {
        let plan = plan_fn_abi(&ft.params, &ft.ret_abi, &struct_layouts)
            .map_err(|e| format!("fn.type `@{}` ABI planning failed: {}", ft.name, e))?;
        if plan.stack_bytes_aligned16 > MAX_STACK_ARG_BYTES {
            return Err(format!(
                "fn.type `@{}` requires {} stack argument bytes (max {})",
                ft.name, plan.stack_bytes_aligned16, MAX_STACK_ARG_BYTES
            ));
        }
        fn_type_plans.insert(ft.name.clone(), plan);
    }
    let abi_tables = AbiTables { fn_plans, fn_type_plans, variadic_externs };

    let mut dbg = if opts.debug_checks {
        Some(DebugCollector::new())
    } else {
        None
    };
    let user_code_start = em.byte_pos();
    if opts.debug_checks {
        em.bind_label("__linc_user_code_start");
    }

    let fallback_file = if prog.module_name.is_empty() {
        "<input>"
    } else {
        prog.module_name.as_str()
    };
    for f in &prog.functions {
        if !reachable_fns.contains(f.name.as_str()) {
            continue;
        }
        let fn_plan = &abi_tables.fn_plans[f.name.as_str()];
        let file_path = prog.file_table.get(f.file_id).unwrap_or(fallback_file);
        emit_function(
            &mut em,
            f,
            fn_plan,
            &abi_tables,
            &str_lens,
            &struct_layouts,
            &static_layout,
            &extern_stub_map,
            &extern_static_got_map,
            opts.debug_checks,
            file_path,
            dbg.as_mut(),
        )?;
    }

    if opts.debug_checks {
        em.bind_label("__linc_user_code_end");
    }

    // Emit 3-instruction dynamic import stubs (`adrp x16, __got+off; ldr x16, [x16, #off]; br x16`)
    // ONLY for `extern fn` entries (never for `extern static` GOT data binds).
    for (idx, &needs_stub) in import_needs_stub.iter().enumerate() {
        if !needs_stub {
            continue;
        }
        em.bind_symbol(format!("__ext_stub_{}", idx));
        let got_off = idx * 8;
        em.adrp_got_off(R16, got_off);
        let page_slot8 = (got_off & 0xFFF) / 8;
        em.ldr_uoff(R16, R16, page_slot8);
        em.br(R16);
    }

    emit_runtime_helpers(&mut em, &needs);

    if let Some(ref dbg) = dbg {
        dbg.emit_into_rodata(user_code_start, &mut rodata, &mut rodata_labels);
    }

    let mut img = em.patch_and_finish(
        &rodata,
        &rodata_labels,
        imports,
        bss_size,
        &opts.rpaths,
        &macho_kind,
        opts.meta_len,
    )?;

    if is_dylib {
        // Explicitly tag root-module `pub fn` with `DYLIB_EXPORT_PREFIX` (`pub$<display_name>`)
        // so `macho` exports them unconditionally as `_<display_name>` (`N_SECT | N_EXT`),
        // including names starting with `_` / `__` or matching mangled patterns, while keeping all
        // private, dependency, and runtime symbols local.
        let mut sym_rename: HashMap<String, String> = HashMap::new();
        for f in &prog.functions {
            if !reachable_fns.contains(f.name.as_str()) {
                continue;
            }
            if f.file_id == 0 && f.is_pub && !f.is_interface_stub {
                sym_rename.insert(
                    fn_symbol_label(&f.name),
                    format!("{}{}", DYLIB_EXPORT_PREFIX, f.display_name()),
                );
            }
        }
        for (sym, _) in &mut img.symbols {
            if let Some(new_name) = sym_rename.get(sym.as_str()) {
                *sym = new_name.clone();
            }
        }
    }

    Ok(img)
}

fn collect_reachable_functions(prog: &Program, is_dylib: bool) -> HashSet<&str> {
    let fn_map: HashMap<&str, &Function> =
        prog.functions.iter().map(|f| (f.name.as_str(), f)).collect();
    let mut vis = HashSet::new();
    let mut stack: Vec<&str> = if is_dylib {
        prog.functions
            .iter()
            .filter(|f| !f.is_interface_stub && f.file_id == 0 && f.is_pub)
            .map(|f| f.name.as_str())
            .collect()
    } else {
        vec!["main"]
    };
    while let Some(name) = stack.pop() {
        if !vis.insert(name) {
            continue;
        }
        if let Some(f) = fn_map.get(name) {
            for b in &f.blocks {
                for inst in &b.insts {
                    match &inst.kind {
                        InstKind::Call { callee, .. }
                        | InstKind::CallVoid { callee, .. }
                        | InstKind::CallSret { callee, .. }
                        | InstKind::FnPtr { callee, .. } => {
                            stack.push(callee.as_str());
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    vis
}
