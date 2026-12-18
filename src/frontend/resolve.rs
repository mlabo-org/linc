use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use crate::ir::{
    is_mangled_symbol, AbiType, Diagnostic, ExternFn, ExternStatic, FieldType, FileTable,
    FnTypeDecl, Function, InstKind, Program, StaticDecl, StrConst, StructDecl, TerminatorKind,
};

/// A single parsed `.linc` file in the loaded import DAG prior to namespace resolution & mangling.
pub struct LoadedModule {
    pub file_id: u16,
    pub canonical_path: PathBuf,
    pub display_path: String,
    pub is_std: bool,
    pub is_root: bool,
    pub program: Program,
    /// File-local non-transitive import alias -> canonical path of the directly imported module.
    pub alias_paths: HashMap<String, PathBuf>,
}

/// Extracted `pub`-only surface of a dependency module used by `linc check --module`.
pub struct ModuleInterface {
    pub fn_types: Vec<FnTypeDecl>,
    pub structs: Vec<StructDecl>,
    pub statics: Vec<StaticDecl>,
    pub strings: Vec<StrConst>,
    pub extern_statics: Vec<ExternStatic>,
    pub externs: Vec<ExternFn>,
    pub fn_stubs: Vec<Function>,
}

/// Bijective symbol mangling (`L<k>_<len(s_1)><s_1>..._<len(s_k)><s_k>__<sym>`), strictly `[A-Za-z0-9_]`.
pub fn mangle_symbol(segments: &[String], sym: &str) -> String {
    let mut out = format!("L{}", segments.len());
    for seg in segments {
        let s = sanitize_segment(seg);
        out.push('_');
        out.push_str(&s.len().to_string());
        out.push_str(&s);
    }
    out.push_str("__");
    out.push_str(sym);
    out
}

/// Bijectively encodes a logical path segment into `[A-Za-z0-9_]` starting with a non-digit.
/// Standard identifier segments (e.g., `"std"`, `"objc"`, `"linc_kv_httpd"`) pass through verbatim.
fn sanitize_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    let bytes = seg.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if i == 0 && b.is_ascii_digit() {
            out.push_str(&format!("_x{:02x}", b));
            i += 1;
        } else if b == b'_' && i + 1 < bytes.len() && bytes[i + 1] == b'x' {
            out.push_str("_xx");
            i += 2;
        } else if b.is_ascii_alphanumeric() || b == b'_' {
            out.push(b as char);
            i += 1;
        } else {
            out.push_str(&format!("_x{:02x}", b));
            i += 1;
        }
    }
    if out.is_empty() {
        "_".to_string()
    } else {
        out
    }
}

#[derive(Clone)]
struct SymEntry {
    mangled: String,
    is_pub: bool,
    line: usize,
}

#[derive(Default)]
struct ModuleSymbols {
    fn_types: HashMap<String, SymEntry>,
    structs: HashMap<String, SymEntry>,
    statics: HashMap<String, SymEntry>,
    strings: HashMap<String, SymEntry>,
    extern_statics: HashMap<String, SymEntry>,
    callables: HashMap<String, SymEntry>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SymKind {
    Callable,
    Struct,
    Str,
    Static,
    ExternStatic,
    FnType,
}

/// Resolves file-local aliased namespaces, enforces `pub` visibility, bijectively mangles symbols,
/// and merges loaded modules into a single `Program` (either full program or `--module` interface mode).
pub fn resolve_loaded_modules(
    mut modules: Vec<LoadedModule>,
    file_table: FileTable,
    interface_only_for_deps: bool,
) -> Result<Program, Vec<Diagnostic>> {
    if modules.is_empty() {
        return Err(vec![Diagnostic::new(
            "E_IMPORT_NOT_FOUND",
            1,
            "failed to load entry module",
            "Ensure the entry file is a valid `.linc` module.",
        )]);
    }

    let segments = compute_all_module_segments(&modules);

    let mut path_to_idx: HashMap<PathBuf, usize> = HashMap::with_capacity(modules.len());
    for (idx, m) in modules.iter().enumerate() {
        path_to_idx.insert(m.canonical_path.clone(), idx);
    }

    let mut alias_to_idx: Vec<HashMap<String, usize>> = Vec::with_capacity(modules.len());
    for m in &modules {
        let mut map = HashMap::new();
        for (alias, canon_path) in &m.alias_paths {
            if let Some(&tidx) = path_to_idx.get(canon_path) {
                map.insert(alias.clone(), tidx);
            }
        }
        alias_to_idx.push(map);
    }

    // Build per-module symbol tables before rewriting references.
    let mut mod_syms: Vec<ModuleSymbols> = Vec::with_capacity(modules.len());
    for (idx, m) in modules.iter().enumerate() {
        let segs = &segments[idx];
        let mut syms = ModuleSymbols::default();
        for ft in &m.program.fn_types {
            syms.fn_types.entry(ft.name.clone()).or_insert_with(|| SymEntry {
                mangled: mangle_symbol(segs, &ft.name),
                is_pub: ft.is_pub,
                line: ft.line,
            });
        }
        for s in &m.program.structs {
            syms.structs.entry(s.name.clone()).or_insert_with(|| SymEntry {
                mangled: mangle_symbol(segs, &s.name),
                is_pub: s.is_pub,
                line: s.line,
            });
        }
        for st in &m.program.statics {
            syms.statics.entry(st.name.clone()).or_insert_with(|| SymEntry {
                mangled: mangle_symbol(segs, &st.name),
                is_pub: st.is_pub,
                line: st.line,
            });
        }
        for sc in &m.program.strings {
            syms.strings.entry(sc.name.clone()).or_insert_with(|| SymEntry {
                mangled: mangle_symbol(segs, &sc.name),
                is_pub: sc.is_pub,
                line: sc.line,
            });
        }
        for es in &m.program.extern_statics {
            syms.extern_statics.entry(es.name.clone()).or_insert_with(|| SymEntry {
                mangled: mangle_symbol(segs, &es.name),
                is_pub: es.is_pub,
                line: es.line,
            });
        }
        for ef in &m.program.externs {
            syms.callables.entry(ef.name.clone()).or_insert_with(|| SymEntry {
                mangled: mangle_symbol(segs, &ef.name),
                is_pub: ef.is_pub,
                line: ef.line,
            });
        }
        for f in &m.program.functions {
            let mangled = if m.is_root && f.name == "main" {
                "main".to_string()
            } else {
                mangle_symbol(segs, &f.name)
            };
            syms.callables.entry(f.name.clone()).or_insert_with(|| SymEntry {
                mangled,
                is_pub: f.is_pub,
                line: f.line,
            });
        }
        mod_syms.push(syms);
    }

    let root_idx = modules
        .iter()
        .position(|m| m.is_root)
        .unwrap_or(modules.len() - 1);
    let direct_deps: HashSet<usize> = alias_to_idx[root_idx].values().copied().collect();

    let mut diags: Vec<Diagnostic> = Vec::new();
    let mut resolved_structs_by_mod: Vec<Vec<StructDecl>> = vec![Vec::new(); modules.len()];

    // Step 1: Resolve struct declarations in all modules (needed for transitive struct layout calculation).
    for cur_idx in 0..modules.len() {
        let cur_file_id = modules[cur_idx].file_id;
        let cur_display = modules[cur_idx].display_path.clone();
        let cur_is_root = modules[cur_idx].is_root;
        let cur_segs = segments[cur_idx].clone();

        let mut structs = std::mem::take(&mut modules[cur_idx].program.structs);
        for sd in &mut structs {
            sd.file_id = cur_file_id;
            sd.name = mangle_symbol(&cur_segs, &sd.name);
            for field in &mut sd.fields {
                resolve_field_type(
                    &mut field.ty,
                    field.line,
                    cur_idx,
                    cur_is_root,
                    &cur_display,
                    &modules,
                    &alias_to_idx,
                    &mod_syms,
                    &mut diags,
                );
            }
        }
        resolved_structs_by_mod[cur_idx] = structs;
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    let entry_module_name = modules[root_idx].program.module_name.clone();
    let mut merged = Program {
        module_name: entry_module_name,
        file_table,
        imports: Vec::new(),
        fn_types: Vec::new(),
        structs: Vec::new(),
        statics: Vec::new(),
        strings: Vec::new(),
        extern_statics: Vec::new(),
        externs: Vec::new(),
        functions: Vec::new(),
        tests: Vec::new(),
    };

    if interface_only_for_deps {
        // Collect transitive structs reachable from direct imports' `pub` interfaces and root.
        let mut all_struct_map: HashMap<String, StructDecl> = HashMap::new();
        for mod_structs in &resolved_structs_by_mod {
            for sd in mod_structs {
                all_struct_map.entry(sd.name.clone()).or_insert_with(|| sd.clone());
            }
        }

        let mut needed_transitive_structs: Vec<StructDecl> = Vec::new();
        let mut included_struct_names: HashSet<String> = HashSet::new();

        // Extract direct imports' `pub` ModuleInterface only.
        for cur_idx in 0..modules.len() {
            if cur_idx == root_idx || !direct_deps.contains(&cur_idx) {
                continue;
            }
            let iface = extract_module_interface(
                cur_idx,
                &mut modules,
                std::mem::take(&mut resolved_structs_by_mod[cur_idx]),
                &segments[cur_idx],
                &alias_to_idx,
                &mod_syms,
                &mut diags,
            );
            for sd in &iface.structs {
                included_struct_names.insert(sd.name.clone());
            }
            merged.fn_types.extend(iface.fn_types);
            merged.structs.extend(iface.structs);
            merged.statics.extend(iface.statics);
            merged.strings.extend(iface.strings);
            merged.extern_statics.extend(iface.extern_statics);
            merged.externs.extend(iface.externs);
            merged.functions.extend(iface.fn_stubs);
        }

        // Pull in any transitively referenced struct definitions required for layout & ABI classification.
        let mut worklist: Vec<String> = Vec::new();
        for sd in &merged.structs {
            collect_field_struct_refs(sd, &mut worklist);
        }
        for ft in &merged.fn_types {
            collect_abi_struct_refs(&ft.params, &ft.ret_abi, &mut worklist);
        }
        for ef in &merged.externs {
            collect_abi_struct_refs(&ef.params, &ef.ret_abi, &mut worklist);
        }
        for f in &merged.functions {
            collect_abi_struct_refs(&f.params, &f.ret_abi, &mut worklist);
        }
        for es in &merged.extern_statics {
            if let AbiType::ValStruct(s) = &es.ty {
                worklist.push(s.clone());
            }
        }
        for sd in &resolved_structs_by_mod[root_idx] {
            included_struct_names.insert(sd.name.clone());
            collect_field_struct_refs(sd, &mut worklist);
        }
        while let Some(sname) = worklist.pop() {
            if !included_struct_names.insert(sname.clone()) {
                continue;
            }
            if let Some(sd) = all_struct_map.get(&sname) {
                collect_field_struct_refs(sd, &mut worklist);
                needed_transitive_structs.push(sd.clone());
            }
        }
        merged.structs.extend(needed_transitive_structs);

        // Resolve and merge the root target module completely.
        resolve_and_append_module_body(
            root_idx,
            &mut modules,
            std::mem::take(&mut resolved_structs_by_mod[root_idx]),
            &segments,
            &alias_to_idx,
            &mod_syms,
            &mut merged,
            &mut diags,
        );
    } else {
        // Full program mode: resolve every module in deterministic DFS post-order.
        for cur_idx in 0..modules.len() {
            let structs = std::mem::take(&mut resolved_structs_by_mod[cur_idx]);
            resolve_and_append_module_body(
                cur_idx,
                &mut modules,
                structs,
                &segments,
                &alias_to_idx,
                &mod_syms,
                &mut merged,
                &mut diags,
            );
        }
    }

    if diags.is_empty() {
        Ok(merged)
    } else {
        Err(diags)
    }
}

/// Extracts ONLY `pub` declarations (with function bodies replaced by `is_interface_stub = true`)
/// from a directly imported module for `linc check --module`.
#[allow(clippy::too_many_arguments)]
fn extract_module_interface(
    cur_idx: usize,
    modules: &mut [LoadedModule],
    resolved_structs: Vec<StructDecl>,
    segs: &[String],
    alias_to_idx: &[HashMap<String, usize>],
    mod_syms: &[ModuleSymbols],
    diags: &mut Vec<Diagnostic>,
) -> ModuleInterface {
    let file_id = modules[cur_idx].file_id;
    let cur_is_root = modules[cur_idx].is_root;
    let cur_display = modules[cur_idx].display_path.clone();
    let mod_name = modules[cur_idx].program.module_name.clone();

    let raw_fn_types = std::mem::take(&mut modules[cur_idx].program.fn_types);
    let mut fn_types = Vec::new();
    for mut ft in raw_fn_types {
        if !ft.is_pub {
            continue;
        }
        ft.file_id = file_id;
        ft.name = mangle_symbol(segs, &ft.name);
        resolve_sig_abi_types(
            &mut ft.params,
            &mut ft.ret_abi,
            ft.line,
            cur_idx,
            cur_is_root,
            &cur_display,
            modules,
            alias_to_idx,
            mod_syms,
            diags,
        );
        fn_types.push(ft);
    }

    let structs = resolved_structs.into_iter().filter(|s| s.is_pub).collect();

    let statics = std::mem::take(&mut modules[cur_idx].program.statics)
        .into_iter()
        .filter(|s| s.is_pub)
        .map(|mut s| {
            s.file_id = file_id;
            s.name = mangle_symbol(segs, &s.name);
            s
        })
        .collect();

    let strings = std::mem::take(&mut modules[cur_idx].program.strings)
        .into_iter()
        .filter(|s| s.is_pub)
        .map(|mut s| {
            s.file_id = file_id;
            s.name = mangle_symbol(segs, &s.name);
            s
        })
        .collect();

    let raw_ext_statics = std::mem::take(&mut modules[cur_idx].program.extern_statics);
    let mut extern_statics = Vec::new();
    for mut es in raw_ext_statics {
        if !es.is_pub {
            continue;
        }
        es.file_id = file_id;
        es.name = mangle_symbol(segs, &es.name);
        resolve_abi_type(
            &mut es.ty,
            es.line,
            cur_idx,
            cur_is_root,
            &cur_display,
            modules,
            alias_to_idx,
            mod_syms,
            diags,
        );
        extern_statics.push(es);
    }

    let raw_externs = std::mem::take(&mut modules[cur_idx].program.externs);
    let mut externs = Vec::new();
    for mut e in raw_externs {
        if !e.is_pub {
            continue;
        }
        e.file_id = file_id;
        e.name = mangle_symbol(segs, &e.name);
        resolve_sig_abi_types(
            &mut e.params,
            &mut e.ret_abi,
            e.line,
            cur_idx,
            cur_is_root,
            &cur_display,
            modules,
            alias_to_idx,
            mod_syms,
            diags,
        );
        externs.push(e);
    }

    let raw_fns = std::mem::take(&mut modules[cur_idx].program.functions);
    let mut fn_stubs = Vec::new();
    for mut f in raw_fns {
        if !f.is_pub {
            continue;
        }
        resolve_sig_abi_types(
            &mut f.params,
            &mut f.ret_abi,
            f.line,
            cur_idx,
            cur_is_root,
            &cur_display,
            modules,
            alias_to_idx,
            mod_syms,
            diags,
        );
        fn_stubs.push(Function {
            file_id,
            line: f.line,
            is_pub: true,
            display_name: Some(format!("{}::{}", mod_name, f.name)),
            name: mangle_symbol(segs, &f.name),
            is_interface_stub: true,
            params: f.params,
            ret_ty: f.ret_ty,
            ret_abi: f.ret_abi,
            effect: f.effect,
            pre: f.pre,
            post: f.post,
            blocks: Vec::new(),
        });
    }

    ModuleInterface {
        fn_types,
        structs,
        statics,
        strings,
        extern_statics,
        externs,
        fn_stubs,
    }
}

fn collect_abi_struct_refs(params: &[crate::ir::Param], ret: &AbiType, out: &mut Vec<String>) {
    for p in params {
        if let AbiType::ValStruct(s) = &p.abi_ty {
            out.push(s.clone());
        }
    }
    if let AbiType::ValStruct(s) = ret {
        out.push(s.clone());
    }
}

fn collect_field_struct_refs(sd: &StructDecl, out: &mut Vec<String>) {
    fn walk(ty: &FieldType, out: &mut Vec<String>) {
        match ty {
            FieldType::Struct(s) => out.push(s.clone()),
            FieldType::Array(inner, _) => walk(inner, out),
            _ => {}
        }
    }
    for f in &sd.fields {
        walk(&f.ty, out);
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_and_append_module_body(
    cur_idx: usize,
    modules: &mut [LoadedModule],
    resolved_structs: Vec<StructDecl>,
    segments: &[Vec<String>],
    alias_to_idx: &[HashMap<String, usize>],
    mod_syms: &[ModuleSymbols],
    merged: &mut Program,
    diags: &mut Vec<Diagnostic>,
) {
    let cur_file_id = modules[cur_idx].file_id;
    let cur_is_root = modules[cur_idx].is_root;
    let cur_display = modules[cur_idx].display_path.clone();
    let cur_mod_name = modules[cur_idx].program.module_name.clone();
    let cur_segs = segments[cur_idx].clone();

    let fn_types = std::mem::take(&mut modules[cur_idx].program.fn_types);
    for mut ft in fn_types {
        ft.file_id = cur_file_id;
        ft.name = mangle_symbol(&cur_segs, &ft.name);
        resolve_sig_abi_types(
            &mut ft.params,
            &mut ft.ret_abi,
            ft.line,
            cur_idx,
            cur_is_root,
            &cur_display,
            modules,
            alias_to_idx,
            mod_syms,
            diags,
        );
        merged.fn_types.push(ft);
    }

    merged.structs.extend(resolved_structs);

    let statics = std::mem::take(&mut modules[cur_idx].program.statics);
    for mut st in statics {
        st.file_id = cur_file_id;
        st.name = mangle_symbol(&cur_segs, &st.name);
        merged.statics.push(st);
    }

    let strings = std::mem::take(&mut modules[cur_idx].program.strings);
    for mut sc in strings {
        sc.file_id = cur_file_id;
        sc.name = mangle_symbol(&cur_segs, &sc.name);
        merged.strings.push(sc);
    }

    let extern_statics = std::mem::take(&mut modules[cur_idx].program.extern_statics);
    for mut es in extern_statics {
        es.file_id = cur_file_id;
        es.name = mangle_symbol(&cur_segs, &es.name);
        resolve_abi_type(
            &mut es.ty,
            es.line,
            cur_idx,
            cur_is_root,
            &cur_display,
            modules,
            alias_to_idx,
            mod_syms,
            diags,
        );
        merged.extern_statics.push(es);
    }

    let externs = std::mem::take(&mut modules[cur_idx].program.externs);
    for mut ef in externs {
        ef.file_id = cur_file_id;
        ef.name = mangle_symbol(&cur_segs, &ef.name);
        resolve_sig_abi_types(
            &mut ef.params,
            &mut ef.ret_abi,
            ef.line,
            cur_idx,
            cur_is_root,
            &cur_display,
            modules,
            alias_to_idx,
            mod_syms,
            diags,
        );
        merged.externs.push(ef);
    }

    let functions = std::mem::take(&mut modules[cur_idx].program.functions);
    for mut func in functions {
        let orig_name = func.name.clone();
        func.file_id = cur_file_id;
        func.display_name = Some(if cur_is_root {
            orig_name.clone()
        } else {
            format!("{}::{}", cur_mod_name, orig_name)
        });
        func.name = if cur_is_root && orig_name == "main" {
            "main".to_string()
        } else {
            mangle_symbol(&cur_segs, &orig_name)
        };
        resolve_sig_abi_types(
            &mut func.params,
            &mut func.ret_abi,
            func.line,
            cur_idx,
            cur_is_root,
            &cur_display,
            modules,
            alias_to_idx,
            mod_syms,
            diags,
        );

        for blk in &mut func.blocks {
            for inst in &mut blk.insts {
                resolve_inst_refs(
                    &mut inst.kind,
                    inst.line,
                    cur_idx,
                    cur_is_root,
                    &cur_display,
                    modules,
                    alias_to_idx,
                    mod_syms,
                    diags,
                );
            }
            if let Some(ref mut term) = blk.term {
                if let TerminatorKind::RetStruct { struct_name, .. } = &mut term.kind {
                    *struct_name = resolve_sym_ref(
                        SymKind::Struct,
                        struct_name,
                        term.line,
                        cur_idx,
                        cur_is_root,
                        &cur_display,
                        modules,
                        alias_to_idx,
                        mod_syms,
                        diags,
                    );
                }
            }
        }
        merged.functions.push(func);
    }

    let tests = std::mem::take(&mut modules[cur_idx].program.tests);
    for mut tc in tests {
        tc.file_id = cur_file_id;
        tc.callee = resolve_sym_ref(
            SymKind::Callable,
            &tc.callee,
            tc.line,
            cur_idx,
            cur_is_root,
            &cur_display,
            modules,
            alias_to_idx,
            mod_syms,
            diags,
        );
        if !cur_is_root {
            tc.name = format!("{}::{}", cur_mod_name, tc.name);
        }
        merged.tests.push(tc);
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_abi_type(
    ty: &mut AbiType,
    line: usize,
    cur_idx: usize,
    cur_is_root: bool,
    cur_display: &str,
    modules: &[LoadedModule],
    alias_to_idx: &[HashMap<String, usize>],
    mod_syms: &[ModuleSymbols],
    diags: &mut Vec<Diagnostic>,
) {
    if let AbiType::ValStruct(sname) = ty {
        *sname = resolve_sym_ref(
            SymKind::Struct,
            sname,
            line,
            cur_idx,
            cur_is_root,
            cur_display,
            modules,
            alias_to_idx,
            mod_syms,
            diags,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_sig_abi_types(
    params: &mut [crate::ir::Param],
    ret_abi: &mut AbiType,
    line: usize,
    cur_idx: usize,
    cur_is_root: bool,
    cur_display: &str,
    modules: &[LoadedModule],
    alias_to_idx: &[HashMap<String, usize>],
    mod_syms: &[ModuleSymbols],
    diags: &mut Vec<Diagnostic>,
) {
    for p in params {
        resolve_abi_type(
            &mut p.abi_ty,
            line,
            cur_idx,
            cur_is_root,
            cur_display,
            modules,
            alias_to_idx,
            mod_syms,
            diags,
        );
    }
    resolve_abi_type(
        ret_abi,
        line,
        cur_idx,
        cur_is_root,
        cur_display,
        modules,
        alias_to_idx,
        mod_syms,
        diags,
    );
}

#[allow(clippy::too_many_arguments)]
fn resolve_field_type(
    ty: &mut FieldType,
    line: usize,
    cur_idx: usize,
    cur_is_root: bool,
    cur_display: &str,
    modules: &[LoadedModule],
    alias_to_idx: &[HashMap<String, usize>],
    mod_syms: &[ModuleSymbols],
    diags: &mut Vec<Diagnostic>,
) {
    match ty {
        FieldType::Struct(sname) => {
            *sname = resolve_sym_ref(
                SymKind::Struct,
                sname,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
        }
        FieldType::Array(inner, _) => {
            resolve_field_type(
                inner,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_inst_refs(
    kind: &mut InstKind,
    line: usize,
    cur_idx: usize,
    cur_is_root: bool,
    cur_display: &str,
    modules: &[LoadedModule],
    alias_to_idx: &[HashMap<String, usize>],
    mod_syms: &[ModuleSymbols],
    diags: &mut Vec<Diagnostic>,
) {
    match kind {
        InstKind::Call { callee, .. }
        | InstKind::CallVoid { callee, .. }
        | InstKind::FnPtr { callee, .. } => {
            *callee = resolve_sym_ref(
                SymKind::Callable,
                callee,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
        }
        InstKind::CallSret {
            struct_name,
            callee,
            ..
        } => {
            *struct_name = resolve_sym_ref(
                SymKind::Struct,
                struct_name,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
            *callee = resolve_sym_ref(
                SymKind::Callable,
                callee,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
        }
        InstKind::CallPtr { sig: Some(s), .. } | InstKind::CallPtrVoid { sig: Some(s), .. } => {
            *s = resolve_sym_ref(
                SymKind::FnType,
                s,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
        }
        InstKind::CallPtrSret {
            sig, struct_name, ..
        } => {
            *sig = resolve_sym_ref(
                SymKind::FnType,
                sig,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
            *struct_name = resolve_sym_ref(
                SymKind::Struct,
                struct_name,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
        }
        InstKind::ExternAddr { name, .. } => {
            *name = resolve_sym_ref(
                SymKind::ExternStatic,
                name,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
        }
        InstKind::StrPtr { label, .. }
        | InstKind::StrLen { label, .. }
        | InstKind::IoWriteStr { label }
        | InstKind::IoErrStr { label } => {
            *label = resolve_sym_ref(
                SymKind::Str,
                label,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
        }
        InstKind::StaticPtr { name, .. } | InstKind::StaticLen { name, .. } => {
            *name = resolve_sym_ref(
                SymKind::Static,
                name,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
        }
        InstKind::StructSize { struct_name, .. }
        | InstKind::StructAlign { struct_name, .. }
        | InstKind::StructOffset { struct_name, .. }
        | InstKind::StackAllocStruct { struct_name, .. }
        | InstKind::FieldPtr { struct_name, .. }
        | InstKind::FieldLoad { struct_name, .. }
        | InstKind::FieldStore { struct_name, .. }
        | InstKind::FieldLen { struct_name, .. }
        | InstKind::FieldElemPtr { struct_name, .. }
        | InstKind::FieldElemLoad { struct_name, .. }
        | InstKind::FieldElemStore { struct_name, .. } => {
            *struct_name = resolve_sym_ref(
                SymKind::Struct,
                struct_name,
                line,
                cur_idx,
                cur_is_root,
                cur_display,
                modules,
                alias_to_idx,
                mod_syms,
                diags,
            );
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_sym_ref(
    kind: SymKind,
    raw_ref: &str,
    line: usize,
    cur_idx: usize,
    cur_is_root: bool,
    cur_display: &str,
    modules: &[LoadedModule],
    alias_to_idx: &[HashMap<String, usize>],
    mod_syms: &[ModuleSymbols],
    diags: &mut Vec<Diagnostic>,
) -> String {
    if let Some((alias, sym)) = raw_ref.split_once("::") {
        let Some(&target_idx) = alias_to_idx[cur_idx].get(alias) else {
            diags.push(
                Diagnostic::new(
                    "E_UNKNOWN_ALIAS",
                    line,
                    format!("unknown module alias `{}` in `@{}`", alias, raw_ref),
                    format!(
                        "Add `import \"<module>.linc\" as {}` at the top of `{}` (imports are file-local and non-transitive).",
                        alias, cur_display
                    ),
                )
                .with_file(cur_display),
            );
            return raw_ref.to_string();
        };
        let target_display = &modules[target_idx].display_path;
        let entry_opt = lookup_sym(&mod_syms[target_idx], kind, sym);
        match entry_opt {
            Some(entry) if entry.is_pub => entry.mangled.clone(),
            Some(entry) => {
                diags.push(
                    Diagnostic::new(
                        "E_PRIVATE_SYMBOL",
                        line,
                        format!("symbol `@{}::{}` is private to `{}`", alias, sym, target_display),
                        format!(
                            "Mark `@{}` as `pub` in `{}` (line {}) or call a `pub` helper.",
                            sym, target_display, entry.line
                        ),
                    )
                    .with_file(cur_display),
                );
                raw_ref.to_string()
            }
            None => {
                let (code, kind_label) = match kind {
                    SymKind::Callable => ("E_UNKNOWN_FN", "function/extern"),
                    SymKind::Struct => ("E_UNKNOWN_STRUCT", "struct"),
                    SymKind::Str => ("E_UNDEFINED_STR", "string constant"),
                    SymKind::Static => ("E_UNDEFINED_STATIC", "static buffer"),
                    SymKind::ExternStatic => ("E_UNDEFINED_EXTERN_STATIC", "extern static"),
                    SymKind::FnType => ("E_UNKNOWN_FN_TYPE", "fn.type"),
                };
                diags.push(
                    Diagnostic::new(
                        code,
                        line,
                        format!(
                            "unknown {} `@{}::{}` in `{}`",
                            kind_label, alias, sym, target_display
                        ),
                        format!(
                            "Check the exported `pub` declarations in `{}`.",
                            target_display
                        ),
                    )
                    .with_file(cur_display),
                );
                raw_ref.to_string()
            }
        }
    } else if let Some(entry) = lookup_sym(&mod_syms[cur_idx], kind, raw_ref) {
        entry.mangled.clone()
    } else {
        // Prevent non-root modules from accidentally resolving an undefined `@main` to root's `main`,
        // or referencing another module's raw mangled symbol directly.
        if (kind == SymKind::Callable && raw_ref == "main" && !cur_is_root)
            || is_mangled_symbol(raw_ref)
        {
            let code = match kind {
                SymKind::Callable => "E_UNKNOWN_FN",
                SymKind::Struct => "E_UNKNOWN_STRUCT",
                SymKind::Str => "E_UNDEFINED_STR",
                SymKind::Static => "E_UNDEFINED_STATIC",
                SymKind::ExternStatic => "E_UNDEFINED_EXTERN_STATIC",
                SymKind::FnType => "E_UNKNOWN_FN_TYPE",
            };
            diags.push(
                Diagnostic::new(
                    code,
                    line,
                    format!("unknown local symbol `@{}` in `{}`", raw_ref, cur_display),
                    "Declare it in this module or qualify an imported `pub` symbol as `@alias::name`.",
                )
                .with_file(cur_display),
            );
        }
        raw_ref.to_string()
    }
}

fn lookup_sym<'a>(syms: &'a ModuleSymbols, kind: SymKind, name: &str) -> Option<&'a SymEntry> {
    match kind {
        SymKind::Callable => syms.callables.get(name),
        SymKind::Struct => syms.structs.get(name),
        SymKind::Str => syms.strings.get(name),
        SymKind::Static => syms.statics.get(name),
        SymKind::ExternStatic => syms.extern_statics.get(name),
        SymKind::FnType => syms.fn_types.get(name),
    }
}

/// Computes normalized logical path segments for every module in the DAG, guaranteeing
/// `std/<name>.linc` -> `["std", "<name>"]` and distinct segment lists for distinct canonical paths.
fn compute_all_module_segments(modules: &[LoadedModule]) -> Vec<Vec<String>> {
    // Common ancestor directory of all non-std modules ensures injective relative paths.
    let mut non_std_dirs: Vec<&Path> = Vec::new();
    for m in modules {
        if !m.is_std {
            if let Some(p) = m.canonical_path.parent() {
                non_std_dirs.push(p);
            }
        }
    }
    let common_dir = common_ancestor_dir(&non_std_dirs);

    let mut std_seg_set: HashSet<Vec<String>> = HashSet::new();
    let mut out: Vec<Vec<String>> = vec![Vec::new(); modules.len()];

    for (idx, m) in modules.iter().enumerate() {
        if m.is_std {
            let segs = extract_std_segments(&m.canonical_path);
            std_seg_set.insert(segs.clone());
            out[idx] = segs;
        }
    }

    let mut used: HashSet<Vec<String>> = std_seg_set;
    for (idx, m) in modules.iter().enumerate() {
        if m.is_std {
            continue;
        }
        let rel = common_dir
            .as_deref()
            .and_then(|base| m.canonical_path.strip_prefix(base).ok())
            .unwrap_or(&m.canonical_path);
        let mut segs = path_to_segments(rel);
        if segs.is_empty() {
            segs.push(m.program.module_name.clone());
        }
        if used.contains(&segs) {
            let mut prefixed = Vec::with_capacity(segs.len() + 1);
            prefixed.push("local".to_string());
            prefixed.extend(segs);
            segs = prefixed;
        }
        while used.contains(&segs) {
            segs.push(format!("m{}", idx));
        }
        used.insert(segs.clone());
        out[idx] = segs;
    }

    out
}

fn extract_std_segments(canon: &Path) -> Vec<String> {
    let comps: Vec<String> = canon
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if let Some(pos) = comps.iter().rposition(|c| c == "std") {
        let mut segs: Vec<String> = comps[pos..].to_vec();
        if let Some(last) = segs.last_mut() {
            if let Some(stem) = last.strip_suffix(".linc") {
                *last = stem.to_string();
            }
        }
        return segs;
    }
    let mut segs = vec!["std".to_string()];
    if let Some(stem) = canon.file_stem().map(|s| s.to_string_lossy().into_owned()) {
        segs.push(stem);
    }
    segs
}

fn path_to_segments(path: &Path) -> Vec<String> {
    let mut segs: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if let Some(last) = segs.last_mut() {
        if let Some(stem) = last.strip_suffix(".linc") {
            *last = stem.to_string();
        }
    }
    segs
}

fn common_ancestor_dir(dirs: &[&Path]) -> Option<PathBuf> {
    let first = *dirs.first()?;
    let mut prefix: Vec<Component<'_>> = first.components().collect();
    for dir in &dirs[1..] {
        let comps: Vec<Component<'_>> = dir.components().collect();
        let mut common = 0;
        while common < prefix.len() && common < comps.len() && prefix[common] == comps[common] {
            common += 1;
        }
        prefix.truncate(common);
    }
    if prefix.is_empty() {
        None
    } else {
        let mut pb = PathBuf::new();
        for c in prefix {
            pb.push(c.as_os_str());
        }
        Some(pb)
    }
}
