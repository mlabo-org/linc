use std::collections::{HashMap, HashSet};

use crate::ir::visit::inst_def;
use crate::ir::*;
use crate::sema::abi::{plan_variadic_call_abi, validate_fn_abi_diags, MAX_STACK_ARG_BYTES};
use crate::sema::layout::{compute_struct_layouts_with_files, StructLayout};

/// Pure static verification report produced by `sema` with zero VM dependency.
pub struct StaticCheckReport {
    pub diagnostics: Vec<Diagnostic>,
}

const MAX_STATIC_BYTES: usize = 256 * 1024 * 1024;
const MAX_STACK_ALLOC_BYTES: u32 = 65536;

/// Runs all static checks (struct layouts, static sizes, symbol uniqueness, Darwin ARM64 ABI
/// parameter limits, SSA dominance/types/effects, contract syntax, and embedded test signatures)
/// purely statically without running the reference interpreter.
pub fn check_program_static(prog: &Program) -> StaticCheckReport {
    let mut diags = Vec::new();

    // 1. Collect top-level symbols
    let struct_layouts = match compute_struct_layouts_with_files(&prog.structs, &prog.file_table) {
        Ok(m) => m,
        Err(mut sdiags) => {
            diags.append(&mut sdiags);
            HashMap::new()
        }
    };

    let mut static_set: HashSet<&str> = HashSet::new();
    let mut static_sizes: HashMap<&str, usize> = HashMap::new();
    for st in &prog.statics {
        let disp = demangle_leaf(&st.name);
        let span = Span::new(FileId(st.file_id), st.line);
        if !static_set.insert(st.name.as_str()) {
            diags.push(
                Diagnostic::new(
                    "E_DUP_SYMBOL",
                    st.line,
                    format!("duplicate static buffer `@{}`", disp),
                    "Give each `static` declaration a unique `@name`.",
                )
                .with_span(&prog.file_table, span),
            );
        } else {
            static_sizes.insert(st.name.as_str(), st.size);
        }
        if st.size == 0 || st.size > MAX_STATIC_BYTES {
            diags.push(
                Diagnostic::new(
                    "E_STATIC_SIZE",
                    st.line,
                    format!(
                        "static buffer `@{}` has invalid byte size {} (must be 1..={})",
                        disp, st.size, MAX_STATIC_BYTES
                    ),
                    "Specify a positive byte size up to 268435456 (256 MiB).",
                )
                .with_span(&prog.file_table, span),
            );
        }
    }

    let mut str_set: HashSet<&str> = HashSet::new();
    for sc in &prog.strings {
        let disp = demangle_leaf(&sc.name);
        let span = Span::new(FileId(sc.file_id), sc.line);
        if !str_set.insert(sc.name.as_str()) {
            diags.push(
                Diagnostic::new(
                    "E_DUP_SYMBOL",
                    sc.line,
                    format!("duplicate string constant `@{}`", disp),
                    "Give each string constant a unique `@name`.",
                )
                .with_span(&prog.file_table, span),
            );
        }
    }

    let mut fn_type_map: HashMap<&str, &FnTypeDecl> = HashMap::new();
    for ft in &prog.fn_types {
        let disp = demangle_leaf(&ft.name);
        let file = prog.file_table.get(ft.file_id);
        let span = Span::new(FileId(ft.file_id), ft.line);
        if fn_type_map.insert(ft.name.as_str(), ft).is_some() {
            diags.push(
                Diagnostic::new(
                    "E_DUP_SYMBOL",
                    ft.line,
                    format!("duplicate fn.type `@{}`", disp),
                    "Give each `fn.type` declaration a unique `@Name`.",
                )
                .with_span(&prog.file_table, span),
            );
        }
        let mut pnames = HashSet::new();
        for p in &ft.params {
            if !pnames.insert(p.name.as_str()) {
                diags.push(
                    Diagnostic::new(
                        "E_SSA_REDEF",
                        ft.line,
                        format!("duplicate parameter `%{}` in fn.type `@{}`", p.name, disp),
                        "Give every parameter in a `fn.type` declaration a unique name.",
                    )
                    .with_span(&prog.file_table, span),
                );
            }
            check_abi_type_structs(&p.abi_ty, &struct_layouts, &prog.file_table, span, &mut diags);
        }
        check_abi_type_structs(&ft.ret_abi, &struct_layouts, &prog.file_table, span, &mut diags);
        validate_fn_abi_diags(
            &ft.params,
            &ft.ret_abi,
            &struct_layouts,
            "fn.type",
            disp,
            file,
            ft.line,
            &mut diags,
        );
    }

    let mut extern_static_set: HashSet<&str> = HashSet::new();
    for es in &prog.extern_statics {
        let disp = demangle_leaf(&es.name);
        let span = Span::new(FileId(es.file_id), es.line);
        if !extern_static_set.insert(es.name.as_str()) {
            diags.push(
                Diagnostic::new(
                    "E_DUP_SYMBOL",
                    es.line,
                    format!("duplicate extern static `@{}`", disp),
                    "Give each `extern ... static` declaration a unique `@Name`.",
                )
                .with_span(&prog.file_table, span),
            );
        }
        check_abi_type_structs(&es.ty, &struct_layouts, &prog.file_table, span, &mut diags);
    }

    let mut fn_map: HashMap<&str, &Function> = HashMap::new();
    for f in &prog.functions {
        let disp = f.display_name();
        let file = prog.file_table.get(f.file_id);
        let span = Span::new(FileId(f.file_id), f.line);
        if fn_map.insert(f.name.as_str(), f).is_some() {
            diags.push(
                Diagnostic::new(
                    "E_DUP_SYMBOL",
                    f.line,
                    format!("duplicate function `@{}`", disp),
                    "Rename one of the duplicate functions.",
                )
                .with_span(&prog.file_table, span),
            );
        }
        for p in &f.params {
            check_abi_type_structs(&p.abi_ty, &struct_layouts, &prog.file_table, span, &mut diags);
        }
        check_abi_type_structs(&f.ret_abi, &struct_layouts, &prog.file_table, span, &mut diags);
        validate_fn_abi_diags(
            &f.params,
            &f.ret_abi,
            &struct_layouts,
            "function",
            disp,
            file,
            f.line,
            &mut diags,
        );
    }

    let mut extern_map: HashMap<&str, &ExternFn> = HashMap::new();
    for ef in &prog.externs {
        let disp = demangle_leaf(&ef.name);
        let file = prog.file_table.get(ef.file_id);
        let span = Span::new(FileId(ef.file_id), ef.line);
        if fn_map.contains_key(ef.name.as_str())
            || extern_map.insert(ef.name.as_str(), ef).is_some()
        {
            diags.push(
                Diagnostic::new(
                    "E_DUP_SYMBOL",
                    ef.line,
                    format!("duplicate function/extern `@{}`", disp),
                    "Give every `fn` and `extern` declaration a unique `@name`.",
                )
                .with_span(&prog.file_table, span),
            );
        }
        for p in &ef.params {
            check_abi_type_structs(&p.abi_ty, &struct_layouts, &prog.file_table, span, &mut diags);
        }
        check_abi_type_structs(&ef.ret_abi, &struct_layouts, &prog.file_table, span, &mut diags);
        validate_fn_abi_diags(
            &ef.params,
            &ef.ret_abi,
            &struct_layouts,
            "extern",
            disp,
            file,
            ef.line,
            &mut diags,
        );
        let mut pnames = HashSet::new();
        for p in &ef.params {
            if !pnames.insert(p.name.as_str()) {
                diags.push(
                    Diagnostic::new(
                        "E_SSA_REDEF",
                        ef.line,
                        format!("duplicate parameter `%{}` in extern `@{}`", p.name, disp),
                        "Give every parameter in an `extern` declaration a unique name.",
                    )
                    .with_span(&prog.file_table, span),
                );
            }
        }
    }

    // Determine whether `@main` has any intra-program callers (rare; normally process entry only).
    let main_has_callers = prog.functions.iter().any(|caller| {
        caller.blocks.iter().any(|b| {
            b.insts.iter().any(|inst| match &inst.kind {
                InstKind::Call { callee, .. }
                | InstKind::CallVoid { callee, .. }
                | InstKind::CallSret { callee, .. }
                | InstKind::FnPtr { callee, .. } => callee == "main",
                _ => false,
            })
        })
    });

    // 2. Check each function statically
    for f in &prog.functions {
        let diag_start = diags.len();
        check_function(
            f,
            &fn_map,
            &extern_map,
            &fn_type_map,
            &str_set,
            &struct_layouts,
            &static_set,
            &extern_static_set,
            &mut diags,
        );
        if diags.len() == diag_start {
            let allow_main_static_publish = f.name == "main" && !main_has_callers;
            crate::sema::mem_safety::check_function_memory_safety(
                f,
                &struct_layouts,
                &static_sizes,
                allow_main_static_publish,
                &mut diags,
            );
        }
        if let Some(fname) = prog.file_table.get(f.file_id) {
            for d in &mut diags[diag_start..] {
                if d.file.is_none() {
                    d.file = Some(fname.to_string());
                }
            }
        }
    }

    // 3. Check embedded test signatures statically
    for t in &prog.tests {
        let diag_start = diags.len();
        let callee_disp = demangle_leaf(&t.callee);
        match fn_map.get(t.callee.as_str()) {
            None => {
                diags.push(Diagnostic::new(
                    "E_UNKNOWN_FN",
                    t.line,
                    format!("test `{}` calls unknown function `@{}`", t.name, callee_disp),
                    "Check the function name in the `test` declaration.",
                ));
            }
            Some(f) => {
                if f.params.len() != t.args.len() {
                    diags.push(
                        Diagnostic::new(
                            "E_ARG_COUNT",
                            t.line,
                            format!(
                                "test `{}` passes wrong argument count to `@{}`",
                                t.name,
                                f.display_name()
                            ),
                            "Match the parameter count of the called function.",
                        )
                        .with_expected_actual(f.params.len().to_string(), t.args.len().to_string()),
                    );
                } else {
                    for (p, a) in f.params.iter().zip(t.args.iter()) {
                        if matches!(p.abi_ty, AbiType::ValStruct(_)) || p.ty != a.ty() {
                            diags.push(
                                Diagnostic::new(
                                    "E_TYPE_MISMATCH",
                                    t.line,
                                    format!("test `{}` argument type mismatch for `%{}`", t.name, p.name),
                                    format!("Pass a `{}` literal.", p.abi_ty.as_str()),
                                )
                                .with_expected_actual(p.abi_ty.as_str(), a.ty().as_str()),
                            );
                        }
                    }
                }
                if matches!(f.ret_abi, AbiType::ValStruct(_)) || f.ret_ty != t.expected.ty() {
                    diags.push(
                        Diagnostic::new(
                            "E_TYPE_MISMATCH",
                            t.line,
                            format!("test `{}` expected value type mismatch", t.name),
                            format!("Expected result must have type `{}`.", f.ret_abi.as_str()),
                        )
                        .with_expected_actual(f.ret_abi.as_str(), t.expected.ty().as_str()),
                    );
                }
            }
        }
        if let Some(fname) = prog.file_table.get(t.file_id) {
            for d in &mut diags[diag_start..] {
                if d.file.is_none() {
                    d.file = Some(fname.to_string());
                }
            }
        }
    }

    StaticCheckReport { diagnostics: diags }
}

fn check_abi_type_structs(
    ty: &AbiType,
    struct_layouts: &HashMap<String, StructLayout>,
    file_table: &FileTable,
    span: Span,
    diags: &mut Vec<Diagnostic>,
) {
    if let AbiType::ValStruct(sname) = ty {
        if !struct_layouts.contains_key(sname.as_str()) {
            let disp = demangle_leaf(sname);
            diags.push(
                Diagnostic::new(
                    "E_UNKNOWN_STRUCT",
                    span.line as usize,
                    format!("ABI type `val(@{})` references unknown struct", disp),
                    format!("Declare `struct @{} ... end` or import the module defining it.", disp),
                )
                .with_span(file_table, span),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_function(
    f: &Function,
    fn_map: &HashMap<&str, &Function>,
    extern_map: &HashMap<&str, &ExternFn>,
    fn_type_map: &HashMap<&str, &FnTypeDecl>,
    str_set: &HashSet<&str>,
    struct_layouts: &HashMap<String, StructLayout>,
    static_set: &HashSet<&str>,
    extern_static_set: &HashSet<&str>,
    diags: &mut Vec<Diagnostic>,
) {
    if f.is_interface_stub {
        let param_types: HashMap<&str, Type> =
            f.params.iter().map(|p| (p.name.as_str(), p.ty)).collect();
        for c in &f.pre {
            check_contract(c, false, f.ret_ty, &param_types, diags);
        }
        for c in &f.post {
            check_contract(c, true, f.ret_ty, &param_types, diags);
        }
        let mut seen_params: HashSet<&str> = HashSet::new();
        for p in &f.params {
            if !seen_params.insert(p.name.as_str()) {
                diags.push(Diagnostic::new(
                    "E_SSA_REDEF",
                    f.line,
                    format!("duplicate parameter `%{}` in `@{}`", p.name, f.display_name()),
                    "Each parameter and SSA value must have a unique name.",
                ));
            }
        }
        return;
    }

    if f.blocks.is_empty() {
        diags.push(Diagnostic::new(
            "E_ENTRY_BLOCK",
            f.line,
            format!("function `@{}` has no blocks", f.display_name()),
            "Add `block @entry` with a terminating instruction.",
        ));
        return;
    }

    if f.blocks[0].label != "entry" {
        diags.push(Diagnostic::new(
            "E_ENTRY_BLOCK",
            f.blocks[0].line,
            format!("first block of `@{}` must be `@entry`, found `@{}`", f.name, f.blocks[0].label),
            "Name the first block `block @entry`.",
        ));
    }
    if !f.blocks[0].params.is_empty() {
        diags.push(Diagnostic::new(
            "E_ENTRY_BLOCK",
            f.blocks[0].line,
            "`@entry` block cannot declare block parameters",
            "Use function parameters instead of `@entry(...)` parameters.",
        ));
    }

    // Block label map + parameter signature map
    let mut block_idx: HashMap<&str, usize> = HashMap::new();
    for (idx, b) in f.blocks.iter().enumerate() {
        if block_idx.insert(b.label.as_str(), idx).is_some() {
            diags.push(Diagnostic::new(
                "E_DUP_SYMBOL",
                b.line,
                format!("duplicate block label `@{}` in `@{}`", b.label, f.name),
                "Use unique block labels within a function.",
            ));
        }
    }

    // Check contracts
    let param_types: HashMap<&str, Type> = f.params.iter().map(|p| (p.name.as_str(), p.ty)).collect();
    for c in &f.pre {
        check_contract(c, false, f.ret_ty, &param_types, diags);
    }
    for c in &f.post {
        check_contract(c, true, f.ret_ty, &param_types, diags);
    }

    // Compute dominators first so SSA redefinition diagnostics can tell when a block parameter
    // shadows an already-dominating value and avoid cascading dominance errors.
    let n = f.blocks.len();
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (bidx, b) in f.blocks.iter().enumerate() {
        if let Some(ref t) = b.term {
            match &t.kind {
                TerminatorKind::Br(tgt) => {
                    if let Some(&ti) = block_idx.get(tgt.label.as_str()) {
                        preds[ti].push(bidx);
                    }
                }
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    if let Some(&ti) = block_idx.get(then_target.label.as_str()) {
                        preds[ti].push(bidx);
                    }
                    if let Some(&ei) = block_idx.get(else_target.label.as_str()) {
                        preds[ei].push(bidx);
                    }
                }
                _ => {}
            }
        }
    }
    let dom = compute_dominators(n, &preds);

    // Check SSA uniqueness across the entire function and preserve the FIRST definition site
    // on redefinition so downstream uses do not emit cascading dominance violations.
    let mut fn_vars: HashMap<String, (Type, Option<usize>)> = HashMap::new();
    let mut redef_vars: HashSet<String> = HashSet::new();
    for p in &f.params {
        if fn_vars.contains_key(&p.name) {
            redef_vars.insert(p.name.clone());
            diags.push(Diagnostic::new(
                "E_SSA_REDEF",
                f.line,
                format!("duplicate parameter `%{}` in `@{}`", p.name, f.name),
                "Each parameter and SSA value must have a unique name.",
            ));
        } else {
            fn_vars.insert(p.name.clone(), (p.ty, None));
        }
    }

    for (bidx, b) in f.blocks.iter().enumerate() {
        for p in &b.params {
            if let Some(&(_, prev_blk)) = fn_vars.get(&p.name) {
                redef_vars.insert(p.name.clone());
                let dominated_by_prev = match prev_blk {
                    None => true,
                    Some(db) => db != bidx && dom[bidx].contains(&db),
                };
                let hint = if dominated_by_prev {
                    format!(
                        "SSA variable `%{}` is already in scope from a dominating block; remove it from `block @{}(...)` and use it directly, or pick a fresh `%name`.",
                        p.name, b.label
                    )
                } else {
                    "Use a fresh `%name` for every SSA definition.".to_string()
                };
                diags.push(Diagnostic::new(
                    "E_SSA_REDEF",
                    b.line,
                    format!("SSA variable `%{}` redefined in block `@{}`", p.name, b.label),
                    hint,
                ));
            } else {
                fn_vars.insert(p.name.clone(), (p.ty, Some(bidx)));
            }
        }

        for inst in &b.insts {
            if let Some((dst, ty)) = inst_def(&inst.kind) {
                if fn_vars.contains_key(dst) {
                    redef_vars.insert(dst.to_string());
                    diags.push(Diagnostic::new(
                        "E_SSA_REDEF",
                        inst.line,
                        format!("SSA variable `%{}` is already defined in `@{}`", dst, f.name),
                        "Every SSA variable can only be assigned once; pick a fresh name like `%v_next`.",
                    ));
                } else {
                    fn_vars.insert(dst.to_string(), (ty, Some(bidx)));
                }
            }
        }
    }

    // Per-block instruction & terminator validation
    for (bidx, b) in f.blocks.iter().enumerate() {
        let mut defined_in_this_block: HashSet<&str> = HashSet::new();
        for p in &b.params {
            defined_in_this_block.insert(p.name.as_str());
        }

        let check_use = |var: &str, expected: Type, line: usize, defined_local: &HashSet<&str>, diags: &mut Vec<Diagnostic>| {
            match fn_vars.get(var) {
                None => {
                    diags.push(Diagnostic::new(
                        "E_UNDEFINED_VAR",
                        line,
                        format!("use of undefined SSA variable `%{}`", var),
                        format!("Define `%{}:{}` earlier or pass it as a block parameter.", var, expected),
                    ));
                }
                Some(&(actual_ty, def_blk)) => {
                    // Check dominance (suppress cascade errors for vars already flagged with E_SSA_REDEF)
                    let dominates = match def_blk {
                        None => true, // function param
                        Some(db) if db == bidx => defined_local.contains(var),
                        Some(db) => dom[bidx].contains(&db),
                    };
                    if !dominates && !redef_vars.contains(var) {
                        diags.push(Diagnostic::new(
                            "E_DOMINANCE_VIOLATION",
                            line,
                            format!("SSA variable `%{}` does not dominate this use in `@{}`", var, b.label),
                            format!("Pass `%{}` explicitly via block parameters on `block @{}(...)`.", var, b.label),
                        ));
                    }
                    if actual_ty != expected {
                        diags.push(
                            Diagnostic::new(
                                "E_TYPE_MISMATCH",
                                line,
                                format!("type mismatch for `%{}`", var),
                                format!("Provide a value of type `{}`.", expected),
                            )
                            .with_expected_actual(expected.as_str(), actual_ty.as_str()),
                        );
                    }
                }
            }
        };

        let check_use_any = |var: &str, line: usize, defined_local: &HashSet<&str>, diags: &mut Vec<Diagnostic>| -> Option<Type> {
            match fn_vars.get(var) {
                None => {
                    diags.push(Diagnostic::new(
                        "E_UNDEFINED_VAR",
                        line,
                        format!("use of undefined SSA variable `%{}`", var),
                        format!("Define `%{}` earlier or pass it as a block parameter.", var),
                    ));
                    None
                }
                Some(&(actual_ty, def_blk)) => {
                    let dominates = match def_blk {
                        None => true,
                        Some(db) if db == bidx => defined_local.contains(var),
                        Some(db) => dom[bidx].contains(&db),
                    };
                    if !dominates && !redef_vars.contains(var) {
                        diags.push(Diagnostic::new(
                            "E_DOMINANCE_VIOLATION",
                            line,
                            format!("SSA variable `%{}` does not dominate this use in `@{}`", var, b.label),
                            format!("Pass `%{}` explicitly via block parameters on `block @{}(...)`.", var, b.label),
                        ));
                    }
                    Some(actual_ty)
                }
            }
        };

        for inst in &b.insts {
            match &inst.kind {
                InstKind::ConstI64 { .. } | InstKind::ConstBool { .. } => {}
                InstKind::BinI64 { lhs, rhs, .. } => {
                    check_use(lhs, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(rhs, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::NegI64 { src, .. } | InstKind::CtzI64 { src, .. } => {
                    check_use(src, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::CmpI64 { lhs, rhs, .. } => {
                    check_use(lhs, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(rhs, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::NotBool { src, .. } => {
                    check_use(src, Type::Bool, inst.line, &defined_in_this_block, diags);
                }
                InstKind::BinBool { lhs, rhs, .. } => {
                    check_use(lhs, Type::Bool, inst.line, &defined_in_this_block, diags);
                    check_use(rhs, Type::Bool, inst.line, &defined_in_this_block, diags);
                }
                InstKind::SelectI64 { cond, then_val, else_val, .. } => {
                    check_use(cond, Type::Bool, inst.line, &defined_in_this_block, diags);
                    check_use(then_val, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(else_val, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::Call { dst_ty, callee, args, .. } => {
                    check_call(f, callee, args, Some(*dst_ty), inst.line, fn_map, extern_map, struct_layouts, &defined_in_this_block, &check_use, &check_use_any, diags);
                }
                InstKind::CallVoid { callee, args } => {
                    check_call(f, callee, args, None, inst.line, fn_map, extern_map, struct_layouts, &defined_in_this_block, &check_use, &check_use_any, diags);
                }
                InstKind::StrLen { label, .. } => {
                    if !str_set.contains(label.as_str()) {
                        diags.push(Diagnostic::new(
                            "E_UNDEFINED_STR",
                            inst.line,
                            format!("undefined string constant `@{}`", label),
                            format!("Declare `const @{}:str = \"...\"` at top level.", label),
                        ));
                    }
                }
                InstKind::StrPtr { label, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new(
                            "E_EFFECT_VIOLATION",
                            inst.line,
                            "`str.ptr` is forbidden inside `eff[pure]` function",
                            "Change function signature to `eff[io]`.",
                        ));
                    }
                    if !str_set.contains(label.as_str()) {
                        diags.push(Diagnostic::new(
                            "E_UNDEFINED_STR",
                            inst.line,
                            format!("undefined string constant `@{}`", label),
                            format!("Declare `const @{}:str = \"...\"` at top level.", label),
                        ));
                    }
                }
                InstKind::MemAlloc { size, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`mem.alloc` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(size, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::MemFree { ptr, size } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`mem.free` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(ptr, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(size, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::MemLoadU8 { base, off, .. } | InstKind::MemLoadI64 { base, off, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`mem.load.*` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(off, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::MemStoreU8 { base, off, val } | InstKind::MemStoreI64 { base, off, val } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`mem.store.*` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(off, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(val, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::MemCstrLen { ptr, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`mem.cstr_len` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(ptr, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::OsArgc { .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`os.argc` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                }
                InstKind::OsArgv { idx, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`os.argv` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(idx, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::OsEnv { name_ptr, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`os.env` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(name_ptr, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::OsOpenRo { path_ptr, .. } | InstKind::OsOpenWo { path_ptr, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`os.open_*` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(path_ptr, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::OsRead { fd, buf, len, .. } | InstKind::OsWrite { fd, buf, len, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`os.read`/`os.write` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(fd, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(buf, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(len, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::OsClose { fd } | InstKind::OsFileSize { fd, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`os.close`/`os.file_size` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(fd, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::OsMmapRo { fd, len, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`os.mmap_ro` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(fd, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(len, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::IoWriteBuf { ptr, len } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`io.write_buf` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(ptr, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(len, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::IoWriteStr { label } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new(
                            "E_EFFECT_VIOLATION",
                            inst.line,
                            "`io.write_str` is forbidden inside `eff[pure]` function",
                            "Change function signature to `eff[io]` or remove I/O.",
                        ));
                    }
                    if !str_set.contains(label.as_str()) {
                        diags.push(Diagnostic::new(
                            "E_UNDEFINED_STR",
                            inst.line,
                            format!("undefined string constant `@{}`", label),
                            format!("Declare `const @{}:str = \"...\"` at top level.", label),
                        ));
                    }
                }
                InstKind::IoWriteI64 { src } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new(
                            "E_EFFECT_VIOLATION",
                            inst.line,
                            "`io.write_i64` is forbidden inside `eff[pure]` function",
                            "Change function signature to `eff[io]` or remove I/O.",
                        ));
                    }
                    check_use(src, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::IoWriteNl => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new(
                            "E_EFFECT_VIOLATION",
                            inst.line,
                            "`io.write_nl` is forbidden inside `eff[pure]` function",
                            "Change function signature to `eff[io]` or remove I/O.",
                        ));
                    }
                }
                InstKind::IoErrStr { label } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`io.err_str` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    if !str_set.contains(label.as_str()) {
                        diags.push(Diagnostic::new(
                            "E_UNDEFINED_STR",
                            inst.line,
                            format!("undefined string constant `@{}`", label),
                            format!("Declare `const @{}:str = \"...\"` at top level.", label),
                        ));
                    }
                }
                InstKind::IoErrBuf { ptr, len } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`io.err_buf` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(ptr, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(len, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::V128Zero { .. } => {}
                InstKind::V128SplatU8 { src, .. } | InstKind::V128SplatI64 { src, .. } => {
                    check_use(src, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::V128Load { base, off, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`v128.load` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(off, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::V128Store { base, off, val } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`v128.store` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(off, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(val, Type::V128, inst.line, &defined_in_this_block, diags);
                }
                InstKind::V128Bin { lhs, rhs, .. } | InstKind::V128Ext { lhs, rhs, .. } => {
                    check_use(lhs, Type::V128, inst.line, &defined_in_this_block, diags);
                    check_use(rhs, Type::V128, inst.line, &defined_in_this_block, diags);
                }
                InstKind::V128Not { src, .. } | InstKind::V128ToI64 { src, .. } => {
                    check_use(src, Type::V128, inst.line, &defined_in_this_block, diags);
                }
                InstKind::ConstF64 { .. } => {}
                InstKind::BinF64 { lhs, rhs, .. } | InstKind::CmpF64 { lhs, rhs, .. } => {
                    check_use(lhs, Type::F64, inst.line, &defined_in_this_block, diags);
                    check_use(rhs, Type::F64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::UnaryF64 { src, .. }
                | InstKind::F64ToI64 { src, .. }
                | InstKind::F64ToBits { src, .. } => {
                    check_use(src, Type::F64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::FmaF64 { a, b, c, .. } => {
                    check_use(a, Type::F64, inst.line, &defined_in_this_block, diags);
                    check_use(b, Type::F64, inst.line, &defined_in_this_block, diags);
                    check_use(c, Type::F64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::SelectF64 { cond, then_val, else_val, .. } => {
                    check_use(cond, Type::Bool, inst.line, &defined_in_this_block, diags);
                    check_use(then_val, Type::F64, inst.line, &defined_in_this_block, diags);
                    check_use(else_val, Type::F64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::F64FromI64 { src, .. } | InstKind::F64FromBits { src, .. } => {
                    check_use(src, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::MemLoadU16 { base, off, .. }
                | InstKind::MemLoadU32 { base, off, .. }
                | InstKind::MemLoadF64 { base, off, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`mem.load.*` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(off, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::MemStoreU16 { base, off, val } | InstKind::MemStoreU32 { base, off, val } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`mem.store.*` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(off, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(val, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::MemStoreF64 { base, off, val } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`mem.store.f64` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(off, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(val, Type::F64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::FnPtr { callee, .. } => {
                    if !fn_map.contains_key(callee.as_str()) && !extern_map.contains_key(callee.as_str()) {
                        diags.push(Diagnostic::new(
                            "E_UNKNOWN_FN",
                            inst.line,
                            format!("`fn.ptr` references unknown function `@{}`", callee),
                            "Define the target function or `extern` declaration, or check its `@name`.",
                        ));
                    }
                }
                InstKind::CallPtr { sig, callee_ptr, args, dst_ty, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`call.ptr` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    if *dst_ty == Type::Void {
                        diags.push(Diagnostic::new("E_TYPE_MISMATCH", inst.line, "`call.ptr` cannot bind `void`", "Use `call.ptr.void %fp(...)`."));
                    }
                    check_use(callee_ptr, Type::I64, inst.line, &defined_in_this_block, diags);
                    if let Some(sig_name) = sig {
                        check_fn_type_call(
                            sig_name,
                            args,
                            Some(*dst_ty),
                            None,
                            inst.line,
                            fn_type_map,
                            &defined_in_this_block,
                            &check_use,
                            diags,
                        );
                    } else {
                        for a in args {
                            if let Some(&(ty, _)) = fn_vars.get(a.as_str()) {
                                check_use(a, ty, inst.line, &defined_in_this_block, diags);
                            } else {
                                check_use(a, Type::I64, inst.line, &defined_in_this_block, diags);
                            }
                        }
                    }
                }
                InstKind::CallPtrVoid { sig, callee_ptr, args } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`call.ptr.void` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(callee_ptr, Type::I64, inst.line, &defined_in_this_block, diags);
                    if let Some(sig_name) = sig {
                        check_fn_type_call(
                            sig_name,
                            args,
                            None,
                            None,
                            inst.line,
                            fn_type_map,
                            &defined_in_this_block,
                            &check_use,
                            diags,
                        );
                    } else {
                        for a in args {
                            if let Some(&(ty, _)) = fn_vars.get(a.as_str()) {
                                check_use(a, ty, inst.line, &defined_in_this_block, diags);
                            } else {
                                check_use(a, Type::I64, inst.line, &defined_in_this_block, diags);
                            }
                        }
                    }
                }
                InstKind::CallSret { struct_name, dst_ptr, callee, args } => {
                    check_use(dst_ptr, Type::I64, inst.line, &defined_in_this_block, diags);
                    if !struct_layouts.contains_key(struct_name.as_str()) {
                        let disp = demangle_leaf(struct_name);
                        diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}` in `call.sret`", disp),
                            format!("Declare `struct @{} ... end`.", disp),
                        ));
                    }
                    check_call_sret(
                        f,
                        callee,
                        struct_name,
                        args,
                        inst.line,
                        fn_map,
                        extern_map,
                        &defined_in_this_block,
                        &check_use,
                        diags,
                    );
                }
                InstKind::CallPtrSret { sig, struct_name, dst_ptr, callee_ptr, args } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`call.ptr.sret` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(dst_ptr, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(callee_ptr, Type::I64, inst.line, &defined_in_this_block, diags);
                    if !struct_layouts.contains_key(struct_name.as_str()) {
                        let disp = demangle_leaf(struct_name);
                        diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}` in `call.ptr.sret`", disp),
                            format!("Declare `struct @{} ... end`.", disp),
                        ));
                    }
                    check_fn_type_call(
                        sig,
                        args,
                        None,
                        Some(struct_name.as_str()),
                        inst.line,
                        fn_type_map,
                        &defined_in_this_block,
                        &check_use,
                        diags,
                    );
                }
                InstKind::ExternAddr { name, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`extern.addr` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    if !extern_static_set.contains(name.as_str()) {
                        let disp = demangle_leaf(name);
                        diags.push(Diagnostic::new(
                            "E_UNDEFINED_EXTERN_STATIC",
                            inst.line,
                            format!("undefined extern static `@{}`", disp),
                            format!("Declare `extern \"<dylib>\" static @{}:i64` at top level.", disp),
                        ));
                    }
                }
                InstKind::ConstF32 { .. } => {}
                InstKind::BinF32 { lhs, rhs, .. } | InstKind::CmpF32 { lhs, rhs, .. } => {
                    check_use(lhs, Type::F32, inst.line, &defined_in_this_block, diags);
                    check_use(rhs, Type::F32, inst.line, &defined_in_this_block, diags);
                }
                InstKind::UnaryF32 { src, .. }
                | InstKind::F64FromF32 { src, .. }
                | InstKind::F32ToI64 { src, .. }
                | InstKind::F32ToBits { src, .. } => {
                    check_use(src, Type::F32, inst.line, &defined_in_this_block, diags);
                }
                InstKind::FmaF32 { a, b, c, .. } => {
                    check_use(a, Type::F32, inst.line, &defined_in_this_block, diags);
                    check_use(b, Type::F32, inst.line, &defined_in_this_block, diags);
                    check_use(c, Type::F32, inst.line, &defined_in_this_block, diags);
                }
                InstKind::SelectF32 { cond, then_val, else_val, .. } => {
                    check_use(cond, Type::Bool, inst.line, &defined_in_this_block, diags);
                    check_use(then_val, Type::F32, inst.line, &defined_in_this_block, diags);
                    check_use(else_val, Type::F32, inst.line, &defined_in_this_block, diags);
                }
                InstKind::F32FromF64 { src, .. } => {
                    check_use(src, Type::F64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::F32FromI64 { src, .. }
                | InstKind::F32FromBits { src, .. }
                | InstKind::SextI8 { src, .. }
                | InstKind::SextI16 { src, .. }
                | InstKind::SextI32 { src, .. }
                | InstKind::ZextU32 { src, .. } => {
                    check_use(src, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::MemLoadF32 { base, off, .. }
                | InstKind::MemLoadI8 { base, off, .. }
                | InstKind::MemLoadI16 { base, off, .. }
                | InstKind::MemLoadI32 { base, off, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`mem.load.*` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(off, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::MemStoreF32 { base, off, val } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`mem.store.f32` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(off, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(val, Type::F32, inst.line, &defined_in_this_block, diags);
                }
                InstKind::StructSize { struct_name, .. }
                | InstKind::StructAlign { struct_name, .. } => {
                    if !struct_layouts.contains_key(struct_name.as_str()) {
                        diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}`", struct_name),
                            format!("Declare `struct @{} ... end` or import the module defining it.", struct_name),
                        ));
                    }
                }
                InstKind::StructOffset { struct_name, field, .. } => {
                    match struct_layouts.get(struct_name.as_str()) {
                        None => diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}`", struct_name),
                            format!("Declare `struct @{} ... end`.", struct_name),
                        )),
                        Some(layout) => {
                            if layout.field(field).is_none() {
                                diags.push(Diagnostic::new(
                                    "E_UNKNOWN_FIELD",
                                    inst.line,
                                    format!("struct `@{}` has no field `{}`", struct_name, field),
                                    "Check the field name against the `struct` declaration.",
                                ));
                            }
                        }
                    }
                }
                InstKind::FieldPtr { struct_name, field, base, .. } => {
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    match struct_layouts.get(struct_name.as_str()) {
                        None => diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}`", struct_name),
                            format!("Declare `struct @{} ... end`.", struct_name),
                        )),
                        Some(layout) => {
                            if layout.field(field).is_none() {
                                diags.push(Diagnostic::new(
                                    "E_UNKNOWN_FIELD",
                                    inst.line,
                                    format!("struct `@{}` has no field `{}`", struct_name, field),
                                    "Check the field name against the `struct` declaration.",
                                ));
                            }
                        }
                    }
                }
                InstKind::FieldLoad { dst_ty, struct_name, field, base, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`field.load` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    match struct_layouts.get(struct_name.as_str()) {
                        None => diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}`", struct_name),
                            format!("Declare `struct @{} ... end`.", struct_name),
                        )),
                        Some(layout) => match layout.field(field) {
                            None => diags.push(Diagnostic::new(
                                "E_UNKNOWN_FIELD",
                                inst.line,
                                format!("struct `@{}` has no field `{}`", struct_name, field),
                                "Check the field name against the `struct` declaration.",
                            )),
                            Some(fl) => match fl.ty.value_type() {
                                None => diags.push(Diagnostic::new(
                                    "E_TYPE_MISMATCH",
                                    inst.line,
                                    format!("cannot `field.load` nested struct field `@{}.{}` directly", struct_name, field),
                                    "Use `field.ptr` to take the nested struct's address, then access its scalar/vector fields.",
                                )),
                                Some(expected_ty) if *dst_ty != expected_ty => diags.push(
                                    Diagnostic::new(
                                        "E_TYPE_MISMATCH",
                                        inst.line,
                                        format!("`field.load @{}.{}` produces `{}`", struct_name, field, expected_ty),
                                        format!("Annotate destination as `:{}`.", expected_ty),
                                    )
                                    .with_expected_actual(expected_ty.as_str(), dst_ty.as_str()),
                                ),
                                Some(_) => {}
                            },
                        },
                    }
                }
                InstKind::FieldStore { struct_name, field, base, val } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`field.store` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    match struct_layouts.get(struct_name.as_str()) {
                        None => diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}`", struct_name),
                            format!("Declare `struct @{} ... end`.", struct_name),
                        )),
                        Some(layout) => match layout.field(field) {
                            None => diags.push(Diagnostic::new(
                                "E_UNKNOWN_FIELD",
                                inst.line,
                                format!("struct `@{}` has no field `{}`", struct_name, field),
                                "Check the field name against the `struct` declaration.",
                            )),
                            Some(fl) => match fl.ty.value_type() {
                                None => diags.push(Diagnostic::new(
                                    "E_TYPE_MISMATCH",
                                    inst.line,
                                    format!("cannot `field.store` composite/array field `@{}.{}` directly", struct_name, field),
                                    "Use `field.ptr` for nested structs or `field.elem_store` for array fields.",
                                )),
                                Some(expected_ty) => {
                                    check_use(val, expected_ty, inst.line, &defined_in_this_block, diags);
                                }
                            },
                        },
                    }
                }
                InstKind::FieldLen { struct_name, field, .. } => {
                    match struct_layouts.get(struct_name.as_str()) {
                        None => diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}`", struct_name),
                            format!("Declare `struct @{} ... end`.", struct_name),
                        )),
                        Some(layout) => match layout.field(field) {
                            None => diags.push(Diagnostic::new(
                                "E_UNKNOWN_FIELD",
                                inst.line,
                                format!("struct `@{}` has no field `{}`", struct_name, field),
                                "Check the field name against the `struct` declaration.",
                            )),
                            Some(fl) => {
                                if fl.ty.array_elem().is_none() {
                                    diags.push(Diagnostic::new(
                                        "E_TYPE_MISMATCH",
                                        inst.line,
                                        format!("`field.len` requires an array field, but `@{}.{}` has type `{}`", struct_name, field, fl.ty.as_str()),
                                        "Apply `field.len` only to fixed-size array fields declared as `name:type[N]`.",
                                    ));
                                }
                            }
                        },
                    }
                }
                InstKind::FieldElemPtr { struct_name, field, base, idx, .. } => {
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(idx, Type::I64, inst.line, &defined_in_this_block, diags);
                    match struct_layouts.get(struct_name.as_str()) {
                        None => diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}`", struct_name),
                            format!("Declare `struct @{} ... end`.", struct_name),
                        )),
                        Some(layout) => match layout.field(field) {
                            None => diags.push(Diagnostic::new(
                                "E_UNKNOWN_FIELD",
                                inst.line,
                                format!("struct `@{}` has no field `{}`", struct_name, field),
                                "Check the field name against the `struct` declaration.",
                            )),
                            Some(fl) => {
                                if fl.ty.array_elem().is_none() {
                                    diags.push(Diagnostic::new(
                                        "E_TYPE_MISMATCH",
                                        inst.line,
                                        format!("`field.elem_ptr` requires an array field, but `@{}.{}` has type `{}`", struct_name, field, fl.ty.as_str()),
                                        "Use `field.ptr` for non-array fields.",
                                    ));
                                }
                            }
                        },
                    }
                }
                InstKind::FieldElemLoad { dst_ty, struct_name, field, base, idx, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`field.elem_load` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(idx, Type::I64, inst.line, &defined_in_this_block, diags);
                    match struct_layouts.get(struct_name.as_str()) {
                        None => diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}`", struct_name),
                            format!("Declare `struct @{} ... end`.", struct_name),
                        )),
                        Some(layout) => match layout.field(field) {
                            None => diags.push(Diagnostic::new(
                                "E_UNKNOWN_FIELD",
                                inst.line,
                                format!("struct `@{}` has no field `{}`", struct_name, field),
                                "Check the field name against the `struct` declaration.",
                            )),
                            Some(fl) => match fl.ty.array_elem() {
                                None => diags.push(Diagnostic::new(
                                    "E_TYPE_MISMATCH",
                                    inst.line,
                                    format!("`field.elem_load` requires an array field, but `@{}.{}` has type `{}`", struct_name, field, fl.ty.as_str()),
                                    "Use `field.load` for scalar fields.",
                                )),
                                Some((elem_ty, _)) => match elem_ty.value_type() {
                                    None => diags.push(Diagnostic::new(
                                        "E_TYPE_MISMATCH",
                                        inst.line,
                                        format!("cannot `field.elem_load` struct-array element of `@{}.{}` directly", struct_name, field),
                                        "Use `field.elem_ptr` to get the element's pointer, then `field.load` its scalar fields.",
                                    )),
                                    Some(expected_ty) if *dst_ty != expected_ty => diags.push(
                                        Diagnostic::new(
                                            "E_TYPE_MISMATCH",
                                            inst.line,
                                            format!("`field.elem_load @{}.{}` produces `{}`", struct_name, field, expected_ty),
                                            format!("Annotate destination as `:{}`.", expected_ty),
                                        )
                                        .with_expected_actual(expected_ty.as_str(), dst_ty.as_str()),
                                    ),
                                    Some(_) => {}
                                },
                            },
                        },
                    }
                }
                InstKind::FieldElemStore { struct_name, field, base, idx, val } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`field.elem_store` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(base, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(idx, Type::I64, inst.line, &defined_in_this_block, diags);
                    match struct_layouts.get(struct_name.as_str()) {
                        None => diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}`", struct_name),
                            format!("Declare `struct @{} ... end`.", struct_name),
                        )),
                        Some(layout) => match layout.field(field) {
                            None => diags.push(Diagnostic::new(
                                "E_UNKNOWN_FIELD",
                                inst.line,
                                format!("struct `@{}` has no field `{}`", struct_name, field),
                                "Check the field name against the `struct` declaration.",
                            )),
                            Some(fl) => match fl.ty.array_elem() {
                                None => diags.push(Diagnostic::new(
                                    "E_TYPE_MISMATCH",
                                    inst.line,
                                    format!("`field.elem_store` requires an array field, but `@{}.{}` has type `{}`", struct_name, field, fl.ty.as_str()),
                                    "Use `field.store` for scalar fields.",
                                )),
                                Some((elem_ty, _)) => match elem_ty.value_type() {
                                    None => diags.push(Diagnostic::new(
                                        "E_TYPE_MISMATCH",
                                        inst.line,
                                        format!("cannot `field.elem_store` struct-array element of `@{}.{}` directly", struct_name, field),
                                        "Use `field.elem_ptr` to get the element's pointer, then `field.store` its scalar fields.",
                                    )),
                                    Some(expected_ty) => {
                                        check_use(val, expected_ty, inst.line, &defined_in_this_block, diags);
                                    }
                                },
                            },
                        },
                    }
                }
                InstKind::StaticPtr { name, .. } | InstKind::StaticLen { name, .. } => {
                    if !static_set.contains(name.as_str()) {
                        diags.push(Diagnostic::new(
                            "E_UNDEFINED_STATIC",
                            inst.line,
                            format!("undefined static buffer `@{}`", demangle_leaf(name)),
                            format!("Declare `static @{}:bytes[N]` at top level.", demangle_leaf(name)),
                        ));
                    }
                }
                InstKind::StackAlloc { size, align, .. } => {
                    if bidx != 0 || b.label != "entry" {
                        diags.push(Diagnostic::new(
                            "E_STACK_ALLOC_NON_ENTRY",
                            inst.line,
                            format!(
                                "`stack.alloc` is only allowed in `block @entry`, found in `@{}`",
                                b.label
                            ),
                            "Move `stack.alloc` into `block @entry` (stack slots are fixed per activation frame).",
                        ));
                    }
                    if *size == 0 || *size > MAX_STACK_ALLOC_BYTES {
                        diags.push(Diagnostic::new(
                            "E_STACK_ALLOC_INVALID",
                            inst.line,
                            format!(
                                "`stack.alloc` byte size {} is invalid (must be 1..={})",
                                size, MAX_STACK_ALLOC_BYTES
                            ),
                            "Use a positive byte size in 1..=65536 (or `mem.alloc` for larger buffers).",
                        ));
                    }
                    if !matches!(*align, 1 | 2 | 4 | 8 | 16) {
                        diags.push(Diagnostic::new(
                            "E_STACK_ALLOC_INVALID",
                            inst.line,
                            format!(
                                "`stack.alloc` alignment {} is invalid (must be a power of two in 1..=16)",
                                align
                            ),
                            "Use alignment 1, 2, 4, 8, or 16.",
                        ));
                    }
                }
                InstKind::StackAllocStruct { struct_name, .. } => {
                    if bidx != 0 || b.label != "entry" {
                        diags.push(Diagnostic::new(
                            "E_STACK_ALLOC_NON_ENTRY",
                            inst.line,
                            format!(
                                "`stack.alloc.struct` is only allowed in `block @entry`, found in `@{}`",
                                b.label
                            ),
                            "Move `stack.alloc.struct` into `block @entry` (stack slots are fixed per activation frame).",
                        ));
                    }
                    let disp = demangle_leaf(struct_name);
                    match struct_layouts.get(struct_name.as_str()) {
                        None => diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            inst.line,
                            format!("unknown struct `@{}`", disp),
                            format!("Declare `struct @{} ... end` or import the module defining it.", disp),
                        )),
                        Some(layout) => {
                            if layout.size == 0 || layout.size > MAX_STACK_ALLOC_BYTES as usize {
                                diags.push(Diagnostic::new(
                                    "E_STACK_ALLOC_INVALID",
                                    inst.line,
                                    format!(
                                        "`stack.alloc.struct @{}` size {} exceeds maximum frame allocation (1..={})",
                                        disp, layout.size, MAX_STACK_ALLOC_BYTES
                                    ),
                                    "Use `mem.alloc` for structs larger than 65536 bytes.",
                                ));
                            }
                        }
                    }
                }
                InstKind::AtomicLoadI64 { addr, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`atomic.load.i64` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(addr, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::AtomicStoreI64 { addr, val } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`atomic.store.i64` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(addr, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(val, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::AtomicAddI64 { addr, delta, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`atomic.add.i64` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(addr, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(delta, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::AtomicXchgI64 { addr, val, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`atomic.xchg.i64` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(addr, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(val, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::AtomicCasI64 { addr, expected, desired, .. } => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`atomic.cas.i64` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                    check_use(addr, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(expected, Type::I64, inst.line, &defined_in_this_block, diags);
                    check_use(desired, Type::I64, inst.line, &defined_in_this_block, diags);
                }
                InstKind::AtomicFence => {
                    if f.effect != Effect::Io {
                        diags.push(Diagnostic::new("E_EFFECT_VIOLATION", inst.line, "`atomic.fence` is forbidden inside `eff[pure]` function", "Change function signature to `eff[io]`."));
                    }
                }
            }
            if let Some((dst, _)) = inst_def(&inst.kind) {
                defined_in_this_block.insert(dst);
            }
        }

        // Check terminator
        match &b.term {
            None => {
                diags.push(Diagnostic::new(
                    "E_MISSING_TERMINATOR",
                    b.line,
                    format!("block `@{}` has no terminating instruction", b.label),
                    "End every block with `ret.*`, `br`, or `cbr`.",
                ));
            }
            Some(term) => match &term.kind {
                TerminatorKind::RetI64(v) => {
                    if matches!(f.ret_abi, AbiType::ValStruct(_)) {
                        diags.push(
                            Diagnostic::new("E_TYPE_MISMATCH", term.line, "`ret.i64` in struct-returning function", format!("Use `ret.struct @{} %out`.", demangle_leaf(match &f.ret_abi { AbiType::ValStruct(s) => s, _ => "" })))
                                .with_expected_actual(f.ret_abi.as_str(), "i64"),
                        );
                    } else if f.ret_ty != Type::I64 {
                        diags.push(
                            Diagnostic::new("E_TYPE_MISMATCH", term.line, "`ret.i64` in non-i64 function", format!("Use `ret.{}`.", f.ret_ty))
                                .with_expected_actual(f.ret_ty.as_str(), "i64"),
                        );
                    }
                    check_use(v, Type::I64, term.line, &defined_in_this_block, diags);
                }
                TerminatorKind::RetF32(v) => {
                    if f.ret_ty != Type::F32 {
                        diags.push(
                            Diagnostic::new("E_TYPE_MISMATCH", term.line, "`ret.f32` in non-f32 function", format!("Use `ret.{}`.", f.ret_ty))
                                .with_expected_actual(f.ret_ty.as_str(), "f32"),
                        );
                    }
                    check_use(v, Type::F32, term.line, &defined_in_this_block, diags);
                }
                TerminatorKind::RetF64(v) => {
                    if f.ret_ty != Type::F64 {
                        diags.push(
                            Diagnostic::new("E_TYPE_MISMATCH", term.line, "`ret.f64` in non-f64 function", format!("Use `ret.{}`.", f.ret_ty))
                                .with_expected_actual(f.ret_ty.as_str(), "f64"),
                        );
                    }
                    check_use(v, Type::F64, term.line, &defined_in_this_block, diags);
                }
                TerminatorKind::RetBool(v) => {
                    if f.ret_ty != Type::Bool {
                        diags.push(
                            Diagnostic::new("E_TYPE_MISMATCH", term.line, "`ret.bool` in non-bool function", format!("Use `ret.{}`.", f.ret_ty))
                                .with_expected_actual(f.ret_ty.as_str(), "bool"),
                        );
                    }
                    check_use(v, Type::Bool, term.line, &defined_in_this_block, diags);
                }
                TerminatorKind::RetV128(v) => {
                    if f.ret_ty != Type::V128 {
                        diags.push(
                            Diagnostic::new("E_TYPE_MISMATCH", term.line, "`ret.v128` in non-v128 function", format!("Use `ret.{}`.", f.ret_ty))
                                .with_expected_actual(f.ret_ty.as_str(), "v128"),
                        );
                    }
                    check_use(v, Type::V128, term.line, &defined_in_this_block, diags);
                }
                TerminatorKind::RetStruct { struct_name, ptr } => {
                    let disp = demangle_leaf(struct_name);
                    if !struct_layouts.contains_key(struct_name.as_str()) {
                        diags.push(Diagnostic::new(
                            "E_UNKNOWN_STRUCT",
                            term.line,
                            format!("unknown struct `@{}` in `ret.struct`", disp),
                            format!("Declare `struct @{} ... end`.", disp),
                        ));
                    }
                    match &f.ret_abi {
                        AbiType::ValStruct(expected_s) if expected_s == struct_name => {}
                        other => {
                            diags.push(
                                Diagnostic::new(
                                    "E_TYPE_MISMATCH",
                                    term.line,
                                    format!("`ret.struct @{}` does not match function return type", disp),
                                    format!("Return `{}` matching the function signature.", other.as_str()),
                                )
                                .with_expected_actual(other.as_str(), format!("val(@{})", disp)),
                            );
                        }
                    }
                    check_use(ptr, Type::I64, term.line, &defined_in_this_block, diags);
                }
                TerminatorKind::RetVoid => {
                    if f.ret_abi != AbiType::Void {
                        diags.push(
                            Diagnostic::new("E_TYPE_MISMATCH", term.line, "`ret.void` in value-returning function", format!("Return a value matching `{}`.", f.ret_abi.as_str()))
                                .with_expected_actual(f.ret_abi.as_str(), "void"),
                        );
                    }
                }
                TerminatorKind::Br(tgt) => {
                    check_branch_target(tgt, term.line, &block_idx, &f.blocks, &defined_in_this_block, &check_use, diags);
                }
                TerminatorKind::Cbr { cond, then_target, else_target } => {
                    check_use(cond, Type::Bool, term.line, &defined_in_this_block, diags);
                    check_branch_target(then_target, term.line, &block_idx, &f.blocks, &defined_in_this_block, &check_use, diags);
                    check_branch_target(else_target, term.line, &block_idx, &f.blocks, &defined_in_this_block, &check_use, diags);
                }
            },
        }
    }
}

fn check_contract(
    c: &Contract,
    is_post: bool,
    ret_ty: Type,
    param_types: &HashMap<&str, Type>,
    diags: &mut Vec<Diagnostic>,
) {
    for atom in [&c.lhs, &c.rhs] {
        match atom {
            ContractAtom::Int(_) => {}
            ContractAtom::Bool(_) => {
                diags.push(Diagnostic::new(
                    "E_CONTRACT_INVALID",
                    c.line,
                    "i64 comparison contract cannot compare bool literal",
                    "Use i64 variables or integer literals in `pre`/`post`.",
                ));
            }
            ContractAtom::Var(v) => {
                if v == "ret" {
                    if !is_post {
                        diags.push(Diagnostic::new(
                            "E_CONTRACT_INVALID",
                            c.line,
                            "`%ret` is only available in `post` contracts",
                            "Use function parameter names in `pre` contracts.",
                        ));
                    } else if ret_ty != Type::I64 {
                        diags.push(
                            Diagnostic::new(
                                "E_CONTRACT_INVALID",
                                c.line,
                                "`%ret` in i64 comparison requires `-> i64` return type",
                                "Only use i64 `post` comparisons on `-> i64` functions.",
                            )
                            .with_expected_actual("i64", ret_ty.as_str()),
                        );
                    }
                } else {
                    match param_types.get(v.as_str()) {
                        None => {
                            diags.push(Diagnostic::new(
                                "E_CONTRACT_INVALID",
                                c.line,
                                format!("contract references unknown parameter `%{}`", v),
                                "Contracts can only reference function parameters (and `%ret` in `post`).",
                            ));
                        }
                        Some(&ty) if ty != Type::I64 => {
                            diags.push(
                                Diagnostic::new(
                                    "E_CONTRACT_INVALID",
                                    c.line,
                                    format!("contract parameter `%{}` must be `i64`", v),
                                    "Use an `i64` parameter in i64 comparison contracts.",
                                )
                                .with_expected_actual("i64", ty.as_str()),
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_call<F, G>(
    caller: &Function,
    callee_name: &str,
    args: &[String],
    expected_ret: Option<Type>,
    line: usize,
    fn_map: &HashMap<&str, &Function>,
    extern_map: &HashMap<&str, &ExternFn>,
    struct_layouts: &HashMap<String, StructLayout>,
    defined_local: &HashSet<&str>,
    check_use: &F,
    check_use_any: &G,
    diags: &mut Vec<Diagnostic>,
) where
    F: Fn(&str, Type, usize, &HashSet<&str>, &mut Vec<Diagnostic>),
    G: Fn(&str, usize, &HashSet<&str>, &mut Vec<Diagnostic>) -> Option<Type>,
{
    let sig: Option<(&str, Effect, Type, &AbiType, &[Param], bool)> = if let Some(callee) = fn_map.get(callee_name) {
        Some((callee.display_name(), callee.effect, callee.ret_ty, &callee.ret_abi, &callee.params, false))
    } else if let Some(ext) = extern_map.get(callee_name) {
        Some((demangle_leaf(&ext.name), Effect::Io, ext.ret_ty, &ext.ret_abi, &ext.params, ext.is_variadic))
    } else {
        None
    };

    match sig {
        None => {
            diags.push(Diagnostic::new(
                "E_UNKNOWN_FN",
                line,
                format!("call to unknown function `@{}`", demangle_leaf(callee_name)),
                "Define the function or `extern` declaration, or check its `@name`.",
            ));
        }
        Some((cname, effect, ret_ty, ret_abi, params, is_variadic)) => {
            if caller.effect == Effect::Pure && effect == Effect::Io {
                diags.push(Diagnostic::new(
                    "E_EFFECT_VIOLATION",
                    line,
                    format!("`eff[pure]` function `@{}` cannot call `eff[io]` / `extern` function `@{}`", caller.display_name(), cname),
                    "Change caller to `eff[io]` or remove the impure call.",
                ));
            }
            if let AbiType::ValStruct(sname) = ret_abi {
                let sdisp = demangle_leaf(sname);
                diags.push(
                    Diagnostic::new(
                        "E_TYPE_MISMATCH",
                        line,
                        format!("function `@{}` returns struct `val(@{})` by value", cname, sdisp),
                        format!("Call it with `call.sret @{} %dst @{}(...)`.", sdisp, cname),
                    )
                    .with_expected_actual(format!("val(@{})", sdisp), expected_ret.map(|t| t.as_str()).unwrap_or("void")),
                );
            } else {
                match expected_ret {
                    Some(dst_ty) => {
                        if ret_ty != dst_ty {
                            diags.push(
                                Diagnostic::new(
                                    "E_TYPE_MISMATCH",
                                    line,
                                    format!("return type mismatch calling `@{}`", cname),
                                    format!("Annotate destination as `:{}`.", ret_ty),
                                )
                                .with_expected_actual(ret_ty.as_str(), dst_ty.as_str()),
                            );
                        }
                    }
                    None => {
                        if ret_ty != Type::Void {
                            diags.push(
                                Diagnostic::new(
                                    "E_TYPE_MISMATCH",
                                    line,
                                    format!("`call.void` used on value-returning function `@{}`", cname),
                                    format!("Bind the return value with `%r:{} = call @{}(...)`.", ret_ty, cname),
                                )
                                .with_expected_actual("void", ret_ty.as_str()),
                            );
                        }
                    }
                }
            }
            if is_variadic {
                if args.len() < params.len() {
                    diags.push(
                        Diagnostic::new(
                            "E_ARG_COUNT",
                            line,
                            format!("too few arguments calling variadic `@{}`", cname),
                            format!("Pass at least {} fixed argument(s).", params.len()),
                        )
                        .with_expected_actual(format!(">={}", params.len()), args.len().to_string()),
                    );
                } else {
                    for (a, p) in args.iter().zip(params.iter()) {
                        check_use(a, p.ty, line, defined_local, diags);
                    }
                    let mut var_tys: Vec<Type> = Vec::with_capacity(args.len() - params.len());
                    let mut all_var_ok = true;
                    for a in &args[params.len()..] {
                        if let Some(actual_ty) = check_use_any(a, line, defined_local, diags) {
                            match actual_ty {
                                Type::I64 | Type::F64 | Type::F32 | Type::Bool => {
                                    var_tys.push(actual_ty);
                                }
                                other => {
                                    all_var_ok = false;
                                    diags.push(Diagnostic::new(
                                        "E_ABI_LIMIT",
                                        line,
                                        format!(
                                            "unsupported variadic argument type `{}` for `%{}` calling `@{}`",
                                            other, a, cname
                                        ),
                                        "Pass only scalar SSA types (`i64`, `f64`, `f32`, `bool`) as variadic `...` arguments.",
                                    ));
                                }
                            }
                        } else {
                            all_var_ok = false;
                        }
                    }
                    if all_var_ok {
                        if let Ok(plan) = plan_variadic_call_abi(params, &var_tys, ret_abi, struct_layouts) {
                            if plan.stack_bytes_aligned16 > MAX_STACK_ARG_BYTES {
                                diags.push(Diagnostic::new(
                                    "E_ABI_LIMIT",
                                    line,
                                    format!(
                                        "variadic call to `@{}` requires {} stack argument bytes (max {})",
                                        cname, plan.stack_bytes_aligned16, MAX_STACK_ARG_BYTES
                                    ),
                                    "Reduce the number of variadic arguments or pass data via a struct pointer.",
                                ));
                            }
                        }
                    }
                }
            } else if args.len() != params.len() {
                diags.push(
                    Diagnostic::new(
                        "E_ARG_COUNT",
                        line,
                        format!("wrong argument count calling `@{}`", cname),
                        format!("Pass exactly {} argument(s).", params.len()),
                    )
                    .with_expected_actual(params.len().to_string(), args.len().to_string()),
                );
            } else {
                for (a, p) in args.iter().zip(params.iter()) {
                    check_use(a, p.ty, line, defined_local, diags);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_call_sret<F>(
    caller: &Function,
    callee_name: &str,
    struct_name: &str,
    args: &[String],
    line: usize,
    fn_map: &HashMap<&str, &Function>,
    extern_map: &HashMap<&str, &ExternFn>,
    defined_local: &HashSet<&str>,
    check_use: &F,
    diags: &mut Vec<Diagnostic>,
) where
    F: Fn(&str, Type, usize, &HashSet<&str>, &mut Vec<Diagnostic>),
{
    let sig: Option<(&str, Effect, &AbiType, &[Param], bool)> = if let Some(callee) = fn_map.get(callee_name) {
        Some((callee.display_name(), callee.effect, &callee.ret_abi, &callee.params, false))
    } else if let Some(ext) = extern_map.get(callee_name) {
        Some((demangle_leaf(&ext.name), Effect::Io, &ext.ret_abi, &ext.params, ext.is_variadic))
    } else {
        None
    };

    match sig {
        None => {
            diags.push(Diagnostic::new(
                "E_UNKNOWN_FN",
                line,
                format!("`call.sret` to unknown function `@{}`", demangle_leaf(callee_name)),
                "Define the function or `extern` declaration, or check its `@name`.",
            ));
        }
        Some((cname, effect, ret_abi, params, is_variadic)) => {
            if is_variadic {
                diags.push(Diagnostic::new(
                    "E_ABI_LIMIT",
                    line,
                    format!("`call.sret` is not supported for variadic `extern fn` `@{}`", cname),
                    "Use scalar/void return (`call` / `call.void`) for variadic `extern fn` calls and pass struct outputs by pointer.",
                ));
            }
            if caller.effect == Effect::Pure && effect == Effect::Io {
                diags.push(Diagnostic::new(
                    "E_EFFECT_VIOLATION",
                    line,
                    format!("`eff[pure]` function `@{}` cannot call `eff[io]` / `extern` function `@{}`", caller.display_name(), cname),
                    "Change caller to `eff[io]` or remove the impure call.",
                ));
            }
            match ret_abi {
                AbiType::ValStruct(s) if s == struct_name => {}
                other => {
                    let sdisp = demangle_leaf(struct_name);
                    diags.push(
                        Diagnostic::new(
                            "E_TYPE_MISMATCH",
                            line,
                            format!("`call.sret @{}` return type mismatch for `@{}`", sdisp, cname),
                            format!("Match `call.sret` struct type with callee return `{}`.", other.as_str()),
                        )
                        .with_expected_actual(other.as_str(), format!("val(@{})", sdisp)),
                    );
                }
            }
            if args.len() != params.len() {
                diags.push(
                    Diagnostic::new(
                        "E_ARG_COUNT",
                        line,
                        format!("wrong argument count calling `@{}`", cname),
                        format!("Pass exactly {} argument(s).", params.len()),
                    )
                    .with_expected_actual(params.len().to_string(), args.len().to_string()),
                );
            } else {
                for (a, p) in args.iter().zip(params.iter()) {
                    check_use(a, p.ty, line, defined_local, diags);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_fn_type_call<F>(
    sig_name: &str,
    args: &[String],
    expected_ret: Option<Type>,
    expected_sret: Option<&str>,
    line: usize,
    fn_type_map: &HashMap<&str, &FnTypeDecl>,
    defined_local: &HashSet<&str>,
    check_use: &F,
    diags: &mut Vec<Diagnostic>,
) where
    F: Fn(&str, Type, usize, &HashSet<&str>, &mut Vec<Diagnostic>),
{
    let Some(ft) = fn_type_map.get(sig_name) else {
        let disp = demangle_leaf(sig_name);
        diags.push(Diagnostic::new(
            "E_UNKNOWN_FN_TYPE",
            line,
            format!("unknown fn.type `@{}`", disp),
            format!("Declare `fn.type @{} = (...) -> ... eff[...]` at top level.", disp),
        ));
        return;
    };
    let sname = demangle_leaf(&ft.name);
    if let Some(sret_struct) = expected_sret {
        match &ft.ret_abi {
            AbiType::ValStruct(s) if s == sret_struct => {}
            other => {
                let sdisp = demangle_leaf(sret_struct);
                diags.push(
                    Diagnostic::new(
                        "E_TYPE_MISMATCH",
                        line,
                        format!("`call.ptr.sret @{}` does not match fn.type `@{}` return", sdisp, sname),
                        format!("Match struct return with `{}`.", other.as_str()),
                    )
                    .with_expected_actual(other.as_str(), format!("val(@{})", sdisp)),
                );
            }
        }
    } else if let AbiType::ValStruct(s) = &ft.ret_abi {
        let sdisp = demangle_leaf(s);
        diags.push(
            Diagnostic::new(
                "E_TYPE_MISMATCH",
                line,
                format!("fn.type `@{}` returns struct `val(@{})` by value", sname, sdisp),
                format!("Use `call.ptr.sret @{} @{} %dst %fp(...)`.", sname, sdisp),
            )
            .with_expected_actual(format!("val(@{})", sdisp), expected_ret.map(|t| t.as_str()).unwrap_or("void")),
        );
    } else {
        match expected_ret {
            Some(dst_ty) => {
                if ft.ret_ty != dst_ty {
                    diags.push(
                        Diagnostic::new(
                            "E_TYPE_MISMATCH",
                            line,
                            format!("return type mismatch for fn.type `@{}`", sname),
                            format!("Annotate destination as `:{}`.", ft.ret_ty),
                        )
                        .with_expected_actual(ft.ret_ty.as_str(), dst_ty.as_str()),
                    );
                }
            }
            None => {
                if ft.ret_ty != Type::Void {
                    diags.push(
                        Diagnostic::new(
                            "E_TYPE_MISMATCH",
                            line,
                            format!("`call.ptr.void` used on value-returning fn.type `@{}`", sname),
                            format!("Bind return value with `%r:{} = call.ptr @{} %fp(...)`.", ft.ret_ty, sname),
                        )
                        .with_expected_actual("void", ft.ret_ty.as_str()),
                    );
                }
            }
        }
    }
    if args.len() != ft.params.len() {
        diags.push(
            Diagnostic::new(
                "E_ARG_COUNT",
                line,
                format!("wrong argument count for fn.type `@{}`", sname),
                format!("Pass exactly {} argument(s).", ft.params.len()),
            )
            .with_expected_actual(ft.params.len().to_string(), args.len().to_string()),
        );
    } else {
        for (a, p) in args.iter().zip(ft.params.iter()) {
            check_use(a, p.ty, line, defined_local, diags);
        }
    }
}

fn check_branch_target<F>(
    tgt: &BranchTarget,
    line: usize,
    block_idx: &HashMap<&str, usize>,
    blocks: &[Block],
    defined_local: &HashSet<&str>,
    check_use: &F,
    diags: &mut Vec<Diagnostic>,
) where
    F: Fn(&str, Type, usize, &HashSet<&str>, &mut Vec<Diagnostic>),
{
    match block_idx.get(tgt.label.as_str()) {
        None => {
            diags.push(Diagnostic::new(
                "E_UNKNOWN_BLOCK",
                line,
                format!("branch to unknown block `@{}`", tgt.label),
                "Ensure the target block label is defined in this function.",
            ));
        }
        Some(&idx) => {
            let target_blk = &blocks[idx];
            if tgt.args.len() != target_blk.params.len() {
                diags.push(
                    Diagnostic::new(
                        "E_BLOCK_ARG_COUNT",
                        line,
                        format!("branch to `@{}` passes wrong argument count", tgt.label),
                        format!("Pass {} block argument(s) matching `block @{}`.", target_blk.params.len(), tgt.label),
                    )
                    .with_expected_actual(target_blk.params.len().to_string(), tgt.args.len().to_string()),
                );
            } else {
                for (a, p) in tgt.args.iter().zip(target_blk.params.iter()) {
                    check_use(a, p.ty, line, defined_local, diags);
                }
            }
        }
    }
}

fn compute_dominators(n: usize, preds: &[Vec<usize>]) -> Vec<HashSet<usize>> {
    let all: HashSet<usize> = (0..n).collect();
    let mut dom: Vec<HashSet<usize>> = vec![all.clone(); n];
    if n == 0 {
        return dom;
    }
    dom[0].clear();
    dom[0].insert(0);

    let mut changed = true;
    while changed {
        changed = false;
        for b in 1..n {
            let mut new_set: HashSet<usize> = if preds[b].is_empty() {
                HashSet::new()
            } else {
                let mut iter = preds[b].iter();
                let first = *iter.next().unwrap();
                let mut acc = dom[first].clone();
                for &p in iter {
                    acc.retain(|x| dom[p].contains(x));
                }
                acc
            };
            new_set.insert(b);
            if new_set != dom[b] {
                dom[b] = new_set;
                changed = true;
            }
        }
    }
    dom
}
