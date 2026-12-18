mod fold;
mod inline;
mod loop_cfg;
mod mem;
mod sched;

use std::collections::{HashMap, HashSet};

use crate::ir::visit::{inst_dst, visit_inst_uses, visit_term_uses};
use crate::ir::*;
use crate::sema::layout::compute_struct_layouts;

/// Generic SSA IR optimization pipeline.
/// Preserves exact observable semantics (return value, traps, stdout) and SSA/CFG validity.
#[allow(dead_code)]
pub fn optimize_program(prog: &Program) -> Program {
    optimize_program_with_options(prog, false)
}

/// SSA IR optimization pipeline with optional `--debug-checks` frame/trap fidelity mode.
/// When `debug_checks` is true, self-TCO, inlining, dead-store elimination, and speculative
/// `field.elem_ptr` motion are skipped so every call frame, `pre`/`post` contract boundary,
/// and debug trap line matches the original source faithfully.
pub fn optimize_program_with_options(prog: &Program, debug_checks: bool) -> Program {
    let mut out = prog.clone();
    let struct_layouts = compute_struct_layouts(&out.structs).unwrap_or_default();
    let static_sizes: HashMap<String, usize> = out
        .statics
        .iter()
        .map(|s| (s.name.clone(), s.size))
        .collect();

    if !debug_checks {
        // 1. Convert self-tail-recursion to loops first (turns recursive functions into tight loops).
        for f in &mut out.functions {
            if f.is_interface_stub || f.blocks.is_empty() {
                continue;
            }
            inline::tail_call_opt(f);
        }

        // 2. Small-function inlining (non-recursive callees under instruction/block budget).
        inline::inline_small_functions(&mut out);
    }

    // 3. Per-function fixed-point scalar + CFG simplification.
    for f in &mut out.functions {
        if f.is_interface_stub || f.blocks.is_empty() {
            continue;
        }
        for _ in 0..8 {
            let mut changed = false;
            changed |= fold::simplify_constants_and_algebra(f, &struct_layouts, &static_sizes);
            changed |= fold::local_cse(f);
            changed |= mem::eliminate_redundant_loads(f, &struct_layouts);
            if !debug_checks {
                changed |= mem::eliminate_dead_stores(f, &struct_layouts);
            }
            changed |= loop_cfg::if_convert_diamonds(f, debug_checks);
            changed |= loop_cfg::simplify_cfg(f);
            changed |= loop_cfg::remove_unused_block_params(f);
            changed |= loop_cfg::eliminate_dead_code(f);
            if !changed {
                break;
            }
        }
        // 3b. Pre-rotation LICM (hoists loop-invariant pure chains before loop rotation).
        let mut any_licm = false;
        for _ in 0..2 {
            if loop_cfg::hoist_loop_invariants(f, debug_checks) {
                any_licm = true;
            } else {
                break;
            }
        }
        if any_licm {
            for _ in 0..4 {
                let mut ch = false;
                ch |= fold::simplify_constants_and_algebra(f, &struct_layouts, &static_sizes);
                ch |= fold::local_cse(f);
                ch |= mem::eliminate_redundant_loads(f, &struct_layouts);
                ch |= loop_cfg::eliminate_dead_code(f);
                if !ch {
                    break;
                }
            }
        }
        // 4. Loop rotation (LLVM LoopRotate equivalent): turn while-loops into bottom-tested loops
        //    eliminating the unconditional backedge jump inside hot loops.
        let mut rotated = false;
        for _ in 0..8 {
            if loop_cfg::rotate_one_loop(f, debug_checks) {
                rotated = true;
                for _ in 0..4 {
                    let mut ch = false;
                    ch |= fold::simplify_constants_and_algebra(f, &struct_layouts, &static_sizes);
                    ch |= loop_cfg::simplify_cfg(f);
                    ch |= loop_cfg::remove_unused_block_params(f);
                    ch |= loop_cfg::eliminate_dead_code(f);
                    if !ch {
                        break;
                    }
                }
            } else {
                break;
            }
        }
        if rotated {
            let _ = loop_cfg::eliminate_dead_code(f);
        }
        // 4b. Loop-Invariant Code Motion (LICM): run up to 2 passes so invariants hoisted
        //     from inner loops into an outer loop can bubble out to the outermost preheader.
        let mut any_licm = false;
        for _ in 0..2 {
            if loop_cfg::hoist_loop_invariants(f, debug_checks) {
                any_licm = true;
            } else {
                break;
            }
        }
        if any_licm {
            for _ in 0..4 {
                let mut ch = false;
                ch |= fold::simplify_constants_and_algebra(f, &struct_layouts, &static_sizes);
                ch |= fold::local_cse(f);
                ch |= mem::eliminate_redundant_loads(f, &struct_layouts);
                ch |= loop_cfg::eliminate_dead_code(f);
                if !ch {
                    break;
                }
            }
        }
        // 4c. Hoist and deduplicate loop-used ConstF64 into @entry so regalloc can keep the
        //     hottest constants resident in free FP registers without spilling non-constants.
        loop_cfg::hoist_and_dedup_loop_f64_consts(f);
        // 4d. Tail-duplicate small loop latches reached only via unconditional `br` to eliminate
        //     an extra taken branch per iteration across hot loop arms.
        if !debug_checks && loop_cfg::duplicate_small_loop_latches(f) {
            loop_cfg::simplify_cfg(f);
        }
        // 5. Dependency-safe intra-block scheduling to minimize backedge register interference,
        //    followed by sound V128 adjacent-load pairing for ARM64 `ldp q` fusion.
        sched::schedule_for_coalescing(f, debug_checks);
        sched::schedule_v128_load_pairs(f, debug_checks);
    }

    out
}

pub(super) fn is_speculatable_for_mode(kind: &InstKind, debug_checks: bool) -> bool {
    if debug_checks && matches!(kind, InstKind::FieldElemPtr { .. }) {
        return false;
    }
    is_speculatable_pure_inst(kind)
}

fn is_speculatable_pure_inst(kind: &InstKind) -> bool {
    match kind {
        InstKind::ConstI64 { .. }
        | InstKind::ConstBool { .. }
        | InstKind::NegI64 { .. }
        | InstKind::CtzI64 { .. }
        | InstKind::CmpI64 { .. }
        | InstKind::NotBool { .. }
        | InstKind::BinBool { .. }
        | InstKind::SelectI64 { .. }
        | InstKind::StrLen { .. }
        | InstKind::V128Zero { .. }
        | InstKind::V128SplatU8 { .. }
        | InstKind::V128SplatI64 { .. }
        | InstKind::V128Bin { .. }
        | InstKind::V128Ext { .. }
        | InstKind::V128Not { .. }
        | InstKind::V128ToI64 { .. }
        | InstKind::ConstF64 { .. }
        | InstKind::BinF64 { .. }
        | InstKind::UnaryF64 { .. }
        | InstKind::FmaF64 { .. }
        | InstKind::CmpF64 { .. }
        | InstKind::SelectF64 { .. }
        | InstKind::F64FromI64 { .. }
        | InstKind::F64ToI64 { .. }
        | InstKind::F64ToBits { .. }
        | InstKind::F64FromBits { .. }
        | InstKind::ConstF32 { .. }
        | InstKind::BinF32 { .. }
        | InstKind::UnaryF32 { .. }
        | InstKind::FmaF32 { .. }
        | InstKind::CmpF32 { .. }
        | InstKind::SelectF32 { .. }
        | InstKind::F32FromF64 { .. }
        | InstKind::F64FromF32 { .. }
        | InstKind::F32FromI64 { .. }
        | InstKind::F32ToI64 { .. }
        | InstKind::F32ToBits { .. }
        | InstKind::F32FromBits { .. }
        | InstKind::SextI8 { .. }
        | InstKind::SextI16 { .. }
        | InstKind::SextI32 { .. }
        | InstKind::ZextU32 { .. }
        | InstKind::FnPtr { .. }
        | InstKind::StructSize { .. }
        | InstKind::StructAlign { .. }
        | InstKind::StructOffset { .. }
        | InstKind::FieldPtr { .. }
        | InstKind::FieldLen { .. }
        | InstKind::FieldElemPtr { .. }
        | InstKind::StaticPtr { .. }
        | InstKind::StaticLen { .. } => true,
        InstKind::BinI64 { op, .. } => !matches!(op, BinOpI64::Div | BinOpI64::Rem),
        InstKind::Call { .. }
        | InstKind::CallVoid { .. }
        | InstKind::CallSret { .. }
        | InstKind::CallPtr { .. }
        | InstKind::CallPtrVoid { .. }
        | InstKind::CallPtrSret { .. }
        | InstKind::StrPtr { .. }
        | InstKind::ExternAddr { .. }
        | InstKind::MemAlloc { .. }
        | InstKind::MemFree { .. }
        | InstKind::MemLoadI8 { .. }
        | InstKind::MemLoadU8 { .. }
        | InstKind::MemStoreU8 { .. }
        | InstKind::MemLoadI16 { .. }
        | InstKind::MemLoadU16 { .. }
        | InstKind::MemStoreU16 { .. }
        | InstKind::MemLoadI32 { .. }
        | InstKind::MemLoadU32 { .. }
        | InstKind::MemStoreU32 { .. }
        | InstKind::MemLoadI64 { .. }
        | InstKind::MemStoreI64 { .. }
        | InstKind::MemLoadF32 { .. }
        | InstKind::MemStoreF32 { .. }
        | InstKind::MemLoadF64 { .. }
        | InstKind::MemStoreF64 { .. }
        | InstKind::V128Load { .. }
        | InstKind::V128Store { .. }
        | InstKind::FieldLoad { .. }
        | InstKind::FieldStore { .. }
        | InstKind::FieldElemLoad { .. }
        | InstKind::FieldElemStore { .. }
        | InstKind::MemCstrLen { .. }
        | InstKind::OsArgc { .. }
        | InstKind::OsArgv { .. }
        | InstKind::OsEnv { .. }
        | InstKind::OsOpenRo { .. }
        | InstKind::OsOpenWo { .. }
        | InstKind::OsRead { .. }
        | InstKind::OsWrite { .. }
        | InstKind::OsClose { .. }
        | InstKind::OsFileSize { .. }
        | InstKind::OsMmapRo { .. }
        | InstKind::IoWriteStr { .. }
        | InstKind::IoWriteBuf { .. }
        | InstKind::IoWriteI64 { .. }
        | InstKind::IoWriteNl
        | InstKind::IoErrStr { .. }
        | InstKind::IoErrBuf { .. }
        | InstKind::AtomicLoadI64 { .. }
        | InstKind::AtomicStoreI64 { .. }
        | InstKind::AtomicAddI64 { .. }
        | InstKind::AtomicXchgI64 { .. }
        | InstKind::AtomicCasI64 { .. }
        | InstKind::AtomicFence
        | InstKind::StackAlloc { .. }
        | InstKind::StackAllocStruct { .. } => false,
    }
}

pub(super) fn collect_used_vars(f: &Function) -> HashSet<String> {
    let mut used = HashSet::new();
    for b in &f.blocks {
        for inst in &b.insts {
            visit_inst_uses(&inst.kind, |v| {
                used.insert(v.to_string());
            });
        }
        if let Some(ref term) = b.term {
            visit_term_uses(&term.kind, |v| {
                used.insert(v.to_string());
            });
        }
    }
    used
}

pub(super) fn collect_all_var_names(f: &Function) -> HashSet<String> {
    let mut names = HashSet::new();
    for p in &f.params {
        names.insert(p.name.clone());
    }
    for b in &f.blocks {
        for p in &b.params {
            names.insert(p.name.clone());
        }
        for inst in &b.insts {
            if let Some(d) = inst_dst(&inst.kind) {
                names.insert(d.to_string());
            }
        }
    }
    names
}

pub(super) fn next_unique_var(existing: &mut HashSet<String>, counter: &mut usize, prefix: &str) -> String {
    loop {
        *counter += 1;
        let cand = format!("{}{}", prefix, *counter);
        if existing.insert(cand.clone()) {
            return cand;
        }
    }
}

pub(super) fn fresh_var_name(f: &Function, base: &str) -> String {
    let existing = collect_all_var_names(f);
    if !existing.contains(base) {
        return base.to_string();
    }
    for k in 1.. {
        let cand = format!("{}_{}", base, k);
        if !existing.contains(&cand) {
            return cand;
        }
    }
    unreachable!()
}

pub(super) fn fresh_block_label(f: &Function, base: &str) -> String {
    let existing: HashSet<&str> = f.blocks.iter().map(|b| b.label.as_str()).collect();
    if !existing.contains(base) {
        return base.to_string();
    }
    for k in 1.. {
        let cand = format!("{}_{}", base, k);
        if !existing.contains(cand.as_str()) {
            return cand;
        }
    }
    unreachable!()
}
