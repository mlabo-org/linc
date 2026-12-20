use std::collections::{HashMap, HashSet, VecDeque};

use crate::ir::visit::{
    inst_dst, rename_def_and_uses_in_inst, rename_vars_in_block, rewrite_uses_in_term,
    rewrite_uses_with_aliases, visit_inst_uses, visit_term_uses,
};
use crate::ir::*;

use super::{collect_all_var_names, collect_used_vars, is_speculatable_for_mode, next_unique_var};

// ============================================================================
// 4b. If-Conversion (Diamond Branch -> Speculative Pure Ops + Select)
// ============================================================================

pub(super) fn if_convert_diamonds(f: &mut Function, debug_checks: bool) -> bool {
    // Count incoming edges to each block label.
    let mut in_count: HashMap<String, usize> = HashMap::new();
    for b in &f.blocks {
        if let Some(ref term) = b.term {
            match &term.kind {
                TerminatorKind::Br(tgt) => *in_count.entry(tgt.label.clone()).or_insert(0) += 1,
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    *in_count.entry(then_target.label.clone()).or_insert(0) += 1;
                    *in_count.entry(else_target.label.clone()).or_insert(0) += 1;
                }
                _ => {}
            }
        }
    }

    let label_to_idx: HashMap<String, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.clone(), i))
        .collect();

    // Find a small pure diamond: B --cbr--> (T, E) --br--> M.
    let mut candidate: Option<(usize, usize, usize, usize, String, Vec<String>, Vec<String>)> = None;
    for (bidx, b) in f.blocks.iter().enumerate() {
        let Some(Terminator {
            kind: TerminatorKind::Cbr { cond, then_target, else_target },
            ..
        }) = &b.term
        else {
            continue;
        };
        if !then_target.args.is_empty()
            || !else_target.args.is_empty()
            || then_target.label == else_target.label
        {
            continue;
        }
        let (Some(&ti), Some(&ei)) = (
            label_to_idx.get(&then_target.label),
            label_to_idx.get(&else_target.label),
        ) else {
            continue;
        };
        if ti == 0 || ei == 0 || ti == bidx || ei == bidx {
            continue;
        }
        if in_count.get(&then_target.label).copied() != Some(1)
            || in_count.get(&else_target.label).copied() != Some(1)
        {
            continue;
        }
        let tb = &f.blocks[ti];
        let eb = &f.blocks[ei];
        if !tb.params.is_empty() || !eb.params.is_empty() {
            continue;
        }
        if tb.insts.len() > 5 || eb.insts.len() > 5 {
            continue;
        }
        if !tb.insts.iter().all(|i| is_speculatable_for_mode(&i.kind, debug_checks))
            || !eb.insts.iter().all(|i| is_speculatable_for_mode(&i.kind, debug_checks))
        {
            continue;
        }
        let (
            Some(Terminator { kind: TerminatorKind::Br(tj), .. }),
            Some(Terminator { kind: TerminatorKind::Br(ej), .. }),
        ) = (&tb.term, &eb.term)
        else {
            continue;
        };
        if tj.label != ej.label || tj.args.len() != ej.args.len() {
            continue;
        }
        let Some(&mi) = label_to_idx.get(&tj.label) else {
            continue;
        };
        let mb = &f.blocks[mi];
        if mb.params.len() != tj.args.len() {
            continue;
        }
        // Ensure every differing merged argument is i64, f32, or f64 (supported by select.*).
        let can_select = mb
            .params
            .iter()
            .zip(tj.args.iter().zip(ej.args.iter()))
            .all(|(p, (ta, ea))| ta == ea || p.ty == Type::I64 || p.ty == Type::F32 || p.ty == Type::F64);
        if !can_select {
            continue;
        }
        candidate = Some((
            bidx,
            ti,
            ei,
            mi,
            cond.clone(),
            tj.args.clone(),
            ej.args.clone(),
        ));
        break;
    }

    let Some((bidx, ti, ei, mi, cond, t_args, e_args)) = candidate else {
        return false;
    };

    let mut existing = collect_all_var_names(f);
    let mut counter = 0usize;
    let join_label = f.blocks[mi].label.clone();
    let line = f.blocks[bidx].term.as_ref().map(|t| t.line).unwrap_or(f.blocks[bidx].line);

    let join_param_tys: Vec<Type> = f.blocks[mi].params.iter().map(|p| p.ty).collect();
    let mut t_insts = std::mem::take(&mut f.blocks[ti].insts);
    let mut e_insts = std::mem::take(&mut f.blocks[ei].insts);

    let b = &mut f.blocks[bidx];
    b.insts.append(&mut t_insts);
    b.insts.append(&mut e_insts);

    let mut merged_args = Vec::with_capacity(t_args.len());
    for ((ta, ea), pty) in t_args.into_iter().zip(e_args.into_iter()).zip(join_param_tys.into_iter()) {
        if ta == ea {
            merged_args.push(ta);
        } else {
            let sel_dst = next_unique_var(&mut existing, &mut counter, "__ifcvt");
            let kind = if pty == Type::F64 {
                InstKind::SelectF64 {
                    dst: sel_dst.clone(),
                    cond: cond.clone(),
                    then_val: ta,
                    else_val: ea,
                }
            } else if pty == Type::F32 {
                InstKind::SelectF32 {
                    dst: sel_dst.clone(),
                    cond: cond.clone(),
                    then_val: ta,
                    else_val: ea,
                }
            } else {
                InstKind::SelectI64 {
                    dst: sel_dst.clone(),
                    cond: cond.clone(),
                    then_val: ta,
                    else_val: ea,
                }
            };
            b.insts.push(Inst { line, kind });
            merged_args.push(sel_dst);
        }
    }

    b.term = Some(Terminator {
        line,
        kind: TerminatorKind::Br(BranchTarget {
            label: join_label,
            args: merged_args,
        }),
    });
    true
}

// ============================================================================
// 4c. Loop Rotation (While-Loop -> Guarded Bottom-Tested Loop)
// ============================================================================

pub(super) fn rotate_one_loop(f: &mut Function, debug_checks: bool) -> bool {
    let n = f.blocks.len();
    if n < 2 {
        return false;
    }
    let label_to_idx: HashMap<String, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.clone(), i))
        .collect();

    // Count incoming edges per block.
    let mut in_edges: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (bidx, b) in f.blocks.iter().enumerate() {
        if let Some(ref term) = b.term {
            match &term.kind {
                TerminatorKind::Br(tgt) => {
                    if let Some(&ti) = label_to_idx.get(&tgt.label) {
                        in_edges[ti].push(bidx);
                    }
                }
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    if let Some(&ti) = label_to_idx.get(&then_target.label) {
                        in_edges[ti].push(bidx);
                    }
                    if let Some(&ei) = label_to_idx.get(&else_target.label) {
                        in_edges[ei].push(bidx);
                    }
                }
                _ => {}
            }
        }
    }

    for hidx in 1..n {
        let hb = &f.blocks[hidx];
        // Header must have a small pure loop-exit check ending in Cbr.
        if hb.insts.len() > 4 || !hb.insts.iter().all(|i| is_speculatable_for_mode(&i.kind, debug_checks)) {
            continue;
        }
        let Some(Terminator {
            kind: TerminatorKind::Cbr { cond, then_target, else_target },
            ..
        }) = &hb.term
        else {
            continue;
        };
        if then_target.label == else_target.label {
            continue;
        }
        let (Some(&ti), Some(&ei)) = (
            label_to_idx.get(&then_target.label),
            label_to_idx.get(&else_target.label),
        ) else {
            continue;
        };

        // Find latch blocks that end in unconditional `br @H(...)`.
        let mut latches: Vec<usize> = Vec::new();
        let mut non_latch_preds = 0usize;
        for &p in &in_edges[hidx] {
            let is_br_back = p > hidx
                && matches!(
                    &f.blocks[p].term,
                    Some(Terminator { kind: TerminatorKind::Br(tgt), .. }) if tgt.label == hb.label
                );
            if is_br_back {
                latches.push(p);
            } else {
                non_latch_preds += 1;
            }
        }
        if latches.is_empty() || non_latch_preds == 0 {
            continue;
        }

        // Check which branch target is the loop body (reaches latches without passing through H)
        // and which is the exit block.
        let reaches_any_latch = |start: usize| -> bool {
            let mut vis = HashSet::new();
            let mut q = VecDeque::new();
            if start == hidx {
                return false;
            }
            vis.insert(start);
            q.push_back(start);
            while let Some(u) = q.pop_front() {
                if latches.contains(&u) {
                    return true;
                }
                if let Some(ref term) = f.blocks[u].term {
                    let mut push_s = |lbl: &str| {
                        if let Some(&v) = label_to_idx.get(lbl) {
                            if v != hidx && vis.insert(v) {
                                q.push_back(v);
                            }
                        }
                    };
                    match &term.kind {
                        TerminatorKind::Br(tgt) => push_s(&tgt.label),
                        TerminatorKind::Cbr { then_target, else_target, .. } => {
                            push_s(&then_target.label);
                            push_s(&else_target.label);
                        }
                        _ => {}
                    }
                }
            }
            false
        };

        let t_in_loop = reaches_any_latch(ti);
        let e_in_loop = reaches_any_latch(ei);
        if t_in_loop == e_in_loop {
            continue;
        }

        let (body_is_then, body_idx, exit_idx, body_tgt, exit_tgt) = if t_in_loop {
            (true, ti, ei, then_target.clone(), else_target.clone())
        } else {
            (false, ei, ti, else_target.clone(), then_target.clone())
        };

        // Body block must currently have no params and only be entered from H.
        if !body_tgt.args.is_empty()
            || !f.blocks[body_idx].params.is_empty()
            || in_edges[body_idx].len() != 1
            || in_edges[body_idx][0] != hidx
        {
            continue;
        }

        // Collect exact natural loop body: nodes reachable forward from body_idx (without crossing H)
        // AND reachable backward from latches (without crossing H).
        // This cleanly excludes early-exit blocks like `ret_false`!
        let mut fwd_set: HashSet<usize> = HashSet::new();
        {
            let mut q = VecDeque::new();
            fwd_set.insert(body_idx);
            q.push_back(body_idx);
            while let Some(u) = q.pop_front() {
                if let Some(ref term) = f.blocks[u].term {
                    let mut push_s = |lbl: &str| {
                        if let Some(&v) = label_to_idx.get(lbl) {
                            if v != hidx && fwd_set.insert(v) {
                                q.push_back(v);
                            }
                        }
                    };
                    match &term.kind {
                        TerminatorKind::Br(tgt) => push_s(&tgt.label),
                        TerminatorKind::Cbr { then_target, else_target, .. } => {
                            push_s(&then_target.label);
                            push_s(&else_target.label);
                        }
                        _ => {}
                    }
                }
            }
        }
        let mut loop_body_set: HashSet<usize> = HashSet::new();
        {
            let mut q = VecDeque::new();
            for &l in &latches {
                if fwd_set.contains(&l) && loop_body_set.insert(l) {
                    q.push_back(l);
                }
            }
            while let Some(u) = q.pop_front() {
                if u == body_idx {
                    continue;
                }
                for &p in &in_edges[u] {
                    if p != hidx && fwd_set.contains(&p) && loop_body_set.insert(p) {
                        q.push_back(p);
                    }
                }
            }
        }

        // Verify all latches are inside loop_body_set and no outside block jumps into loop_body_set.
        if !latches.iter().all(|l| loop_body_set.contains(l)) {
            continue;
        }
        let clean_entry = loop_body_set.iter().all(|&u| {
            in_edges[u]
                .iter()
                .all(|&p| p == hidx || loop_body_set.contains(&p))
        });
        if !clean_entry {
            continue;
        }

        // Verify no instruction defined inside H is used outside H.
        let h_inst_defs: HashSet<&str> = hb
            .insts
            .iter()
            .filter_map(|i| inst_dst(&i.kind))
            .collect();
        let mut h_inst_escaped = false;
        for (bidx, b) in f.blocks.iter().enumerate() {
            if bidx == hidx {
                continue;
            }
            for inst in &b.insts {
                visit_inst_uses(&inst.kind, |v| {
                    if h_inst_defs.contains(v) {
                        h_inst_escaped = true;
                    }
                });
            }
            if let Some(ref term) = b.term {
                visit_term_uses(&term.kind, |v| {
                    if h_inst_defs.contains(v) {
                        h_inst_escaped = true;
                    }
                });
            }
        }
        if h_inst_escaped {
            continue;
        }

        // Compute blocks reachable from exit_idx without crossing H, so we can distinguish:
        //   (A) body-only early-exit blocks (`fwd_set && !exit_reach`) -> dominated by `body_idx`
        //   (B) exit-only blocks (`exit_reach && !fwd_set`)            -> dominated by `exit_idx` (if sole pred is H)
        //   (C) blocks reachable from BOTH body and exit               -> neither dominates after rotation (abort)
        let mut exit_reach: HashSet<usize> = HashSet::new();
        {
            let mut q = VecDeque::new();
            exit_reach.insert(exit_idx);
            q.push_back(exit_idx);
            while let Some(u) = q.pop_front() {
                if let Some(ref term) = f.blocks[u].term {
                    let mut push_s = |lbl: &str| {
                        if let Some(&v) = label_to_idx.get(lbl) {
                            if v != hidx && exit_reach.insert(v) {
                                q.push_back(v);
                            }
                        }
                    };
                    match &term.kind {
                        TerminatorKind::Br(tgt) => push_s(&tgt.label),
                        TerminatorKind::Cbr { then_target, else_target, .. } => {
                            push_s(&then_target.label);
                            push_s(&else_target.label);
                        }
                        _ => {}
                    }
                }
            }
        }

        // Check if any H.param is used outside (H union loop_body_set) and classify each user block.
        let h_param_names: HashSet<&str> = hb.params.iter().map(|p| p.name.as_str()).collect();
        let mut exit_used_params: Vec<usize> = Vec::new();
        let mut body_only_early_exit_blocks: Vec<usize> = Vec::new();
        let mut exit_only_user_blocks: Vec<usize> = Vec::new();
        let mut unsafe_param_escape = false;
        for (bidx, b) in f.blocks.iter().enumerate() {
            if bidx == hidx || loop_body_set.contains(&bidx) {
                continue;
            }
            let mut used_here: Vec<usize> = Vec::new();
            let mut check_v = |v: &str| {
                if h_param_names.contains(v) {
                    if let Some(pi) = hb.params.iter().position(|p| p.name == v) {
                        if !used_here.contains(&pi) {
                            used_here.push(pi);
                        }
                    }
                }
            };
            for inst in &b.insts {
                visit_inst_uses(&inst.kind, &mut check_v);
            }
            if let Some(ref term) = b.term {
                visit_term_uses(&term.kind, &mut check_v);
            }
            if used_here.is_empty() {
                continue;
            }
            let in_fwd = fwd_set.contains(&bidx);
            let in_exit = exit_reach.contains(&bidx);
            if in_fwd && !in_exit {
                // Early exit dominated solely by body_idx: rename to body_idx's rotated params.
                body_only_early_exit_blocks.push(bidx);
            } else if in_exit && !in_fwd {
                // Normal exit subtree dominated by exit_idx: lift into exit_idx's block params.
                exit_only_user_blocks.push(bidx);
                for pi in used_here {
                    if !exit_used_params.contains(&pi) {
                        exit_used_params.push(pi);
                    }
                }
            } else {
                // Reachable from both body and exit (or unreachable weird CFG): cannot preserve dominance.
                unsafe_param_escape = true;
                break;
            }
        }
        if unsafe_param_escape {
            continue;
        }
        if !exit_used_params.is_empty() {
            // Only lift into exit_idx if exit_idx's SOLE predecessor right now is H!
            if in_edges[exit_idx].len() != 1 || in_edges[exit_idx][0] != hidx {
                continue;
            }
        }

        // All safety checks passed! Perform loop rotation.
        let h_params = hb.params.clone();
        let h_insts = hb.insts.clone();
        let h_cond = cond.clone();
        let h_term_line = hb.term.as_ref().unwrap().line;
        let body_label = f.blocks[body_idx].label.clone();

        let mut existing_vars = collect_all_var_names(f);
        let mut vcnt = 0usize;

        // 1. If any H.params were used in exit_idx-only subtree, add them as explicit
        //    block params on exit_idx so both guard-exit (from H) and latch-exit (from latches) pass
        //    the right SSA value!
        let mut exit_extra_param_indices: Vec<usize> = Vec::new();
        if !exit_used_params.is_empty() {
            let mut exit_rename: HashMap<String, String> = HashMap::new();
            for &pi in &exit_used_params {
                let ep_name = next_unique_var(&mut existing_vars, &mut vcnt, "__rotex");
                exit_rename.insert(h_params[pi].name.clone(), ep_name.clone());
                f.blocks[exit_idx].params.push(Param {
                    name: ep_name,
                    ty: h_params[pi].ty,
                    abi_ty: h_params[pi].abi_ty.clone(),
                });
                exit_extra_param_indices.push(pi);
            }
            for &bidx in &exit_only_user_blocks {
                rename_vars_in_block(&mut f.blocks[bidx], &exit_rename);
            }
        }

        // 2. Give body_idx fresh block params mirroring H.params, and rename H.param uses inside
        //    loop_body_set AND body-only early-exit blocks (both are strictly dominated by body_idx).
        let mut body_param_rename: HashMap<String, String> = HashMap::new();
        let mut new_body_params = Vec::with_capacity(h_params.len());
        for p in &h_params {
            let bp_name = next_unique_var(&mut existing_vars, &mut vcnt, "__rotp");
            body_param_rename.insert(p.name.clone(), bp_name.clone());
            new_body_params.push(Param {
                name: bp_name,
                ty: p.ty,
                abi_ty: p.abi_ty.clone(),
            });
        }
        f.blocks[body_idx].params = new_body_params;
        for &u in &loop_body_set {
            rename_vars_in_block(&mut f.blocks[u], &body_param_rename);
        }
        for &u in &body_only_early_exit_blocks {
            rename_vars_in_block(&mut f.blocks[u], &body_param_rename);
        }

        // 3. Update H's terminator: pass H.params to body_idx (and any extra exit params to exit_idx).
        let mut h_exit_tgt = exit_tgt.clone();
        for &pi in &exit_extra_param_indices {
            h_exit_tgt.args.push(h_params[pi].name.clone());
        }
        let h_body_tgt = BranchTarget {
            label: body_label.clone(),
            args: h_params.iter().map(|p| p.name.clone()).collect(),
        };
        f.blocks[hidx].term = Some(Terminator {
            line: h_term_line,
            kind: if body_is_then {
                TerminatorKind::Cbr {
                    cond: h_cond.clone(),
                    then_target: h_body_tgt,
                    else_target: h_exit_tgt,
                }
            } else {
                TerminatorKind::Cbr {
                    cond: h_cond.clone(),
                    then_target: h_exit_tgt,
                    else_target: h_body_tgt,
                }
            },
        });

        // 4. Rewrite each latch `br @H(next_args...)` into cloned header check + `cbr` straight to @body / @exit!
        for lidx in latches {
            let next_args = match &f.blocks[lidx].term {
                Some(Terminator { kind: TerminatorKind::Br(tgt), .. }) => tgt.args.clone(),
                _ => continue,
            };
            let mut lmap: HashMap<String, String> = HashMap::new();
            for (p, na) in h_params.iter().zip(next_args.iter()) {
                lmap.insert(p.name.clone(), na.clone());
            }
            for inst in &h_insts {
                if let Some(d) = inst_dst(&inst.kind) {
                    let nd = next_unique_var(&mut existing_vars, &mut vcnt, "__rotc");
                    lmap.insert(d.to_string(), nd);
                }
            }

            let mut cloned_insts = Vec::with_capacity(h_insts.len());
            for inst in &h_insts {
                let mut ni = inst.clone();
                rename_def_and_uses_in_inst(&mut ni.kind, &lmap);
                cloned_insts.push(ni);
            }
            let l_cond = lmap.get(&h_cond).cloned().unwrap_or_else(|| h_cond.clone());

            let mut l_exit_tgt = exit_tgt.clone();
            for a in &mut l_exit_tgt.args {
                if let Some(m) = lmap.get(a) {
                    *a = m.clone();
                }
            }
            for &pi in &exit_extra_param_indices {
                l_exit_tgt.args.push(next_args[pi].clone());
            }
            let l_body_tgt = BranchTarget {
                label: body_label.clone(),
                args: next_args,
            };

            f.blocks[lidx].insts.append(&mut cloned_insts);
            f.blocks[lidx].term = Some(Terminator {
                line: h_term_line,
                kind: if body_is_then {
                    TerminatorKind::Cbr {
                        cond: l_cond,
                        then_target: l_body_tgt,
                        else_target: l_exit_tgt,
                    }
                } else {
                    TerminatorKind::Cbr {
                        cond: l_cond,
                        then_target: l_exit_tgt,
                        else_target: l_body_tgt,
                    }
                },
            });
        }

        return true;
    }

    false
}

// ============================================================================
// 4c-2. Loop-Invariant Code Motion (LICM)
// ============================================================================

/// Computes dominator sets for all reachable blocks in `f` (block 0 is `@entry`).
fn compute_opt_dominators(f: &Function, preds: &[Vec<usize>]) -> Vec<HashSet<usize>> {
    let n = f.blocks.len();
    let all: HashSet<usize> = (0..n).collect();
    let mut dom: Vec<HashSet<usize>> = vec![all; n];
    if n == 0 {
        return dom;
    }
    dom[0].clear();
    dom[0].insert(0);

    let mut changed = true;
    while changed {
        changed = false;
        for b in 1..n {
            if preds[b].is_empty() {
                let mut only_self = HashSet::new();
                only_self.insert(b);
                if dom[b] != only_self {
                    dom[b] = only_self;
                    changed = true;
                }
                continue;
            }
            let mut iter = preds[b].iter();
            let first = *iter.next().unwrap();
            let mut acc = dom[first].clone();
            for &p in iter {
                acc.retain(|x| dom[p].contains(x));
            }
            acc.insert(b);
            if acc != dom[b] {
                dom[b] = acc;
                changed = true;
            }
        }
    }
    dom
}

/// Hoists and deduplicates `const.f64` instructions defined or used inside natural loops into
/// `@entry` (`f.blocks[0]`), keeping `StackAlloc` ordering intact by appending hoisted constants
/// at the end of `@entry`. The ARM64 register allocator rematerializes any `ConstF64` that does
/// not fit into free FP registers, so this never introduces stack spills.
pub(super) fn hoist_and_dedup_loop_f64_consts(f: &mut Function) -> bool {
    let n = f.blocks.len();
    if n < 2 {
        return false;
    }

    let label_to_idx: HashMap<String, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.clone(), i))
        .collect();
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (bidx, b) in f.blocks.iter().enumerate() {
        if let Some(ref term) = b.term {
            let mut add_edge = |lbl: &str| {
                if let Some(&ti) = label_to_idx.get(lbl) {
                    if !preds[ti].contains(&bidx) {
                        preds[ti].push(bidx);
                    }
                }
            };
            match &term.kind {
                TerminatorKind::Br(tgt) => add_edge(&tgt.label),
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    add_edge(&then_target.label);
                    add_edge(&else_target.label);
                }
                _ => {}
            }
        }
    }

    let dom = compute_opt_dominators(f, &preds);
    let mut loop_blocks: HashSet<usize> = HashSet::new();
    for (latch, b) in f.blocks.iter().enumerate() {
        if let Some(ref term) = b.term {
            let mut check_tgt = |lbl: &str| {
                if let Some(&h) = label_to_idx.get(lbl) {
                    if dom[latch].contains(&h) {
                        let mut body: HashSet<usize> = HashSet::new();
                        body.insert(h);
                        let mut stack = vec![latch];
                        while let Some(cur) = stack.pop() {
                            if body.insert(cur) && cur != h {
                                for &p in &preds[cur] {
                                    if !body.contains(&p) {
                                        stack.push(p);
                                    }
                                }
                            }
                        }
                        loop_blocks.extend(body);
                    }
                }
            };
            match &term.kind {
                TerminatorKind::Br(tgt) => check_tgt(&tgt.label),
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    check_tgt(&then_target.label);
                    check_tgt(&else_target.label);
                }
                _ => {}
            }
        }
    }

    if loop_blocks.is_empty() {
        return false;
    }

    let mut const_bits: HashMap<String, u64> = HashMap::new();
    for b in &f.blocks {
        for inst in &b.insts {
            if let InstKind::ConstF64 { dst, bits } = &inst.kind {
                const_bits.insert(dst.clone(), *bits);
            }
        }
    }
    if const_bits.is_empty() {
        return false;
    }

    let mut loop_bits: HashSet<u64> = HashSet::new();
    for &bidx in &loop_blocks {
        for inst in &f.blocks[bidx].insts {
            if let InstKind::ConstF64 { bits, .. } = &inst.kind {
                loop_bits.insert(*bits);
            }
            visit_inst_uses(&inst.kind, |u| {
                if let Some(&bits) = const_bits.get(u) {
                    loop_bits.insert(bits);
                }
            });
        }
        if let Some(ref term) = f.blocks[bidx].term {
            visit_term_uses(&term.kind, |u| {
                if let Some(&bits) = const_bits.get(u) {
                    loop_bits.insert(bits);
                }
            });
        }
    }
    if loop_bits.is_empty() {
        return false;
    }

    // Prefer an existing @entry definition (preserving def-before-use inside @entry),
    // otherwise pick the first definition in deterministic block/instruction order.
    let mut canonical: HashMap<u64, String> = HashMap::new();
    for inst in &f.blocks[0].insts {
        if let InstKind::ConstF64 { dst, bits } = &inst.kind {
            if loop_bits.contains(bits) {
                canonical.entry(*bits).or_insert_with(|| dst.clone());
            }
        }
    }
    let mut to_append: Vec<Inst> = Vec::new();
    let mut aliases: HashMap<String, String> = HashMap::new();
    let mut changed = false;

    for bidx in 0..n {
        let mut keep: Vec<Inst> = Vec::with_capacity(f.blocks[bidx].insts.len());
        for inst in std::mem::take(&mut f.blocks[bidx].insts) {
            if let InstKind::ConstF64 { ref dst, bits } = inst.kind {
                if loop_bits.contains(&bits) {
                    if let Some(canon_name) = canonical.get(&bits) {
                        if bidx == 0 && dst == canon_name {
                            keep.push(inst);
                        } else {
                            aliases.insert(dst.clone(), canon_name.clone());
                            changed = true;
                        }
                        continue;
                    } else {
                        canonical.insert(bits, dst.clone());
                        to_append.push(inst);
                        changed = true;
                        continue;
                    }
                }
            }
            keep.push(inst);
        }
        f.blocks[bidx].insts = keep;
    }

    if !changed {
        return false;
    }
    f.blocks[0].insts.extend(to_append);
    if !aliases.is_empty() {
        for b in &mut f.blocks {
            for inst in &mut b.insts {
                rewrite_uses_with_aliases(&mut inst.kind, &aliases);
            }
            if let Some(ref mut term) = b.term {
                rewrite_uses_in_term(&mut term.kind, &aliases);
            }
        }
    }
    true
}

/// Hoists speculatable pure loop-invariant instructions out of natural loops into their
/// dominating unconditional preheader. Preserves exact SSA dominance and trap semantics.
pub(super) fn hoist_loop_invariants(f: &mut Function, debug_checks: bool) -> bool {
    let n = f.blocks.len();
    if n < 2 {
        return false;
    }

    let label_to_idx: HashMap<String, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.clone(), i))
        .collect();

    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (bidx, b) in f.blocks.iter().enumerate() {
        if let Some(ref term) = b.term {
            let mut add_edge = |lbl: &str| {
                if let Some(&ti) = label_to_idx.get(lbl) {
                    if !preds[ti].contains(&bidx) {
                        preds[ti].push(bidx);
                    }
                }
            };
            match &term.kind {
                TerminatorKind::Br(tgt) => add_edge(&tgt.label),
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    add_edge(&then_target.label);
                    add_edge(&else_target.label);
                }
                _ => {}
            }
        }
    }

    let dom = compute_opt_dominators(f, &preds);

    // Group backedges (latch -> header where header dominates latch) by header.
    let mut header_latches: HashMap<usize, Vec<usize>> = HashMap::new();
    for (latch, b) in f.blocks.iter().enumerate() {
        if let Some(ref term) = b.term {
            let mut check_tgt = |lbl: &str| {
                if let Some(&h) = label_to_idx.get(lbl) {
                    if dom[latch].contains(&h) {
                        header_latches.entry(h).or_default().push(latch);
                    }
                }
            };
            match &term.kind {
                TerminatorKind::Br(tgt) => check_tgt(&tgt.label),
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    check_tgt(&then_target.label);
                    check_tgt(&else_target.label);
                }
                _ => {}
            }
        }
    }

    if header_latches.is_empty() {
        return false;
    }

    // Sort headers in ascending order (outer loops first) for determinism.
    let mut headers: Vec<usize> = header_latches.keys().copied().collect();
    headers.sort_unstable();

    let mut any_hoisted = false;

    for h in headers {
        let latches = &header_latches[&h];
        // Collect natural loop blocks via reverse DFS from latches stopping at `h`.
        let mut loop_blocks: HashSet<usize> = HashSet::new();
        loop_blocks.insert(h);
        let mut stack: Vec<usize> = Vec::new();
        for &l in latches {
            if loop_blocks.insert(l) {
                stack.push(l);
            }
        }
        while let Some(u) = stack.pop() {
            for &p in &preds[u] {
                if loop_blocks.insert(p) {
                    stack.push(p);
                }
            }
        }

        // Verify single-entry natural loop: no non-header block has a predecessor outside the loop.
        let mut single_entry = true;
        for &b in &loop_blocks {
            if b == h {
                continue;
            }
            if preds[b].iter().any(|p| !loop_blocks.contains(p)) {
                single_entry = false;
                break;
            }
        }
        if !single_entry {
            continue;
        }

        // Find unique outside predecessor of `h` that dominates `h` (covers both pre-rotation `br @h`
        // and post-rotation `cbr %cond @h @exit` preheaders safely for non-trapping speculatable ops).
        let outside_preds: Vec<usize> = preds[h]
            .iter()
            .copied()
            .filter(|p| !loop_blocks.contains(p))
            .collect();
        if outside_preds.len() != 1 {
            continue;
        }
        let preheader = outside_preds[0];
        if !dom[h].contains(&preheader) {
            continue;
        }

        // Collect all SSA variables defined inside the loop (block params + instructions).
        let mut loop_defs: HashSet<String> = HashSet::new();
        let mut ordered_loop_blocks: Vec<usize> = loop_blocks.iter().copied().collect();
        ordered_loop_blocks.sort_unstable();
        for &b in &ordered_loop_blocks {
            for bp in &f.blocks[b].params {
                loop_defs.insert(bp.name.clone());
            }
            for inst in &f.blocks[b].insts {
                if let Some(d) = inst_dst(&inst.kind) {
                    loop_defs.insert(d.to_string());
                }
            }
        }

        // Determine which loop blocks are guaranteed to execute on every loop iteration
        // (i.e. dominate ALL latches of this loop). Hoisting from conditional side branches
        // inside a loop increases register pressure across unrelated paths.
        let mut gte_blocks: Vec<usize> = ordered_loop_blocks
            .iter()
            .copied()
            .filter(|&b| latches.iter().all(|&l| dom[l].contains(&b)))
            .collect();
        gte_blocks.sort_unstable();
        if gte_blocks.is_empty() {
            continue;
        }

        // Register-pressure-aware guard: count loop live-in GPR and FP/SIMD values so LICM
        // never overflows Apple Silicon's physical register banks (22 GPR / 29 FP-NEON) and
        // causes inner-loop stack spills.
        let mut var_is_fp: HashMap<String, bool> = HashMap::new();
        let mut const_vars: HashSet<String> = HashSet::new();
        for p in &f.params {
            var_is_fp.insert(p.name.clone(), matches!(p.ty, Type::F32 | Type::F64 | Type::V128));
        }
        for blk in &f.blocks {
            for bp in &blk.params {
                var_is_fp.insert(bp.name.clone(), matches!(bp.ty, Type::F32 | Type::F64 | Type::V128));
            }
            for inst in &blk.insts {
                if let Some(d) = inst_dst(&inst.kind) {
                    if matches!(
                        &inst.kind,
                        InstKind::ConstI64 { .. }
                            | InstKind::ConstBool { .. }
                            | InstKind::ConstF32 { .. }
                            | InstKind::ConstF64 { .. }
                    ) {
                        const_vars.insert(d.to_string());
                    }
                    let is_fp = matches!(
                        &inst.kind,
                        InstKind::ConstF32 { .. }
                            | InstKind::BinF32 { .. }
                            | InstKind::UnaryF32 { .. }
                            | InstKind::FmaF32 { .. }
                            | InstKind::SelectF32 { .. }
                            | InstKind::F32FromF64 { .. }
                            | InstKind::F32FromI64 { .. }
                            | InstKind::F32FromBits { .. }
                            | InstKind::MemLoadF32 { .. }
                            | InstKind::ConstF64 { .. }
                            | InstKind::BinF64 { .. }
                            | InstKind::UnaryF64 { .. }
                            | InstKind::FmaF64 { .. }
                            | InstKind::SelectF64 { .. }
                            | InstKind::F64FromI64 { .. }
                            | InstKind::F64FromF32 { .. }
                            | InstKind::F64FromBits { .. }
                            | InstKind::MemLoadF64 { .. }
                            | InstKind::V128Zero { .. }
                            | InstKind::V128SplatU8 { .. }
                            | InstKind::V128SplatI64 { .. }
                            | InstKind::V128Load { .. }
                            | InstKind::V128Bin { .. }
                            | InstKind::V128Ext { .. }
                            | InstKind::V128Not { .. }
                            | InstKind::Call { dst_ty: Type::F32 | Type::F64 | Type::V128, .. }
                            | InstKind::CallPtr { dst_ty: Type::F32 | Type::F64 | Type::V128, .. }
                            | InstKind::FieldLoad { dst_ty: Type::F32 | Type::F64 | Type::V128, .. }
                            | InstKind::FieldElemLoad { dst_ty: Type::F32 | Type::F64 | Type::V128, .. }
                    );
                    var_is_fp.insert(d.to_string(), is_fp);
                }
            }
        }

        let mut live_in_gpr: HashSet<String> = HashSet::new();
        let mut live_in_fp: HashSet<String> = HashSet::new();
        for &b in &ordered_loop_blocks {
            for inst in &f.blocks[b].insts {
                visit_inst_uses(&inst.kind, |u| {
                    if !loop_defs.contains(u) && !const_vars.contains(u) {
                        if var_is_fp.get(u).copied().unwrap_or(false) {
                            live_in_fp.insert(u.to_string());
                        } else {
                            live_in_gpr.insert(u.to_string());
                        }
                    }
                });
            }
            if let Some(ref term) = f.blocks[b].term {
                visit_term_uses(&term.kind, |u| {
                    if !loop_defs.contains(u) && !const_vars.contains(u) {
                        if var_is_fp.get(u).copied().unwrap_or(false) {
                            live_in_fp.insert(u.to_string());
                        } else {
                            live_in_gpr.insert(u.to_string());
                        }
                    }
                });
            }
        }
        let mut cur_live_in_gpr = live_in_gpr.len();
        let mut cur_live_in_fp = live_in_fp.len();
        const MAX_LOOP_LIVE_IN_GPR: usize = 12;
        const MAX_LOOP_LIVE_IN_FP: usize = 14;

        // Fixed-point hoist of pure invariant COMPUTATION instructions (and only the constants
        // directly needed by those hoisted computations) into `preheader`.
        // Standalone rematerializable constants (const.i64/const.bool/const.f64) are NEVER
        // hoisted on their own so they cannot bloat live ranges and trigger register spills.
        let mut hoisted_compute = 0usize;
        const MAX_HOISTED_COMPUTE: usize = 12;

        // Track which loop-local constants exist in `gte_blocks` so a compute op can hoist with them.
        let is_const_inst = |k: &InstKind| {
            matches!(
                k,
                InstKind::ConstI64 { .. }
                    | InstKind::ConstBool { .. }
                    | InstKind::ConstF32 { .. }
                    | InstKind::ConstF64 { .. }
            )
        };

        loop {
            // Collect loop-defined constants that reside in guaranteed-to-execute blocks.
            let mut hoistable_consts: HashSet<String> = HashSet::new();
            for &b in &gte_blocks {
                for inst in &f.blocks[b].insts {
                    if is_const_inst(&inst.kind) {
                        if let Some(d) = inst_dst(&inst.kind) {
                            hoistable_consts.insert(d.to_string());
                        }
                    }
                }
            }

            let mut moved_this_round = false;
            let mut needed_consts: HashSet<String> = HashSet::new();
            let mut pending_hoists: Vec<(usize, usize)> = Vec::new(); // (b, inst_idx)

            'scan: for &b in &gte_blocks {
                for (idx, inst) in f.blocks[b].insts.iter().enumerate() {
                    if hoisted_compute >= MAX_HOISTED_COMPUTE {
                        break 'scan;
                    }
                    if is_const_inst(&inst.kind) || !is_speculatable_for_mode(&inst.kind, debug_checks) {
                        continue;
                    }
                    let dst_is_fp = inst_dst(&inst.kind)
                        .and_then(|d| var_is_fp.get(d).copied())
                        .unwrap_or(false);
                    if dst_is_fp && cur_live_in_fp >= MAX_LOOP_LIVE_IN_FP {
                        continue;
                    }
                    if !dst_is_fp && cur_live_in_gpr >= MAX_LOOP_LIVE_IN_GPR {
                        continue;
                    }
                    let mut all_ready = true;
                    let mut uses_consts: Vec<String> = Vec::new();
                    visit_inst_uses(&inst.kind, |u| {
                        if loop_defs.contains(u) {
                            if hoistable_consts.contains(u) {
                                uses_consts.push(u.to_string());
                            } else {
                                all_ready = false;
                            }
                        }
                    });
                    if all_ready {
                        for c in uses_consts {
                            needed_consts.insert(c);
                        }
                        pending_hoists.push((b, idx));
                        hoisted_compute += 1;
                        if dst_is_fp {
                            cur_live_in_fp += 1;
                        } else {
                            cur_live_in_gpr += 1;
                        }
                    }
                }
            }

            if pending_hoists.is_empty() {
                break;
            }

            let hoist_set: HashSet<(usize, usize)> = pending_hoists.into_iter().collect();
            let mut hoisted_consts_buf: Vec<Inst> = Vec::new();
            let mut hoisted_ops_buf: Vec<Inst> = Vec::new();

            for &b in &gte_blocks {
                let mut kept = Vec::with_capacity(f.blocks[b].insts.len());
                for (idx, inst) in std::mem::take(&mut f.blocks[b].insts).into_iter().enumerate() {
                    let is_needed_const = is_const_inst(&inst.kind)
                        && inst_dst(&inst.kind)
                            .map(|d| needed_consts.contains(d))
                            .unwrap_or(false);
                    if is_needed_const {
                        if let Some(d) = inst_dst(&inst.kind) {
                            loop_defs.remove(d);
                        }
                        hoisted_consts_buf.push(inst);
                        moved_this_round = true;
                        any_hoisted = true;
                    } else if hoist_set.contains(&(b, idx)) {
                        if let Some(d) = inst_dst(&inst.kind) {
                            loop_defs.remove(d);
                        }
                        hoisted_ops_buf.push(inst);
                        moved_this_round = true;
                        any_hoisted = true;
                    } else {
                        kept.push(inst);
                    }
                }
                f.blocks[b].insts = kept;
            }

            // Place hoisted constants before the hoisted compute instructions that use them.
            f.blocks[preheader].insts.append(&mut hoisted_consts_buf);
            f.blocks[preheader].insts.append(&mut hoisted_ops_buf);

            if !moved_this_round {
                break;
            }
        }

        // Speculative hoist of closed, high-payoff, non-trapping invariant chains from
        // conditional blocks inside the loop (e.g. a row-constant sky-color gradient whose
        // 30+ FP/int ops collapse into a single live-in RGBA i64 register).
        if !debug_checks {
            let is_cheap_spec = |k: &InstKind| -> bool {
                if !is_speculatable_for_mode(k, debug_checks) {
                    return false;
                }
                !matches!(
                    k,
                    InstKind::BinF64 { op: BinOpF64::Div, .. }
                        | InstKind::BinF32 { op: BinOpF32::Div, .. }
                        | InstKind::UnaryF64 { op: UnaryOpF64::Sqrt, .. }
                        | InstKind::UnaryF32 { op: UnaryOpF32::Sqrt, .. }
                )
            };
            let gte_set: HashSet<usize> = gte_blocks.iter().copied().collect();
            let mut inv_vars: HashSet<String> = HashSet::new();
            let mut inv_locs: HashMap<String, (usize, usize)> = HashMap::new();
            let mut inv_is_const: HashSet<String> = HashSet::new();
            let mut inv_deps: HashMap<String, Vec<String>> = HashMap::new();

            loop {
                let mut added = false;
                for &b in &ordered_loop_blocks {
                    let allow_heavy = gte_set.contains(&b);
                    for (idx, inst) in f.blocks[b].insts.iter().enumerate() {
                        let Some(d) = inst_dst(&inst.kind) else { continue };
                        if inv_vars.contains(d) {
                            continue;
                        }
                        if is_const_inst(&inst.kind) {
                            inv_vars.insert(d.to_string());
                            inv_locs.insert(d.to_string(), (b, idx));
                            inv_is_const.insert(d.to_string());
                            inv_deps.insert(d.to_string(), Vec::new());
                            added = true;
                            continue;
                        }
                        let ok_op = if allow_heavy {
                            is_speculatable_for_mode(&inst.kind, debug_checks)
                        } else {
                            is_cheap_spec(&inst.kind)
                        };
                        if !ok_op {
                            continue;
                        }
                        let mut deps = Vec::new();
                        let mut all_inv = true;
                        visit_inst_uses(&inst.kind, |u| {
                            if loop_defs.contains(u) {
                                if inv_vars.contains(u) {
                                    deps.push(u.to_string());
                                } else {
                                    all_inv = false;
                                }
                            }
                        });
                        if all_inv {
                            inv_vars.insert(d.to_string());
                            inv_locs.insert(d.to_string(), (b, idx));
                            inv_deps.insert(d.to_string(), deps);
                            added = true;
                        }
                    }
                }
                if !added {
                    break;
                }
            }

            let inv_compute: HashSet<String> = inv_vars
                .iter()
                .filter(|v| !inv_is_const.contains(*v))
                .cloned()
                .collect();

            if !inv_compute.is_empty() {
                // Find inv_compute values consumed outside inv_compute (including loop terminators
                // and any block outside the loop that might be dominated by `b`).
                let mut exit_vals: HashSet<String> = HashSet::new();
                for (bidx, blk) in f.blocks.iter().enumerate() {
                    let in_loop = loop_blocks.contains(&bidx);
                    for inst in &blk.insts {
                        let dst_in_inv = in_loop
                            && inst_dst(&inst.kind)
                                .map(|d| inv_compute.contains(d))
                                .unwrap_or(false);
                        if dst_in_inv {
                            continue;
                        }
                        visit_inst_uses(&inst.kind, |u| {
                            if inv_compute.contains(u) {
                                exit_vals.insert(u.to_string());
                            }
                        });
                    }
                    if let Some(ref term) = blk.term {
                        visit_term_uses(&term.kind, |u| {
                            if inv_compute.contains(u) {
                                exit_vals.insert(u.to_string());
                            }
                        });
                    }
                }

                // Group inv_compute into undirected connected components so every hoisted
                // component accounts for ALL its live-out values honestly.
                let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
                for v in &inv_compute {
                    adj.entry(v.as_str()).or_default();
                    if let Some(ds) = inv_deps.get(v) {
                        for d in ds {
                            if inv_compute.contains(d) {
                                adj.entry(v.as_str()).or_default().push(d.as_str());
                                adj.entry(d.as_str()).or_default().push(v.as_str());
                            }
                        }
                    }
                }

                let mut seen: HashSet<&str> = HashSet::new();
                let mut chosen_vars: HashSet<String> = HashSet::new();
                let mut comp_seeds: Vec<&str> = inv_compute.iter().map(|s| s.as_str()).collect();
                comp_seeds.sort_unstable();

                for seed in comp_seeds {
                    if !seen.insert(seed) {
                        continue;
                    }
                    let mut comp: Vec<String> = Vec::new();
                    let mut stack = vec![seed];
                    while let Some(cur) = stack.pop() {
                        comp.push(cur.to_string());
                        if let Some(nbs) = adj.get(cur) {
                            for &nb in nbs {
                                if seen.insert(nb) {
                                    stack.push(nb);
                                }
                            }
                        }
                    }
                    let mut out_gpr = 0usize;
                    let mut out_fp = 0usize;
                    for v in &comp {
                        if exit_vals.contains(v) {
                            if var_is_fp.get(v).copied().unwrap_or(false) {
                                out_fp += 1;
                            } else {
                                out_gpr += 1;
                            }
                        }
                    }
                    let out_total = out_gpr + out_fp;
                    if out_total == 0 {
                        continue;
                    }
                    let min_ops = 4 * out_total;
                    if comp.len() >= min_ops
                        && comp.len() <= 64
                        && out_total <= 2
                        && cur_live_in_gpr + out_gpr <= 16
                        && cur_live_in_fp + out_fp <= 16
                    {
                        cur_live_in_gpr += out_gpr;
                        cur_live_in_fp += out_fp;
                        for v in comp {
                            chosen_vars.insert(v);
                        }
                    }
                }

                if !chosen_vars.is_empty() {
                    // Pull in any loop-local constants referenced by chosen compute ops.
                    let mut consts_to_move: HashSet<String> = HashSet::new();
                    for v in &chosen_vars {
                        if let Some(ds) = inv_deps.get(v) {
                            for d in ds {
                                if inv_is_const.contains(d) {
                                    consts_to_move.insert(d.clone());
                                }
                            }
                        }
                    }
                    let mut remove_set: HashSet<(usize, usize)> = HashSet::new();
                    let mut extracted: HashMap<String, Inst> = HashMap::new();
                    for v in chosen_vars.iter().chain(consts_to_move.iter()) {
                        if let Some(&loc) = inv_locs.get(v) {
                            remove_set.insert(loc);
                        }
                    }
                    for &b in &ordered_loop_blocks {
                        let mut kept = Vec::with_capacity(f.blocks[b].insts.len());
                        for (idx, inst) in
                            std::mem::take(&mut f.blocks[b].insts).into_iter().enumerate()
                        {
                            if remove_set.contains(&(b, idx)) {
                                if let Some(d) = inst_dst(&inst.kind) {
                                    loop_defs.remove(d);
                                    extracted.insert(d.to_string(), inst);
                                }
                                any_hoisted = true;
                            } else {
                                kept.push(inst);
                            }
                        }
                        f.blocks[b].insts = kept;
                    }
                    // Emit extracted constants first, then compute ops in topological order.
                    let mut c_names: Vec<String> = consts_to_move.into_iter().collect();
                    c_names.sort_unstable();
                    for cn in c_names {
                        if let Some(inst) = extracted.remove(&cn) {
                            f.blocks[preheader].insts.push(inst);
                        }
                    }
                    fn topo_emit(
                        v: &str,
                        inv_deps: &HashMap<String, Vec<String>>,
                        extracted: &mut HashMap<String, Inst>,
                        vis: &mut HashSet<String>,
                        out: &mut Vec<Inst>,
                    ) {
                        if !vis.insert(v.to_string()) || !extracted.contains_key(v) {
                            return;
                        }
                        if let Some(ds) = inv_deps.get(v) {
                            for d in ds {
                                topo_emit(d, inv_deps, extracted, vis, out);
                            }
                        }
                        if let Some(inst) = extracted.remove(v) {
                            out.push(inst);
                        }
                    }
                    let mut vis: HashSet<String> = HashSet::new();
                    let mut ordered_out: Vec<Inst> = Vec::new();
                    let mut v_names: Vec<String> = chosen_vars.into_iter().collect();
                    v_names.sort_unstable();
                    for vn in v_names {
                        topo_emit(&vn, &inv_deps, &mut extracted, &mut vis, &mut ordered_out);
                    }
                    f.blocks[preheader].insts.extend(ordered_out);
                }
            }
        }
    }

    any_hoisted
}

/// Tail-duplicates small loop-latch join blocks (<= 8 non-call/non-alloc instructions ending in a
/// `cbr` backedge) into their 2..=4 unconditional `br` predecessors when no variable defined in
/// the latch escapes directly to other blocks. Removes one taken branch per loop iteration.
pub(super) fn duplicate_small_loop_latches(f: &mut Function) -> bool {
    let n = f.blocks.len();
    if n < 3 {
        return false;
    }
    let label_to_idx: HashMap<String, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.clone(), i))
        .collect();

    let mut br_preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut has_non_br_pred: Vec<bool> = vec![false; n];
    for (bidx, b) in f.blocks.iter().enumerate() {
        let Some(ref term) = b.term else { continue };
        match &term.kind {
            TerminatorKind::Br(tgt) => {
                if let Some(&ti) = label_to_idx.get(&tgt.label) {
                    br_preds[ti].push(bidx);
                }
            }
            TerminatorKind::Cbr { then_target, else_target, .. } => {
                if let Some(&ti) = label_to_idx.get(&then_target.label) {
                    has_non_br_pred[ti] = true;
                }
                if let Some(&ti) = label_to_idx.get(&else_target.label) {
                    has_non_br_pred[ti] = true;
                }
            }
            _ => {}
        }
    }

    let mut all_vars = collect_all_var_names(f);
    let mut counter = 0usize;
    let mut changed = false;

    for lidx in 1..n {
        if has_non_br_pred[lidx] || !(2..=4).contains(&br_preds[lidx].len()) {
            continue;
        }
        let latch = &f.blocks[lidx];
        if latch.insts.len() > 8 || br_preds[lidx].contains(&lidx) {
            continue;
        }
        let Some(ref lterm) = latch.term else { continue };
        let has_backedge = match &lterm.kind {
            TerminatorKind::Cbr { then_target, else_target, .. } => {
                label_to_idx.get(&then_target.label).copied().map_or(false, |h| h <= lidx)
                    || label_to_idx.get(&else_target.label).copied().map_or(false, |h| h <= lidx)
            }
            _ => false,
        };
        if !has_backedge {
            continue;
        }
        let unsafe_inst = latch.insts.iter().any(|inst| {
            matches!(
                inst.kind,
                InstKind::Call { .. }
                    | InstKind::CallVoid { .. }
                    | InstKind::CallSret { .. }
                    | InstKind::CallPtr { .. }
                    | InstKind::CallPtrVoid { .. }
                    | InstKind::CallPtrSret { .. }
                    | InstKind::StackAlloc { .. }
                    | InstKind::StackAllocStruct { .. }
            )
        });
        if unsafe_inst {
            continue;
        }

        // Ensure no SSA value defined in `lidx` is referenced directly outside `lidx`.
        let mut ldefs: HashSet<&str> = HashSet::new();
        for bp in &latch.params {
            ldefs.insert(bp.name.as_str());
        }
        for inst in &latch.insts {
            if let Some(d) = inst_dst(&inst.kind) {
                ldefs.insert(d);
            }
        }
        let mut escapes = false;
        'chk: for (bidx, blk) in f.blocks.iter().enumerate() {
            if bidx == lidx {
                continue;
            }
            for inst in &blk.insts {
                visit_inst_uses(&inst.kind, |u| {
                    if ldefs.contains(u) {
                        escapes = true;
                    }
                });
                if escapes {
                    break 'chk;
                }
            }
            if let Some(ref t) = blk.term {
                visit_term_uses(&t.kind, |u| {
                    if ldefs.contains(u) {
                        escapes = true;
                    }
                });
                if escapes {
                    break 'chk;
                }
            }
        }
        if escapes {
            continue;
        }

        let latch_params = f.blocks[lidx].params.clone();
        let latch_insts = f.blocks[lidx].insts.clone();
        let latch_term = lterm.clone();
        let preds_copy = br_preds[lidx].clone();

        for pidx in preds_copy {
            let br_args = match f.blocks[pidx].term.as_ref().map(|t| &t.kind) {
                Some(TerminatorKind::Br(tgt)) if tgt.label == f.blocks[lidx].label => {
                    tgt.args.clone()
                }
                _ => continue,
            };
            if br_args.len() != latch_params.len() {
                continue;
            }
            let mut vmap: HashMap<String, String> = HashMap::new();
            for (bp, arg) in latch_params.iter().zip(br_args.iter()) {
                vmap.insert(bp.name.clone(), arg.clone());
            }
            for inst in &latch_insts {
                let mut cloned = inst.clone();
                if let Some(d) = inst_dst(&cloned.kind) {
                    let fresh = next_unique_var(&mut all_vars, &mut counter, d);
                    vmap.insert(d.to_string(), fresh);
                }
                rename_def_and_uses_in_inst(&mut cloned.kind, &vmap);
                f.blocks[pidx].insts.push(cloned);
            }
            let mut cloned_term = latch_term.clone();
            rewrite_uses_in_term(&mut cloned_term.kind, &vmap);
            f.blocks[pidx].term = Some(cloned_term);
            changed = true;
        }
    }

    changed
}

// ============================================================================
// 5. CFG Simplification (Unreachable Removal, Single-Pred Param Elim, Merge)
// ============================================================================

pub(super) fn simplify_cfg(f: &mut Function) -> bool {
    let mut changed = false;

    // (a) Remove unreachable blocks from @entry.
    let reachable = compute_reachable(f);
    if reachable.len() < f.blocks.len() {
        let mut idx = 0usize;
        f.blocks.retain(|_| {
            let keep = reachable.contains(&idx);
            idx += 1;
            keep
        });
        changed = true;
    }

    // (b) Count incoming edges per block label (from all terminators).
    let mut incoming_edges: HashMap<String, Vec<(usize, Vec<String>)>> = HashMap::new();
    for (bidx, b) in f.blocks.iter().enumerate() {
        if let Some(ref term) = b.term {
            match &term.kind {
                TerminatorKind::Br(tgt) => {
                    incoming_edges
                        .entry(tgt.label.clone())
                        .or_default()
                        .push((bidx, tgt.args.clone()));
                }
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    incoming_edges
                        .entry(then_target.label.clone())
                        .or_default()
                        .push((bidx, then_target.args.clone()));
                    incoming_edges
                        .entry(else_target.label.clone())
                        .or_default()
                        .push((bidx, else_target.args.clone()));
                }
                _ => {}
            }
        }
    }

    // Single-predecessor block parameter elimination:
    // If block B has exactly 1 incoming edge (from P, with P != B) and has block params,
    // P dominates B, so every B param can be replaced directly by its passed argument!
    let mut param_aliases: HashMap<String, String> = HashMap::new();
    let mut cleared_blocks: HashSet<String> = HashSet::new();
    for (bidx, b) in f.blocks.iter_mut().enumerate() {
        if bidx == 0 || b.params.is_empty() {
            continue;
        }
        if let Some(edges) = incoming_edges.get(&b.label) {
            if edges.len() == 1 && edges[0].0 != bidx {
                let args = &edges[0].1;
                if args.len() == b.params.len() {
                    for (p, a) in b.params.iter().zip(args.iter()) {
                        param_aliases.insert(p.name.clone(), a.clone());
                    }
                    b.params.clear();
                    cleared_blocks.insert(b.label.clone());
                    changed = true;
                }
            }
        }
    }

    if !cleared_blocks.is_empty() {
        for b in &mut f.blocks {
            if let Some(ref mut term) = b.term {
                match &mut term.kind {
                    TerminatorKind::Br(tgt) => {
                        if cleared_blocks.contains(&tgt.label) {
                            tgt.args.clear();
                        }
                    }
                    TerminatorKind::Cbr { then_target, else_target, .. } => {
                        if cleared_blocks.contains(&then_target.label) {
                            then_target.args.clear();
                        }
                        if cleared_blocks.contains(&else_target.label) {
                            else_target.args.clear();
                        }
                    }
                    _ => {}
                }
            }
        }
        for b in &mut f.blocks {
            for inst in &mut b.insts {
                rewrite_uses_with_aliases(&mut inst.kind, &param_aliases);
            }
            if let Some(ref mut term) = b.term {
                rewrite_uses_in_term(&mut term.kind, &param_aliases);
            }
        }
    }

    // (c) Merge block P -> B when P ends in unconditional `br @B()` and B has only 1 incoming edge.
    let mut in_count: HashMap<String, usize> = HashMap::new();
    for b in &f.blocks {
        if let Some(ref term) = b.term {
            match &term.kind {
                TerminatorKind::Br(tgt) => *in_count.entry(tgt.label.clone()).or_insert(0) += 1,
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    *in_count.entry(then_target.label.clone()).or_insert(0) += 1;
                    *in_count.entry(else_target.label.clone()).or_insert(0) += 1;
                }
                _ => {}
            }
        }
    }

    let mut merge_pair: Option<(usize, usize)> = None;
    for (pidx, p) in f.blocks.iter().enumerate() {
        if let Some(Terminator { kind: TerminatorKind::Br(tgt), .. }) = &p.term {
            if tgt.args.is_empty() && tgt.label != p.label && tgt.label != "entry" {
                if in_count.get(&tgt.label).copied() == Some(1) {
                    if let Some(bidx) = f.blocks.iter().position(|b| b.label == tgt.label) {
                        if f.blocks[bidx].params.is_empty() {
                            merge_pair = Some((pidx, bidx));
                            break;
                        }
                    }
                }
            }
        }
    }

    if let Some((pidx, bidx)) = merge_pair {
        let mut succ = f.blocks.remove(bidx);
        let adj_pidx = if bidx < pidx { pidx - 1 } else { pidx };
        f.blocks[adj_pidx].insts.append(&mut succ.insts);
        f.blocks[adj_pidx].term = succ.term;
        changed = true;
    }

    changed
}

fn compute_reachable(f: &Function) -> HashSet<usize> {
    let label_to_idx: HashMap<&str, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.as_str(), i))
        .collect();
    let mut vis = HashSet::new();
    if f.blocks.is_empty() {
        return vis;
    }
    let mut q = VecDeque::new();
    vis.insert(0usize);
    q.push_back(0usize);
    while let Some(u) = q.pop_front() {
        if let Some(ref term) = f.blocks[u].term {
            let mut push_lbl = |lbl: &str| {
                if let Some(&v) = label_to_idx.get(lbl) {
                    if vis.insert(v) {
                        q.push_back(v);
                    }
                }
            };
            match &term.kind {
                TerminatorKind::Br(tgt) => push_lbl(&tgt.label),
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    push_lbl(&then_target.label);
                    push_lbl(&else_target.label);
                }
                _ => {}
            }
        }
    }
    vis
}

// ============================================================================
// 6. Unused Block Parameter Removal & Dead Code Elimination (DCE)
// ============================================================================

pub(super) fn remove_unused_block_params(f: &mut Function) -> bool {
    let used = collect_used_vars(f);
    let mut keep_masks: HashMap<String, Vec<bool>> = HashMap::new();
    let mut changed = false;

    for b in &mut f.blocks {
        if b.params.is_empty() {
            continue;
        }
        let mask: Vec<bool> = b.params.iter().map(|p| used.contains(p.name.as_str())).collect();
        if mask.iter().any(|&k| !k) {
            let mut idx = 0usize;
            b.params.retain(|_| {
                let k = mask[idx];
                idx += 1;
                k
            });
            keep_masks.insert(b.label.clone(), mask);
            changed = true;
        }
    }

    if changed {
        for b in &mut f.blocks {
            if let Some(ref mut term) = b.term {
                let filter_tgt = |tgt: &mut BranchTarget| {
                    if let Some(mask) = keep_masks.get(&tgt.label) {
                        let mut idx = 0usize;
                        tgt.args.retain(|_| {
                            let k = mask.get(idx).copied().unwrap_or(true);
                            idx += 1;
                            k
                        });
                    }
                };
                match &mut term.kind {
                    TerminatorKind::Br(tgt) => filter_tgt(tgt),
                    TerminatorKind::Cbr { then_target, else_target, .. } => {
                        filter_tgt(then_target);
                        filter_tgt(else_target);
                    }
                    _ => {}
                }
            }
        }
    }

    changed
}

pub(super) fn eliminate_dead_code(f: &mut Function) -> bool {
    let used = collect_used_vars(f);
    let mut changed = false;

    for b in &mut f.blocks {
        let before = b.insts.len();
        b.insts.retain(|inst| {
            let pure_dst = match &inst.kind {
                InstKind::ConstI64 { dst, .. }
                | InstKind::ConstBool { dst, .. }
                | InstKind::NegI64 { dst, .. }
                | InstKind::CtzI64 { dst, .. }
                | InstKind::CmpI64 { dst, .. }
                | InstKind::NotBool { dst, .. }
                | InstKind::BinBool { dst, .. }
                | InstKind::SelectI64 { dst, .. }
                | InstKind::StrLen { dst, .. }
                | InstKind::V128Zero { dst }
                | InstKind::V128SplatU8 { dst, .. }
                | InstKind::V128SplatI64 { dst, .. }
                | InstKind::V128Bin { dst, .. }
                | InstKind::V128Ext { dst, .. }
                | InstKind::V128Not { dst, .. }
                | InstKind::V128ToI64 { dst, .. }
                | InstKind::ConstF64 { dst, .. }
                | InstKind::BinF64 { dst, .. }
                | InstKind::UnaryF64 { dst, .. }
                | InstKind::FmaF64 { dst, .. }
                | InstKind::CmpF64 { dst, .. }
                | InstKind::SelectF64 { dst, .. }
                | InstKind::F64FromI64 { dst, .. }
                | InstKind::F64ToI64 { dst, .. }
                | InstKind::F64ToBits { dst, .. }
                | InstKind::F64FromBits { dst, .. }
                | InstKind::ConstF32 { dst, .. }
                | InstKind::BinF32 { dst, .. }
                | InstKind::UnaryF32 { dst, .. }
                | InstKind::FmaF32 { dst, .. }
                | InstKind::CmpF32 { dst, .. }
                | InstKind::SelectF32 { dst, .. }
                | InstKind::F32FromF64 { dst, .. }
                | InstKind::F64FromF32 { dst, .. }
                | InstKind::F32FromI64 { dst, .. }
                | InstKind::F32ToI64 { dst, .. }
                | InstKind::F32ToBits { dst, .. }
                | InstKind::F32FromBits { dst, .. }
                | InstKind::SextI8 { dst, .. }
                | InstKind::SextI16 { dst, .. }
                | InstKind::SextI32 { dst, .. }
                | InstKind::ZextU32 { dst, .. }
                | InstKind::FnPtr { dst, .. }
                | InstKind::StackAlloc { dst, .. }
                | InstKind::StackAllocStruct { dst, .. } => Some(dst.as_str()),
                InstKind::BinI64 { dst, op, .. } => {
                    if matches!(op, BinOpI64::Div | BinOpI64::Rem) {
                        None
                    } else {
                        Some(dst.as_str())
                    }
                }
                _ => None,
            };
            match pure_dst {
                Some(d) => used.contains(d),
                None => true,
            }
        });
        if b.insts.len() < before {
            changed = true;
        }
    }

    changed
}
