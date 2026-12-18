use std::collections::{HashMap, HashSet, VecDeque};

use crate::ir::visit::{inst_dst, rename_def_and_uses_in_inst, rename_vars_in_block};
use crate::ir::*;

use super::{fresh_block_label, fresh_var_name};

// ============================================================================
// 1. Self-Tail-Call Optimization (TCO)
// ============================================================================

fn has_stack_alloc(f: &Function) -> bool {
    f.blocks.iter().any(|b| {
        b.insts.iter().any(|i| {
            matches!(
                i.kind,
                InstKind::StackAlloc { .. } | InstKind::StackAllocStruct { .. }
            )
        })
    })
}

fn has_non_trivial_abi(f: &Function) -> bool {
    let is_narrow_or_struct = |ty: &AbiType| {
        matches!(
            ty,
            AbiType::I8
                | AbiType::U8
                | AbiType::I16
                | AbiType::U16
                | AbiType::I32
                | AbiType::U32
                | AbiType::ValStruct(_)
        )
    };
    f.params.iter().any(|p| is_narrow_or_struct(&p.abi_ty)) || is_narrow_or_struct(&f.ret_abi)
}

pub(super) fn tail_call_opt(f: &mut Function) {
    // Find blocks whose last instruction is a self-call directly returned by the terminator.
    let mut tco_blocks: Vec<usize> = Vec::new();
    for (bidx, b) in f.blocks.iter().enumerate() {
        let Some(ref term) = b.term else { continue };
        let Some(last_inst) = b.insts.last() else { continue };
        let is_self_tail = match (&last_inst.kind, &term.kind) {
            (
                InstKind::Call { dst, callee, .. },
                TerminatorKind::RetI64(rv)
                | TerminatorKind::RetF32(rv)
                | TerminatorKind::RetF64(rv)
                | TerminatorKind::RetBool(rv)
                | TerminatorKind::RetV128(rv),
            ) => callee == &f.name && rv == dst,
            (InstKind::CallVoid { callee, .. }, TerminatorKind::RetVoid) => callee == &f.name,
            _ => false,
        };
        if is_self_tail {
            tco_blocks.push(bidx);
        }
    }
    if f.is_interface_stub
        || tco_blocks.is_empty()
        || f.blocks.is_empty()
        || has_stack_alloc(f)
        || has_non_trivial_abi(f)
    {
        return;
    }

    // Create fresh loop header params mirroring f.params.
    let loop_label = fresh_block_label(f, "__tco_loop");
    let mut loop_params = Vec::with_capacity(f.params.len());
    let mut param_rename: HashMap<String, String> = HashMap::new();
    for (i, p) in f.params.iter().enumerate() {
        let lp_name = fresh_var_name(f, &format!("__tco_p{}", i));
        param_rename.insert(p.name.clone(), lp_name.clone());
        loop_params.push(Param {
            name: lp_name,
            ty: p.ty,
            abi_ty: p.abi_ty.clone(),
        });
    }

    // Rename all uses of original function params inside existing blocks to loop_params.
    for b in &mut f.blocks {
        rename_vars_in_block(b, &param_rename);
    }

    // Rewrite tail-call blocks to branch back to @__tco_loop(args...).
    for bidx in tco_blocks {
        let b = &mut f.blocks[bidx];
        let call_inst = b.insts.pop().unwrap();
        let line = call_inst.line;
        let args = match call_inst.kind {
            InstKind::Call { args, .. } | InstKind::CallVoid { args, .. } => args,
            _ => unreachable!(),
        };
        b.term = Some(Terminator {
            line,
            kind: TerminatorKind::Br(BranchTarget {
                label: loop_label.clone(),
                args,
            }),
        });
    }

    // Move original entry body into @__tco_loop(loop_params...) and insert new @entry trampoline.
    let orig_entry_line = f.blocks[0].line;
    f.blocks[0].label = loop_label.clone();
    f.blocks[0].params = loop_params;

    let new_entry = Block {
        line: orig_entry_line,
        label: "entry".to_string(),
        params: Vec::new(),
        insts: Vec::new(),
        term: Some(Terminator {
            line: orig_entry_line,
            kind: TerminatorKind::Br(BranchTarget {
                label: loop_label,
                args: f.params.iter().map(|p| p.name.clone()).collect(),
            }),
        }),
    };
    f.blocks.insert(0, new_entry);
}

// ============================================================================
// 2. Small-Function Inlining
// ============================================================================

pub(super) fn inline_small_functions(prog: &mut Program) {
    // Precompute which functions are non-recursive and small enough to inline.
    let call_graph = build_call_graph(&prog.functions);
    let mut inline_candidates: HashMap<String, Function> = HashMap::new();
    for f in &prog.functions {
        if f.name == "main"
            || f.is_interface_stub
            || f.blocks.is_empty()
            || has_stack_alloc(f)
            || has_non_trivial_abi(f)
        {
            continue;
        }
        let total_insts: usize = f.blocks.iter().map(|b| b.insts.len()).sum();
        if total_insts <= 48 && f.blocks.len() <= 16 && !is_recursive(&f.name, &call_graph) {
            inline_candidates.insert(f.name.clone(), f.clone());
        }
    }
    if inline_candidates.is_empty() {
        return;
    }

    let mut inline_id = 0usize;
    for f in &mut prog.functions {
        if f.is_interface_stub || f.blocks.is_empty() {
            continue;
        }
        let mut inlined_count = 0usize;
        loop {
            if inlined_count >= 16 {
                break;
            }
            let total_insts: usize = f.blocks.iter().map(|b| b.insts.len()).sum();
            if total_insts > 512 {
                break;
            }

            // Find first eligible call site.
            let mut site: Option<(usize, usize, String)> = None;
            'outer: for (bidx, b) in f.blocks.iter().enumerate() {
                for (iidx, inst) in b.insts.iter().enumerate() {
                    let callee = match &inst.kind {
                        InstKind::Call { callee, .. } | InstKind::CallVoid { callee, .. } => callee,
                        _ => continue,
                    };
                    if callee != &f.name && inline_candidates.contains_key(callee) {
                        site = Some((bidx, iidx, callee.clone()));
                        break 'outer;
                    }
                }
            }
            let Some((bidx, iidx, callee_name)) = site else {
                break;
            };

            let callee = &inline_candidates[&callee_name];
            inline_id += 1;
            let pfx = format!("__inl{}_", inline_id);
            perform_inline(f, bidx, iidx, callee, &pfx);
            inlined_count += 1;
        }
    }
}

fn perform_inline(caller: &mut Function, bidx: usize, iidx: usize, callee: &Function, pfx: &str) {
    let orig_blk = &mut caller.blocks[bidx];
    let raw_tail_insts = orig_blk.insts.split_off(iidx + 1);
    let call_inst = orig_blk.insts.pop().unwrap();
    let orig_term = orig_blk.term.take();
    let call_line = call_inst.line;

    // Preserve the `@entry`-only invariant for `stack.alloc` / `stack.alloc.struct` when
    // splitting `@entry` at a call site: these instructions have no SSA uses, so hoisting
    // them into the pre-split `@entry` block preserves dominance and frame layout.
    let mut tail_insts = Vec::with_capacity(raw_tail_insts.len());
    for inst in raw_tail_insts {
        if matches!(
            inst.kind,
            InstKind::StackAlloc { .. } | InstKind::StackAllocStruct { .. }
        ) {
            orig_blk.insts.push(inst);
        } else {
            tail_insts.push(inst);
        }
    }

    let (call_args, cont_params) = match call_inst.kind {
        InstKind::Call { dst, dst_ty, args, .. } => (
            args,
            vec![Param {
                name: dst,
                ty: dst_ty,
                abi_ty: AbiType::from_ssa_type(dst_ty),
            }],
        ),
        InstKind::CallVoid { args, .. } => (args, Vec::new()),
        _ => unreachable!(),
    };

    let entry_label = format!("{}entry", pfx);
    let cont_label = format!("{}cont", pfx);

    orig_blk.term = Some(Terminator {
        line: call_line,
        kind: TerminatorKind::Br(BranchTarget {
            label: entry_label,
            args: Vec::new(),
        }),
    });

    // Build rename map for callee vars and blocks.
    let mut var_map: HashMap<String, String> = HashMap::new();
    for (p, arg) in callee.params.iter().zip(call_args.iter()) {
        var_map.insert(p.name.clone(), arg.clone());
    }
    for cb in &callee.blocks {
        for bp in &cb.params {
            var_map.insert(bp.name.clone(), format!("{}{}", pfx, bp.name));
        }
        for inst in &cb.insts {
            if let Some(dst) = inst_dst(&inst.kind) {
                var_map.insert(dst.to_string(), format!("{}{}", pfx, dst));
            }
        }
    }

    let mut cloned_blocks: Vec<Block> = Vec::with_capacity(callee.blocks.len() + 1);
    for cb in &callee.blocks {
        let mut nb = cb.clone();
        nb.label = format!("{}{}", pfx, nb.label);
        for bp in &mut nb.params {
            bp.name = var_map[&bp.name].clone();
        }
        for inst in &mut nb.insts {
            rename_def_and_uses_in_inst(&mut inst.kind, &var_map);
        }
        if let Some(ref mut term) = nb.term {
            let tline = term.line;
            match &mut term.kind {
                TerminatorKind::RetI64(v)
                | TerminatorKind::RetF32(v)
                | TerminatorKind::RetF64(v)
                | TerminatorKind::RetBool(v)
                | TerminatorKind::RetV128(v) => {
                    let mapped = var_map.get(v).cloned().unwrap_or_else(|| v.clone());
                    term.kind = TerminatorKind::Br(BranchTarget {
                        label: cont_label.clone(),
                        args: vec![mapped],
                    });
                }
                TerminatorKind::RetVoid | TerminatorKind::RetStruct { .. } => {
                    term.kind = TerminatorKind::Br(BranchTarget {
                        label: cont_label.clone(),
                        args: Vec::new(),
                    });
                }
                TerminatorKind::Br(tgt) => {
                    tgt.label = format!("{}{}", pfx, tgt.label);
                    for a in &mut tgt.args {
                        if let Some(m) = var_map.get(a) {
                            *a = m.clone();
                        }
                    }
                }
                TerminatorKind::Cbr { cond, then_target, else_target } => {
                    if let Some(m) = var_map.get(cond) {
                        *cond = m.clone();
                    }
                    then_target.label = format!("{}{}", pfx, then_target.label);
                    for a in &mut then_target.args {
                        if let Some(m) = var_map.get(a) {
                            *a = m.clone();
                        }
                    }
                    else_target.label = format!("{}{}", pfx, else_target.label);
                    for a in &mut else_target.args {
                        if let Some(m) = var_map.get(a) {
                            *a = m.clone();
                        }
                    }
                }
            }
            term.line = tline;
        }
        cloned_blocks.push(nb);
    }

    let cont_blk = Block {
        line: call_line,
        label: cont_label,
        params: cont_params,
        insts: tail_insts,
        term: orig_term,
    };
    cloned_blocks.push(cont_blk);

    // Insert cloned blocks right after bidx to preserve layout locality.
    let insert_pos = bidx + 1;
    for (offset, nb) in cloned_blocks.into_iter().enumerate() {
        caller.blocks.insert(insert_pos + offset, nb);
    }
}

fn build_call_graph(fns: &[Function]) -> HashMap<String, HashSet<String>> {
    let mut g: HashMap<String, HashSet<String>> = HashMap::new();
    for f in fns {
        let entry = g.entry(f.name.clone()).or_default();
        for b in &f.blocks {
            for inst in &b.insts {
                match &inst.kind {
                    InstKind::Call { callee, .. }
                    | InstKind::CallVoid { callee, .. }
                    | InstKind::CallSret { callee, .. } => {
                        entry.insert(callee.clone());
                    }
                    _ => {}
                }
            }
        }
    }
    g
}

fn is_recursive(start: &str, graph: &HashMap<String, HashSet<String>>) -> bool {
    let mut visited: HashSet<&str> = HashSet::new();
    let mut queue: VecDeque<&str> = VecDeque::new();
    if let Some(callees) = graph.get(start) {
        for c in callees {
            queue.push_back(c.as_str());
        }
    }
    while let Some(cur) = queue.pop_front() {
        if cur == start {
            return true;
        }
        if !visited.insert(cur) {
            continue;
        }
        if let Some(nexts) = graph.get(cur) {
            for n in nexts {
                queue.push_back(n.as_str());
            }
        }
    }
    false
}
