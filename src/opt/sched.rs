use std::collections::{HashMap, HashSet};

use crate::ir::visit::{inst_dst, visit_inst_uses};
use crate::ir::*;

use super::is_speculatable_for_mode;

// ============================================================================
// 4d. Dependency-Safe Intra-Block Coalescing Scheduler
// ============================================================================

/// Within a loop latch block, if an instruction `i` defines a value `arg` passed to a loop
/// header block parameter `bp`, and `bp` is still read by pure instructions after `i`,
/// sink `i` (and nothing else) past `last_use(bp)` whenever no data dependency prevents it.
/// This ends `bp`'s live range before `arg` begins so the register allocator coalesces them!
pub(super) fn schedule_for_coalescing(f: &mut Function, debug_checks: bool) {
    let label_to_idx: HashMap<String, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.clone(), i))
        .collect();

    for bidx in 0..f.blocks.len() {
        // Collect (arg -> bp) pairs for backedges leaving this block.
        let mut pairs: Vec<(String, String)> = Vec::new();
        if let Some(ref term) = f.blocks[bidx].term {
            let mut add_tgt = |tgt: &BranchTarget| {
                if let Some(&ti) = label_to_idx.get(&tgt.label) {
                    if ti <= bidx {
                        for (a, bp) in tgt.args.iter().zip(f.blocks[ti].params.iter()) {
                            if a != &bp.name {
                                pairs.push((a.clone(), bp.name.clone()));
                            }
                        }
                    }
                }
            };
            match &term.kind {
                TerminatorKind::Br(tgt) => add_tgt(tgt),
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    add_tgt(then_target);
                    add_tgt(else_target);
                }
                _ => {}
            }
        }
        if pairs.is_empty() {
            continue;
        }

        let insts = &mut f.blocks[bidx].insts;
        for (arg, bp) in &pairs {
            let Some(def_idx) = insts.iter().position(|inst| inst_dst(&inst.kind) == Some(arg.as_str())) else {
                continue;
            };
            if !is_speculatable_for_mode(&insts[def_idx].kind, debug_checks) {
                continue;
            }
            // Find last use of `bp` inside this block's instructions.
            let mut last_bp_use: Option<usize> = None;
            for (idx, inst) in insts.iter().enumerate() {
                let mut uses_bp = false;
                visit_inst_uses(&inst.kind, |v| {
                    if v == bp.as_str() {
                        uses_bp = true;
                    }
                });
                if uses_bp {
                    last_bp_use = Some(idx);
                }
            }
            let Some(target_after) = last_bp_use else { continue };
            if target_after <= def_idx {
                continue;
            }

            // Can we sink `def_idx` to right after `target_after`?
            // Safe iff no instruction in (def_idx + 1 ..= target_after) reads `arg`,
            // and all moved-past instructions are pure (or don't depend on `arg`; in SSA, pure `def_idx`
            // has no side effects, so sinking it past even impure insts is safe as long as none read `arg`!).
            let mut arg_read_in_between = false;
            for inst in &insts[def_idx + 1..=target_after] {
                visit_inst_uses(&inst.kind, |v| {
                    if v == arg.as_str() {
                        arg_read_in_between = true;
                    }
                });
            }
            if !arg_read_in_between {
                let moved = insts.remove(def_idx);
                insts.insert(target_after, moved);
            }
        }

        // Generic latency hiding: hoist pure `mul.i64` (3-cycle latency on ARM64) past earlier
        // independent pure ALU instructions in the same block so its latency overlaps with them.
        for i in 1..insts.len() {
            let (ml, mr) = match &insts[i].kind {
                InstKind::BinI64 { op: BinOpI64::Mul, lhs, rhs, .. } => (lhs.clone(), rhs.clone()),
                _ => continue,
            };
            let mut dst_pos = i;
            while dst_pos > 0 {
                let prev = &insts[dst_pos - 1];
                if !is_speculatable_for_mode(&prev.kind, debug_checks) {
                    break;
                }
                // Stop if prev defines one of mul's operands or is itself a Mul.
                if matches!(prev.kind, InstKind::BinI64 { op: BinOpI64::Mul, .. }) {
                    break;
                }
                if let Some(pdef) = inst_dst(&prev.kind) {
                    if pdef == ml.as_str() || pdef == mr.as_str() {
                        break;
                    }
                }
                dst_pos -= 1;
            }
            if dst_pos < i {
                let mul_inst = insts.remove(i);
                insts.insert(dst_pos, mul_inst);
            }
        }
    }
}

/// Sound intra-block scheduler that pairs adjacent-offset `v128.load` instructions
/// (`[base, #off]` and `[base, #off + 16]` with `0 <= off <= 1008`) when separated only by
/// non-trapping pure instructions, enabling ARM64 `ldp q_a, q_b, [base, #off]` fusion.
pub(super) fn schedule_v128_load_pairs(f: &mut Function, debug_checks: bool) {
    let mut const_i64: HashMap<String, i64> = HashMap::new();
    for b in &f.blocks {
        for inst in &b.insts {
            if let InstKind::ConstI64 { dst, val } = &inst.kind {
                const_i64.insert(dst.clone(), *val);
            }
        }
    }

    for b in &mut f.blocks {
        let mut i = 0usize;
        while i + 1 < b.insts.len() {
            let first_info = match &b.insts[i].kind {
                InstKind::V128Load { base, off, .. } => {
                    const_i64
                        .get(off)
                        .copied()
                        .filter(|&o| (0..=1008).contains(&o) && (o & 15) == 0)
                        .map(|o| (base.clone(), o))
                }
                _ => None,
            };
            let Some((base1, off1)) = first_info else {
                i += 1;
                continue;
            };

            let mut defined_between: HashSet<String> = HashSet::new();
            let mut found_j: Option<usize> = None;
            for j in (i + 1)..b.insts.len() {
                if let InstKind::V128Load { base: base2, off: off2, .. } = &b.insts[j].kind {
                    if base2 == &base1
                        && const_i64.get(off2).copied() == Some(off1 + 16)
                        && !defined_between.contains(off2)
                    {
                        found_j = Some(j);
                    }
                    // Never hoist past another memory load (preserve order and avoid over-hoisting).
                    break;
                }
                if !is_speculatable_for_mode(&b.insts[j].kind, debug_checks) {
                    break;
                }
                if let Some(d) = inst_dst(&b.insts[j].kind) {
                    defined_between.insert(d.to_string());
                }
            }

            if let Some(j) = found_j {
                if j > i + 1 {
                    let second = b.insts.remove(j);
                    b.insts.insert(i + 1, second);
                }
                i += 2;
            } else {
                i += 1;
            }
        }
    }
}
