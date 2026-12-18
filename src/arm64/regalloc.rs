use std::collections::{HashMap, HashSet};

use crate::ir::{
    BinOpI64, BoolBinOp, BranchTarget, CmpOpF32, CmpOpF64, CmpOpI64, ContractAtom, Function, Inst,
    InstKind, Terminator, TerminatorKind, Type,
};
use crate::ir::visit::{inst_def, inst_dst, visit_inst_uses, visit_term_uses};
use crate::macho::layout::align_up;
use crate::sema::abi::{AbiFnPlan, AbiParamLoc};

use super::encode::{
    encode_bitmask_imm64, encode_fmov_d_imm8, encode_fmov_s_imm8, encode_signed_imm12,
    single_bit_index, small_mul_add_shift, CALLEE_SAVED_POOL, CALLER_SAVED_POOL, R0, SHIFT_ASR,
    SHIFT_LSL, SHIFT_LSR, V0, VREG_CALLEE_POOL, VREG_CALLER_POOL,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Loc {
    Reg(u32),
    Slot(usize),
    F32Reg(u32),
    F32Slot(usize),
    F32Const(u32),
    FReg(u32),
    FSlot(usize),
    FConst(u64),
    /// `f64` constant bits held in an unused 64-bit GPR and materialized via `fmov d, x`
    /// (zero load-port / literal-pool traffic when the FP register bank is full).
    FGprConst(u32),
    VReg(u32),
    VSlot(usize),
}

#[derive(Debug, Clone)]
pub(super) enum FusedCond {
    Cmp { op: CmpOpI64, lhs: String, rhs: String },
    CmpF32 { op: CmpOpF32, lhs: String, rhs: String },
    CmpF64 { op: CmpOpF64, lhs: String, rhs: String },
    /// `and(cmp.f64(lhs1, rhs1), cmp.f64(lhs2, rhs2))` lowered via ARM64 `fcmp` + `fccmp`.
    CmpF64And {
        op1: CmpOpF64,
        lhs1: String,
        rhs1: String,
        op2: CmpOpF64,
        lhs2: String,
        rhs2: String,
    },
    BitTest { var: String, bit: u32, is_zero: bool },
}

#[derive(Debug, Clone)]
pub(super) enum FusedInst {
    /// `madd`/`msub`: dst = acc ± (ma * mb)
    Madd { is_sub: bool, ma: String, mb: String, acc: String },
    /// Shifted-register add/sub: dst = base ± (shifted_var << / >> amount)
    ShiftedAddSub { is_sub: bool, base: String, shifted: String, shift_type: u32, amount: u32 },
    /// `orr x, x, y, lsl/lsr/asr #amt`
    ShiftedOrr { base: String, shifted: String, shift_type: u32, amount: u32 },
    /// `tst var, #(1<<bit); cset dst, eq/ne`
    BitTestSet { var: String, bit: u32, is_zero: bool },
    /// Fused `select.i64`
    Select {
        cond_src: SelectCond,
        mode: SelectMode,
    },
    /// Fused `select.f32` with local `cmp`/`fcmp`
    SelectF32 {
        cond_src: SelectCond,
        then_var: String,
        else_var: String,
    },
    /// Fused `select.f64` with local `cmp`/`fcmp`
    SelectF64 {
        cond_src: SelectCond,
        then_var: String,
        else_var: String,
    },
}

#[derive(Debug, Clone)]
pub(super) enum SelectCond {
    Reg(String),
    Fused(FusedCond),
}

#[derive(Debug, Clone)]
pub(super) enum SelectMode {
    /// `select %c, 1, 0` -> bool value directly (`cset` or `mov`)
    BoolToInt,
    /// `csinc dst, keep_var, inc_base, cond` (invert flips cond)
    Csinc { keep_var: String, inc_base: String, invert: bool },
    /// Standard `csel dst, then_var, else_var, cond`
    Csel { then_var: String, else_var: String },
}

#[derive(Debug, Clone)]
struct LiveInterval {
    var: String,
    start: usize,
    end: usize,
    /// Per-block disjoint live segments `[s, e]` (preserves lifetime holes across sibling blocks).
    segs: Vec<(usize, usize)>,
    crosses_call: bool,
    hint_reg: Option<u32>,
}

fn segments_interfere(a: &[(usize, usize)], b: &[(usize, usize)]) -> bool {
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        let (s1, e1) = a[i];
        let (s2, e2) = b[j];
        if s1 < e2 && s2 < e1 {
            return true;
        }
        if e1 <= e2 {
            i += 1;
        } else {
            j += 1;
        }
    }
    false
}

pub(super) struct FunctionAnalysis {
    pub(super) elided_consts: HashMap<String, i64>,
    pub(super) const_i64_map: HashMap<String, i64>,
    pub(super) const_f32_map: HashMap<String, u32>,
    pub(super) const_f64_map: HashMap<String, u64>,
    /// Instructions completely absorbed into a consumer instruction/terminator.
    pub(super) elided_insts: HashSet<(usize, usize)>,
    /// Replacement fused lowering for specific `(bidx, iidx)`.
    pub(super) fused_insts: HashMap<(usize, usize), FusedInst>,
    /// Fused condition for block `bidx`'s `Cbr` terminator.
    pub(super) fused_cbr: HashMap<usize, FusedCond>,
    pub(super) locs: HashMap<String, Loc>,
    pub(super) used_callee_saved: Vec<u32>,
    pub(super) used_callee_vregs: Vec<u32>,
    pub(super) spill_slots: usize,
    pub(super) vspill_slots: usize,
    pub(super) is_leaf: bool,
    pub(super) allow_tbz: bool,
}

pub(super) fn analyze_and_allocate(
    f: &Function,
    fn_plan: &AbiFnPlan,
    debug_checks: bool,
) -> FunctionAnalysis {
    // 1. Collect const_i64, const_f32 & const_f64 definitions and global use counts.
    let mut const_i64_map: HashMap<String, i64> = HashMap::new();
    let mut const_f32_map: HashMap<String, u32> = HashMap::new();
    let mut const_f64_map: HashMap<String, u64> = HashMap::new();
    let mut use_counts: HashMap<String, usize> = HashMap::new();
    for b in &f.blocks {
        for inst in &b.insts {
            match &inst.kind {
                InstKind::ConstI64 { dst, val } => {
                    const_i64_map.insert(dst.clone(), *val);
                }
                InstKind::ConstF32 { dst, bits } => {
                    const_f32_map.insert(dst.clone(), *bits);
                }
                InstKind::ConstF64 { dst, bits } => {
                    const_f64_map.insert(dst.clone(), *bits);
                }
                _ => {}
            }
            visit_inst_uses(&inst.kind, |v| {
                *use_counts.entry(v.to_string()).or_insert(0) += 1;
            });
        }
        if let Some(ref term) = b.term {
            visit_term_uses(&term.kind, |v| {
                *use_counts.entry(v.to_string()).or_insert(0) += 1;
            });
        }
    }

    let mut elided_insts: HashSet<(usize, usize)> = HashSet::new();
    let mut elided_vars: HashSet<String> = HashSet::new();
    let mut fused_insts: HashMap<(usize, usize), FusedInst> = HashMap::new();
    let mut fused_cbr: HashMap<usize, FusedCond> = HashMap::new();

    // 2. Per-block intra-block pattern fusion (safe because SSA values are immutable).
    for (bidx, b) in f.blocks.iter().enumerate() {
        // Map var -> inst index inside this block for fast local lookup.
        let mut local_def_idx: HashMap<&str, usize> = HashMap::new();
        for (iidx, inst) in b.insts.iter().enumerate() {
            if let Some(d) = inst_dst(&inst.kind) {
                local_def_idx.insert(d, iidx);
            }
        }

        // Helper: detect if `var` is a single-use local `and.i64 %x, #(1<<bit)`.
        let match_local_bit_and =
            |var: &str, elided: &HashSet<(usize, usize)>| -> Option<(usize, String, u32)> {
                let &idx = local_def_idx.get(var)?;
                if elided.contains(&(bidx, idx)) || use_counts.get(var).copied() != Some(1) {
                    return None;
                }
                if let InstKind::BinI64 { op: BinOpI64::And, lhs, rhs, .. } = &b.insts[idx].kind {
                    if let Some(bit) = const_i64_map.get(rhs).and_then(|&v| single_bit_index(v)) {
                        return Some((idx, lhs.clone(), bit));
                    }
                    if let Some(bit) = const_i64_map.get(lhs).and_then(|&v| single_bit_index(v)) {
                        return Some((idx, rhs.clone(), bit));
                    }
                }
                None
            };

        // Helper: detect if `var` is a single-use local `CmpI64` (optionally wrapping a bit-test).
        let match_local_cmp =
            |var: &str, elided: &HashSet<(usize, usize)>| -> Option<(usize, Option<usize>, FusedCond)> {
                let &cidx = local_def_idx.get(var)?;
                if elided.contains(&(bidx, cidx)) || use_counts.get(var).copied() != Some(1) {
                    return None;
                }
                if let InstKind::CmpI64 { op, lhs, rhs, .. } = &b.insts[cidx].kind {
                    if matches!(op, CmpOpI64::Eq | CmpOpI64::Ne) {
                        let is_zero = *op == CmpOpI64::Eq;
                        if const_i64_map.get(rhs) == Some(&0) {
                            if let Some((aidx, x, bit)) = match_local_bit_and(lhs, elided) {
                                return Some((
                                    cidx,
                                    Some(aidx),
                                    FusedCond::BitTest { var: x, bit, is_zero },
                                ));
                            }
                        } else if const_i64_map.get(lhs) == Some(&0) {
                            if let Some((aidx, x, bit)) = match_local_bit_and(rhs, elided) {
                                return Some((
                                    cidx,
                                    Some(aidx),
                                    FusedCond::BitTest { var: x, bit, is_zero },
                                ));
                            }
                        }
                    }
                    return Some((
                        cidx,
                        None,
                        FusedCond::Cmp {
                            op: *op,
                            lhs: lhs.clone(),
                            rhs: rhs.clone(),
                        },
                    ));
                }
                if let InstKind::CmpF32 { op, lhs, rhs, .. } = &b.insts[cidx].kind {
                    return Some((
                        cidx,
                        None,
                        FusedCond::CmpF32 {
                            op: *op,
                            lhs: lhs.clone(),
                            rhs: rhs.clone(),
                        },
                    ));
                }
                if let InstKind::CmpF64 { op, lhs, rhs, .. } = &b.insts[cidx].kind {
                    return Some((
                        cidx,
                        None,
                        FusedCond::CmpF64 {
                            op: *op,
                            lhs: lhs.clone(),
                            rhs: rhs.clone(),
                        },
                    ));
                }
                None
            };

        // (a) Fuse Cbr with local single-use CmpI64 (and nested bit-test `and`).
        if let Some(Terminator { kind: TerminatorKind::Cbr { cond, .. }, .. }) = &b.term {
            if let Some((cidx, and_opt, fcond)) = match_local_cmp(cond, &elided_insts) {
                elided_insts.insert((bidx, cidx));
                elided_vars.insert(cond.clone());
                if let Some(aidx) = and_opt {
                    elided_insts.insert((bidx, aidx));
                    if let Some(adst) = inst_dst(&b.insts[aidx].kind) {
                        elided_vars.insert(adst.to_string());
                    }
                }
                fused_cbr.insert(bidx, fcond);
            }
        }

        // (b) Fuse instructions in reverse order so consumers claim producers cleanly.
        for iidx in (0..b.insts.len()).rev() {
            if elided_insts.contains(&(bidx, iidx)) {
                continue;
            }
            match &b.insts[iidx].kind {
                InstKind::SelectI64 { cond, then_val, else_val, .. } => {
                    // Check if cond is a local single-use CmpI64 (or bit-test).
                    let cond_src =
                        if let Some((cidx, and_opt, fcond)) = match_local_cmp(cond, &elided_insts) {
                            elided_insts.insert((bidx, cidx));
                            elided_vars.insert(cond.clone());
                            if let Some(aidx) = and_opt {
                                elided_insts.insert((bidx, aidx));
                                if let Some(adst) = inst_dst(&b.insts[aidx].kind) {
                                    elided_vars.insert(adst.to_string());
                                }
                            }
                            SelectCond::Fused(fcond)
                        } else {
                            SelectCond::Reg(cond.clone())
                        };

                    // Check BoolToInt: select %c, 1, 0
                    if const_i64_map.get(then_val) == Some(&1)
                        && const_i64_map.get(else_val) == Some(&0)
                    {
                        fused_insts.insert(
                            (bidx, iidx),
                            FusedInst::Select {
                                cond_src,
                                mode: SelectMode::BoolToInt,
                            },
                        );
                        continue;
                    }

                    // Check CSINC: select %c, %then, (%base + 1)  OR  select %c, (%base + 1), %else
                    let match_add1 =
                        |v: &str, elided: &HashSet<(usize, usize)>| -> Option<(usize, String)> {
                            let &idx = local_def_idx.get(v)?;
                            if elided.contains(&(bidx, idx)) || use_counts.get(v).copied() != Some(1) {
                                return None;
                            }
                            if let InstKind::BinI64 { op: BinOpI64::Add, lhs, rhs, .. } =
                                &b.insts[idx].kind
                            {
                                if const_i64_map.get(rhs) == Some(&1) {
                                    return Some((idx, lhs.clone()));
                                }
                                if const_i64_map.get(lhs) == Some(&1) {
                                    return Some((idx, rhs.clone()));
                                }
                            }
                            None
                        };

                    if let Some((add_idx, base)) = match_add1(else_val, &elided_insts) {
                        elided_insts.insert((bidx, add_idx));
                        elided_vars.insert(else_val.clone());
                        fused_insts.insert(
                            (bidx, iidx),
                            FusedInst::Select {
                                cond_src,
                                mode: SelectMode::Csinc {
                                    keep_var: then_val.clone(),
                                    inc_base: base,
                                    invert: false,
                                },
                            },
                        );
                    } else if let Some((add_idx, base)) = match_add1(then_val, &elided_insts) {
                        elided_insts.insert((bidx, add_idx));
                        elided_vars.insert(then_val.clone());
                        fused_insts.insert(
                            (bidx, iidx),
                            FusedInst::Select {
                                cond_src,
                                mode: SelectMode::Csinc {
                                    keep_var: else_val.clone(),
                                    inc_base: base,
                                    invert: true,
                                },
                            },
                        );
                    } else if matches!(cond_src, SelectCond::Fused(_)) {
                        fused_insts.insert(
                            (bidx, iidx),
                            FusedInst::Select {
                                cond_src,
                                mode: SelectMode::Csel {
                                    then_var: then_val.clone(),
                                    else_var: else_val.clone(),
                                },
                            },
                        );
                    }
                }
                InstKind::SelectF32 { cond, then_val, else_val, .. } => {
                    if let Some((cidx, and_opt, fcond)) = match_local_cmp(cond, &elided_insts) {
                        elided_insts.insert((bidx, cidx));
                        elided_vars.insert(cond.clone());
                        if let Some(aidx) = and_opt {
                            elided_insts.insert((bidx, aidx));
                            if let Some(adst) = inst_dst(&b.insts[aidx].kind) {
                                elided_vars.insert(adst.to_string());
                            }
                        }
                        fused_insts.insert(
                            (bidx, iidx),
                            FusedInst::SelectF32 {
                                cond_src: SelectCond::Fused(fcond),
                                then_var: then_val.clone(),
                                else_var: else_val.clone(),
                            },
                        );
                    }
                }
                InstKind::SelectF64 { cond, then_val, else_val, .. } => {
                    if let Some((cidx, and_opt, fcond)) = match_local_cmp(cond, &elided_insts) {
                        elided_insts.insert((bidx, cidx));
                        elided_vars.insert(cond.clone());
                        if let Some(aidx) = and_opt {
                            elided_insts.insert((bidx, aidx));
                            if let Some(adst) = inst_dst(&b.insts[aidx].kind) {
                                elided_vars.insert(adst.to_string());
                            }
                        }
                        fused_insts.insert(
                            (bidx, iidx),
                            FusedInst::SelectF64 {
                                cond_src: SelectCond::Fused(fcond),
                                then_var: then_val.clone(),
                                else_var: else_val.clone(),
                            },
                        );
                    } else if let Some(&aidx) = local_def_idx.get(cond.as_str()) {
                        if !elided_insts.contains(&(bidx, aidx))
                            && use_counts.get(cond.as_str()).copied() == Some(1)
                        {
                            if let InstKind::BinBool {
                                op: BoolBinOp::And,
                                lhs: c1,
                                rhs: c2,
                                ..
                            } = &b.insts[aidx].kind
                            {
                                if c1 != c2 {
                                    if let (Some(&i1), Some(&i2)) =
                                        (local_def_idx.get(c1.as_str()), local_def_idx.get(c2.as_str()))
                                    {
                                        if !elided_insts.contains(&(bidx, i1))
                                            && !elided_insts.contains(&(bidx, i2))
                                            && use_counts.get(c1.as_str()).copied() == Some(1)
                                            && use_counts.get(c2.as_str()).copied() == Some(1)
                                        {
                                            if let (
                                                InstKind::CmpF64 { op: op1, lhs: l1, rhs: r1, .. },
                                                InstKind::CmpF64 { op: op2, lhs: l2, rhs: r2, .. },
                                            ) = (&b.insts[i1].kind, &b.insts[i2].kind)
                                            {
                                                elided_insts.insert((bidx, aidx));
                                                elided_insts.insert((bidx, i1));
                                                elided_insts.insert((bidx, i2));
                                                elided_vars.insert(cond.clone());
                                                elided_vars.insert(c1.clone());
                                                elided_vars.insert(c2.clone());
                                                fused_insts.insert(
                                                    (bidx, iidx),
                                                    FusedInst::SelectF64 {
                                                        cond_src: SelectCond::Fused(
                                                            FusedCond::CmpF64And {
                                                                op1: *op1,
                                                                lhs1: l1.clone(),
                                                                rhs1: r1.clone(),
                                                                op2: *op2,
                                                                lhs2: l2.clone(),
                                                                rhs2: r2.clone(),
                                                            },
                                                        ),
                                                        then_var: then_val.clone(),
                                                        else_var: else_val.clone(),
                                                    },
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                InstKind::CmpI64 { op, lhs, rhs, .. }
                    if matches!(op, CmpOpI64::Eq | CmpOpI64::Ne) =>
                {
                    let is_zero = *op == CmpOpI64::Eq;
                    if const_i64_map.get(rhs) == Some(&0) {
                        if let Some((aidx, x, bit)) = match_local_bit_and(lhs, &elided_insts) {
                            elided_insts.insert((bidx, aidx));
                            elided_vars.insert(lhs.clone());
                            fused_insts.insert(
                                (bidx, iidx),
                                FusedInst::BitTestSet { var: x, bit, is_zero },
                            );
                        }
                    } else if const_i64_map.get(lhs) == Some(&0) {
                        if let Some((aidx, x, bit)) = match_local_bit_and(rhs, &elided_insts) {
                            elided_insts.insert((bidx, aidx));
                            elided_vars.insert(rhs.clone());
                            fused_insts.insert(
                                (bidx, iidx),
                                FusedInst::BitTestSet { var: x, bit, is_zero },
                            );
                        }
                    }
                }
                InstKind::BinI64 {
                    op: op @ (BinOpI64::Add | BinOpI64::Sub | BinOpI64::Or),
                    lhs,
                    rhs,
                    ..
                } => {
                    let is_sub = *op == BinOpI64::Sub;
                    let is_or = *op == BinOpI64::Or;
                    // Helper: detect single-use local Mul (excluding strength-reduced small constants)
                    let match_mul = |v: &str, elided: &HashSet<(usize, usize)>| -> Option<(usize, String, String)> {
                        let &idx = local_def_idx.get(v)?;
                        if elided.contains(&(bidx, idx)) || use_counts.get(v).copied() != Some(1) {
                            return None;
                        }
                        if let InstKind::BinI64 { op: BinOpI64::Mul, lhs: ma, rhs: mb, .. } =
                            &b.insts[idx].kind
                        {
                            // Keep small-const mul (3/5/9) as 1-cycle shifted add instead of 3-cycle madd.
                            if const_i64_map.get(mb).and_then(|&c| small_mul_add_shift(c)).is_some()
                                || const_i64_map.get(ma).and_then(|&c| small_mul_add_shift(c)).is_some()
                            {
                                return None;
                            }
                            return Some((idx, ma.clone(), mb.clone()));
                        }
                        None
                    };
                    // Helper: detect single-use local Shl/Shr by constant
                    let match_shift = |v: &str, elided: &HashSet<(usize, usize)>| -> Option<(usize, String, u32, u32)> {
                        let &idx = local_def_idx.get(v)?;
                        if elided.contains(&(bidx, idx)) || use_counts.get(v).copied() != Some(1) {
                            return None;
                        }
                        if let InstKind::BinI64 {
                            op: sop @ (BinOpI64::Shl | BinOpI64::Shr | BinOpI64::UShr),
                            lhs: sx,
                            rhs: sk,
                            ..
                        } = &b.insts[idx].kind
                        {
                            if let Some(&k) = const_i64_map.get(sk) {
                                let amt = (k & 63) as u32;
                                if amt > 0 {
                                    let st = match *sop {
                                        BinOpI64::Shr => SHIFT_ASR,
                                        BinOpI64::UShr => SHIFT_LSR,
                                        _ => SHIFT_LSL,
                                    };
                                    return Some((idx, sx.clone(), st, amt));
                                }
                            }
                        }
                        None
                    };

                    // First try shifted-register add/sub/orr (1 cycle, saves 1 instruction!)
                    if let Some((sidx, sx, st, amt)) = match_shift(rhs, &elided_insts) {
                        if lhs != rhs {
                            elided_insts.insert((bidx, sidx));
                            elided_vars.insert(rhs.clone());
                            let fi = if is_or {
                                FusedInst::ShiftedOrr {
                                    base: lhs.clone(),
                                    shifted: sx,
                                    shift_type: st,
                                    amount: amt,
                                }
                            } else {
                                FusedInst::ShiftedAddSub {
                                    is_sub,
                                    base: lhs.clone(),
                                    shifted: sx,
                                    shift_type: st,
                                    amount: amt,
                                }
                            };
                            fused_insts.insert((bidx, iidx), fi);
                            continue;
                        }
                    }
                    if !is_sub {
                        if let Some((sidx, sx, st, amt)) = match_shift(lhs, &elided_insts) {
                            if lhs != rhs {
                                elided_insts.insert((bidx, sidx));
                                elided_vars.insert(lhs.clone());
                                let fi = if is_or {
                                    FusedInst::ShiftedOrr {
                                        base: rhs.clone(),
                                        shifted: sx,
                                        shift_type: st,
                                        amount: amt,
                                    }
                                } else {
                                    FusedInst::ShiftedAddSub {
                                        is_sub: false,
                                        base: rhs.clone(),
                                        shifted: sx,
                                        shift_type: st,
                                        amount: amt,
                                    }
                                };
                                fused_insts.insert((bidx, iidx), fi);
                                continue;
                            }
                        }
                    }
                    if is_or {
                        continue;
                    }

                    // Next try MADD / MSUB (only when accumulator is not an immediate better done as add_imm)
                    if let Some((midx, ma, mb)) = match_mul(rhs, &elided_insts) {
                        if lhs != rhs {
                            elided_insts.insert((bidx, midx));
                            elided_vars.insert(rhs.clone());
                            fused_insts.insert(
                                (bidx, iidx),
                                FusedInst::Madd { is_sub, ma, mb, acc: lhs.clone() },
                            );
                            continue;
                        }
                    }
                    if !is_sub {
                        if let Some((midx, ma, mb)) = match_mul(lhs, &elided_insts) {
                            if lhs != rhs
                                && const_i64_map
                                    .get(rhs)
                                    .and_then(|&v| encode_signed_imm12(v))
                                    .is_none()
                            {
                                elided_insts.insert((bidx, midx));
                                elided_vars.insert(lhs.clone());
                                fused_insts.insert(
                                    (bidx, iidx),
                                    FusedInst::Madd { is_sub: false, ma, mb, acc: rhs.clone() },
                                );
                                continue;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 3. Identify ConstI64 variables whose EVERY remaining use is absorbed into an immediate.
    let mut non_imm_const_uses: HashSet<String> = HashSet::new();
    let record_fcond_uses = |fc: &FusedCond, out: &mut HashSet<String>| match fc {
        FusedCond::BitTest { var, .. } => {
            out.insert(var.clone());
        }
        FusedCond::Cmp { lhs, rhs, .. } => {
            let r_ok = const_i64_map.get(rhs).and_then(|&v| encode_signed_imm12(v)).is_some();
            let l_ok = const_i64_map.get(lhs).and_then(|&v| encode_signed_imm12(v)).is_some();
            if r_ok {
                out.insert(lhs.clone());
            } else if l_ok {
                out.insert(rhs.clone());
            } else {
                out.insert(lhs.clone());
                out.insert(rhs.clone());
            }
        }
        FusedCond::CmpF32 { lhs, rhs, .. } | FusedCond::CmpF64 { lhs, rhs, .. } => {
            out.insert(lhs.clone());
            out.insert(rhs.clone());
        }
        FusedCond::CmpF64And { lhs1, rhs1, lhs2, rhs2, .. } => {
            out.insert(lhs1.clone());
            out.insert(rhs1.clone());
            out.insert(lhs2.clone());
            out.insert(rhs2.clone());
        }
    };

    for (bidx, b) in f.blocks.iter().enumerate() {
        for (iidx, inst) in b.insts.iter().enumerate() {
            if elided_insts.contains(&(bidx, iidx)) {
                continue;
            }
            if let Some(fi) = fused_insts.get(&(bidx, iidx)) {
                match fi {
                    FusedInst::Madd { ma, mb, acc, .. } => {
                        non_imm_const_uses.insert(ma.clone());
                        non_imm_const_uses.insert(mb.clone());
                        non_imm_const_uses.insert(acc.clone());
                    }
                    FusedInst::ShiftedAddSub { base, shifted, .. }
                    | FusedInst::ShiftedOrr { base, shifted, .. } => {
                        non_imm_const_uses.insert(base.clone());
                        non_imm_const_uses.insert(shifted.clone());
                    }
                    FusedInst::BitTestSet { var, .. } => {
                        non_imm_const_uses.insert(var.clone());
                    }
                    FusedInst::Select { cond_src, mode } => {
                        match cond_src {
                            SelectCond::Reg(c) => {
                                non_imm_const_uses.insert(c.clone());
                            }
                            SelectCond::Fused(fc) => record_fcond_uses(fc, &mut non_imm_const_uses),
                        }
                        match mode {
                            SelectMode::BoolToInt => {}
                            SelectMode::Csinc { keep_var, inc_base, .. } => {
                                non_imm_const_uses.insert(keep_var.clone());
                                non_imm_const_uses.insert(inc_base.clone());
                            }
                            SelectMode::Csel { then_var, else_var } => {
                                non_imm_const_uses.insert(then_var.clone());
                                non_imm_const_uses.insert(else_var.clone());
                            }
                        }
                    }
                    FusedInst::SelectF32 { cond_src, then_var, else_var }
                    | FusedInst::SelectF64 { cond_src, then_var, else_var } => {
                        match cond_src {
                            SelectCond::Reg(c) => {
                                non_imm_const_uses.insert(c.clone());
                            }
                            SelectCond::Fused(fc) => record_fcond_uses(fc, &mut non_imm_const_uses),
                        }
                        non_imm_const_uses.insert(then_var.clone());
                        non_imm_const_uses.insert(else_var.clone());
                    }
                }
                continue;
            }

            match &inst.kind {
                InstKind::BinI64 { op, lhs, rhs, .. } => match op {
                    BinOpI64::Add => {
                        let r_ok =
                            const_i64_map.get(rhs).and_then(|&v| encode_signed_imm12(v)).is_some();
                        let l_ok =
                            const_i64_map.get(lhs).and_then(|&v| encode_signed_imm12(v)).is_some();
                        if r_ok {
                            non_imm_const_uses.insert(lhs.clone());
                        } else if l_ok {
                            non_imm_const_uses.insert(rhs.clone());
                        } else {
                            non_imm_const_uses.insert(lhs.clone());
                            non_imm_const_uses.insert(rhs.clone());
                        }
                    }
                    BinOpI64::Or => {
                        let r_ok = const_i64_map
                            .get(rhs)
                            .and_then(|&v| encode_bitmask_imm64(v as u64))
                            .is_some();
                        let l_ok = const_i64_map
                            .get(lhs)
                            .and_then(|&v| encode_bitmask_imm64(v as u64))
                            .is_some();
                        if r_ok {
                            non_imm_const_uses.insert(lhs.clone());
                        } else if l_ok {
                            non_imm_const_uses.insert(rhs.clone());
                        } else {
                            non_imm_const_uses.insert(lhs.clone());
                            non_imm_const_uses.insert(rhs.clone());
                        }
                    }
                    BinOpI64::Sub => {
                        non_imm_const_uses.insert(lhs.clone());
                        let r_ok =
                            const_i64_map.get(rhs).and_then(|&v| encode_signed_imm12(v)).is_some();
                        if !r_ok {
                            non_imm_const_uses.insert(rhs.clone());
                        }
                    }
                    BinOpI64::Mul => {
                        if const_i64_map.get(rhs).and_then(|&c| small_mul_add_shift(c)).is_some() {
                            non_imm_const_uses.insert(lhs.clone());
                        } else if const_i64_map
                            .get(lhs)
                            .and_then(|&c| small_mul_add_shift(c))
                            .is_some()
                        {
                            non_imm_const_uses.insert(rhs.clone());
                        } else {
                            non_imm_const_uses.insert(lhs.clone());
                            non_imm_const_uses.insert(rhs.clone());
                        }
                    }
                    BinOpI64::Shl | BinOpI64::Shr | BinOpI64::UShr => {
                        non_imm_const_uses.insert(lhs.clone());
                        if !const_i64_map.contains_key(rhs) {
                            non_imm_const_uses.insert(rhs.clone());
                        }
                    }
                    _ => {
                        non_imm_const_uses.insert(lhs.clone());
                        non_imm_const_uses.insert(rhs.clone());
                    }
                },
                InstKind::CmpI64 { lhs, rhs, .. } => {
                    let r_ok =
                        const_i64_map.get(rhs).and_then(|&v| encode_signed_imm12(v)).is_some();
                    let l_ok =
                        const_i64_map.get(lhs).and_then(|&v| encode_signed_imm12(v)).is_some();
                    if r_ok {
                        non_imm_const_uses.insert(lhs.clone());
                    } else if l_ok {
                        non_imm_const_uses.insert(rhs.clone());
                    } else {
                        non_imm_const_uses.insert(lhs.clone());
                        non_imm_const_uses.insert(rhs.clone());
                    }
                }
                InstKind::MemLoadU8 { base, off, .. } | InstKind::MemLoadI8 { base, off, .. } => {
                    non_imm_const_uses.insert(base.clone());
                    let off_imm =
                        const_i64_map.get(off).map(|&v| (0..=4095).contains(&v)).unwrap_or(false);
                    if !off_imm {
                        non_imm_const_uses.insert(off.clone());
                    }
                }
                InstKind::MemStoreU8 { base, off, val } => {
                    non_imm_const_uses.insert(base.clone());
                    non_imm_const_uses.insert(val.clone());
                    let off_imm =
                        const_i64_map.get(off).map(|&v| (0..=4095).contains(&v)).unwrap_or(false);
                    if !off_imm {
                        non_imm_const_uses.insert(off.clone());
                    }
                }
                InstKind::MemLoadU16 { base, off, .. } | InstKind::MemLoadI16 { base, off, .. } => {
                    non_imm_const_uses.insert(base.clone());
                    let off_imm = const_i64_map
                        .get(off)
                        .map(|&v| v >= 0 && v <= 8190 && (v & 1) == 0)
                        .unwrap_or(false);
                    if !off_imm {
                        non_imm_const_uses.insert(off.clone());
                    }
                }
                InstKind::MemStoreU16 { base, off, val } => {
                    non_imm_const_uses.insert(base.clone());
                    non_imm_const_uses.insert(val.clone());
                    let off_imm = const_i64_map
                        .get(off)
                        .map(|&v| v >= 0 && v <= 8190 && (v & 1) == 0)
                        .unwrap_or(false);
                    if !off_imm {
                        non_imm_const_uses.insert(off.clone());
                    }
                }
                InstKind::MemLoadU32 { base, off, .. }
                | InstKind::MemLoadI32 { base, off, .. }
                | InstKind::MemLoadF32 { base, off, .. } => {
                    non_imm_const_uses.insert(base.clone());
                    let off_imm = const_i64_map
                        .get(off)
                        .map(|&v| v >= 0 && v <= 16380 && (v & 3) == 0)
                        .unwrap_or(false);
                    if !off_imm {
                        non_imm_const_uses.insert(off.clone());
                    }
                }
                InstKind::MemStoreU32 { base, off, val }
                | InstKind::MemStoreF32 { base, off, val } => {
                    non_imm_const_uses.insert(base.clone());
                    non_imm_const_uses.insert(val.clone());
                    let off_imm = const_i64_map
                        .get(off)
                        .map(|&v| v >= 0 && v <= 16380 && (v & 3) == 0)
                        .unwrap_or(false);
                    if !off_imm {
                        non_imm_const_uses.insert(off.clone());
                    }
                }
                InstKind::MemLoadI64 { base, off, .. } | InstKind::MemLoadF64 { base, off, .. } => {
                    non_imm_const_uses.insert(base.clone());
                    let off_imm = const_i64_map
                        .get(off)
                        .map(|&v| v >= 0 && v <= 32760 && (v & 7) == 0)
                        .unwrap_or(false);
                    if !off_imm {
                        non_imm_const_uses.insert(off.clone());
                    }
                }
                InstKind::MemStoreI64 { base, off, val } | InstKind::MemStoreF64 { base, off, val } => {
                    non_imm_const_uses.insert(base.clone());
                    non_imm_const_uses.insert(val.clone());
                    let off_imm = const_i64_map
                        .get(off)
                        .map(|&v| v >= 0 && v <= 32760 && (v & 7) == 0)
                        .unwrap_or(false);
                    if !off_imm {
                        non_imm_const_uses.insert(off.clone());
                    }
                }
                InstKind::V128Load { base, off, .. } => {
                    non_imm_const_uses.insert(base.clone());
                    let off_imm = const_i64_map
                        .get(off)
                        .map(|&v| v >= 0 && v <= 65520 && (v & 15) == 0)
                        .unwrap_or(false);
                    if !off_imm {
                        non_imm_const_uses.insert(off.clone());
                    }
                }
                InstKind::V128Store { base, off, val } => {
                    non_imm_const_uses.insert(base.clone());
                    non_imm_const_uses.insert(val.clone());
                    let off_imm = const_i64_map
                        .get(off)
                        .map(|&v| v >= 0 && v <= 65520 && (v & 15) == 0)
                        .unwrap_or(false);
                    if !off_imm {
                        non_imm_const_uses.insert(off.clone());
                    }
                }
                _ => {
                    visit_inst_uses(&inst.kind, |v| {
                        non_imm_const_uses.insert(v.to_string());
                    });
                }
            }
        }
        if let Some(fc) = fused_cbr.get(&bidx) {
            record_fcond_uses(fc, &mut non_imm_const_uses);
        }
        if let Some(ref term) = b.term {
            visit_term_uses(&term.kind, |v| {
                if !elided_vars.contains(v) {
                    non_imm_const_uses.insert(v.to_string());
                }
            });
        }
    }

    let mut elided_consts: HashMap<String, i64> = HashMap::new();
    for (k, &v) in &const_i64_map {
        if !non_imm_const_uses.contains(k) {
            elided_consts.insert(k.clone(), v);
        }
    }

    let is_skipped_var =
        |v: &str| -> bool { elided_consts.contains_key(v) || elided_vars.contains(v) };

    // Helper: iterate actual register-level uses of an instruction after fusion.
    let visit_effective_inst_uses =
        |bidx: usize, iidx: usize, inst: &Inst, fcb: &mut dyn FnMut(&str)| {
            if elided_insts.contains(&(bidx, iidx)) {
                return;
            }
            if let Some(fi) = fused_insts.get(&(bidx, iidx)) {
                match fi {
                    FusedInst::Madd { ma, mb, acc, .. } => {
                        fcb(ma);
                        fcb(mb);
                        fcb(acc);
                    }
                    FusedInst::ShiftedAddSub { base, shifted, .. }
                    | FusedInst::ShiftedOrr { base, shifted, .. } => {
                        fcb(base);
                        fcb(shifted);
                    }
                    FusedInst::BitTestSet { var, .. } => fcb(var),
                    FusedInst::Select { cond_src, mode } => {
                        match cond_src {
                            SelectCond::Reg(c) => fcb(c),
                            SelectCond::Fused(FusedCond::BitTest { var, .. }) => fcb(var),
                            SelectCond::Fused(FusedCond::Cmp { lhs, rhs, .. })
                            | SelectCond::Fused(FusedCond::CmpF32 { lhs, rhs, .. })
                            | SelectCond::Fused(FusedCond::CmpF64 { lhs, rhs, .. }) => {
                                fcb(lhs);
                                fcb(rhs);
                            }
                            SelectCond::Fused(FusedCond::CmpF64And {
                                lhs1,
                                rhs1,
                                lhs2,
                                rhs2,
                                ..
                            }) => {
                                fcb(lhs1);
                                fcb(rhs1);
                                fcb(lhs2);
                                fcb(rhs2);
                            }
                        }
                        match mode {
                            SelectMode::BoolToInt => {}
                            SelectMode::Csinc { keep_var, inc_base, .. } => {
                                fcb(keep_var);
                                fcb(inc_base);
                            }
                            SelectMode::Csel { then_var, else_var } => {
                                fcb(then_var);
                                fcb(else_var);
                            }
                        }
                    }
                    FusedInst::SelectF32 { cond_src, then_var, else_var }
                    | FusedInst::SelectF64 { cond_src, then_var, else_var } => {
                        match cond_src {
                            SelectCond::Reg(c) => fcb(c),
                            SelectCond::Fused(FusedCond::BitTest { var, .. }) => fcb(var),
                            SelectCond::Fused(FusedCond::Cmp { lhs, rhs, .. })
                            | SelectCond::Fused(FusedCond::CmpF32 { lhs, rhs, .. })
                            | SelectCond::Fused(FusedCond::CmpF64 { lhs, rhs, .. }) => {
                                fcb(lhs);
                                fcb(rhs);
                            }
                            SelectCond::Fused(FusedCond::CmpF64And {
                                lhs1,
                                rhs1,
                                lhs2,
                                rhs2,
                                ..
                            }) => {
                                fcb(lhs1);
                                fcb(rhs1);
                                fcb(lhs2);
                                fcb(rhs2);
                            }
                        }
                        fcb(then_var);
                        fcb(else_var);
                    }
                }
            } else {
                visit_inst_uses(&inst.kind, fcb);
            }
        };

    // 4. Assign linear program positions & detect leaf/call points.
    let n_blks = f.blocks.len();
    let mut blk_start = vec![0usize; n_blks];
    let mut blk_term = vec![0usize; n_blks];
    let mut blk_end = vec![0usize; n_blks];
    let mut inst_pos: Vec<Vec<usize>> = Vec::with_capacity(n_blks);
    let mut call_clobber_points: Vec<usize> = Vec::new();
    let mut is_leaf = true;

    let mut cursor = 2usize;
    for (bidx, b) in f.blocks.iter().enumerate() {
        blk_start[bidx] = cursor;
        cursor += 2;
        let mut ipos = Vec::with_capacity(b.insts.len());
        for inst in &b.insts {
            let p = cursor;
            ipos.push(p);
            if matches!(
                inst.kind,
                InstKind::Call { .. }
                    | InstKind::CallVoid { .. }
                    | InstKind::CallSret { .. }
                    | InstKind::CallPtr { .. }
                    | InstKind::CallPtrVoid { .. }
                    | InstKind::CallPtrSret { .. }
                    | InstKind::MemAlloc { .. }
                    | InstKind::MemFree { .. }
                    | InstKind::MemCstrLen { .. }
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
            ) {
                is_leaf = false;
                call_clobber_points.push(p + 1);
            }
            cursor += 2;
        }
        inst_pos.push(ipos);
        blk_term[bidx] = cursor;
        cursor += 2;
        blk_end[bidx] = cursor;
        cursor += 2;
    }

    // 5. Backward CFG Liveness analysis.
    let label_to_idx: HashMap<&str, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.as_str(), i))
        .collect();

    let mut blk_use: Vec<HashSet<String>> = vec![HashSet::new(); n_blks];
    let mut blk_def: Vec<HashSet<String>> = vec![HashSet::new(); n_blks];
    let mut blk_succs: Vec<Vec<usize>> = vec![Vec::new(); n_blks];

    for (bidx, b) in f.blocks.iter().enumerate() {
        for p in &b.params {
            if !is_skipped_var(&p.name) {
                blk_def[bidx].insert(p.name.clone());
            }
        }
        for (iidx, inst) in b.insts.iter().enumerate() {
            visit_effective_inst_uses(bidx, iidx, inst, &mut |v| {
                if !is_skipped_var(v) && !blk_def[bidx].contains(v) {
                    blk_use[bidx].insert(v.to_string());
                }
            });
            if !elided_insts.contains(&(bidx, iidx)) {
                if let Some(dst) = inst_dst(&inst.kind) {
                    if !is_skipped_var(dst) {
                        blk_def[bidx].insert(dst.to_string());
                    }
                }
            }
        }
        if let Some(fc) = fused_cbr.get(&bidx) {
            let mut add_use = |v: &str| {
                if !is_skipped_var(v) && !blk_def[bidx].contains(v) {
                    blk_use[bidx].insert(v.to_string());
                }
            };
            match fc {
                FusedCond::BitTest { var, .. } => add_use(var),
                FusedCond::Cmp { lhs, rhs, .. }
                | FusedCond::CmpF32 { lhs, rhs, .. }
                | FusedCond::CmpF64 { lhs, rhs, .. } => {
                    add_use(lhs);
                    add_use(rhs);
                }
                FusedCond::CmpF64And { lhs1, rhs1, lhs2, rhs2, .. } => {
                    add_use(lhs1);
                    add_use(rhs1);
                    add_use(lhs2);
                    add_use(rhs2);
                }
            }
        }
        if let Some(ref term) = b.term {
            visit_term_uses(&term.kind, |v| {
                if !is_skipped_var(v) && !blk_def[bidx].contains(v) {
                    blk_use[bidx].insert(v.to_string());
                }
            });
            if debug_checks
                && matches!(term.kind, TerminatorKind::RetI64(_) | TerminatorKind::RetBool(_))
            {
                for c in &f.post {
                    for atom in [&c.lhs, &c.rhs] {
                        if let ContractAtom::Var(v) = atom {
                            if v != "ret" && !is_skipped_var(v) && !blk_def[bidx].contains(v) {
                                blk_use[bidx].insert(v.clone());
                            }
                        }
                    }
                }
            }
            match &term.kind {
                TerminatorKind::Br(tgt) => {
                    if let Some(&si) = label_to_idx.get(tgt.label.as_str()) {
                        blk_succs[bidx].push(si);
                    }
                }
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    if let Some(&ti) = label_to_idx.get(then_target.label.as_str()) {
                        blk_succs[bidx].push(ti);
                    }
                    if let Some(&ei) = label_to_idx.get(else_target.label.as_str()) {
                        blk_succs[bidx].push(ei);
                    }
                }
                _ => {}
            }
        }
    }

    let mut live_in: Vec<HashSet<String>> = vec![HashSet::new(); n_blks];
    let mut live_out: Vec<HashSet<String>> = vec![HashSet::new(); n_blks];
    let mut changed = true;
    while changed {
        changed = false;
        for bidx in (0..n_blks).rev() {
            let mut new_out: HashSet<String> = HashSet::new();
            for &si in &blk_succs[bidx] {
                let succ_params: HashSet<&str> =
                    f.blocks[si].params.iter().map(|p| p.name.as_str()).collect();
                for v in &live_in[si] {
                    if !succ_params.contains(v.as_str()) {
                        new_out.insert(v.clone());
                    }
                }
            }
            let mut new_in = blk_use[bidx].clone();
            for v in &new_out {
                if !blk_def[bidx].contains(v) {
                    new_in.insert(v.clone());
                }
            }
            if new_out != live_out[bidx] || new_in != live_in[bidx] {
                live_out[bidx] = new_out;
                live_in[bidx] = new_in;
                changed = true;
            }
        }
    }

    // 6. Build per-block segmented LiveIntervals (preserves lifetime holes across mutually exclusive blocks).
    let mut blk_ranges: HashMap<String, Vec<(usize, usize, usize)>> = HashMap::new(); // var -> vec of (blk_key, s, e)
    let mut record_pt = |blk_key: usize, v: &str, pos: usize| {
        if is_skipped_var(v) {
            return;
        }
        let entry = blk_ranges.entry(v.to_string()).or_default();
        if let Some(last) = entry.last_mut() {
            if last.0 == blk_key {
                last.1 = last.1.min(pos);
                last.2 = last.2.max(pos);
                return;
            }
        }
        if let Some(slot) = entry.iter_mut().find(|x| x.0 == blk_key) {
            slot.1 = slot.1.min(pos);
            slot.2 = slot.2.max(pos);
        } else {
            entry.push((blk_key, pos, pos));
        }
    };

    for p in &f.params {
        record_pt(0, &p.name, 0);
    }
    for (bidx, b) in f.blocks.iter().enumerate() {
        let bk = bidx + 1;
        for p in &b.params {
            record_pt(bk, &p.name, blk_start[bidx]);
        }
        for v in &live_in[bidx] {
            record_pt(bk, v, blk_start[bidx]);
        }
        for (iidx, inst) in b.insts.iter().enumerate() {
            let p = inst_pos[bidx][iidx];
            visit_effective_inst_uses(bidx, iidx, inst, &mut |v| record_pt(bk, v, p));
            // Keep `dst_ptr` live PAST `call_clobber_points` (p + 1) so regalloc places it in a
            // callee-saved reg or spill slot when storing post-call HFA/SmallGpr return values.
            if let InstKind::CallSret { dst_ptr, .. } | InstKind::CallPtrSret { dst_ptr, .. } =
                &inst.kind
            {
                record_pt(bk, dst_ptr, p + 2);
            }
            if !elided_insts.contains(&(bidx, iidx)) {
                if let Some(dst) = inst_dst(&inst.kind) {
                    record_pt(bk, dst, p + 1);
                }
            }
        }
        if let Some(fc) = fused_cbr.get(&bidx) {
            match fc {
                FusedCond::BitTest { var, .. } => record_pt(bk, var, blk_term[bidx]),
                FusedCond::Cmp { lhs, rhs, .. }
                | FusedCond::CmpF32 { lhs, rhs, .. }
                | FusedCond::CmpF64 { lhs, rhs, .. } => {
                    record_pt(bk, lhs, blk_term[bidx]);
                    record_pt(bk, rhs, blk_term[bidx]);
                }
                FusedCond::CmpF64And { lhs1, rhs1, lhs2, rhs2, .. } => {
                    record_pt(bk, lhs1, blk_term[bidx]);
                    record_pt(bk, rhs1, blk_term[bidx]);
                    record_pt(bk, lhs2, blk_term[bidx]);
                    record_pt(bk, rhs2, blk_term[bidx]);
                }
            }
        }
        if let Some(ref term) = b.term {
            visit_term_uses(&term.kind, |v| record_pt(bk, v, blk_term[bidx]));
            if debug_checks
                && matches!(term.kind, TerminatorKind::RetI64(_) | TerminatorKind::RetBool(_))
            {
                for c in &f.post {
                    for atom in [&c.lhs, &c.rhs] {
                        if let ContractAtom::Var(v) = atom {
                            if v != "ret" {
                                record_pt(bk, v, blk_term[bidx]);
                            }
                        }
                    }
                }
            }
        }
        for v in &live_out[bidx] {
            record_pt(bk, v, blk_end[bidx]);
        }
    }

    // Collect v128-, f64-, and f32-typed SSA variables for dual-bank (GPR vs FP/NEON) allocation.
    let mut v128_vars: HashSet<String> = HashSet::new();
    let mut f64_vars: HashSet<String> = HashSet::new();
    let mut f32_vars: HashSet<String> = HashSet::new();
    for p in &f.params {
        match p.ty {
            Type::V128 => {
                v128_vars.insert(p.name.clone());
            }
            Type::F64 => {
                f64_vars.insert(p.name.clone());
            }
            Type::F32 => {
                f32_vars.insert(p.name.clone());
            }
            _ => {}
        }
    }
    for b in &f.blocks {
        for bp in &b.params {
            match bp.ty {
                Type::V128 => {
                    v128_vars.insert(bp.name.clone());
                }
                Type::F64 => {
                    f64_vars.insert(bp.name.clone());
                }
                Type::F32 => {
                    f32_vars.insert(bp.name.clone());
                }
                _ => {}
            }
        }
        for inst in &b.insts {
            if let Some((dst, ty)) = inst_def(&inst.kind) {
                match ty {
                    Type::V128 => {
                        v128_vars.insert(dst.to_string());
                    }
                    Type::F64 => {
                        f64_vars.insert(dst.to_string());
                    }
                    Type::F32 => {
                        f32_vars.insert(dst.to_string());
                    }
                    _ => {}
                }
            }
        }
    }

    // Preference hints & coalescing affinities (using SSOT `sema::abi::AbiFnPlan`).
    let mut hints: HashMap<String, u32> = HashMap::new();
    for (p, ploc) in f.params.iter().zip(fn_plan.params.iter()) {
        match ploc {
            AbiParamLoc::Gpr { reg, .. }
            | AbiParamLoc::FpReg { reg, .. }
            | AbiParamLoc::IndirectGpr { reg, .. } => {
                hints.insert(p.name.clone(), *reg);
            }
            _ => {}
        }
    }
    for b in &f.blocks {
        if let Some(ref term) = b.term {
            match &term.kind {
                TerminatorKind::RetI64(v) | TerminatorKind::RetBool(v) => {
                    hints.entry(v.clone()).or_insert(R0);
                }
                TerminatorKind::RetV128(v) | TerminatorKind::RetF64(v) | TerminatorKind::RetF32(v) => {
                    hints.entry(v.clone()).or_insert(V0);
                }
                _ => {}
            }
        }
    }

    let mut block_param_affinities: HashMap<String, Vec<String>> = HashMap::new();
    for b in &f.blocks {
        if let Some(ref term) = b.term {
            let mut record_tgt = |tgt: &BranchTarget| {
                if let Some(&ti) = label_to_idx.get(tgt.label.as_str()) {
                    for (a, bp) in tgt.args.iter().zip(f.blocks[ti].params.iter()) {
                        block_param_affinities
                            .entry(a.clone())
                            .or_default()
                            .push(bp.name.clone());
                        block_param_affinities
                            .entry(bp.name.clone())
                            .or_default()
                            .push(a.clone());
                    }
                }
            };
            match &term.kind {
                TerminatorKind::Br(tgt) => record_tgt(tgt),
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    record_tgt(then_target);
                    record_tgt(else_target);
                }
                _ => {}
            }
        }
    }

    let mut intervals: Vec<LiveInterval> = blk_ranges
        .into_iter()
        .map(|(var, mut segs_raw)| {
            segs_raw.sort_unstable_by_key(|&(_, s, _)| s);
            let segs: Vec<(usize, usize)> = segs_raw.into_iter().map(|(_, s, e)| (s, e)).collect();
            let start = segs.first().map(|x| x.0).unwrap_or(0);
            let end = segs.last().map(|x| x.1).unwrap_or(0);
            let crosses_call = call_clobber_points
                .iter()
                .any(|&cp| segs.iter().any(|&(s, e)| s < cp && cp < e));
            let hint_reg = hints.get(&var).copied();
            LiveInterval {
                var,
                start,
                end,
                segs,
                crosses_call,
                hint_reg,
            }
        })
        .collect();

    // Propagate callee-saved preference along block-param affinity edges so loop accumulators
    // that cross calls after loop exit stay in one callee-saved reg without backedge copies.
    let call_crossing_vars: HashSet<String> = intervals
        .iter()
        .filter(|iv| iv.crosses_call)
        .map(|iv| iv.var.clone())
        .collect();
    let mut prefer_callee_vars: HashSet<String> = HashSet::new();
    for v in &call_crossing_vars {
        if let Some(partners) = block_param_affinities.get(v) {
            for p in partners {
                prefer_callee_vars.insert(p.clone());
            }
        }
    }

    intervals.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.var.cmp(&b.var))
    });

    // Record all block parameter variable names so temporary values avoid stealing their registers.
    let mut block_param_vars: HashSet<String> = HashSet::new();
    for b in &f.blocks {
        for bp in &b.params {
            block_param_vars.insert(bp.name.clone());
        }
    }

    // 7. Dual-Bank Lifetime-Hole-Aware Linear Scan Register Allocation (GPR + NEON v128).
    let mut active: Vec<(usize, u32, Vec<(usize, usize)>)> = Vec::new();
    let mut v_active: Vec<(usize, u32, Vec<(usize, usize)>)> = Vec::new();
    let mut v_all_assigned: Vec<(u32, Vec<(usize, usize)>)> = Vec::new();
    let mut g_all_assigned: Vec<(u32, Vec<(usize, usize)>)> = Vec::new();
    let defer_f64_consts = f32_vars.len() + f64_vars.len() + v128_vars.len() > 16;
    let mut deferred_f64_consts: Vec<(&LiveInterval, u64)> = Vec::new();
    let mut locs: HashMap<String, Loc> = HashMap::new();
    let mut used_callee_set: HashSet<u32> = HashSet::new();
    let mut used_callee_vset: HashSet<u32> = HashSet::new();
    let mut block_param_regs: HashSet<u32> = HashSet::new();
    let mut block_param_vregs: HashSet<u32> = HashSet::new();
    let mut spill_slots = 0usize;
    let mut vspill_slots = 0usize;

    for iv in &intervals {
        if f32_vars.contains(&iv.var) {
            if f32_vars.len() + f64_vars.len() > 20 {
                if let Some(&bits) = const_f32_map.get(&iv.var) {
                    if bits == 0 || encode_fmov_s_imm8(bits).is_some() {
                        locs.insert(iv.var.clone(), Loc::F32Const(bits));
                        continue;
                    }
                }
            }
            v_active.retain(|(end, _, _)| *end > iv.start);
            let occupied: HashSet<u32> = v_active
                .iter()
                .filter(|(_, _, segs)| segments_interfere(segs, &iv.segs))
                .map(|(_, r, _)| *r)
                .collect();

            let must_callee = iv.crosses_call || prefer_callee_vars.contains(&iv.var);
            let mut chosen: Option<u32> = None;

            if let Some(partners) = block_param_affinities.get(&iv.var) {
                for partner in partners {
                    if let Some(&Loc::F32Reg(pr)) = locs.get(partner) {
                        let ok_for_call = !must_callee || VREG_CALLEE_POOL.contains(&pr);
                        if ok_for_call && !occupied.contains(&pr) {
                            chosen = Some(pr);
                            break;
                        }
                    }
                }
            }
            if chosen.is_none() {
                if let Some(hr) = iv.hint_reg {
                    let ok_for_call = !must_callee || VREG_CALLEE_POOL.contains(&hr);
                    if ok_for_call && !occupied.contains(&hr) {
                        chosen = Some(hr);
                    }
                }
            }
            let is_temp_no_affinity = !block_param_vars.contains(&iv.var)
                && !block_param_affinities.contains_key(&iv.var);

            if chosen.is_none() {
                if must_callee {
                    for &r in VREG_CALLEE_POOL {
                        if !occupied.contains(&r)
                            && (!is_temp_no_affinity || !block_param_vregs.contains(&r))
                        {
                            chosen = Some(r);
                            break;
                        }
                    }
                    if chosen.is_none() {
                        for &r in VREG_CALLEE_POOL {
                            if !occupied.contains(&r) {
                                chosen = Some(r);
                                break;
                            }
                        }
                    }
                    if chosen.is_none() && !iv.crosses_call {
                        for &r in VREG_CALLER_POOL {
                            if !occupied.contains(&r) {
                                chosen = Some(r);
                                break;
                            }
                        }
                    }
                } else {
                    for &r in VREG_CALLER_POOL {
                        if !occupied.contains(&r)
                            && (!is_temp_no_affinity || !block_param_vregs.contains(&r))
                        {
                            chosen = Some(r);
                            break;
                        }
                    }
                    if chosen.is_none() {
                        for &r in VREG_CALLER_POOL {
                            if !occupied.contains(&r) {
                                chosen = Some(r);
                                break;
                            }
                        }
                    }
                    if chosen.is_none() {
                        for &r in VREG_CALLEE_POOL {
                            if !occupied.contains(&r) {
                                chosen = Some(r);
                                break;
                            }
                        }
                    }
                }
            }

            if let Some(freg) = chosen {
                if VREG_CALLEE_POOL.contains(&freg) {
                    used_callee_vset.insert(freg);
                }
                if block_param_vars.contains(&iv.var) {
                    block_param_vregs.insert(freg);
                }
                locs.insert(iv.var.clone(), Loc::F32Reg(freg));
                v_active.push((iv.end, freg, iv.segs.clone()));
                if defer_f64_consts {
                    v_all_assigned.push((freg, iv.segs.clone()));
                }
            } else if let Some(&bits) = const_f32_map.get(&iv.var) {
                locs.insert(iv.var.clone(), Loc::F32Const(bits));
            } else {
                let slot = spill_slots;
                spill_slots += 1;
                locs.insert(iv.var.clone(), Loc::F32Slot(slot));
            }
            continue;
        }

        if f64_vars.contains(&iv.var) {
            // Under FP register pressure, defer all ConstF64 to a second pass after non-constant
            // FP/SIMD intervals are allocated so constants never force spills, then promote the
            // highest-frequency (loop-weighted) constants into remaining free FP registers.
            if defer_f64_consts {
                if let Some(&bits) = const_f64_map.get(&iv.var) {
                    locs.insert(iv.var.clone(), Loc::FConst(bits));
                    deferred_f64_consts.push((iv, bits));
                    continue;
                }
            }
            v_active.retain(|(end, _, _)| *end > iv.start);
            let occupied: HashSet<u32> = v_active
                .iter()
                .filter(|(_, _, segs)| segments_interfere(segs, &iv.segs))
                .map(|(_, r, _)| *r)
                .collect();

            let must_callee = iv.crosses_call || prefer_callee_vars.contains(&iv.var);
            let mut chosen: Option<u32> = None;

            if let Some(partners) = block_param_affinities.get(&iv.var) {
                for partner in partners {
                    if let Some(&Loc::FReg(pr)) = locs.get(partner) {
                        let ok_for_call = !must_callee || VREG_CALLEE_POOL.contains(&pr);
                        if ok_for_call && !occupied.contains(&pr) {
                            chosen = Some(pr);
                            break;
                        }
                    }
                }
            }
            if chosen.is_none() {
                if let Some(hr) = iv.hint_reg {
                    let ok_for_call = !must_callee || VREG_CALLEE_POOL.contains(&hr);
                    if ok_for_call && !occupied.contains(&hr) {
                        chosen = Some(hr);
                    }
                }
            }
            let is_temp_no_affinity = !block_param_vars.contains(&iv.var)
                && !block_param_affinities.contains_key(&iv.var);

            if chosen.is_none() {
                if must_callee {
                    for &r in VREG_CALLEE_POOL {
                        if !occupied.contains(&r)
                            && (!is_temp_no_affinity || !block_param_vregs.contains(&r))
                        {
                            chosen = Some(r);
                            break;
                        }
                    }
                    if chosen.is_none() {
                        for &r in VREG_CALLEE_POOL {
                            if !occupied.contains(&r) {
                                chosen = Some(r);
                                break;
                            }
                        }
                    }
                    if chosen.is_none() && !iv.crosses_call {
                        for &r in VREG_CALLER_POOL {
                            if !occupied.contains(&r) {
                                chosen = Some(r);
                                break;
                            }
                        }
                    }
                } else {
                    for &r in VREG_CALLER_POOL {
                        if !occupied.contains(&r)
                            && (!is_temp_no_affinity || !block_param_vregs.contains(&r))
                        {
                            chosen = Some(r);
                            break;
                        }
                    }
                    if chosen.is_none() {
                        for &r in VREG_CALLER_POOL {
                            if !occupied.contains(&r) {
                                chosen = Some(r);
                                break;
                            }
                        }
                    }
                    if chosen.is_none() {
                        for &r in VREG_CALLEE_POOL {
                            if !occupied.contains(&r) {
                                chosen = Some(r);
                                break;
                            }
                        }
                    }
                }
            }

            if let Some(freg) = chosen {
                if VREG_CALLEE_POOL.contains(&freg) {
                    used_callee_vset.insert(freg);
                }
                if block_param_vars.contains(&iv.var) {
                    block_param_vregs.insert(freg);
                }
                locs.insert(iv.var.clone(), Loc::FReg(freg));
                v_active.push((iv.end, freg, iv.segs.clone()));
                if defer_f64_consts {
                    v_all_assigned.push((freg, iv.segs.clone()));
                }
            } else if let Some(&bits) = const_f64_map.get(&iv.var) {
                // Rematerialize spilled ConstF64 via 1-inst `fmov #imm8` / `ldr d, literal`
                // instead of burning a stack spill slot and store+load traffic.
                locs.insert(iv.var.clone(), Loc::FConst(bits));
            } else {
                let slot = spill_slots;
                spill_slots += 1;
                locs.insert(iv.var.clone(), Loc::FSlot(slot));
            }
            continue;
        }

        if v128_vars.contains(&iv.var) {
            v_active.retain(|(end, _, _)| *end > iv.start);
            let occupied: HashSet<u32> = v_active
                .iter()
                .filter(|(_, _, segs)| segments_interfere(segs, &iv.segs))
                .map(|(_, r, _)| *r)
                .collect();

            // AAPCS64 only preserves lower 64 bits of v8..v15 across calls; spill full 128-bit v128
            // to a 16-byte aligned stack slot whenever live across any call/helper boundary.
            if iv.crosses_call {
                let vslot = vspill_slots;
                vspill_slots += 1;
                locs.insert(iv.var.clone(), Loc::VSlot(vslot));
                continue;
            }

            let mut chosen: Option<u32> = None;
            if let Some(partners) = block_param_affinities.get(&iv.var) {
                for partner in partners {
                    if let Some(&Loc::VReg(pr)) = locs.get(partner) {
                        if !occupied.contains(&pr) {
                            chosen = Some(pr);
                            break;
                        }
                    }
                }
            }
            if chosen.is_none() {
                if let Some(hr) = iv.hint_reg {
                    if !occupied.contains(&hr) {
                        chosen = Some(hr);
                    }
                }
            }
            let is_temp_no_affinity = !block_param_vars.contains(&iv.var)
                && !block_param_affinities.contains_key(&iv.var);
            if chosen.is_none() {
                for &r in VREG_CALLER_POOL {
                    if !occupied.contains(&r)
                        && (!is_temp_no_affinity || !block_param_vregs.contains(&r))
                    {
                        chosen = Some(r);
                        break;
                    }
                }
                if chosen.is_none() {
                    for &r in VREG_CALLER_POOL {
                        if !occupied.contains(&r) {
                            chosen = Some(r);
                            break;
                        }
                    }
                }
                if chosen.is_none() {
                    for &r in VREG_CALLEE_POOL {
                        if !occupied.contains(&r) {
                            chosen = Some(r);
                            break;
                        }
                    }
                }
            }

            if let Some(vreg) = chosen {
                if VREG_CALLEE_POOL.contains(&vreg) {
                    used_callee_vset.insert(vreg);
                }
                if block_param_vars.contains(&iv.var) {
                    block_param_vregs.insert(vreg);
                }
                locs.insert(iv.var.clone(), Loc::VReg(vreg));
                v_active.push((iv.end, vreg, iv.segs.clone()));
                if defer_f64_consts {
                    v_all_assigned.push((vreg, iv.segs.clone()));
                }
            } else {
                let vslot = vspill_slots;
                vspill_slots += 1;
                locs.insert(iv.var.clone(), Loc::VSlot(vslot));
            }
            continue;
        }

        active.retain(|(end, _, _)| *end > iv.start);
        let occupied: HashSet<u32> = active
            .iter()
            .filter(|(_, _, segs)| segments_interfere(segs, &iv.segs))
            .map(|(_, r, _)| *r)
            .collect();

        let must_callee = iv.crosses_call || prefer_callee_vars.contains(&iv.var);
        let mut chosen: Option<u32> = None;

        if let Some(partners) = block_param_affinities.get(&iv.var) {
            for partner in partners {
                if let Some(&Loc::Reg(pr)) = locs.get(partner) {
                    let ok_for_call = !must_callee || CALLEE_SAVED_POOL.contains(&pr);
                    if ok_for_call && !occupied.contains(&pr) {
                        chosen = Some(pr);
                        break;
                    }
                }
            }
        }

        if chosen.is_none() {
            if let Some(hr) = iv.hint_reg {
                let ok_for_call = !must_callee || CALLEE_SAVED_POOL.contains(&hr);
                if ok_for_call && !occupied.contains(&hr) {
                    chosen = Some(hr);
                }
            }
        }

        let is_temp_no_affinity = !block_param_vars.contains(&iv.var)
            && !block_param_affinities.contains_key(&iv.var);

        if chosen.is_none() {
            if must_callee {
                for &r in CALLEE_SAVED_POOL {
                    if !occupied.contains(&r)
                        && (!is_temp_no_affinity || !block_param_regs.contains(&r))
                    {
                        chosen = Some(r);
                        break;
                    }
                }
                if chosen.is_none() {
                    for &r in CALLEE_SAVED_POOL {
                        if !occupied.contains(&r) {
                            chosen = Some(r);
                            break;
                        }
                    }
                }
                if chosen.is_none() && !iv.crosses_call {
                    for &r in CALLER_SAVED_POOL {
                        if !occupied.contains(&r) {
                            chosen = Some(r);
                            break;
                        }
                    }
                }
            } else {
                // Temps without block-param affinity prefer regs not used by loop block params,
                // preventing accidental clobbering of loop-carried coalescing targets!
                for &r in CALLER_SAVED_POOL {
                    if !occupied.contains(&r)
                        && (!is_temp_no_affinity || !block_param_regs.contains(&r))
                    {
                        chosen = Some(r);
                        break;
                    }
                }
                if chosen.is_none() {
                    for &r in CALLER_SAVED_POOL {
                        if !occupied.contains(&r) {
                            chosen = Some(r);
                            break;
                        }
                    }
                }
                if chosen.is_none() {
                    for &r in CALLEE_SAVED_POOL {
                        if !occupied.contains(&r) {
                            chosen = Some(r);
                            break;
                        }
                    }
                }
            }
        }

        if let Some(reg) = chosen {
            if CALLEE_SAVED_POOL.contains(&reg) {
                used_callee_set.insert(reg);
            }
            if block_param_vars.contains(&iv.var) {
                block_param_regs.insert(reg);
            }
            locs.insert(iv.var.clone(), Loc::Reg(reg));
            active.push((iv.end, reg, iv.segs.clone()));
            if defer_f64_consts {
                g_all_assigned.push((reg, iv.segs.clone()));
            }
        } else {
            let slot = spill_slots;
            spill_slots += 1;
            locs.insert(iv.var.clone(), Loc::Slot(slot));
        }
    }

    // 7b. Promote deferred ConstF64 values into leftover non-interfering FP registers in
    //     descending loop-weighted use-count order (zero spills added to non-constants).
    if !deferred_f64_consts.is_empty() {
        let nb = f.blocks.len();
        let mut loop_depth: Vec<u32> = vec![0; nb];
        let mut is_loop_header: Vec<bool> = vec![false; nb];
        let lbl_idx: HashMap<&str, usize> = f
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.label.as_str(), i))
            .collect();
        for (latch, b) in f.blocks.iter().enumerate() {
            if let Some(ref term) = b.term {
                let mut mark_back = |lbl: &str| {
                    if let Some(&hdr) = lbl_idx.get(lbl) {
                        if hdr <= latch {
                            is_loop_header[hdr] = true;
                            for d in &mut loop_depth[hdr..=latch] {
                                *d = d.saturating_add(1);
                            }
                        }
                    }
                };
                match &term.kind {
                    TerminatorKind::Br(tgt) => mark_back(&tgt.label),
                    TerminatorKind::Cbr { then_target, else_target, .. } => {
                        mark_back(&then_target.label);
                        mark_back(&else_target.label);
                    }
                    _ => {}
                }
            }
        }

        let mut scores: HashMap<String, u64> = HashMap::new();
        for (bidx, b) in f.blocks.iter().enumerate() {
            let base_w: u64 = match loop_depth[bidx] {
                0 => 1,
                1 => 16,
                2 => 256,
                _ => 4096,
            };
            // Loop header blocks execute on 100% of iterations, unlike conditional side branches.
            let w: u64 = if is_loop_header[bidx] { base_w.saturating_mul(8) } else { base_w };
            for inst in &b.insts {
                let is_cmp_zero = |u: &str| -> bool {
                    matches!(inst.kind, InstKind::CmpF64 { .. })
                        && const_f64_map.get(u).copied() == Some(0)
                };
                visit_inst_uses(&inst.kind, |u| {
                    if const_f64_map.contains_key(u) && !is_cmp_zero(u) {
                        *scores.entry(u.to_string()).or_insert(0) += w;
                    }
                });
            }
            if let Some(ref term) = b.term {
                visit_term_uses(&term.kind, |u| {
                    if const_f64_map.contains_key(u) {
                        *scores.entry(u.to_string()).or_insert(0) += w;
                    }
                });
            }
        }

        let mut ranked: Vec<(u64, bool, &LiveInterval, u64)> = deferred_f64_consts
            .into_iter()
            .filter_map(|(iv, bits)| {
                let raw = scores.get(iv.var.as_str()).copied().unwrap_or(0);
                if raw == 0 {
                    return None;
                }
                let is_lit = bits != 0 && encode_fmov_d_imm8(bits).is_none();
                let score = if is_lit { raw.saturating_mul(2) } else { raw };
                let in_loop = raw >= 16;
                Some((score, in_loop, iv, bits))
            })
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.var.cmp(&b.2.var)));

        for (_score, in_loop, iv, _bits) in ranked {
            let occupied: HashSet<u32> = v_all_assigned
                .iter()
                .filter(|(_, segs)| segments_interfere(segs, &iv.segs))
                .map(|(r, _)| *r)
                .collect();
            let must_callee = iv.crosses_call || prefer_callee_vars.contains(&iv.var);
            let mut chosen: Option<u32> = None;

            if must_callee {
                for &r in VREG_CALLEE_POOL {
                    if !occupied.contains(&r) && (in_loop || used_callee_vset.contains(&r)) {
                        chosen = Some(r);
                        break;
                    }
                }
                if chosen.is_none() && !iv.crosses_call {
                    for &r in VREG_CALLER_POOL {
                        if !occupied.contains(&r) {
                            chosen = Some(r);
                            break;
                        }
                    }
                }
            } else {
                for &r in VREG_CALLER_POOL {
                    if !occupied.contains(&r) {
                        chosen = Some(r);
                        break;
                    }
                }
                if chosen.is_none() {
                    for &r in VREG_CALLEE_POOL {
                        if !occupied.contains(&r) && used_callee_vset.contains(&r) {
                            chosen = Some(r);
                            break;
                        }
                    }
                }
                if chosen.is_none() && in_loop {
                    for &r in VREG_CALLEE_POOL {
                        if !occupied.contains(&r) {
                            chosen = Some(r);
                            break;
                        }
                    }
                }
            }

            if let Some(freg) = chosen {
                if VREG_CALLEE_POOL.contains(&freg) {
                    used_callee_vset.insert(freg);
                }
                locs.insert(iv.var.clone(), Loc::FReg(freg));
                v_all_assigned.push((freg, iv.segs.clone()));
            } else if in_loop && _bits != 0 && encode_fmov_d_imm8(_bits).is_none() {
                // FP bank full: spill literal-pool f64 constants into a free 64-bit GPR and
                // reload with 1-inst `fmov d, x` (zero load-port traffic inside hot loops).
                let g_occ: HashSet<u32> = g_all_assigned
                    .iter()
                    .filter(|(_, segs)| segments_interfere(segs, &iv.segs))
                    .map(|(r, _)| *r)
                    .collect();
                let mut g_chosen: Option<u32> = None;
                if must_callee {
                    for &r in CALLEE_SAVED_POOL {
                        if !g_occ.contains(&r) {
                            g_chosen = Some(r);
                            break;
                        }
                    }
                    if g_chosen.is_none() && !iv.crosses_call {
                        for &r in CALLER_SAVED_POOL {
                            if !g_occ.contains(&r) {
                                g_chosen = Some(r);
                                break;
                            }
                        }
                    }
                } else {
                    for &r in CALLER_SAVED_POOL {
                        if !g_occ.contains(&r) {
                            g_chosen = Some(r);
                            break;
                        }
                    }
                    if g_chosen.is_none() {
                        for &r in CALLEE_SAVED_POOL {
                            if !g_occ.contains(&r) && used_callee_set.contains(&r) {
                                g_chosen = Some(r);
                                break;
                            }
                        }
                    }
                    if g_chosen.is_none() {
                        for &r in CALLEE_SAVED_POOL {
                            if !g_occ.contains(&r) {
                                g_chosen = Some(r);
                                break;
                            }
                        }
                    }
                }
                if let Some(greg) = g_chosen {
                    if CALLEE_SAVED_POOL.contains(&greg) {
                        used_callee_set.insert(greg);
                    }
                    locs.insert(iv.var.clone(), Loc::FGprConst(greg));
                    g_all_assigned.push((greg, iv.segs.clone()));
                }
            }
        }
    }

    // Offset all 16-byte VSlots past the 16-byte-aligned scalar spill area.
    let vspill_base_slots16 = align_up(spill_slots * 8, 16) / 16;
    if vspill_base_slots16 > 0 && vspill_slots > 0 {
        for loc in locs.values_mut() {
            if let Loc::VSlot(vs) = loc {
                *vs += vspill_base_slots16;
            }
        }
    }

    let mut used_callee_saved: Vec<u32> = used_callee_set.into_iter().collect();
    used_callee_saved.sort_unstable();
    let mut used_callee_vregs: Vec<u32> = used_callee_vset.into_iter().collect();
    used_callee_vregs.sort_unstable();

    let total_fn_insts: usize = f.blocks.iter().map(|b| b.insts.len() + 2).sum();
    let allow_tbz = total_fn_insts < 1500;

    FunctionAnalysis {
        elided_consts,
        const_i64_map,
        const_f32_map,
        const_f64_map,
        elided_insts,
        fused_insts,
        fused_cbr,
        locs,
        used_callee_saved,
        used_callee_vregs,
        spill_slots,
        vspill_slots,
        is_leaf,
        allow_tbz,
    }
}
