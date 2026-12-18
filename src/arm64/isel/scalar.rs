use std::collections::HashMap;

use crate::ir::{
    BinOpF32, BinOpF64, BinOpI64, BoolBinOp, CmpOpF32, CmpOpF64, CmpOpI64, Function, Inst,
    InstKind, UnaryOpF32, UnaryOpF64, V128BinOp, V128ToI64Op,
};
use crate::ir::visit::inst_dst;

use super::super::{DebugCollector, TRAP_DIV_ZERO};
use super::super::encode::{
    encode_signed_imm12, invert_cond, small_mul_add_shift, Emitter, COND_EQ, COND_GE, COND_GT,
    COND_LE, COND_LS, COND_LT, COND_MI, COND_NE, R14, R15, R9, SHIFT_LSL, V29, V30, V31,
};
use super::super::frame_abi::{
    dst_f32reg_or, dst_freg_or, dst_reg_or, dst_vreg_or, load_f32_to_f32reg, load_f64_to_freg,
    load_v128_to_vreg, load_var_to_reg, store_f32reg_to_loc, store_freg_to_loc, store_reg_to_loc,
    store_vreg_to_loc,
};
use super::super::regalloc::{
    FunctionAnalysis, FusedCond, FusedInst, Loc, SelectCond, SelectMode,
};
use super::{emit_div_zero_check, push_trap_stub, TrapStub};

fn swap_cmp_op(op: CmpOpI64) -> CmpOpI64 {
    match op {
        CmpOpI64::Eq => CmpOpI64::Eq,
        CmpOpI64::Ne => CmpOpI64::Ne,
        CmpOpI64::Lt => CmpOpI64::Gt,
        CmpOpI64::Le => CmpOpI64::Ge,
        CmpOpI64::Gt => CmpOpI64::Lt,
        CmpOpI64::Ge => CmpOpI64::Le,
    }
}

pub(super) fn cmp_to_cond(op: CmpOpI64) -> u32 {
    match op {
        CmpOpI64::Eq => COND_EQ,
        CmpOpI64::Ne => COND_NE,
        CmpOpI64::Lt => COND_LT,
        CmpOpI64::Le => COND_LE,
        CmpOpI64::Gt => COND_GT,
        CmpOpI64::Ge => COND_GE,
    }
}

/// IEEE-754 NaN-compliant ARM64 condition codes after `fcmp sn, sm`.
fn cmp_f32_to_cond(op: CmpOpF32) -> u32 {
    match op {
        CmpOpF32::Eq => COND_EQ,
        CmpOpF32::Ne => COND_NE,
        CmpOpF32::Lt => COND_MI,
        CmpOpF32::Le => COND_LS,
        CmpOpF32::Gt => COND_GT,
        CmpOpF32::Ge => COND_GE,
    }
}

/// IEEE-754 NaN-compliant ARM64 condition codes after `fcmp dn, dm`.
fn cmp_f64_to_cond(op: CmpOpF64) -> u32 {
    match op {
        CmpOpF64::Eq => COND_EQ,
        CmpOpF64::Ne => COND_NE,
        CmpOpF64::Lt => COND_MI,
        CmpOpF64::Le => COND_LS,
        CmpOpF64::Gt => COND_GT,
        CmpOpF64::Ge => COND_GE,
    }
}

/// Matches `select (cmp x, K), x, K` where `K` is a finite, non-NaN, non-zero FP constant.
/// Returns `Some((is_min, x_var, k_var))` strictly when `fminnm`/`fmaxnm` is IEEE-754 bit-identical
/// to `fcmp + fcsel` (including `NaN` -> `else_val = K` and `+0.0`/`-0.0` sign preservation).
fn match_fp_minmax_const<'a, T: Copy + Eq>(
    is_lt: bool,
    lhs: &'a str,
    rhs: &'a str,
    then_var: &'a str,
    else_var: &'a str,
    const_map: &HashMap<String, T>,
    is_finite_nonzero: fn(T) -> bool,
) -> Option<(bool, &'a str, &'a str)> {
    let same_k = |k_var: &str, k_bits: T| {
        else_var == k_var || const_map.get(else_var).copied() == Some(k_bits)
    };
    if let Some(&kb) = const_map.get(rhs) {
        if is_finite_nonzero(kb) && then_var == lhs && same_k(rhs, kb) {
            return Some((is_lt, lhs, else_var));
        }
    }
    if let Some(&kb) = const_map.get(lhs) {
        if is_finite_nonzero(kb) && then_var == rhs && same_k(lhs, kb) {
            return Some((!is_lt, rhs, else_var));
        }
    }
    None
}

pub(super) fn emit_fused_inst(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    inst: &Inst,
    fi: &FusedInst,
) {
    let dst = inst_dst(&inst.kind).unwrap();
    let Some(&dst_loc) = info.locs.get(dst) else { return };
    if let FusedInst::SelectF32 { cond_src, then_var, else_var } = fi {
        let fd = dst_f32reg_or(dst_loc, V29);
        let mm = match cond_src {
            SelectCond::Fused(FusedCond::CmpF32 { op, lhs, rhs }) => match op {
                CmpOpF32::Lt | CmpOpF32::Le => match_fp_minmax_const(
                    true, lhs, rhs, then_var, else_var, &info.const_f32_map,
                    |b| { let v = f32::from_bits(b); v.is_finite() && v != 0.0 },
                ),
                CmpOpF32::Gt | CmpOpF32::Ge => match_fp_minmax_const(
                    false, lhs, rhs, then_var, else_var, &info.const_f32_map,
                    |b| { let v = f32::from_bits(b); v.is_finite() && v != 0.0 },
                ),
                CmpOpF32::Eq | CmpOpF32::Ne => None,
            },
            _ => None,
        };
        if let Some((is_min, x_var, k_var)) = mm {
            let fx = load_f32_to_f32reg(em, info, x_var, V29);
            let fk = load_f32_to_f32reg(em, info, k_var, V30);
            if is_min { em.fminnm_s(fd, fx, fk); } else { em.fmaxnm_s(fd, fx, fk); }
        } else {
            let true_cond = emit_select_cond_flags(em, info, cond_src);
            let ft = load_f32_to_f32reg(em, info, then_var, V29);
            let fe = load_f32_to_f32reg(em, info, else_var, V30);
            em.fcsel_s(fd, ft, fe, true_cond);
        }
        store_f32reg_to_loc(em, fd, dst_loc);
        return;
    }
    if let FusedInst::SelectF64 { cond_src, then_var, else_var } = fi {
        let fd = dst_freg_or(dst_loc, V29);
        let mm = match cond_src {
            SelectCond::Fused(FusedCond::CmpF64 { op, lhs, rhs }) => match op {
                CmpOpF64::Lt | CmpOpF64::Le => match_fp_minmax_const(
                    true, lhs, rhs, then_var, else_var, &info.const_f64_map,
                    |b| { let v = f64::from_bits(b); v.is_finite() && v != 0.0 },
                ),
                CmpOpF64::Gt | CmpOpF64::Ge => match_fp_minmax_const(
                    false, lhs, rhs, then_var, else_var, &info.const_f64_map,
                    |b| { let v = f64::from_bits(b); v.is_finite() && v != 0.0 },
                ),
                CmpOpF64::Eq | CmpOpF64::Ne => None,
            },
            _ => None,
        };
        if let Some((is_min, x_var, k_var)) = mm {
            let fx = load_f64_to_freg(em, info, x_var, V29);
            let fk = load_f64_to_freg(em, info, k_var, V30);
            if is_min { em.fminnm_d(fd, fx, fk); } else { em.fmaxnm_d(fd, fx, fk); }
        } else {
            let true_cond = emit_select_cond_flags(em, info, cond_src);
            let ft = load_f64_to_freg(em, info, then_var, V29);
            let fe = load_f64_to_freg(em, info, else_var, V30);
            em.fcsel_d(fd, ft, fe, true_cond);
        }
        store_freg_to_loc(em, fd, dst_loc);
        return;
    }
    let dreg = dst_reg_or(dst_loc, R9);
    match fi {
        FusedInst::Madd { is_sub, ma, mb, acc } => {
            let ra = load_var_to_reg(em, info, ma, R9);
            let rb = load_var_to_reg(em, info, mb, R14);
            let rc = load_var_to_reg(em, info, acc, R15);
            if *is_sub {
                em.msub_reg(dreg, ra, rb, rc);
            } else {
                em.madd_reg(dreg, ra, rb, rc);
            }
        }
        FusedInst::ShiftedAddSub { is_sub, base, shifted, shift_type, amount } => {
            let rb = load_var_to_reg(em, info, base, R9);
            let rs = load_var_to_reg(em, info, shifted, R14);
            if *is_sub {
                em.sub_shifted_reg(dreg, rb, rs, *shift_type, *amount);
            } else {
                em.add_shifted_reg(dreg, rb, rs, *shift_type, *amount);
            }
        }
        FusedInst::ShiftedOrr { base, shifted, shift_type, amount } => {
            let rb = load_var_to_reg(em, info, base, R9);
            let rs = load_var_to_reg(em, info, shifted, R14);
            em.orr_shifted_reg(dreg, rb, rs, *shift_type, *amount);
        }
        FusedInst::BitTestSet { var, bit, is_zero } => {
            let rv = load_var_to_reg(em, info, var, R9);
            em.tst_bit(rv, *bit);
            em.cset(dreg, if *is_zero { COND_EQ } else { COND_NE });
        }
        FusedInst::Select { cond_src, mode } => {
            emit_fused_select(em, info, dreg, cond_src, mode);
        }
        FusedInst::SelectF32 { .. } | FusedInst::SelectF64 { .. } => unreachable!(),
    }
    store_reg_to_loc(em, dreg, dst_loc);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_scalar_inst(
    em: &mut Emitter,
    f: &Function,
    info: &FunctionAnalysis,
    inst: &Inst,
    debug_checks: bool,
    file_off: u32,
    fn_off: u32,
    dbg: &mut Option<&mut DebugCollector>,
    trap_stubs: &mut Vec<TrapStub>,
) {
    match &inst.kind {
        InstKind::ConstI64 { dst, val } => {
            if !info.elided_consts.contains_key(dst) {
                if let Some(&dst_loc) = info.locs.get(dst) {
                    let dreg = dst_reg_or(dst_loc, R9);
                    em.mov_imm64(dreg, *val);
                    store_reg_to_loc(em, dreg, dst_loc);
                }
            }
        }
        InstKind::ConstBool { dst, val } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let dreg = dst_reg_or(dst_loc, R9);
            em.movz(dreg, u16::from(*val), 0);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::BinI64 { dst, op, lhs, rhs } => {
            if debug_checks && matches!(op, BinOpI64::Div | BinOpI64::Rem) {
                let lbl = push_trap_stub(
                    dbg,
                    trap_stubs,
                    &f.name,
                    file_off,
                    fn_off,
                    TRAP_DIV_ZERO,
                    inst.line,
                );
                emit_div_zero_check(em, info, rhs, &lbl);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let dreg = dst_reg_or(dst_loc, R9);
            emit_bin_i64(em, info, *op, dreg, lhs, rhs);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::NegI64 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let dreg = dst_reg_or(dst_loc, R9);
            em.neg_reg(dreg, rs);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::CtzI64 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let dreg = dst_reg_or(dst_loc, R9);
            em.rbit_reg(dreg, rs);
            em.clz_reg(dreg, dreg);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::CmpI64 { dst, op, lhs, rhs } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let cond = emit_cmp_flags(em, info, *op, lhs, rhs);
            let dreg = dst_reg_or(dst_loc, R9);
            em.cset(dreg, cond);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::NotBool { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let dreg = dst_reg_or(dst_loc, R9);
            em.cmp_imm(rs, 0);
            em.cset(dreg, COND_EQ);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::BinBool { dst, op, lhs, rhs } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            let dreg = dst_reg_or(dst_loc, R9);
            match op {
                BoolBinOp::And => em.and_reg(dreg, rl, rr),
                BoolBinOp::Or => em.orr_reg(dreg, rl, rr),
            }
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::SelectI64 { dst, cond, then_val, else_val } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rc = load_var_to_reg(em, info, cond, R9);
            let rt = load_var_to_reg(em, info, then_val, R14);
            let re = load_var_to_reg(em, info, else_val, R15);
            let dreg = dst_reg_or(dst_loc, R9);
            em.cmp_imm(rc, 0);
            em.csel(dreg, rt, re, COND_NE);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::SextI8 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let dreg = dst_reg_or(dst_loc, R9);
            em.sxtb_x(dreg, rs);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::SextI16 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let dreg = dst_reg_or(dst_loc, R9);
            em.sxth_x(dreg, rs);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::SextI32 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let dreg = dst_reg_or(dst_loc, R9);
            em.sxtw_x(dreg, rs);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::ZextU32 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let dreg = dst_reg_or(dst_loc, R9);
            em.mov_w_reg(dreg, rs);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::V128Zero { dst } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let vd = dst_vreg_or(dst_loc, V29);
            em.vmovi_zero(vd);
            store_vreg_to_loc(em, vd, dst_loc);
        }
        InstKind::V128SplatU8 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let vd = dst_vreg_or(dst_loc, V29);
            em.vdup_16b(vd, rs);
            store_vreg_to_loc(em, vd, dst_loc);
        }
        InstKind::V128SplatI64 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let vd = dst_vreg_or(dst_loc, V29);
            em.vdup_2d(vd, rs);
            store_vreg_to_loc(em, vd, dst_loc);
        }
        InstKind::V128Bin { dst, op, lhs, rhs } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let vl = load_v128_to_vreg(em, info, lhs, V29);
            let vr = load_v128_to_vreg(em, info, rhs, V30);
            let vd = dst_vreg_or(dst_loc, V29);
            match op {
                V128BinOp::AddU8 => em.vadd_16b(vd, vl, vr),
                V128BinOp::SubU8 => em.vsub_16b(vd, vl, vr),
                V128BinOp::CmpEqU8 => em.vcmeq_16b(vd, vl, vr),
                V128BinOp::CmpGtU8 => em.vcmhi_16b(vd, vl, vr),
                V128BinOp::AddI64 => em.vadd_2d(vd, vl, vr),
                V128BinOp::SubI64 => em.vsub_2d(vd, vl, vr),
                V128BinOp::And => em.vand_16b(vd, vl, vr),
                V128BinOp::Or => em.vorr_16b(vd, vl, vr),
                V128BinOp::Xor => em.veor_16b(vd, vl, vr),
            }
            store_vreg_to_loc(em, vd, dst_loc);
        }
        InstKind::V128Not { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let vs = load_v128_to_vreg(em, info, src, V29);
            let vd = dst_vreg_or(dst_loc, V29);
            em.vmvn_16b(vd, vs);
            store_vreg_to_loc(em, vd, dst_loc);
        }
        InstKind::V128Ext { dst, lhs, rhs, idx } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let vl = load_v128_to_vreg(em, info, lhs, V29);
            let vr = load_v128_to_vreg(em, info, rhs, V30);
            let vd = dst_vreg_or(dst_loc, V29);
            em.vext_16b(vd, vl, vr, *idx);
            store_vreg_to_loc(em, vd, dst_loc);
        }
        InstKind::V128ToI64 { dst, op, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let vs = load_v128_to_vreg(em, info, src, V29);
            let dreg = dst_reg_or(dst_loc, R9);
            match op {
                V128ToI64Op::SumU8 => {
                    em.vuaddlv_16b(V30, vs);
                    em.vumov_h0(dreg, V30);
                }
                V128ToI64Op::UmaxvU8 => {
                    em.vumaxv_16b(V30, vs);
                    em.vumov_b0(dreg, V30);
                }
                V128ToI64Op::Shrn4 => {
                    em.vshrn_8b_4(V30, vs);
                    em.vfmov_x_d(dreg, V30);
                }
                V128ToI64Op::LowI64 => {
                    em.vfmov_x_d(dreg, vs);
                }
                V128ToI64Op::HighI64 => {
                    em.vumov_d1(dreg, vs);
                }
            }
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::ConstF64 { dst, bits } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            match dst_loc {
                Loc::FConst(_) => return,
                Loc::FGprConst(xr) => {
                    em.mov_imm64(xr, *bits as i64);
                    return;
                }
                _ => {}
            }
            let fd = dst_freg_or(dst_loc, V29);
            em.emit_f64_const(fd, *bits);
            store_freg_to_loc(em, fd, dst_loc);
        }
        InstKind::BinF64 { dst, op, lhs, rhs } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fl = load_f64_to_freg(em, info, lhs, V29);
            let fr = if rhs == lhs { fl } else { load_f64_to_freg(em, info, rhs, V30) };
            let fd = dst_freg_or(dst_loc, V29);
            match op {
                BinOpF64::Add => em.fadd_d(fd, fl, fr),
                BinOpF64::Sub => em.fsub_d(fd, fl, fr),
                BinOpF64::Mul => em.fmul_d(fd, fl, fr),
                BinOpF64::Div => em.fdiv_d(fd, fl, fr),
            }
            store_freg_to_loc(em, fd, dst_loc);
        }
        InstKind::UnaryF64 { dst, op, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fs = load_f64_to_freg(em, info, src, V29);
            let fd = dst_freg_or(dst_loc, V29);
            match op {
                UnaryOpF64::Neg => em.fneg_d(fd, fs),
                UnaryOpF64::Abs => em.fabs_d(fd, fs),
                UnaryOpF64::Sqrt => em.fsqrt_d(fd, fs),
            }
            store_freg_to_loc(em, fd, dst_loc);
        }
        InstKind::FmaF64 { dst, a, b, c } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fa = load_f64_to_freg(em, info, a, V29);
            let fb = if b == a { fa } else { load_f64_to_freg(em, info, b, V30) };
            let fc = if c == a {
                fa
            } else if c == b {
                fb
            } else {
                load_f64_to_freg(em, info, c, V31)
            };
            let fd = dst_freg_or(dst_loc, V29);
            em.fmadd_d(fd, fa, fb, fc);
            store_freg_to_loc(em, fd, dst_loc);
        }
        InstKind::CmpF64 { dst, op, lhs, rhs } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let cond = emit_fcmp_flags(em, info, *op, lhs, rhs);
            let dreg = dst_reg_or(dst_loc, R9);
            em.cset(dreg, cond);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::SelectF64 { dst, cond, then_val, else_val } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rc = load_var_to_reg(em, info, cond, R9);
            let ft = load_f64_to_freg(em, info, then_val, V29);
            let fe = load_f64_to_freg(em, info, else_val, V30);
            let fd = dst_freg_or(dst_loc, V29);
            em.cmp_imm(rc, 0);
            em.fcsel_d(fd, ft, fe, COND_NE);
            store_freg_to_loc(em, fd, dst_loc);
        }
        InstKind::F64FromI64 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let fd = dst_freg_or(dst_loc, V29);
            em.scvtf_d_x(fd, rs);
            store_freg_to_loc(em, fd, dst_loc);
        }
        InstKind::F64ToI64 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fs = load_f64_to_freg(em, info, src, V29);
            let dreg = dst_reg_or(dst_loc, R9);
            em.fcvtzs_x_d(dreg, fs);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::F64ToBits { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fs = load_f64_to_freg(em, info, src, V29);
            let dreg = dst_reg_or(dst_loc, R9);
            em.vfmov_x_d(dreg, fs);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::F64FromBits { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let fd = dst_freg_or(dst_loc, V29);
            em.fmov_d_x(fd, rs);
            store_freg_to_loc(em, fd, dst_loc);
        }
        InstKind::ConstF32 { dst, bits } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            if matches!(dst_loc, Loc::F32Const(_)) {
                return;
            }
            let fd = dst_f32reg_or(dst_loc, V29);
            em.emit_f32_const(fd, *bits);
            store_f32reg_to_loc(em, fd, dst_loc);
        }
        InstKind::BinF32 { dst, op, lhs, rhs } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fl = load_f32_to_f32reg(em, info, lhs, V29);
            let fr = load_f32_to_f32reg(em, info, rhs, V30);
            let fd = dst_f32reg_or(dst_loc, V29);
            match op {
                BinOpF32::Add => em.fadd_s(fd, fl, fr),
                BinOpF32::Sub => em.fsub_s(fd, fl, fr),
                BinOpF32::Mul => em.fmul_s(fd, fl, fr),
                BinOpF32::Div => em.fdiv_s(fd, fl, fr),
            }
            store_f32reg_to_loc(em, fd, dst_loc);
        }
        InstKind::UnaryF32 { dst, op, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fs = load_f32_to_f32reg(em, info, src, V29);
            let fd = dst_f32reg_or(dst_loc, V29);
            match op {
                UnaryOpF32::Neg => em.fneg_s(fd, fs),
                UnaryOpF32::Abs => em.fabs_s(fd, fs),
                UnaryOpF32::Sqrt => em.fsqrt_s(fd, fs),
            }
            store_f32reg_to_loc(em, fd, dst_loc);
        }
        InstKind::FmaF32 { dst, a, b, c } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fa = load_f32_to_f32reg(em, info, a, V29);
            let fb = load_f32_to_f32reg(em, info, b, V30);
            let fc = load_f32_to_f32reg(em, info, c, V31);
            let fd = dst_f32reg_or(dst_loc, V29);
            em.fmadd_s(fd, fa, fb, fc);
            store_f32reg_to_loc(em, fd, dst_loc);
        }
        InstKind::CmpF32 { dst, op, lhs, rhs } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let cond = emit_fcmp32_flags(em, info, *op, lhs, rhs);
            let dreg = dst_reg_or(dst_loc, R9);
            em.cset(dreg, cond);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::SelectF32 { dst, cond, then_val, else_val } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rc = load_var_to_reg(em, info, cond, R9);
            let ft = load_f32_to_f32reg(em, info, then_val, V29);
            let fe = load_f32_to_f32reg(em, info, else_val, V30);
            let fd = dst_f32reg_or(dst_loc, V29);
            em.cmp_imm(rc, 0);
            em.fcsel_s(fd, ft, fe, COND_NE);
            store_f32reg_to_loc(em, fd, dst_loc);
        }
        InstKind::F32FromF64 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fs = load_f64_to_freg(em, info, src, V29);
            let fd = dst_f32reg_or(dst_loc, V29);
            em.fcvt_s_d(fd, fs);
            store_f32reg_to_loc(em, fd, dst_loc);
        }
        InstKind::F64FromF32 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fs = load_f32_to_f32reg(em, info, src, V29);
            let fd = dst_freg_or(dst_loc, V29);
            em.fcvt_d_s(fd, fs);
            store_freg_to_loc(em, fd, dst_loc);
        }
        InstKind::F32FromI64 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let fd = dst_f32reg_or(dst_loc, V29);
            em.scvtf_s_x(fd, rs);
            store_f32reg_to_loc(em, fd, dst_loc);
        }
        InstKind::F32ToI64 { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fs = load_f32_to_f32reg(em, info, src, V29);
            let dreg = dst_reg_or(dst_loc, R9);
            em.fcvtzs_x_s(dreg, fs);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::F32ToBits { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let fs = load_f32_to_f32reg(em, info, src, V29);
            let dreg = dst_reg_or(dst_loc, R9);
            em.fmov_w_s(dreg, fs);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::F32FromBits { dst, src } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return };
            let rs = load_var_to_reg(em, info, src, R9);
            let fd = dst_f32reg_or(dst_loc, V29);
            em.fmov_s_w(fd, rs);
            store_f32reg_to_loc(em, fd, dst_loc);
        }
        _ => unreachable!("non-scalar inst routed to emit_scalar_inst"),
    }
}

fn emit_select_cond_flags(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    cond_src: &SelectCond,
) -> u32 {
    match cond_src {
        SelectCond::Reg(cvar) => {
            let rc = load_var_to_reg(em, info, cvar, R9);
            em.cmp_imm(rc, 0);
            COND_NE
        }
        SelectCond::Fused(FusedCond::BitTest { var, bit, is_zero }) => {
            let rv = load_var_to_reg(em, info, var, R9);
            em.tst_bit(rv, *bit);
            if *is_zero { COND_EQ } else { COND_NE }
        }
        SelectCond::Fused(FusedCond::Cmp { op, lhs, rhs }) => emit_cmp_flags(em, info, *op, lhs, rhs),
        SelectCond::Fused(FusedCond::CmpF32 { op, lhs, rhs }) => {
            emit_fcmp32_flags(em, info, *op, lhs, rhs)
        }
        SelectCond::Fused(FusedCond::CmpF64 { op, lhs, rhs }) => {
            emit_fcmp_flags(em, info, *op, lhs, rhs)
        }
        SelectCond::Fused(FusedCond::CmpF64And { op1, lhs1, rhs1, op2, lhs2, rhs2 }) => {
            emit_fcmp_and_flags(em, info, *op1, lhs1, rhs1, *op2, lhs2, rhs2)
        }
    }
}

fn emit_fused_select(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    dreg: u32,
    cond_src: &SelectCond,
    mode: &SelectMode,
) {
    // Fast path for BoolToInt with plain bool register: bool is already 0 or 1!
    if matches!(mode, SelectMode::BoolToInt) {
        if let SelectCond::Reg(cvar) = cond_src {
            let rc = load_var_to_reg(em, info, cvar, dreg);
            em.mov_reg(dreg, rc);
            return;
        }
    }

    // Set NZCV flags from condition and obtain true condition code.
    let true_cond = emit_select_cond_flags(em, info, cond_src);

    match mode {
        SelectMode::BoolToInt => {
            em.cset(dreg, true_cond);
        }
        SelectMode::Csinc { keep_var, inc_base, invert } => {
            // Note: load_var_to_reg uses ldr/mov only (never modifies NZCV flags!).
            let rk = load_var_to_reg(em, info, keep_var, R14);
            let rb = load_var_to_reg(em, info, inc_base, R15);
            let c = if *invert { invert_cond(true_cond) } else { true_cond };
            em.csinc(dreg, rk, rb, c);
        }
        SelectMode::Csel { then_var, else_var } => {
            let rt = load_var_to_reg(em, info, then_var, R14);
            let re = load_var_to_reg(em, info, else_var, R15);
            em.csel(dreg, rt, re, true_cond);
        }
    }
}

pub(super) fn detect_zero_cmp<'a>(
    op: CmpOpI64,
    lhs: &'a str,
    rhs: &'a str,
    const_map: &HashMap<String, i64>,
) -> Option<(&'a str, bool)> {
    let is_eq = match op {
        CmpOpI64::Eq => true,
        CmpOpI64::Ne => false,
        _ => return None,
    };
    if const_map.get(rhs) == Some(&0) {
        Some((lhs, is_eq))
    } else if const_map.get(lhs) == Some(&0) {
        Some((rhs, is_eq))
    } else {
        None
    }
}

fn emit_bin_i64(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    op: BinOpI64,
    dreg: u32,
    lhs: &str,
    rhs: &str,
) {
    match op {
        BinOpI64::Add => {
            if let Some((imm, sh, is_neg)) =
                info.const_i64_map.get(rhs).and_then(|&v| encode_signed_imm12(v))
            {
                let rl = load_var_to_reg(em, info, lhs, R9);
                if is_neg {
                    em.sub_imm_sh(dreg, rl, imm, sh);
                } else {
                    em.add_imm_sh(dreg, rl, imm, sh);
                }
                return;
            }
            if let Some((imm, sh, is_neg)) =
                info.const_i64_map.get(lhs).and_then(|&v| encode_signed_imm12(v))
            {
                let rr = load_var_to_reg(em, info, rhs, R9);
                if is_neg {
                    em.sub_imm_sh(dreg, rr, imm, sh);
                } else {
                    em.add_imm_sh(dreg, rr, imm, sh);
                }
                return;
            }
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            em.add_reg(dreg, rl, rr);
        }
        BinOpI64::Sub => {
            if let Some((imm, sh, is_neg)) =
                info.const_i64_map.get(rhs).and_then(|&v| encode_signed_imm12(v))
            {
                let rl = load_var_to_reg(em, info, lhs, R9);
                if is_neg {
                    em.add_imm_sh(dreg, rl, imm, sh);
                } else {
                    em.sub_imm_sh(dreg, rl, imm, sh);
                }
                return;
            }
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            em.sub_reg(dreg, rl, rr);
        }
        BinOpI64::Shl => {
            if let Some(&shift_val) = info.const_i64_map.get(rhs) {
                let rl = load_var_to_reg(em, info, lhs, R9);
                em.lsl_imm(dreg, rl, (shift_val & 63) as u32);
                return;
            }
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            em.lslv_reg(dreg, rl, rr);
        }
        BinOpI64::Shr => {
            if let Some(&shift_val) = info.const_i64_map.get(rhs) {
                let rl = load_var_to_reg(em, info, lhs, R9);
                em.asr_imm(dreg, rl, (shift_val & 63) as u32);
                return;
            }
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            em.asrv_reg(dreg, rl, rr);
        }
        BinOpI64::UShr => {
            if let Some(&shift_val) = info.const_i64_map.get(rhs) {
                let rl = load_var_to_reg(em, info, lhs, R9);
                em.lsr_imm(dreg, rl, (shift_val & 63) as u32);
                return;
            }
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            em.lsrv_reg(dreg, rl, rr);
        }
        BinOpI64::Mul => {
            if let Some(sh) = info.const_i64_map.get(rhs).and_then(|&c| small_mul_add_shift(c)) {
                let rl = load_var_to_reg(em, info, lhs, R9);
                em.add_shifted_reg(dreg, rl, rl, SHIFT_LSL, sh);
                return;
            }
            if let Some(sh) = info.const_i64_map.get(lhs).and_then(|&c| small_mul_add_shift(c)) {
                let rr = load_var_to_reg(em, info, rhs, R9);
                em.add_shifted_reg(dreg, rr, rr, SHIFT_LSL, sh);
                return;
            }
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            em.mul_reg(dreg, rl, rr);
        }
        BinOpI64::Div => {
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            em.sdiv_reg(dreg, rl, rr);
        }
        BinOpI64::Rem => {
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            em.sdiv_reg(R15, rl, rr);
            em.msub_reg(dreg, R15, rr, rl);
        }
        BinOpI64::And => {
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            em.and_reg(dreg, rl, rr);
        }
        BinOpI64::Or => {
            if let Some(v) = info.const_i64_map.get(rhs).copied() {
                if let Some((immr, imms)) = crate::arm64::encode::encode_bitmask_imm64(v as u64) {
                    let rl = load_var_to_reg(em, info, lhs, R9);
                    em.orr_imm64(dreg, rl, immr, imms, v as u64);
                    return;
                }
            }
            if let Some(v) = info.const_i64_map.get(lhs).copied() {
                if let Some((immr, imms)) = crate::arm64::encode::encode_bitmask_imm64(v as u64) {
                    let rr = load_var_to_reg(em, info, rhs, R9);
                    em.orr_imm64(dreg, rr, immr, imms, v as u64);
                    return;
                }
            }
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            em.orr_reg(dreg, rl, rr);
        }
        BinOpI64::Xor => {
            let rl = load_var_to_reg(em, info, lhs, R9);
            let rr = load_var_to_reg(em, info, rhs, R14);
            em.eor_reg(dreg, rl, rr);
        }
    }
}

pub(super) fn emit_cmp_flags(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    op: CmpOpI64,
    lhs: &str,
    rhs: &str,
) -> u32 {
    if let Some((imm, sh, is_neg)) =
        info.const_i64_map.get(rhs).and_then(|&v| encode_signed_imm12(v))
    {
        let rl = load_var_to_reg(em, info, lhs, R9);
        if is_neg {
            em.cmn_imm_sh(rl, imm, sh);
        } else {
            em.cmp_imm_sh(rl, imm, sh);
        }
        return cmp_to_cond(op);
    }
    if let Some((imm, sh, is_neg)) =
        info.const_i64_map.get(lhs).and_then(|&v| encode_signed_imm12(v))
    {
        let rr = load_var_to_reg(em, info, rhs, R9);
        if is_neg {
            em.cmn_imm_sh(rr, imm, sh);
        } else {
            em.cmp_imm_sh(rr, imm, sh);
        }
        return cmp_to_cond(swap_cmp_op(op));
    }
    let rl = load_var_to_reg(em, info, lhs, R9);
    let rr = load_var_to_reg(em, info, rhs, R14);
    em.cmp_reg(rl, rr);
    cmp_to_cond(op)
}

pub(super) fn emit_fcmp32_flags(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    op: CmpOpF32,
    lhs: &str,
    rhs: &str,
) -> u32 {
    let fl = load_f32_to_f32reg(em, info, lhs, V29);
    if info.const_f32_map.get(rhs) == Some(&0) {
        em.fcmp_s_zero(fl);
    } else {
        let fr = load_f32_to_f32reg(em, info, rhs, V30);
        em.fcmp_s(fl, fr);
    }
    cmp_f32_to_cond(op)
}

pub(super) fn emit_fcmp_and_flags(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    op1: CmpOpF64,
    lhs1: &str,
    rhs1: &str,
    op2: CmpOpF64,
    lhs2: &str,
    rhs2: &str,
) -> u32 {
    let c1 = emit_fcmp_flags(em, info, op1, lhs1, rhs1);
    // Note: load_f64_to_freg uses ldr/fmov only and preserves NZCV flags.
    let fl2 = load_f64_to_freg(em, info, lhs2, V29);
    let fr2 = if rhs2 == lhs2 { fl2 } else { load_f64_to_freg(em, info, rhs2, V30) };
    let false_nzcv = match op2 {
        CmpOpF64::Eq | CmpOpF64::Lt => 0,
        CmpOpF64::Le => 2,
        CmpOpF64::Ne | CmpOpF64::Gt => 4,
        CmpOpF64::Ge => 8,
    };
    em.fccmp_d(fl2, fr2, false_nzcv, c1);
    cmp_f64_to_cond(op2)
}

pub(super) fn emit_fcmp_flags(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    op: CmpOpF64,
    lhs: &str,
    rhs: &str,
) -> u32 {
    let fl = load_f64_to_freg(em, info, lhs, V29);
    if info.const_f64_map.get(rhs) == Some(&0) {
        em.fcmp_d_zero(fl);
    } else {
        let fr = load_f64_to_freg(em, info, rhs, V30);
        em.fcmp_d(fl, fr);
    }
    cmp_f64_to_cond(op)
}
