use std::collections::HashMap;

use crate::ir::{FieldType, Function, Inst, InstKind};
use crate::sema::layout::StructLayout;

use super::super::{DebugCollector, TRAP_BOUNDS, TRAP_NULL_PTR};
use super::super::encode::{encode_uimm12, Emitter, COND_NE, R14, R15, R9, SHIFT_LSL, V29};
use super::super::frame_abi::{
    dst_f32reg_or, dst_freg_or, dst_reg_or, dst_vreg_or, load_f32_to_f32reg, load_f64_to_freg,
    load_v128_to_vreg, load_var_to_reg, store_f32reg_to_loc, store_freg_to_loc, store_reg_to_loc,
    store_vreg_to_loc,
};
use super::super::regalloc::FunctionAnalysis;
use super::{emit_bounds_check, emit_null_check_ptr, push_trap_stub, TrapStub};

#[allow(clippy::too_many_arguments)]
fn emit_field_known_buf_const_check(
    em: &mut Emitter,
    f: &Function,
    known_bufs: &HashMap<String, (usize, i64)>,
    base: &str,
    field_off: usize,
    access_size: usize,
    line: usize,
    file_off: u32,
    fn_off: u32,
    dbg: &mut Option<&mut DebugCollector>,
    trap_stubs: &mut Vec<TrapStub>,
) {
    if let Some(&(size, base_off)) = known_bufs.get(base) {
        let start = (base_off as i128) + (field_off as i128);
        let end = start + (access_size as i128);
        if start < 0 || end > (size as i128) {
            let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_BOUNDS, line);
            em.b(&lbl);
        }
    }
}

fn effective_elem_arr_len(
    known_bufs: &HashMap<String, (usize, i64)>,
    base: &str,
    field_off: usize,
    stride: usize,
    arr_len: usize,
) -> usize {
    if let Some(&(size, base_off)) = known_bufs.get(base) {
        let start = (base_off as i128) + (field_off as i128);
        if start < 0 || start >= (size as i128) || stride == 0 {
            0
        } else {
            let max_elems = ((size as i128) - start) / (stride as i128);
            arr_len.min(max_elems as usize)
        }
    } else {
        arr_len
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_field_inst(
    em: &mut Emitter,
    f: &Function,
    info: &FunctionAnalysis,
    struct_layouts: &HashMap<String, StructLayout>,
    known_bufs: &HashMap<String, (usize, i64)>,
    inst: &Inst,
    debug_checks: bool,
    file_off: u32,
    fn_off: u32,
    dbg: &mut Option<&mut DebugCollector>,
    trap_stubs: &mut Vec<TrapStub>,
) -> Result<(), String> {
    match &inst.kind {
        InstKind::StructSize { dst, struct_name } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let layout = struct_layouts
                .get(struct_name.as_str())
                .ok_or_else(|| format!("unknown struct `@{}`", struct_name))?;
            let dreg = dst_reg_or(dst_loc, R9);
            em.mov_imm64(dreg, layout.size as i64);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::StructAlign { dst, struct_name } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let layout = struct_layouts
                .get(struct_name.as_str())
                .ok_or_else(|| format!("unknown struct `@{}`", struct_name))?;
            let dreg = dst_reg_or(dst_loc, R9);
            em.mov_imm64(dreg, layout.align as i64);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::StructOffset { dst, struct_name, field } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let fl = struct_layouts
                .get(struct_name.as_str())
                .and_then(|l| l.field(field))
                .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
            let dreg = dst_reg_or(dst_loc, R9);
            em.mov_imm64(dreg, fl.offset as i64);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::FieldPtr { dst, struct_name, field, base } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let fl = struct_layouts
                .get(struct_name.as_str())
                .and_then(|l| l.field(field))
                .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
            let rb = load_var_to_reg(em, info, base, R9);
            let dreg = dst_reg_or(dst_loc, R9);
            let off = fl.offset as i64;
            if off == 0 {
                em.mov_reg(dreg, rb);
            } else if let Some((imm12, sh)) = encode_uimm12(off) {
                em.add_imm_sh(dreg, rb, imm12, sh);
            } else {
                em.mov_imm64(R14, off);
                em.add_reg(dreg, rb, R14);
            }
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::FieldLoad { dst, struct_name, field, base, .. } => {
            let fl = struct_layouts
                .get(struct_name.as_str())
                .and_then(|l| l.field(field))
                .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_field_known_buf_const_check(
                    em,
                    f,
                    known_bufs,
                    base,
                    fl.offset,
                    fl.size,
                    inst.line,
                    file_off,
                    fn_off,
                    dbg,
                    trap_stubs,
                );
                let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_NULL_PTR, inst.line);
                emit_null_check_ptr(em, rb, &lbl);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let off = fl.offset;
            match fl.ty {
                FieldType::I8 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if off <= 4095 {
                        em.ldrsb_imm(dreg, rb, off as u32);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.ldrsb_reg_off(dreg, rb, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::U8 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if off <= 4095 {
                        em.ldrb_imm(dreg, rb, off as u32);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.ldrb_reg_off(dreg, rb, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::Bool => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if off <= 4095 {
                        em.ldrb_imm(dreg, rb, off as u32);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.ldrb_reg_off(dreg, rb, R14);
                    }
                    em.cmp_imm(dreg, 0);
                    em.cset(dreg, COND_NE);
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::I16 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if (off & 1) == 0 && off <= 8190 {
                        em.ldrsh_imm(dreg, rb, (off / 2) as u32);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.ldrsh_reg_off(dreg, rb, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::U16 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if (off & 1) == 0 && off <= 8190 {
                        em.ldrh_imm(dreg, rb, (off / 2) as u32);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.ldrh_reg_off(dreg, rb, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::I32 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if (off & 3) == 0 && off <= 16380 {
                        em.ldrsw_imm(dreg, rb, (off / 4) as u32);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.ldrsw_reg_off(dreg, rb, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::U32 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if (off & 3) == 0 && off <= 16380 {
                        em.ldrw_imm(dreg, rb, (off / 4) as u32);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.ldrw_reg_off(dreg, rb, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::I64 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if (off & 7) == 0 && off <= 32760 {
                        em.ldr_uoff(dreg, rb, off / 8);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.ldr_reg_off(dreg, rb, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::F32 => {
                    let fd = dst_f32reg_or(dst_loc, V29);
                    if (off & 3) == 0 && off <= 16380 {
                        em.ldr_s_uoff(fd, rb, off / 4);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.ldr_s_reg_off(fd, rb, R14);
                    }
                    store_f32reg_to_loc(em, fd, dst_loc);
                }
                FieldType::F64 => {
                    let fd = dst_freg_or(dst_loc, V29);
                    if (off & 7) == 0 && off <= 32760 {
                        em.ldr_d_uoff(fd, rb, off / 8);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.ldr_d_reg_off(fd, rb, R14);
                    }
                    store_freg_to_loc(em, fd, dst_loc);
                }
                FieldType::V128 => {
                    let vd = dst_vreg_or(dst_loc, V29);
                    if (off & 15) == 0 && off <= 65520 {
                        em.ldr_q_uoff(vd, rb, off / 16);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.ldr_q_reg_off(vd, rb, R14);
                    }
                    store_vreg_to_loc(em, vd, dst_loc);
                }
                FieldType::Struct(_) | FieldType::Array(_, _) => {
                    return Err(format!(
                        "cannot field.load composite/array field `@{}.{}`",
                        struct_name, field
                    ));
                }
            }
        }
        InstKind::FieldStore { struct_name, field, base, val } => {
            let fl = struct_layouts
                .get(struct_name.as_str())
                .and_then(|l| l.field(field))
                .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_field_known_buf_const_check(
                    em,
                    f,
                    known_bufs,
                    base,
                    fl.offset,
                    fl.size,
                    inst.line,
                    file_off,
                    fn_off,
                    dbg,
                    trap_stubs,
                );
                let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_NULL_PTR, inst.line);
                emit_null_check_ptr(em, rb, &lbl);
            }
            let off = fl.offset;
            match fl.ty {
                FieldType::I8 | FieldType::U8 | FieldType::Bool => {
                    let rv = load_var_to_reg(em, info, val, R15);
                    if off <= 4095 {
                        em.strb_imm(rv, rb, off as u32);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.strb_reg_off(rv, rb, R14);
                    }
                }
                FieldType::I16 | FieldType::U16 => {
                    let rv = load_var_to_reg(em, info, val, R15);
                    if (off & 1) == 0 && off <= 8190 {
                        em.strh_imm(rv, rb, (off / 2) as u32);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.strh_reg_off(rv, rb, R14);
                    }
                }
                FieldType::I32 | FieldType::U32 => {
                    let rv = load_var_to_reg(em, info, val, R15);
                    if (off & 3) == 0 && off <= 16380 {
                        em.strw_imm(rv, rb, (off / 4) as u32);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.strw_reg_off(rv, rb, R14);
                    }
                }
                FieldType::I64 => {
                    let rv = load_var_to_reg(em, info, val, R15);
                    if (off & 7) == 0 && off <= 32760 {
                        em.str_uoff(rv, rb, off / 8);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.str_reg_off(rv, rb, R14);
                    }
                }
                FieldType::F32 => {
                    let fv = load_f32_to_f32reg(em, info, val, V29);
                    if (off & 3) == 0 && off <= 16380 {
                        em.str_s_uoff(fv, rb, off / 4);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.str_s_reg_off(fv, rb, R14);
                    }
                }
                FieldType::F64 => {
                    let fv = load_f64_to_freg(em, info, val, V29);
                    if (off & 7) == 0 && off <= 32760 {
                        em.str_d_uoff(fv, rb, off / 8);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.str_d_reg_off(fv, rb, R14);
                    }
                }
                FieldType::V128 => {
                    let vv = load_v128_to_vreg(em, info, val, V29);
                    if (off & 15) == 0 && off <= 65520 {
                        em.str_q_uoff(vv, rb, off / 16);
                    } else {
                        em.mov_imm64(R14, off as i64);
                        em.str_q_reg_off(vv, rb, R14);
                    }
                }
                FieldType::Struct(_) | FieldType::Array(_, _) => {
                    return Err(format!(
                        "cannot field.store composite/array field `@{}.{}`",
                        struct_name, field
                    ));
                }
            }
        }
        InstKind::FieldLen { dst, struct_name, field } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let fl = struct_layouts
                .get(struct_name.as_str())
                .and_then(|l| l.field(field))
                .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
            let Some((_, len)) = fl.ty.array_elem() else {
                return Err(format!(
                    "`field.len` requires array field `@{}.{}`",
                    struct_name, field
                ));
            };
            let dreg = dst_reg_or(dst_loc, R9);
            em.mov_imm64(dreg, len as i64);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::FieldElemPtr { dst, struct_name, field, base, idx } => {
            let fl = struct_layouts
                .get(struct_name.as_str())
                .and_then(|l| l.field(field))
                .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
            let Some((_, arr_len)) = fl.ty.array_elem() else {
                return Err(format!(
                    "`field.elem_ptr` requires array field `@{}.{}`",
                    struct_name, field
                ));
            };
            let stride = fl.elem_stride().unwrap();
            if debug_checks {
                let eff_len = effective_elem_arr_len(known_bufs, base, fl.offset, stride, arr_len);
                let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_BOUNDS, inst.line);
                emit_bounds_check(em, info, idx, eff_len, &lbl);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            if let Some(&c_idx) = info.const_i64_map.get(idx) {
                let rb = load_var_to_reg(em, info, base, R9);
                let total_off =
                    (fl.offset as i64).wrapping_add(c_idx.wrapping_mul(stride as i64));
                if total_off == 0 {
                    em.mov_reg(dreg, rb);
                } else if let Some((imm12, sh)) = encode_uimm12(total_off) {
                    em.add_imm_sh(dreg, rb, imm12, sh);
                } else {
                    em.mov_imm64(R14, total_off);
                    em.add_reg(dreg, rb, R14);
                }
            } else {
                let rb = load_var_to_reg(em, info, base, R9);
                let ri = load_var_to_reg(em, info, idx, R14);
                if stride == 1 {
                    em.add_reg(dreg, rb, ri);
                } else if stride.is_power_of_two() && stride.trailing_zeros() <= 62 {
                    em.add_shifted_reg(dreg, rb, ri, SHIFT_LSL, stride.trailing_zeros());
                } else {
                    em.mov_imm64(R15, stride as i64);
                    em.madd_reg(dreg, ri, R15, rb);
                }
                if fl.offset != 0 {
                    let foff = fl.offset as i64;
                    if let Some((imm12, sh)) = encode_uimm12(foff) {
                        em.add_imm_sh(dreg, dreg, imm12, sh);
                    } else {
                        em.mov_imm64(R14, foff);
                        em.add_reg(dreg, dreg, R14);
                    }
                }
            }
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::FieldElemLoad { dst, struct_name, field, base, idx, .. } => {
            let fl = struct_layouts
                .get(struct_name.as_str())
                .and_then(|l| l.field(field))
                .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
            let Some((elem_ty, arr_len)) = fl.ty.array_elem() else {
                return Err(format!(
                    "`field.elem_load` requires array field `@{}.{}`",
                    struct_name, field
                ));
            };
            let stride = fl.elem_stride().unwrap();
            if debug_checks {
                let eff_len = effective_elem_arr_len(known_bufs, base, fl.offset, stride, arr_len);
                let b_lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_BOUNDS, inst.line);
                emit_bounds_check(em, info, idx, eff_len, &b_lbl);
                let rb_chk = load_var_to_reg(em, info, base, R9);
                let n_lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_NULL_PTR, inst.line);
                emit_null_check_ptr(em, rb_chk, &n_lbl);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let (addr_reg, const_off): (u32, i64) =
                if let Some(&c_idx) = info.const_i64_map.get(idx) {
                    let rb = load_var_to_reg(em, info, base, R9);
                    let total_off =
                        (fl.offset as i64).wrapping_add(c_idx.wrapping_mul(stride as i64));
                    (rb, total_off)
                } else {
                    let rb = load_var_to_reg(em, info, base, R9);
                    let ri = load_var_to_reg(em, info, idx, R14);
                    if stride == 1 {
                        em.add_reg(R9, rb, ri);
                    } else if stride.is_power_of_two() && stride.trailing_zeros() <= 62 {
                        em.add_shifted_reg(R9, rb, ri, SHIFT_LSL, stride.trailing_zeros());
                    } else {
                        em.mov_imm64(R15, stride as i64);
                        em.madd_reg(R9, ri, R15, rb);
                    }
                    (R9, fl.offset as i64)
                };
            match elem_ty {
                FieldType::I8 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if (0..=4095).contains(&const_off) {
                        em.ldrsb_imm(dreg, addr_reg, const_off as u32);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.ldrsb_reg_off(dreg, addr_reg, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::U8 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if (0..=4095).contains(&const_off) {
                        em.ldrb_imm(dreg, addr_reg, const_off as u32);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.ldrb_reg_off(dreg, addr_reg, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::Bool => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if (0..=4095).contains(&const_off) {
                        em.ldrb_imm(dreg, addr_reg, const_off as u32);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.ldrb_reg_off(dreg, addr_reg, R14);
                    }
                    em.cmp_imm(dreg, 0);
                    em.cset(dreg, COND_NE);
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::I16 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if const_off >= 0 && (const_off & 1) == 0 && const_off <= 8190 {
                        em.ldrsh_imm(dreg, addr_reg, (const_off / 2) as u32);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.ldrsh_reg_off(dreg, addr_reg, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::U16 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if const_off >= 0 && (const_off & 1) == 0 && const_off <= 8190 {
                        em.ldrh_imm(dreg, addr_reg, (const_off / 2) as u32);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.ldrh_reg_off(dreg, addr_reg, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::I32 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if const_off >= 0 && (const_off & 3) == 0 && const_off <= 16380 {
                        em.ldrsw_imm(dreg, addr_reg, (const_off / 4) as u32);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.ldrsw_reg_off(dreg, addr_reg, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::U32 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if const_off >= 0 && (const_off & 3) == 0 && const_off <= 16380 {
                        em.ldrw_imm(dreg, addr_reg, (const_off / 4) as u32);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.ldrw_reg_off(dreg, addr_reg, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::I64 => {
                    let dreg = dst_reg_or(dst_loc, R9);
                    if const_off >= 0 && (const_off & 7) == 0 && const_off <= 32760 {
                        em.ldr_uoff(dreg, addr_reg, (const_off / 8) as usize);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.ldr_reg_off(dreg, addr_reg, R14);
                    }
                    store_reg_to_loc(em, dreg, dst_loc);
                }
                FieldType::F32 => {
                    let fd = dst_f32reg_or(dst_loc, V29);
                    if const_off >= 0 && (const_off & 3) == 0 && const_off <= 16380 {
                        em.ldr_s_uoff(fd, addr_reg, (const_off / 4) as usize);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.ldr_s_reg_off(fd, addr_reg, R14);
                    }
                    store_f32reg_to_loc(em, fd, dst_loc);
                }
                FieldType::F64 => {
                    let fd = dst_freg_or(dst_loc, V29);
                    if const_off >= 0 && (const_off & 7) == 0 && const_off <= 32760 {
                        em.ldr_d_uoff(fd, addr_reg, (const_off / 8) as usize);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.ldr_d_reg_off(fd, addr_reg, R14);
                    }
                    store_freg_to_loc(em, fd, dst_loc);
                }
                FieldType::V128 => {
                    let vd = dst_vreg_or(dst_loc, V29);
                    if const_off >= 0 && (const_off & 15) == 0 && const_off <= 65520 {
                        em.ldr_q_uoff(vd, addr_reg, (const_off / 16) as usize);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.ldr_q_reg_off(vd, addr_reg, R14);
                    }
                    store_vreg_to_loc(em, vd, dst_loc);
                }
                FieldType::Struct(_) | FieldType::Array(_, _) => {
                    return Err(format!(
                        "cannot field.elem_load composite element of `@{}.{}`",
                        struct_name, field
                    ));
                }
            }
        }
        InstKind::FieldElemStore { struct_name, field, base, idx, val } => {
            let fl = struct_layouts
                .get(struct_name.as_str())
                .and_then(|l| l.field(field))
                .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
            let Some((elem_ty, arr_len)) = fl.ty.array_elem() else {
                return Err(format!(
                    "`field.elem_store` requires array field `@{}.{}`",
                    struct_name, field
                ));
            };
            let stride = fl.elem_stride().unwrap();
            if debug_checks {
                let eff_len = effective_elem_arr_len(known_bufs, base, fl.offset, stride, arr_len);
                let b_lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_BOUNDS, inst.line);
                emit_bounds_check(em, info, idx, eff_len, &b_lbl);
                let rb_chk = load_var_to_reg(em, info, base, R9);
                let n_lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_NULL_PTR, inst.line);
                emit_null_check_ptr(em, rb_chk, &n_lbl);
            }
            let (addr_reg, const_off): (u32, i64) =
                if let Some(&c_idx) = info.const_i64_map.get(idx) {
                    let rb = load_var_to_reg(em, info, base, R9);
                    let total_off =
                        (fl.offset as i64).wrapping_add(c_idx.wrapping_mul(stride as i64));
                    (rb, total_off)
                } else {
                    let rb = load_var_to_reg(em, info, base, R9);
                    let ri = load_var_to_reg(em, info, idx, R14);
                    if stride == 1 {
                        em.add_reg(R9, rb, ri);
                    } else if stride.is_power_of_two() && stride.trailing_zeros() <= 62 {
                        em.add_shifted_reg(R9, rb, ri, SHIFT_LSL, stride.trailing_zeros());
                    } else {
                        em.mov_imm64(R15, stride as i64);
                        em.madd_reg(R9, ri, R15, rb);
                    }
                    (R9, fl.offset as i64)
                };
            match elem_ty {
                FieldType::I8 | FieldType::U8 | FieldType::Bool => {
                    let rv = load_var_to_reg(em, info, val, R15);
                    if (0..=4095).contains(&const_off) {
                        em.strb_imm(rv, addr_reg, const_off as u32);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.strb_reg_off(rv, addr_reg, R14);
                    }
                }
                FieldType::I16 | FieldType::U16 => {
                    let rv = load_var_to_reg(em, info, val, R15);
                    if const_off >= 0 && (const_off & 1) == 0 && const_off <= 8190 {
                        em.strh_imm(rv, addr_reg, (const_off / 2) as u32);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.strh_reg_off(rv, addr_reg, R14);
                    }
                }
                FieldType::I32 | FieldType::U32 => {
                    let rv = load_var_to_reg(em, info, val, R15);
                    if const_off >= 0 && (const_off & 3) == 0 && const_off <= 16380 {
                        em.strw_imm(rv, addr_reg, (const_off / 4) as u32);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.strw_reg_off(rv, addr_reg, R14);
                    }
                }
                FieldType::I64 => {
                    let rv = load_var_to_reg(em, info, val, R15);
                    if const_off >= 0 && (const_off & 7) == 0 && const_off <= 32760 {
                        em.str_uoff(rv, addr_reg, (const_off / 8) as usize);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.str_reg_off(rv, addr_reg, R14);
                    }
                }
                FieldType::F32 => {
                    let fv = load_f32_to_f32reg(em, info, val, V29);
                    if const_off >= 0 && (const_off & 3) == 0 && const_off <= 16380 {
                        em.str_s_uoff(fv, addr_reg, (const_off / 4) as usize);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.str_s_reg_off(fv, addr_reg, R14);
                    }
                }
                FieldType::F64 => {
                    let fv = load_f64_to_freg(em, info, val, V29);
                    if const_off >= 0 && (const_off & 7) == 0 && const_off <= 32760 {
                        em.str_d_uoff(fv, addr_reg, (const_off / 8) as usize);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.str_d_reg_off(fv, addr_reg, R14);
                    }
                }
                FieldType::V128 => {
                    let vv = load_v128_to_vreg(em, info, val, V29);
                    if const_off >= 0 && (const_off & 15) == 0 && const_off <= 65520 {
                        em.str_q_uoff(vv, addr_reg, (const_off / 16) as usize);
                    } else {
                        em.mov_imm64(R14, const_off);
                        em.str_q_reg_off(vv, addr_reg, R14);
                    }
                }
                FieldType::Struct(_) | FieldType::Array(_, _) => {
                    return Err(format!(
                        "cannot field.elem_store composite element of `@{}.{}`",
                        struct_name, field
                    ));
                }
            }
        }
        _ => unreachable!("non-field inst routed to emit_field_inst"),
    }
    Ok(())
}
