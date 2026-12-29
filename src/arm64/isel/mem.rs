use std::collections::HashMap;

use crate::ir::{Function, Inst, InstKind};

use super::super::{DebugCollector, TRAP_NULL_PTR};
use super::super::encode::{Emitter, R14, R15, R9, V29, XZR};
use super::super::frame_abi::{
    dst_f32reg_or, dst_freg_or, dst_reg_or, dst_vreg_or, emit_sp_offset, load_f32_to_f32reg,
    load_f64_to_freg, load_v128_to_vreg, load_var_to_reg, store_f32reg_to_loc, store_freg_to_loc,
    store_reg_to_loc, store_vreg_to_loc, FrameLayout,
};
use super::super::regalloc::FunctionAnalysis;
use super::{
    emit_known_buf_bounds_check, emit_null_check_mem, emit_null_check_ptr, push_trap_stub, TrapStub,
};

#[allow(clippy::too_many_arguments)]
fn emit_mem_debug_checks(
    em: &mut Emitter,
    f: &Function,
    info: &FunctionAnalysis,
    known_bufs: &HashMap<String, (usize, i64)>,
    rb: u32,
    base: &str,
    off: &str,
    width: usize,
    line: usize,
    file_off: u32,
    fn_off: u32,
    dbg: &mut Option<&mut DebugCollector>,
    trap_stubs: &mut Vec<TrapStub>,
) {
    emit_known_buf_bounds_check(
        em,
        f,
        info,
        known_bufs,
        base,
        Some(off),
        width,
        line,
        file_off,
        fn_off,
        dbg,
        trap_stubs,
    );
    let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_NULL_PTR, line);
    emit_null_check_mem(em, info, rb, off, &lbl);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_mem_inst(
    em: &mut Emitter,
    f: &Function,
    info: &FunctionAnalysis,
    frame: &FrameLayout,
    str_lens: &HashMap<String, usize>,
    static_layout: &HashMap<String, (usize, usize)>,
    extern_static_got_map: &HashMap<String, usize>,
    known_bufs: &HashMap<String, (usize, i64)>,
    inst: &Inst,
    debug_checks: bool,
    file_off: u32,
    fn_off: u32,
    dbg: &mut Option<&mut DebugCollector>,
    trap_stubs: &mut Vec<TrapStub>,
) -> Result<(), String> {
    match &inst.kind {
        InstKind::ExternAddr { dst, name } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let &got_off = extern_static_got_map
                .get(name.as_str())
                .ok_or_else(|| format!("unknown extern static `@{}`", name))?;
            let dreg = dst_reg_or(dst_loc, R9);
            em.adrp_got_off(dreg, got_off);
            let page_slot8 = (got_off & 0xFFF) / 8;
            em.ldr_uoff(dreg, dreg, page_slot8);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::StrPtr { dst, label } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            em.adr_long(dreg, format!("__str_{}", label));
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::StrLen { dst, label } => {
            let len = *str_lens
                .get(label)
                .ok_or_else(|| format!("missing string length for `@{}`", label))?;
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            em.mov_imm64(dreg, len as i64);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::MemLoadU8 { dst, base, off } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 1, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if (0..=4095).contains(&ov) {
                    em.ldrb_imm(dreg, rb, ov as u32);
                    store_reg_to_loc(em, dreg, dst_loc);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.ldrb_reg_off(dreg, rb, ro);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::MemStoreU8 { base, off, val } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 1, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let rv = load_var_to_reg(em, info, val, R15);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if (0..=4095).contains(&ov) {
                    em.strb_imm(rv, rb, ov as u32);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.strb_reg_off(rv, rb, ro);
        }
        InstKind::MemLoadU16 { dst, base, off } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 2, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 8190 && (ov & 1) == 0 {
                    em.ldrh_imm(dreg, rb, (ov / 2) as u32);
                    store_reg_to_loc(em, dreg, dst_loc);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.ldrh_reg_off(dreg, rb, ro);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::MemStoreU16 { base, off, val } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 2, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let rv = load_var_to_reg(em, info, val, R15);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 8190 && (ov & 1) == 0 {
                    em.strh_imm(rv, rb, (ov / 2) as u32);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.strh_reg_off(rv, rb, ro);
        }
        InstKind::MemLoadU32 { dst, base, off } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 4, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 16380 && (ov & 3) == 0 {
                    em.ldrw_imm(dreg, rb, (ov / 4) as u32);
                    store_reg_to_loc(em, dreg, dst_loc);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.ldrw_reg_off(dreg, rb, ro);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::MemStoreU32 { base, off, val } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 4, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let rv = load_var_to_reg(em, info, val, R15);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 16380 && (ov & 3) == 0 {
                    em.strw_imm(rv, rb, (ov / 4) as u32);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.strw_reg_off(rv, rb, ro);
        }
        InstKind::MemLoadF64 { dst, base, off } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 8, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let fd = dst_freg_or(dst_loc, V29);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 32760 && (ov & 7) == 0 {
                    em.ldr_d_uoff(fd, rb, (ov / 8) as usize);
                    store_freg_to_loc(em, fd, dst_loc);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.ldr_d_reg_off(fd, rb, ro);
            store_freg_to_loc(em, fd, dst_loc);
        }
        InstKind::MemStoreF64 { base, off, val } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 8, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let fv = load_f64_to_freg(em, info, val, V29);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 32760 && (ov & 7) == 0 {
                    em.str_d_uoff(fv, rb, (ov / 8) as usize);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.str_d_reg_off(fv, rb, ro);
        }
        InstKind::MemLoadF32 { dst, base, off } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 4, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let fd = dst_f32reg_or(dst_loc, V29);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 16380 && (ov & 3) == 0 {
                    em.ldr_s_uoff(fd, rb, (ov / 4) as usize);
                    store_f32reg_to_loc(em, fd, dst_loc);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.ldr_s_reg_off(fd, rb, ro);
            store_f32reg_to_loc(em, fd, dst_loc);
        }
        InstKind::MemStoreF32 { base, off, val } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 4, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let fv = load_f32_to_f32reg(em, info, val, V29);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 16380 && (ov & 3) == 0 {
                    em.str_s_uoff(fv, rb, (ov / 4) as usize);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.str_s_reg_off(fv, rb, ro);
        }
        InstKind::MemLoadI8 { dst, base, off } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 1, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if (0..=4095).contains(&ov) {
                    em.ldrsb_imm(dreg, rb, ov as u32);
                    store_reg_to_loc(em, dreg, dst_loc);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.ldrsb_reg_off(dreg, rb, ro);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::MemLoadI16 { dst, base, off } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 2, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 8190 && (ov & 1) == 0 {
                    em.ldrsh_imm(dreg, rb, (ov / 2) as u32);
                    store_reg_to_loc(em, dreg, dst_loc);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.ldrsh_reg_off(dreg, rb, ro);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::MemLoadI32 { dst, base, off } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 4, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 16380 && (ov & 3) == 0 {
                    em.ldrsw_imm(dreg, rb, (ov / 4) as u32);
                    store_reg_to_loc(em, dreg, dst_loc);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.ldrsw_reg_off(dreg, rb, ro);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::MemLoadI64 { dst, base, off } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 8, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 32760 && (ov & 7) == 0 {
                    em.ldr_uoff(dreg, rb, (ov / 8) as usize);
                    store_reg_to_loc(em, dreg, dst_loc);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.ldr_reg_off(dreg, rb, ro);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::MemStoreI64 { base, off, val } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 8, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let rv = load_var_to_reg(em, info, val, R15);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 32760 && (ov & 7) == 0 {
                    em.str_uoff(rv, rb, (ov / 8) as usize);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.str_reg_off(rv, rb, ro);
        }
        InstKind::V128Load { dst, base, off } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 16, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let vd = dst_vreg_or(dst_loc, V29);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 65520 && (ov & 15) == 0 {
                    em.ldr_q_uoff(vd, rb, (ov / 16) as usize);
                    store_vreg_to_loc(em, vd, dst_loc);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.ldr_q_reg_off(vd, rb, ro);
            store_vreg_to_loc(em, vd, dst_loc);
        }
        InstKind::V128Store { base, off, val } => {
            let rb = load_var_to_reg(em, info, base, R9);
            if debug_checks {
                emit_mem_debug_checks(em, f, info, known_bufs, rb, base, off, 16, inst.line, file_off, fn_off, dbg, trap_stubs);
            }
            let vv = load_v128_to_vreg(em, info, val, V29);
            if let Some(&ov) = info.const_i64_map.get(off) {
                if ov >= 0 && ov <= 65520 && (ov & 15) == 0 {
                    em.str_q_uoff(vv, rb, (ov / 16) as usize);
                    return Ok(());
                }
            }
            let ro = load_var_to_reg(em, info, off, R14);
            em.str_q_reg_off(vv, rb, ro);
        }
        InstKind::StaticPtr { dst, name } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let &(bss_off, _) = static_layout
                .get(name.as_str())
                .ok_or_else(|| format!("unknown static buffer `@{}`", name))?;
            let dreg = dst_reg_or(dst_loc, R9);
            em.adrp_bss_off(dreg, bss_off);
            let page_off = (bss_off & 0xFFF) as u32;
            if page_off != 0 {
                em.add_imm(dreg, dreg, page_off);
            }
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::StaticLen { dst, name } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let &(_, sz) = static_layout
                .get(name.as_str())
                .ok_or_else(|| format!("unknown static buffer `@{}`", name))?;
            let dreg = dst_reg_or(dst_loc, R9);
            em.mov_imm64(dreg, sz as i64);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::StackAlloc { dst, .. } | InstKind::StackAllocStruct { dst, .. } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let &off = frame
                .stack_alloc_offsets
                .get(dst.as_str())
                .ok_or_else(|| format!("missing frame offset for stack.alloc `%{}`", dst))?;
            let dreg = dst_reg_or(dst_loc, R9);
            emit_sp_offset(em, dreg, off);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::AtomicLoadI64 { dst, addr } => {
            let ra = load_var_to_reg(em, info, addr, R9);
            if debug_checks {
                emit_known_buf_bounds_check(em, f, info, known_bufs, addr, None, 8, inst.line, file_off, fn_off, dbg, trap_stubs);
                let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_NULL_PTR, inst.line);
                emit_null_check_ptr(em, ra, &lbl);
            }
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            em.ldar_x(dreg, ra);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::AtomicStoreI64 { addr, val } => {
            let ra = load_var_to_reg(em, info, addr, R9);
            if debug_checks {
                emit_known_buf_bounds_check(em, f, info, known_bufs, addr, None, 8, inst.line, file_off, fn_off, dbg, trap_stubs);
                let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_NULL_PTR, inst.line);
                emit_null_check_ptr(em, ra, &lbl);
            }
            let rv = load_var_to_reg(em, info, val, R14);
            em.stlr_x(rv, ra);
        }
        InstKind::AtomicAddI64 { dst, addr, delta } => {
            let ra = load_var_to_reg(em, info, addr, R9);
            if debug_checks {
                emit_known_buf_bounds_check(em, f, info, known_bufs, addr, None, 8, inst.line, file_off, fn_off, dbg, trap_stubs);
                let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_NULL_PTR, inst.line);
                emit_null_check_ptr(em, ra, &lbl);
            }
            let rd = load_var_to_reg(em, info, delta, R14);
            let dreg = info
                .locs
                .get(dst)
                .map(|&l| dst_reg_or(l, R15))
                .unwrap_or(XZR);
            em.ldaddal_x(rd, dreg, ra);
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, dreg, dst_loc);
            }
        }
        InstKind::AtomicXchgI64 { dst, addr, val } => {
            let ra = load_var_to_reg(em, info, addr, R9);
            if debug_checks {
                emit_known_buf_bounds_check(em, f, info, known_bufs, addr, None, 8, inst.line, file_off, fn_off, dbg, trap_stubs);
                let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_NULL_PTR, inst.line);
                emit_null_check_ptr(em, ra, &lbl);
            }
            let rv = load_var_to_reg(em, info, val, R14);
            let dreg = info
                .locs
                .get(dst)
                .map(|&l| dst_reg_or(l, R15))
                .unwrap_or(XZR);
            em.swpal_x(rv, dreg, ra);
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, dreg, dst_loc);
            }
        }
        InstKind::AtomicCasI64 { dst, addr, expected, desired } => {
            let ra = load_var_to_reg(em, info, addr, R14);
            if debug_checks {
                emit_known_buf_bounds_check(em, f, info, known_bufs, addr, None, 8, inst.line, file_off, fn_off, dbg, trap_stubs);
                let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_NULL_PTR, inst.line);
                emit_null_check_ptr(em, ra, &lbl);
            }
            let r_exp = load_var_to_reg(em, info, expected, R9);
            let r_des = load_var_to_reg(em, info, desired, R15);
            // casal overwrites its first register (Rs) with the old memory value.
            em.mov_reg(R9, r_exp);
            em.casal_x(R9, r_des, ra);
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, R9, dst_loc);
            }
        }
        InstKind::AtomicFence => {
            em.dmb_ish();
        }
        _ => unreachable!("non-mem inst routed to emit_mem_inst"),
    }
    Ok(())
}
