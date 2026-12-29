use std::collections::HashMap;

use crate::ir::{Function, Inst, InstKind, Type};
use crate::sema::abi::{AbiRetLoc, ScalarAbiKind};
use crate::sema::layout::StructLayout;

use super::super::{fn_symbol_label, DebugCollector, TRAP_NULL_PTR};
use super::super::encode::{Emitter, R0, R1, R14, R16, R2, R8, R9, V0};
use super::super::frame_abi::{
    dst_reg_or, emit_add_sp, emit_call_arg_moves, emit_call_args_abi, emit_narrow_to_ssa64,
    emit_store_hfa_to_ptr, emit_store_small_gpr_to_ptr, infer_legacy_call_ptr_plan,
    load_var_to_reg, plan_variadic_extern_call, store_f32reg_to_loc, store_freg_to_loc,
    store_reg_to_loc, store_vreg_to_loc, AbiTables, FrameLayout,
};
use super::super::regalloc::{FunctionAnalysis, Loc};
use super::{emit_null_check_ptr, push_trap_stub, TrapStub};

fn emit_store_call_ret(
    em: &mut Emitter,
    ret_loc: &AbiRetLoc,
    dst_loc: Loc,
    normalize_bool: bool,
) {
    match *ret_loc {
        AbiRetLoc::Gpr0(kind) => {
            emit_narrow_to_ssa64(em, R0, kind, normalize_bool);
            store_reg_to_loc(em, R0, dst_loc);
        }
        AbiRetLoc::Fp0(ScalarAbiKind::F32) => store_f32reg_to_loc(em, V0, dst_loc),
        AbiRetLoc::Fp0(ScalarAbiKind::F64) => store_freg_to_loc(em, V0, dst_loc),
        AbiRetLoc::Fp0(ScalarAbiKind::V128) => store_vreg_to_loc(em, V0, dst_loc),
        _ => unreachable!("expected scalar return ABI location, got {:?}", ret_loc),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_call_inst(
    em: &mut Emitter,
    f: &Function,
    abi_tables: &AbiTables,
    info: &FunctionAnalysis,
    frame: &FrameLayout,
    str_lens: &HashMap<String, usize>,
    struct_layouts: &HashMap<String, StructLayout>,
    extern_stub_map: &HashMap<String, String>,
    inst: &Inst,
    debug_checks: bool,
    file_off: u32,
    fn_off: u32,
    dbg: &mut Option<&mut DebugCollector>,
    trap_stubs: &mut Vec<TrapStub>,
) -> Result<(), String> {
    match &inst.kind {
        InstKind::Call { dst, callee, args, .. } => {
            let adhoc;
            let plan = if let Some(vsig) = abi_tables.variadic_externs.get(callee.as_str()) {
                adhoc = plan_variadic_extern_call(f, vsig, args, struct_layouts)?;
                &adhoc
            } else {
                abi_tables
                    .fn_plans
                    .get(callee.as_str())
                    .ok_or_else(|| format!("missing ABI plan for callee `@{}`", callee))?
            };
            let stack_bytes = emit_call_args_abi(em, info, frame, plan, args)?;
            if let Some(d) = dbg.as_deref_mut() {
                d.record_call_site(em.byte_pos(), file_off, inst.line as u32, fn_off);
            }
            let is_extern = if let Some(stub_lbl) = extern_stub_map.get(callee.as_str()) {
                em.bl(stub_lbl.clone());
                true
            } else {
                em.bl(fn_symbol_label(callee));
                false
            };
            emit_add_sp(em, stack_bytes);
            if let Some(&dst_loc) = info.locs.get(dst) {
                emit_store_call_ret(em, &plan.ret, dst_loc, is_extern);
            }
        }
        InstKind::CallVoid { callee, args } => {
            let adhoc;
            let plan = if let Some(vsig) = abi_tables.variadic_externs.get(callee.as_str()) {
                adhoc = plan_variadic_extern_call(f, vsig, args, struct_layouts)?;
                &adhoc
            } else {
                abi_tables
                    .fn_plans
                    .get(callee.as_str())
                    .ok_or_else(|| format!("missing ABI plan for callee `@{}`", callee))?
            };
            let stack_bytes = emit_call_args_abi(em, info, frame, plan, args)?;
            if let Some(d) = dbg.as_deref_mut() {
                d.record_call_site(em.byte_pos(), file_off, inst.line as u32, fn_off);
            }
            if let Some(stub_lbl) = extern_stub_map.get(callee.as_str()) {
                em.bl(stub_lbl.clone());
            } else {
                em.bl(fn_symbol_label(callee));
            }
            emit_add_sp(em, stack_bytes);
        }
        InstKind::CallSret { dst_ptr, callee, args, .. } => {
            let plan = abi_tables
                .fn_plans
                .get(callee.as_str())
                .ok_or_else(|| format!("missing ABI plan for callee `@{}`", callee))?;
            if matches!(plan.ret, AbiRetLoc::IndirectX8 { .. }) {
                let rd = load_var_to_reg(em, info, dst_ptr, R8);
                em.mov_reg(R8, rd);
            }
            let stack_bytes = emit_call_args_abi(em, info, frame, plan, args)?;
            if let Some(d) = dbg.as_deref_mut() {
                d.record_call_site(em.byte_pos(), file_off, inst.line as u32, fn_off);
            }
            if let Some(stub_lbl) = extern_stub_map.get(callee.as_str()) {
                em.bl(stub_lbl.clone());
            } else {
                em.bl(fn_symbol_label(callee));
            }
            emit_add_sp(em, stack_bytes);
            match plan.ret {
                AbiRetLoc::IndirectX8 { .. } => {}
                AbiRetLoc::HfaRegs { base, count, .. } => {
                    let rd = load_var_to_reg(em, info, dst_ptr, R14);
                    emit_store_hfa_to_ptr(em, rd, 0, base, count);
                }
                AbiRetLoc::SmallGprRegs { size, .. } => {
                    let rd = load_var_to_reg(em, info, dst_ptr, R14);
                    emit_store_small_gpr_to_ptr(em, rd, 0, size);
                }
                _ => {
                    return Err(format!(
                        "`call.sret` callee `@{}` does not return a struct value",
                        callee
                    ));
                }
            }
        }
        InstKind::FnPtr { dst, callee } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            if let Some(stub_lbl) = extern_stub_map.get(callee.as_str()) {
                em.adr_long(dreg, stub_lbl.clone());
            } else {
                em.adr_long(dreg, fn_symbol_label(callee));
            }
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::CallPtr { dst, dst_ty, sig, callee_ptr, args } => {
            let adhoc;
            let plan = if let Some(sig_name) = sig {
                abi_tables
                    .fn_type_plans
                    .get(sig_name.as_str())
                    .ok_or_else(|| format!("unknown fn.type `@{}`", sig_name))?
            } else {
                adhoc = infer_legacy_call_ptr_plan(&info, args, *dst_ty, struct_layouts)?;
                &adhoc
            };
            // Load target function pointer into reserved scratch x16 BEFORE moving args.
            let rp = load_var_to_reg(em, info, callee_ptr, R16);
            em.mov_reg(R16, rp);
            let stack_bytes = emit_call_args_abi(em, info, frame, plan, args)?;
            if let Some(d) = dbg.as_deref_mut() {
                d.record_call_site(em.byte_pos(), file_off, inst.line as u32, fn_off);
            }
            em.blr(R16);
            emit_add_sp(em, stack_bytes);
            if let Some(&dst_loc) = info.locs.get(dst) {
                emit_store_call_ret(em, &plan.ret, dst_loc, true);
            }
        }
        InstKind::CallPtrVoid { sig, callee_ptr, args } => {
            let adhoc;
            let plan = if let Some(sig_name) = sig {
                abi_tables
                    .fn_type_plans
                    .get(sig_name.as_str())
                    .ok_or_else(|| format!("unknown fn.type `@{}`", sig_name))?
            } else {
                adhoc = infer_legacy_call_ptr_plan(&info, args, Type::Void, struct_layouts)?;
                &adhoc
            };
            let rp = load_var_to_reg(em, info, callee_ptr, R16);
            em.mov_reg(R16, rp);
            let stack_bytes = emit_call_args_abi(em, info, frame, plan, args)?;
            if let Some(d) = dbg.as_deref_mut() {
                d.record_call_site(em.byte_pos(), file_off, inst.line as u32, fn_off);
            }
            em.blr(R16);
            emit_add_sp(em, stack_bytes);
        }
        InstKind::CallPtrSret { sig, dst_ptr, callee_ptr, args, .. } => {
            let plan = abi_tables
                .fn_type_plans
                .get(sig.as_str())
                .ok_or_else(|| format!("unknown fn.type `@{}`", sig))?;
            let rp = load_var_to_reg(em, info, callee_ptr, R16);
            em.mov_reg(R16, rp);
            if matches!(plan.ret, AbiRetLoc::IndirectX8 { .. }) {
                let rd = load_var_to_reg(em, info, dst_ptr, R8);
                em.mov_reg(R8, rd);
            }
            let stack_bytes = emit_call_args_abi(em, info, frame, plan, args)?;
            if let Some(d) = dbg.as_deref_mut() {
                d.record_call_site(em.byte_pos(), file_off, inst.line as u32, fn_off);
            }
            em.blr(R16);
            emit_add_sp(em, stack_bytes);
            match plan.ret {
                AbiRetLoc::IndirectX8 { .. } => {}
                AbiRetLoc::HfaRegs { base, count, .. } => {
                    let rd = load_var_to_reg(em, info, dst_ptr, R14);
                    emit_store_hfa_to_ptr(em, rd, 0, base, count);
                }
                AbiRetLoc::SmallGprRegs { size, .. } => {
                    let rd = load_var_to_reg(em, info, dst_ptr, R14);
                    emit_store_small_gpr_to_ptr(em, rd, 0, size);
                }
                _ => {
                    return Err(format!(
                        "`call.ptr.sret` fn.type `@{}` does not return a struct value",
                        sig
                    ));
                }
            }
        }
        InstKind::MemAlloc { dst, size } => {
            emit_call_arg_moves(em, info, std::slice::from_ref(size))?;
            if debug_checks {
                let site_idx = dbg
                    .as_deref_mut()
                    .map(|d| d.record_trap_site(file_off, inst.line as u32, fn_off))
                    .unwrap_or(0);
                em.mov_imm64(R1, site_idx as i64);
            }
            em.bl("__linc_alloc");
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, R0, dst_loc);
            }
        }
        InstKind::MemFree { ptr, size } => {
            let args = [ptr.clone(), size.clone()];
            emit_call_arg_moves(em, info, &args)?;
            if debug_checks {
                let site_idx = dbg
                    .as_deref_mut()
                    .map(|d| d.record_trap_site(file_off, inst.line as u32, fn_off))
                    .unwrap_or(0);
                em.mov_imm64(R2, site_idx as i64);
            }
            em.bl("__linc_free");
        }
        InstKind::MemCstrLen { dst, ptr } => {
            if debug_checks {
                let rp = load_var_to_reg(em, info, ptr, R9);
                let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_NULL_PTR, inst.line);
                emit_null_check_ptr(em, rp, &lbl);
            }
            emit_call_arg_moves(em, info, std::slice::from_ref(ptr))?;
            em.bl("__linc_cstr_len");
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, R0, dst_loc);
            }
        }
        InstKind::OsArgc { dst } => {
            let Some(&dst_loc) = info.locs.get(dst) else { return Ok(()) };
            let dreg = dst_reg_or(dst_loc, R9);
            em.adrp_bss(R9);
            em.ldr_uoff(dreg, R9, 1);
            store_reg_to_loc(em, dreg, dst_loc);
        }
        InstKind::OsArgv { dst, idx } => {
            emit_call_arg_moves(em, info, std::slice::from_ref(idx))?;
            em.bl("__linc_argv");
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, R0, dst_loc);
            }
        }
        InstKind::OsEnv { dst, name_ptr } => {
            emit_call_arg_moves(em, info, std::slice::from_ref(name_ptr))?;
            em.bl("__linc_env");
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, R0, dst_loc);
            }
        }
        InstKind::OsOpenRo { dst, path_ptr } => {
            emit_call_arg_moves(em, info, std::slice::from_ref(path_ptr))?;
            em.bl("__linc_open_ro");
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, R0, dst_loc);
            }
        }
        InstKind::OsOpenWo { dst, path_ptr } => {
            emit_call_arg_moves(em, info, std::slice::from_ref(path_ptr))?;
            em.bl("__linc_open_wo");
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, R0, dst_loc);
            }
        }
        InstKind::OsRead { dst, fd, buf, len } => {
            let args = [fd.clone(), buf.clone(), len.clone()];
            emit_call_arg_moves(em, info, &args)?;
            em.bl("__linc_read");
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, R0, dst_loc);
            }
        }
        InstKind::OsWrite { dst, fd, buf, len } => {
            let args = [fd.clone(), buf.clone(), len.clone()];
            emit_call_arg_moves(em, info, &args)?;
            em.bl("__linc_write");
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, R0, dst_loc);
            }
        }
        InstKind::OsClose { fd } => {
            emit_call_arg_moves(em, info, std::slice::from_ref(fd))?;
            em.bl("__linc_close");
        }
        InstKind::OsFileSize { dst, fd } => {
            emit_call_arg_moves(em, info, std::slice::from_ref(fd))?;
            em.bl("__linc_file_size");
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, R0, dst_loc);
            }
        }
        InstKind::OsMmapRo { dst, fd, len } => {
            let args = [fd.clone(), len.clone()];
            emit_call_arg_moves(em, info, &args)?;
            if debug_checks {
                let site_idx = dbg
                    .as_deref_mut()
                    .map(|d| d.record_trap_site(file_off, inst.line as u32, fn_off))
                    .unwrap_or(0);
                em.mov_imm64(R2, site_idx as i64);
            }
            em.bl("__linc_mmap_ro");
            if let Some(&dst_loc) = info.locs.get(dst) {
                store_reg_to_loc(em, R0, dst_loc);
            }
        }
        InstKind::IoWriteStr { label } => {
            let len = *str_lens
                .get(label)
                .ok_or_else(|| format!("missing string length for `@{}`", label))?;
            em.adr_long(R0, format!("__str_{}", label));
            em.mov_imm64(R1, len as i64);
            em.bl("__linc_write_bytes");
        }
        InstKind::IoWriteBuf { ptr, len } => {
            let args = [ptr.clone(), len.clone()];
            emit_call_arg_moves(em, info, &args)?;
            em.bl("__linc_write_bytes");
        }
        InstKind::IoWriteI64 { src } => {
            let rs = load_var_to_reg(em, info, src, R0);
            em.mov_reg(R0, rs);
            em.bl("__linc_write_i64");
        }
        InstKind::IoWriteNl => {
            em.adr_long(R0, "__str_nl");
            em.movz(R1, 1, 0);
            em.bl("__linc_write_bytes");
        }
        InstKind::IoErrStr { label } => {
            let len = *str_lens
                .get(label)
                .ok_or_else(|| format!("missing string length for `@{}`", label))?;
            em.adr_long(R0, format!("__str_{}", label));
            em.mov_imm64(R1, len as i64);
            em.bl("__linc_err_bytes");
        }
        InstKind::IoErrBuf { ptr, len } => {
            let args = [ptr.clone(), len.clone()];
            emit_call_arg_moves(em, info, &args)?;
            em.bl("__linc_err_bytes");
        }
        _ => unreachable!("non-call inst routed to emit_call_inst"),
    }
    Ok(())
}
