use std::collections::HashMap;

use crate::ir::visit::inst_def;
use crate::ir::{AbiType, Function, InstKind, Param, Type};
use crate::macho::layout::align_up;
use crate::sema::abi::{
    plan_types_abi, plan_variadic_call_abi, AbiFnPlan, AbiParamLoc, AbiRetLoc, HfaBase,
    IndirectCopySlot, ScalarAbiKind, MAX_STACK_ARG_BYTES,
};
use crate::sema::layout::StructLayout;

use super::encode::{
    encode_uimm12, Emitter, COND_NE, R14, R15, R17, R8, R9, SP, V29, V31, X29, XZR,
};
use super::regalloc::{FunctionAnalysis, Loc};

pub(super) struct VariadicExternSig {
    pub(super) params: Vec<Param>,
    pub(super) ret_abi: AbiType,
}

pub(super) struct AbiTables {
    pub(super) fn_plans: HashMap<String, AbiFnPlan>,
    pub(super) fn_type_plans: HashMap<String, AbiFnPlan>,
    pub(super) variadic_externs: HashMap<String, VariadicExternSig>,
}

fn lookup_ssa_var_type(f: &Function, name: &str) -> Option<Type> {
    if let Some(p) = f.params.iter().find(|p| p.name == name) {
        return Some(p.ty);
    }
    for b in &f.blocks {
        if let Some(bp) = b.params.iter().find(|p| p.name == name) {
            return Some(bp.ty);
        }
        for inst in &b.insts {
            if let Some((dst, ty)) = inst_def(&inst.kind) {
                if dst == name {
                    return Some(ty);
                }
            }
        }
    }
    None
}

/// Computes a per-call-site Apple Darwin ARM64 `AbiFnPlan` for a variadic `extern fn` call.
pub(super) fn plan_variadic_extern_call(
    f: &Function,
    vsig: &VariadicExternSig,
    args: &[String],
    struct_layouts: &HashMap<String, StructLayout>,
) -> Result<AbiFnPlan, String> {
    let fixed_n = vsig.params.len();
    if args.len() < fixed_n {
        return Err(format!(
            "variadic call argument count mismatch: got {}, expected at least {}",
            args.len(),
            fixed_n
        ));
    }
    let mut var_tys = Vec::with_capacity(args.len() - fixed_n);
    for a in &args[fixed_n..] {
        let ty = lookup_ssa_var_type(f, a)
            .ok_or_else(|| format!("unknown variadic call argument `%{}`", a))?;
        var_tys.push(ty);
    }
    let plan = plan_variadic_call_abi(&vsig.params, &var_tys, &vsig.ret_abi, struct_layouts)?;
    if plan.stack_bytes_aligned16 > MAX_STACK_ARG_BYTES {
        return Err(format!(
            "variadic call requires {} stack argument bytes (max {})",
            plan.stack_bytes_aligned16, MAX_STACK_ARG_BYTES
        ));
    }
    Ok(plan)
}

/// Computes an ad-hoc Darwin ARM64 `AbiFnPlan` for legacy untyped `call.ptr` / `call.ptr.void`.
pub(super) fn infer_legacy_call_ptr_plan(
    info: &FunctionAnalysis,
    args: &[String],
    ret_ty: Type,
    struct_layouts: &HashMap<String, StructLayout>,
) -> Result<AbiFnPlan, String> {
    let mut arg_abis = Vec::with_capacity(args.len());
    for a in args {
        let abi_ty = if let Some(&loc) = info.locs.get(a) {
            match loc {
                Loc::VReg(_) | Loc::VSlot(_) => AbiType::V128,
                Loc::FReg(_) | Loc::FSlot(_) | Loc::FConst(_) | Loc::FGprConst(_) => AbiType::F64,
                Loc::F32Reg(_) | Loc::F32Slot(_) | Loc::F32Const(_) => AbiType::F32,
                Loc::Reg(_) | Loc::Slot(_) => AbiType::I64,
            }
        } else {
            AbiType::I64
        };
        arg_abis.push(abi_ty);
    }
    let plan = plan_types_abi(&arg_abis, &AbiType::from_ssa_type(ret_ty), struct_layouts)?;
    if plan.stack_bytes_aligned16 > MAX_STACK_ARG_BYTES {
        return Err(format!(
            "indirect call requires {} stack argument bytes (max {})",
            plan.stack_bytes_aligned16, MAX_STACK_ARG_BYTES
        ));
    }
    Ok(plan)
}

fn compute_indirect_copy_offsets(base: usize, slots: &[IndirectCopySlot]) -> (Vec<usize>, usize) {
    let mut rel = 0usize;
    let mut offs = Vec::with_capacity(slots.len());
    for s in slots {
        let al = s.align.max(1);
        rel = align_up(rel, al);
        offs.push(base + rel);
        rel += s.size;
    }
    (offs, rel)
}

pub(super) struct FrameLayout {
    pub(super) callee_pairs: usize,
    pub(super) local_bytes: usize,
    pub(super) stack_alloc_offsets: HashMap<String, usize>,
    pub(super) incoming_struct_offsets: HashMap<String, usize>,
    pub(super) sret_ptr_offset: Option<usize>,
    pub(super) call_indirect_copy_base: usize,
    pub(super) call_sgpr_stage_base: usize,
    pub(super) save_fp_lr: bool,
    pub(super) needs_frame: bool,
}

impl FrameLayout {
    pub(super) fn from_function(
        f: &Function,
        fn_plan: &AbiFnPlan,
        info: &FunctionAnalysis,
        struct_layouts: &HashMap<String, StructLayout>,
        abi_tables: &AbiTables,
        debug_checks: bool,
    ) -> Result<Self, String> {
        let callee_pairs = (info.used_callee_saved.len() + 1) / 2;
        let callee_vpairs = (info.used_callee_vregs.len() + 1) / 2;
        let spill_bytes = align_up(info.spill_slots * 8, 16) + info.vspill_slots * 16;

        // Lay out fixed `stack.alloc`, `stack.alloc.struct`, incoming struct homes,
        // `x8` sret save slot, and outgoing call scratch slots right above the 16B-aligned spill region.
        let mut cur_off = spill_bytes;
        let mut stack_alloc_offsets: HashMap<String, usize> = HashMap::new();
        let mut max_indirect_copy_bytes = 0usize;
        let mut any_call_small_gpr_regs = false;

        let mut note_call_plan = |plan: &AbiFnPlan| {
            let (_, copy_bytes) = compute_indirect_copy_offsets(0, &plan.indirect_copy_slots);
            if copy_bytes > max_indirect_copy_bytes {
                max_indirect_copy_bytes = copy_bytes;
            }
            if plan
                .params
                .iter()
                .any(|p| matches!(p, AbiParamLoc::SmallGprRegs { .. }))
            {
                any_call_small_gpr_regs = true;
            }
        };

        for b in &f.blocks {
            for inst in &b.insts {
                match &inst.kind {
                    InstKind::StackAlloc { dst, size, align } => {
                        let eff_align = (*align as usize).max(1);
                        cur_off = align_up(cur_off, eff_align);
                        stack_alloc_offsets.insert(dst.clone(), cur_off);
                        cur_off += *size as usize;
                    }
                    InstKind::StackAllocStruct { dst, struct_name } => {
                        let layout = struct_layouts
                            .get(struct_name.as_str())
                            .ok_or_else(|| format!("unknown struct `@{}`", struct_name))?;
                        let eff_align = layout.align.max(1);
                        cur_off = align_up(cur_off, eff_align);
                        stack_alloc_offsets.insert(dst.clone(), cur_off);
                        cur_off += layout.size;
                    }
                    InstKind::Call { callee, .. }
                    | InstKind::CallVoid { callee, .. }
                    | InstKind::CallSret { callee, .. } => {
                        if let Some(plan) = abi_tables.fn_plans.get(callee.as_str()) {
                            note_call_plan(plan);
                        }
                    }
                    InstKind::CallPtr { sig: Some(sig), .. }
                    | InstKind::CallPtrVoid { sig: Some(sig), .. }
                    | InstKind::CallPtrSret { sig, .. } => {
                        if let Some(plan) = abi_tables.fn_type_plans.get(sig.as_str()) {
                            note_call_plan(plan);
                        }
                    }
                    _ => {}
                }
            }
        }

        // Home slots for incoming register-passed composite params (`HfaRegs` / `SmallGprRegs`).
        let mut incoming_struct_offsets: HashMap<String, usize> = HashMap::new();
        for (p, loc) in f.params.iter().zip(fn_plan.params.iter()) {
            if !info.locs.contains_key(&p.name) {
                continue;
            }
            match *loc {
                AbiParamLoc::HfaRegs { size, align, .. }
                | AbiParamLoc::SmallGprRegs { size, align, .. } => {
                    cur_off = align_up(cur_off, align.max(1));
                    incoming_struct_offsets.insert(p.name.clone(), cur_off);
                    cur_off += size;
                }
                _ => {}
            }
        }

        // Save slot for incoming `x8` sret destination pointer (`AbiRetLoc::IndirectX8`).
        let sret_ptr_offset = if matches!(fn_plan.ret, AbiRetLoc::IndirectX8 { .. }) {
            cur_off = align_up(cur_off, 8);
            let off = cur_off;
            cur_off += 8;
            Some(off)
        } else {
            None
        };

        // Caller-frame scratch copy area for outgoing `LargeIndirect` struct arguments.
        let call_indirect_copy_base = if max_indirect_copy_bytes > 0 {
            cur_off = align_up(cur_off, 16);
            let base = cur_off;
            cur_off += align_up(max_indirect_copy_bytes, 16);
            base
        } else {
            0
        };

        // Caller-frame 64-byte (8 x 8B) zero-padded staging area for outgoing `SmallGprRegs` args.
        let call_sgpr_stage_base = if any_call_small_gpr_regs {
            cur_off = align_up(cur_off, 16);
            let base = cur_off;
            cur_off += 64;
            base
        } else {
            0
        };

        let local_bytes = align_up(cur_off, 16);
        let save_fp_lr = !info.is_leaf || debug_checks;
        let needs_frame =
            save_fp_lr || callee_pairs > 0 || callee_vpairs > 0 || local_bytes > 0;
        Ok(Self {
            callee_pairs,
            local_bytes,
            stack_alloc_offsets,
            incoming_struct_offsets,
            sret_ptr_offset,
            call_indirect_copy_base,
            call_sgpr_stage_base,
            save_fp_lr,
            needs_frame,
        })
    }

    pub(super) fn total_frame_bytes(&self, info: &FunctionAnalysis) -> usize {
        if self.needs_frame {
            let fp_lr_bytes = if self.save_fp_lr { 16 } else { 0 };
            let callee_gpr_bytes = self.callee_pairs * 16;
            let callee_v_bytes = info.used_callee_vregs.len() * 16;
            fp_lr_bytes + callee_gpr_bytes + callee_v_bytes + self.local_bytes
        } else {
            0
        }
    }
}

/// Emits `sub sp, sp, #bytes` for arbitrary frame sizes (1 inst when encodable as uimm12/lsl12).
pub(super) fn emit_sub_sp(em: &mut Emitter, bytes: usize) {
    if bytes == 0 {
        return;
    }
    if let Some((imm12, sh)) = encode_uimm12(bytes as i64) {
        em.sub_imm_sh(SP, SP, imm12, sh);
    } else if bytes < (1 << 24) {
        let hi = (bytes >> 12) as u32;
        let lo = (bytes & 0xFFF) as u32;
        em.sub_imm_sh(SP, SP, hi, true);
        em.sub_imm(SP, SP, lo);
    } else {
        em.mov_imm64(R15, bytes as i64);
        em.sub_sp_reg(R15);
    }
}

/// Emits `add sp, sp, #bytes` for arbitrary frame sizes (1 inst when encodable as uimm12/lsl12).
pub(super) fn emit_add_sp(em: &mut Emitter, bytes: usize) {
    if bytes == 0 {
        return;
    }
    if let Some((imm12, sh)) = encode_uimm12(bytes as i64) {
        em.add_imm_sh(SP, SP, imm12, sh);
    } else if bytes < (1 << 24) {
        let hi = (bytes >> 12) as u32;
        let lo = (bytes & 0xFFF) as u32;
        em.add_imm_sh(SP, SP, hi, true);
        em.add_imm(SP, SP, lo);
    } else {
        em.mov_imm64(R15, bytes as i64);
        em.add_sp_to_reg(SP, R15);
    }
}

/// Emits `rd = sp + byte_off` (1 instruction `add xD, sp, #off` whenever `off <= 4095` or `lsl #12`).
pub(super) fn emit_sp_offset(em: &mut Emitter, rd: u32, byte_off: usize) {
    if let Some((imm12, sh)) = encode_uimm12(byte_off as i64) {
        em.add_imm_sh(rd, SP, imm12, sh);
    } else if byte_off < (1 << 24) {
        let hi = (byte_off >> 12) as u32;
        let lo = (byte_off & 0xFFF) as u32;
        em.add_imm_sh(rd, SP, hi, true);
        em.add_imm(rd, rd, lo);
    } else {
        em.mov_imm64(R15, byte_off as i64);
        em.add_sp_to_reg(rd, R15);
    }
}

pub(super) fn emit_prologue(em: &mut Emitter, info: &FunctionAnalysis, frame: &FrameLayout) {
    if frame.needs_frame {
        if frame.save_fp_lr {
            em.stp_fp_lr_pre();
            em.mov_from_sp(X29);
        }
        for pair in info.used_callee_saved.chunks(2) {
            if pair.len() == 2 {
                em.stp_pair_pre(pair[0], pair[1]);
            } else {
                em.str_pre16(pair[0]);
            }
        }
        for pair in info.used_callee_vregs.chunks(2) {
            if pair.len() == 2 {
                em.stp_q_pair_pre(pair[0], pair[1]);
            } else {
                em.str_q_pre16(pair[0]);
            }
        }
        emit_sub_sp(em, frame.local_bytes);
    }
}

pub(super) fn emit_epilogue(em: &mut Emitter, info: &FunctionAnalysis, frame: &FrameLayout) {
    if frame.needs_frame {
        emit_add_sp(em, frame.local_bytes);
        for pair in info.used_callee_vregs.chunks(2).rev() {
            if pair.len() == 2 {
                em.ldp_q_pair_post(pair[0], pair[1]);
            } else {
                em.ldr_q_post16(pair[0]);
            }
        }
        for pair in info.used_callee_saved.chunks(2).rev() {
            if pair.len() == 2 {
                em.ldp_pair_post(pair[0], pair[1]);
            } else {
                em.ldr_post16(pair[0]);
            }
        }
        if frame.save_fp_lr {
            em.mov_to_sp(X29);
            em.ldp_fp_lr_post();
        }
    }
    em.ret();
}

/// Copies exactly `size` bytes from `[src_reg]` to `[dst_reg]`.
/// Preserves `src_reg`, `dst_reg`, `R8`, `R9`, `R14`, `R16`, and all allocatable registers.
/// Clobbers only reserved scratch `R15`, `R17`, and `V29`.
pub(super) fn emit_memcpy_const(em: &mut Emitter, dst_reg: u32, src_reg: u32, size: usize) {
    if size == 0 {
        return;
    }
    if size <= 128 {
        let mut off = 0usize;
        while off + 16 <= size {
            let slot16 = off / 16;
            em.ldr_q_uoff(V29, src_reg, slot16);
            em.str_q_uoff(V29, dst_reg, slot16);
            off += 16;
        }
        if off + 8 <= size {
            let slot8 = off / 8;
            em.ldr_uoff(R15, src_reg, slot8);
            em.str_uoff(R15, dst_reg, slot8);
            off += 8;
        }
        if off + 4 <= size {
            let slot4 = (off / 4) as u32;
            em.ldrw_imm(R15, src_reg, slot4);
            em.strw_imm(R15, dst_reg, slot4);
            off += 4;
        }
        if off + 2 <= size {
            let slot2 = (off / 2) as u32;
            em.ldrh_imm(R15, src_reg, slot2);
            em.strh_imm(R15, dst_reg, slot2);
            off += 2;
        }
        if off < size {
            em.ldrb_imm(R15, src_reg, off as u32);
            em.strb_imm(R15, dst_reg, off as u32);
        }
        return;
    }

    let chunks16 = size / 16;
    let rem = size % 16;
    let loop_lbl = em.fresh_label("memcpy");
    em.movz(R17, 0, 0);
    em.mov_imm64(R15, chunks16 as i64);
    em.bind_label(loop_lbl.clone());
    em.ldr_q_reg_off(V29, src_reg, R17);
    em.str_q_reg_off(V29, dst_reg, R17);
    em.add_imm(R17, R17, 16);
    em.sub_imm(R15, R15, 1);
    em.cbnz(R15, loop_lbl);

    let mut left = rem;
    if left >= 8 {
        em.ldr_reg_off(R15, src_reg, R17);
        em.str_reg_off(R15, dst_reg, R17);
        left -= 8;
        if left > 0 {
            em.add_imm(R17, R17, 8);
        }
    }
    if left >= 4 {
        em.ldrw_reg_off(R15, src_reg, R17);
        em.strw_reg_off(R15, dst_reg, R17);
        left -= 4;
        if left > 0 {
            em.add_imm(R17, R17, 4);
        }
    }
    if left >= 2 {
        em.ldrh_reg_off(R15, src_reg, R17);
        em.strh_reg_off(R15, dst_reg, R17);
        left -= 2;
        if left > 0 {
            em.add_imm(R17, R17, 2);
        }
    }
    if left >= 1 {
        em.ldrb_reg_off(R15, src_reg, R17);
        em.strb_reg_off(R15, dst_reg, R17);
    }
}

pub(super) fn emit_load_hfa_from_ptr(
    em: &mut Emitter,
    ptr_reg: u32,
    first_reg: u32,
    base: HfaBase,
    count: u8,
) {
    for i in 0..(count as usize) {
        let vr = first_reg + (i as u32);
        match base {
            HfaBase::F32 => em.ldr_s_uoff(vr, ptr_reg, i),
            HfaBase::F64 => em.ldr_d_uoff(vr, ptr_reg, i),
            HfaBase::V128 => em.ldr_q_uoff(vr, ptr_reg, i),
        }
    }
}

pub(super) fn emit_store_hfa_to_ptr(
    em: &mut Emitter,
    ptr_reg: u32,
    first_reg: u32,
    base: HfaBase,
    count: u8,
) {
    for i in 0..(count as usize) {
        let vr = first_reg + (i as u32);
        match base {
            HfaBase::F32 => em.str_s_uoff(vr, ptr_reg, i),
            HfaBase::F64 => em.str_d_uoff(vr, ptr_reg, i),
            HfaBase::V128 => em.str_q_uoff(vr, ptr_reg, i),
        }
    }
}

fn emit_store_gpr_chunk(
    em: &mut Emitter,
    val_reg: u32,
    ptr_reg: u32,
    base_off: usize,
    chunk_len: usize,
) {
    debug_assert!((1..=8).contains(&chunk_len));
    if chunk_len == 8 {
        em.str_uoff(val_reg, ptr_reg, base_off / 8);
        return;
    }
    em.mov_reg(R15, val_reg);
    let mut off = base_off;
    let mut rem = chunk_len;
    if rem >= 4 {
        em.strw_imm(R15, ptr_reg, (off / 4) as u32);
        off += 4;
        rem -= 4;
        if rem > 0 {
            em.lsr_imm(R15, R15, 32);
        }
    }
    if rem >= 2 {
        em.strh_imm(R15, ptr_reg, (off / 2) as u32);
        off += 2;
        rem -= 2;
        if rem > 0 {
            em.lsr_imm(R15, R15, 16);
        }
    }
    if rem >= 1 {
        em.strb_imm(R15, ptr_reg, off as u32);
    }
}

/// Stores exact `size` (`1..=16`) bytes from `x{first_reg}` (and `x{first_reg+1}` if `size > 8`)
/// into `[ptr_reg]`, never writing past `size`. Clobbers only `R15`.
pub(super) fn emit_store_small_gpr_to_ptr(
    em: &mut Emitter,
    ptr_reg: u32,
    first_reg: u32,
    size: usize,
) {
    if size == 0 {
        return;
    }
    let first_len = size.min(8);
    emit_store_gpr_chunk(em, first_reg, ptr_reg, 0, first_len);
    if size > 8 {
        emit_store_gpr_chunk(em, first_reg + 1, ptr_reg, 8, size - 8);
    }
}

fn emit_load_gpr_chunk(
    em: &mut Emitter,
    dst_reg: u32,
    ptr_reg: u32,
    base_off: usize,
    chunk_len: usize,
) {
    debug_assert!((1..=8).contains(&chunk_len));
    match chunk_len {
        8 => em.ldr_uoff(dst_reg, ptr_reg, base_off / 8),
        4 => em.ldrw_imm(dst_reg, ptr_reg, (base_off / 4) as u32),
        2 => em.ldrh_imm(dst_reg, ptr_reg, (base_off / 2) as u32),
        1 => em.ldrb_imm(dst_reg, ptr_reg, base_off as u32),
        _ => {
            let mut off = base_off;
            let mut rem = chunk_len;
            let mut shift = 0u32;
            let mut first = true;
            if rem >= 4 {
                em.ldrw_imm(dst_reg, ptr_reg, (off / 4) as u32);
                first = false;
                off += 4;
                shift = 32;
                rem -= 4;
            }
            if rem >= 2 {
                if first {
                    em.ldrh_imm(dst_reg, ptr_reg, (off / 2) as u32);
                    first = false;
                } else {
                    em.ldrh_imm(R15, ptr_reg, (off / 2) as u32);
                    em.lsl_imm(R15, R15, shift);
                    em.orr_reg(dst_reg, dst_reg, R15);
                }
                off += 2;
                shift += 16;
                rem -= 2;
            }
            if rem >= 1 {
                if first {
                    em.ldrb_imm(dst_reg, ptr_reg, off as u32);
                } else {
                    em.ldrb_imm(R15, ptr_reg, off as u32);
                    em.lsl_imm(R15, R15, shift);
                    em.orr_reg(dst_reg, dst_reg, R15);
                }
            }
        }
    }
}

/// Loads exact `size` (`1..=16`) bytes from `[ptr_reg]` into `x{first_reg}` (and `x{first_reg+1}`
/// if `size > 8`), zero-padding unused high bits and never reading past `size`. Clobbers only `R15`.
pub(super) fn emit_load_small_gpr_from_ptr(
    em: &mut Emitter,
    ptr_reg: u32,
    first_reg: u32,
    size: usize,
) {
    if size == 0 {
        return;
    }
    let first_len = size.min(8);
    emit_load_gpr_chunk(em, first_reg, ptr_reg, 0, first_len);
    if size > 8 {
        emit_load_gpr_chunk(em, first_reg + 1, ptr_reg, 8, size - 8);
    }
}

/// Apple Darwin ARM64 Rule 1: sign/zero-extend sub-32-bit integers to 32 bits in `w{reg}`.
/// Used for outgoing register arguments and callee `<32b` return values.
pub(super) fn emit_darwin_sub32_ext(em: &mut Emitter, reg: u32, kind: ScalarAbiKind) {
    match kind {
        ScalarAbiKind::I8 => em.sxtb_w(reg, reg),
        ScalarAbiKind::U8 | ScalarAbiKind::Bool => em.uxtb_w(reg, reg),
        ScalarAbiKind::I16 => em.sxth_w(reg, reg),
        ScalarAbiKind::U16 => em.uxth_w(reg, reg),
        ScalarAbiKind::I32
        | ScalarAbiKind::U32
        | ScalarAbiKind::I64
        | ScalarAbiKind::U64
        | ScalarAbiKind::F32
        | ScalarAbiKind::F64
        | ScalarAbiKind::V128 => {}
    }
}

/// Normalizes an incoming narrow C-ABI integer/bool register into canonical 64-bit `linc` SSA `i64`/`bool`.
pub(super) fn emit_narrow_to_ssa64(
    em: &mut Emitter,
    reg: u32,
    kind: ScalarAbiKind,
    normalize_bool: bool,
) {
    match kind {
        ScalarAbiKind::I8 => em.sxtb_x(reg, reg),
        ScalarAbiKind::U8 => em.uxtb_w(reg, reg),
        ScalarAbiKind::I16 => em.sxth_x(reg, reg),
        ScalarAbiKind::U16 => em.uxth_w(reg, reg),
        ScalarAbiKind::I32 => em.sxtw_x(reg, reg),
        ScalarAbiKind::U32 => em.mov_w_reg(reg, reg),
        ScalarAbiKind::Bool if normalize_bool => {
            em.uxtb_w(reg, reg);
            em.cmp_imm(reg, 0);
            em.cset(reg, COND_NE);
        }
        ScalarAbiKind::Bool
        | ScalarAbiKind::I64
        | ScalarAbiKind::U64
        | ScalarAbiKind::F32
        | ScalarAbiKind::F64
        | ScalarAbiKind::V128 => {}
    }
}

fn needs_narrow_to_ssa64(kind: ScalarAbiKind, normalize_bool: bool) -> bool {
    match kind {
        ScalarAbiKind::I8
        | ScalarAbiKind::U8
        | ScalarAbiKind::I16
        | ScalarAbiKind::U16
        | ScalarAbiKind::I32
        | ScalarAbiKind::U32 => true,
        ScalarAbiKind::Bool => normalize_bool,
        _ => false,
    }
}

pub(super) fn emit_incoming_params(
    em: &mut Emitter,
    f: &Function,
    info: &FunctionAnalysis,
    frame: &FrameLayout,
    fn_plan: &AbiFnPlan,
) {
    // 1. Save incoming `x8` sret destination pointer before anything else.
    if let Some(sret_off) = frame.sret_ptr_offset {
        em.str_uoff(R8, SP, sret_off / 8);
    }

    // 2. Spill register-passed composite params (`HfaRegs` / `SmallGprRegs`) into frame homes
    //    BEFORE `emit_parallel_moves` modifies any incoming argument registers.
    for (p, loc) in f.params.iter().zip(fn_plan.params.iter()) {
        let Some(&home_off) = frame.incoming_struct_offsets.get(&p.name) else {
            continue;
        };
        match *loc {
            AbiParamLoc::HfaRegs { first_reg, base, count, .. } => {
                emit_sp_offset(em, R9, home_off);
                emit_store_hfa_to_ptr(em, R9, first_reg, base, count);
            }
            AbiParamLoc::SmallGprRegs { first_reg, size, .. } => {
                emit_sp_offset(em, R9, home_off);
                emit_store_small_gpr_to_ptr(em, R9, first_reg, size);
            }
            _ => {}
        }
    }

    // 3. Move scalar & indirect-pointer register parameters to their allocated SSA locations.
    let mut param_moves: Vec<(Loc, Loc)> = Vec::new();
    let mut narrow_norms: Vec<(Loc, ScalarAbiKind)> = Vec::new();
    let mut struct_ptr_binds: Vec<(Loc, usize)> = Vec::new();
    let mut stack_in_scalars: Vec<(usize, ScalarAbiKind, Loc)> = Vec::new();
    let mut stack_in_indirect: Vec<(usize, Loc)> = Vec::new();
    let total_frame_bytes = frame.total_frame_bytes(info);

    for (p, loc) in f.params.iter().zip(fn_plan.params.iter()) {
        let Some(&dst_loc) = info.locs.get(&p.name) else {
            continue;
        };
        match *loc {
            AbiParamLoc::Gpr { reg, kind } => {
                param_moves.push((Loc::Reg(reg), dst_loc));
                if needs_narrow_to_ssa64(kind, true) {
                    narrow_norms.push((dst_loc, kind));
                }
            }
            AbiParamLoc::FpReg { reg, kind } => {
                let src = match kind {
                    ScalarAbiKind::F32 => Loc::F32Reg(reg),
                    ScalarAbiKind::F64 => Loc::FReg(reg),
                    ScalarAbiKind::V128 => Loc::VReg(reg),
                    _ => unreachable!("non-FP kind in FpReg"),
                };
                param_moves.push((src, dst_loc));
            }
            AbiParamLoc::IndirectGpr { reg, .. } => {
                param_moves.push((Loc::Reg(reg), dst_loc));
            }
            AbiParamLoc::HfaRegs { .. } | AbiParamLoc::SmallGprRegs { .. } => {
                if let Some(&home_off) = frame.incoming_struct_offsets.get(&p.name) {
                    struct_ptr_binds.push((dst_loc, home_off));
                }
            }
            AbiParamLoc::HfaStack { byte_off, .. } | AbiParamLoc::SmallGprStack { byte_off, .. } => {
                struct_ptr_binds.push((dst_loc, total_frame_bytes + byte_off));
            }
            AbiParamLoc::StackScalar { byte_off, kind } => {
                stack_in_scalars.push((total_frame_bytes + byte_off, kind, dst_loc));
            }
            AbiParamLoc::IndirectStack { byte_off, .. } => {
                stack_in_indirect.push((total_frame_bytes + byte_off, dst_loc));
            }
            AbiParamLoc::VariadicStack { .. } => {
                unreachable!("variadic stack parameter is only valid on outgoing calls");
            }
        }
    }

    emit_parallel_moves(em, &param_moves);

    // 4. Normalize narrow integer / bool GPR parameters into canonical 64-bit SSA values.
    for (dst_loc, kind) in narrow_norms {
        match dst_loc {
            Loc::Reg(r) => emit_narrow_to_ssa64(em, r, kind, true),
            Loc::Slot(s) => {
                em.ldr_uoff(R9, SP, s);
                emit_narrow_to_ssa64(em, R9, kind, true);
                em.str_uoff(R9, SP, s);
            }
            _ => unreachable!("expected GPR location for narrow scalar param"),
        }
    }

    // 5. Materialize pointer SSA vars for `val(@Struct)` parameters (`Hfa*` / `SmallGpr*`).
    for (dst_loc, frame_off) in struct_ptr_binds {
        let dreg = dst_reg_or(dst_loc, R9);
        emit_sp_offset(em, dreg, frame_off);
        store_reg_to_loc(em, dreg, dst_loc);
    }

    // 6. Load Darwin natural-alignment packed stack scalar & indirect pointer arguments.
    for (byte_off, kind, dst_loc) in stack_in_scalars {
        match kind {
            ScalarAbiKind::I8 => {
                let dreg = dst_reg_or(dst_loc, R9);
                if byte_off <= 4095 {
                    em.ldrsb_imm(dreg, SP, byte_off as u32);
                } else {
                    emit_sp_offset(em, R14, byte_off);
                    em.ldrsb_imm(dreg, R14, 0);
                }
                store_reg_to_loc(em, dreg, dst_loc);
            }
            ScalarAbiKind::U8 => {
                let dreg = dst_reg_or(dst_loc, R9);
                if byte_off <= 4095 {
                    em.ldrb_imm(dreg, SP, byte_off as u32);
                } else {
                    emit_sp_offset(em, R14, byte_off);
                    em.ldrb_imm(dreg, R14, 0);
                }
                store_reg_to_loc(em, dreg, dst_loc);
            }
            ScalarAbiKind::Bool => {
                let dreg = dst_reg_or(dst_loc, R9);
                if byte_off <= 4095 {
                    em.ldrb_imm(dreg, SP, byte_off as u32);
                } else {
                    emit_sp_offset(em, R14, byte_off);
                    em.ldrb_imm(dreg, R14, 0);
                }
                em.cmp_imm(dreg, 0);
                em.cset(dreg, COND_NE);
                store_reg_to_loc(em, dreg, dst_loc);
            }
            ScalarAbiKind::I16 => {
                let dreg = dst_reg_or(dst_loc, R9);
                if (byte_off & 1) == 0 && byte_off <= 8190 {
                    em.ldrsh_imm(dreg, SP, (byte_off / 2) as u32);
                } else {
                    emit_sp_offset(em, R14, byte_off);
                    em.ldrsh_imm(dreg, R14, 0);
                }
                store_reg_to_loc(em, dreg, dst_loc);
            }
            ScalarAbiKind::U16 => {
                let dreg = dst_reg_or(dst_loc, R9);
                if (byte_off & 1) == 0 && byte_off <= 8190 {
                    em.ldrh_imm(dreg, SP, (byte_off / 2) as u32);
                } else {
                    emit_sp_offset(em, R14, byte_off);
                    em.ldrh_imm(dreg, R14, 0);
                }
                store_reg_to_loc(em, dreg, dst_loc);
            }
            ScalarAbiKind::I32 => {
                let dreg = dst_reg_or(dst_loc, R9);
                if (byte_off & 3) == 0 && byte_off <= 16380 {
                    em.ldrsw_imm(dreg, SP, (byte_off / 4) as u32);
                } else {
                    emit_sp_offset(em, R14, byte_off);
                    em.ldrsw_imm(dreg, R14, 0);
                }
                store_reg_to_loc(em, dreg, dst_loc);
            }
            ScalarAbiKind::U32 => {
                let dreg = dst_reg_or(dst_loc, R9);
                if (byte_off & 3) == 0 && byte_off <= 16380 {
                    em.ldrw_imm(dreg, SP, (byte_off / 4) as u32);
                } else {
                    emit_sp_offset(em, R14, byte_off);
                    em.ldrw_imm(dreg, R14, 0);
                }
                store_reg_to_loc(em, dreg, dst_loc);
            }
            ScalarAbiKind::I64 | ScalarAbiKind::U64 => {
                let dreg = dst_reg_or(dst_loc, R9);
                if (byte_off & 7) == 0 && byte_off <= 32760 {
                    em.ldr_uoff(dreg, SP, byte_off / 8);
                } else {
                    emit_sp_offset(em, R14, byte_off);
                    em.ldr_uoff(dreg, R14, 0);
                }
                store_reg_to_loc(em, dreg, dst_loc);
            }
            ScalarAbiKind::F32 => {
                let fd = dst_f32reg_or(dst_loc, V29);
                if (byte_off & 3) == 0 && byte_off <= 16380 {
                    em.ldr_s_uoff(fd, SP, byte_off / 4);
                } else {
                    emit_sp_offset(em, R14, byte_off);
                    em.ldr_s_uoff(fd, R14, 0);
                }
                store_f32reg_to_loc(em, fd, dst_loc);
            }
            ScalarAbiKind::F64 => {
                let fd = dst_freg_or(dst_loc, V29);
                if (byte_off & 7) == 0 && byte_off <= 32760 {
                    em.ldr_d_uoff(fd, SP, byte_off / 8);
                } else {
                    emit_sp_offset(em, R14, byte_off);
                    em.ldr_d_uoff(fd, R14, 0);
                }
                store_freg_to_loc(em, fd, dst_loc);
            }
            ScalarAbiKind::V128 => {
                let vd = dst_vreg_or(dst_loc, V29);
                if (byte_off & 15) == 0 && byte_off <= 65520 {
                    em.ldr_q_uoff(vd, SP, byte_off / 16);
                } else {
                    emit_sp_offset(em, R14, byte_off);
                    em.ldr_q_uoff(vd, R14, 0);
                }
                store_vreg_to_loc(em, vd, dst_loc);
            }
        }
    }

    for (byte_off, dst_loc) in stack_in_indirect {
        let dreg = dst_reg_or(dst_loc, R9);
        if (byte_off & 7) == 0 && byte_off <= 32760 {
            em.ldr_uoff(dreg, SP, byte_off / 8);
        } else {
            emit_sp_offset(em, R14, byte_off);
            em.ldr_uoff(dreg, R14, 0);
        }
        store_reg_to_loc(em, dreg, dst_loc);
    }
}

pub(super) fn dst_reg_or(loc: Loc, scratch: u32) -> u32 {
    match loc {
        Loc::Reg(r) => r,
        Loc::Slot(_) => scratch,
        _ => unreachable!("expected GPR location"),
    }
}

pub(super) fn dst_f32reg_or(loc: Loc, scratch: u32) -> u32 {
    match loc {
        Loc::F32Reg(v) => v,
        Loc::F32Slot(_) => scratch,
        _ => unreachable!("expected scalar FP f32 location"),
    }
}

pub(super) fn dst_freg_or(loc: Loc, scratch: u32) -> u32 {
    match loc {
        Loc::FReg(v) => v,
        Loc::FSlot(_) => scratch,
        _ => unreachable!("expected scalar FP f64 location"),
    }
}

pub(super) fn dst_vreg_or(loc: Loc, scratch: u32) -> u32 {
    match loc {
        Loc::VReg(v) => v,
        Loc::VSlot(_) => scratch,
        _ => unreachable!("expected NEON v128 location"),
    }
}

pub(super) fn load_var_to_reg(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    var: &str,
    scratch: u32,
) -> u32 {
    load_var_to_reg_biased(em, info, var, scratch, 0)
}

fn load_var_to_reg_biased(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    var: &str,
    scratch: u32,
    slot_bias8: usize,
) -> u32 {
    if let Some(&loc) = info.locs.get(var) {
        match loc {
            Loc::Reg(r) => r,
            Loc::Slot(s) => {
                em.ldr_uoff(scratch, SP, s + slot_bias8);
                scratch
            }
            _ => unreachable!("expected scalar i64/bool var for `{}`", var),
        }
    } else if let Some(&cval) = info.const_i64_map.get(var) {
        em.mov_imm64(scratch, cval);
        scratch
    } else {
        em.movz(scratch, 0, 0);
        scratch
    }
}

pub(super) fn load_f32_to_f32reg(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    var: &str,
    scratch: u32,
) -> u32 {
    load_f32_to_f32reg_biased(em, info, var, scratch, 0)
}

fn load_f32_to_f32reg_biased(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    var: &str,
    scratch: u32,
    slot_bias8: usize,
) -> u32 {
    if let Some(&loc) = info.locs.get(var) {
        match loc {
            Loc::F32Reg(v) => v,
            Loc::F32Slot(s) => {
                em.ldr_s_uoff(scratch, SP, (s + slot_bias8) * 2);
                scratch
            }
            Loc::F32Const(bits) => {
                em.emit_f32_const(scratch, bits);
                scratch
            }
            _ => unreachable!("expected f32 var for `{}`", var),
        }
    } else {
        em.fmov_s_w(scratch, XZR);
        scratch
    }
}

pub(super) fn load_f64_to_freg(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    var: &str,
    scratch: u32,
) -> u32 {
    load_f64_to_freg_biased(em, info, var, scratch, 0)
}

fn load_f64_to_freg_biased(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    var: &str,
    scratch: u32,
    slot_bias8: usize,
) -> u32 {
    if let Some(&loc) = info.locs.get(var) {
        match loc {
            Loc::FReg(v) => v,
            Loc::FSlot(s) => {
                em.ldr_d_uoff(scratch, SP, s + slot_bias8);
                scratch
            }
            Loc::FConst(bits) => {
                em.emit_f64_const(scratch, bits);
                scratch
            }
            Loc::FGprConst(xr) => {
                em.fmov_d_x(scratch, xr);
                scratch
            }
            _ => unreachable!("expected f64 var for `{}`", var),
        }
    } else {
        em.fmov_d_x(scratch, XZR);
        scratch
    }
}

pub(super) fn load_v128_to_vreg(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    var: &str,
    scratch: u32,
) -> u32 {
    load_v128_to_vreg_biased(em, info, var, scratch, 0)
}

fn load_v128_to_vreg_biased(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    var: &str,
    scratch: u32,
    slot_bias8: usize,
) -> u32 {
    if let Some(&loc) = info.locs.get(var) {
        match loc {
            Loc::VReg(v) => v,
            Loc::VSlot(vs) => {
                em.ldr_q_uoff(scratch, SP, vs + (slot_bias8 / 2));
                scratch
            }
            _ => unreachable!("expected v128 var for `{}`", var),
        }
    } else {
        em.vmovi_zero(scratch);
        scratch
    }
}

pub(super) fn store_reg_to_loc(em: &mut Emitter, src_reg: u32, dst: Loc) {
    match dst {
        Loc::Reg(r) => em.mov_reg(r, src_reg),
        Loc::Slot(s) => em.str_uoff(src_reg, SP, s),
        _ => unreachable!("expected GPR dst location"),
    }
}

pub(super) fn store_f32reg_to_loc(em: &mut Emitter, src_freg: u32, dst: Loc) {
    match dst {
        Loc::F32Reg(v) => em.fmov_s_reg(v, src_freg),
        Loc::F32Slot(s) => em.str_s_uoff(src_freg, SP, s * 2),
        _ => unreachable!("expected f32 dst location"),
    }
}

pub(super) fn store_freg_to_loc(em: &mut Emitter, src_freg: u32, dst: Loc) {
    match dst {
        Loc::FReg(v) => em.fmov_d_reg(v, src_freg),
        Loc::FSlot(s) => em.str_d_uoff(src_freg, SP, s),
        _ => unreachable!("expected f64 dst location"),
    }
}

pub(super) fn store_vreg_to_loc(em: &mut Emitter, src_vreg: u32, dst: Loc) {
    match dst {
        Loc::VReg(v) => em.vmov_reg(v, src_vreg),
        Loc::VSlot(vs) => em.str_q_uoff(src_vreg, SP, vs),
        _ => unreachable!("expected NEON v128 dst location"),
    }
}

/// Simple register-only call argument marshaler for internal `__linc_*` runtime syscall helpers
/// (always 1..=3 `i64` args into `x0..x2`, no stack overflow).
pub(super) fn emit_call_arg_moves(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    args: &[String],
) -> Result<(), String> {
    if args.len() > 8 {
        return Err("runtime helper call passes >8 scalar args".to_string());
    }
    let mut moves: Vec<(Loc, Loc)> = Vec::new();
    let mut imm_fills: Vec<(u32, i64)> = Vec::new();
    for (idx, a) in args.iter().enumerate() {
        let r = idx as u32;
        if let Some(&src_loc) = info.locs.get(a) {
            moves.push((src_loc, Loc::Reg(r)));
        } else if let Some(&cval) = info.const_i64_map.get(a) {
            imm_fills.push((r, cval));
        } else {
            imm_fills.push((r, 0));
        }
    }
    emit_parallel_moves(em, &moves);
    for (r, v) in imm_fills {
        em.mov_imm64(r, v);
    }
    Ok(())
}

fn bias_slot_loc(loc: Loc, slot_bias8: usize) -> Loc {
    match loc {
        Loc::Slot(s) => Loc::Slot(s + slot_bias8),
        Loc::F32Slot(s) => Loc::F32Slot(s + slot_bias8),
        Loc::FSlot(s) => Loc::FSlot(s + slot_bias8),
        Loc::VSlot(vs) => Loc::VSlot(vs + (slot_bias8 / 2)),
        other => other,
    }
}

/// Marshals outgoing arguments according to the SSOT Darwin ARM64 `AbiFnPlan`.
/// Preserves `R16` (`callee_ptr` for `call.ptr*`) and `R8` (`sret` `dst_ptr` for `IndirectX8`).
/// Returns the number of bytes subtracted from `sp` (0 when no stack arguments are emitted).
pub(super) fn emit_call_args_abi(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    frame: &FrameLayout,
    plan: &AbiFnPlan,
    args: &[String],
) -> Result<usize, String> {
    if args.len() != plan.params.len() {
        return Err(format!(
            "call argument count mismatch: got {}, expected {}",
            args.len(),
            plan.params.len()
        ));
    }

    let (indirect_copy_offs, _) =
        compute_indirect_copy_offsets(frame.call_indirect_copy_base, &plan.indirect_copy_slots);

    // 1. With SP at rest: copy `LargeIndirect` struct args into caller copy slots and stage
    //    `SmallGprRegs` args into zero-padded 16B staging slots (zero reg conflicts, exact size).
    for (arg_name, ploc) in args.iter().zip(plan.params.iter()) {
        match *ploc {
            AbiParamLoc::IndirectGpr { size, copy_slot_idx, .. }
            | AbiParamLoc::IndirectStack { size, copy_slot_idx, .. } => {
                let src_reg = load_var_to_reg(em, info, arg_name, R14);
                let dst_off = indirect_copy_offs[copy_slot_idx];
                emit_sp_offset(em, R9, dst_off);
                emit_memcpy_const(em, R9, src_reg, size);
            }
            AbiParamLoc::SmallGprRegs { first_reg, regs, size, .. } => {
                let stage_off = frame.call_sgpr_stage_base + (first_reg as usize) * 8;
                emit_sp_offset(em, R9, stage_off);
                em.str_uoff(XZR, R9, 0);
                if regs >= 2 {
                    em.str_uoff(XZR, R9, 1);
                }
                let src_reg = load_var_to_reg(em, info, arg_name, R14);
                emit_memcpy_const(em, R9, src_reg, size);
            }
            _ => {}
        }
    }

    // 2. Allocate outgoing stack argument frame (16-byte aligned) and store Darwin-packed stack args
    //    BEFORE touching any live GPR/FP argument registers.
    let stack_bytes = plan.stack_bytes_aligned16;
    let slot_bias8 = stack_bytes / 8;
    if stack_bytes > 0 {
        emit_sub_sp(em, stack_bytes);
        for (arg_name, ploc) in args.iter().zip(plan.params.iter()) {
            match *ploc {
                AbiParamLoc::StackScalar { byte_off, kind } => match kind {
                    ScalarAbiKind::I8 | ScalarAbiKind::U8 | ScalarAbiKind::Bool => {
                        let r = load_var_to_reg_biased(em, info, arg_name, R9, slot_bias8);
                        em.strb_imm(r, SP, byte_off as u32);
                    }
                    ScalarAbiKind::I16 | ScalarAbiKind::U16 => {
                        let r = load_var_to_reg_biased(em, info, arg_name, R9, slot_bias8);
                        em.strh_imm(r, SP, (byte_off / 2) as u32);
                    }
                    ScalarAbiKind::I32 | ScalarAbiKind::U32 => {
                        let r = load_var_to_reg_biased(em, info, arg_name, R9, slot_bias8);
                        em.strw_imm(r, SP, (byte_off / 4) as u32);
                    }
                    ScalarAbiKind::I64 | ScalarAbiKind::U64 => {
                        let r = load_var_to_reg_biased(em, info, arg_name, R9, slot_bias8);
                        em.str_uoff(r, SP, byte_off / 8);
                    }
                    ScalarAbiKind::F32 => {
                        let f = load_f32_to_f32reg_biased(em, info, arg_name, V29, slot_bias8);
                        em.str_s_uoff(f, SP, byte_off / 4);
                    }
                    ScalarAbiKind::F64 => {
                        let f = load_f64_to_freg_biased(em, info, arg_name, V29, slot_bias8);
                        em.str_d_uoff(f, SP, byte_off / 8);
                    }
                    ScalarAbiKind::V128 => {
                        let v = load_v128_to_vreg_biased(em, info, arg_name, V29, slot_bias8);
                        em.str_q_uoff(v, SP, byte_off / 16);
                    }
                },
                AbiParamLoc::HfaStack { byte_off, size, .. }
                | AbiParamLoc::SmallGprStack { byte_off, size, .. } => {
                    let src_reg = load_var_to_reg_biased(em, info, arg_name, R14, slot_bias8);
                    emit_sp_offset(em, R9, byte_off);
                    emit_memcpy_const(em, R9, src_reg, size);
                }
                AbiParamLoc::IndirectStack { byte_off, copy_slot_idx, .. } => {
                    let copy_off = stack_bytes + indirect_copy_offs[copy_slot_idx];
                    emit_sp_offset(em, R9, copy_off);
                    em.str_uoff(R9, SP, byte_off / 8);
                }
                AbiParamLoc::VariadicStack { byte_off, kind } => {
                    debug_assert_eq!(byte_off % 8, 0);
                    let slot8 = byte_off / 8;
                    match kind {
                        ScalarAbiKind::I64 => {
                            let r = load_var_to_reg_biased(em, info, arg_name, R9, slot_bias8);
                            em.str_uoff(r, SP, slot8);
                        }
                        ScalarAbiKind::Bool => {
                            let r = load_var_to_reg_biased(em, info, arg_name, R9, slot_bias8);
                            em.uxtb_w(R9, r);
                            em.str_uoff(R9, SP, slot8);
                        }
                        ScalarAbiKind::F64 => {
                            let f = load_f64_to_freg_biased(em, info, arg_name, V29, slot_bias8);
                            em.str_d_uoff(f, SP, slot8);
                        }
                        ScalarAbiKind::F32 => {
                            let f = load_f32_to_f32reg_biased(em, info, arg_name, V29, slot_bias8);
                            em.fcvt_d_s(V29, f);
                            em.str_d_uoff(V29, SP, slot8);
                        }
                        other => {
                            unreachable!("unsupported variadic stack scalar kind {:?}", other);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 3. FP/NEON register bank: move scalar FP/V128 args first, then load `HfaRegs` from intact GPR ptrs.
    let mut fp_moves: Vec<(Loc, Loc)> = Vec::new();
    let mut fp_zero_fills: Vec<(u32, ScalarAbiKind)> = Vec::new();
    for (arg_name, ploc) in args.iter().zip(plan.params.iter()) {
        if let AbiParamLoc::FpReg { reg, kind } = *ploc {
            let dst = match kind {
                ScalarAbiKind::F32 => Loc::F32Reg(reg),
                ScalarAbiKind::F64 => Loc::FReg(reg),
                ScalarAbiKind::V128 => Loc::VReg(reg),
                _ => unreachable!("non-FP kind in FpReg"),
            };
            if let Some(&src) = info.locs.get(arg_name) {
                fp_moves.push((bias_slot_loc(src, slot_bias8), dst));
            } else {
                fp_zero_fills.push((reg, kind));
            }
        }
    }
    emit_parallel_moves(em, &fp_moves);
    for (reg, kind) in fp_zero_fills {
        match kind {
            ScalarAbiKind::F32 => em.fmov_s_w(reg, XZR),
            ScalarAbiKind::F64 => em.fmov_d_x(reg, XZR),
            ScalarAbiKind::V128 => em.vmovi_zero(reg),
            _ => unreachable!(),
        }
    }
    for (arg_name, ploc) in args.iter().zip(plan.params.iter()) {
        if let AbiParamLoc::HfaRegs { first_reg, base, count, .. } = *ploc {
            let src_reg = load_var_to_reg_biased(em, info, arg_name, R14, slot_bias8);
            emit_load_hfa_from_ptr(em, src_reg, first_reg, base, count);
        }
    }

    // 4. GPR register bank: move scalar GPR args, fill imms, apply Darwin <32b ext,
    //    then load staged `SmallGprRegs` and compute `IndirectGpr` pointers.
    let mut gpr_moves: Vec<(Loc, Loc)> = Vec::new();
    let mut imm_fills: Vec<(u32, i64)> = Vec::new();
    let mut sub32_exts: Vec<(u32, ScalarAbiKind)> = Vec::new();
    for (arg_name, ploc) in args.iter().zip(plan.params.iter()) {
        if let AbiParamLoc::Gpr { reg, kind } = *ploc {
            if let Some(&src) = info.locs.get(arg_name) {
                gpr_moves.push((bias_slot_loc(src, slot_bias8), Loc::Reg(reg)));
            } else if let Some(&cval) = info.const_i64_map.get(arg_name) {
                imm_fills.push((reg, cval));
            } else {
                imm_fills.push((reg, 0));
            }
            if matches!(
                kind,
                ScalarAbiKind::I8
                    | ScalarAbiKind::U8
                    | ScalarAbiKind::I16
                    | ScalarAbiKind::U16
                    | ScalarAbiKind::Bool
            ) {
                sub32_exts.push((reg, kind));
            }
        }
    }
    emit_parallel_moves(em, &gpr_moves);
    for (r, v) in imm_fills {
        em.mov_imm64(r, v);
    }
    for (r, kind) in sub32_exts {
        emit_darwin_sub32_ext(em, r, kind);
    }
    for ploc in &plan.params {
        match *ploc {
            AbiParamLoc::SmallGprRegs { first_reg, regs, .. } => {
                let stage_off = stack_bytes + frame.call_sgpr_stage_base + (first_reg as usize) * 8;
                em.ldr_uoff(first_reg, SP, stage_off / 8);
                if regs >= 2 {
                    em.ldr_uoff(first_reg + 1, SP, (stage_off + 8) / 8);
                }
            }
            AbiParamLoc::IndirectGpr { reg, copy_slot_idx, .. } => {
                let copy_off = stack_bytes + indirect_copy_offs[copy_slot_idx];
                emit_sp_offset(em, reg, copy_off);
            }
            _ => {}
        }
    }

    Ok(stack_bytes)
}

pub(super) fn build_branch_edge(
    info: &FunctionAnalysis,
    args: &[String],
    param_locs: &[Option<Loc>],
) -> (Vec<(Loc, Loc)>, Vec<(Loc, i64)>) {
    let mut moves = Vec::new();
    let mut imms = Vec::new();
    for (a, dst_opt) in args.iter().zip(param_locs.iter()) {
        let Some(dst) = *dst_opt else { continue };
        if let Some(&src) = info.locs.get(a) {
            if src != dst {
                moves.push((src, dst));
            }
        } else if let Some(&cval) = info.const_i64_map.get(a) {
            imms.push((dst, cval));
        }
    }
    (moves, imms)
}

pub(super) fn emit_edge_moves(em: &mut Emitter, moves: &[(Loc, Loc)], imms: &[(Loc, i64)]) {
    emit_parallel_moves(em, moves);
    for &(dst, cval) in imms {
        let dreg = dst_reg_or(dst, R9);
        em.mov_imm64(dreg, cval);
        store_reg_to_loc(em, dreg, dst);
    }
}

pub(super) fn emit_branch_arg_moves(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    args: &[String],
    param_locs: &[Option<Loc>],
) {
    let (moves, imms) = build_branch_edge(info, args, param_locs);
    emit_edge_moves(em, &moves, &imms);
}

pub(super) fn emit_parallel_moves(em: &mut Emitter, moves: &[(Loc, Loc)]) {
    let mut pending: Vec<(Loc, Loc)> = moves.iter().copied().filter(|(s, d)| s != d).collect();

    while !pending.is_empty() {
        let ready_idx = pending
            .iter()
            .position(|&(_, dst)| !pending.iter().any(|&(s, _)| locs_alias(s, dst)));

        if let Some(idx) = ready_idx {
            let (src, dst) = pending.swap_remove(idx);
            emit_single_move(em, src, dst);
        } else {
            let (src, dst) = pending.pop().unwrap();
            // For any FP/SIMD register cycle (potentially mixing s_k / d_k / q_k on the same physical v_k),
            // preserve the full 128-bit register in v31 in a single `mov v31.16b, v{k}.16b`.
            if let Some(r) = fp_reg_num(dst) {
                em.vmov_reg(V31, r);
            } else {
                let tmp = match dst {
                    Loc::VSlot(_) => Loc::VReg(V31),
                    Loc::FSlot(_) | Loc::FConst(_) | Loc::FGprConst(_) => Loc::FReg(V31),
                    Loc::F32Slot(_) | Loc::F32Const(_) => Loc::F32Reg(V31),
                    Loc::Reg(_) | Loc::Slot(_) => Loc::Reg(R15),
                    Loc::VReg(_) | Loc::FReg(_) | Loc::F32Reg(_) => unreachable!(),
                };
                emit_single_move(em, dst, tmp);
            }
            emit_single_move(em, src, dst);
            for (s, _) in &mut pending {
                if locs_alias(*s, dst) {
                    *s = match *s {
                        Loc::VReg(_) | Loc::VSlot(_) => Loc::VReg(V31),
                        Loc::FReg(_) | Loc::FSlot(_) | Loc::FConst(_) | Loc::FGprConst(_) => {
                            Loc::FReg(V31)
                        }
                        Loc::F32Reg(_) | Loc::F32Slot(_) | Loc::F32Const(_) => Loc::F32Reg(V31),
                        Loc::Reg(_) | Loc::Slot(_) => Loc::Reg(R15),
                    };
                }
            }
        }
    }
}

fn fp_reg_num(loc: Loc) -> Option<u32> {
    match loc {
        Loc::F32Reg(r) | Loc::FReg(r) | Loc::VReg(r) => Some(r),
        _ => None,
    }
}

/// Checks physical aliasing between two locations (`F32Reg(k)`, `FReg(k)`, and `VReg(k)` share ARM64 `v_k`).
fn locs_alias(a: Loc, b: Loc) -> bool {
    if let (Some(x), Some(y)) = (fp_reg_num(a), fp_reg_num(b)) {
        x == y
    } else if let (
        Loc::Reg(x) | Loc::FGprConst(x),
        Loc::Reg(y) | Loc::FGprConst(y),
    ) = (a, b)
    {
        x == y
    } else {
        a == b
    }
}

fn emit_single_move(em: &mut Emitter, src: Loc, dst: Loc) {
    match (src, dst) {
        (Loc::Reg(s), Loc::Reg(d)) => em.mov_reg(d, s),
        (Loc::Slot(s), Loc::Reg(d)) => em.ldr_uoff(d, SP, s),
        (Loc::Reg(s), Loc::Slot(d)) => em.str_uoff(s, SP, d),
        (Loc::Slot(s), Loc::Slot(d)) => {
            em.ldr_uoff(R9, SP, s);
            em.str_uoff(R9, SP, d);
        }
        (Loc::F32Reg(s), Loc::F32Reg(d)) => em.fmov_s_reg(d, s),
        (Loc::F32Slot(s), Loc::F32Reg(d)) => em.ldr_s_uoff(d, SP, s * 2),
        (Loc::F32Reg(s), Loc::F32Slot(d)) => em.str_s_uoff(s, SP, d * 2),
        (Loc::F32Slot(s), Loc::F32Slot(d)) => {
            em.ldr_s_uoff(V29, SP, s * 2);
            em.str_s_uoff(V29, SP, d * 2);
        }
        (Loc::F32Const(bits), Loc::F32Reg(d)) => em.emit_f32_const(d, bits),
        (Loc::F32Const(bits), Loc::F32Slot(d)) => {
            em.emit_f32_const(V29, bits);
            em.str_s_uoff(V29, SP, d * 2);
        }
        (Loc::FReg(s), Loc::FReg(d)) => em.fmov_d_reg(d, s),
        (Loc::FSlot(s), Loc::FReg(d)) => em.ldr_d_uoff(d, SP, s),
        (Loc::FReg(s), Loc::FSlot(d)) => em.str_d_uoff(s, SP, d),
        (Loc::FSlot(s), Loc::FSlot(d)) => {
            em.ldr_d_uoff(V29, SP, s);
            em.str_d_uoff(V29, SP, d);
        }
        (Loc::FConst(bits), Loc::FReg(d)) => em.emit_f64_const(d, bits),
        (Loc::FConst(bits), Loc::FSlot(d)) => {
            em.emit_f64_const(V29, bits);
            em.str_d_uoff(V29, SP, d);
        }
        (Loc::FGprConst(xr), Loc::FReg(d)) => em.fmov_d_x(d, xr),
        (Loc::FGprConst(xr), Loc::FSlot(d)) => {
            em.fmov_d_x(V29, xr);
            em.str_d_uoff(V29, SP, d);
        }
        (_, Loc::FConst(_) | Loc::FGprConst(_) | Loc::F32Const(_)) => {
            unreachable!("cannot overwrite immutable constant location {:?}", dst);
        }
        (Loc::VReg(s), Loc::VReg(d)) => em.vmov_reg(d, s),
        (Loc::VSlot(s), Loc::VReg(d)) => em.ldr_q_uoff(d, SP, s),
        (Loc::VReg(s), Loc::VSlot(d)) => em.str_q_uoff(s, SP, d),
        (Loc::VSlot(s), Loc::VSlot(d)) => {
            em.ldr_q_uoff(V29, SP, s);
            em.str_q_uoff(V29, SP, d);
        }
        _ => unreachable!("mismatched register-bank move {:?} -> {:?}", src, dst),
    }
}
