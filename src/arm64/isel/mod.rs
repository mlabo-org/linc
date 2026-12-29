mod call;
mod field;
mod mem;
mod scalar;

use std::collections::{HashMap, HashSet};

use crate::ir::{AbiType, BinOpI64, Contract, ContractAtom, Function, InstKind, TerminatorKind};
use crate::sema::abi::{AbiFnPlan, AbiRetLoc};
use crate::sema::layout::StructLayout;

use super::{fn_symbol_label, DebugCollector, TRAP_BOUNDS, TRAP_POST_FAILED, TRAP_PRE_FAILED};
use super::encode::{
    encode_signed_imm12, encode_uimm12, invert_cond, Emitter, COND_EQ, COND_HI, COND_HS, COND_LO,
    COND_NE, R0, R1, R14, R15, R17, R9, SP, V0, V29, V30,
};
use super::frame_abi::{
    build_branch_edge, emit_branch_arg_moves, emit_darwin_sub32_ext, emit_edge_moves,
    emit_epilogue, emit_incoming_params, emit_load_hfa_from_ptr, emit_load_small_gpr_from_ptr,
    emit_memcpy_const, emit_prologue, load_f32_to_f32reg, load_f64_to_freg, load_v128_to_vreg,
    load_var_to_reg, AbiTables, FrameLayout,
};
use super::regalloc::{analyze_and_allocate, FunctionAnalysis, FusedCond, Loc};

use call::emit_call_inst;
use field::emit_field_inst;
use mem::emit_mem_inst;
use scalar::{
    cmp_to_cond, detect_zero_cmp, emit_cmp_flags, emit_fcmp32_flags, emit_fcmp_flags,
    emit_fused_inst, emit_scalar_inst,
};

struct ColdStub {
    stub_label: String,
    moves: Vec<(Loc, Loc)>,
    imm_fills: Vec<(Loc, i64)>,
    target_label: String,
}

pub(super) struct TrapStub {
    label: String,
    trap_code: u32,
    site_idx: u32,
}

pub(super) fn push_trap_stub(
    dbg: &mut Option<&mut DebugCollector>,
    trap_stubs: &mut Vec<TrapStub>,
    fn_name: &str,
    file_off: u32,
    fn_off: u32,
    trap_code: u32,
    line: usize,
) -> String {
    let site_idx = dbg
        .as_deref_mut()
        .map(|d| d.record_trap_site(file_off, line as u32, fn_off))
        .unwrap_or(0);
    let label = format!("__trap_{}_{}", fn_name, trap_stubs.len());
    trap_stubs.push(TrapStub {
        label: label.clone(),
        trap_code,
        site_idx,
    });
    label
}

fn load_contract_atom(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    atom: &ContractAtom,
    ret_var: Option<&str>,
    scratch: u32,
) -> u32 {
    match atom {
        ContractAtom::Var(name) => {
            let var_name = if name == "ret" {
                ret_var.unwrap_or(name.as_str())
            } else {
                name.as_str()
            };
            load_var_to_reg(em, info, var_name, scratch)
        }
        ContractAtom::Int(v) => {
            em.mov_imm64(scratch, *v);
            scratch
        }
        ContractAtom::Bool(b) => {
            em.movz(scratch, u16::from(*b), 0);
            scratch
        }
    }
}

fn emit_contract_check(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    c: &Contract,
    ret_var: Option<&str>,
    trap_lbl: &str,
) {
    let rl = load_contract_atom(em, info, &c.lhs, ret_var, R9);
    let rr = load_contract_atom(em, info, &c.rhs, ret_var, R14);
    em.cmp_reg(rl, rr);
    em.b_cond(invert_cond(cmp_to_cond(c.op)), trap_lbl);
}

pub(super) fn emit_null_check_ptr(em: &mut Emitter, addr_reg: u32, trap_lbl: &str) {
    em.cmp_imm_sh(addr_reg, 1, true); // cmp addr_reg, #0x1000
    em.b_cond(COND_LO, trap_lbl);
}

pub(super) fn emit_null_check_mem(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    base_reg: u32,
    off_var: &str,
    trap_lbl: &str,
) {
    emit_null_check_ptr(em, base_reg, trap_lbl);
    if let Some(&ov) = info.const_i64_map.get(off_var) {
        if ov != 0 {
            if let Some((imm12, sh, is_neg)) = encode_signed_imm12(ov) {
                if is_neg {
                    em.sub_imm_sh(R17, base_reg, imm12, sh);
                } else {
                    em.add_imm_sh(R17, base_reg, imm12, sh);
                }
            } else {
                em.mov_imm64(R17, ov);
                em.add_reg(R17, base_reg, R17);
            }
            emit_null_check_ptr(em, R17, trap_lbl);
        }
    } else {
        let ro = load_var_to_reg(em, info, off_var, R14);
        em.add_reg(R17, base_reg, ro);
        emit_null_check_ptr(em, R17, trap_lbl);
    }
}

pub(super) fn emit_bounds_check(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    idx_var: &str,
    arr_len: usize,
    trap_lbl: &str,
) {
    if let Some(&c_idx) = info.const_i64_map.get(idx_var) {
        if (c_idx as u64) >= (arr_len as u64) {
            em.b(trap_lbl);
        }
        return;
    }
    let ri = load_var_to_reg(em, info, idx_var, R14);
    if let Some((imm12, sh)) = encode_uimm12(arr_len as i64) {
        em.cmp_imm_sh(ri, imm12, sh);
    } else {
        em.mov_imm64(R17, arr_len as i64);
        em.cmp_reg(ri, R17);
    }
    em.b_cond(COND_HS, trap_lbl);
}

/// Builds exact `(total_size, base_offset)` provenance for known `stack.alloc`, `stack.alloc.struct`,
/// `val(@Struct)` params, `static.ptr`, and constant-offset derived pointers. Only called when
/// `debug_checks == true` (zero compile/runtime cost in `--release`).
fn collect_known_debug_bufs(
    f: &Function,
    info: &FunctionAnalysis,
    struct_layouts: &HashMap<String, StructLayout>,
    static_layout: &HashMap<String, (usize, usize)>,
) -> HashMap<String, (usize, i64)> {
    let mut map: HashMap<String, (usize, i64)> = HashMap::new();
    for p in &f.params {
        if let AbiType::ValStruct(ref sname) = p.abi_ty {
            if let Some(l) = struct_layouts.get(sname.as_str()) {
                map.insert(p.name.clone(), (l.size, 0));
            }
        }
    }
    for _ in 0..4 {
        let prev = map.len();
        for b in &f.blocks {
            for inst in &b.insts {
                match &inst.kind {
                    InstKind::StackAlloc { dst, size, .. } => {
                        map.entry(dst.clone()).or_insert((*size as usize, 0));
                    }
                    InstKind::StackAllocStruct { dst, struct_name } => {
                        if let Some(l) = struct_layouts.get(struct_name.as_str()) {
                            map.entry(dst.clone()).or_insert((l.size, 0));
                        }
                    }
                    InstKind::StaticPtr { dst, name } => {
                        if let Some(&(_, sz)) = static_layout.get(name.as_str()) {
                            map.entry(dst.clone()).or_insert((sz, 0));
                        }
                    }
                    InstKind::FieldPtr { dst, struct_name, field, base } => {
                        if let (Some(&(sz, boff)), Some(fl)) = (
                            map.get(base),
                            struct_layouts
                                .get(struct_name.as_str())
                                .and_then(|l| l.field(field)),
                        ) {
                            if let Some(noff) = boff.checked_add(fl.offset as i64) {
                                map.entry(dst.clone()).or_insert((sz, noff));
                            }
                        }
                    }
                    InstKind::FieldElemPtr { dst, struct_name, field, base, idx } => {
                        if let (Some(&(sz, boff)), Some(fl), Some(&c_idx)) = (
                            map.get(base),
                            struct_layouts
                                .get(struct_name.as_str())
                                .and_then(|l| l.field(field)),
                            info.const_i64_map.get(idx),
                        ) {
                            if let Some(stride) = fl.elem_stride() {
                                if let Some(noff) = c_idx
                                    .checked_mul(stride as i64)
                                    .and_then(|d| d.checked_add(fl.offset as i64))
                                    .and_then(|d| boff.checked_add(d))
                                {
                                    map.entry(dst.clone()).or_insert((sz, noff));
                                }
                            }
                        }
                    }
                    InstKind::BinI64 { dst, op: BinOpI64::Add, lhs, rhs } => {
                        if let (Some(&(sz, boff)), Some(&c)) =
                            (map.get(lhs), info.const_i64_map.get(rhs))
                        {
                            if let Some(noff) = boff.checked_add(c) {
                                map.entry(dst.clone()).or_insert((sz, noff));
                            }
                        } else if let (Some(&(sz, boff)), Some(&c)) =
                            (map.get(rhs), info.const_i64_map.get(lhs))
                        {
                            if let Some(noff) = boff.checked_add(c) {
                                map.entry(dst.clone()).or_insert((sz, noff));
                            }
                        }
                    }
                    InstKind::BinI64 { dst, op: BinOpI64::Sub, lhs, rhs } => {
                        if let (Some(&(sz, boff)), Some(&c)) =
                            (map.get(lhs), info.const_i64_map.get(rhs))
                        {
                            if let Some(noff) = boff.checked_sub(c) {
                                map.entry(dst.clone()).or_insert((sz, noff));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if map.len() == prev {
            break;
        }
    }
    map
}

/// Emits a `--debug-checks` runtime bounds check (`E_BOUNDS`) for a memory access of `width` bytes
/// at `base + off` when `base` has a statically known buffer size `(size, base_off)`.
/// Clobbers only `R14`, `R15`, `R17` (preserves `R9` / `rb`).
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_known_buf_bounds_check(
    em: &mut Emitter,
    f: &Function,
    info: &FunctionAnalysis,
    known_bufs: &HashMap<String, (usize, i64)>,
    base_var: &str,
    off_var: Option<&str>,
    width: usize,
    line: usize,
    file_off: u32,
    fn_off: u32,
    dbg: &mut Option<&mut DebugCollector>,
    trap_stubs: &mut Vec<TrapStub>,
) {
    let Some(&(size, base_off)) = known_bufs.get(base_var) else {
        return;
    };
    if width > size {
        let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_BOUNDS, line);
        em.b(&lbl);
        return;
    }
    let max_off = (size - width) as u64;
    let const_off = match off_var {
        None => Some(0i64),
        Some(v) => info.const_i64_map.get(v).copied(),
    };
    if let Some(ov) = const_off {
        let eff = (base_off as i128) + (ov as i128);
        if eff < 0 || (eff as u128) > (max_off as u128) {
            let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_BOUNDS, line);
            em.b(&lbl);
        }
        return;
    }
    let ov_name = off_var.unwrap();
    let lbl = push_trap_stub(dbg, trap_stubs, &f.name, file_off, fn_off, TRAP_BOUNDS, line);
    let ro = load_var_to_reg(em, info, ov_name, R14);
    let eff_reg = if base_off == 0 {
        ro
    } else {
        if let Some((imm12, sh, is_neg)) = encode_signed_imm12(base_off) {
            if is_neg {
                em.sub_imm_sh(R17, ro, imm12, sh);
            } else {
                em.add_imm_sh(R17, ro, imm12, sh);
            }
        } else {
            em.mov_imm64(R15, base_off);
            em.add_reg(R17, ro, R15);
        }
        R17
    };
    if let Some((imm12, sh)) = encode_uimm12(max_off as i64) {
        em.cmp_imm_sh(eff_reg, imm12, sh);
    } else {
        em.mov_imm64(R15, max_off as i64);
        em.cmp_reg(eff_reg, R15);
    }
    em.b_cond(COND_HI, &lbl);
}

pub(super) fn emit_div_zero_check(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    rhs_var: &str,
    trap_lbl: &str,
) {
    if let Some(&c_rhs) = info.const_i64_map.get(rhs_var) {
        if c_rhs == 0 {
            em.b(trap_lbl);
        }
        return;
    }
    let rr = load_var_to_reg(em, info, rhs_var, R14);
    em.cbz(rr, trap_lbl);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_function(
    em: &mut Emitter,
    f: &Function,
    fn_plan: &AbiFnPlan,
    abi_tables: &AbiTables,
    str_lens: &HashMap<String, usize>,
    struct_layouts: &HashMap<String, StructLayout>,
    static_layout: &HashMap<String, (usize, usize)>,
    extern_stub_map: &HashMap<String, String>,
    extern_static_got_map: &HashMap<String, usize>,
    debug_checks: bool,
    file_path: &str,
    mut dbg: Option<&mut DebugCollector>,
) -> Result<(), String> {
    let info = analyze_and_allocate(f, fn_plan, debug_checks);
    let frame =
        FrameLayout::from_function(f, fn_plan, &info, struct_layouts, abi_tables, debug_checks)?;

    let (file_off, fn_off) = if let Some(d) = dbg.as_deref_mut() {
        (
            d.intern_json_escaped(file_path),
            d.intern_json_escaped(f.display_name()),
        )
    } else {
        (0, 0)
    };
    let known_bufs = if debug_checks {
        collect_known_debug_bufs(f, &info, struct_layouts, static_layout)
    } else {
        HashMap::new()
    };
    let mut trap_stubs: Vec<TrapStub> = Vec::new();
    let fn_start = em.byte_pos();

    em.bind_symbol(fn_symbol_label(&f.name));
    emit_prologue(em, &info, &frame);
    emit_incoming_params(em, f, &info, &frame, fn_plan);

    if debug_checks {
        for c in &f.pre {
            let lbl = push_trap_stub(
                &mut dbg,
                &mut trap_stubs,
                &f.name,
                file_off,
                fn_off,
                TRAP_PRE_FAILED,
                c.line,
            );
            emit_contract_check(em, &info, c, None, &lbl);
        }
    }

    let block_param_locs: HashMap<&str, Vec<Option<Loc>>> = f
        .blocks
        .iter()
        .map(|b| {
            let v: Vec<Option<Loc>> =
                b.params.iter().map(|p| info.locs.get(&p.name).copied()).collect();
            (b.label.as_str(), v)
        })
        .collect();

    let label_to_idx: HashMap<&str, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.as_str(), i))
        .collect();

    // Identify loop headers (blocks targeted by any backward branch) for 16-byte fetch alignment.
    let mut loop_headers: HashSet<usize> = HashSet::new();
    for (bidx, b) in f.blocks.iter().enumerate() {
        if let Some(ref term) = b.term {
            let mut mark_if_back = |lbl: &str| {
                if let Some(&ti) = label_to_idx.get(lbl) {
                    if ti <= bidx {
                        loop_headers.insert(ti);
                    }
                }
            };
            match &term.kind {
                TerminatorKind::Br(tgt) => mark_if_back(&tgt.label),
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    mark_if_back(&then_target.label);
                    mark_if_back(&else_target.label);
                }
                _ => {}
            }
        }
    }

    let mut cold_stubs: Vec<ColdStub> = Vec::new();

    for (bidx, b) in f.blocks.iter().enumerate() {
        if loop_headers.contains(&bidx) {
            em.align_16();
        }
        em.bind_label(format!("__blk_{}_{}", f.name, b.label));
        let next_blk_label = f.blocks.get(bidx + 1).map(|nb| nb.label.as_str());

        let mut iidx = 0usize;
        while iidx < b.insts.len() {
            let cur_iidx = iidx;
            iidx += 1;
            let inst = &b.insts[cur_iidx];
            if info.elided_insts.contains(&(bidx, cur_iidx)) {
                continue;
            }

            // Generic ARM64 pair-load / pair-store fusion for adjacent 16-byte V128 loads/stores.
            // Disabled under `--debug-checks` so each load/store gets its own exact null check & line.
            if !debug_checks
                && cur_iidx + 1 < b.insts.len()
                && !info.elided_insts.contains(&(bidx, cur_iidx + 1))
                && !info.fused_insts.contains_key(&(bidx, cur_iidx))
                && !info.fused_insts.contains_key(&(bidx, cur_iidx + 1))
            {
                match (&b.insts[cur_iidx].kind, &b.insts[cur_iidx + 1].kind) {
                    (
                        InstKind::V128Load { dst: d1, base: b1, off: o1 },
                        InstKind::V128Load { dst: d2, base: b2, off: o2 },
                    ) if b1 == b2 => {
                        if let (Some(&v1), Some(&v2)) =
                            (info.const_i64_map.get(o1), info.const_i64_map.get(o2))
                        {
                            if (0..=1008).contains(&v1) && (v1 & 15) == 0 && v2 == v1 + 16 {
                                if let (Some(&Loc::VReg(vt1)), Some(&Loc::VReg(vt2))) =
                                    (info.locs.get(d1), info.locs.get(d2))
                                {
                                    if vt1 != vt2 {
                                        let rb = load_var_to_reg(em, &info, b1, R9);
                                        em.ldp_q_off(vt1, vt2, rb, (v1 / 16) as i32);
                                        iidx += 1;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    (
                        InstKind::V128Store { base: b1, off: o1, val: val1 },
                        InstKind::V128Store { base: b2, off: o2, val: val2 },
                    ) if b1 == b2 => {
                        if let (Some(&v1), Some(&v2)) =
                            (info.const_i64_map.get(o1), info.const_i64_map.get(o2))
                        {
                            if (0..=1008).contains(&v1) && (v1 & 15) == 0 && v2 == v1 + 16 {
                                let rb = load_var_to_reg(em, &info, b1, R9);
                                let vv1 = load_v128_to_vreg(em, &info, val1, V29);
                                let vv2 = load_v128_to_vreg(em, &info, val2, V30);
                                em.stp_q_off(vv1, vv2, rb, (v1 / 16) as i32);
                                iidx += 1;
                                continue;
                            }
                        }
                    }
                    _ => {}
                }
            }


            if let Some(fi) = info.fused_insts.get(&(bidx, cur_iidx)) {
                emit_fused_inst(em, &info, inst, fi);
                continue;
            }

            match &inst.kind {
                InstKind::ConstI64 { .. }
                | InstKind::ConstBool { .. }
                | InstKind::BinI64 { .. }
                | InstKind::NegI64 { .. }
                | InstKind::CtzI64 { .. }
                | InstKind::CmpI64 { .. }
                | InstKind::NotBool { .. }
                | InstKind::BinBool { .. }
                | InstKind::SelectI64 { .. }
                | InstKind::SextI8 { .. }
                | InstKind::SextI16 { .. }
                | InstKind::SextI32 { .. }
                | InstKind::ZextU32 { .. }
                | InstKind::V128Zero { .. }
                | InstKind::V128SplatU8 { .. }
                | InstKind::V128SplatI64 { .. }
                | InstKind::V128Bin { .. }
                | InstKind::V128Not { .. }
                | InstKind::V128Ext { .. }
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
                | InstKind::F32FromBits { .. } => {
                    emit_scalar_inst(
                        em,
                        f,
                        &info,
                        inst,
                        debug_checks,
                        file_off,
                        fn_off,
                        &mut dbg,
                        &mut trap_stubs,
                    );
                }
                InstKind::Call { .. }
                | InstKind::CallVoid { .. }
                | InstKind::CallSret { .. }
                | InstKind::FnPtr { .. }
                | InstKind::CallPtr { .. }
                | InstKind::CallPtrVoid { .. }
                | InstKind::CallPtrSret { .. }
                | InstKind::MemAlloc { .. }
                | InstKind::MemFree { .. }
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
                | InstKind::IoErrBuf { .. } => {
                    emit_call_inst(
                        em,
                        f,
                        abi_tables,
                        &info,
                        &frame,
                        str_lens,
                        struct_layouts,
                        extern_stub_map,
                        inst,
                        debug_checks,
                        file_off,
                        fn_off,
                        &mut dbg,
                        &mut trap_stubs,
                    )?;
                }
                InstKind::StructSize { .. }
                | InstKind::StructAlign { .. }
                | InstKind::StructOffset { .. }
                | InstKind::FieldPtr { .. }
                | InstKind::FieldLoad { .. }
                | InstKind::FieldStore { .. }
                | InstKind::FieldLen { .. }
                | InstKind::FieldElemPtr { .. }
                | InstKind::FieldElemLoad { .. }
                | InstKind::FieldElemStore { .. } => {
                    emit_field_inst(
                        em,
                        f,
                        &info,
                        struct_layouts,
                        &known_bufs,
                        inst,
                        debug_checks,
                        file_off,
                        fn_off,
                        &mut dbg,
                        &mut trap_stubs,
                    )?;
                }
                InstKind::ExternAddr { .. }
                | InstKind::StrPtr { .. }
                | InstKind::StrLen { .. }
                | InstKind::MemLoadU8 { .. }
                | InstKind::MemStoreU8 { .. }
                | InstKind::MemLoadU16 { .. }
                | InstKind::MemStoreU16 { .. }
                | InstKind::MemLoadU32 { .. }
                | InstKind::MemStoreU32 { .. }
                | InstKind::MemLoadF64 { .. }
                | InstKind::MemStoreF64 { .. }
                | InstKind::MemLoadF32 { .. }
                | InstKind::MemStoreF32 { .. }
                | InstKind::MemLoadI8 { .. }
                | InstKind::MemLoadI16 { .. }
                | InstKind::MemLoadI32 { .. }
                | InstKind::MemLoadI64 { .. }
                | InstKind::MemStoreI64 { .. }
                | InstKind::V128Load { .. }
                | InstKind::V128Store { .. }
                | InstKind::StaticPtr { .. }
                | InstKind::StaticLen { .. }
                | InstKind::StackAlloc { .. }
                | InstKind::StackAllocStruct { .. }
                | InstKind::AtomicLoadI64 { .. }
                | InstKind::AtomicStoreI64 { .. }
                | InstKind::AtomicAddI64 { .. }
                | InstKind::AtomicXchgI64 { .. }
                | InstKind::AtomicCasI64 { .. }
                | InstKind::AtomicFence => {
                    emit_mem_inst(
                        em,
                        f,
                        &info,
                        &frame,
                        str_lens,
                        static_layout,
                        extern_static_got_map,
                        &known_bufs,
                        inst,
                        debug_checks,
                        file_off,
                        fn_off,
                        &mut dbg,
                        &mut trap_stubs,
                    )?;
                }
            }
        }

        // Terminator
        let term = b.term.as_ref().ok_or_else(|| "missing terminator".to_string())?;
        match &term.kind {
            TerminatorKind::RetI64(v) | TerminatorKind::RetBool(v) => {
                if debug_checks {
                    for c in &f.post {
                        let lbl = push_trap_stub(
                            &mut dbg,
                            &mut trap_stubs,
                            &f.name,
                            file_off,
                            fn_off,
                            TRAP_POST_FAILED,
                            c.line,
                        );
                        emit_contract_check(em, &info, c, Some(v.as_str()), &lbl);
                    }
                }
                let rv = load_var_to_reg(em, &info, v, R0);
                em.mov_reg(R0, rv);
                if let AbiRetLoc::Gpr0(kind) = fn_plan.ret {
                    emit_darwin_sub32_ext(em, R0, kind);
                }
                emit_epilogue(em, &info, &frame);
            }
            TerminatorKind::RetF32(v) => {
                let fv = load_f32_to_f32reg(em, &info, v, V0);
                em.fmov_s_reg(V0, fv);
                emit_epilogue(em, &info, &frame);
            }
            TerminatorKind::RetF64(v) => {
                let fv = load_f64_to_freg(em, &info, v, V0);
                em.fmov_d_reg(V0, fv);
                emit_epilogue(em, &info, &frame);
            }
            TerminatorKind::RetV128(v) => {
                let vv = load_v128_to_vreg(em, &info, v, V0);
                em.vmov_reg(V0, vv);
                emit_epilogue(em, &info, &frame);
            }
            TerminatorKind::RetStruct { ptr, .. } => {
                let rp = load_var_to_reg(em, &info, ptr, R14);
                match fn_plan.ret {
                    AbiRetLoc::HfaRegs { base, count, .. } => {
                        emit_load_hfa_from_ptr(em, rp, 0, base, count);
                    }
                    AbiRetLoc::SmallGprRegs { size, .. } => {
                        em.mov_reg(R14, rp);
                        emit_load_small_gpr_from_ptr(em, R14, 0, size);
                    }
                    AbiRetLoc::IndirectX8 { size, .. } => {
                        let sret_off = frame
                            .sret_ptr_offset
                            .ok_or_else(|| "missing sret pointer save slot".to_string())?;
                        em.ldr_uoff(R9, SP, sret_off / 8);
                        emit_memcpy_const(em, R9, rp, size);
                    }
                    _ => {
                        return Err(format!(
                            "`ret.struct` in function `@{}` without struct return ABI",
                            f.display_name()
                        ));
                    }
                }
                emit_epilogue(em, &info, &frame);
            }
            TerminatorKind::RetVoid => {
                emit_epilogue(em, &info, &frame);
            }
            TerminatorKind::Br(tgt) => {
                emit_branch_arg_moves(em, &info, &tgt.args, &block_param_locs[tgt.label.as_str()]);
                if next_blk_label != Some(tgt.label.as_str()) {
                    em.b(format!("__blk_{}_{}", f.name, tgt.label));
                }
            }
            TerminatorKind::Cbr { cond, then_target, else_target } => {
                let (then_moves, then_imms) = build_branch_edge(
                    &info,
                    &then_target.args,
                    &block_param_locs[then_target.label.as_str()],
                );
                let (else_moves, else_imms) = build_branch_edge(
                    &info,
                    &else_target.args,
                    &block_param_locs[else_target.label.as_str()],
                );
                let then_clean = then_moves.is_empty() && then_imms.is_empty();
                let else_clean = else_moves.is_empty() && else_imms.is_empty();

                let then_lbl = format!("__blk_{}_{}", f.name, then_target.label);
                let else_lbl = format!("__blk_{}_{}", f.name, else_target.label);
                let then_is_back = label_to_idx
                    .get(then_target.label.as_str())
                    .map(|&idx| idx <= bidx)
                    .unwrap_or(false);
                let else_is_back = label_to_idx
                    .get(else_target.label.as_str())
                    .map(|&idx| idx <= bidx)
                    .unwrap_or(false);
                let fused_cond = info.fused_cbr.get(&bidx);

                if then_clean && else_clean {
                    if next_blk_label == Some(else_target.label.as_str()) {
                        emit_cond_branch(em, &info, fused_cond, cond, false, &then_lbl);
                    } else if next_blk_label == Some(then_target.label.as_str()) {
                        emit_cond_branch(em, &info, fused_cond, cond, true, &else_lbl);
                    } else {
                        emit_cond_branch(em, &info, fused_cond, cond, false, &then_lbl);
                        em.b(else_lbl);
                    }
                } else if else_clean && next_blk_label == Some(then_target.label.as_str()) {
                    emit_cond_branch(em, &info, fused_cond, cond, true, &else_lbl);
                    emit_edge_moves(em, &then_moves, &then_imms);
                } else if then_clean && next_blk_label == Some(else_target.label.as_str()) {
                    emit_cond_branch(em, &info, fused_cond, cond, false, &then_lbl);
                    emit_edge_moves(em, &else_moves, &else_imms);
                } else if else_clean
                    && next_blk_label == Some(else_target.label.as_str())
                    && !then_is_back
                {
                    let stub_lbl = format!("cold_then_{}_{}", f.name, bidx);
                    emit_cond_branch(em, &info, fused_cond, cond, false, &stub_lbl);
                    cold_stubs.push(ColdStub {
                        stub_label: stub_lbl,
                        moves: then_moves,
                        imm_fills: then_imms,
                        target_label: then_lbl,
                    });
                } else if then_clean
                    && next_blk_label == Some(then_target.label.as_str())
                    && !else_is_back
                {
                    let stub_lbl = format!("cold_else_{}_{}", f.name, bidx);
                    emit_cond_branch(em, &info, fused_cond, cond, true, &stub_lbl);
                    cold_stubs.push(ColdStub {
                        stub_label: stub_lbl,
                        moves: else_moves,
                        imm_fills: else_imms,
                        target_label: else_lbl,
                    });
                } else if else_is_back
                    && then_clean
                    && next_blk_label == Some(then_target.label.as_str())
                {
                    // Keep hot backedge moves inline (only 1 branch per loop iteration) and branch to exit.
                    emit_cond_branch(em, &info, fused_cond, cond, false, &then_lbl);
                    emit_edge_moves(em, &else_moves, &else_imms);
                    em.b(else_lbl);
                } else if then_is_back
                    && else_clean
                    && next_blk_label == Some(else_target.label.as_str())
                {
                    emit_cond_branch(em, &info, fused_cond, cond, true, &else_lbl);
                    emit_edge_moves(em, &then_moves, &then_imms);
                    em.b(then_lbl);
                } else {
                    let else_stub = format!("cbr_else_{}_{}", f.name, bidx);
                    emit_cond_branch(em, &info, fused_cond, cond, true, &else_stub);
                    emit_edge_moves(em, &then_moves, &then_imms);
                    em.b(then_lbl);
                    em.bind_label(else_stub);
                    emit_edge_moves(em, &else_moves, &else_imms);
                    if next_blk_label != Some(else_target.label.as_str()) {
                        em.b(else_lbl);
                    }
                }
            }
        }
    }

    // Emit outlined cold edge stubs after all hot blocks of this function.
    for stub in cold_stubs {
        em.bind_label(stub.stub_label);
        emit_edge_moves(em, &stub.moves, &stub.imm_fills);
        em.b(stub.target_label);
    }

    // Emit outlined cold `--debug-checks` trap stubs (3 instructions each, jumping to `__linc_panic_trap`).
    for ts in trap_stubs {
        em.bind_label(ts.label);
        em.movz(R0, ts.trap_code as u16, 0);
        em.mov_imm64(R1, ts.site_idx as i64);
        em.b("__linc_panic_trap");
    }

    if let Some(d) = dbg.as_deref_mut() {
        let fn_end = em.byte_pos();
        d.record_fn_range(fn_start, fn_end, file_off, f.line as u32, fn_off);
    }

    Ok(())
}

/// Emits a single-instruction (or cmp+b.cond) conditional branch to `target`.
/// If `invert == false`, branches when condition is TRUE; if `invert == true`, branches when FALSE.
fn emit_cond_branch(
    em: &mut Emitter,
    info: &FunctionAnalysis,
    fused: Option<&FusedCond>,
    cond_var: &str,
    invert: bool,
    target: &str,
) {
    match fused {
        Some(FusedCond::BitTest { var, bit, is_zero }) => {
            let rv = load_var_to_reg(em, info, var, R9);
            let branch_on_zero = *is_zero ^ invert;
            if info.allow_tbz {
                if branch_on_zero {
                    em.tbz(rv, *bit, target);
                } else {
                    em.tbnz(rv, *bit, target);
                }
            } else {
                // Large functions avoid 14-bit ±32 KiB tbz/tbnz range limit via tst + b.cond (±1 MiB).
                em.tst_bit(rv, *bit);
                em.b_cond(if branch_on_zero { COND_EQ } else { COND_NE }, target);
            }
        }
        Some(FusedCond::Cmp { op, lhs, rhs }) => {
            if let Some((var, is_eq_zero)) = detect_zero_cmp(*op, lhs, rhs, &info.const_i64_map) {
                let rv = load_var_to_reg(em, info, var, R9);
                let branch_on_zero = is_eq_zero ^ invert;
                if branch_on_zero {
                    em.cbz(rv, target);
                } else {
                    em.cbnz(rv, target);
                }
            } else {
                let true_cond = emit_cmp_flags(em, info, *op, lhs, rhs);
                let c = if invert { invert_cond(true_cond) } else { true_cond };
                em.b_cond(c, target);
            }
        }
        Some(FusedCond::CmpF32 { op, lhs, rhs }) => {
            let true_cond = emit_fcmp32_flags(em, info, *op, lhs, rhs);
            let c = if invert { invert_cond(true_cond) } else { true_cond };
            em.b_cond(c, target);
        }
        Some(FusedCond::CmpF64 { op, lhs, rhs }) => {
            let true_cond = emit_fcmp_flags(em, info, *op, lhs, rhs);
            let c = if invert { invert_cond(true_cond) } else { true_cond };
            em.b_cond(c, target);
        }
        Some(FusedCond::CmpF64And { op1, lhs1, rhs1, op2, lhs2, rhs2 }) => {
            let true_cond =
                scalar::emit_fcmp_and_flags(em, info, *op1, lhs1, rhs1, *op2, lhs2, rhs2);
            let c = if invert { invert_cond(true_cond) } else { true_cond };
            em.b_cond(c, target);
        }
        None => {
            let rc = load_var_to_reg(em, info, cond_var, R9);
            if invert {
                em.cbz(rc, target);
            } else {
                em.cbnz(rc, target);
            }
        }
    }
}
