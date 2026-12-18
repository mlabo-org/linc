use std::collections::{HashMap, HashSet};

use crate::ir::visit::{inst_dst, rewrite_uses_in_term, rewrite_uses_with_aliases, visit_inst_uses};
use crate::ir::*;
use crate::sema::layout::StructLayout;

use super::{collect_all_var_names, next_unique_var};

// ============================================================================
// 4a. Sound Intra-Block Memory Redundancy Elimination (Store->Load & Load CSE)
// ============================================================================

#[derive(Clone, PartialEq, Eq, Hash)]
enum MemBase {
    Static(String),
    StackSlot(usize),
    Var(String),
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum MemOffset {
    Const(i64),
    Indexed(i64, String, i64),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum MemScalarKind {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    F32,
    F64,
    Bool,
    V128,
}

impl MemScalarKind {
    fn byte_size(self) -> i128 {
        match self {
            MemScalarKind::I8 | MemScalarKind::U8 | MemScalarKind::Bool => 1,
            MemScalarKind::I16 | MemScalarKind::U16 => 2,
            MemScalarKind::I32 | MemScalarKind::U32 | MemScalarKind::F32 => 4,
            MemScalarKind::I64 | MemScalarKind::F64 => 8,
            MemScalarKind::V128 => 16,
        }
    }

    fn subword_mask(self) -> Option<i64> {
        match self {
            MemScalarKind::U8 => Some(0xFF),
            MemScalarKind::U16 => Some(0xFFFF),
            MemScalarKind::U32 => Some(0xFFFF_FFFF),
            _ => None,
        }
    }

    fn is_signed_subword(self) -> bool {
        matches!(self, MemScalarKind::I8 | MemScalarKind::I16 | MemScalarKind::I32)
    }

    fn sign_extend_const(self, v: i64) -> i64 {
        match self {
            MemScalarKind::I8 => (v as i8) as i64,
            MemScalarKind::I16 => (v as i16) as i64,
            MemScalarKind::I32 => (v as i32) as i64,
            _ => v,
        }
    }

    fn from_field_type(ft: &FieldType) -> Option<Self> {
        match ft {
            FieldType::I8 => Some(MemScalarKind::I8),
            FieldType::U8 => Some(MemScalarKind::U8),
            FieldType::I16 => Some(MemScalarKind::I16),
            FieldType::U16 => Some(MemScalarKind::U16),
            FieldType::I32 => Some(MemScalarKind::I32),
            FieldType::U32 => Some(MemScalarKind::U32),
            FieldType::I64 => Some(MemScalarKind::I64),
            FieldType::F32 => Some(MemScalarKind::F32),
            FieldType::F64 => Some(MemScalarKind::F64),
            FieldType::Bool => Some(MemScalarKind::Bool),
            FieldType::V128 => Some(MemScalarKind::V128),
            FieldType::Struct(_) | FieldType::Array(_, _) => None,
        }
    }
}

#[derive(Clone)]
struct MemEntry {
    base: MemBase,
    off: MemOffset,
    kind: MemScalarKind,
    val_var: String,
    exact_width: bool,
}

fn mem_ranges_may_alias(
    b1: &MemBase,
    o1: &MemOffset,
    s1: i128,
    b2: &MemBase,
    o2: &MemOffset,
    s2: i128,
    escaped_slots: &HashSet<usize>,
) -> bool {
    match (b1, b2) {
        (MemBase::Static(n1), MemBase::Static(n2)) if n1 != n2 => false,
        (MemBase::StackSlot(a), MemBase::StackSlot(b)) if a != b => false,
        (MemBase::StackSlot(_), MemBase::Static(_))
        | (MemBase::Static(_), MemBase::StackSlot(_)) => false,
        (MemBase::StackSlot(id), MemBase::Var(_))
        | (MemBase::Var(_), MemBase::StackSlot(id))
            if !escaped_slots.contains(id) =>
        {
            false
        }
        (a, b) if a == b => match (o1, o2) {
            (MemOffset::Const(c1), MemOffset::Const(c2)) => {
                let a0 = *c1 as i128;
                let a1 = a0 + s1;
                let b0 = *c2 as i128;
                let b1 = b0 + s2;
                a0 < b1 && b0 < a1
            }
            (MemOffset::Indexed(c1, i1, st1), MemOffset::Indexed(c2, i2, st2))
                if i1 == i2 && st1 == st2 =>
            {
                let a0 = *c1 as i128;
                let a1 = a0 + s1;
                let b0 = *c2 as i128;
                let b1 = b0 + s2;
                a0 < b1 && b0 < a1
            }
            _ => true,
        },
        _ => true,
    }
}

fn collect_const_i64(f: &Function) -> HashMap<String, i64> {
    let mut const_i64: HashMap<String, i64> = HashMap::new();
    for b in &f.blocks {
        for inst in &b.insts {
            if let InstKind::ConstI64 { dst, val } = &inst.kind {
                const_i64.insert(dst.clone(), *val);
            }
        }
    }
    const_i64
}

fn build_ptr_origin(
    f: &Function,
    struct_layouts: &HashMap<String, StructLayout>,
    const_i64: &HashMap<String, i64>,
) -> HashMap<String, (MemBase, i64)> {
    // Build SSA-global pointer origin map: var -> (MemBase, const_byte_offset).
    let mut ptr_origin: HashMap<String, (MemBase, i64)> = HashMap::new();
    let mut next_slot = 0usize;
    for b in &f.blocks {
        for inst in &b.insts {
            match &inst.kind {
                InstKind::StackAlloc { dst, .. } | InstKind::StackAllocStruct { dst, .. } => {
                    ptr_origin.insert(dst.clone(), (MemBase::StackSlot(next_slot), 0));
                    next_slot += 1;
                }
                InstKind::StaticPtr { dst, name } => {
                    ptr_origin.insert(dst.clone(), (MemBase::Static(name.clone()), 0));
                }
                _ => {}
            }
        }
    }
    for _ in 0..3 {
        let mut updated = false;
        for b in &f.blocks {
            for inst in &b.insts {
                let derived: Option<(&str, (MemBase, i64))> = match &inst.kind {
                    InstKind::StaticPtr { dst, name } => {
                        Some((dst.as_str(), (MemBase::Static(name.clone()), 0)))
                    }
                    InstKind::FieldPtr { dst, struct_name, field, base } => {
                        struct_layouts
                            .get(struct_name)
                            .and_then(|l| l.field(field))
                            .map(|fl| {
                                let (mb, boff) = ptr_origin
                                    .get(base)
                                    .cloned()
                                    .unwrap_or_else(|| (MemBase::Var(base.clone()), 0));
                                (dst.as_str(), (mb, boff.wrapping_add(fl.offset as i64)))
                            })
                    }
                    InstKind::FieldElemPtr { dst, struct_name, field, base, idx } => {
                        if let Some(&cidx) = const_i64.get(idx) {
                            struct_layouts
                                .get(struct_name)
                                .and_then(|l| l.field(field))
                                .and_then(|fl| {
                                    fl.elem_stride().map(|st| {
                                        let (mb, boff) = ptr_origin
                                            .get(base)
                                            .cloned()
                                            .unwrap_or_else(|| (MemBase::Var(base.clone()), 0));
                                        let extra = (fl.offset as i64)
                                            .wrapping_add(cidx.wrapping_mul(st as i64));
                                        (dst.as_str(), (mb, boff.wrapping_add(extra)))
                                    })
                                })
                        } else {
                            None
                        }
                    }
                    InstKind::BinI64 { dst, op: BinOpI64::Add, lhs, rhs } => {
                        if let Some(&k) = const_i64.get(rhs) {
                            let (mb, boff) = ptr_origin
                                .get(lhs)
                                .cloned()
                                .unwrap_or_else(|| (MemBase::Var(lhs.clone()), 0));
                            Some((dst.as_str(), (mb, boff.wrapping_add(k))))
                        } else if let Some(&k) = const_i64.get(lhs) {
                            let (mb, boff) = ptr_origin
                                .get(rhs)
                                .cloned()
                                .unwrap_or_else(|| (MemBase::Var(rhs.clone()), 0));
                            Some((dst.as_str(), (mb, boff.wrapping_add(k))))
                        } else {
                            None
                        }
                    }
                    InstKind::BinI64 { dst, op: BinOpI64::Sub, lhs, rhs } => {
                        if let Some(&k) = const_i64.get(rhs) {
                            let (mb, boff) = ptr_origin
                                .get(lhs)
                                .cloned()
                                .unwrap_or_else(|| (MemBase::Var(lhs.clone()), 0));
                            Some((dst.as_str(), (mb, boff.wrapping_sub(k))))
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some((dst, orig)) = derived {
                    if ptr_origin.get(dst) != Some(&orig) {
                        ptr_origin.insert(dst.to_string(), orig);
                        updated = true;
                    }
                }
            }
        }
        if !updated {
            break;
        }
    }
    ptr_origin
}

/// Computes the set of `StackSlot(id)` indices whose address may escape to a call,
/// memory store value, atomic/OS operation, return value, or unresolved pointer expression.
fn collect_escaped_stack_slots(
    f: &Function,
    ptr_origin: &HashMap<String, (MemBase, i64)>,
) -> HashSet<usize> {
    let mut var_slots: HashMap<String, HashSet<usize>> = HashMap::new();
    for (v, (mb, _)) in ptr_origin {
        if let MemBase::StackSlot(id) = mb {
            var_slots.entry(v.clone()).or_default().insert(*id);
        }
    }
    if var_slots.is_empty() {
        return HashSet::new();
    }

    let label_to_idx: HashMap<&str, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.as_str(), i))
        .collect();

    // Fixed-point taint propagation for derived pointer values (FieldPtr, FieldElemPtr,
    // BinI64, SelectI64, block args, etc.). Pure memory loads and comparisons do not copy
    // the address itself.
    loop {
        let mut changed = false;
        for b in &f.blocks {
            for inst in &b.insts {
                let propagates_ptr = !matches!(
                    &inst.kind,
                    InstKind::MemLoadI8 { .. }
                        | InstKind::MemLoadU8 { .. }
                        | InstKind::MemLoadI16 { .. }
                        | InstKind::MemLoadU16 { .. }
                        | InstKind::MemLoadI32 { .. }
                        | InstKind::MemLoadU32 { .. }
                        | InstKind::MemLoadI64 { .. }
                        | InstKind::MemLoadF32 { .. }
                        | InstKind::MemLoadF64 { .. }
                        | InstKind::V128Load { .. }
                        | InstKind::FieldLoad { .. }
                        | InstKind::FieldElemLoad { .. }
                        | InstKind::MemCstrLen { .. }
                        | InstKind::AtomicLoadI64 { .. }
                        | InstKind::CmpI64 { .. }
                        | InstKind::CmpF32 { .. }
                        | InstKind::CmpF64 { .. }
                        | InstKind::Call { .. }
                        | InstKind::CallPtr { .. }
                );
                if propagates_ptr {
                    if let Some(dst) = inst_dst(&inst.kind) {
                        let mut incoming: Vec<usize> = Vec::new();
                        visit_inst_uses(&inst.kind, |u| {
                            if let Some(s) = var_slots.get(u) {
                                incoming.extend(s.iter().copied());
                            }
                        });
                        if !incoming.is_empty() {
                            let entry = var_slots.entry(dst.to_string()).or_default();
                            for id in incoming {
                                if entry.insert(id) {
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
            if let Some(ref term) = b.term {
                let mut prop_tgt = |tgt: &BranchTarget| {
                    if let Some(&ti) = label_to_idx.get(tgt.label.as_str()) {
                        for (a, bp) in tgt.args.iter().zip(f.blocks[ti].params.iter()) {
                            if let Some(src_slots) = var_slots.get(a).cloned() {
                                let entry = var_slots.entry(bp.name.clone()).or_default();
                                for id in src_slots {
                                    if entry.insert(id) {
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                };
                match &term.kind {
                    TerminatorKind::Br(tgt) => prop_tgt(tgt),
                    TerminatorKind::Cbr { then_target, else_target, .. } => {
                        prop_tgt(then_target);
                        prop_tgt(else_target);
                    }
                    _ => {}
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut escaped: HashSet<usize> = HashSet::new();
    fn mark_var(
        v: &str,
        var_slots: &HashMap<String, HashSet<usize>>,
        escaped: &mut HashSet<usize>,
    ) {
        if let Some(slots) = var_slots.get(v) {
            escaped.extend(slots.iter().copied());
        }
    }
    fn check_mem_base(
        v: &str,
        var_slots: &HashMap<String, HashSet<usize>>,
        ptr_origin: &HashMap<String, (MemBase, i64)>,
        escaped: &mut HashSet<usize>,
    ) {
        if let Some(slots) = var_slots.get(v) {
            let resolved_single = matches!(
                ptr_origin.get(v),
                Some((MemBase::StackSlot(id), _)) if slots.len() == 1 && slots.contains(id)
            );
            if !resolved_single {
                escaped.extend(slots.iter().copied());
            }
        }
    }

    for b in &f.blocks {
        for inst in &b.insts {
            match &inst.kind {
                InstKind::Call { args, .. } | InstKind::CallVoid { args, .. } => {
                    for a in args {
                        mark_var(a, &var_slots, &mut escaped);
                    }
                }
                InstKind::CallSret { dst_ptr, args, .. } => {
                    mark_var(dst_ptr, &var_slots, &mut escaped);
                    for a in args {
                        mark_var(a, &var_slots, &mut escaped);
                    }
                }
                InstKind::CallPtr { callee_ptr, args, .. }
                | InstKind::CallPtrVoid { callee_ptr, args, .. } => {
                    mark_var(callee_ptr, &var_slots, &mut escaped);
                    for a in args {
                        mark_var(a, &var_slots, &mut escaped);
                    }
                }
                InstKind::CallPtrSret { dst_ptr, callee_ptr, args, .. } => {
                    mark_var(dst_ptr, &var_slots, &mut escaped);
                    mark_var(callee_ptr, &var_slots, &mut escaped);
                    for a in args {
                        mark_var(a, &var_slots, &mut escaped);
                    }
                }
                InstKind::MemStoreU8 { base, off, val }
                | InstKind::MemStoreU16 { base, off, val }
                | InstKind::MemStoreU32 { base, off, val }
                | InstKind::MemStoreI64 { base, off, val }
                | InstKind::MemStoreF32 { base, off, val }
                | InstKind::MemStoreF64 { base, off, val }
                | InstKind::V128Store { base, off, val } => {
                    check_mem_base(base, &var_slots, ptr_origin, &mut escaped);
                    mark_var(off, &var_slots, &mut escaped);
                    mark_var(val, &var_slots, &mut escaped);
                }
                InstKind::FieldStore { base, val, .. }
                | InstKind::FieldElemStore { base, val, .. } => {
                    check_mem_base(base, &var_slots, ptr_origin, &mut escaped);
                    mark_var(val, &var_slots, &mut escaped);
                }
                InstKind::MemLoadI8 { base, off, .. }
                | InstKind::MemLoadU8 { base, off, .. }
                | InstKind::MemLoadI16 { base, off, .. }
                | InstKind::MemLoadU16 { base, off, .. }
                | InstKind::MemLoadI32 { base, off, .. }
                | InstKind::MemLoadU32 { base, off, .. }
                | InstKind::MemLoadI64 { base, off, .. }
                | InstKind::MemLoadF32 { base, off, .. }
                | InstKind::MemLoadF64 { base, off, .. }
                | InstKind::V128Load { base, off, .. } => {
                    check_mem_base(base, &var_slots, ptr_origin, &mut escaped);
                    mark_var(off, &var_slots, &mut escaped);
                }
                InstKind::FieldLoad { base, .. }
                | InstKind::FieldElemLoad { base, .. } => {
                    check_mem_base(base, &var_slots, ptr_origin, &mut escaped);
                }
                InstKind::MemFree { ptr, .. } => mark_var(ptr, &var_slots, &mut escaped),
                InstKind::OsRead { buf, .. } => mark_var(buf, &var_slots, &mut escaped),
                InstKind::AtomicLoadI64 { addr, .. } => mark_var(addr, &var_slots, &mut escaped),
                InstKind::AtomicStoreI64 { addr, val }
                | InstKind::AtomicXchgI64 { addr, val, .. } => {
                    mark_var(addr, &var_slots, &mut escaped);
                    mark_var(val, &var_slots, &mut escaped);
                }
                InstKind::AtomicAddI64 { addr, delta, .. } => {
                    mark_var(addr, &var_slots, &mut escaped);
                    mark_var(delta, &var_slots, &mut escaped);
                }
                InstKind::AtomicCasI64 { addr, expected, desired, .. } => {
                    mark_var(addr, &var_slots, &mut escaped);
                    mark_var(expected, &var_slots, &mut escaped);
                    mark_var(desired, &var_slots, &mut escaped);
                }
                _ => {}
            }
        }
        if let Some(Terminator { kind: TerminatorKind::RetI64(v), .. }) = &b.term {
            mark_var(v, &var_slots, &mut escaped);
        }
    }

    escaped
}

pub(super) fn eliminate_redundant_loads(
    f: &mut Function,
    struct_layouts: &HashMap<String, StructLayout>,
) -> bool {
    let mut const_i64 = collect_const_i64(f);
    let ptr_origin = build_ptr_origin(f, struct_layouts, &const_i64);
    let escaped_slots = collect_escaped_stack_slots(f, &ptr_origin);

    let resolve_ptr = |var: &str| -> (MemBase, i64) {
        ptr_origin
            .get(var)
            .cloned()
            .unwrap_or_else(|| (MemBase::Var(var.to_string()), 0))
    };

    let resolve_base_off = |base: &str, off_var: &str, cmap: &HashMap<String, i64>| -> (MemBase, MemOffset) {
        let (mb, boff) = resolve_ptr(base);
        if let Some(&coff) = cmap.get(off_var) {
            (mb, MemOffset::Const(boff.wrapping_add(coff)))
        } else {
            (mb, MemOffset::Indexed(boff, off_var.to_string(), 1))
        }
    };

    let mut existing = collect_all_var_names(f);
    let mut mask_counter = 0usize;
    let mut aliases: HashMap<String, String> = HashMap::new();
    let mut changed = false;

    for b in &mut f.blocks {
        let mut known: Vec<MemEntry> = Vec::new();
        let mut new_insts = Vec::with_capacity(b.insts.len());

        for mut inst in std::mem::take(&mut b.insts) {
            if rewrite_uses_with_aliases(&mut inst.kind, &aliases) {
                changed = true;
            }
            let line = inst.line;

            // Classify memory load/store/barrier.
            let load_info: Option<(String, MemBase, MemOffset, MemScalarKind)> = match &inst.kind {
                InstKind::MemLoadI8 { dst, base, off } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((dst.clone(), mb, mo, MemScalarKind::I8))
                }
                InstKind::MemLoadU8 { dst, base, off } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((dst.clone(), mb, mo, MemScalarKind::U8))
                }
                InstKind::MemLoadI16 { dst, base, off } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((dst.clone(), mb, mo, MemScalarKind::I16))
                }
                InstKind::MemLoadU16 { dst, base, off } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((dst.clone(), mb, mo, MemScalarKind::U16))
                }
                InstKind::MemLoadI32 { dst, base, off } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((dst.clone(), mb, mo, MemScalarKind::I32))
                }
                InstKind::MemLoadU32 { dst, base, off } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((dst.clone(), mb, mo, MemScalarKind::U32))
                }
                InstKind::MemLoadI64 { dst, base, off } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((dst.clone(), mb, mo, MemScalarKind::I64))
                }
                InstKind::MemLoadF32 { dst, base, off } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((dst.clone(), mb, mo, MemScalarKind::F32))
                }
                InstKind::MemLoadF64 { dst, base, off } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((dst.clone(), mb, mo, MemScalarKind::F64))
                }
                InstKind::V128Load { dst, base, off } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((dst.clone(), mb, mo, MemScalarKind::V128))
                }
                InstKind::FieldLoad { dst, struct_name, field, base, .. } => {
                    struct_layouts
                        .get(struct_name)
                        .and_then(|l| l.field(field))
                        .and_then(|fl| {
                            MemScalarKind::from_field_type(&fl.ty).map(|k| {
                                let (mb, boff) = resolve_ptr(base);
                                (dst.clone(), mb, MemOffset::Const(boff.wrapping_add(fl.offset as i64)), k)
                            })
                        })
                }
                InstKind::FieldElemLoad { dst, struct_name, field, base, idx, .. } => {
                    struct_layouts
                        .get(struct_name)
                        .and_then(|l| l.field(field))
                        .and_then(|fl| {
                            let (elem_ty, _) = fl.ty.array_elem()?;
                            let k = MemScalarKind::from_field_type(elem_ty)?;
                            let st = fl.elem_stride()? as i64;
                            let (mb, boff) = resolve_ptr(base);
                            let base_off = boff.wrapping_add(fl.offset as i64);
                            let mo = if let Some(&cidx) = const_i64.get(idx) {
                                MemOffset::Const(base_off.wrapping_add(cidx.wrapping_mul(st)))
                            } else {
                                MemOffset::Indexed(base_off, idx.clone(), st)
                            };
                            Some((dst.clone(), mb, mo, k))
                        })
                }
                _ => None,
            };

            if let Some((dst, mb, mo, kind)) = load_info {
                if let Some(hit) = known
                    .iter()
                    .find(|e| e.base == mb && e.off == mo && e.kind == kind)
                    .cloned()
                {
                    if hit.exact_width {
                        aliases.insert(dst, hit.val_var);
                        changed = true;
                        continue;
                    } else if kind.is_signed_subword() {
                        if let Some(&cv) = const_i64.get(&hit.val_var) {
                            let sext = kind.sign_extend_const(cv);
                            const_i64.insert(dst.clone(), sext);
                            new_insts.push(Inst {
                                line,
                                kind: InstKind::ConstI64 { dst: dst.clone(), val: sext },
                            });
                            known.retain(|e| !(e.base == mb && e.off == mo && e.kind == kind));
                            known.push(MemEntry {
                                base: mb,
                                off: mo,
                                kind,
                                val_var: dst,
                                exact_width: true,
                            });
                            changed = true;
                            continue;
                        } else {
                            let sext_kind = match kind {
                                MemScalarKind::I8 => InstKind::SextI8 { dst: dst.clone(), src: hit.val_var },
                                MemScalarKind::I16 => InstKind::SextI16 { dst: dst.clone(), src: hit.val_var },
                                MemScalarKind::I32 => InstKind::SextI32 { dst: dst.clone(), src: hit.val_var },
                                _ => unreachable!(),
                            };
                            new_insts.push(Inst { line, kind: sext_kind });
                            known.retain(|e| !(e.base == mb && e.off == mo && e.kind == kind));
                            known.push(MemEntry {
                                base: mb,
                                off: mo,
                                kind,
                                val_var: dst,
                                exact_width: true,
                            });
                            changed = true;
                            continue;
                        }
                    } else if let Some(mask) = kind.subword_mask() {
                        if let Some(&cv) = const_i64.get(&hit.val_var) {
                            let masked = cv & mask;
                            const_i64.insert(dst.clone(), masked);
                            new_insts.push(Inst {
                                line,
                                kind: InstKind::ConstI64 { dst: dst.clone(), val: masked },
                            });
                            known.retain(|e| !(e.base == mb && e.off == mo && e.kind == kind));
                            known.push(MemEntry {
                                base: mb,
                                off: mo,
                                kind,
                                val_var: dst,
                                exact_width: true,
                            });
                            changed = true;
                            continue;
                        } else {
                            let mvar = next_unique_var(&mut existing, &mut mask_counter, "__stl_mask");
                            const_i64.insert(mvar.clone(), mask);
                            new_insts.push(Inst {
                                line,
                                kind: InstKind::ConstI64 { dst: mvar.clone(), val: mask },
                            });
                            new_insts.push(Inst {
                                line,
                                kind: InstKind::BinI64 {
                                    dst: dst.clone(),
                                    op: BinOpI64::And,
                                    lhs: hit.val_var,
                                    rhs: mvar,
                                },
                            });
                            // Upgrade entry to exact-width masked value.
                            known.retain(|e| !(e.base == mb && e.off == mo && e.kind == kind));
                            known.push(MemEntry {
                                base: mb,
                                off: mo,
                                kind,
                                val_var: dst,
                                exact_width: true,
                            });
                            changed = true;
                            continue;
                        }
                    }
                }
                known.push(MemEntry {
                    base: mb,
                    off: mo,
                    kind,
                    val_var: dst,
                    exact_width: true,
                });
                new_insts.push(inst);
                continue;
            }

            let store_info: Option<(MemBase, MemOffset, MemScalarKind, String)> = match &inst.kind {
                InstKind::MemStoreU8 { base, off, val } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((mb, mo, MemScalarKind::U8, val.clone()))
                }
                InstKind::MemStoreU16 { base, off, val } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((mb, mo, MemScalarKind::U16, val.clone()))
                }
                InstKind::MemStoreU32 { base, off, val } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((mb, mo, MemScalarKind::U32, val.clone()))
                }
                InstKind::MemStoreI64 { base, off, val } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((mb, mo, MemScalarKind::I64, val.clone()))
                }
                InstKind::MemStoreF32 { base, off, val } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((mb, mo, MemScalarKind::F32, val.clone()))
                }
                InstKind::MemStoreF64 { base, off, val } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((mb, mo, MemScalarKind::F64, val.clone()))
                }
                InstKind::V128Store { base, off, val } => {
                    let (mb, mo) = resolve_base_off(base, off, &const_i64);
                    Some((mb, mo, MemScalarKind::V128, val.clone()))
                }
                InstKind::FieldStore { struct_name, field, base, val } => {
                    struct_layouts
                        .get(struct_name)
                        .and_then(|l| l.field(field))
                        .and_then(|fl| {
                            MemScalarKind::from_field_type(&fl.ty).map(|k| {
                                let (mb, boff) = resolve_ptr(base);
                                (mb, MemOffset::Const(boff.wrapping_add(fl.offset as i64)), k, val.clone())
                            })
                        })
                }
                InstKind::FieldElemStore { struct_name, field, base, idx, val } => {
                    struct_layouts
                        .get(struct_name)
                        .and_then(|l| l.field(field))
                        .and_then(|fl| {
                            let (elem_ty, _) = fl.ty.array_elem()?;
                            let k = MemScalarKind::from_field_type(elem_ty)?;
                            let st = fl.elem_stride()? as i64;
                            let (mb, boff) = resolve_ptr(base);
                            let base_off = boff.wrapping_add(fl.offset as i64);
                            let mo = if let Some(&cidx) = const_i64.get(idx) {
                                MemOffset::Const(base_off.wrapping_add(cidx.wrapping_mul(st)))
                            } else {
                                MemOffset::Indexed(base_off, idx.clone(), st)
                            };
                            Some((mb, mo, k, val.clone()))
                        })
                }
                _ => None,
            };

            if let Some((mb, mo, kind, val_var)) = store_info {
                let s_size = kind.byte_size();
                known.retain(|e| {
                    !mem_ranges_may_alias(
                        &e.base,
                        &e.off,
                        e.kind.byte_size(),
                        &mb,
                        &mo,
                        s_size,
                        &escaped_slots,
                    )
                });
                let exact_width = if kind.is_signed_subword() {
                    const_i64
                        .get(&val_var)
                        .map(|&c| kind.sign_extend_const(c) == c)
                        .unwrap_or(false)
                } else {
                    match kind.subword_mask() {
                        None => true,
                        Some(mask) => const_i64.get(&val_var).map(|&c| (c & !mask) == 0).unwrap_or(false),
                    }
                };
                known.push(MemEntry {
                    base: mb,
                    off: mo,
                    kind,
                    val_var,
                    exact_width,
                });
                new_insts.push(inst);
                continue;
            }

            // Conservative invalidation on any call, atomic op, free, or memory-writing OS syscall.
            let clobbers_mem = matches!(
                &inst.kind,
                InstKind::Call { .. }
                    | InstKind::CallVoid { .. }
                    | InstKind::CallSret { .. }
                    | InstKind::CallPtr { .. }
                    | InstKind::CallPtrVoid { .. }
                    | InstKind::CallPtrSret { .. }
                    | InstKind::MemFree { .. }
                    | InstKind::OsRead { .. }
                    | InstKind::AtomicLoadI64 { .. }
                    | InstKind::AtomicStoreI64 { .. }
                    | InstKind::AtomicAddI64 { .. }
                    | InstKind::AtomicXchgI64 { .. }
                    | InstKind::AtomicCasI64 { .. }
                    | InstKind::AtomicFence
            );
            if clobbers_mem {
                // Non-escaped frame-local stack slots cannot be modified by calls, frees,
                // OS reads, or unrelated atomics.
                known.retain(|e| match &e.base {
                    MemBase::StackSlot(id) => !escaped_slots.contains(id),
                    _ => false,
                });
            }

            new_insts.push(inst);
        }

        b.insts = new_insts;
        if let Some(ref mut term) = b.term {
            if rewrite_uses_in_term(&mut term.kind, &aliases) {
                changed = true;
            }
        }
    }

    if !aliases.is_empty() {
        for b in &mut f.blocks {
            for inst in &mut b.insts {
                if rewrite_uses_with_aliases(&mut inst.kind, &aliases) {
                    changed = true;
                }
            }
            if let Some(ref mut term) = b.term {
                if rewrite_uses_in_term(&mut term.kind, &aliases) {
                    changed = true;
                }
            }
        }
    }

    changed
}

// ============================================================================
// 4a-2. Sound Intra-Block Dead Store Elimination (DSE)
// ============================================================================

pub(super) fn eliminate_dead_stores(
    f: &mut Function,
    struct_layouts: &HashMap<String, StructLayout>,
) -> bool {
    let const_i64 = collect_const_i64(f);
    let ptr_origin = build_ptr_origin(f, struct_layouts, &const_i64);
    let escaped_slots = collect_escaped_stack_slots(f, &ptr_origin);

    let resolve_ptr = |var: &str| -> (MemBase, i64) {
        ptr_origin
            .get(var)
            .cloned()
            .unwrap_or_else(|| (MemBase::Var(var.to_string()), 0))
    };

    let resolve_base_off = |base: &str, off_var: &str| -> (MemBase, MemOffset) {
        let (mb, boff) = resolve_ptr(base);
        if let Some(&coff) = const_i64.get(off_var) {
            (mb, MemOffset::Const(boff.wrapping_add(coff)))
        } else {
            (mb, MemOffset::Indexed(boff, off_var.to_string(), 1))
        }
    };

    let mut changed = false;
    for b in &mut f.blocks {
        let mut killed: Vec<(MemBase, MemOffset, MemScalarKind)> = Vec::new();
        let mut keep = vec![true; b.insts.len()];

        for idx in (0..b.insts.len()).rev() {
            let kind = &b.insts[idx].kind;

            // Calls can only observe globals, heap pointers, and escaped stack slots.
            if matches!(
                kind,
                InstKind::Call { .. }
                    | InstKind::CallVoid { .. }
                    | InstKind::CallSret { .. }
                    | InstKind::CallPtr { .. }
                    | InstKind::CallPtrVoid { .. }
                    | InstKind::CallPtrSret { .. }
            ) {
                killed.retain(|(kmb, _, _)| match kmb {
                    MemBase::StackSlot(id) => !escaped_slots.contains(id),
                    _ => false,
                });
                continue;
            }

            // Barrier: atomics, OS/IO, memory frees, or potentially trapping ops observe memory.
            let is_barrier = matches!(
                kind,
                InstKind::MemFree { .. }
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
                    | InstKind::IoErrBuf { .. }
                    | InstKind::AtomicLoadI64 { .. }
                    | InstKind::AtomicStoreI64 { .. }
                    | InstKind::AtomicAddI64 { .. }
                    | InstKind::AtomicXchgI64 { .. }
                    | InstKind::AtomicCasI64 { .. }
                    | InstKind::AtomicFence
                    | InstKind::BinI64 { op: BinOpI64::Div | BinOpI64::Rem, .. }
            );
            if is_barrier {
                killed.clear();
                continue;
            }

            // Loads observe memory: remove any potentially aliasing killed store.
            let load_loc: Option<(MemBase, MemOffset, MemScalarKind)> = match kind {
                InstKind::MemLoadI8 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::I8))
                }
                InstKind::MemLoadU8 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::U8))
                }
                InstKind::MemLoadI16 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::I16))
                }
                InstKind::MemLoadU16 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::U16))
                }
                InstKind::MemLoadI32 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::I32))
                }
                InstKind::MemLoadU32 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::U32))
                }
                InstKind::MemLoadI64 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::I64))
                }
                InstKind::MemLoadF32 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::F32))
                }
                InstKind::MemLoadF64 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::F64))
                }
                InstKind::V128Load { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::V128))
                }
                InstKind::FieldLoad { struct_name, field, base, .. } => {
                    struct_layouts
                        .get(struct_name)
                        .and_then(|l| l.field(field))
                        .and_then(|fl| {
                            MemScalarKind::from_field_type(&fl.ty).map(|k| {
                                let (mb, boff) = resolve_ptr(base);
                                (mb, MemOffset::Const(boff.wrapping_add(fl.offset as i64)), k)
                            })
                        })
                }
                InstKind::FieldElemLoad { struct_name, field, base, idx, .. } => {
                    struct_layouts
                        .get(struct_name)
                        .and_then(|l| l.field(field))
                        .and_then(|fl| {
                            let (elem_ty, _) = fl.ty.array_elem()?;
                            let k = MemScalarKind::from_field_type(elem_ty)?;
                            let st = fl.elem_stride()? as i64;
                            let (mb, boff) = resolve_ptr(base);
                            let base_off = boff.wrapping_add(fl.offset as i64);
                            let mo = if let Some(&cidx) = const_i64.get(idx) {
                                MemOffset::Const(base_off.wrapping_add(cidx.wrapping_mul(st)))
                            } else {
                                MemOffset::Indexed(base_off, idx.clone(), st)
                            };
                            Some((mb, mo, k))
                        })
                }
                _ => None,
            };
            if let Some((lmb, lmo, lk)) = load_loc {
                let lsz = lk.byte_size();
                killed.retain(|(kmb, kmo, kk)| {
                    !mem_ranges_may_alias(
                        kmb,
                        kmo,
                        kk.byte_size(),
                        &lmb,
                        &lmo,
                        lsz,
                        &escaped_slots,
                    )
                });
                continue;
            }

            // Stores: if exact (mb, mo, kind) is already killed by a later store, delete this store!
            let store_loc: Option<(MemBase, MemOffset, MemScalarKind)> = match kind {
                InstKind::MemStoreU8 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::U8))
                }
                InstKind::MemStoreU16 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::U16))
                }
                InstKind::MemStoreU32 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::U32))
                }
                InstKind::MemStoreI64 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::I64))
                }
                InstKind::MemStoreF32 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::F32))
                }
                InstKind::MemStoreF64 { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::F64))
                }
                InstKind::V128Store { base, off, .. } => {
                    let (mb, mo) = resolve_base_off(base, off);
                    Some((mb, mo, MemScalarKind::V128))
                }
                InstKind::FieldStore { struct_name, field, base, .. } => {
                    struct_layouts
                        .get(struct_name)
                        .and_then(|l| l.field(field))
                        .and_then(|fl| {
                            MemScalarKind::from_field_type(&fl.ty).map(|k| {
                                let (mb, boff) = resolve_ptr(base);
                                (mb, MemOffset::Const(boff.wrapping_add(fl.offset as i64)), k)
                            })
                        })
                }
                InstKind::FieldElemStore { struct_name, field, base, idx, .. } => {
                    struct_layouts
                        .get(struct_name)
                        .and_then(|l| l.field(field))
                        .and_then(|fl| {
                            let (elem_ty, _) = fl.ty.array_elem()?;
                            let k = MemScalarKind::from_field_type(elem_ty)?;
                            let st = fl.elem_stride()? as i64;
                            let (mb, boff) = resolve_ptr(base);
                            let base_off = boff.wrapping_add(fl.offset as i64);
                            let mo = if let Some(&cidx) = const_i64.get(idx) {
                                MemOffset::Const(base_off.wrapping_add(cidx.wrapping_mul(st)))
                            } else {
                                MemOffset::Indexed(base_off, idx.clone(), st)
                            };
                            Some((mb, mo, k))
                        })
                }
                _ => None,
            };
            if let Some((smb, smo, sk)) = store_loc {
                if killed
                    .iter()
                    .any(|(kmb, kmo, kk)| kmb == &smb && kmo == &smo && kk == &sk)
                {
                    keep[idx] = false;
                    changed = true;
                } else {
                    killed.push((smb, smo, sk));
                }
            }
        }

        if keep.iter().any(|&k| !k) {
            let mut new_insts = Vec::with_capacity(b.insts.len());
            for (i, inst) in std::mem::take(&mut b.insts).into_iter().enumerate() {
                if keep[i] {
                    new_insts.push(inst);
                }
            }
            b.insts = new_insts;
        }
    }

    changed
}
