use std::collections::{HashMap, HashSet};

use crate::ir::visit::inst_dst;
use crate::ir::{
    demangle_leaf, AbiType, BinOpI64, Diagnostic, FieldType, Function, InstKind, TerminatorKind,
};
use crate::sema::layout::StructLayout;

#[derive(Debug, Clone, PartialEq, Eq)]
enum BufRoot {
    Stack(usize),
    Static(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KnownBuf {
    Unknown,
    Known {
        root: BufRoot,
        size: usize,
        off: Option<i128>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KnownStruct {
    Unknown,
    Known(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AllocRoot {
    Unknown,
    Known(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PtrState {
    may_be_stack: bool,
    must_be_local_stack: bool,
    buf: KnownBuf,
    known_struct: KnownStruct,
    /// Allocation identity (variable name of `mem.alloc` / `os.mmap_ro` / parameter)
    /// used for sound CFG must-freed UAF/double-free tracking.
    alloc_root: AllocRoot,
}

impl PtrState {
    fn unknown() -> Self {
        Self {
            may_be_stack: false,
            must_be_local_stack: false,
            buf: KnownBuf::Unknown,
            known_struct: KnownStruct::Unknown,
            alloc_root: AllocRoot::Unknown,
        }
    }

    fn has_provenance(&self) -> bool {
        self.may_be_stack
            || !matches!(self.buf, KnownBuf::Unknown)
            || !matches!(self.known_struct, KnownStruct::Unknown)
            || !matches!(self.alloc_root, AllocRoot::Unknown)
    }

    /// Sound lattice join where `Unknown` is Top (never absorbs into `Known`).
    /// Unvisited SSA values (Bottom) are represented by absence from the `defined` set.
    fn join(&self, other: &Self) -> Self {
        let may_be_stack = self.may_be_stack || other.may_be_stack;
        let must_be_local_stack = self.must_be_local_stack && other.must_be_local_stack;
        let buf = match (&self.buf, &other.buf) {
            (
                KnownBuf::Known { root: r1, size: s1, off: o1 },
                KnownBuf::Known { root: r2, size: s2, off: o2 },
            ) if r1 == r2 && s1 == s2 => KnownBuf::Known {
                root: r1.clone(),
                size: *s1,
                off: if o1 == o2 { *o1 } else { None },
            },
            _ => KnownBuf::Unknown,
        };
        let known_struct = match (&self.known_struct, &other.known_struct) {
            (KnownStruct::Known(a), KnownStruct::Known(b)) if a == b => {
                KnownStruct::Known(a.clone())
            }
            _ => KnownStruct::Unknown,
        };
        let alloc_root = match (&self.alloc_root, &other.alloc_root) {
            (AllocRoot::Known(a), AllocRoot::Known(b)) if a == b => AllocRoot::Known(a.clone()),
            _ => AllocRoot::Unknown,
        };
        Self {
            may_be_stack,
            must_be_local_stack,
            buf,
            known_struct,
            alloc_root,
        }
    }

    fn with_offset_delta(&self, delta: Option<i128>) -> Self {
        let buf = match (&self.buf, delta) {
            (KnownBuf::Known { root, size, off: Some(o) }, Some(d)) => KnownBuf::Known {
                root: root.clone(),
                size: *size,
                off: o.checked_add(d),
            },
            (KnownBuf::Known { root, size, .. }, _) => KnownBuf::Known {
                root: root.clone(),
                size: *size,
                off: None,
            },
            (KnownBuf::Unknown, _) => KnownBuf::Unknown,
        };
        let known_struct = match delta {
            Some(0) => self.known_struct.clone(),
            _ => KnownStruct::Unknown,
        };
        Self {
            may_be_stack: self.may_be_stack,
            must_be_local_stack: self.must_be_local_stack,
            buf,
            known_struct,
            alloc_root: self.alloc_root.clone(),
        }
    }
}

fn compute_rpo(n: usize, succs: &[Vec<usize>]) -> Vec<usize> {
    let mut visited = vec![false; n];
    let mut postorder = Vec::with_capacity(n);
    // Iterative DFS to avoid host stack overflow on large CFGs.
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    visited[0] = true;
    while let Some((u, next_idx)) = stack.pop() {
        if next_idx < succs[u].len() {
            stack.push((u, next_idx + 1));
            let v = succs[u][next_idx];
            if !visited[v] {
                visited[v] = true;
                stack.push((v, 0));
            }
        } else {
            postorder.push(u);
        }
    }
    postorder.reverse();
    postorder
}

fn collect_const_i64(
    f: &Function,
    rpo: &[usize],
    struct_layouts: &HashMap<String, StructLayout>,
    static_sizes: &HashMap<&str, usize>,
) -> HashMap<String, i64> {
    let mut map: HashMap<String, i64> = HashMap::new();
    for _ in 0..8 {
        let prev_len = map.len();
        for &bidx in rpo {
            for inst in &f.blocks[bidx].insts {
                match &inst.kind {
                    InstKind::ConstI64 { dst, val } => {
                        map.entry(dst.clone()).or_insert(*val);
                    }
                    InstKind::StaticLen { dst, name } => {
                        if let Some(&sz) = static_sizes.get(name.as_str()) {
                            map.entry(dst.clone()).or_insert(sz as i64);
                        }
                    }
                    InstKind::StructSize { dst, struct_name } => {
                        if let Some(l) = struct_layouts.get(struct_name.as_str()) {
                            map.entry(dst.clone()).or_insert(l.size as i64);
                        }
                    }
                    InstKind::StructAlign { dst, struct_name } => {
                        if let Some(l) = struct_layouts.get(struct_name.as_str()) {
                            map.entry(dst.clone()).or_insert(l.align as i64);
                        }
                    }
                    InstKind::StructOffset { dst, struct_name, field } => {
                        if let Some(fl) = struct_layouts
                            .get(struct_name.as_str())
                            .and_then(|l| l.field(field))
                        {
                            map.entry(dst.clone()).or_insert(fl.offset as i64);
                        }
                    }
                    InstKind::FieldLen { dst, struct_name, field } => {
                        if let Some((_, len)) = struct_layouts
                            .get(struct_name.as_str())
                            .and_then(|l| l.field(field))
                            .and_then(|fl| fl.ty.array_elem())
                        {
                            map.entry(dst.clone()).or_insert(len as i64);
                        }
                    }
                    InstKind::NegI64 { dst, src } => {
                        if let Some(&v) = map.get(src) {
                            map.entry(dst.clone()).or_insert(v.wrapping_neg());
                        }
                    }
                    InstKind::BinI64 { dst, op, lhs, rhs } => {
                        if let (Some(&a), Some(&b)) = (map.get(lhs), map.get(rhs)) {
                            let res = match op {
                                BinOpI64::Add => Some(a.wrapping_add(b)),
                                BinOpI64::Sub => Some(a.wrapping_sub(b)),
                                BinOpI64::Mul => Some(a.wrapping_mul(b)),
                                _ => None,
                            };
                            if let Some(v) = res {
                                map.entry(dst.clone()).or_insert(v);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if map.len() == prev_len {
            break;
        }
    }
    map
}

fn struct_compatible_at_offset_zero(
    actual: &str,
    expected: &str,
    struct_layouts: &HashMap<String, StructLayout>,
) -> bool {
    if actual == expected {
        return true;
    }
    let mut cur = actual;
    let mut depth = 0usize;
    while depth < 16 {
        depth += 1;
        let Some(layout) = struct_layouts.get(cur) else {
            return false;
        };
        let Some(first) = layout.fields.first() else {
            return false;
        };
        if first.offset != 0 {
            return false;
        }
        match &first.ty {
            FieldType::Struct(next) => {
                if next == expected {
                    return true;
                }
                cur = next.as_str();
            }
            FieldType::Array(elem, _) => match elem.as_ref() {
                FieldType::Struct(next) => {
                    if next == expected {
                        return true;
                    }
                    cur = next.as_str();
                }
                _ => return false,
            },
            _ => return false,
        }
    }
    false
}

/// Runs zero-cost static memory safety analysis on a single type-checked function:
/// 1. `E_STACK_ESCAPE`: local `stack.alloc` / `val(@Struct)` pointer escaping via `ret.i64`
///    or store into non-local memory (`static`, heap, parameter pointer, unknown base).
///    In uncalled entry `@main`, publishing `@main`'s process-lifetime stack frame into a
///    `static` global pointer is permitted for idiomatic GUI/callback apps, while `ret.i64`
///    and all non-`main` escapes are rejected.
/// 2. `E_STATIC_MEM_OOB`: provably out-of-bounds constant offset access on `stack.alloc`,
///    `stack.alloc.struct`, `static`, or constant `field.elem_*` array index.
/// 3. `E_STRUCT_PTR_MISMATCH`: accessing a pointer with known struct origin `@A` as an
///    incompatible struct `@B`.
/// 4. `E_MEM_DOUBLE_FREE` & `E_MEM_USE_AFTER_FREE`: CFG must-freed flow analysis catching
///    guaranteed intra-function double-free and use-after-free with zero false positives.
pub(crate) fn check_function_memory_safety(
    f: &Function,
    struct_layouts: &HashMap<String, StructLayout>,
    static_sizes: &HashMap<&str, usize>,
    allow_main_static_publish: bool,
    diags: &mut Vec<Diagnostic>,
) {
    if f.is_interface_stub || f.blocks.is_empty() {
        return;
    }

    let n = f.blocks.len();
    let block_idx: HashMap<&str, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.as_str(), i))
        .collect();

    // Build CFG edges and RPO order over reachable blocks from entry (block 0).
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, b) in f.blocks.iter().enumerate() {
        if let Some(ref term) = b.term {
            let mut add_edge = |lbl: &str| {
                if let Some(&j) = block_idx.get(lbl) {
                    succs[i].push(j);
                    preds[j].push(i);
                }
            };
            match &term.kind {
                TerminatorKind::Br(t) => add_edge(&t.label),
                TerminatorKind::Cbr { then_target, else_target, .. } => {
                    add_edge(&then_target.label);
                    add_edge(&else_target.label);
                }
                _ => {}
            }
        }
    }

    let rpo = compute_rpo(n, &succs);
    let mut reachable = vec![false; n];
    for &bidx in &rpo {
        reachable[bidx] = true;
    }

    let const_i64 = collect_const_i64(f, &rpo, struct_layouts, static_sizes);

    // ------------------------------------------------------------------------
    // Pass 1: Forward fixed-point pointer-origin & struct-origin propagation
    // ------------------------------------------------------------------------
    let mut states: HashMap<String, PtrState> = HashMap::new();
    let mut defined: HashSet<String> = HashSet::new();
    let mut next_stack_id = 0usize;

    // Seed function parameters:
    // - `val(@Struct)` parameters live in caller/callee frame home slots (local stack lifetime).
    // - Other `i64` parameters get an opaque `AllocRoot` so double-free / UAF inside a helper
    //   function that frees a parameter pointer is also caught.
    for p in &f.params {
        defined.insert(p.name.clone());
        match &p.abi_ty {
            AbiType::ValStruct(sname) => {
                let sid = next_stack_id;
                next_stack_id += 1;
                let buf = struct_layouts
                    .get(sname.as_str())
                    .map(|l| KnownBuf::Known {
                        root: BufRoot::Stack(sid),
                        size: l.size,
                        off: Some(0),
                    })
                    .unwrap_or(KnownBuf::Unknown);
                states.insert(
                    p.name.clone(),
                    PtrState {
                        may_be_stack: true,
                        must_be_local_stack: true,
                        buf,
                        known_struct: KnownStruct::Known(sname.clone()),
                        alloc_root: AllocRoot::Unknown,
                    },
                );
            }
            _ => {
                states.insert(
                    p.name.clone(),
                    PtrState {
                        alloc_root: AllocRoot::Known(format!("param:{}", p.name)),
                        ..PtrState::unknown()
                    },
                );
            }
        }
    }

    // Assign stable stack slot IDs to `stack.alloc` / `stack.alloc.struct`.
    let mut stack_alloc_ids: HashMap<String, usize> = HashMap::new();
    for &bidx in &rpo {
        for inst in &f.blocks[bidx].insts {
            match &inst.kind {
                InstKind::StackAlloc { dst, .. } | InstKind::StackAllocStruct { dst, .. } => {
                    let sid = next_stack_id;
                    next_stack_id += 1;
                    stack_alloc_ids.insert(dst.clone(), sid);
                }
                _ => {}
            }
        }
    }

    let get_state = |map: &HashMap<String, PtrState>, name: &str| -> PtrState {
        map.get(name).cloned().unwrap_or_else(PtrState::unknown)
    };

    let mut changed = true;
    let mut iters = 0usize;
    while changed && iters < 64 {
        changed = false;
        iters += 1;

        for &bidx in &rpo {
            let b = &f.blocks[bidx];
            for inst in &b.insts {
                if let Some(dst) = inst_dst(&inst.kind) {
                    defined.insert(dst.to_string());
                }
                let update: Option<(String, PtrState)> = match &inst.kind {
                    InstKind::StackAlloc { dst, size, .. } => {
                        let sid = stack_alloc_ids[dst];
                        Some((
                            dst.clone(),
                            PtrState {
                                may_be_stack: true,
                                must_be_local_stack: true,
                                buf: KnownBuf::Known {
                                    root: BufRoot::Stack(sid),
                                    size: *size as usize,
                                    off: Some(0),
                                },
                                known_struct: KnownStruct::Unknown,
                                alloc_root: AllocRoot::Unknown,
                            },
                        ))
                    }
                    InstKind::StackAllocStruct { dst, struct_name } => {
                        let sid = stack_alloc_ids[dst];
                        let buf = struct_layouts
                            .get(struct_name.as_str())
                            .map(|l| KnownBuf::Known {
                                root: BufRoot::Stack(sid),
                                size: l.size,
                                off: Some(0),
                            })
                            .unwrap_or(KnownBuf::Unknown);
                        Some((
                            dst.clone(),
                            PtrState {
                                may_be_stack: true,
                                must_be_local_stack: true,
                                buf,
                                known_struct: KnownStruct::Known(struct_name.clone()),
                                alloc_root: AllocRoot::Unknown,
                            },
                        ))
                    }
                    InstKind::StaticPtr { dst, name } => {
                        let buf = static_sizes
                            .get(name.as_str())
                            .map(|&sz| KnownBuf::Known {
                                root: BufRoot::Static(name.clone()),
                                size: sz,
                                off: Some(0),
                            })
                            .unwrap_or(KnownBuf::Unknown);
                        Some((
                            dst.clone(),
                            PtrState {
                                may_be_stack: false,
                                must_be_local_stack: false,
                                buf,
                                known_struct: KnownStruct::Unknown,
                                alloc_root: AllocRoot::Unknown,
                            },
                        ))
                    }
                    InstKind::MemAlloc { dst, .. } | InstKind::OsMmapRo { dst, .. } => Some((
                        dst.clone(),
                        PtrState {
                            alloc_root: AllocRoot::Known(dst.clone()),
                            ..PtrState::unknown()
                        },
                    )),
                    InstKind::FieldPtr { dst, struct_name, field, base } => {
                        let bs = get_state(&states, base);
                        let fl = struct_layouts
                            .get(struct_name.as_str())
                            .and_then(|l| l.field(field));
                        let mut ns = bs.with_offset_delta(fl.map(|f| f.offset as i128));
                        if let Some(fl) = fl {
                            if let FieldType::Struct(sub) = &fl.ty {
                                ns.known_struct = KnownStruct::Known(sub.clone());
                            } else {
                                ns.known_struct = KnownStruct::Unknown;
                            }
                        }
                        Some((dst.clone(), ns))
                    }
                    InstKind::FieldElemPtr { dst, struct_name, field, base, idx } => {
                        let bs = get_state(&states, base);
                        let fl = struct_layouts
                            .get(struct_name.as_str())
                            .and_then(|l| l.field(field));
                        let delta = fl.and_then(|fl| {
                            let stride = fl.elem_stride()? as i128;
                            let iv = *const_i64.get(idx)? as i128;
                            iv.checked_mul(stride)?.checked_add(fl.offset as i128)
                        });
                        let mut ns = bs.with_offset_delta(delta);
                        if let Some(fl) = fl {
                            if let Some((FieldType::Struct(sub), _)) = fl.ty.array_elem() {
                                ns.known_struct = KnownStruct::Known(sub.clone());
                            } else {
                                ns.known_struct = KnownStruct::Unknown;
                            }
                        }
                        Some((dst.clone(), ns))
                    }
                    InstKind::BinI64 { dst, op, lhs, rhs } => {
                        let ls = get_state(&states, lhs);
                        let rs = get_state(&states, rhs);
                        let next = match op {
                            BinOpI64::Add => {
                                let l_ptr = ls.has_provenance();
                                let r_ptr = rs.has_provenance();
                                if l_ptr && !r_ptr {
                                    let d = const_i64.get(rhs).map(|&v| v as i128);
                                    ls.with_offset_delta(d)
                                } else if r_ptr && !l_ptr {
                                    let d = const_i64.get(lhs).map(|&v| v as i128);
                                    rs.with_offset_delta(d)
                                } else if l_ptr && r_ptr {
                                    PtrState {
                                        may_be_stack: ls.may_be_stack || rs.may_be_stack,
                                        must_be_local_stack: false,
                                        buf: KnownBuf::Unknown,
                                        known_struct: KnownStruct::Unknown,
                                        alloc_root: AllocRoot::Unknown,
                                    }
                                } else {
                                    PtrState::unknown()
                                }
                            }
                            BinOpI64::Sub => {
                                // `ptr - ptr` (e.g. offset distance `end - start`) yields a scalar integer,
                                // NOT a pointer. Only `ptr - scalar` keeps pointer provenance.
                                let l_ptr = ls.has_provenance();
                                let r_ptr = rs.has_provenance();
                                if l_ptr && !r_ptr {
                                    let d = const_i64
                                        .get(rhs)
                                        .and_then(|&v| (v as i128).checked_neg());
                                    ls.with_offset_delta(d)
                                } else {
                                    PtrState::unknown()
                                }
                            }
                            _ => PtrState::unknown(),
                        };
                        if next.has_provenance() || states.contains_key(dst) {
                            Some((dst.clone(), next))
                        } else {
                            None
                        }
                    }
                    InstKind::SelectI64 { dst, then_val, else_val, .. } => {
                        let ts = get_state(&states, then_val);
                        let es = get_state(&states, else_val);
                        Some((dst.clone(), ts.join(&es)))
                    }
                    _ => None,
                };

                if let Some((dst, new_st)) = update {
                    let prev = states.get(&dst);
                    if prev != Some(&new_st) {
                        states.insert(dst, new_st);
                        changed = true;
                    }
                }
            }

            // Propagate along outgoing branch arguments to target block params.
            if let Some(ref term) = b.term {
                let mut prop_edge = |lbl: &str, args: &[String]| {
                    let Some(&ti) = block_idx.get(lbl) else { return };
                    let tb = &f.blocks[ti];
                    for (arg, param) in args.iter().zip(tb.params.iter()) {
                        if !defined.contains(arg) {
                            // Unvisited backedge argument (Bottom): skip until defining block runs.
                            continue;
                        }
                        let ast = get_state(&states, arg);
                        let merged = if defined.contains(&param.name) {
                            get_state(&states, &param.name).join(&ast)
                        } else {
                            defined.insert(param.name.clone());
                            ast
                        };
                        if states.get(&param.name) != Some(&merged) {
                            states.insert(param.name.clone(), merged);
                            changed = true;
                        }
                    }
                };
                match &term.kind {
                    TerminatorKind::Br(t) => prop_edge(&t.label, &t.args),
                    TerminatorKind::Cbr { then_target, else_target, .. } => {
                        prop_edge(&then_target.label, &then_target.args);
                        prop_edge(&else_target.label, &else_target.args);
                    }
                    _ => {}
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // Pass 2: Static checks (stack escape, static OOB, struct pointer mismatch)
    // ------------------------------------------------------------------------
    let check_known_buf_bounds = |base: &str,
                                  off_delta: Option<i128>,
                                  access_width: usize,
                                  line: usize,
                                  op_desc: &str,
                                  diags: &mut Vec<Diagnostic>| {
        if access_width == 0 {
            return;
        }
        let bs = get_state(&states, base);
        let KnownBuf::Known { root, size, off: Some(base_off) } = bs.buf else {
            return;
        };
        let Some(delta) = off_delta else {
            return;
        };
        let Some(eff_start) = base_off.checked_add(delta) else {
            return;
        };
        let eff_end = eff_start + access_width as i128;
        if eff_start < 0 || eff_end > size as i128 {
            let origin = match root {
                BufRoot::Stack(_) => format!("stack allocation ({} bytes)", size),
                BufRoot::Static(ref name) => {
                    format!("static buffer `@{}` ({} bytes)", demangle_leaf(name), size)
                }
            };
            diags.push(Diagnostic::new(
                "E_STATIC_MEM_OOB",
                line,
                format!(
                    "{} accesses bytes [{}..{}) outside {}",
                    op_desc, eff_start, eff_end, origin
                ),
                format!(
                    "Keep byte offsets within 0..{} (accounting for {}-byte access width).",
                    size, access_width
                ),
            ));
        }
    };

    let check_struct_ptr_match = |base: &str,
                                  expected_struct: &str,
                                  line: usize,
                                  op_desc: &str,
                                  diags: &mut Vec<Diagnostic>| {
        let bs = get_state(&states, base);
        if let KnownStruct::Known(ref actual_struct) = bs.known_struct {
            if !struct_compatible_at_offset_zero(actual_struct, expected_struct, struct_layouts) {
                diags.push(Diagnostic::new(
                    "E_STRUCT_PTR_MISMATCH",
                    line,
                    format!(
                        "{} expects `@{}` pointer, but `%{}` points to `@{}`",
                        op_desc,
                        demangle_leaf(expected_struct),
                        base,
                        demangle_leaf(actual_struct)
                    ),
                    format!(
                        "Pass a `@{}` pointer (or allocate with `stack.alloc.struct @{}`).",
                        demangle_leaf(expected_struct),
                        demangle_leaf(expected_struct)
                    ),
                ));
            }
        }
    };

    let check_store_escape = |dst_base: &str,
                              stored_val: &str,
                              line: usize,
                              op_desc: &str,
                              diags: &mut Vec<Diagnostic>| {
        let vs = get_state(&states, stored_val);
        if !vs.may_be_stack {
            return;
        }
        let ds = get_state(&states, dst_base);
        // Storing a local stack pointer into another local stack slot (e.g. temporary
        // pointer array for C/CoreFoundation calls) is safe as long as the destination
        // slot itself does not escape. In uncalled `@main`, publishing `@main`'s frame
        // into a `static` global is also permitted (process-lifetime frame).
        let is_main_static = allow_main_static_publish
            && matches!(ds.buf, KnownBuf::Known { root: BufRoot::Static(_), .. });
        if !ds.must_be_local_stack && !is_main_static {
            diags.push(Diagnostic::new(
                "E_STACK_ESCAPE",
                line,
                format!(
                    "{} stores local stack pointer `%{}` into non-local memory via `%{}`",
                    op_desc, stored_val, dst_base
                ),
                "Allocate with `mem.alloc` (or copy the value) instead of storing a `stack.alloc` address outside the current frame.",
            ));
        }
    };

    for &bidx in &rpo {
        let b = &f.blocks[bidx];
        for inst in &b.insts {
            match &inst.kind {
                InstKind::MemLoadI8 { base, off, .. }
                | InstKind::MemLoadU8 { base, off, .. } => {
                    check_known_buf_bounds(base, const_i64.get(off).map(|&v| v as i128), 1, inst.line, "`mem.load.{i8,u8}`", diags);
                }
                InstKind::MemStoreU8 { base, off, .. } => {
                    check_known_buf_bounds(base, const_i64.get(off).map(|&v| v as i128), 1, inst.line, "`mem.store.u8`", diags);
                }
                InstKind::MemLoadI16 { base, off, .. }
                | InstKind::MemLoadU16 { base, off, .. } => {
                    check_known_buf_bounds(base, const_i64.get(off).map(|&v| v as i128), 2, inst.line, "`mem.load.{i16,u16}`", diags);
                }
                InstKind::MemStoreU16 { base, off, .. } => {
                    check_known_buf_bounds(base, const_i64.get(off).map(|&v| v as i128), 2, inst.line, "`mem.store.u16`", diags);
                }
                InstKind::MemLoadI32 { base, off, .. }
                | InstKind::MemLoadU32 { base, off, .. }
                | InstKind::MemLoadF32 { base, off, .. } => {
                    check_known_buf_bounds(base, const_i64.get(off).map(|&v| v as i128), 4, inst.line, "`mem.load.{i32,u32,f32}`", diags);
                }
                InstKind::MemStoreU32 { base, off, .. }
                | InstKind::MemStoreF32 { base, off, .. } => {
                    check_known_buf_bounds(base, const_i64.get(off).map(|&v| v as i128), 4, inst.line, "`mem.store.{u32,f32}`", diags);
                }
                InstKind::MemLoadI64 { base, off, .. }
                | InstKind::MemLoadF64 { base, off, .. } => {
                    check_known_buf_bounds(base, const_i64.get(off).map(|&v| v as i128), 8, inst.line, "`mem.load.{i64,f64}`", diags);
                }
                InstKind::MemStoreI64 { base, off, val } => {
                    check_known_buf_bounds(base, const_i64.get(off).map(|&v| v as i128), 8, inst.line, "`mem.store.i64`", diags);
                    check_store_escape(base, val, inst.line, "`mem.store.i64`", diags);
                }
                InstKind::MemStoreF64 { base, off, .. } => {
                    check_known_buf_bounds(base, const_i64.get(off).map(|&v| v as i128), 8, inst.line, "`mem.store.f64`", diags);
                }
                InstKind::V128Load { base, off, .. } => {
                    check_known_buf_bounds(base, const_i64.get(off).map(|&v| v as i128), 16, inst.line, "`v128.load`", diags);
                }
                InstKind::V128Store { base, off, .. } => {
                    check_known_buf_bounds(base, const_i64.get(off).map(|&v| v as i128), 16, inst.line, "`v128.store`", diags);
                }
                InstKind::IoWriteBuf { ptr, len } => {
                    if let Some(&lv) = const_i64.get(len) {
                        if lv > 0 {
                            check_known_buf_bounds(ptr, Some(0), lv as usize, inst.line, "`io.write_buf`", diags);
                        }
                    }
                }
                InstKind::IoErrBuf { ptr, len } => {
                    if let Some(&lv) = const_i64.get(len) {
                        if lv > 0 {
                            check_known_buf_bounds(ptr, Some(0), lv as usize, inst.line, "`io.err_buf`", diags);
                        }
                    }
                }
                InstKind::OsRead { buf, len, .. } => {
                    if let Some(&lv) = const_i64.get(len) {
                        if lv > 0 {
                            check_known_buf_bounds(buf, Some(0), lv as usize, inst.line, "`os.read`", diags);
                        }
                    }
                }
                InstKind::OsWrite { buf, len, .. } => {
                    if let Some(&lv) = const_i64.get(len) {
                        if lv > 0 {
                            check_known_buf_bounds(buf, Some(0), lv as usize, inst.line, "`os.write`", diags);
                        }
                    }
                }
                InstKind::FieldPtr { struct_name, field, base, .. } => {
                    check_struct_ptr_match(base, struct_name, inst.line, "`field.ptr`", diags);
                    if let Some(fl) = struct_layouts.get(struct_name.as_str()).and_then(|l| l.field(field)) {
                        check_known_buf_bounds(base, Some(fl.offset as i128), fl.size, inst.line, "`field.ptr`", diags);
                    }
                }
                InstKind::FieldLoad { struct_name, field, base, .. } => {
                    check_struct_ptr_match(base, struct_name, inst.line, "`field.load`", diags);
                    if let Some(fl) = struct_layouts.get(struct_name.as_str()).and_then(|l| l.field(field)) {
                        check_known_buf_bounds(base, Some(fl.offset as i128), fl.size, inst.line, "`field.load`", diags);
                    }
                }
                InstKind::FieldStore { struct_name, field, base, val } => {
                    check_struct_ptr_match(base, struct_name, inst.line, "`field.store`", diags);
                    if let Some(fl) = struct_layouts.get(struct_name.as_str()).and_then(|l| l.field(field)) {
                        check_known_buf_bounds(base, Some(fl.offset as i128), fl.size, inst.line, "`field.store`", diags);
                    }
                    check_store_escape(base, val, inst.line, "`field.store`", diags);
                }
                InstKind::FieldElemPtr { struct_name, field, base, idx, .. }
                | InstKind::FieldElemLoad { struct_name, field, base, idx, .. }
                | InstKind::FieldElemStore { struct_name, field, base, idx, .. } => {
                    let op_desc = match &inst.kind {
                        InstKind::FieldElemPtr { .. } => "`field.elem_ptr`",
                        InstKind::FieldElemLoad { .. } => "`field.elem_load`",
                        _ => "`field.elem_store`",
                    };
                    check_struct_ptr_match(base, struct_name, inst.line, op_desc, diags);
                    if let Some(fl) = struct_layouts.get(struct_name.as_str()).and_then(|l| l.field(field)) {
                        if let (Some((_, len)), Some(stride)) = (fl.ty.array_elem(), fl.elem_stride()) {
                            if let Some(&iv) = const_i64.get(idx) {
                                if iv < 0 || (iv as usize) >= len {
                                    diags.push(Diagnostic::new(
                                        "E_STATIC_MEM_OOB",
                                        inst.line,
                                        format!(
                                            "{} index {} is out of bounds for `@{}.{}` (length {})",
                                            op_desc,
                                            iv,
                                            demangle_leaf(struct_name),
                                            field,
                                            len
                                        ),
                                        format!("Use an array index in 0..{}.", len),
                                    ));
                                } else {
                                    let off = (fl.offset as i128) + (iv as i128) * (stride as i128);
                                    check_known_buf_bounds(base, Some(off), stride, inst.line, op_desc, diags);
                                }
                            }
                        }
                    }
                    if let InstKind::FieldElemStore { val, .. } = &inst.kind {
                        check_store_escape(base, val, inst.line, "`field.elem_store`", diags);
                    }
                }
                InstKind::AtomicStoreI64 { addr, val } => {
                    check_known_buf_bounds(addr, Some(0), 8, inst.line, "`atomic.store.i64`", diags);
                    check_store_escape(addr, val, inst.line, "`atomic.store.i64`", diags);
                }
                InstKind::AtomicXchgI64 { addr, val, .. } => {
                    check_known_buf_bounds(addr, Some(0), 8, inst.line, "`atomic.xchg.i64`", diags);
                    check_store_escape(addr, val, inst.line, "`atomic.xchg.i64`", diags);
                }
                InstKind::AtomicCasI64 { addr, desired, .. } => {
                    check_known_buf_bounds(addr, Some(0), 8, inst.line, "`atomic.cas.i64`", diags);
                    check_store_escape(addr, desired, inst.line, "`atomic.cas.i64`", diags);
                }
                InstKind::AtomicLoadI64 { addr, .. }
                | InstKind::AtomicAddI64 { addr, .. } => {
                    check_known_buf_bounds(addr, Some(0), 8, inst.line, "`atomic.*`", diags);
                }
                InstKind::CallSret { struct_name, dst_ptr, .. }
                | InstKind::CallPtrSret { struct_name, dst_ptr, .. } => {
                    let op_desc = if matches!(&inst.kind, InstKind::CallSret { .. }) {
                        "`call.sret`"
                    } else {
                        "`call.ptr.sret`"
                    };
                    check_struct_ptr_match(dst_ptr, struct_name, inst.line, op_desc, diags);
                    if let Some(layout) = struct_layouts.get(struct_name.as_str()) {
                        check_known_buf_bounds(dst_ptr, Some(0), layout.size, inst.line, op_desc, diags);
                    }
                }
                _ => {}
            }
        }

        if let Some(ref term) = b.term {
            match &term.kind {
                TerminatorKind::RetI64(ret_v) => {
                    let rs = get_state(&states, ret_v);
                    if rs.may_be_stack {
                        diags.push(Diagnostic::new(
                            "E_STACK_ESCAPE",
                            term.line,
                            format!(
                                "`ret.i64 %{}` returns a pointer to local stack memory (dangling after return)",
                                ret_v
                            ),
                            "Allocate with `mem.alloc`, return by value via `ret.struct`, or write into a caller-provided out-pointer.",
                        ));
                    }
                }
                TerminatorKind::RetStruct { struct_name, ptr } => {
                    check_struct_ptr_match(ptr, struct_name, term.line, "`ret.struct`", diags);
                    if let Some(layout) = struct_layouts.get(struct_name.as_str()) {
                        check_known_buf_bounds(ptr, Some(0), layout.size, term.line, "`ret.struct`", diags);
                    }
                }
                _ => {}
            }
        }
    }

    // ------------------------------------------------------------------------
    // Pass 3: CFG forward must-freed analysis (`E_MEM_DOUBLE_FREE` / `E_MEM_USE_AFTER_FREE`)
    // ------------------------------------------------------------------------
    let alloc_key_of = |var: &str| -> Option<String> {
        if const_i64.get(var) == Some(&0) {
            return None;
        }
        match states.get(var).map(|s| &s.alloc_root) {
            Some(AllocRoot::Known(k)) => Some(k.clone()),
            _ => None,
        }
    };

    let mut in_freed: Vec<Option<HashSet<String>>> = vec![None; n];
    let mut out_freed: Vec<Option<HashSet<String>>> = vec![None; n];
    in_freed[0] = Some(HashSet::new());

    let mut df_changed = true;
    let mut df_iters = 0usize;
    while df_changed && df_iters < 64 {
        df_changed = false;
        df_iters += 1;
        for &bidx in &rpo {
            let cur_in = if bidx == 0 {
                HashSet::new()
            } else {
                let mut acc: Option<HashSet<String>> = None;
                for &p in &preds[bidx] {
                    if !reachable[p] {
                        continue;
                    }
                    if let Some(ref pout) = out_freed[p] {
                        acc = Some(match acc {
                            None => pout.clone(),
                            Some(mut s) => {
                                s.retain(|k| pout.contains(k));
                                s
                            }
                        });
                    }
                }
                match acc {
                    Some(s) => s,
                    None => continue,
                }
            };
            if in_freed[bidx].as_ref() != Some(&cur_in) {
                in_freed[bidx] = Some(cur_in.clone());
                df_changed = true;
            }

            let mut cur = cur_in;
            for inst in &f.blocks[bidx].insts {
                match &inst.kind {
                    InstKind::MemFree { ptr, .. } => {
                        if let Some(k) = alloc_key_of(ptr) {
                            cur.insert(k);
                        }
                    }
                    InstKind::MemAlloc { dst, .. } | InstKind::OsMmapRo { dst, .. } => {
                        cur.remove(dst);
                    }
                    _ => {}
                }
            }
            if out_freed[bidx].as_ref() != Some(&cur) {
                out_freed[bidx] = Some(cur);
                df_changed = true;
            }
        }
    }

    // Final reporting sweep over reachable blocks.
    for &bidx in &rpo {
        let b = &f.blocks[bidx];
        let mut cur = in_freed[bidx].clone().unwrap_or_default();
        for inst in &b.insts {
            match &inst.kind {
                InstKind::MemFree { ptr, .. } => {
                    if let Some(k) = alloc_key_of(ptr) {
                        if cur.contains(&k) {
                            diags.push(Diagnostic::new(
                                "E_MEM_DOUBLE_FREE",
                                inst.line,
                                format!("`mem.free %{}` frees memory that was already freed on all paths", ptr),
                                "Remove the duplicate `mem.free` or guard liberation on distinct ownership paths.",
                            ));
                        } else {
                            cur.insert(k);
                        }
                    }
                }
                InstKind::MemAlloc { dst, .. } | InstKind::OsMmapRo { dst, .. } => {
                    cur.remove(dst);
                }
                InstKind::MemLoadI8 { base, .. }
                | InstKind::MemLoadU8 { base, .. }
                | InstKind::MemLoadI16 { base, .. }
                | InstKind::MemLoadU16 { base, .. }
                | InstKind::MemLoadI32 { base, .. }
                | InstKind::MemLoadU32 { base, .. }
                | InstKind::MemLoadI64 { base, .. }
                | InstKind::MemLoadF32 { base, .. }
                | InstKind::MemLoadF64 { base, .. }
                | InstKind::MemStoreU8 { base, .. }
                | InstKind::MemStoreU16 { base, .. }
                | InstKind::MemStoreU32 { base, .. }
                | InstKind::MemStoreI64 { base, .. }
                | InstKind::MemStoreF32 { base, .. }
                | InstKind::MemStoreF64 { base, .. }
                | InstKind::V128Load { base, .. }
                | InstKind::V128Store { base, .. }
                | InstKind::FieldLoad { base, .. }
                | InstKind::FieldStore { base, .. }
                | InstKind::FieldElemLoad { base, .. }
                | InstKind::FieldElemStore { base, .. }
                | InstKind::MemCstrLen { ptr: base, .. }
                | InstKind::IoWriteBuf { ptr: base, .. }
                | InstKind::IoErrBuf { ptr: base, .. }
                | InstKind::OsRead { buf: base, .. }
                | InstKind::OsWrite { buf: base, .. }
                | InstKind::OsOpenRo { path_ptr: base, .. }
                | InstKind::OsOpenWo { path_ptr: base, .. }
                | InstKind::OsEnv { name_ptr: base, .. }
                | InstKind::CallSret { dst_ptr: base, .. }
                | InstKind::CallPtrSret { dst_ptr: base, .. }
                | InstKind::AtomicLoadI64 { addr: base, .. }
                | InstKind::AtomicStoreI64 { addr: base, .. }
                | InstKind::AtomicAddI64 { addr: base, .. }
                | InstKind::AtomicXchgI64 { addr: base, .. }
                | InstKind::AtomicCasI64 { addr: base, .. } => {
                    if let Some(k) = alloc_key_of(base) {
                        if cur.contains(&k) {
                            diags.push(Diagnostic::new(
                                "E_MEM_USE_AFTER_FREE",
                                inst.line,
                                format!("memory access through `%{}` after `mem.free` on all paths", base),
                                "Move `mem.free` after the last read/write to this allocation.",
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(ref term) = b.term {
            if let TerminatorKind::RetStruct { ptr, .. } = &term.kind {
                if let Some(k) = alloc_key_of(ptr) {
                    if cur.contains(&k) {
                        diags.push(Diagnostic::new(
                            "E_MEM_USE_AFTER_FREE",
                            term.line,
                            format!("`ret.struct` reads through `%{}` after `mem.free` on all paths", ptr),
                            "Move `mem.free` after returning or copy the struct before freeing.",
                        ));
                    }
                }
            }
        }
    }
}
