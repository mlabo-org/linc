use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use crate::ir::*;
use crate::sema::layout::{compute_struct_layouts, StructLayout};

use super::{MemRegion, MemRegionKind, VmVal};

const MAX_STEPS: usize = 5_000_000;
const MAX_DEPTH: usize = 256;

struct VmState<'a> {
    fn_map: HashMap<&'a str, &'a Function>,
    extern_map: HashMap<&'a str, &'a ExternFn>,
    extern_static_map: HashMap<&'a str, &'a ExternStatic>,
    fn_type_map: HashMap<&'a str, &'a FnTypeDecl>,
    fn_ptr_by_name: HashMap<&'a str, i64>,
    fn_name_by_ptr: HashMap<i64, &'a str>,
    str_map: HashMap<&'a str, &'a str>,
    str_ptrs: HashMap<&'a str, i64>,
    struct_layouts: HashMap<String, StructLayout>,
    static_ptrs: HashMap<&'a str, i64>,
    static_lens: HashMap<&'a str, i64>,
    argv_ptrs: Vec<i64>,
    env_ptrs: HashMap<String, i64>,
    stdin_data: Vec<u8>,
    stdin_pos: usize,
    regions: Vec<MemRegion>,
    next_addr: u64,
    next_frame_id: u64,
    files: HashMap<i64, File>,
    next_fd: i64,
    stdout: String,
    stderr: String,
    steps: usize,
}

impl<'a> VmState<'a> {
    fn new(prog: &'a Program, cli_args: &[String], stdin_data: &[u8]) -> Self {
        let fn_map: HashMap<&str, &Function> = prog.functions.iter().map(|f| (f.name.as_str(), f)).collect();
        let extern_map: HashMap<&str, &ExternFn> = prog.externs.iter().map(|e| (e.name.as_str(), e)).collect();
        let extern_static_map: HashMap<&str, &ExternStatic> = prog
            .extern_statics
            .iter()
            .map(|e| (e.name.as_str(), e))
            .collect();
        let fn_type_map: HashMap<&str, &FnTypeDecl> = prog
            .fn_types
            .iter()
            .map(|ft| (ft.name.as_str(), ft))
            .collect();
        let mut fn_ptr_by_name: HashMap<&str, i64> = HashMap::new();
        let mut fn_name_by_ptr: HashMap<i64, &str> = HashMap::new();
        for (idx, f) in prog.functions.iter().enumerate() {
            let handle = 0x7000_0000_0000i64 + (idx as i64) * 16;
            fn_ptr_by_name.insert(f.name.as_str(), handle);
            fn_name_by_ptr.insert(handle, f.name.as_str());
        }
        let base_ext = prog.functions.len();
        for (idx, ef) in prog.externs.iter().enumerate() {
            let handle = 0x7000_0000_0000i64 + ((base_ext + idx) as i64) * 16;
            fn_ptr_by_name.insert(ef.name.as_str(), handle);
            fn_name_by_ptr.insert(handle, ef.name.as_str());
        }
        let str_map: HashMap<&str, &str> = prog
            .strings
            .iter()
            .map(|s| (s.name.as_str(), s.value.as_str()))
            .collect();

        let struct_layouts = compute_struct_layouts(&prog.structs).unwrap_or_default();
        let mut st = Self {
            fn_map,
            extern_map,
            extern_static_map,
            fn_type_map,
            fn_ptr_by_name,
            fn_name_by_ptr,
            str_map,
            str_ptrs: HashMap::new(),
            struct_layouts,
            static_ptrs: HashMap::new(),
            static_lens: HashMap::new(),
            argv_ptrs: Vec::new(),
            env_ptrs: HashMap::new(),
            stdin_data: stdin_data.to_vec(),
            stdin_pos: 0,
            regions: Vec::new(),
            next_addr: 0x0001_0000_0000,
            next_frame_id: 1,
            files: HashMap::new(),
            next_fd: 3,
            stdout: String::new(),
            stderr: String::new(),
            steps: 0,
        };

        // Pre-populate read-only NUL-terminated static string constants.
        for sc in &prog.strings {
            let mut bytes = sc.value.as_bytes().to_vec();
            bytes.push(0);
            let ptr = st.alloc_static_region(bytes, false);
            st.str_ptrs.insert(sc.name.as_str(), ptr);
        }

        // Pre-populate zero-initialized writable static global buffers (matching __DATA,__bss).
        for sd in &prog.statics {
            let ptr = st.alloc_static_region(vec![0u8; sd.size], true);
            st.static_ptrs.insert(sd.name.as_str(), ptr);
            st.static_lens.insert(sd.name.as_str(), sd.size as i64);
        }

        // Pre-populate argv[0..argc] as NUL-terminated strings.
        for arg in cli_args {
            let mut bytes = arg.as_bytes().to_vec();
            bytes.push(0);
            let ptr = st.alloc_static_region(bytes, false);
            st.argv_ptrs.push(ptr);
        }

        st
    }

    fn alloc_static_region(&mut self, data: Vec<u8>, writable: bool) -> i64 {
        self.alloc_region_with_kind(data, writable, MemRegionKind::Static)
    }

    fn alloc_heap_region(&mut self, data: Vec<u8>, writable: bool) -> i64 {
        self.alloc_region_with_kind(data, writable, MemRegionKind::Heap)
    }

    fn alloc_frame_region(&mut self, size: usize, frame_id: u64) -> i64 {
        self.alloc_region_with_kind(vec![0u8; size], true, MemRegionKind::FrameLocal(frame_id))
    }

    fn alloc_region_with_kind(&mut self, data: Vec<u8>, writable: bool, kind: MemRegionKind) -> i64 {
        let base = self.next_addr;
        let orig_len = data.len();
        let step = ((orig_len.max(1) as u64) + 0xFFFF) & !0xFFFF;
        self.next_addr += step.max(0x10000);
        self.regions.push(MemRegion {
            base,
            orig_len,
            data,
            writable,
            freed: false,
            kind,
        });
        base as i64
    }

    fn free_region(&mut self, ptr: i64, size: i64) -> Result<(), String> {
        if ptr == 0 {
            return Ok(());
        }
        let u = ptr as u64;
        for r in self.regions.iter_mut().rev() {
            if r.base == u {
                if r.kind != MemRegionKind::Heap {
                    return Err(format!(
                        "E_INVALID_FREE: mem.free on non-heap ({:?}) pointer 0x{:x}",
                        r.kind, u
                    ));
                }
                if r.freed {
                    return Err(format!(
                        "E_DOUBLE_FREE: duplicate mem.free on heap pointer 0x{:x}",
                        u
                    ));
                }
                if size != r.orig_len as i64 {
                    return Err(format!(
                        "E_FREE_SIZE_MISMATCH: mem.free size {} does not match allocation size {} at 0x{:x}",
                        size, r.orig_len, u
                    ));
                }
                r.freed = true;
                r.data.clear();
                return Ok(());
            }
        }
        Err(format!(
            "E_INVALID_FREE: mem.free on unknown or interior pointer 0x{:x}",
            u
        ))
    }

    fn free_frame_regions(&mut self, frame_id: u64) {
        for r in &mut self.regions {
            if !r.freed && r.kind == MemRegionKind::FrameLocal(frame_id) {
                r.freed = true;
                r.data.clear();
            }
        }
    }

    fn check_freed_region(r: &MemRegion, addr: u64) -> Result<(), String> {
        if addr >= r.base && (addr - r.base) < (r.orig_len as u64) {
            match r.kind {
                MemRegionKind::FrameLocal(_) => {
                    return Err(format!(
                        "E_DANGLING_STACK_PTR: dereference of freed stack.alloc pointer at 0x{:x}",
                        addr
                    ));
                }
                MemRegionKind::Heap => {
                    return Err(format!(
                        "E_USE_AFTER_FREE: dereference of freed heap pointer at 0x{:x}",
                        addr
                    ));
                }
                MemRegionKind::Static => {}
            }
        }
        Ok(())
    }

    fn find_region(&self, addr: u64, len: usize) -> Result<(&MemRegion, usize), String> {
        for r in self.regions.iter().rev() {
            if r.freed {
                Self::check_freed_region(r, addr)?;
                continue;
            }
            if addr >= r.base {
                let off = (addr - r.base) as usize;
                if off.checked_add(len).map(|end| end <= r.data.len()).unwrap_or(false) {
                    return Ok((r, off));
                }
            }
        }
        Err(format!("memory out-of-bounds read at 0x{:x} (len {})", addr, len))
    }

    fn find_region_mut(&mut self, addr: u64, len: usize) -> Result<(&mut MemRegion, usize), String> {
        for r in self.regions.iter_mut().rev() {
            if r.freed {
                Self::check_freed_region(r, addr)?;
                continue;
            }
            if addr >= r.base {
                let off = (addr - r.base) as usize;
                if off.checked_add(len).map(|end| end <= r.data.len()).unwrap_or(false) {
                    if !r.writable {
                        return Err(format!("write to read-only memory at 0x{:x}", addr));
                    }
                    return Ok((r, off));
                }
            }
        }
        Err(format!("memory out-of-bounds write at 0x{:x} (len {})", addr, len))
    }

    fn load_i8(&self, base: i64, off: i64) -> Result<i64, String> {
        Ok((self.load_u8(base, off)? as u8 as i8) as i64)
    }

    fn load_u8(&self, base: i64, off: i64) -> Result<i64, String> {
        let addr = (base as u64).wrapping_add(off as u64);
        let (r, idx) = self.find_region(addr, 1)?;
        Ok(r.data[idx] as i64)
    }

    fn store_u8(&mut self, base: i64, off: i64, val: i64) -> Result<(), String> {
        let addr = (base as u64).wrapping_add(off as u64);
        let (r, idx) = self.find_region_mut(addr, 1)?;
        r.data[idx] = (val & 0xFF) as u8;
        Ok(())
    }

    fn load_i16(&self, base: i64, off: i64) -> Result<i64, String> {
        Ok((self.load_u16(base, off)? as u16 as i16) as i64)
    }

    fn load_u16(&self, base: i64, off: i64) -> Result<i64, String> {
        let addr = (base as u64).wrapping_add(off as u64);
        let (r, idx) = self.find_region(addr, 2)?;
        let mut buf = [0u8; 2];
        buf.copy_from_slice(&r.data[idx..idx + 2]);
        Ok(u16::from_le_bytes(buf) as i64)
    }

    fn store_u16(&mut self, base: i64, off: i64, val: i64) -> Result<(), String> {
        let addr = (base as u64).wrapping_add(off as u64);
        let (r, idx) = self.find_region_mut(addr, 2)?;
        r.data[idx..idx + 2].copy_from_slice(&((val & 0xFFFF) as u16).to_le_bytes());
        Ok(())
    }

    fn load_i32(&self, base: i64, off: i64) -> Result<i64, String> {
        Ok((self.load_u32(base, off)? as u32 as i32) as i64)
    }

    fn load_u32(&self, base: i64, off: i64) -> Result<i64, String> {
        let addr = (base as u64).wrapping_add(off as u64);
        let (r, idx) = self.find_region(addr, 4)?;
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&r.data[idx..idx + 4]);
        Ok(u32::from_le_bytes(buf) as i64)
    }

    fn store_u32(&mut self, base: i64, off: i64, val: i64) -> Result<(), String> {
        let addr = (base as u64).wrapping_add(off as u64);
        let (r, idx) = self.find_region_mut(addr, 4)?;
        r.data[idx..idx + 4].copy_from_slice(&((val & 0xFFFF_FFFF) as u32).to_le_bytes());
        Ok(())
    }

    fn load_i64(&self, base: i64, off: i64) -> Result<i64, String> {
        let addr = (base as u64).wrapping_add(off as u64);
        let (r, idx) = self.find_region(addr, 8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&r.data[idx..idx + 8]);
        Ok(i64::from_le_bytes(buf))
    }

    fn store_i64(&mut self, base: i64, off: i64, val: i64) -> Result<(), String> {
        let addr = (base as u64).wrapping_add(off as u64);
        let (r, idx) = self.find_region_mut(addr, 8)?;
        r.data[idx..idx + 8].copy_from_slice(&val.to_le_bytes());
        Ok(())
    }

    fn load_v128(&self, base: i64, off: i64) -> Result<[u8; 16], String> {
        let addr = (base as u64).wrapping_add(off as u64);
        let (r, idx) = self.find_region(addr, 16)?;
        let mut buf = [0u8; 16];
        buf.copy_from_slice(&r.data[idx..idx + 16]);
        Ok(buf)
    }

    fn store_v128(&mut self, base: i64, off: i64, val: [u8; 16]) -> Result<(), String> {
        let addr = (base as u64).wrapping_add(off as u64);
        let (r, idx) = self.find_region_mut(addr, 16)?;
        r.data[idx..idx + 16].copy_from_slice(&val);
        Ok(())
    }

    fn read_cstr(&self, ptr: i64) -> Result<String, String> {
        if ptr == 0 {
            return Ok(String::new());
        }
        let addr = ptr as u64;
        for r in self.regions.iter().rev() {
            if r.freed {
                Self::check_freed_region(r, addr)?;
                continue;
            }
            if addr >= r.base && (addr - r.base) < (r.data.len() as u64) {
                let start = (addr - r.base) as usize;
                let end = r.data[start..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| start + p)
                    .unwrap_or(r.data.len());
                return Ok(String::from_utf8_lossy(&r.data[start..end]).into_owned());
            }
        }
        Err(format!("invalid cstr pointer 0x{:x}", addr))
    }

    fn cstr_len(&self, ptr: i64) -> Result<i64, String> {
        if ptr == 0 {
            return Ok(0);
        }
        let addr = ptr as u64;
        for r in self.regions.iter().rev() {
            if r.freed {
                Self::check_freed_region(r, addr)?;
                continue;
            }
            if addr >= r.base && (addr - r.base) < (r.data.len() as u64) {
                let start = (addr - r.base) as usize;
                let len = r.data[start..]
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(r.data.len() - start);
                return Ok(len as i64);
            }
        }
        Err(format!("invalid cstr pointer 0x{:x}", addr))
    }

    fn read_bytes(&self, ptr: i64, len: i64) -> Result<Vec<u8>, String> {
        if len <= 0 {
            return Ok(Vec::new());
        }
        let (r, idx) = self.find_region(ptr as u64, len as usize)?;
        Ok(r.data[idx..idx + len as usize].to_vec())
    }
}

#[cfg(test)]
pub fn run_main(prog: &Program) -> Result<(i64, String), String> {
    run_main_with_args(prog, &["linc_prog".to_string()])
}

#[cfg(test)]
pub fn run_main_with_args(prog: &Program, cli_args: &[String]) -> Result<(i64, String), String> {
    let (code, stdout, _stderr) = run_main_full(prog, cli_args, &[])?;
    Ok((code, stdout))
}

pub fn run_main_full(
    prog: &Program,
    cli_args: &[String],
    stdin_data: &[u8],
) -> Result<(i64, String, String), String> {
    let main_fn = prog
        .functions
        .iter()
        .find(|f| f.name == "main")
        .ok_or_else(|| "missing `@main` function".to_string())?;
    if !main_fn.params.is_empty() || main_fn.ret_ty != Type::I64 {
        return Err("`@main` must have signature `fn @main() -> i64 eff[pure|io]`".to_string());
    }
    let mut st = VmState::new(prog, cli_args, stdin_data);
    let ret = exec_fn("main", &[], None, &mut st, 0)?;
    match ret {
        VmVal::I64(code) => Ok((code, st.stdout, st.stderr)),
        _ => Err("`@main` did not return i64".to_string()),
    }
}

pub fn eval_function(prog: &Program, fn_name: &str, args: &[VmVal]) -> Result<(VmVal, String), String> {
    let mut st = VmState::new(prog, &["linc_prog".to_string()], &[]);
    let val = exec_fn(fn_name, args, None, &mut st, 0)?;
    Ok((val, st.stdout))
}

fn normalize_abi_scalar(val: VmVal, abi: &AbiType) -> VmVal {
    match (val, abi) {
        (VmVal::I64(n), AbiType::I8) => VmVal::I64((n as i8) as i64),
        (VmVal::I64(n), AbiType::U8) => VmVal::I64((n as u8) as i64),
        (VmVal::I64(n), AbiType::I16) => VmVal::I64((n as i16) as i64),
        (VmVal::I64(n), AbiType::U16) => VmVal::I64((n as u16) as i64),
        (VmVal::I64(n), AbiType::I32) => VmVal::I64((n as i32) as i64),
        (VmVal::I64(n), AbiType::U32) => VmVal::I64((n as u32) as i64),
        _ => val,
    }
}

pub fn check_preconditions(f: &Function, args: &[VmVal]) -> bool {
    let mut env: HashMap<&str, VmVal> = HashMap::new();
    for (p, &v) in f.params.iter().zip(args.iter()) {
        env.insert(p.name.as_str(), normalize_abi_scalar(v, &p.abi_ty));
    }
    for c in &f.pre {
        if !eval_contract(c, &env) {
            return false;
        }
    }
    true
}

fn eval_contract(c: &Contract, env: &HashMap<&str, VmVal>) -> bool {
    let resolve = |a: &ContractAtom| -> i64 {
        match a {
            ContractAtom::Int(n) => *n,
            ContractAtom::Bool(b) => i64::from(*b),
            ContractAtom::Var(v) => match env.get(v.as_str()) {
                Some(VmVal::I64(n)) => *n,
                Some(VmVal::Bool(b)) => i64::from(*b),
                _ => 0,
            },
        }
    };
    let l = resolve(&c.lhs);
    let r = resolve(&c.rhs);
    eval_cmp(c.op, l, r)
}

fn eval_cmp(op: CmpOpI64, l: i64, r: i64) -> bool {
    match op {
        CmpOpI64::Eq => l == r,
        CmpOpI64::Ne => l != r,
        CmpOpI64::Lt => l < r,
        CmpOpI64::Le => l <= r,
        CmpOpI64::Gt => l > r,
        CmpOpI64::Ge => l >= r,
    }
}

fn exec_fn<'a>(
    fn_name: &str,
    args: &[VmVal],
    sret_dst: Option<i64>,
    st: &mut VmState<'a>,
    depth: usize,
) -> Result<VmVal, String> {
    if depth > MAX_DEPTH {
        let disp = st
            .fn_map
            .get(fn_name)
            .map(|f| f.display_name())
            .unwrap_or_else(|| demangle_leaf(fn_name));
        return Err(format!("call stack depth exceeded in `@{}`", disp));
    }
    if let Some(ext) = st.extern_map.get(fn_name) {
        return Err(format!(
            "cannot execute extern function `@{}` (`{}` from `{}`) in reference VM; compile and run natively with `linc build`",
            demangle_leaf(&ext.name), ext.symbol, ext.dylib
        ));
    }
    let f = *st
        .fn_map
        .get(fn_name)
        .ok_or_else(|| format!("unknown function `@{}`", demangle_leaf(fn_name)))?;
    if f.is_interface_stub || f.blocks.is_empty() {
        return Err(format!("cannot execute interface stub `@{}` without body", f.display_name()));
    }

    let frame_id = st.next_frame_id;
    st.next_frame_id += 1;

    let mut env: HashMap<&'a str, VmVal> = HashMap::new();
    let mut param_env: HashMap<&'a str, VmVal> = HashMap::new();
    for (p, &v) in f.params.iter().zip(args.iter()) {
        let bound = match &p.abi_ty {
            AbiType::ValStruct(struct_name) => {
                let src_ptr = match v {
                    VmVal::I64(n) => n,
                    other => {
                        st.free_frame_regions(frame_id);
                        return Err(format!(
                            "expected pointer for val(@{}) param `%{}` got {:?}",
                            struct_name, p.name, other
                        ));
                    }
                };
                let size = match st.struct_layouts.get(struct_name.as_str()) {
                    Some(l) => l.size,
                    None => {
                        st.free_frame_regions(frame_id);
                        return Err(format!("unknown struct `@{}`", struct_name));
                    }
                };
                let bytes = match st.read_bytes(src_ptr, size as i64) {
                    Ok(b) => b,
                    Err(e) => {
                        st.free_frame_regions(frame_id);
                        return Err(e);
                    }
                };
                let copy_ptr = st.alloc_region_with_kind(bytes, true, MemRegionKind::FrameLocal(frame_id));
                VmVal::I64(copy_ptr)
            }
            other => normalize_abi_scalar(v, other),
        };
        env.insert(p.name.as_str(), bound);
        param_env.insert(p.name.as_str(), bound);
    }

    for c in &f.pre {
        if !eval_contract(c, &param_env) {
            st.free_frame_regions(frame_id);
            return Err(format!(
                "precondition failed at line {}: `{} {} {}`",
                c.line,
                c.op.as_str(),
                c.lhs,
                c.rhs
            ));
        }
    }

    let blk_map: HashMap<&'a str, &'a Block> = f.blocks.iter().map(|b| (b.label.as_str(), b)).collect();
    let res = exec_fn_body(f, &blk_map, env, param_env, sret_dst, st, depth, frame_id);
    st.free_frame_regions(frame_id);
    res
}

fn exec_fn_body<'a>(
    f: &'a Function,
    blk_map: &HashMap<&'a str, &'a Block>,
    mut env: HashMap<&'a str, VmVal>,
    mut param_env: HashMap<&'a str, VmVal>,
    sret_dst: Option<i64>,
    st: &mut VmState<'a>,
    depth: usize,
    frame_id: u64,
) -> Result<VmVal, String> {
    let mut cur_blk = &f.blocks[0];

    loop {
        for inst in &cur_blk.insts {
            st.steps += 1;
            if st.steps > MAX_STEPS {
                return Err(format!("execution step limit ({}) exceeded", MAX_STEPS));
            }
            match &inst.kind {
                InstKind::ConstI64 { dst, val } => {
                    env.insert(dst.as_str(), VmVal::I64(*val));
                }
                InstKind::ConstBool { dst, val } => {
                    env.insert(dst.as_str(), VmVal::Bool(*val));
                }
                InstKind::BinI64 { dst, op, lhs, rhs } => {
                    let a = expect_i64(&env, lhs)?;
                    let b = expect_i64(&env, rhs)?;
                    let res = match op {
                        BinOpI64::Add => a.wrapping_add(b),
                        BinOpI64::Sub => a.wrapping_sub(b),
                        BinOpI64::Mul => a.wrapping_mul(b),
                        BinOpI64::Div => {
                            if b == 0 {
                                return Err(format!("division by zero at line {}", inst.line));
                            }
                            a.wrapping_div(b)
                        }
                        BinOpI64::Rem => {
                            if b == 0 {
                                return Err(format!("remainder by zero at line {}", inst.line));
                            }
                            a.wrapping_rem(b)
                        }
                        BinOpI64::And => a & b,
                        BinOpI64::Or => a | b,
                        BinOpI64::Xor => a ^ b,
                        BinOpI64::Shl => a.wrapping_shl((b & 63) as u32),
                        BinOpI64::Shr => a.wrapping_shr((b & 63) as u32),
                        BinOpI64::UShr => ((a as u64).wrapping_shr((b & 63) as u32)) as i64,
                    };
                    env.insert(dst.as_str(), VmVal::I64(res));
                }
                InstKind::NegI64 { dst, src } => {
                    let a = expect_i64(&env, src)?;
                    env.insert(dst.as_str(), VmVal::I64(a.wrapping_neg()));
                }
                InstKind::CtzI64 { dst, src } => {
                    let a = expect_i64(&env, src)?;
                    env.insert(dst.as_str(), VmVal::I64((a as u64).trailing_zeros() as i64));
                }
                InstKind::CmpI64 { dst, op, lhs, rhs } => {
                    let a = expect_i64(&env, lhs)?;
                    let b = expect_i64(&env, rhs)?;
                    env.insert(dst.as_str(), VmVal::Bool(eval_cmp(*op, a, b)));
                }
                InstKind::NotBool { dst, src } => {
                    let a = expect_bool(&env, src)?;
                    env.insert(dst.as_str(), VmVal::Bool(!a));
                }
                InstKind::BinBool { dst, op, lhs, rhs } => {
                    let a = expect_bool(&env, lhs)?;
                    let b = expect_bool(&env, rhs)?;
                    let r = match op {
                        BoolBinOp::And => a && b,
                        BoolBinOp::Or => a || b,
                    };
                    env.insert(dst.as_str(), VmVal::Bool(r));
                }
                InstKind::SelectI64 { dst, cond, then_val, else_val } => {
                    let c = expect_bool(&env, cond)?;
                    let t = expect_i64(&env, then_val)?;
                    let e = expect_i64(&env, else_val)?;
                    env.insert(dst.as_str(), VmVal::I64(if c { t } else { e }));
                }
                InstKind::Call { dst, callee, args, .. } => {
                    let mut call_args = Vec::with_capacity(args.len());
                    for a in args {
                        call_args.push(*env.get(a.as_str()).ok_or_else(|| format!("missing var `%{}`", a))?);
                    }
                    let rv = exec_fn(callee, &call_args, None, st, depth + 1)?;
                    env.insert(dst.as_str(), rv);
                }
                InstKind::CallVoid { callee, args } => {
                    let mut call_args = Vec::with_capacity(args.len());
                    for a in args {
                        call_args.push(*env.get(a.as_str()).ok_or_else(|| format!("missing var `%{}`", a))?);
                    }
                    let _ = exec_fn(callee, &call_args, None, st, depth + 1)?;
                }
                InstKind::CallSret { dst_ptr, callee, args, .. } => {
                    let dp = expect_i64(&env, dst_ptr)?;
                    let mut call_args = Vec::with_capacity(args.len());
                    for a in args {
                        call_args.push(*env.get(a.as_str()).ok_or_else(|| format!("missing var `%{}`", a))?);
                    }
                    let _ = exec_fn(callee, &call_args, Some(dp), st, depth + 1)?;
                }
                InstKind::ExternAddr { name, .. } => {
                    if let Some(es) = st.extern_static_map.get(name.as_str()) {
                        return Err(format!(
                            "cannot read extern static `@{}` (`{}` from `{}`) in reference VM; compile and run natively with `linc build`",
                            demangle_leaf(&es.name), es.symbol, es.dylib
                        ));
                    }
                    return Err(format!("unknown extern static `@{}`", demangle_leaf(name)));
                }
                InstKind::StrPtr { dst, label } => {
                    let ptr = *st
                        .str_ptrs
                        .get(label.as_str())
                        .ok_or_else(|| format!("missing string `@{}`", label))?;
                    env.insert(dst.as_str(), VmVal::I64(ptr));
                }
                InstKind::StrLen { dst, label } => {
                    let s = *st
                        .str_map
                        .get(label.as_str())
                        .ok_or_else(|| format!("missing string `@{}`", label))?;
                    env.insert(dst.as_str(), VmVal::I64(s.len() as i64));
                }
                InstKind::MemAlloc { dst, size } => {
                    let sz = expect_i64(&env, size)?;
                    let ptr = if sz <= 0 {
                        0
                    } else {
                        st.alloc_heap_region(vec![0u8; sz as usize], true)
                    };
                    env.insert(dst.as_str(), VmVal::I64(ptr));
                }
                InstKind::MemFree { ptr, size } => {
                    let p = expect_i64(&env, ptr)?;
                    let sz = expect_i64(&env, size)?;
                    st.free_region(p, sz)?;
                }
                InstKind::MemLoadI8 { dst, base, off } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = st.load_i8(b, o)?;
                    env.insert(dst.as_str(), VmVal::I64(v));
                }
                InstKind::MemLoadU8 { dst, base, off } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = st.load_u8(b, o)?;
                    env.insert(dst.as_str(), VmVal::I64(v));
                }
                InstKind::MemStoreU8 { base, off, val } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = expect_i64(&env, val)?;
                    st.store_u8(b, o, v)?;
                }
                InstKind::MemLoadI64 { dst, base, off } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = st.load_i64(b, o)?;
                    env.insert(dst.as_str(), VmVal::I64(v));
                }
                InstKind::MemStoreI64 { base, off, val } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = expect_i64(&env, val)?;
                    st.store_i64(b, o, v)?;
                }
                InstKind::MemCstrLen { dst, ptr } => {
                    let p = expect_i64(&env, ptr)?;
                    let n = st.cstr_len(p)?;
                    env.insert(dst.as_str(), VmVal::I64(n));
                }
                InstKind::OsArgc { dst } => {
                    env.insert(dst.as_str(), VmVal::I64(st.argv_ptrs.len() as i64));
                }
                InstKind::OsArgv { dst, idx } => {
                    let i = expect_i64(&env, idx)?;
                    let ptr = if i >= 0 && (i as usize) < st.argv_ptrs.len() {
                        st.argv_ptrs[i as usize]
                    } else {
                        0
                    };
                    env.insert(dst.as_str(), VmVal::I64(ptr));
                }
                InstKind::OsEnv { dst, name_ptr } => {
                    let p = expect_i64(&env, name_ptr)?;
                    let key = st.read_cstr(p)?;
                    let ptr = if let Some(&cached) = st.env_ptrs.get(&key) {
                        cached
                    } else if let Ok(val) = std::env::var(&key) {
                        let mut bytes = val.into_bytes();
                        bytes.push(0);
                        let reg_ptr = st.alloc_static_region(bytes, false);
                        st.env_ptrs.insert(key, reg_ptr);
                        reg_ptr
                    } else {
                        0
                    };
                    env.insert(dst.as_str(), VmVal::I64(ptr));
                }
                InstKind::OsOpenRo { dst, path_ptr } => {
                    let p = expect_i64(&env, path_ptr)?;
                    let path = st.read_cstr(p)?;
                    let fd = match File::open(&path) {
                        Ok(file) => {
                            let id = st.next_fd;
                            st.next_fd += 1;
                            st.files.insert(id, file);
                            id
                        }
                        Err(_) => -2, // -ENOENT
                    };
                    env.insert(dst.as_str(), VmVal::I64(fd));
                }
                InstKind::OsOpenWo { dst, path_ptr } => {
                    let p = expect_i64(&env, path_ptr)?;
                    let path = st.read_cstr(p)?;
                    let fd = match OpenOptions::new().write(true).create(true).truncate(true).open(&path) {
                        Ok(file) => {
                            let id = st.next_fd;
                            st.next_fd += 1;
                            st.files.insert(id, file);
                            id
                        }
                        Err(_) => -13, // -EACCES
                    };
                    env.insert(dst.as_str(), VmVal::I64(fd));
                }
                InstKind::OsRead { dst, fd, buf, len } => {
                    let fdv = expect_i64(&env, fd)?;
                    let bp = expect_i64(&env, buf)?;
                    let n = expect_i64(&env, len)?;
                    let read_res = if n <= 0 {
                        0
                    } else if fdv == 0 {
                        let rem = st.stdin_data.len().saturating_sub(st.stdin_pos);
                        let k = rem.min(n as usize);
                        if k > 0 {
                            let chunk = st.stdin_data[st.stdin_pos..st.stdin_pos + k].to_vec();
                            let (r, idx) = st.find_region_mut(bp as u64, k)?;
                            r.data[idx..idx + k].copy_from_slice(&chunk);
                            st.stdin_pos += k;
                        }
                        k as i64
                    } else if let Some(file) = st.files.get_mut(&fdv) {
                        let mut tmp = vec![0u8; n as usize];
                        match file.read(&mut tmp) {
                            Ok(k) => {
                                let (r, idx) = st.find_region_mut(bp as u64, k)?;
                                r.data[idx..idx + k].copy_from_slice(&tmp[..k]);
                                k as i64
                            }
                            Err(_) => -5,
                        }
                    } else {
                        -9 // -EBADF
                    };
                    env.insert(dst.as_str(), VmVal::I64(read_res));
                }
                InstKind::OsWrite { dst, fd, buf, len } => {
                    let fdv = expect_i64(&env, fd)?;
                    let bp = expect_i64(&env, buf)?;
                    let n = expect_i64(&env, len)?;
                    let data = st.read_bytes(bp, n)?;
                    let written = if fdv == 1 {
                        st.stdout.push_str(&String::from_utf8_lossy(&data));
                        data.len() as i64
                    } else if fdv == 2 {
                        st.stderr.push_str(&String::from_utf8_lossy(&data));
                        data.len() as i64
                    } else if let Some(file) = st.files.get_mut(&fdv) {
                        match file.write_all(&data) {
                            Ok(()) => data.len() as i64,
                            Err(_) => -5,
                        }
                    } else {
                        -9
                    };
                    env.insert(dst.as_str(), VmVal::I64(written));
                }
                InstKind::OsClose { fd } => {
                    let fdv = expect_i64(&env, fd)?;
                    st.files.remove(&fdv);
                }
                InstKind::OsFileSize { dst, fd } => {
                    let fdv = expect_i64(&env, fd)?;
                    let sz = if let Some(file) = st.files.get_mut(&fdv) {
                        match file.seek(SeekFrom::End(0)) {
                            Ok(end) => {
                                let _ = file.seek(SeekFrom::Start(0));
                                end as i64
                            }
                            Err(_) => -5,
                        }
                    } else {
                        -9
                    };
                    env.insert(dst.as_str(), VmVal::I64(sz));
                }
                InstKind::OsMmapRo { dst, fd, len } => {
                    let fdv = expect_i64(&env, fd)?;
                    let n = expect_i64(&env, len)?;
                    let ptr = if n <= 0 {
                        -22
                    } else if let Some(file) = st.files.get_mut(&fdv) {
                        // POSIX mmap does not change the file descriptor's current offset.
                        let saved_pos = file.stream_position().unwrap_or(0);
                        let _ = file.seek(SeekFrom::Start(0));
                        let mut data = vec![0u8; n as usize];
                        let mapped_bytes: Option<Vec<u8>> = match file.read_exact(&mut data) {
                            Ok(()) => Some(data),
                            Err(_) => {
                                let _ = file.seek(SeekFrom::Start(0));
                                let mut buf = Vec::new();
                                if file.read_to_end(&mut buf).is_ok() {
                                    buf.resize(n as usize, 0);
                                    Some(buf)
                                } else {
                                    None
                                }
                            }
                        };
                        let _ = file.seek(SeekFrom::Start(saved_pos));
                        match mapped_bytes {
                            Some(bytes) => st.alloc_heap_region(bytes, false),
                            None => -5,
                        }
                    } else {
                        -9
                    };
                    env.insert(dst.as_str(), VmVal::I64(ptr));
                }
                InstKind::IoWriteStr { label } => {
                    let s = *st
                        .str_map
                        .get(label.as_str())
                        .ok_or_else(|| format!("missing string `@{}`", label))?;
                    st.stdout.push_str(s);
                }
                InstKind::IoWriteBuf { ptr, len } => {
                    let p = expect_i64(&env, ptr)?;
                    let n = expect_i64(&env, len)?;
                    let bytes = st.read_bytes(p, n)?;
                    st.stdout.push_str(&String::from_utf8_lossy(&bytes));
                }
                InstKind::IoWriteI64 { src } => {
                    let v = expect_i64(&env, src)?;
                    st.stdout.push_str(&v.to_string());
                }
                InstKind::IoWriteNl => {
                    st.stdout.push('\n');
                }
                InstKind::IoErrStr { label } => {
                    let s = *st
                        .str_map
                        .get(label.as_str())
                        .ok_or_else(|| format!("missing string `@{}`", label))?;
                    st.stderr.push_str(s);
                }
                InstKind::IoErrBuf { ptr, len } => {
                    let p = expect_i64(&env, ptr)?;
                    let n = expect_i64(&env, len)?;
                    let bytes = st.read_bytes(p, n)?;
                    st.stderr.push_str(&String::from_utf8_lossy(&bytes));
                }
                InstKind::V128Zero { dst } => {
                    env.insert(dst.as_str(), VmVal::V128([0u8; 16]));
                }
                InstKind::V128SplatU8 { dst, src } => {
                    let b = (expect_i64(&env, src)? & 0xFF) as u8;
                    env.insert(dst.as_str(), VmVal::V128([b; 16]));
                }
                InstKind::V128SplatI64 { dst, src } => {
                    let v = expect_i64(&env, src)?.to_le_bytes();
                    let mut out = [0u8; 16];
                    out[0..8].copy_from_slice(&v);
                    out[8..16].copy_from_slice(&v);
                    env.insert(dst.as_str(), VmVal::V128(out));
                }
                InstKind::V128Load { dst, base, off } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = st.load_v128(b, o)?;
                    env.insert(dst.as_str(), VmVal::V128(v));
                }
                InstKind::V128Store { base, off, val } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = expect_v128(&env, val)?;
                    st.store_v128(b, o, v)?;
                }
                InstKind::V128Bin { dst, op, lhs, rhs } => {
                    let a = expect_v128(&env, lhs)?;
                    let b = expect_v128(&env, rhs)?;
                    let mut out = [0u8; 16];
                    match op {
                        V128BinOp::AddU8 => {
                            for i in 0..16 {
                                out[i] = a[i].wrapping_add(b[i]);
                            }
                        }
                        V128BinOp::SubU8 => {
                            for i in 0..16 {
                                out[i] = a[i].wrapping_sub(b[i]);
                            }
                        }
                        V128BinOp::CmpEqU8 => {
                            for i in 0..16 {
                                out[i] = if a[i] == b[i] { 0xFF } else { 0x00 };
                            }
                        }
                        V128BinOp::CmpGtU8 => {
                            for i in 0..16 {
                                out[i] = if a[i] > b[i] { 0xFF } else { 0x00 };
                            }
                        }
                        V128BinOp::AddI64 => {
                            let a0 = i64::from_le_bytes(a[0..8].try_into().unwrap());
                            let a1 = i64::from_le_bytes(a[8..16].try_into().unwrap());
                            let b0 = i64::from_le_bytes(b[0..8].try_into().unwrap());
                            let b1 = i64::from_le_bytes(b[8..16].try_into().unwrap());
                            out[0..8].copy_from_slice(&a0.wrapping_add(b0).to_le_bytes());
                            out[8..16].copy_from_slice(&a1.wrapping_add(b1).to_le_bytes());
                        }
                        V128BinOp::SubI64 => {
                            let a0 = i64::from_le_bytes(a[0..8].try_into().unwrap());
                            let a1 = i64::from_le_bytes(a[8..16].try_into().unwrap());
                            let b0 = i64::from_le_bytes(b[0..8].try_into().unwrap());
                            let b1 = i64::from_le_bytes(b[8..16].try_into().unwrap());
                            out[0..8].copy_from_slice(&a0.wrapping_sub(b0).to_le_bytes());
                            out[8..16].copy_from_slice(&a1.wrapping_sub(b1).to_le_bytes());
                        }
                        V128BinOp::And => {
                            for i in 0..16 {
                                out[i] = a[i] & b[i];
                            }
                        }
                        V128BinOp::Or => {
                            for i in 0..16 {
                                out[i] = a[i] | b[i];
                            }
                        }
                        V128BinOp::Xor => {
                            for i in 0..16 {
                                out[i] = a[i] ^ b[i];
                            }
                        }
                    }
                    env.insert(dst.as_str(), VmVal::V128(out));
                }
                InstKind::V128Not { dst, src } => {
                    let a = expect_v128(&env, src)?;
                    let mut out = [0u8; 16];
                    for i in 0..16 {
                        out[i] = !a[i];
                    }
                    env.insert(dst.as_str(), VmVal::V128(out));
                }
                InstKind::V128Ext { dst, lhs, rhs, idx } => {
                    let a = expect_v128(&env, lhs)?;
                    let b = expect_v128(&env, rhs)?;
                    let k = (*idx as usize) & 15;
                    let mut out = [0u8; 16];
                    for i in 0..16 {
                        out[i] = if i + k < 16 { a[i + k] } else { b[i + k - 16] };
                    }
                    env.insert(dst.as_str(), VmVal::V128(out));
                }
                InstKind::V128ToI64 { dst, op, src } => {
                    let a = expect_v128(&env, src)?;
                    let res: i64 = match op {
                        V128ToI64Op::SumU8 => a.iter().map(|&x| x as i64).sum(),
                        V128ToI64Op::UmaxvU8 => a.iter().copied().max().unwrap_or(0) as i64,
                        V128ToI64Op::Shrn4 => {
                            let mut out = [0u8; 8];
                            for k in 0..8 {
                                let h = u16::from_le_bytes([a[2 * k], a[2 * k + 1]]);
                                out[k] = ((h >> 4) & 0xFF) as u8;
                            }
                            i64::from_le_bytes(out)
                        }
                        V128ToI64Op::LowI64 => i64::from_le_bytes(a[0..8].try_into().unwrap()),
                        V128ToI64Op::HighI64 => i64::from_le_bytes(a[8..16].try_into().unwrap()),
                    };
                    env.insert(dst.as_str(), VmVal::I64(res));
                }
                InstKind::ConstF64 { dst, bits } => {
                    env.insert(dst.as_str(), VmVal::F64(*bits));
                }
                InstKind::BinF64 { dst, op, lhs, rhs } => {
                    let a = expect_f64(&env, lhs)?;
                    let b = expect_f64(&env, rhs)?;
                    let res = match op {
                        BinOpF64::Add => a + b,
                        BinOpF64::Sub => a - b,
                        BinOpF64::Mul => a * b,
                        BinOpF64::Div => a / b,
                    };
                    env.insert(dst.as_str(), VmVal::F64(res.to_bits()));
                }
                InstKind::UnaryF64 { dst, op, src } => {
                    let a = expect_f64(&env, src)?;
                    let res = match op {
                        UnaryOpF64::Neg => -a,
                        UnaryOpF64::Abs => a.abs(),
                        UnaryOpF64::Sqrt => a.sqrt(),
                    };
                    env.insert(dst.as_str(), VmVal::F64(res.to_bits()));
                }
                InstKind::FmaF64 { dst, a, b, c } => {
                    let va = expect_f64(&env, a)?;
                    let vb = expect_f64(&env, b)?;
                    let vc = expect_f64(&env, c)?;
                    env.insert(dst.as_str(), VmVal::F64(va.mul_add(vb, vc).to_bits()));
                }
                InstKind::CmpF64 { dst, op, lhs, rhs } => {
                    let a = expect_f64(&env, lhs)?;
                    let b = expect_f64(&env, rhs)?;
                    let res = match op {
                        CmpOpF64::Eq => a == b,
                        CmpOpF64::Ne => a != b,
                        CmpOpF64::Lt => a < b,
                        CmpOpF64::Le => a <= b,
                        CmpOpF64::Gt => a > b,
                        CmpOpF64::Ge => a >= b,
                    };
                    env.insert(dst.as_str(), VmVal::Bool(res));
                }
                InstKind::SelectF64 { dst, cond, then_val, else_val } => {
                    let c = expect_bool(&env, cond)?;
                    let t = expect_f64_bits(&env, then_val)?;
                    let e = expect_f64_bits(&env, else_val)?;
                    env.insert(dst.as_str(), VmVal::F64(if c { t } else { e }));
                }
                InstKind::F64FromI64 { dst, src } => {
                    let a = expect_i64(&env, src)?;
                    env.insert(dst.as_str(), VmVal::F64((a as f64).to_bits()));
                }
                InstKind::F64ToI64 { dst, src } => {
                    let a = expect_f64(&env, src)?;
                    env.insert(dst.as_str(), VmVal::I64(a as i64));
                }
                InstKind::F64ToBits { dst, src } => {
                    let bits = expect_f64_bits(&env, src)?;
                    env.insert(dst.as_str(), VmVal::I64(bits as i64));
                }
                InstKind::F64FromBits { dst, src } => {
                    let bits = expect_i64(&env, src)? as u64;
                    env.insert(dst.as_str(), VmVal::F64(bits));
                }
                InstKind::ConstF32 { dst, bits } => {
                    env.insert(dst.as_str(), VmVal::F32(*bits));
                }
                InstKind::BinF32 { dst, op, lhs, rhs } => {
                    let a = expect_f32(&env, lhs)?;
                    let b = expect_f32(&env, rhs)?;
                    let res = match op {
                        BinOpF32::Add => a + b,
                        BinOpF32::Sub => a - b,
                        BinOpF32::Mul => a * b,
                        BinOpF32::Div => a / b,
                    };
                    env.insert(dst.as_str(), VmVal::F32(res.to_bits()));
                }
                InstKind::UnaryF32 { dst, op, src } => {
                    let sb = expect_f32_bits(&env, src)?;
                    let bits = match op {
                        UnaryOpF32::Neg => sb ^ (1u32 << 31),
                        UnaryOpF32::Abs => sb & !(1u32 << 31),
                        UnaryOpF32::Sqrt => f32::from_bits(sb).sqrt().to_bits(),
                    };
                    env.insert(dst.as_str(), VmVal::F32(bits));
                }
                InstKind::FmaF32 { dst, a, b, c } => {
                    let va = expect_f32(&env, a)?;
                    let vb = expect_f32(&env, b)?;
                    let vc = expect_f32(&env, c)?;
                    env.insert(dst.as_str(), VmVal::F32(va.mul_add(vb, vc).to_bits()));
                }
                InstKind::CmpF32 { dst, op, lhs, rhs } => {
                    let a = expect_f32(&env, lhs)?;
                    let b = expect_f32(&env, rhs)?;
                    let res = match op {
                        CmpOpF32::Eq => a == b,
                        CmpOpF32::Ne => a != b,
                        CmpOpF32::Lt => a < b,
                        CmpOpF32::Le => a <= b,
                        CmpOpF32::Gt => a > b,
                        CmpOpF32::Ge => a >= b,
                    };
                    env.insert(dst.as_str(), VmVal::Bool(res));
                }
                InstKind::SelectF32 { dst, cond, then_val, else_val } => {
                    let c = expect_bool(&env, cond)?;
                    let t = expect_f32_bits(&env, then_val)?;
                    let e = expect_f32_bits(&env, else_val)?;
                    env.insert(dst.as_str(), VmVal::F32(if c { t } else { e }));
                }
                InstKind::F32FromF64 { dst, src } => {
                    let a = expect_f64(&env, src)?;
                    env.insert(dst.as_str(), VmVal::F32((a as f32).to_bits()));
                }
                InstKind::F64FromF32 { dst, src } => {
                    let a = expect_f32(&env, src)?;
                    env.insert(dst.as_str(), VmVal::F64((a as f64).to_bits()));
                }
                InstKind::F32FromI64 { dst, src } => {
                    let a = expect_i64(&env, src)?;
                    env.insert(dst.as_str(), VmVal::F32((a as f32).to_bits()));
                }
                InstKind::F32ToI64 { dst, src } => {
                    let a = expect_f32(&env, src)?;
                    env.insert(dst.as_str(), VmVal::I64(a as i64));
                }
                InstKind::F32ToBits { dst, src } => {
                    let bits = expect_f32_bits(&env, src)?;
                    env.insert(dst.as_str(), VmVal::I64((bits as u64) as i64));
                }
                InstKind::F32FromBits { dst, src } => {
                    let bits = expect_i64(&env, src)? as u32;
                    env.insert(dst.as_str(), VmVal::F32(bits));
                }
                InstKind::SextI8 { dst, src } => {
                    let a = expect_i64(&env, src)?;
                    env.insert(dst.as_str(), VmVal::I64((a as i8) as i64));
                }
                InstKind::SextI16 { dst, src } => {
                    let a = expect_i64(&env, src)?;
                    env.insert(dst.as_str(), VmVal::I64((a as i16) as i64));
                }
                InstKind::SextI32 { dst, src } => {
                    let a = expect_i64(&env, src)?;
                    env.insert(dst.as_str(), VmVal::I64((a as i32) as i64));
                }
                InstKind::ZextU32 { dst, src } => {
                    let a = expect_i64(&env, src)?;
                    env.insert(dst.as_str(), VmVal::I64((a as u32) as i64));
                }
                InstKind::MemLoadI16 { dst, base, off } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = st.load_i16(b, o)?;
                    env.insert(dst.as_str(), VmVal::I64(v));
                }
                InstKind::MemLoadU16 { dst, base, off } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = st.load_u16(b, o)?;
                    env.insert(dst.as_str(), VmVal::I64(v));
                }
                InstKind::MemStoreU16 { base, off, val } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = expect_i64(&env, val)?;
                    st.store_u16(b, o, v)?;
                }
                InstKind::MemLoadI32 { dst, base, off } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = st.load_i32(b, o)?;
                    env.insert(dst.as_str(), VmVal::I64(v));
                }
                InstKind::MemLoadU32 { dst, base, off } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = st.load_u32(b, o)?;
                    env.insert(dst.as_str(), VmVal::I64(v));
                }
                InstKind::MemStoreU32 { base, off, val } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let v = expect_i64(&env, val)?;
                    st.store_u32(b, o, v)?;
                }
                InstKind::MemLoadF32 { dst, base, off } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let bits = st.load_u32(b, o)? as u32;
                    env.insert(dst.as_str(), VmVal::F32(bits));
                }
                InstKind::MemStoreF32 { base, off, val } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let bits = expect_f32_bits(&env, val)?;
                    st.store_u32(b, o, bits as i64)?;
                }
                InstKind::MemLoadF64 { dst, base, off } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let bits = st.load_i64(b, o)? as u64;
                    env.insert(dst.as_str(), VmVal::F64(bits));
                }
                InstKind::MemStoreF64 { base, off, val } => {
                    let b = expect_i64(&env, base)?;
                    let o = expect_i64(&env, off)?;
                    let bits = expect_f64_bits(&env, val)?;
                    st.store_i64(b, o, bits as i64)?;
                }
                InstKind::FnPtr { dst, callee } => {
                    let handle = *st
                        .fn_ptr_by_name
                        .get(callee.as_str())
                        .ok_or_else(|| format!("unknown function `@{}` for fn.ptr", callee))?;
                    env.insert(dst.as_str(), VmVal::I64(handle));
                }
                InstKind::CallPtr { dst, sig, callee_ptr, args, .. } => {
                    let fp = expect_i64(&env, callee_ptr)?;
                    let callee = *st
                        .fn_name_by_ptr
                        .get(&fp)
                        .ok_or_else(|| format!("invalid function pointer 0x{:x} in call.ptr", fp))?;
                    let sig_decl = sig.as_deref().and_then(|s| st.fn_type_map.get(s).copied());
                    let mut call_args = Vec::with_capacity(args.len());
                    for (idx, a) in args.iter().enumerate() {
                        let raw = *env.get(a.as_str()).ok_or_else(|| format!("missing var `%{}`", a))?;
                        let v = if let Some(sd) = sig_decl {
                            sd.params
                                .get(idx)
                                .map(|p| normalize_abi_scalar(raw, &p.abi_ty))
                                .unwrap_or(raw)
                        } else {
                            raw
                        };
                        call_args.push(v);
                    }
                    let mut rv = exec_fn(callee, &call_args, None, st, depth + 1)?;
                    if let Some(sd) = sig_decl {
                        rv = normalize_abi_scalar(rv, &sd.ret_abi);
                    }
                    env.insert(dst.as_str(), rv);
                }
                InstKind::CallPtrVoid { sig, callee_ptr, args } => {
                    let fp = expect_i64(&env, callee_ptr)?;
                    let callee = *st
                        .fn_name_by_ptr
                        .get(&fp)
                        .ok_or_else(|| format!("invalid function pointer 0x{:x} in call.ptr.void", fp))?;
                    let sig_decl = sig.as_deref().and_then(|s| st.fn_type_map.get(s).copied());
                    let mut call_args = Vec::with_capacity(args.len());
                    for (idx, a) in args.iter().enumerate() {
                        let raw = *env.get(a.as_str()).ok_or_else(|| format!("missing var `%{}`", a))?;
                        let v = if let Some(sd) = sig_decl {
                            sd.params
                                .get(idx)
                                .map(|p| normalize_abi_scalar(raw, &p.abi_ty))
                                .unwrap_or(raw)
                        } else {
                            raw
                        };
                        call_args.push(v);
                    }
                    let _ = exec_fn(callee, &call_args, None, st, depth + 1)?;
                }
                InstKind::CallPtrSret { sig, dst_ptr, callee_ptr, args, .. } => {
                    let dp = expect_i64(&env, dst_ptr)?;
                    let fp = expect_i64(&env, callee_ptr)?;
                    let callee = *st
                        .fn_name_by_ptr
                        .get(&fp)
                        .ok_or_else(|| format!("invalid function pointer 0x{:x} in call.ptr.sret", fp))?;
                    let sig_decl = st.fn_type_map.get(sig.as_str()).copied();
                    let mut call_args = Vec::with_capacity(args.len());
                    for (idx, a) in args.iter().enumerate() {
                        let raw = *env.get(a.as_str()).ok_or_else(|| format!("missing var `%{}`", a))?;
                        let v = if let Some(sd) = sig_decl {
                            sd.params
                                .get(idx)
                                .map(|p| normalize_abi_scalar(raw, &p.abi_ty))
                                .unwrap_or(raw)
                        } else {
                            raw
                        };
                        call_args.push(v);
                    }
                    let _ = exec_fn(callee, &call_args, Some(dp), st, depth + 1)?;
                }
                InstKind::StructSize { dst, struct_name } => {
                    let layout = st
                        .struct_layouts
                        .get(struct_name.as_str())
                        .ok_or_else(|| format!("unknown struct `@{}`", struct_name))?;
                    env.insert(dst.as_str(), VmVal::I64(layout.size as i64));
                }
                InstKind::StructAlign { dst, struct_name } => {
                    let layout = st
                        .struct_layouts
                        .get(struct_name.as_str())
                        .ok_or_else(|| format!("unknown struct `@{}`", struct_name))?;
                    env.insert(dst.as_str(), VmVal::I64(layout.align as i64));
                }
                InstKind::StructOffset { dst, struct_name, field } => {
                    let fl = st
                        .struct_layouts
                        .get(struct_name.as_str())
                        .and_then(|l| l.field(field))
                        .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
                    env.insert(dst.as_str(), VmVal::I64(fl.offset as i64));
                }
                InstKind::FieldPtr { dst, struct_name, field, base } => {
                    let b = expect_i64(&env, base)?;
                    let fl = st
                        .struct_layouts
                        .get(struct_name.as_str())
                        .and_then(|l| l.field(field))
                        .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
                    env.insert(dst.as_str(), VmVal::I64(b.wrapping_add(fl.offset as i64)));
                }
                InstKind::FieldLoad { dst, struct_name, field, base, .. } => {
                    let b = expect_i64(&env, base)?;
                    let fl = st
                        .struct_layouts
                        .get(struct_name.as_str())
                        .and_then(|l| l.field(field))
                        .cloned()
                        .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
                    let off = fl.offset as i64;
                    let val = match fl.ty {
                        FieldType::I8 => VmVal::I64(st.load_i8(b, off)?),
                        FieldType::U8 => VmVal::I64(st.load_u8(b, off)?),
                        FieldType::I16 => VmVal::I64(st.load_i16(b, off)?),
                        FieldType::U16 => VmVal::I64(st.load_u16(b, off)?),
                        FieldType::I32 => VmVal::I64(st.load_i32(b, off)?),
                        FieldType::U32 => VmVal::I64(st.load_u32(b, off)?),
                        FieldType::I64 => VmVal::I64(st.load_i64(b, off)?),
                        FieldType::F32 => VmVal::F32(st.load_u32(b, off)? as u32),
                        FieldType::F64 => VmVal::F64(st.load_i64(b, off)? as u64),
                        FieldType::Bool => VmVal::Bool(st.load_u8(b, off)? != 0),
                        FieldType::V128 => VmVal::V128(st.load_v128(b, off)?),
                        FieldType::Struct(_) | FieldType::Array(_, _) => {
                            return Err(format!("cannot field.load composite/array field `@{}.{}`", struct_name, field));
                        }
                    };
                    env.insert(dst.as_str(), val);
                }
                InstKind::FieldStore { struct_name, field, base, val } => {
                    let b = expect_i64(&env, base)?;
                    let fl = st
                        .struct_layouts
                        .get(struct_name.as_str())
                        .and_then(|l| l.field(field))
                        .cloned()
                        .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
                    let off = fl.offset as i64;
                    match fl.ty {
                        FieldType::I8 | FieldType::U8 => st.store_u8(b, off, expect_i64(&env, val)?)?,
                        FieldType::I16 | FieldType::U16 => st.store_u16(b, off, expect_i64(&env, val)?)?,
                        FieldType::I32 | FieldType::U32 => st.store_u32(b, off, expect_i64(&env, val)?)?,
                        FieldType::I64 => st.store_i64(b, off, expect_i64(&env, val)?)?,
                        FieldType::F32 => st.store_u32(b, off, expect_f32_bits(&env, val)? as i64)?,
                        FieldType::F64 => st.store_i64(b, off, expect_f64_bits(&env, val)? as i64)?,
                        FieldType::Bool => st.store_u8(b, off, if expect_bool(&env, val)? { 1 } else { 0 })?,
                        FieldType::V128 => st.store_v128(b, off, expect_v128(&env, val)?)?,
                        FieldType::Struct(_) | FieldType::Array(_, _) => {
                            return Err(format!("cannot field.store composite/array field `@{}.{}`", struct_name, field));
                        }
                    }
                }
                InstKind::FieldLen { dst, struct_name, field } => {
                    let fl = st
                        .struct_layouts
                        .get(struct_name.as_str())
                        .and_then(|l| l.field(field))
                        .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
                    let Some((_, len)) = fl.ty.array_elem() else {
                        return Err(format!("`field.len` requires array field `@{}.{}`", struct_name, field));
                    };
                    env.insert(dst.as_str(), VmVal::I64(len as i64));
                }
                InstKind::FieldElemPtr { dst, struct_name, field, base, idx } => {
                    let b = expect_i64(&env, base)?;
                    let i = expect_i64(&env, idx)?;
                    let fl = st
                        .struct_layouts
                        .get(struct_name.as_str())
                        .and_then(|l| l.field(field))
                        .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
                    let Some(stride) = fl.elem_stride() else {
                        return Err(format!("`field.elem_ptr` requires array field `@{}.{}`", struct_name, field));
                    };
                    let total_off = (fl.offset as i64).wrapping_add(i.wrapping_mul(stride as i64));
                    env.insert(dst.as_str(), VmVal::I64(b.wrapping_add(total_off)));
                }
                InstKind::FieldElemLoad { dst, struct_name, field, base, idx, .. } => {
                    let b = expect_i64(&env, base)?;
                    let i = expect_i64(&env, idx)?;
                    let fl = st
                        .struct_layouts
                        .get(struct_name.as_str())
                        .and_then(|l| l.field(field))
                        .cloned()
                        .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
                    let Some((elem_ty, _)) = fl.ty.array_elem() else {
                        return Err(format!("`field.elem_load` requires array field `@{}.{}`", struct_name, field));
                    };
                    let stride = fl.elem_stride().unwrap() as i64;
                    let off = (fl.offset as i64).wrapping_add(i.wrapping_mul(stride));
                    let val = match elem_ty {
                        FieldType::I8 => VmVal::I64(st.load_i8(b, off)?),
                        FieldType::U8 => VmVal::I64(st.load_u8(b, off)?),
                        FieldType::I16 => VmVal::I64(st.load_i16(b, off)?),
                        FieldType::U16 => VmVal::I64(st.load_u16(b, off)?),
                        FieldType::I32 => VmVal::I64(st.load_i32(b, off)?),
                        FieldType::U32 => VmVal::I64(st.load_u32(b, off)?),
                        FieldType::I64 => VmVal::I64(st.load_i64(b, off)?),
                        FieldType::F32 => VmVal::F32(st.load_u32(b, off)? as u32),
                        FieldType::F64 => VmVal::F64(st.load_i64(b, off)? as u64),
                        FieldType::Bool => VmVal::Bool(st.load_u8(b, off)? != 0),
                        FieldType::V128 => VmVal::V128(st.load_v128(b, off)?),
                        FieldType::Struct(_) | FieldType::Array(_, _) => {
                            return Err(format!("cannot field.elem_load composite element of `@{}.{}`", struct_name, field));
                        }
                    };
                    env.insert(dst.as_str(), val);
                }
                InstKind::FieldElemStore { struct_name, field, base, idx, val } => {
                    let b = expect_i64(&env, base)?;
                    let i = expect_i64(&env, idx)?;
                    let fl = st
                        .struct_layouts
                        .get(struct_name.as_str())
                        .and_then(|l| l.field(field))
                        .cloned()
                        .ok_or_else(|| format!("unknown field `@{}.{}`", struct_name, field))?;
                    let Some((elem_ty, _)) = fl.ty.array_elem() else {
                        return Err(format!("`field.elem_store` requires array field `@{}.{}`", struct_name, field));
                    };
                    let stride = fl.elem_stride().unwrap() as i64;
                    let off = (fl.offset as i64).wrapping_add(i.wrapping_mul(stride));
                    match elem_ty {
                        FieldType::I8 | FieldType::U8 => st.store_u8(b, off, expect_i64(&env, val)?)?,
                        FieldType::I16 | FieldType::U16 => st.store_u16(b, off, expect_i64(&env, val)?)?,
                        FieldType::I32 | FieldType::U32 => st.store_u32(b, off, expect_i64(&env, val)?)?,
                        FieldType::I64 => st.store_i64(b, off, expect_i64(&env, val)?)?,
                        FieldType::F32 => st.store_u32(b, off, expect_f32_bits(&env, val)? as i64)?,
                        FieldType::F64 => st.store_i64(b, off, expect_f64_bits(&env, val)? as i64)?,
                        FieldType::Bool => st.store_u8(b, off, if expect_bool(&env, val)? { 1 } else { 0 })?,
                        FieldType::V128 => st.store_v128(b, off, expect_v128(&env, val)?)?,
                        FieldType::Struct(_) | FieldType::Array(_, _) => {
                            return Err(format!("cannot field.elem_store composite element of `@{}.{}`", struct_name, field));
                        }
                    }
                }
                InstKind::StaticPtr { dst, name } => {
                    let ptr = *st
                        .static_ptrs
                        .get(name.as_str())
                        .ok_or_else(|| format!("unknown static buffer `@{}`", name))?;
                    env.insert(dst.as_str(), VmVal::I64(ptr));
                }
                InstKind::StaticLen { dst, name } => {
                    let len = *st
                        .static_lens
                        .get(name.as_str())
                        .ok_or_else(|| format!("unknown static buffer `@{}`", name))?;
                    env.insert(dst.as_str(), VmVal::I64(len));
                }
                InstKind::AtomicLoadI64 { dst, addr } => {
                    let a = expect_i64(&env, addr)?;
                    let v = st.load_i64(a, 0)?;
                    env.insert(dst.as_str(), VmVal::I64(v));
                }
                InstKind::AtomicStoreI64 { addr, val } => {
                    let a = expect_i64(&env, addr)?;
                    let v = expect_i64(&env, val)?;
                    st.store_i64(a, 0, v)?;
                }
                InstKind::AtomicAddI64 { dst, addr, delta } => {
                    let a = expect_i64(&env, addr)?;
                    let d = expect_i64(&env, delta)?;
                    let old = st.load_i64(a, 0)?;
                    st.store_i64(a, 0, old.wrapping_add(d))?;
                    env.insert(dst.as_str(), VmVal::I64(old));
                }
                InstKind::AtomicXchgI64 { dst, addr, val } => {
                    let a = expect_i64(&env, addr)?;
                    let v = expect_i64(&env, val)?;
                    let old = st.load_i64(a, 0)?;
                    st.store_i64(a, 0, v)?;
                    env.insert(dst.as_str(), VmVal::I64(old));
                }
                InstKind::AtomicCasI64 { dst, addr, expected, desired } => {
                    let a = expect_i64(&env, addr)?;
                    let exp = expect_i64(&env, expected)?;
                    let des = expect_i64(&env, desired)?;
                    let old = st.load_i64(a, 0)?;
                    if old == exp {
                        st.store_i64(a, 0, des)?;
                    }
                    env.insert(dst.as_str(), VmVal::I64(old));
                }
                InstKind::AtomicFence => {}
                InstKind::StackAlloc { dst, size, .. } => {
                    let ptr = st.alloc_frame_region(*size as usize, frame_id);
                    env.insert(dst.as_str(), VmVal::I64(ptr));
                }
                InstKind::StackAllocStruct { dst, struct_name } => {
                    let size = st
                        .struct_layouts
                        .get(struct_name.as_str())
                        .ok_or_else(|| format!("unknown struct `@{}`", struct_name))?
                        .size;
                    let ptr = st.alloc_frame_region(size, frame_id);
                    env.insert(dst.as_str(), VmVal::I64(ptr));
                }
            }
        }

        let term = cur_blk.term.as_ref().ok_or_else(|| "missing terminator".to_string())?;
        match &term.kind {
            TerminatorKind::RetI64(v) => {
                let rv = normalize_abi_scalar(VmVal::I64(expect_i64(&env, v)?), &f.ret_abi);
                check_postconditions(f, &mut param_env, rv)?;
                return Ok(rv);
            }
            TerminatorKind::RetF32(v) => {
                let rv = VmVal::F32(expect_f32_bits(&env, v)?);
                check_postconditions(f, &mut param_env, rv)?;
                return Ok(rv);
            }
            TerminatorKind::RetF64(v) => {
                let rv = VmVal::F64(expect_f64_bits(&env, v)?);
                check_postconditions(f, &mut param_env, rv)?;
                return Ok(rv);
            }
            TerminatorKind::RetBool(v) => {
                let rv = VmVal::Bool(expect_bool(&env, v)?);
                check_postconditions(f, &mut param_env, rv)?;
                return Ok(rv);
            }
            TerminatorKind::RetV128(v) => {
                let rv = VmVal::V128(expect_v128(&env, v)?);
                check_postconditions(f, &mut param_env, rv)?;
                return Ok(rv);
            }
            TerminatorKind::RetVoid => {
                check_postconditions(f, &mut param_env, VmVal::Void)?;
                return Ok(VmVal::Void);
            }
            TerminatorKind::RetStruct { struct_name, ptr } => {
                let src_ptr = expect_i64(&env, ptr)?;
                let dst_ptr = sret_dst.ok_or_else(|| {
                    format!("`ret.struct @{}` executed without `call.sret` destination", struct_name)
                })?;
                let size = st
                    .struct_layouts
                    .get(struct_name.as_str())
                    .ok_or_else(|| format!("unknown struct `@{}`", struct_name))?
                    .size;
                let bytes = st.read_bytes(src_ptr, size as i64)?;
                if size > 0 {
                    let (r, idx) = st.find_region_mut(dst_ptr as u64, size)?;
                    r.data[idx..idx + size].copy_from_slice(&bytes);
                }
                check_postconditions(f, &mut param_env, VmVal::Void)?;
                return Ok(VmVal::Void);
            }
            TerminatorKind::Br(tgt) => {
                let next_blk = *blk_map
                    .get(tgt.label.as_str())
                    .ok_or_else(|| format!("missing block `@{}`", tgt.label))?;
                let mut vals = Vec::with_capacity(tgt.args.len());
                for a in &tgt.args {
                    vals.push(*env.get(a.as_str()).ok_or_else(|| format!("missing var `%{}`", a))?);
                }
                for (p, v) in next_blk.params.iter().zip(vals.into_iter()) {
                    env.insert(p.name.as_str(), v);
                }
                cur_blk = next_blk;
            }
            TerminatorKind::Cbr { cond, then_target, else_target } => {
                let c = expect_bool(&env, cond)?;
                let tgt = if c { then_target } else { else_target };
                let next_blk = *blk_map
                    .get(tgt.label.as_str())
                    .ok_or_else(|| format!("missing block `@{}`", tgt.label))?;
                let mut vals = Vec::with_capacity(tgt.args.len());
                for a in &tgt.args {
                    vals.push(*env.get(a.as_str()).ok_or_else(|| format!("missing var `%{}`", a))?);
                }
                for (p, v) in next_blk.params.iter().zip(vals.into_iter()) {
                    env.insert(p.name.as_str(), v);
                }
                cur_blk = next_blk;
            }
        }
    }
}

fn check_postconditions<'a>(
    f: &'a Function,
    param_env: &mut HashMap<&'a str, VmVal>,
    rv: VmVal,
) -> Result<(), String> {
    param_env.insert("ret", rv);
    for c in &f.post {
        if !eval_contract(c, param_env) {
            return Err(format!(
                "postcondition failed at line {}: `{} {} {}` (with %ret = {})",
                c.line,
                c.op.as_str(),
                c.lhs,
                c.rhs,
                rv
            ));
        }
    }
    Ok(())
}

fn expect_i64(env: &HashMap<&str, VmVal>, name: &str) -> Result<i64, String> {
    match env.get(name) {
        Some(VmVal::I64(n)) => Ok(*n),
        other => Err(format!("expected i64 for `%{}` got {:?}", name, other)),
    }
}

fn expect_bool(env: &HashMap<&str, VmVal>, name: &str) -> Result<bool, String> {
    match env.get(name) {
        Some(VmVal::Bool(b)) => Ok(*b),
        other => Err(format!("expected bool for `%{}` got {:?}", name, other)),
    }
}

fn expect_v128(env: &HashMap<&str, VmVal>, name: &str) -> Result<[u8; 16], String> {
    match env.get(name) {
        Some(VmVal::V128(v)) => Ok(*v),
        other => Err(format!("expected v128 for `%{}` got {:?}", name, other)),
    }
}

fn expect_f32_bits(env: &HashMap<&str, VmVal>, name: &str) -> Result<u32, String> {
    match env.get(name) {
        Some(VmVal::F32(bits)) => Ok(*bits),
        other => Err(format!("expected f32 for `%{}` got {:?}", name, other)),
    }
}

fn expect_f32(env: &HashMap<&str, VmVal>, name: &str) -> Result<f32, String> {
    Ok(f32::from_bits(expect_f32_bits(env, name)?))
}

fn expect_f64_bits(env: &HashMap<&str, VmVal>, name: &str) -> Result<u64, String> {
    match env.get(name) {
        Some(VmVal::F64(bits)) => Ok(*bits),
        other => Err(format!("expected f64 for `%{}` got {:?}", name, other)),
    }
}

fn expect_f64(env: &HashMap<&str, VmVal>, name: &str) -> Result<f64, String> {
    Ok(f64::from_bits(expect_f64_bits(env, name)?))
}
