use crate::ir::*;

/// Deterministic canonical formatter: canon(canon(src)) == canon(src).
pub fn format_canonical(prog: &Program) -> String {
    let mut out = String::new();
    out.push_str(&format!("module {}\n", prog.module_name));

    if !prog.imports.is_empty() {
        out.push('\n');
        for imp in &prog.imports {
            out.push_str(&format!("import {} as {}\n", escape_str(&imp.path), imp.alias));
        }
    }

    if !prog.fn_types.is_empty() {
        out.push('\n');
        for ft in &prog.fn_types {
            let vis = if ft.is_pub { "pub " } else { "" };
            let params: Vec<String> = ft
                .params
                .iter()
                .map(|p| format!("%{}:{}", p.name, p.abi_ty.as_str()))
                .collect();
            out.push_str(&format!(
                "{}fn.type @{} = ({}) -> {} eff[{}]\n",
                vis,
                ft.name,
                params.join(", "),
                ft.ret_abi.as_str(),
                ft.effect.as_str()
            ));
        }
    }

    for st in &prog.structs {
        out.push('\n');
        let vis = if st.is_pub { "pub " } else { "" };
        out.push_str(&format!("{}struct @{}\n", vis, st.name));
        for f in &st.fields {
            out.push_str(&format!("  {}:{}\n", f.name, f.ty.as_str()));
        }
        out.push_str("end\n");
    }

    if !prog.statics.is_empty() {
        out.push('\n');
        for s in &prog.statics {
            let vis = if s.is_pub { "pub " } else { "" };
            out.push_str(&format!("{}static @{}:bytes[{}]\n", vis, s.name, s.size));
        }
    }

    if !prog.strings.is_empty() {
        out.push('\n');
        for sc in &prog.strings {
            let vis = if sc.is_pub { "pub " } else { "" };
            out.push_str(&format!("{}const @{}:str = {}\n", vis, sc.name, escape_str(&sc.value)));
        }
    }

    if !prog.extern_statics.is_empty() {
        out.push('\n');
        for es in &prog.extern_statics {
            let vis = if es.is_pub { "pub " } else { "" };
            let weak = if es.is_weak { "weak " } else { "" };
            let default_sym = format!("_{}", es.name);
            if es.symbol == default_sym {
                out.push_str(&format!(
                    "{}extern {}{} static @{}:{}\n",
                    vis,
                    weak,
                    escape_str(&es.dylib),
                    es.name,
                    es.ty.as_str()
                ));
            } else {
                out.push_str(&format!(
                    "{}extern {}{} static @{}:{} as {}\n",
                    vis,
                    weak,
                    escape_str(&es.dylib),
                    es.name,
                    es.ty.as_str(),
                    escape_str(&es.symbol)
                ));
            }
        }
    }

    if !prog.externs.is_empty() {
        out.push('\n');
        for ef in &prog.externs {
            let vis = if ef.is_pub { "pub " } else { "" };
            let weak = if ef.is_weak { "weak " } else { "" };
            let mut params: Vec<String> = ef
                .params
                .iter()
                .map(|p| format!("%{}:{}", p.name, p.abi_ty.as_str()))
                .collect();
            if ef.is_variadic {
                params.push("...".to_string());
            }
            let default_sym = format!("_{}", ef.name);
            if ef.symbol == default_sym {
                out.push_str(&format!(
                    "{}extern {}{} fn @{}({}) -> {}\n",
                    vis,
                    weak,
                    escape_str(&ef.dylib),
                    ef.name,
                    params.join(", "),
                    ef.ret_abi.as_str()
                ));
            } else {
                out.push_str(&format!(
                    "{}extern {}{} fn @{}({}) -> {} as {}\n",
                    vis,
                    weak,
                    escape_str(&ef.dylib),
                    ef.name,
                    params.join(", "),
                    ef.ret_abi.as_str(),
                    escape_str(&ef.symbol)
                ));
            }
        }
    }

    for func in &prog.functions {
        out.push('\n');
        let vis = if func.is_pub { "pub " } else { "" };
        let params: Vec<String> = func
            .params
            .iter()
            .map(|p| format!("%{}:{}", p.name, p.abi_ty.as_str()))
            .collect();
        out.push_str(&format!(
            "{}fn @{}({}) -> {} eff[{}]\n",
            vis,
            func.name,
            params.join(", "),
            func.ret_abi.as_str(),
            func.effect.as_str()
        ));
        for c in &func.pre {
            out.push_str(&format!("  pre {} {} {}\n", c.op.as_str(), c.lhs, c.rhs));
        }
        for c in &func.post {
            out.push_str(&format!("  post {} {} {}\n", c.op.as_str(), c.lhs, c.rhs));
        }
        for blk in &func.blocks {
            if blk.params.is_empty() {
                out.push_str(&format!("  block @{}\n", blk.label));
            } else {
                let bp: Vec<String> = blk
                    .params
                    .iter()
                    .map(|p| format!("%{}:{}", p.name, p.ty))
                    .collect();
                out.push_str(&format!("  block @{}({})\n", blk.label, bp.join(", ")));
            }
            for inst in &blk.insts {
                out.push_str("    ");
                out.push_str(&format_inst(&inst.kind));
                out.push('\n');
            }
            if let Some(ref t) = blk.term {
                out.push_str("    ");
                out.push_str(&format_term(&t.kind));
                out.push('\n');
            }
        }
        out.push_str("end\n");
    }

    if !prog.tests.is_empty() {
        out.push('\n');
        for t in &prog.tests {
            let args: Vec<String> = t.args.iter().map(|a| a.to_string()).collect();
            out.push_str(&format!(
                "test {} call @{}({}) == {}\n",
                t.name,
                t.callee,
                args.join(", "),
                t.expected
            ));
        }
    }

    out
}

fn format_inst(kind: &InstKind) -> String {
    match kind {
        InstKind::ConstI64 { dst, val } => format!("%{}:i64 = const.i64 {}", dst, val),
        InstKind::ConstBool { dst, val } => format!("%{}:bool = const.bool {}", dst, val),
        InstKind::BinI64 { dst, op, lhs, rhs } => {
            format!("%{}:i64 = {} %{} %{}", dst, op.as_str(), lhs, rhs)
        }
        InstKind::NegI64 { dst, src } => format!("%{}:i64 = neg.i64 %{}", dst, src),
        InstKind::CtzI64 { dst, src } => format!("%{}:i64 = ctz.i64 %{}", dst, src),
        InstKind::CmpI64 { dst, op, lhs, rhs } => {
            format!("%{}:bool = {} %{} %{}", dst, op.as_str(), lhs, rhs)
        }
        InstKind::NotBool { dst, src } => format!("%{}:bool = not.bool %{}", dst, src),
        InstKind::BinBool { dst, op, lhs, rhs } => {
            format!("%{}:bool = {} %{} %{}", dst, op.as_str(), lhs, rhs)
        }
        InstKind::SelectI64 { dst, cond, then_val, else_val } => {
            format!("%{}:i64 = select.i64 %{} %{} %{}", dst, cond, then_val, else_val)
        }
        InstKind::Call { dst, dst_ty, callee, args } => {
            let a: Vec<String> = args.iter().map(|x| format!("%{}", x)).collect();
            format!("%{}:{} = call @{}({})", dst, dst_ty, callee, a.join(", "))
        }
        InstKind::CallVoid { callee, args } => {
            let a: Vec<String> = args.iter().map(|x| format!("%{}", x)).collect();
            format!("call.void @{}({})", callee, a.join(", "))
        }
        InstKind::StrPtr { dst, label } => format!("%{}:i64 = str.ptr @{}", dst, label),
        InstKind::StrLen { dst, label } => format!("%{}:i64 = str.len @{}", dst, label),
        InstKind::MemAlloc { dst, size } => format!("%{}:i64 = mem.alloc %{}", dst, size),
        InstKind::MemFree { ptr, size } => format!("mem.free %{} %{}", ptr, size),
        InstKind::MemLoadU8 { dst, base, off } => format!("%{}:i64 = mem.load.u8 %{} %{}", dst, base, off),
        InstKind::MemStoreU8 { base, off, val } => format!("mem.store.u8 %{} %{} %{}", base, off, val),
        InstKind::MemLoadI64 { dst, base, off } => format!("%{}:i64 = mem.load.i64 %{} %{}", dst, base, off),
        InstKind::MemStoreI64 { base, off, val } => format!("mem.store.i64 %{} %{} %{}", base, off, val),
        InstKind::MemCstrLen { dst, ptr } => format!("%{}:i64 = mem.cstr_len %{}", dst, ptr),
        InstKind::OsArgc { dst } => format!("%{}:i64 = os.argc", dst),
        InstKind::OsArgv { dst, idx } => format!("%{}:i64 = os.argv %{}", dst, idx),
        InstKind::OsEnv { dst, name_ptr } => format!("%{}:i64 = os.env %{}", dst, name_ptr),
        InstKind::OsOpenRo { dst, path_ptr } => format!("%{}:i64 = os.open_ro %{}", dst, path_ptr),
        InstKind::OsOpenWo { dst, path_ptr } => format!("%{}:i64 = os.open_wo %{}", dst, path_ptr),
        InstKind::OsRead { dst, fd, buf, len } => format!("%{}:i64 = os.read %{} %{} %{}", dst, fd, buf, len),
        InstKind::OsWrite { dst, fd, buf, len } => format!("%{}:i64 = os.write %{} %{} %{}", dst, fd, buf, len),
        InstKind::OsClose { fd } => format!("os.close %{}", fd),
        InstKind::OsFileSize { dst, fd } => format!("%{}:i64 = os.file_size %{}", dst, fd),
        InstKind::OsMmapRo { dst, fd, len } => format!("%{}:i64 = os.mmap_ro %{} %{}", dst, fd, len),
        InstKind::IoWriteStr { label } => format!("io.write_str @{}", label),
        InstKind::IoWriteBuf { ptr, len } => format!("io.write_buf %{} %{}", ptr, len),
        InstKind::IoWriteI64 { src } => format!("io.write_i64 %{}", src),
        InstKind::IoWriteNl => "io.write_nl".to_string(),
        InstKind::IoErrStr { label } => format!("io.err_str @{}", label),
        InstKind::IoErrBuf { ptr, len } => format!("io.err_buf %{} %{}", ptr, len),
        InstKind::V128Zero { dst } => format!("%{}:v128 = v128.zero", dst),
        InstKind::V128SplatU8 { dst, src } => format!("%{}:v128 = v128.splat.u8 %{}", dst, src),
        InstKind::V128SplatI64 { dst, src } => format!("%{}:v128 = v128.splat.i64 %{}", dst, src),
        InstKind::V128Load { dst, base, off } => format!("%{}:v128 = v128.load %{} %{}", dst, base, off),
        InstKind::V128Store { base, off, val } => format!("v128.store %{} %{} %{}", base, off, val),
        InstKind::V128Bin { dst, op, lhs, rhs } => format!("%{}:v128 = {} %{} %{}", dst, op.as_str(), lhs, rhs),
        InstKind::V128Ext { dst, lhs, rhs, idx } => format!("%{}:v128 = v128.ext %{} %{} {}", dst, lhs, rhs, idx),
        InstKind::V128Not { dst, src } => format!("%{}:v128 = v128.not %{}", dst, src),
        InstKind::V128ToI64 { dst, op, src } => format!("%{}:i64 = {} %{}", dst, op.as_str(), src),
        InstKind::ConstF64 { dst, bits } => {
            let v = f64::from_bits(*bits);
            let mut s = v.to_string();
            if v.is_finite() && !s.contains('.') && !s.contains('e') && !s.contains('E') {
                s.push_str(".0");
            }
            format!("%{}:f64 = const.f64 {}", dst, s)
        }
        InstKind::BinF64 { dst, op, lhs, rhs } => format!("%{}:f64 = {} %{} %{}", dst, op.as_str(), lhs, rhs),
        InstKind::UnaryF64 { dst, op, src } => format!("%{}:f64 = {} %{}", dst, op.as_str(), src),
        InstKind::FmaF64 { dst, a, b, c } => format!("%{}:f64 = fma.f64 %{} %{} %{}", dst, a, b, c),
        InstKind::CmpF64 { dst, op, lhs, rhs } => format!("%{}:bool = {} %{} %{}", dst, op.as_str(), lhs, rhs),
        InstKind::SelectF64 { dst, cond, then_val, else_val } => {
            format!("%{}:f64 = select.f64 %{} %{} %{}", dst, cond, then_val, else_val)
        }
        InstKind::F64FromI64 { dst, src } => format!("%{}:f64 = f64.from_i64 %{}", dst, src),
        InstKind::F64ToI64 { dst, src } => format!("%{}:i64 = f64.to_i64 %{}", dst, src),
        InstKind::F64ToBits { dst, src } => format!("%{}:i64 = f64.to_bits %{}", dst, src),
        InstKind::F64FromBits { dst, src } => format!("%{}:f64 = f64.from_bits %{}", dst, src),
        InstKind::MemLoadU16 { dst, base, off } => format!("%{}:i64 = mem.load.u16 %{} %{}", dst, base, off),
        InstKind::MemStoreU16 { base, off, val } => format!("mem.store.u16 %{} %{} %{}", base, off, val),
        InstKind::MemLoadU32 { dst, base, off } => format!("%{}:i64 = mem.load.u32 %{} %{}", dst, base, off),
        InstKind::MemStoreU32 { base, off, val } => format!("mem.store.u32 %{} %{} %{}", base, off, val),
        InstKind::MemLoadF64 { dst, base, off } => format!("%{}:f64 = mem.load.f64 %{} %{}", dst, base, off),
        InstKind::MemStoreF64 { base, off, val } => format!("mem.store.f64 %{} %{} %{}", base, off, val),
        InstKind::FnPtr { dst, callee } => format!("%{}:i64 = fn.ptr @{}", dst, callee),
        InstKind::CallPtr { dst, dst_ty, sig, callee_ptr, args } => {
            let a: Vec<String> = args.iter().map(|x| format!("%{}", x)).collect();
            if let Some(s) = sig {
                format!("%{}:{} = call.ptr @{} %{}({})", dst, dst_ty, s, callee_ptr, a.join(", "))
            } else {
                format!("%{}:{} = call.ptr %{}({})", dst, dst_ty, callee_ptr, a.join(", "))
            }
        }
        InstKind::CallPtrVoid { sig, callee_ptr, args } => {
            let a: Vec<String> = args.iter().map(|x| format!("%{}", x)).collect();
            if let Some(s) = sig {
                format!("call.ptr.void @{} %{}({})", s, callee_ptr, a.join(", "))
            } else {
                format!("call.ptr.void %{}({})", callee_ptr, a.join(", "))
            }
        }
        InstKind::CallSret { struct_name, dst_ptr, callee, args } => {
            let a: Vec<String> = args.iter().map(|x| format!("%{}", x)).collect();
            format!("call.sret @{} %{} @{}({})", struct_name, dst_ptr, callee, a.join(", "))
        }
        InstKind::CallPtrSret { sig, struct_name, dst_ptr, callee_ptr, args } => {
            let a: Vec<String> = args.iter().map(|x| format!("%{}", x)).collect();
            format!("call.ptr.sret @{} @{} %{} %{}({})", sig, struct_name, dst_ptr, callee_ptr, a.join(", "))
        }
        InstKind::ExternAddr { dst, name } => format!("%{}:i64 = extern.addr @{}", dst, name),
        InstKind::ConstF32 { dst, bits } => {
            let v = f32::from_bits(*bits);
            let mut s = v.to_string();
            if v.is_finite() && !s.contains('.') && !s.contains('e') && !s.contains('E') {
                s.push_str(".0");
            }
            format!("%{}:f32 = const.f32 {}", dst, s)
        }
        InstKind::BinF32 { dst, op, lhs, rhs } => format!("%{}:f32 = {} %{} %{}", dst, op.as_str(), lhs, rhs),
        InstKind::UnaryF32 { dst, op, src } => format!("%{}:f32 = {} %{}", dst, op.as_str(), src),
        InstKind::FmaF32 { dst, a, b, c } => format!("%{}:f32 = fma.f32 %{} %{} %{}", dst, a, b, c),
        InstKind::CmpF32 { dst, op, lhs, rhs } => format!("%{}:bool = {} %{} %{}", dst, op.as_str(), lhs, rhs),
        InstKind::SelectF32 { dst, cond, then_val, else_val } => {
            format!("%{}:f32 = select.f32 %{} %{} %{}", dst, cond, then_val, else_val)
        }
        InstKind::F32FromF64 { dst, src } => format!("%{}:f32 = f32.from_f64 %{}", dst, src),
        InstKind::F64FromF32 { dst, src } => format!("%{}:f64 = f64.from_f32 %{}", dst, src),
        InstKind::F32FromI64 { dst, src } => format!("%{}:f32 = f32.from_i64 %{}", dst, src),
        InstKind::F32ToI64 { dst, src } => format!("%{}:i64 = f32.to_i64 %{}", dst, src),
        InstKind::F32ToBits { dst, src } => format!("%{}:i64 = f32.to_bits %{}", dst, src),
        InstKind::F32FromBits { dst, src } => format!("%{}:f32 = f32.from_bits %{}", dst, src),
        InstKind::MemLoadF32 { dst, base, off } => format!("%{}:f32 = mem.load.f32 %{} %{}", dst, base, off),
        InstKind::MemStoreF32 { base, off, val } => format!("mem.store.f32 %{} %{} %{}", base, off, val),
        InstKind::MemLoadI8 { dst, base, off } => format!("%{}:i64 = mem.load.i8 %{} %{}", dst, base, off),
        InstKind::MemLoadI16 { dst, base, off } => format!("%{}:i64 = mem.load.i16 %{} %{}", dst, base, off),
        InstKind::MemLoadI32 { dst, base, off } => format!("%{}:i64 = mem.load.i32 %{} %{}", dst, base, off),
        InstKind::SextI8 { dst, src } => format!("%{}:i64 = sext.i8 %{}", dst, src),
        InstKind::SextI16 { dst, src } => format!("%{}:i64 = sext.i16 %{}", dst, src),
        InstKind::SextI32 { dst, src } => format!("%{}:i64 = sext.i32 %{}", dst, src),
        InstKind::ZextU32 { dst, src } => format!("%{}:i64 = zext.u32 %{}", dst, src),
        InstKind::StructSize { dst, struct_name } => {
            format!("%{}:i64 = struct.size @{}", dst, struct_name)
        }
        InstKind::StructAlign { dst, struct_name } => {
            format!("%{}:i64 = struct.align @{}", dst, struct_name)
        }
        InstKind::StructOffset { dst, struct_name, field } => {
            format!("%{}:i64 = struct.offset @{}.{}", dst, struct_name, field)
        }
        InstKind::FieldPtr { dst, struct_name, field, base } => {
            format!("%{}:i64 = field.ptr @{}.{} %{}", dst, struct_name, field, base)
        }
        InstKind::FieldLoad { dst, dst_ty, struct_name, field, base } => {
            format!("%{}:{} = field.load @{}.{} %{}", dst, dst_ty, struct_name, field, base)
        }
        InstKind::FieldStore { struct_name, field, base, val } => {
            format!("field.store @{}.{} %{} %{}", struct_name, field, base, val)
        }
        InstKind::FieldLen { dst, struct_name, field } => {
            format!("%{}:i64 = field.len @{}.{}", dst, struct_name, field)
        }
        InstKind::FieldElemPtr { dst, struct_name, field, base, idx } => {
            format!("%{}:i64 = field.elem_ptr @{}.{} %{} %{}", dst, struct_name, field, base, idx)
        }
        InstKind::FieldElemLoad { dst, dst_ty, struct_name, field, base, idx } => {
            format!("%{}:{} = field.elem_load @{}.{} %{} %{}", dst, dst_ty, struct_name, field, base, idx)
        }
        InstKind::FieldElemStore { struct_name, field, base, idx, val } => {
            format!("field.elem_store @{}.{} %{} %{} %{}", struct_name, field, base, idx, val)
        }
        InstKind::StaticPtr { dst, name } => format!("%{}:i64 = static.ptr @{}", dst, name),
        InstKind::StaticLen { dst, name } => format!("%{}:i64 = static.len @{}", dst, name),
        InstKind::StackAlloc { dst, size, align } => {
            format!("%{}:i64 = stack.alloc {} {}", dst, size, align)
        }
        InstKind::StackAllocStruct { dst, struct_name } => {
            format!("%{}:i64 = stack.alloc.struct @{}", dst, struct_name)
        }
        InstKind::AtomicLoadI64 { dst, addr } => format!("%{}:i64 = atomic.load.i64 %{}", dst, addr),
        InstKind::AtomicStoreI64 { addr, val } => format!("atomic.store.i64 %{} %{}", addr, val),
        InstKind::AtomicAddI64 { dst, addr, delta } => {
            format!("%{}:i64 = atomic.add.i64 %{} %{}", dst, addr, delta)
        }
        InstKind::AtomicXchgI64 { dst, addr, val } => {
            format!("%{}:i64 = atomic.xchg.i64 %{} %{}", dst, addr, val)
        }
        InstKind::AtomicCasI64 { dst, addr, expected, desired } => {
            format!("%{}:i64 = atomic.cas.i64 %{} %{} %{}", dst, addr, expected, desired)
        }
        InstKind::AtomicFence => "atomic.fence".to_string(),
    }
}

fn format_term(kind: &TerminatorKind) -> String {
    match kind {
        TerminatorKind::RetI64(v) => format!("ret.i64 %{}", v),
        TerminatorKind::RetF32(v) => format!("ret.f32 %{}", v),
        TerminatorKind::RetF64(v) => format!("ret.f64 %{}", v),
        TerminatorKind::RetBool(v) => format!("ret.bool %{}", v),
        TerminatorKind::RetV128(v) => format!("ret.v128 %{}", v),
        TerminatorKind::RetStruct { struct_name, ptr } => {
            format!("ret.struct @{} %{}", struct_name, ptr)
        }
        TerminatorKind::RetVoid => "ret.void".to_string(),
        TerminatorKind::Br(t) => format!("br {}", format_target(t)),
        TerminatorKind::Cbr { cond, then_target, else_target } => {
            format!("cbr %{} {} {}", cond, format_target(then_target), format_target(else_target))
        }
    }
}

fn format_target(t: &BranchTarget) -> String {
    if t.args.is_empty() {
        format!("@{}", t.label)
    } else {
        let a: Vec<String> = t.args.iter().map(|x| format!("%{}", x)).collect();
        format!("@{}({})", t.label, a.join(", "))
    }
}

fn escape_str(s: &str) -> String {
    let mut out = String::new();
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
