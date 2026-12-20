use crate::ir::*;

use super::lex::{expect_argc, is_sym_ref, parse_call_expr, parse_cmp_op, parse_optional_sig_call_ptr, parse_struct_field_ref, parse_type, parse_var_name, try_parse_bin_f32, try_parse_bin_f64, try_parse_bin_i64, try_parse_cmp_f32, try_parse_cmp_f64, try_parse_unary_f32, try_parse_unary_f64, try_parse_v128_bin, try_parse_v128_to_i64};

pub(super) fn parse_assign_inst(line: &str, line_no: usize) -> Result<Inst, Diagnostic> {
    // Assignment: %dst:ty = op ...
    let (lhs, rhs) = line.split_once('=').ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, format!("expected `%dst:type = op ...`, got `{}`", line), "Every value-producing instruction must bind `%name:type = ...`.")
    })?;
    let lhs = lhs.trim();
    let rhs = rhs.trim();
    let (dst_tok, ty_tok) = lhs.split_once(':').ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, format!("missing explicit `:type` on `{}`", lhs), "Every SSA binding requires an explicit type, e.g. `%v1:i64 = ...`.")
    })?;
    let dst = parse_var_name(dst_tok.trim(), line_no)?;
    let dst_ty = parse_type(ty_tok.trim(), line_no)?;

    if let Some(rest) = rhs.strip_prefix("call ") {
        let (callee, args) = parse_call_expr(rest.trim(), line_no)?;
        return Ok(Inst {
            line: line_no,
            kind: InstKind::Call { dst, dst_ty, callee, args },
        });
    }
    if let Some(rest) = rhs.strip_prefix("call.ptr ") {
        let (sig, callee_ptr, args) = parse_optional_sig_call_ptr(rest.trim(), line_no)?;
        return Ok(Inst {
            line: line_no,
            kind: InstKind::CallPtr { dst, dst_ty, sig, callee_ptr, args },
        });
    }

    let parts: Vec<&str> = rhs.split_whitespace().collect();
    if parts.is_empty() {
        return Err(Diagnostic::new("E_PARSE", line_no, "empty right-hand side", "Specify an opcode after `=`."));
    }

    let op = parts[0];
    let kind = match op {
        "const.i64" => {
            expect_argc(&parts, 2, line_no, "const.i64 <int>")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "const.i64 produces `i64`", "Change destination type annotation to `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let val = parts[1].parse::<i64>().map_err(|_| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid i64 literal `{}`", parts[1]), "Use a 64-bit signed decimal integer.")
            })?;
            InstKind::ConstI64 { dst, val }
        }
        "const.bool" => {
            expect_argc(&parts, 2, line_no, "const.bool <true|false>")?;
            if dst_ty != Type::Bool {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "const.bool produces `bool`", "Change destination type annotation to `:bool`.").with_expected_actual("bool", dst_ty.as_str()));
            }
            let val = match parts[1] {
                "true" => true,
                "false" => false,
                _ => return Err(Diagnostic::new("E_PARSE", line_no, format!("invalid bool literal `{}`", parts[1]), "Use `true` or `false`.")),
            };
            InstKind::ConstBool { dst, val }
        }
        "const.f32" => {
            expect_argc(&parts, 2, line_no, "const.f32 <float>")?;
            if dst_ty != Type::F32 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "const.f32 produces `f32`", "Change destination type annotation to `:f32`.").with_expected_actual("f32", dst_ty.as_str()));
            }
            let val = parts[1].parse::<f32>().map_err(|_| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid f32 literal `{}`", parts[1]), "Use an IEEE-754 floating-point literal such as `3.14` or `-0.5`.")
            })?;
            InstKind::ConstF32 { dst, bits: val.to_bits() }
        }
        "fma.f32" => {
            expect_argc(&parts, 4, line_no, "fma.f32 %a %b %c")?;
            if dst_ty != Type::F32 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "fma.f32 produces `f32`", "Annotate destination as `:f32`.").with_expected_actual("f32", dst_ty.as_str()));
            }
            InstKind::FmaF32 {
                dst,
                a: parse_var_name(parts[1], line_no)?,
                b: parse_var_name(parts[2], line_no)?,
                c: parse_var_name(parts[3], line_no)?,
            }
        }
        "select.f32" => {
            expect_argc(&parts, 4, line_no, "select.f32 %cond %t %f")?;
            if dst_ty != Type::F32 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "select.f32 produces `f32`", "Annotate destination as `:f32`.").with_expected_actual("f32", dst_ty.as_str()));
            }
            InstKind::SelectF32 {
                dst,
                cond: parse_var_name(parts[1], line_no)?,
                then_val: parse_var_name(parts[2], line_no)?,
                else_val: parse_var_name(parts[3], line_no)?,
            }
        }
        "f32.from_f64" => {
            expect_argc(&parts, 2, line_no, "f32.from_f64 %x")?;
            if dst_ty != Type::F32 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "f32.from_f64 produces `f32`", "Annotate destination as `:f32`.").with_expected_actual("f32", dst_ty.as_str()));
            }
            InstKind::F32FromF64 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "f64.from_f32" => {
            expect_argc(&parts, 2, line_no, "f64.from_f32 %x")?;
            if dst_ty != Type::F64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "f64.from_f32 produces `f64`", "Annotate destination as `:f64`.").with_expected_actual("f64", dst_ty.as_str()));
            }
            InstKind::F64FromF32 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "f32.from_i64" => {
            expect_argc(&parts, 2, line_no, "f32.from_i64 %x")?;
            if dst_ty != Type::F32 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "f32.from_i64 produces `f32`", "Annotate destination as `:f32`.").with_expected_actual("f32", dst_ty.as_str()));
            }
            InstKind::F32FromI64 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "f32.to_i64" => {
            expect_argc(&parts, 2, line_no, "f32.to_i64 %x")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "f32.to_i64 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::F32ToI64 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "f32.to_bits" => {
            expect_argc(&parts, 2, line_no, "f32.to_bits %x")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "f32.to_bits produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::F32ToBits { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "f32.from_bits" => {
            expect_argc(&parts, 2, line_no, "f32.from_bits %x")?;
            if dst_ty != Type::F32 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "f32.from_bits produces `f32`", "Annotate destination as `:f32`.").with_expected_actual("f32", dst_ty.as_str()));
            }
            InstKind::F32FromBits { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "mem.load.f32" => {
            expect_argc(&parts, 3, line_no, "mem.load.f32 %base %off")?;
            if dst_ty != Type::F32 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "mem.load.f32 produces `f32`", "Annotate destination as `:f32`.").with_expected_actual("f32", dst_ty.as_str()));
            }
            InstKind::MemLoadF32 {
                dst,
                base: parse_var_name(parts[1], line_no)?,
                off: parse_var_name(parts[2], line_no)?,
            }
        }
        "mem.load.i8" => {
            expect_argc(&parts, 3, line_no, "mem.load.i8 %base %off")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "mem.load.i8 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::MemLoadI8 {
                dst,
                base: parse_var_name(parts[1], line_no)?,
                off: parse_var_name(parts[2], line_no)?,
            }
        }
        "mem.load.i16" => {
            expect_argc(&parts, 3, line_no, "mem.load.i16 %base %off")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "mem.load.i16 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::MemLoadI16 {
                dst,
                base: parse_var_name(parts[1], line_no)?,
                off: parse_var_name(parts[2], line_no)?,
            }
        }
        "mem.load.i32" => {
            expect_argc(&parts, 3, line_no, "mem.load.i32 %base %off")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "mem.load.i32 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::MemLoadI32 {
                dst,
                base: parse_var_name(parts[1], line_no)?,
                off: parse_var_name(parts[2], line_no)?,
            }
        }
        "sext.i8" => {
            expect_argc(&parts, 2, line_no, "sext.i8 %x")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "sext.i8 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::SextI8 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "sext.i16" => {
            expect_argc(&parts, 2, line_no, "sext.i16 %x")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "sext.i16 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::SextI16 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "sext.i32" => {
            expect_argc(&parts, 2, line_no, "sext.i32 %x")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "sext.i32 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::SextI32 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "zext.u32" => {
            expect_argc(&parts, 2, line_no, "zext.u32 %x")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "zext.u32 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::ZextU32 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "extern.addr" => {
            expect_argc(&parts, 2, line_no, "extern.addr @Sym")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "extern.addr produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let name = parts[1].strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid extern static name `{}`", parts[1]), "Use `extern.addr @Sym` or `extern.addr @alias::Sym`.")
            })?;
            InstKind::ExternAddr { dst, name: name.to_string() }
        }
        "const.f64" => {
            expect_argc(&parts, 2, line_no, "const.f64 <float>")?;
            if dst_ty != Type::F64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "const.f64 produces `f64`", "Change destination type annotation to `:f64`.").with_expected_actual("f64", dst_ty.as_str()));
            }
            let val = parts[1].parse::<f64>().map_err(|_| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid f64 literal `{}`", parts[1]), "Use an IEEE-754 floating-point literal such as `3.14` or `-0.5`.")
            })?;
            InstKind::ConstF64 { dst, bits: val.to_bits() }
        }
        "fma.f64" => {
            expect_argc(&parts, 4, line_no, "fma.f64 %a %b %c")?;
            if dst_ty != Type::F64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "fma.f64 produces `f64`", "Annotate destination as `:f64`.").with_expected_actual("f64", dst_ty.as_str()));
            }
            InstKind::FmaF64 {
                dst,
                a: parse_var_name(parts[1], line_no)?,
                b: parse_var_name(parts[2], line_no)?,
                c: parse_var_name(parts[3], line_no)?,
            }
        }
        "select.f64" => {
            expect_argc(&parts, 4, line_no, "select.f64 %cond %t %f")?;
            if dst_ty != Type::F64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "select.f64 produces `f64`", "Annotate destination as `:f64`.").with_expected_actual("f64", dst_ty.as_str()));
            }
            InstKind::SelectF64 {
                dst,
                cond: parse_var_name(parts[1], line_no)?,
                then_val: parse_var_name(parts[2], line_no)?,
                else_val: parse_var_name(parts[3], line_no)?,
            }
        }
        "f64.from_i64" => {
            expect_argc(&parts, 2, line_no, "f64.from_i64 %x")?;
            if dst_ty != Type::F64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "f64.from_i64 produces `f64`", "Annotate destination as `:f64`.").with_expected_actual("f64", dst_ty.as_str()));
            }
            InstKind::F64FromI64 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "f64.to_i64" => {
            expect_argc(&parts, 2, line_no, "f64.to_i64 %x")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "f64.to_i64 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::F64ToI64 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "f64.to_bits" => {
            expect_argc(&parts, 2, line_no, "f64.to_bits %x")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "f64.to_bits produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::F64ToBits { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "f64.from_bits" => {
            expect_argc(&parts, 2, line_no, "f64.from_bits %x")?;
            if dst_ty != Type::F64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "f64.from_bits produces `f64`", "Annotate destination as `:f64`.").with_expected_actual("f64", dst_ty.as_str()));
            }
            InstKind::F64FromBits { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "mem.load.u16" => {
            expect_argc(&parts, 3, line_no, "mem.load.u16 %base %off")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "mem.load.u16 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::MemLoadU16 {
                dst,
                base: parse_var_name(parts[1], line_no)?,
                off: parse_var_name(parts[2], line_no)?,
            }
        }
        "mem.load.u32" => {
            expect_argc(&parts, 3, line_no, "mem.load.u32 %base %off")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "mem.load.u32 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::MemLoadU32 {
                dst,
                base: parse_var_name(parts[1], line_no)?,
                off: parse_var_name(parts[2], line_no)?,
            }
        }
        "mem.load.f64" => {
            expect_argc(&parts, 3, line_no, "mem.load.f64 %base %off")?;
            if dst_ty != Type::F64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "mem.load.f64 produces `f64`", "Annotate destination as `:f64`.").with_expected_actual("f64", dst_ty.as_str()));
            }
            InstKind::MemLoadF64 {
                dst,
                base: parse_var_name(parts[1], line_no)?,
                off: parse_var_name(parts[2], line_no)?,
            }
        }
        "fn.ptr" => {
            expect_argc(&parts, 2, line_no, "fn.ptr @func_name")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "fn.ptr produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let callee = parts[1].strip_prefix('@').ok_or_else(|| {
                Diagnostic::new("E_PARSE", line_no, "fn.ptr expects `@func_name`", "Use `fn.ptr @my_fn` or `fn.ptr @mod::my_fn`.")
            })?;
            if !is_sym_ref(callee) {
                return Err(Diagnostic::new("E_PARSE", line_no, format!("invalid function name `{}`", callee), "Use `@name` or `@alias::name`.")) ;
            }
            InstKind::FnPtr { dst, callee: callee.to_string() }
        }
        "neg.i64" => {
            expect_argc(&parts, 2, line_no, "neg.i64 %x")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "neg.i64 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::NegI64 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "ctz.i64" => {
            expect_argc(&parts, 2, line_no, "ctz.i64 %x")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "ctz.i64 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::CtzI64 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "str.ptr" => {
            expect_argc(&parts, 2, line_no, "str.ptr @label")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "str.ptr produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let label = parts[1].strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
                Diagnostic::new("E_PARSE", line_no, "str.ptr expects `@const_name` or `@alias::const_name`", "Use `str.ptr @msg` or `str.ptr @mod::msg`.")
            })?;
            InstKind::StrPtr { dst, label: label.to_string() }
        }
        "str.len" => {
            expect_argc(&parts, 2, line_no, "str.len @label")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "str.len produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let label = parts[1].strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
                Diagnostic::new("E_PARSE", line_no, "str.len expects `@const_name` or `@alias::const_name`", "Use `str.len @msg` or `str.len @mod::msg`.")
            })?;
            InstKind::StrLen { dst, label: label.to_string() }
        }
        "mem.alloc" => {
            expect_argc(&parts, 2, line_no, "mem.alloc %size")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "mem.alloc produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::MemAlloc { dst, size: parse_var_name(parts[1], line_no)? }
        }
        "mem.load.u8" => {
            expect_argc(&parts, 3, line_no, "mem.load.u8 %base %off")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "mem.load.u8 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::MemLoadU8 {
                dst,
                base: parse_var_name(parts[1], line_no)?,
                off: parse_var_name(parts[2], line_no)?,
            }
        }
        "mem.load.i64" => {
            expect_argc(&parts, 3, line_no, "mem.load.i64 %base %off")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "mem.load.i64 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::MemLoadI64 {
                dst,
                base: parse_var_name(parts[1], line_no)?,
                off: parse_var_name(parts[2], line_no)?,
            }
        }
        "mem.cstr_len" => {
            expect_argc(&parts, 2, line_no, "mem.cstr_len %ptr")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "mem.cstr_len produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::MemCstrLen { dst, ptr: parse_var_name(parts[1], line_no)? }
        }
        "os.argc" => {
            expect_argc(&parts, 1, line_no, "os.argc")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "os.argc produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::OsArgc { dst }
        }
        "os.argv" => {
            expect_argc(&parts, 2, line_no, "os.argv %idx")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "os.argv produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::OsArgv { dst, idx: parse_var_name(parts[1], line_no)? }
        }
        "os.env" => {
            expect_argc(&parts, 2, line_no, "os.env %name_ptr")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "os.env produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::OsEnv { dst, name_ptr: parse_var_name(parts[1], line_no)? }
        }
        "os.open_ro" => {
            expect_argc(&parts, 2, line_no, "os.open_ro %path_ptr")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "os.open_ro produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::OsOpenRo { dst, path_ptr: parse_var_name(parts[1], line_no)? }
        }
        "os.open_wo" => {
            expect_argc(&parts, 2, line_no, "os.open_wo %path_ptr")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "os.open_wo produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::OsOpenWo { dst, path_ptr: parse_var_name(parts[1], line_no)? }
        }
        "os.read" => {
            expect_argc(&parts, 4, line_no, "os.read %fd %buf %len")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "os.read produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::OsRead {
                dst,
                fd: parse_var_name(parts[1], line_no)?,
                buf: parse_var_name(parts[2], line_no)?,
                len: parse_var_name(parts[3], line_no)?,
            }
        }
        "os.write" => {
            expect_argc(&parts, 4, line_no, "os.write %fd %buf %len")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "os.write produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::OsWrite {
                dst,
                fd: parse_var_name(parts[1], line_no)?,
                buf: parse_var_name(parts[2], line_no)?,
                len: parse_var_name(parts[3], line_no)?,
            }
        }
        "os.file_size" => {
            expect_argc(&parts, 2, line_no, "os.file_size %fd")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "os.file_size produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::OsFileSize { dst, fd: parse_var_name(parts[1], line_no)? }
        }
        "os.mmap_ro" => {
            expect_argc(&parts, 3, line_no, "os.mmap_ro %fd %len")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "os.mmap_ro produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::OsMmapRo {
                dst,
                fd: parse_var_name(parts[1], line_no)?,
                len: parse_var_name(parts[2], line_no)?,
            }
        }
        "not.bool" => {
            expect_argc(&parts, 2, line_no, "not.bool %x")?;
            if dst_ty != Type::Bool {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "not.bool produces `bool`", "Annotate destination as `:bool`.").with_expected_actual("bool", dst_ty.as_str()));
            }
            InstKind::NotBool { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "and.bool" | "or.bool" => {
            expect_argc(&parts, 3, line_no, "and.bool %a %b")?;
            if dst_ty != Type::Bool {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, format!("{} produces `bool`", op), "Annotate destination as `:bool`.").with_expected_actual("bool", dst_ty.as_str()));
            }
            let bop = if op == "and.bool" { BoolBinOp::And } else { BoolBinOp::Or };
            InstKind::BinBool {
                dst,
                op: bop,
                lhs: parse_var_name(parts[1], line_no)?,
                rhs: parse_var_name(parts[2], line_no)?,
            }
        }
        "select.i64" => {
            expect_argc(&parts, 4, line_no, "select.i64 %cond %t %f")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "select.i64 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::SelectI64 {
                dst,
                cond: parse_var_name(parts[1], line_no)?,
                then_val: parse_var_name(parts[2], line_no)?,
                else_val: parse_var_name(parts[3], line_no)?,
            }
        }
        "v128.zero" => {
            expect_argc(&parts, 1, line_no, "v128.zero")?;
            if dst_ty != Type::V128 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "v128.zero produces `v128`", "Annotate destination as `:v128`.").with_expected_actual("v128", dst_ty.as_str()));
            }
            InstKind::V128Zero { dst }
        }
        "v128.splat.u8" => {
            expect_argc(&parts, 2, line_no, "v128.splat.u8 %x")?;
            if dst_ty != Type::V128 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "v128.splat.u8 produces `v128`", "Annotate destination as `:v128`.").with_expected_actual("v128", dst_ty.as_str()));
            }
            InstKind::V128SplatU8 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "v128.splat.i64" => {
            expect_argc(&parts, 2, line_no, "v128.splat.i64 %x")?;
            if dst_ty != Type::V128 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "v128.splat.i64 produces `v128`", "Annotate destination as `:v128`.").with_expected_actual("v128", dst_ty.as_str()));
            }
            InstKind::V128SplatI64 { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "v128.load" => {
            expect_argc(&parts, 3, line_no, "v128.load %base %off")?;
            if dst_ty != Type::V128 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "v128.load produces `v128`", "Annotate destination as `:v128`.").with_expected_actual("v128", dst_ty.as_str()));
            }
            InstKind::V128Load {
                dst,
                base: parse_var_name(parts[1], line_no)?,
                off: parse_var_name(parts[2], line_no)?,
            }
        }
        "v128.not" => {
            expect_argc(&parts, 2, line_no, "v128.not %x")?;
            if dst_ty != Type::V128 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "v128.not produces `v128`", "Annotate destination as `:v128`.").with_expected_actual("v128", dst_ty.as_str()));
            }
            InstKind::V128Not { dst, src: parse_var_name(parts[1], line_no)? }
        }
        "v128.ext" => {
            expect_argc(&parts, 4, line_no, "v128.ext %a %b <0..15>")?;
            if dst_ty != Type::V128 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "v128.ext produces `v128`", "Annotate destination as `:v128`.").with_expected_actual("v128", dst_ty.as_str()));
            }
            let idx = parts[3].parse::<u8>().ok().filter(|&n| n < 16).ok_or_else(|| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid v128.ext lane index `{}`", parts[3]), "Use an integer literal 0..15.")
            })?;
            InstKind::V128Ext {
                dst,
                lhs: parse_var_name(parts[1], line_no)?,
                rhs: parse_var_name(parts[2], line_no)?,
                idx,
            }
        }
        "struct.size" => {
            expect_argc(&parts, 2, line_no, "struct.size @Struct")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "struct.size produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let sname = parts[1].strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid struct name `{}`", parts[1]), "Use `struct.size @StructName` or `struct.size @alias::StructName`.")
            })?;
            InstKind::StructSize { dst, struct_name: sname.to_string() }
        }
        "struct.align" => {
            expect_argc(&parts, 2, line_no, "struct.align @Struct")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "struct.align produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let sname = parts[1].strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid struct name `{}`", parts[1]), "Use `struct.align @StructName` or `struct.align @alias::StructName`.")
            })?;
            InstKind::StructAlign { dst, struct_name: sname.to_string() }
        }
        "struct.offset" => {
            expect_argc(&parts, 2, line_no, "struct.offset @Struct.field")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "struct.offset produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let (struct_name, field) = parse_struct_field_ref(parts[1], line_no)?;
            InstKind::StructOffset { dst, struct_name, field }
        }
        "field.ptr" => {
            expect_argc(&parts, 3, line_no, "field.ptr @Struct.field %base")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "field.ptr produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let (struct_name, field) = parse_struct_field_ref(parts[1], line_no)?;
            InstKind::FieldPtr {
                dst,
                struct_name,
                field,
                base: parse_var_name(parts[2], line_no)?,
            }
        }
        "field.load" => {
            expect_argc(&parts, 3, line_no, "field.load @Struct.field %base")?;
            if dst_ty == Type::Void {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "field.load cannot bind `void`", "Annotate destination with the field's value type."));
            }
            let (struct_name, field) = parse_struct_field_ref(parts[1], line_no)?;
            InstKind::FieldLoad {
                dst,
                dst_ty,
                struct_name,
                field,
                base: parse_var_name(parts[2], line_no)?,
            }
        }
        "field.len" => {
            expect_argc(&parts, 2, line_no, "field.len @Struct.field")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "field.len produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let (struct_name, field) = parse_struct_field_ref(parts[1], line_no)?;
            InstKind::FieldLen { dst, struct_name, field }
        }
        "field.elem_ptr" => {
            expect_argc(&parts, 4, line_no, "field.elem_ptr @Struct.field %base %idx")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "field.elem_ptr produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let (struct_name, field) = parse_struct_field_ref(parts[1], line_no)?;
            InstKind::FieldElemPtr {
                dst,
                struct_name,
                field,
                base: parse_var_name(parts[2], line_no)?,
                idx: parse_var_name(parts[3], line_no)?,
            }
        }
        "field.elem_load" => {
            expect_argc(&parts, 4, line_no, "field.elem_load @Struct.field %base %idx")?;
            if dst_ty == Type::Void {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "field.elem_load cannot bind `void`", "Annotate destination with the array element's value type."));
            }
            let (struct_name, field) = parse_struct_field_ref(parts[1], line_no)?;
            InstKind::FieldElemLoad {
                dst,
                dst_ty,
                struct_name,
                field,
                base: parse_var_name(parts[2], line_no)?,
                idx: parse_var_name(parts[3], line_no)?,
            }
        }
        "static.ptr" => {
            expect_argc(&parts, 2, line_no, "static.ptr @name")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "static.ptr produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let name = parts[1].strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid static name `{}`", parts[1]), "Use `static.ptr @name` or `static.ptr @alias::name`.")
            })?;
            InstKind::StaticPtr { dst, name: name.to_string() }
        }
        "static.len" => {
            expect_argc(&parts, 2, line_no, "static.len @name")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "static.len produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let name = parts[1].strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid static name `{}`", parts[1]), "Use `static.len @name` or `static.len @alias::name`.")
            })?;
            InstKind::StaticLen { dst, name: name.to_string() }
        }
        "stack.alloc" => {
            expect_argc(&parts, 3, line_no, "stack.alloc <size> <align>")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "stack.alloc produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let size = parts[1].parse::<u32>().map_err(|_| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid stack.alloc size `{}`", parts[1]), "Use an integer byte size in 1..=65536, e.g. `stack.alloc 8 8`.")
            })?;
            let align = parts[2].parse::<u32>().map_err(|_| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid stack.alloc alignment `{}`", parts[2]), "Use a power-of-two alignment in 1..=16 (1, 2, 4, 8, or 16).")
            })?;
            InstKind::StackAlloc { dst, size, align }
        }
        "stack.alloc.struct" => {
            expect_argc(&parts, 2, line_no, "stack.alloc.struct @Struct")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "stack.alloc.struct produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            let sname = parts[1].strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
                Diagnostic::new("E_PARSE", line_no, format!("invalid struct name `{}`", parts[1]), "Use `stack.alloc.struct @StructName` or `stack.alloc.struct @alias::StructName`.")
            })?;
            InstKind::StackAllocStruct { dst, struct_name: sname.to_string() }
        }
        "atomic.load.i64" => {
            expect_argc(&parts, 2, line_no, "atomic.load.i64 %addr")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "atomic.load.i64 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::AtomicLoadI64 { dst, addr: parse_var_name(parts[1], line_no)? }
        }
        "atomic.add.i64" => {
            expect_argc(&parts, 3, line_no, "atomic.add.i64 %addr %delta")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "atomic.add.i64 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::AtomicAddI64 {
                dst,
                addr: parse_var_name(parts[1], line_no)?,
                delta: parse_var_name(parts[2], line_no)?,
            }
        }
        "atomic.xchg.i64" => {
            expect_argc(&parts, 3, line_no, "atomic.xchg.i64 %addr %val")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "atomic.xchg.i64 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::AtomicXchgI64 {
                dst,
                addr: parse_var_name(parts[1], line_no)?,
                val: parse_var_name(parts[2], line_no)?,
            }
        }
        "atomic.cas.i64" => {
            expect_argc(&parts, 4, line_no, "atomic.cas.i64 %addr %expected %desired")?;
            if dst_ty != Type::I64 {
                return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "atomic.cas.i64 produces `i64`", "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
            }
            InstKind::AtomicCasI64 {
                dst,
                addr: parse_var_name(parts[1], line_no)?,
                expected: parse_var_name(parts[2], line_no)?,
                desired: parse_var_name(parts[3], line_no)?,
            }
        }
        _ => {
            if let Some(vbin) = try_parse_v128_bin(op) {
                expect_argc(&parts, 3, line_no, &format!("{} %a %b", op))?;
                if dst_ty != Type::V128 {
                    return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, format!("{} produces `v128`", op), "Annotate destination as `:v128`.").with_expected_actual("v128", dst_ty.as_str()));
                }
                InstKind::V128Bin {
                    dst,
                    op: vbin,
                    lhs: parse_var_name(parts[1], line_no)?,
                    rhs: parse_var_name(parts[2], line_no)?,
                }
            } else if let Some(vred) = try_parse_v128_to_i64(op) {
                expect_argc(&parts, 2, line_no, &format!("{} %v", op))?;
                if dst_ty != Type::I64 {
                    return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, format!("{} produces `i64`", op), "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
                }
                InstKind::V128ToI64 {
                    dst,
                    op: vred,
                    src: parse_var_name(parts[1], line_no)?,
                }
            } else if let Some(f32bin) = try_parse_bin_f32(op) {
                expect_argc(&parts, 3, line_no, &format!("{} %a %b", op))?;
                if dst_ty != Type::F32 {
                    return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, format!("{} produces `f32`", op), "Annotate destination as `:f32`.").with_expected_actual("f32", dst_ty.as_str()));
                }
                InstKind::BinF32 {
                    dst,
                    op: f32bin,
                    lhs: parse_var_name(parts[1], line_no)?,
                    rhs: parse_var_name(parts[2], line_no)?,
                }
            } else if let Some(f32un) = try_parse_unary_f32(op) {
                expect_argc(&parts, 2, line_no, &format!("{} %x", op))?;
                if dst_ty != Type::F32 {
                    return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, format!("{} produces `f32`", op), "Annotate destination as `:f32`.").with_expected_actual("f32", dst_ty.as_str()));
                }
                InstKind::UnaryF32 {
                    dst,
                    op: f32un,
                    src: parse_var_name(parts[1], line_no)?,
                }
            } else if let Some(f32cmp) = try_parse_cmp_f32(op) {
                expect_argc(&parts, 3, line_no, &format!("{} %a %b", op))?;
                if dst_ty != Type::Bool {
                    return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, format!("{} produces `bool`", op), "Annotate destination as `:bool`.").with_expected_actual("bool", dst_ty.as_str()));
                }
                InstKind::CmpF32 {
                    dst,
                    op: f32cmp,
                    lhs: parse_var_name(parts[1], line_no)?,
                    rhs: parse_var_name(parts[2], line_no)?,
                }
            } else if let Some(fbin) = try_parse_bin_f64(op) {
                expect_argc(&parts, 3, line_no, &format!("{} %a %b", op))?;
                if dst_ty != Type::F64 {
                    return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, format!("{} produces `f64`", op), "Annotate destination as `:f64`.").with_expected_actual("f64", dst_ty.as_str()));
                }
                InstKind::BinF64 {
                    dst,
                    op: fbin,
                    lhs: parse_var_name(parts[1], line_no)?,
                    rhs: parse_var_name(parts[2], line_no)?,
                }
            } else if let Some(fun) = try_parse_unary_f64(op) {
                expect_argc(&parts, 2, line_no, &format!("{} %x", op))?;
                if dst_ty != Type::F64 {
                    return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, format!("{} produces `f64`", op), "Annotate destination as `:f64`.").with_expected_actual("f64", dst_ty.as_str()));
                }
                InstKind::UnaryF64 {
                    dst,
                    op: fun,
                    src: parse_var_name(parts[1], line_no)?,
                }
            } else if let Some(fcmp) = try_parse_cmp_f64(op) {
                expect_argc(&parts, 3, line_no, &format!("{} %a %b", op))?;
                if dst_ty != Type::Bool {
                    return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, format!("{} produces `bool`", op), "Annotate destination as `:bool`.").with_expected_actual("bool", dst_ty.as_str()));
                }
                InstKind::CmpF64 {
                    dst,
                    op: fcmp,
                    lhs: parse_var_name(parts[1], line_no)?,
                    rhs: parse_var_name(parts[2], line_no)?,
                }
            } else if let Some(bin) = try_parse_bin_i64(op) {
                expect_argc(&parts, 3, line_no, &format!("{} %a %b", op))?;
                if dst_ty != Type::I64 {
                    return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, format!("{} produces `i64`", op), "Annotate destination as `:i64`.").with_expected_actual("i64", dst_ty.as_str()));
                }
                InstKind::BinI64 {
                    dst,
                    op: bin,
                    lhs: parse_var_name(parts[1], line_no)?,
                    rhs: parse_var_name(parts[2], line_no)?,
                }
            } else if let Ok(cmp) = parse_cmp_op(op, line_no) {
                expect_argc(&parts, 3, line_no, &format!("{} %a %b", op))?;
                if dst_ty != Type::Bool {
                    return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, format!("{} produces `bool`", op), "Annotate destination as `:bool`.").with_expected_actual("bool", dst_ty.as_str()));
                }
                InstKind::CmpI64 {
                    dst,
                    op: cmp,
                    lhs: parse_var_name(parts[1], line_no)?,
                    rhs: parse_var_name(parts[2], line_no)?,
                }
            } else if is_void_opcode(op) {
                return Err(Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    format!("`{}` is a void instruction and does not produce a value", op),
                    format!("Omit `{} =` and write `{}` as a standalone statement.", lhs, rhs),
                ));
            } else {
                return Err(Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    format!("unknown opcode `{}`", op),
                    "Use typed opcodes: const.i64, add.i64, sub.i64, mul.i64, div.i64, rem.i64, neg.i64, and.i64, or.i64, xor.i64, shl.i64, shr.i64, eq/ne/lt/le/gt/ge.i64, const/not/and/or.bool, select.i64, call.",
                ));
            }
        }
    };

    Ok(Inst { line: line_no, kind })
}

fn is_void_opcode(op: &str) -> bool {
    matches!(
        op,
        "io.write_nl"
            | "io.write_str"
            | "io.write_buf"
            | "io.write_i64"
            | "io.err_str"
            | "io.err_buf"
            | "mem.free"
            | "mem.store.u8"
            | "mem.store.u16"
            | "mem.store.u32"
            | "mem.store.i64"
            | "mem.store.f32"
            | "mem.store.f64"
            | "v128.store"
            | "field.store"
            | "field.elem_store"
            | "atomic.fence"
            | "atomic.store.i64"
            | "os.close"
            | "call.void"
            | "call.sret"
            | "call.ptr.void"
            | "call.ptr.sret"
    )
}
