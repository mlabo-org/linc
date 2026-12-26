use crate::ir::*;

pub(super) fn parse_struct_field_ref(tok: &str, line_no: usize) -> Result<(String, String), Diagnostic> {
    let rest = tok.strip_prefix('@').ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("expected `@Struct.field`, got `{}`", tok),
            "Prefix struct field references with `@`, e.g. `@Vec3.x`.",
        )
    })?;
    let (sname, fname) = rest.split_once('.').ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("expected `@Struct.field`, got `{}`", tok),
            "Specify both struct and field separated by `.`, e.g. `@Vec3.x`.",
        )
    })?;
    if !is_sym_ref(sname) || !is_ident(fname) {
        return Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("invalid struct field reference `{}`", tok),
            "Use valid identifiers for both struct and field names, e.g. `@Vec3.x` or `@cg::CGRect.origin`.",
        ));
    }
    Ok((sname.to_string(), fname.to_string()))
}

pub(super) fn parse_quoted_str(s: &str, line_no: usize) -> Result<String, Diagnostic> {
    if !(s.starts_with('"') && s.ends_with('"') && s.len() >= 2) {
        return Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            "expected double-quoted string literal",
            "Wrap string literals in double quotes, e.g. \"hello\".",
        ));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    return Err(Diagnostic::new(
                        "E_PARSE",
                        line_no,
                        format!("unknown escape sequence `\\{}`", other),
                        "Supported escapes are \\n, \\r, \\t, \\\", \\\\.",
                    ));
                }
                None => {
                    return Err(Diagnostic::new(
                        "E_PARSE",
                        line_no,
                        "trailing backslash in string literal",
                        "Escape backslashes as `\\\\`.",
                    ));
                }
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

pub(super) fn parse_call_expr(s: &str, line_no: usize) -> Result<(String, Vec<String>), Diagnostic> {
    let lp = s.find('(').ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, "missing `(` in call", "Use `call @fn(%a, %b)`.")
    })?;
    if !s.ends_with(')') {
        return Err(Diagnostic::new("E_PARSE", line_no, "missing `)` in call", "Close argument list with `)`."));
    }
    let callee = s[..lp].trim().strip_prefix('@').ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, "callee must start with `@`", "Use `@fn_name(...)`.")
    })?;
    if !is_sym_ref(callee) {
        return Err(Diagnostic::new("E_PARSE", line_no, format!("invalid callee `{}`", callee), "Use `@name` or `@alias::name`.")) ;
    }
    let inner = s[lp + 1..s.len() - 1].trim();
    let mut args = Vec::new();
    if !inner.is_empty() {
        for part in inner.split(',') {
            args.push(parse_var_name(part.trim(), line_no)?);
        }
    }
    Ok((callee.to_string(), args))
}

pub(super) fn parse_optional_sig_call_ptr(
    s: &str,
    line_no: usize,
) -> Result<(Option<String>, String, Vec<String>), Diagnostic> {
    if s.starts_with('@') {
        let (sig_tok, rest) = split_first_word(s).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, "incomplete typed `call.ptr`", "Use `call.ptr @Sig %fp(%args...)`.")
        })?;
        let sig = sig_tok.strip_prefix('@').filter(|t| is_sym_ref(t)).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, format!("invalid fn.type `{}`", sig_tok), "Use `call.ptr @Sig %fp(%args...)`.")
        })?;
        let (callee_ptr, args) = parse_call_ptr_expr(rest.trim(), line_no)?;
        Ok((Some(sig.to_string()), callee_ptr, args))
    } else {
        let (callee_ptr, args) = parse_call_ptr_expr(s, line_no)?;
        Ok((None, callee_ptr, args))
    }
}

pub(super) fn parse_call_ptr_expr(s: &str, line_no: usize) -> Result<(String, Vec<String>), Diagnostic> {
    let lp = s.find('(').ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, "missing `(` in call.ptr", "Use `call.ptr %fp(%a, %b)`.")
    })?;
    if !s.ends_with(')') {
        return Err(Diagnostic::new("E_PARSE", line_no, "missing `)` in call.ptr", "Close argument list with `)`."));
    }
    let callee_ptr = parse_var_name(s[..lp].trim(), line_no)?;
    let inner = s[lp + 1..s.len() - 1].trim();
    let mut args = Vec::new();
    if !inner.is_empty() {
        for part in inner.split(',') {
            args.push(parse_var_name(part.trim(), line_no)?);
        }
    }
    Ok((callee_ptr, args))
}

pub(super) fn try_parse_bin_f32(s: &str) -> Option<BinOpF32> {
    match s {
        "add.f32" => Some(BinOpF32::Add),
        "sub.f32" => Some(BinOpF32::Sub),
        "mul.f32" => Some(BinOpF32::Mul),
        "div.f32" => Some(BinOpF32::Div),
        _ => None,
    }
}

pub(super) fn try_parse_unary_f32(s: &str) -> Option<UnaryOpF32> {
    match s {
        "neg.f32" => Some(UnaryOpF32::Neg),
        "abs.f32" => Some(UnaryOpF32::Abs),
        "sqrt.f32" => Some(UnaryOpF32::Sqrt),
        _ => None,
    }
}

pub(super) fn try_parse_cmp_f32(s: &str) -> Option<CmpOpF32> {
    match s {
        "eq.f32" => Some(CmpOpF32::Eq),
        "ne.f32" => Some(CmpOpF32::Ne),
        "lt.f32" => Some(CmpOpF32::Lt),
        "le.f32" => Some(CmpOpF32::Le),
        "gt.f32" => Some(CmpOpF32::Gt),
        "ge.f32" => Some(CmpOpF32::Ge),
        _ => None,
    }
}

pub(super) fn try_parse_bin_f64(s: &str) -> Option<BinOpF64> {
    match s {
        "add.f64" => Some(BinOpF64::Add),
        "sub.f64" => Some(BinOpF64::Sub),
        "mul.f64" => Some(BinOpF64::Mul),
        "div.f64" => Some(BinOpF64::Div),
        _ => None,
    }
}

pub(super) fn try_parse_unary_f64(s: &str) -> Option<UnaryOpF64> {
    match s {
        "neg.f64" => Some(UnaryOpF64::Neg),
        "abs.f64" => Some(UnaryOpF64::Abs),
        "sqrt.f64" => Some(UnaryOpF64::Sqrt),
        _ => None,
    }
}

pub(super) fn try_parse_cmp_f64(s: &str) -> Option<CmpOpF64> {
    match s {
        "eq.f64" => Some(CmpOpF64::Eq),
        "ne.f64" => Some(CmpOpF64::Ne),
        "lt.f64" => Some(CmpOpF64::Lt),
        "le.f64" => Some(CmpOpF64::Le),
        "gt.f64" => Some(CmpOpF64::Gt),
        "ge.f64" => Some(CmpOpF64::Ge),
        _ => None,
    }
}

pub(super) fn try_parse_v128_bin(s: &str) -> Option<V128BinOp> {
    match s {
        "v128.add.u8" => Some(V128BinOp::AddU8),
        "v128.sub.u8" => Some(V128BinOp::SubU8),
        "v128.cmpeq.u8" => Some(V128BinOp::CmpEqU8),
        "v128.cmpgt.u8" => Some(V128BinOp::CmpGtU8),
        "v128.add.i64" => Some(V128BinOp::AddI64),
        "v128.sub.i64" => Some(V128BinOp::SubI64),
        "v128.and" => Some(V128BinOp::And),
        "v128.or" => Some(V128BinOp::Or),
        "v128.xor" => Some(V128BinOp::Xor),
        _ => None,
    }
}

pub(super) fn try_parse_v128_to_i64(s: &str) -> Option<V128ToI64Op> {
    match s {
        "v128.sum.u8" => Some(V128ToI64Op::SumU8),
        "v128.umaxv.u8" => Some(V128ToI64Op::UmaxvU8),
        "v128.shrn4.i64" => Some(V128ToI64Op::Shrn4),
        "v128.low.i64" => Some(V128ToI64Op::LowI64),
        "v128.high.i64" => Some(V128ToI64Op::HighI64),
        _ => None,
    }
}

pub(super) fn try_parse_bin_i64(s: &str) -> Option<BinOpI64> {
    match s {
        "add.i64" => Some(BinOpI64::Add),
        "sub.i64" => Some(BinOpI64::Sub),
        "mul.i64" => Some(BinOpI64::Mul),
        "div.i64" => Some(BinOpI64::Div),
        "rem.i64" => Some(BinOpI64::Rem),
        "and.i64" => Some(BinOpI64::And),
        "or.i64" => Some(BinOpI64::Or),
        "xor.i64" => Some(BinOpI64::Xor),
        "shl.i64" => Some(BinOpI64::Shl),
        "shr.i64" => Some(BinOpI64::Shr),
        "ushr.i64" => Some(BinOpI64::UShr),
        _ => None,
    }
}

pub(super) fn parse_cmp_op(s: &str, line_no: usize) -> Result<CmpOpI64, Diagnostic> {
    match s {
        "eq.i64" => Ok(CmpOpI64::Eq),
        "ne.i64" => Ok(CmpOpI64::Ne),
        "lt.i64" => Ok(CmpOpI64::Lt),
        "le.i64" => Ok(CmpOpI64::Le),
        "gt.i64" => Ok(CmpOpI64::Gt),
        "ge.i64" => Ok(CmpOpI64::Ge),
        _ => Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("unknown comparison opcode `{}`", s),
            "Use eq.i64, ne.i64, lt.i64, le.i64, gt.i64, or ge.i64.",
        )),
    }
}

pub(super) fn parse_type(s: &str, line_no: usize) -> Result<Type, Diagnostic> {
    match s {
        "i64" => Ok(Type::I64),
        "f32" => Ok(Type::F32),
        "f64" => Ok(Type::F64),
        "bool" => Ok(Type::Bool),
        "v128" => Ok(Type::V128),
        "void" => Ok(Type::Void),
        _ => {
            let hint = if let Some(st) = extract_ssa_struct_type_attempt(s) {
                format!(
                    "Supported SSA types are `i64`, `f32`, `f64`, `bool`, `v128`, and `void`. `val({st})` is a signature-only C/ObjC ABI annotation (`fn`, `extern fn`, `fn.type`), not an SSA register type: allocate `%p:i64 = stack.alloc.struct {st}` in `block @entry`, populate fields with `field.store`, and pass the `%p` (`i64`) pointer directly to `val({st})` parameters (for `-> val({st})` returns, use `call.sret {st} %p @fn(...)`).",
                    st = st
                )
            } else {
                "Supported SSA types are `i64`, `f32`, `f64`, `bool`, `v128`, and `void`.".to_string()
            };
            Err(Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("unknown type `{}`", s),
                hint,
            ))
        }
    }
}

fn extract_ssa_struct_type_attempt(s: &str) -> Option<String> {
    if let Some(inner) = s.strip_prefix("val(") {
        let inner = inner.strip_suffix(')').unwrap_or(inner).trim();
        if inner.is_empty() {
            return Some("@Struct".to_string());
        }
        if inner.starts_with('@') {
            return Some(inner.to_string());
        }
        return Some(format!("@{}", inner));
    }
    if s.starts_with('@') && s.len() > 1 {
        return Some(s.to_string());
    }
    None
}

pub(super) fn parse_abi_type(s: &str, line_no: usize) -> Result<AbiType, Diagnostic> {
    match s {
        "i8" => Ok(AbiType::I8),
        "u8" => Ok(AbiType::U8),
        "i16" => Ok(AbiType::I16),
        "u16" => Ok(AbiType::U16),
        "i32" => Ok(AbiType::I32),
        "u32" => Ok(AbiType::U32),
        "i64" => Ok(AbiType::I64),
        "u64" => Ok(AbiType::U64),
        "f32" => Ok(AbiType::F32),
        "f64" => Ok(AbiType::F64),
        "bool" => Ok(AbiType::Bool),
        "v128" => Ok(AbiType::V128),
        "void" => Ok(AbiType::Void),
        _ => {
            if let Some(inner) = s.strip_prefix("val(").and_then(|r| r.strip_suffix(')')) {
                if let Some(sname) = inner.trim().strip_prefix('@') {
                    if is_sym_ref(sname) {
                        return Ok(AbiType::ValStruct(sname.to_string()));
                    }
                }
            }
            Err(Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("unknown ABI type `{}`", s),
                "Supported ABI types are `i8`, `u8`, `i16`, `u16`, `i32`, `u32`, `i64`, `u64`, `f32`, `f64`, `bool`, `v128`, `val(@Struct)`, and `void`.",
            ))
        }
    }
}

pub(super) fn parse_value_lit(s: &str, line_no: usize) -> Result<ValueLit, Diagnostic> {
    if s == "true" {
        Ok(ValueLit::Bool(true))
    } else if s == "false" {
        Ok(ValueLit::Bool(false))
    } else if let Ok(n) = s.parse::<i64>() {
        Ok(ValueLit::I64(n))
    } else {
        Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("invalid literal `{}`", s),
            "Use an i64 integer or `true`/`false`.",
        ))
    }
}

pub(super) fn parse_var_name(s: &str, line_no: usize) -> Result<String, Diagnostic> {
    let v = s.strip_prefix('%').ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("expected SSA variable starting with `%`, got `{}`", s),
            "Prefix all SSA value names with `%` (no inline numeric literals in instructions; bind with `const.i64` first).",
        )
    })?;
    if !is_ident(v) {
        return Err(Diagnostic::new("E_PARSE", line_no, format!("invalid variable name `{}`", s), "Use `%[A-Za-z_][A-Za-z0-9_]*`.")) ;
    }
    Ok(v.to_string())
}

pub(super) fn expect_argc(parts: &[&str], expected: usize, line_no: usize, usage: &str) -> Result<(), Diagnostic> {
    if parts.len() != expected {
        Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("wrong operand count for `{}`", parts[0]),
            format!("Expected syntax: `{}`.", usage),
        )
        .with_expected_actual(format!("{} tokens", expected), format!("{} tokens", parts.len())))
    } else {
        Ok(())
    }
}

pub(super) fn split_first_word(s: &str) -> Option<(&str, &str)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    match s.find(char::is_whitespace) {
        Some(idx) => Some((&s[..idx], s[idx..].trim_start())),
        None => Some((s, "")),
    }
}

pub(super) fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(super) fn is_sym_ref(s: &str) -> bool {
    if let Some((alias, sym)) = s.split_once("::") {
        is_ident(alias) && is_ident(sym)
    } else {
        is_ident(s)
    }
}
