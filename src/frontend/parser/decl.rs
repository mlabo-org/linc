use crate::ir::*;

use super::strip_comment;
use super::func::{parse_abi_param, parse_abi_param_list};
use super::lex::{is_ident, is_sym_ref, parse_abi_type, parse_quoted_str, parse_value_lit, split_first_word};

pub(super) fn parse_struct(
    lines: &[&str],
    start_idx: usize,
    is_pub: bool,
) -> (Result<StructDecl, Vec<Diagnostic>>, usize) {
    let mut diags = Vec::new();
    let header_line = start_idx + 1;
    let raw_hdr = strip_comment(lines[start_idx]).trim();
    let hdr_no_pub = if is_pub {
        raw_hdr.strip_prefix("pub ").unwrap_or(raw_hdr).trim_start()
    } else {
        raw_hdr
    };
    let rest = hdr_no_pub.strip_prefix("struct ").unwrap_or("").trim();
    let name = match rest.strip_prefix('@') {
        Some(n) if is_ident(n) => n.to_string(),
        _ => {
            diags.push(Diagnostic::new(
                "E_PARSE",
                header_line,
                format!("invalid struct header `{}`", raw_hdr),
                "Use `struct @Name` followed by indented `field:type` lines and `end`.",
            ));
            "invalid".to_string()
        }
    };

    let mut fields = Vec::new();
    let mut i = start_idx + 1;
    let mut found_end = false;

    while i < lines.len() {
        let line_no = i + 1;
        let line = strip_comment(lines[i]).trim();
        if line.is_empty() {
            i += 1;
            continue;
        }
        if line == "end" {
            found_end = true;
            i += 1;
            break;
        }
        if let Some((fname, fty)) = line.split_once(':') {
            let fname = fname.trim();
            let fty = fty.trim();
            if !is_ident(fname) {
                diags.push(Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    format!("invalid struct field name `{}`", fname),
                    "Use `field_name:type` (e.g. `x:f64`, `flags:u32`, `origin:@CGPoint`).",
                ));
            } else {
                match parse_field_type(fty, line_no) {
                    Ok(ty) => fields.push(StructField {
                        line: line_no,
                        name: fname.to_string(),
                        ty,
                    }),
                    Err(d) => diags.push(d),
                }
            }
        } else {
            diags.push(Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("invalid struct field declaration `{}`", line),
                "Use `field_name:type` inside `struct @Name ... end`.",
            ));
        }
        i += 1;
    }

    if !found_end {
        diags.push(Diagnostic::new(
            "E_PARSE",
            header_line,
            format!("unterminated struct `@{}` (missing `end`)", name),
            "Close every `struct` declaration with a top-level `end` line.",
        ));
    }

    if diags.is_empty() {
        (
            Ok(StructDecl {
                file_id: 0,
                line: header_line,
                is_pub,
                name,
                fields,
            }),
            i,
        )
    } else {
        (Err(diags), i)
    }
}

fn parse_field_type(s: &str, line_no: usize) -> Result<FieldType, Diagnostic> {
    if let Some(open) = s.find('[') {
        if !s.ends_with(']') {
            return Err(Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("malformed array field type `{}`", s),
                "Use `<elem_type>[<positive_len>]`, e.g. `u8[8]`, `f64[16]`, or `@Node[4]`.",
            ));
        }
        let elem_str = &s[..open];
        let len_str = &s[open + 1..s.len() - 1];
        if elem_str.contains('[') || len_str.contains('[') || len_str.contains(']') {
            return Err(Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("nested array field type `{}` is not supported", s),
                "Use a single-dimension array field `<elem_type>[N]` or wrap the inner array in a nested `struct`.",
            ));
        }
        let len: usize = len_str.parse().map_err(|_| {
            Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("invalid array length `{}` in `{}`", len_str, s),
                "Specify a positive integer array length such as `u8[8]`.",
            )
        })?;
        if len == 0 {
            return Err(Diagnostic::new(
                "E_ARRAY_LEN",
                line_no,
                format!("array field length must be >= 1 in `{}`", s),
                "Specify a positive integer array length such as `u8[8]`.",
            ));
        }
        let elem = parse_field_type(elem_str, line_no)?;
        return Ok(FieldType::Array(Box::new(elem), len));
    }
    match s {
        "i8" => Ok(FieldType::I8),
        "u8" => Ok(FieldType::U8),
        "i16" => Ok(FieldType::I16),
        "u16" => Ok(FieldType::U16),
        "i32" => Ok(FieldType::I32),
        "u32" => Ok(FieldType::U32),
        "i64" => Ok(FieldType::I64),
        "f32" => Ok(FieldType::F32),
        "f64" => Ok(FieldType::F64),
        "bool" => Ok(FieldType::Bool),
        "v128" => Ok(FieldType::V128),
        _ => {
            if let Some(sname) = s.strip_prefix('@') {
                if is_sym_ref(sname) {
                    return Ok(FieldType::Struct(sname.to_string()));
                }
            }
            Err(Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("unknown struct field type `{}`", s),
                "Valid struct field types are `i8`, `u8`, `i16`, `u16`, `i32`, `u32`, `i64`, `f32`, `f64`, `bool`, `v128`, `@StructName`, or `<type>[N]`.",
            ))
        }
    }
}

pub(super) fn parse_static_decl(line: &str, line_no: usize, is_pub: bool) -> Result<StaticDecl, Diagnostic> {
    // static @name:bytes[N]
    let rest = line.strip_prefix("static ").unwrap().trim();
    let (lhs, rhs) = rest.split_once(':').ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("invalid static declaration `{}`", line),
            "Use `static @name:bytes[N]`.",
        )
    })?;
    let name = lhs.trim().strip_prefix('@').ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("static buffer name `{}` must start with `@`", lhs.trim()),
            "Use `static @name:bytes[N]`.",
        )
    })?;
    if !is_ident(name) {
        return Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("invalid static identifier `{}`", name),
            "Identifiers must match [A-Za-z_][A-Za-z0-9_]*.",
        ));
    }
    let inner = rhs
        .trim()
        .strip_prefix("bytes[")
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| {
            Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("invalid static buffer type `{}`", rhs.trim()),
                "Use `bytes[N]` where N is a positive byte size, e.g. `static @buf:bytes[4096]`.",
            )
        })?;
    let size = inner.trim().parse::<usize>().map_err(|_| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("invalid static byte size `{}`", inner.trim()),
            "Use a positive decimal byte count inside `bytes[N]`.",
        )
    })?;
    Ok(StaticDecl {
        file_id: 0,
        line: line_no,
        is_pub,
        name: name.to_string(),
        size,
    })
}

pub(super) enum ExternItem {
    Fn(ExternFn),
    Static(ExternStatic),
}

pub(super) fn parse_fn_type_decl(line: &str, line_no: usize, is_pub: bool) -> Result<FnTypeDecl, Diagnostic> {
    // fn.type @Sig = (%p:abi_ty, ...) -> ret_abi eff[pure|io]
    let rest = line.strip_prefix("fn.type ").unwrap().trim();
    let (lhs, rhs) = rest.split_once('=').ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("missing `=` in `fn.type` declaration `{}`", line),
            "Use `fn.type @Name = (%a:i64) -> i64 eff[io]`.",
        )
    })?;
    let name = lhs
        .trim()
        .strip_prefix('@')
        .filter(|s| is_ident(s))
        .ok_or_else(|| {
            Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("invalid `fn.type` name `{}`", lhs.trim()),
                "Prefix function type names with `@`, e.g. `fn.type @DrawCb = (...) -> void eff[io]`.",
            )
        })?;
    let rhs = rhs.trim();
    let (before_arrow, after_arrow) = rhs.split_once("->").ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            "missing `-> <ret_ty> eff[...]` in `fn.type` declaration",
            "Use `fn.type @Sig = (%p:ty, ...) -> ret eff[pure|io]`.",
        )
    })?;
    let before_arrow = before_arrow.trim();
    if !(before_arrow.starts_with('(') && before_arrow.ends_with(')')) {
        return Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            "expected `(%p:ty, ...)` parameter list in `fn.type`",
            "Wrap parameters in parentheses: `fn.type @Sig = (%a:i64) -> i64 eff[io]`.",
        ));
    }
    let params = parse_abi_param_list(&before_arrow[1..before_arrow.len() - 1], line_no)?;
    let (ret_str, eff_part) = split_first_word(after_arrow.trim()).ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            "missing return type or effect in `fn.type`",
            "Specify `-> <type> eff[pure|io]`.",
        )
    })?;
    let ret_abi = parse_abi_type(ret_str, line_no)?;
    let ret_ty = ret_abi.ssa_type();
    let eff_str = eff_part.trim();
    let effect = match eff_str {
        "eff[pure]" => Effect::Pure,
        "eff[io]" => Effect::Io,
        _ => {
            return Err(Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("invalid effect declaration `{}` in `fn.type`", eff_str),
                "Explicitly declare `eff[pure]` or `eff[io]` on every `fn.type`.",
            ));
        }
    };
    Ok(FnTypeDecl {
        file_id: 0,
        line: line_no,
        is_pub,
        name: name.to_string(),
        params,
        ret_ty,
        ret_abi,
        effect,
    })
}

pub(super) fn parse_extern_decl(line: &str, line_no: usize, is_pub: bool) -> Result<ExternItem, Diagnostic> {
    // extern [weak] "<dylib>" fn @name(%p:abi_ty, ...) -> ret_abi [as "<symbol>"]
    // extern [weak] "<dylib>" static @Name:<abi_ty> [as "<symbol>"]
    let rest = line.strip_prefix("extern ").unwrap().trim();
    let (is_weak, rest) = if let Some(after_weak) = rest
        .strip_prefix("weak")
        .filter(|s| s.is_empty() || s.starts_with(char::is_whitespace))
    {
        (true, after_weak.trim())
    } else {
        (false, rest)
    };
    if !rest.starts_with('"') {
        let kw = if is_weak { "extern weak" } else { "extern" };
        return Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("expected quoted dylib path after `{}`", kw),
            "Use `extern [weak] \"/usr/lib/libSystem.B.dylib\" fn @name(...) -> ret` or `extern [weak] \"...\" static @Sym:i64`.",
        ));
    }
    let after_open = &rest[1..];
    let mut end_quote = None;
    let mut esc = false;
    for (idx, ch) in after_open.char_indices() {
        if esc {
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == '"' {
            end_quote = Some(idx);
            break;
        }
    }
    let q_idx = end_quote.ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            "unterminated dylib path string in `extern` declaration",
            "Close the dylib path with `\"`.",
        )
    })?;
    let dylib = parse_quoted_str(&rest[..=q_idx + 1], line_no)?;
    if dylib.is_empty() {
        return Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            "empty dylib path in `extern` declaration",
            "Provide an absolute macOS dylib or framework path, e.g. \"/usr/lib/libSystem.B.dylib\".",
        ));
    }
    let rest = rest[q_idx + 2..].trim();
    if let Some(static_rest) = rest.strip_prefix("static ") {
        let static_rest = static_rest.trim();
        let (decl_part, symbol_opt) = if let Some((lhs_part, sym_part)) = static_rest.split_once(" as ") {
            let sym = parse_quoted_str(sym_part.trim(), line_no)?;
            if sym.is_empty() {
                return Err(Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    "empty Mach-O symbol alias in `extern static` declaration",
                    "Use e.g. `as \"_kSecClass\"`.",
                ));
            }
            (lhs_part.trim(), Some(sym))
        } else {
            (static_rest, None)
        };
        let (name_raw, ty_raw) = decl_part.split_once(':').ok_or_else(|| {
            Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("invalid `extern static` declaration `{}`", decl_part),
                "Use `extern \"<dylib>\" static @Name:<type> [as \"<symbol>\"]`.",
            )
        })?;
        let name = name_raw
            .trim()
            .strip_prefix('@')
            .filter(|s| is_ident(s))
            .ok_or_else(|| {
                Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    format!("invalid `extern static` name `{}`", name_raw.trim()),
                    "Prefix extern static names with `@`, e.g. `@kSecClass`.",
                )
            })?;
        let ty = parse_abi_type(ty_raw.trim(), line_no)?;
        if ty == AbiType::Void {
            return Err(Diagnostic::new(
                "E_TYPE_MISMATCH",
                line_no,
                "`extern static` cannot have type `void`",
                "Use a concrete type such as `i64`.",
            ));
        }
        let symbol = symbol_opt.unwrap_or_else(|| format!("_{}", name));
        return Ok(ExternItem::Static(ExternStatic {
            file_id: 0,
            line: line_no,
            is_pub,
            is_weak,
            dylib,
            name: name.to_string(),
            symbol,
            ty,
        }));
    }

    let rest = rest
        .strip_prefix("fn ")
        .ok_or_else(|| {
            Diagnostic::new(
                "E_PARSE",
                line_no,
                "expected `fn` or `static` after dylib path in `extern` declaration",
                "Use `extern \"<dylib>\" fn @name(...) -> ret` or `extern \"<dylib>\" static @Sym:i64`.",
            )
        })?
        .trim();

    let (before_arrow, after_arrow) = rest.split_once("->").ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            "missing `-> <ret_ty>` in `extern` declaration",
            "Specify explicit return type: `-> i64`, `-> i32`, `-> f32`, `-> f64`, `-> bool`, `-> v128`, `-> val(@Struct)`, or `-> void`.",
        )
    })?;
    let before_arrow = before_arrow.trim();
    let lp = before_arrow.find('(').ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, "missing `(` in `extern` parameter list", "Use `fn @name(%a:i64) -> i64`.")
    })?;
    if !before_arrow.ends_with(')') {
        return Err(Diagnostic::new("E_PARSE", line_no, "missing `)` in `extern` parameter list", "Close parameter list with `)`."));
    }
    let name = before_arrow[..lp].trim().strip_prefix('@').filter(|s| is_ident(s)).ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, "invalid `extern` function name", "Prefix function name with `@`, e.g. `@strlen`.")
    })?;
    let (params, is_variadic) = parse_extern_param_list(&before_arrow[lp + 1..before_arrow.len() - 1], line_no)?;

    let after_arrow = after_arrow.trim();
    let (ret_tok, symbol) = if let Some((rt_part, sym_part)) = after_arrow.split_once(" as ") {
        let sym = parse_quoted_str(sym_part.trim(), line_no)?;
        if sym.is_empty() {
            return Err(Diagnostic::new(
                "E_PARSE",
                line_no,
                "empty Mach-O symbol alias in `extern` declaration",
                "Use e.g. `as \"_objc_msgSend\"`.",
            ));
        }
        (rt_part.trim(), sym)
    } else {
        (after_arrow, format!("_{}", name))
    };
    let ret_abi = parse_abi_type(ret_tok, line_no)?;
    let ret_ty = ret_abi.ssa_type();

    Ok(ExternItem::Fn(ExternFn {
        file_id: 0,
        line: line_no,
        is_pub,
        is_weak,
        dylib,
        name: name.to_string(),
        symbol,
        params,
        is_variadic,
        ret_ty,
        ret_abi,
    }))
}

pub(super) fn parse_str_const(line: &str, line_no: usize, is_pub: bool) -> Result<StrConst, Diagnostic> {
    // const @name:str = "..."
    let rest = line.strip_prefix("const ").unwrap().trim();
    let eq_pos = rest.find('=').ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            "missing `=` in string constant",
            "Use `const @label:str = \"text\"`.",
        )
    })?;
    let lhs = rest[..eq_pos].trim();
    let rhs = rest[eq_pos + 1..].trim();

    let name = lhs
        .strip_prefix('@')
        .and_then(|s| s.strip_suffix(":str"))
        .ok_or_else(|| {
            let hint = if let Some((_, ty)) = lhs.split_once(':') {
                let ty = ty.trim();
                if matches!(ty, "i64" | "f32" | "f64" | "bool") {
                    format!(
                        "Top-level `const` only supports `:str`. Define `{}` constants inside a function with `const.{} <value>`.",
                        ty, ty
                    )
                } else {
                    "Use `@name:str` on the left-hand side of `=`.".to_string()
                }
            } else {
                "Use `@name:str` on the left-hand side of `=`.".to_string()
            };
            Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("invalid string constant header `{}`", lhs),
                hint,
            )
        })?;
    if !is_ident(name) {
        return Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("invalid constant identifier `{}`", name),
            "Identifiers must match [A-Za-z_][A-Za-z0-9_]*.",
        ));
    }
    let val = parse_quoted_str(rhs, line_no)?;
    Ok(StrConst {
        file_id: 0,
        line: line_no,
        is_pub,
        name: name.to_string(),
        value: val,
    })
}

pub(super) fn parse_test_case(line: &str, line_no: usize) -> Result<TestCase, Diagnostic> {
    // test <name> call @<fn>(<lit>, ...) == <expected>
    let rest = line.strip_prefix("test ").unwrap().trim();
    let (name, rest) = split_first_word(rest).ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            "missing test name",
            "Use `test <name> call @fn(args...) == <expected>`.",
        )
    })?;
    let rest = rest.strip_prefix("call ").ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            "expected `call` after test name",
            "Use `test <name> call @fn(args...) == <expected>`.",
        )
    })?.trim();

    let eq_pos = rest.find("==").ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            "missing `==` in test assertion",
            "Use `test <name> call @fn(args...) == <expected>`.",
        )
    })?;
    let call_part = rest[..eq_pos].trim();
    let exp_part = rest[eq_pos + 2..].trim();

    let lp = call_part.find('(').ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            "missing `(` in test call",
            "Use `@fn(arg1, arg2)`.",
        )
    })?;
    if !call_part.ends_with(')') {
        return Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            "missing `)` in test call",
            "Close argument list with `)`.",
        ));
    }
    let callee = call_part[..lp].trim().strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            "function name in test must be `@name` or `@alias::name`",
            "Prefix callee with `@`, e.g. `@fib(10)` or `@geom::dot(1, 2)`.",
        )
    })?;
    let args_raw = call_part[lp + 1..call_part.len() - 1].trim();
    let mut args = Vec::new();
    if !args_raw.is_empty() {
        for part in args_raw.split(',') {
            args.push(parse_value_lit(part.trim(), line_no)?);
        }
    }
    let expected = parse_value_lit(exp_part, line_no)?;
    Ok(TestCase {
        file_id: 0,
        line: line_no,
        name: name.to_string(),
        callee: callee.to_string(),
        args,
        expected,
    })
}

fn parse_extern_param_list(raw: &str, line_no: usize) -> Result<(Vec<Param>, bool), Diagnostic> {
    let mut out = Vec::new();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok((out, false));
    }
    let items: Vec<&str> = raw.split(',').map(str::trim).collect();
    let mut is_variadic = false;
    for (idx, item) in items.iter().enumerate() {
        if *item == "..." {
            if idx + 1 != items.len() {
                return Err(Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    "`...` variadic marker must be the final parameter",
                    "Move `...` to the end of the `extern fn` parameter list.",
                ));
            }
            if out.is_empty() {
                return Err(Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    "variadic `extern fn` requires at least one fixed parameter before `...`",
                    "Declare at least one named fixed parameter before `...`, e.g. `(%fmt:i64, ...)`.",
                ));
            }
            is_variadic = true;
        } else {
            out.push(parse_abi_param(item, line_no)?);
        }
    }
    Ok((out, is_variadic))
}
