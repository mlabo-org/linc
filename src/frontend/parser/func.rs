use crate::ir::*;

use super::strip_comment;
use super::inst_void::parse_inst;
use super::lex::{is_ident, is_sym_ref, parse_abi_type, parse_cmp_op, parse_type, parse_var_name, split_first_word};

pub(super) fn parse_function(
    lines: &[&str],
    start: usize,
    is_pub: bool,
) -> (Result<Function, Vec<Diagnostic>>, usize) {
    let mut diags = Vec::new();
    let header_line_no = start + 1;
    let raw_header = strip_comment(lines[start]).trim();
    let header = if is_pub {
        raw_header.strip_prefix("pub ").unwrap_or(raw_header).trim_start()
    } else {
        raw_header
    };

    // fn @name(%a:i64, %b:bool) -> i64 eff[pure]
    let parsed_header = parse_fn_header(header, header_line_no);
    let (name, params, ret_ty, ret_abi, effect) = match parsed_header {
        Ok(v) => v,
        Err(d) => {
            diags.push(d);
            // Skip until `end`
            let mut k = start + 1;
            while k < lines.len() {
                if strip_comment(lines[k]).trim() == "end" {
                    return (Err(diags), k + 1);
                }
                k += 1;
            }
            return (Err(diags), lines.len());
        }
    };

    let mut pre = Vec::new();
    let mut post = Vec::new();
    let mut blocks: Vec<Block> = Vec::new();
    let mut current_block: Option<Block> = None;

    let mut i = start + 1;
    let mut found_end = false;
    while i < lines.len() {
        let line_no = i + 1;
        let raw = strip_comment(lines[i]).trim();
        if raw.is_empty() {
            i += 1;
            continue;
        }
        if raw == "end" {
            found_end = true;
            i += 1;
            break;
        }
        if let Some(rest) = raw.strip_prefix("pre ") {
            if current_block.is_some() {
                diags.push(Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    "`pre` contract must appear before any `block`",
                    "Move `pre` lines directly beneath the `fn` header.",
                ));
            } else {
                match parse_contract(rest.trim(), line_no) {
                    Ok(c) => pre.push(c),
                    Err(d) => diags.push(d),
                }
            }
        } else if let Some(rest) = raw.strip_prefix("post ") {
            if current_block.is_some() {
                diags.push(Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    "`post` contract must appear before any `block`",
                    "Move `post` lines directly beneath the `fn` header.",
                ));
            } else {
                match parse_contract(rest.trim(), line_no) {
                    Ok(c) => post.push(c),
                    Err(d) => diags.push(d),
                }
            }
        } else if raw.starts_with("block ") {
            if let Some(b) = current_block.take() {
                blocks.push(b);
            }
            match parse_block_header(raw, line_no) {
                Ok(b) => current_block = Some(b),
                Err(d) => diags.push(d),
            }
        } else if let Some(ref mut blk) = current_block {
            if blk.term.is_some() {
                diags.push(Diagnostic::new(
                    "E_DEAD_AFTER_TERM",
                    line_no,
                    format!("instruction `{}` appears after block terminator", raw),
                    "Start a new `block @label` or remove unreachable instructions after terminator.",
                ));
            } else if is_terminator_line(raw) {
                match parse_terminator(raw, line_no) {
                    Ok(t) => blk.term = Some(t),
                    Err(d) => diags.push(d),
                }
            } else {
                match parse_inst(raw, line_no) {
                    Ok(inst) => blk.insts.push(inst),
                    Err(d) => diags.push(d),
                }
            }
        } else {
            diags.push(Diagnostic::new(
                "E_PARSE",
                line_no,
                format!("instruction `{}` outside of any block", raw),
                "Start the function body with `block @entry`.",
            ));
        }
        i += 1;
    }

    if let Some(b) = current_block.take() {
        blocks.push(b);
    }

    if !found_end {
        diags.push(Diagnostic::new(
            "E_PARSE",
            header_line_no,
            format!("function `@{}` is missing closing `end`", name),
            "Terminate every function definition with `end` on its own line.",
        ));
    }

    if diags.is_empty() {
        (
            Ok(Function {
                file_id: 0,
                line: header_line_no,
                is_pub,
                name,
                display_name: None,
                is_interface_stub: false,
                params,
                ret_ty,
                ret_abi,
                effect,
                pre,
                post,
                blocks,
            }),
            i,
        )
    } else {
        (Err(diags), i)
    }
}

fn parse_fn_header(
    line: &str,
    line_no: usize,
) -> Result<(String, Vec<Param>, Type, AbiType, Effect), Diagnostic> {
    let rest = line.strip_prefix("fn ").unwrap().trim();
    let (before_arrow, after_arrow) = rest.split_once("->").ok_or_else(|| {
        Diagnostic::new(
            "E_PARSE",
            line_no,
            "missing `-> <ret_type>` in fn header",
            "Specify explicit return type: `-> i64`, `-> f32`, `-> f64`, `-> bool`, `-> val(@Struct)`, or `-> void`.",
        )
    })?;
    let before_arrow = before_arrow.trim();
    let lp = before_arrow.find('(').ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, "missing `(` in fn header", "Use `fn @name(%p:i64) -> i64 eff[pure]`.")
    })?;
    if !before_arrow.ends_with(')') {
        return Err(Diagnostic::new("E_PARSE", line_no, "missing `)` in fn header", "Close parameter list with `)`."));
    }
    let name = before_arrow[..lp].trim().strip_prefix('@').ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, "function name must start with `@`", "Use `fn @name(...)`.")
    })?;
    if !is_ident(name) {
        return Err(Diagnostic::new("E_PARSE", line_no, format!("invalid function name `{}`", name), "Use [A-Za-z_][A-Za-z0-9_]*.")) ;
    }

    let params = parse_abi_param_list(before_arrow[lp + 1..before_arrow.len() - 1].trim(), line_no)?;
    let (ret_str, eff_part) = split_first_word(after_arrow.trim()).ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, "missing return type or effect in fn header", "Specify `-> <type> eff[pure|io]`.")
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
                format!("invalid effect declaration `{}`", eff_str),
                "Explicitly declare `eff[pure]` or `eff[io]` on every function.",
            ));
        }
    };
    Ok((name.to_string(), params, ret_ty, ret_abi, effect))
}

fn parse_block_header(line: &str, line_no: usize) -> Result<Block, Diagnostic> {
    let rest = line.strip_prefix("block ").unwrap().trim();
    let (label_raw, params) = if let Some(lp) = rest.find('(') {
        if !rest.ends_with(')') {
            return Err(Diagnostic::new("E_PARSE", line_no, "missing `)` in block parameter list", "Use `block @loop(%i:i64)`."));
        }
        let params = parse_block_param_list(rest[lp + 1..rest.len() - 1].trim(), line_no)?;
        (rest[..lp].trim(), params)
    } else {
        (rest, Vec::new())
    };
    let label = label_raw.strip_prefix('@').ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, "block label must start with `@`", "Use `block @entry` or `block @loop(%i:i64)`.")
    })?;
    if !is_ident(label) {
        return Err(Diagnostic::new("E_PARSE", line_no, format!("invalid block label `{}`", label), "Use [A-Za-z_][A-Za-z0-9_]*.")) ;
    }
    Ok(Block {
        line: line_no,
        label: label.to_string(),
        params,
        insts: Vec::new(),
        term: None,
    })
}

fn parse_block_param_list(raw: &str, line_no: usize) -> Result<Vec<Param>, Diagnostic> {
    let mut out = Vec::new();
    if raw.is_empty() {
        return Ok(out);
    }
    for item in raw.split(',') {
        let item = item.trim();
        let (v, ty_s) = item.split_once(':').ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, format!("parameter `{}` missing `:type`", item), "Write parameters as `%name:i64` or `%flag:bool`.")
        })?;
        let name = parse_var_name(v.trim(), line_no)?;
        let ty = parse_type(ty_s.trim(), line_no)?;
        if ty == Type::Void {
            return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "parameter cannot have type `void`", "Use `i64`, `f32`, `f64`, `bool`, or `v128` for block parameters."));
        }
        out.push(Param {
            name,
            ty,
            abi_ty: AbiType::from_ssa_type(ty),
        });
    }
    Ok(out)
}

pub(super) fn parse_abi_param(item: &str, line_no: usize) -> Result<Param, Diagnostic> {
    let (v, ty_s) = item.split_once(':').ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, format!("parameter `{}` missing `:type`", item), "Write parameters as `%name:i64`, `%n:i32`, `%r:val(@Struct)`, etc.")
    })?;
    let name = parse_var_name(v.trim(), line_no)?;
    let abi_ty = parse_abi_type(ty_s.trim(), line_no)?;
    if abi_ty == AbiType::Void {
        return Err(Diagnostic::new("E_TYPE_MISMATCH", line_no, "parameter cannot have type `void`", "Use a concrete scalar, vector, or `val(@Struct)` parameter type."));
    }
    let ty = abi_ty.ssa_type();
    Ok(Param { name, ty, abi_ty })
}

pub(super) fn parse_abi_param_list(raw: &str, line_no: usize) -> Result<Vec<Param>, Diagnostic> {
    let mut out = Vec::new();
    if raw.is_empty() {
        return Ok(out);
    }
    for item in raw.split(',') {
        out.push(parse_abi_param(item.trim(), line_no)?);
    }
    Ok(out)
}

fn parse_contract(rest: &str, line_no: usize) -> Result<Contract, Diagnostic> {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 3 {
        return Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            format!("invalid contract `{}`", rest),
            "Use `pre <cmp_op> <lhs> <rhs>` or `post <cmp_op> <lhs> <rhs>`, e.g. `pre ge.i64 %n 0`.",
        ));
    }
    let op = parse_cmp_op(parts[0], line_no)?;
    let lhs = parse_contract_atom(parts[1], line_no)?;
    let rhs = parse_contract_atom(parts[2], line_no)?;
    Ok(Contract { line: line_no, op, lhs, rhs })
}

fn parse_contract_atom(tok: &str, line_no: usize) -> Result<ContractAtom, Diagnostic> {
    if let Some(v) = tok.strip_prefix('%') {
        if !is_ident(v) {
            return Err(Diagnostic::new("E_PARSE", line_no, format!("invalid variable `{}`", tok), "Use `%name`."));
        }
        Ok(ContractAtom::Var(v.to_string()))
    } else if tok == "true" {
        Ok(ContractAtom::Bool(true))
    } else if tok == "false" {
        Ok(ContractAtom::Bool(false))
    } else if let Ok(n) = tok.parse::<i64>() {
        Ok(ContractAtom::Int(n))
    } else {
        Err(Diagnostic::new("E_PARSE", line_no, format!("invalid contract operand `{}`", tok), "Use `%var` or an i64 integer literal."))
    }
}

fn is_terminator_line(line: &str) -> bool {
    line.starts_with("ret.") || line.starts_with("br ") || line.starts_with("cbr ")
}

fn parse_terminator(line: &str, line_no: usize) -> Result<Terminator, Diagnostic> {
    if line == "ret.void" {
        return Ok(Terminator { line: line_no, kind: TerminatorKind::RetVoid });
    }
    if let Some(rest) = line.strip_prefix("ret.i64 ") {
        let v = parse_var_name(rest.trim(), line_no)?;
        return Ok(Terminator { line: line_no, kind: TerminatorKind::RetI64(v) });
    }
    if let Some(rest) = line.strip_prefix("ret.f32 ") {
        let v = parse_var_name(rest.trim(), line_no)?;
        return Ok(Terminator { line: line_no, kind: TerminatorKind::RetF32(v) });
    }
    if let Some(rest) = line.strip_prefix("ret.f64 ") {
        let v = parse_var_name(rest.trim(), line_no)?;
        return Ok(Terminator { line: line_no, kind: TerminatorKind::RetF64(v) });
    }
    if let Some(rest) = line.strip_prefix("ret.bool ") {
        let v = parse_var_name(rest.trim(), line_no)?;
        return Ok(Terminator { line: line_no, kind: TerminatorKind::RetBool(v) });
    }
    if let Some(rest) = line.strip_prefix("ret.v128 ") {
        let v = parse_var_name(rest.trim(), line_no)?;
        return Ok(Terminator { line: line_no, kind: TerminatorKind::RetV128(v) });
    }
    if let Some(rest) = line.strip_prefix("ret.struct ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 2 {
            return Err(Diagnostic::new("E_PARSE", line_no, "ret.struct expects 2 operands", "Use `ret.struct @Struct %out_ptr`."));
        }
        let sname = parts[0].strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, format!("invalid struct name `{}` in `ret.struct`", parts[0]), "Use `ret.struct @Struct %out_ptr`.")
        })?;
        let ptr = parse_var_name(parts[1], line_no)?;
        return Ok(Terminator {
            line: line_no,
            kind: TerminatorKind::RetStruct {
                struct_name: sname.to_string(),
                ptr,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("br ") {
        let target = parse_branch_target(rest.trim(), line_no)?;
        return Ok(Terminator { line: line_no, kind: TerminatorKind::Br(target) });
    }
    if let Some(rest) = line.strip_prefix("cbr ") {
        let (cond_tok, after_cond) = split_first_word(rest.trim()).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, "incomplete `cbr`", "Use `cbr %cond @then(args...) @else(args...)`.")
        })?;
        let cond = parse_var_name(cond_tok, line_no)?;
        let (t1_s, t2_s) = split_two_targets(after_cond.trim(), line_no)?;
        let then_target = parse_branch_target(t1_s, line_no)?;
        let else_target = parse_branch_target(t2_s, line_no)?;
        return Ok(Terminator {
            line: line_no,
            kind: TerminatorKind::Cbr {
                cond,
                then_target,
                else_target,
            },
        });
    }
    Err(Diagnostic::new("E_PARSE", line_no, format!("invalid terminator `{}`", line), "Use `ret.i64`, `ret.bool`, `ret.void`, `br`, or `cbr`."))
}

fn split_two_targets<'a>(s: &'a str, line_no: usize) -> Result<(&'a str, &'a str), Diagnostic> {
    let mut depth = 0i32;
    let mut split_at = None;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            c if c.is_whitespace() && depth == 0 => {
                split_at = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let idx = split_at.ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, "expected two branch targets in `cbr`", "Use `cbr %cond @then_blk(...) @else_blk(...)`.")
    })?;
    let t1 = s[..idx].trim();
    let t2 = s[idx..].trim();
    if t1.is_empty() || t2.is_empty() {
        return Err(Diagnostic::new("E_PARSE", line_no, "missing branch target in `cbr`", "Provide both `@then` and `@else` targets."));
    }
    Ok((t1, t2))
}

fn parse_branch_target(s: &str, line_no: usize) -> Result<BranchTarget, Diagnostic> {
    let (label_raw, args) = if let Some(lp) = s.find('(') {
        if !s.ends_with(')') {
            return Err(Diagnostic::new("E_PARSE", line_no, format!("unclosed `(` in branch target `{}`", s), "Close target argument list with `)`."));
        }
        let inner = s[lp + 1..s.len() - 1].trim();
        let mut args = Vec::new();
        if !inner.is_empty() {
            for part in inner.split(',') {
                args.push(parse_var_name(part.trim(), line_no)?);
            }
        }
        (s[..lp].trim(), args)
    } else {
        (s.trim(), Vec::new())
    };
    let label = label_raw.strip_prefix('@').ok_or_else(|| {
        Diagnostic::new("E_PARSE", line_no, format!("branch target `{}` must start with `@`", label_raw), "Prefix target block with `@`.")
    })?;
    if !is_ident(label) {
        return Err(Diagnostic::new("E_PARSE", line_no, format!("invalid target label `{}`", label), "Use [A-Za-z_][A-Za-z0-9_]*.")) ;
    }
    Ok(BranchTarget {
        label: label.to_string(),
        args,
    })
}
