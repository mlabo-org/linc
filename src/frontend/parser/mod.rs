mod decl;
mod func;
mod inst_val;
mod inst_void;
mod lex;

use crate::ir::*;

use self::decl::{
    ExternItem, parse_extern_decl, parse_fn_type_decl, parse_static_decl, parse_str_const,
    parse_struct, parse_test_case,
};
use self::func::parse_function;
use self::lex::{is_ident, parse_quoted_str};

pub fn parse_program(src: &str) -> Result<Program, Vec<Diagnostic>> {
    let mut diags = Vec::new();
    let mut module_name: Option<String> = None;
    let mut imports = Vec::new();
    let mut fn_types = Vec::new();
    let mut structs = Vec::new();
    let mut statics = Vec::new();
    let mut strings = Vec::new();
    let mut extern_statics = Vec::new();
    let mut externs = Vec::new();
    let mut functions = Vec::new();
    let mut tests = Vec::new();

    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let line_no = i + 1;
        let raw = strip_comment(lines[i]).trim();
        if raw.is_empty() {
            i += 1;
            continue;
        }

        if let Some(rest) = raw.strip_prefix("module ") {
            let name = rest.trim();
            if name.is_empty() || name.contains(char::is_whitespace) {
                diags.push(Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    "invalid module declaration",
                    "Use `module <identifier>` on the first non-comment line.",
                ));
            } else {
                module_name = Some(name.to_string());
            }
            i += 1;
        } else if let Some(rest) = raw.strip_prefix("import ") {
            match parse_import(rest.trim(), line_no) {
                Ok(imp) => imports.push(imp),
                Err(d) => diags.push(d),
            }
            i += 1;
        } else {
            let (is_pub, decl_raw) = if let Some(rest) = raw.strip_prefix("pub ") {
                (true, rest.trim_start())
            } else {
                (false, raw)
            };

            if decl_raw.starts_with("fn.type ") {
                match parse_fn_type_decl(decl_raw, line_no, is_pub) {
                    Ok(ft) => fn_types.push(ft),
                    Err(d) => diags.push(d),
                }
                i += 1;
            } else if decl_raw.starts_with("struct ") {
                let (st_res, next_i) = parse_struct(&lines, i, is_pub);
                match st_res {
                    Ok(sd) => structs.push(sd),
                    Err(mut ds) => diags.append(&mut ds),
                }
                i = next_i;
            } else if decl_raw.starts_with("static ") {
                match parse_static_decl(decl_raw, line_no, is_pub) {
                    Ok(st) => statics.push(st),
                    Err(d) => diags.push(d),
                }
                i += 1;
            } else if decl_raw.starts_with("const ") {
                match parse_str_const(decl_raw, line_no, is_pub) {
                    Ok(sc) => strings.push(sc),
                    Err(d) => diags.push(d),
                }
                i += 1;
            } else if decl_raw.starts_with("extern ") {
                match parse_extern_decl(decl_raw, line_no, is_pub) {
                    Ok(ExternItem::Fn(ef)) => externs.push(ef),
                    Ok(ExternItem::Static(es)) => extern_statics.push(es),
                    Err(d) => diags.push(d),
                }
                i += 1;
            } else if decl_raw.starts_with("test ") {
                if is_pub {
                    diags.push(Diagnostic::new(
                        "E_PARSE",
                        line_no,
                        "`test` declarations are always module-private and cannot be marked `pub`",
                        "Remove `pub` before `test`.",
                    ));
                } else {
                    match parse_test_case(decl_raw, line_no) {
                        Ok(tc) => tests.push(tc),
                        Err(d) => diags.push(d),
                    }
                }
                i += 1;
            } else if decl_raw.starts_with("fn ") {
                let (func_res, next_i) = parse_function(&lines, i, is_pub);
                match func_res {
                    Ok(f) => functions.push(f),
                    Err(mut ds) => diags.append(&mut ds),
                }
                i = next_i;
            } else if is_pub {
                diags.push(Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    format!("`pub` is not allowed before `{}`", decl_raw),
                    "Use `pub` only on `fn.type`, `struct`, `static`, `const`, `extern`, or `fn` declarations.",
                ));
                i += 1;
            } else {
                diags.push(Diagnostic::new(
                    "E_PARSE",
                    line_no,
                    format!("unexpected top-level line: `{}`", raw),
                    "Top-level declarations must start with `module`, `import`, `[pub] fn.type`, `[pub] struct`, `[pub] static`, `[pub] const`, `[pub] extern`, `[pub] fn`, or `test`.",
                ));
                i += 1;
            }
        }
    }

    let module_name = match module_name {
        Some(m) => m,
        None => {
            diags.push(Diagnostic::new(
                "E_PARSE",
                1,
                "missing `module <name>` header",
                "Add `module main` at the top of the file.",
            ));
            "unnamed".to_string()
        }
    };

    if diags.is_empty() {
        Ok(Program {
            module_name,
            file_table: FileTable::new(),
            imports,
            fn_types,
            structs,
            statics,
            strings,
            extern_statics,
            externs,
            functions,
            tests,
        })
    } else {
        Err(diags)
    }
}

fn parse_import(rest: &str, line_no: usize) -> Result<ImportDecl, Diagnostic> {
    if !rest.starts_with('"') {
        return Err(Diagnostic::new(
            "E_IMPORT_SYNTAX",
            line_no,
            format!("invalid import syntax `{}`", rest),
            "Use `import \"<path>.linc\" as <alias>`.",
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
            "unterminated import path string literal",
            "Close the import path with `\"` and add `as <alias>`.",
        )
    })?;
    let path = parse_quoted_str(&rest[..=q_idx + 1], line_no)?;
    if path.is_empty() {
        return Err(Diagnostic::new(
            "E_PARSE",
            line_no,
            "empty import path",
            "Use `import \"relative/module.linc\" as <alias>`.",
        ));
    }
    let after = rest[q_idx + 2..].trim();
    let suggested = suggest_import_alias(&path);
    if after.is_empty() {
        return Err(Diagnostic::new(
            "E_IMPORT_SYNTAX",
            line_no,
            format!(
                "bare import `import \"{}\"` is not allowed; an explicit `as <alias>` is required",
                path
            ),
            format!(
                "Use `import \"{}\" as {}` and reference exported symbols as `@{}::symbol`.",
                path, suggested, suggested
            ),
        ));
    }
    let alias = after.strip_prefix("as ").map(str::trim).ok_or_else(|| {
        Diagnostic::new(
            "E_IMPORT_SYNTAX",
            line_no,
            format!("expected `as <alias>` after import path `\"{}\"`", path),
            format!("Write `import \"{}\" as {}`.", path, suggested),
        )
    })?;
    if !is_ident(alias) {
        return Err(Diagnostic::new(
            "E_IMPORT_SYNTAX",
            line_no,
            format!("invalid import alias `{}`", alias),
            "Alias must be a valid identifier matching [A-Za-z_][A-Za-z0-9_]*.",
        ));
    }
    Ok(ImportDecl {
        line: line_no,
        path,
        alias: alias.to_string(),
    })
}

fn suggest_import_alias(path: &str) -> String {
    let fname = path.rsplit('/').next().unwrap_or(path);
    let stem = fname.strip_suffix(".linc").unwrap_or(fname);
    if is_ident(stem) {
        stem.to_string()
    } else {
        "mod_alias".to_string()
    }
}

pub(super) fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut escape = false;
    for (idx, ch) in line.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}
