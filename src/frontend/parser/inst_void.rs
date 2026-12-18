use crate::ir::*;

use super::lex::{is_sym_ref, parse_call_expr, parse_call_ptr_expr, parse_optional_sig_call_ptr, parse_struct_field_ref, parse_var_name, split_first_word};

pub(super) fn parse_inst(line: &str, line_no: usize) -> Result<Inst, Diagnostic> {
    // Void-effect statements first
    if line == "io.write_nl" {
        return Ok(Inst { line: line_no, kind: InstKind::IoWriteNl });
    }
    if let Some(rest) = line.strip_prefix("io.write_str ") {
        let label = rest.trim().strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, "io.write_str expects `@const_name` or `@alias::const_name`", "Use `io.write_str @msg` or `io.write_str @mod::msg`.")
        })?;
        return Ok(Inst { line: line_no, kind: InstKind::IoWriteStr { label: label.to_string() } });
    }
    if let Some(rest) = line.strip_prefix("io.write_buf ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 2 {
            return Err(Diagnostic::new("E_PARSE", line_no, "io.write_buf expects 2 operands", "Use `io.write_buf %ptr %len`."));
        }
        return Ok(Inst {
            line: line_no,
            kind: InstKind::IoWriteBuf {
                ptr: parse_var_name(parts[0], line_no)?,
                len: parse_var_name(parts[1], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("io.write_i64 ") {
        let src = parse_var_name(rest.trim(), line_no)?;
        return Ok(Inst { line: line_no, kind: InstKind::IoWriteI64 { src } });
    }
    if let Some(rest) = line.strip_prefix("io.err_str ") {
        let label = rest.trim().strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, "io.err_str expects `@const_name` or `@alias::const_name`", "Use `io.err_str @msg` or `io.err_str @mod::msg`.")
        })?;
        return Ok(Inst { line: line_no, kind: InstKind::IoErrStr { label: label.to_string() } });
    }
    if let Some(rest) = line.strip_prefix("io.err_buf ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 2 {
            return Err(Diagnostic::new("E_PARSE", line_no, "io.err_buf expects 2 operands", "Use `io.err_buf %ptr %len`."));
        }
        return Ok(Inst {
            line: line_no,
            kind: InstKind::IoErrBuf {
                ptr: parse_var_name(parts[0], line_no)?,
                len: parse_var_name(parts[1], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("mem.free ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 2 {
            return Err(Diagnostic::new("E_PARSE", line_no, "mem.free expects 2 operands", "Use `mem.free %ptr %size`."));
        }
        return Ok(Inst {
            line: line_no,
            kind: InstKind::MemFree {
                ptr: parse_var_name(parts[0], line_no)?,
                size: parse_var_name(parts[1], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("mem.store.u8 ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(Diagnostic::new("E_PARSE", line_no, "mem.store.u8 expects 3 operands", "Use `mem.store.u8 %base %off %val`."));
        }
        return Ok(Inst {
            line: line_no,
            kind: InstKind::MemStoreU8 {
                base: parse_var_name(parts[0], line_no)?,
                off: parse_var_name(parts[1], line_no)?,
                val: parse_var_name(parts[2], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("mem.store.i64 ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(Diagnostic::new("E_PARSE", line_no, "mem.store.i64 expects 3 operands", "Use `mem.store.i64 %base %off %val`."));
        }
        return Ok(Inst {
            line: line_no,
            kind: InstKind::MemStoreI64 {
                base: parse_var_name(parts[0], line_no)?,
                off: parse_var_name(parts[1], line_no)?,
                val: parse_var_name(parts[2], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("mem.store.u16 ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(Diagnostic::new("E_PARSE", line_no, "mem.store.u16 expects 3 operands", "Use `mem.store.u16 %base %off %val`."));
        }
        return Ok(Inst {
            line: line_no,
            kind: InstKind::MemStoreU16 {
                base: parse_var_name(parts[0], line_no)?,
                off: parse_var_name(parts[1], line_no)?,
                val: parse_var_name(parts[2], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("mem.store.u32 ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(Diagnostic::new("E_PARSE", line_no, "mem.store.u32 expects 3 operands", "Use `mem.store.u32 %base %off %val`."));
        }
        return Ok(Inst {
            line: line_no,
            kind: InstKind::MemStoreU32 {
                base: parse_var_name(parts[0], line_no)?,
                off: parse_var_name(parts[1], line_no)?,
                val: parse_var_name(parts[2], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("mem.store.f32 ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(Diagnostic::new("E_PARSE", line_no, "mem.store.f32 expects 3 operands", "Use `mem.store.f32 %base %off %val`."));
        }
        return Ok(Inst {
            line: line_no,
            kind: InstKind::MemStoreF32 {
                base: parse_var_name(parts[0], line_no)?,
                off: parse_var_name(parts[1], line_no)?,
                val: parse_var_name(parts[2], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("mem.store.f64 ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(Diagnostic::new("E_PARSE", line_no, "mem.store.f64 expects 3 operands", "Use `mem.store.f64 %base %off %val`."));
        }
        return Ok(Inst {
            line: line_no,
            kind: InstKind::MemStoreF64 {
                base: parse_var_name(parts[0], line_no)?,
                off: parse_var_name(parts[1], line_no)?,
                val: parse_var_name(parts[2], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("v128.store ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(Diagnostic::new("E_PARSE", line_no, "v128.store expects 3 operands", "Use `v128.store %base %off %val`."));
        }
        return Ok(Inst {
            line: line_no,
            kind: InstKind::V128Store {
                base: parse_var_name(parts[0], line_no)?,
                off: parse_var_name(parts[1], line_no)?,
                val: parse_var_name(parts[2], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("field.store ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(Diagnostic::new("E_PARSE", line_no, "field.store expects 3 operands", "Use `field.store @Struct.field %base %val`."));
        }
        let (struct_name, field) = parse_struct_field_ref(parts[0], line_no)?;
        return Ok(Inst {
            line: line_no,
            kind: InstKind::FieldStore {
                struct_name,
                field,
                base: parse_var_name(parts[1], line_no)?,
                val: parse_var_name(parts[2], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("field.elem_store ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 4 {
            return Err(Diagnostic::new("E_PARSE", line_no, "field.elem_store expects 4 operands", "Use `field.elem_store @Struct.field %base %idx %val`."));
        }
        let (struct_name, field) = parse_struct_field_ref(parts[0], line_no)?;
        return Ok(Inst {
            line: line_no,
            kind: InstKind::FieldElemStore {
                struct_name,
                field,
                base: parse_var_name(parts[1], line_no)?,
                idx: parse_var_name(parts[2], line_no)?,
                val: parse_var_name(parts[3], line_no)?,
            },
        });
    }
    if line == "atomic.fence" {
        return Ok(Inst { line: line_no, kind: InstKind::AtomicFence });
    }
    if let Some(rest) = line.strip_prefix("atomic.store.i64 ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 2 {
            return Err(Diagnostic::new("E_PARSE", line_no, "atomic.store.i64 expects 2 operands", "Use `atomic.store.i64 %addr %val`."));
        }
        return Ok(Inst {
            line: line_no,
            kind: InstKind::AtomicStoreI64 {
                addr: parse_var_name(parts[0], line_no)?,
                val: parse_var_name(parts[1], line_no)?,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("os.close ") {
        let fd = parse_var_name(rest.trim(), line_no)?;
        return Ok(Inst { line: line_no, kind: InstKind::OsClose { fd } });
    }
    if let Some(rest) = line.strip_prefix("call.void ") {
        let (callee, args) = parse_call_expr(rest.trim(), line_no)?;
        return Ok(Inst { line: line_no, kind: InstKind::CallVoid { callee, args } });
    }
    if let Some(rest) = line.strip_prefix("call.sret ") {
        let (st_tok, rest) = split_first_word(rest.trim()).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, "incomplete `call.sret`", "Use `call.sret @Struct %dst @callee(%args...)`.")
        })?;
        let struct_name = st_tok.strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, format!("invalid struct `{}` in `call.sret`", st_tok), "Use `call.sret @Struct %dst @callee(%args...)`.")
        })?;
        let (dst_tok, call_rest) = split_first_word(rest).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, "incomplete `call.sret`", "Use `call.sret @Struct %dst @callee(%args...)`.")
        })?;
        let dst_ptr = parse_var_name(dst_tok, line_no)?;
        let (callee, args) = parse_call_expr(call_rest.trim(), line_no)?;
        return Ok(Inst {
            line: line_no,
            kind: InstKind::CallSret {
                struct_name: struct_name.to_string(),
                dst_ptr,
                callee,
                args,
            },
        });
    }
    if let Some(rest) = line.strip_prefix("call.ptr.void ") {
        let (sig, callee_ptr, args) = parse_optional_sig_call_ptr(rest.trim(), line_no)?;
        return Ok(Inst {
            line: line_no,
            kind: InstKind::CallPtrVoid { sig, callee_ptr, args },
        });
    }
    if let Some(rest) = line.strip_prefix("call.ptr.sret ") {
        let (sig_tok, rest) = split_first_word(rest.trim()).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, "incomplete `call.ptr.sret`", "Use `call.ptr.sret @Sig @Struct %dst %fp(%args...)`.")
        })?;
        let sig = sig_tok.strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, format!("invalid fn.type `{}` in `call.ptr.sret`", sig_tok), "Use `call.ptr.sret @Sig @Struct %dst %fp(%args...)`.")
        })?;
        let (st_tok, rest) = split_first_word(rest).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, "incomplete `call.ptr.sret`", "Use `call.ptr.sret @Sig @Struct %dst %fp(%args...)`.")
        })?;
        let struct_name = st_tok.strip_prefix('@').filter(|s| is_sym_ref(s)).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, format!("invalid struct `{}` in `call.ptr.sret`", st_tok), "Use `call.ptr.sret @Sig @Struct %dst %fp(%args...)`.")
        })?;
        let (dst_tok, call_rest) = split_first_word(rest).ok_or_else(|| {
            Diagnostic::new("E_PARSE", line_no, "incomplete `call.ptr.sret`", "Use `call.ptr.sret @Sig @Struct %dst %fp(%args...)`.")
        })?;
        let dst_ptr = parse_var_name(dst_tok, line_no)?;
        let (callee_ptr, args) = parse_call_ptr_expr(call_rest.trim(), line_no)?;
        return Ok(Inst {
            line: line_no,
            kind: InstKind::CallPtrSret {
                sig: sig.to_string(),
                struct_name: struct_name.to_string(),
                dst_ptr,
                callee_ptr,
                args,
            },
        });
    }

    super::inst_val::parse_assign_inst(line, line_no)
}
