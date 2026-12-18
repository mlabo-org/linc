use std::collections::HashMap;

use crate::ir::{Block, InstKind, TerminatorKind, Type};

/// Returns the SSA destination name and defined `Type` for an instruction, or `None` for void/side-effect-only instructions.
pub fn inst_def(kind: &InstKind) -> Option<(&str, Type)> {
    match kind {
        InstKind::ConstI64 { dst, .. }
        | InstKind::BinI64 { dst, .. }
        | InstKind::NegI64 { dst, .. }
        | InstKind::CtzI64 { dst, .. }
        | InstKind::SelectI64 { dst, .. }
        | InstKind::StrPtr { dst, .. }
        | InstKind::StrLen { dst, .. }
        | InstKind::MemAlloc { dst, .. }
        | InstKind::MemLoadU8 { dst, .. }
        | InstKind::MemLoadI64 { dst, .. }
        | InstKind::MemCstrLen { dst, .. }
        | InstKind::OsArgc { dst }
        | InstKind::OsArgv { dst, .. }
        | InstKind::OsEnv { dst, .. }
        | InstKind::OsOpenRo { dst, .. }
        | InstKind::OsOpenWo { dst, .. }
        | InstKind::OsRead { dst, .. }
        | InstKind::OsWrite { dst, .. }
        | InstKind::OsFileSize { dst, .. }
        | InstKind::OsMmapRo { dst, .. }
        | InstKind::V128ToI64 { dst, .. }
        | InstKind::F64ToI64 { dst, .. }
        | InstKind::F64ToBits { dst, .. }
        | InstKind::MemLoadU16 { dst, .. }
        | InstKind::MemLoadU32 { dst, .. }
        | InstKind::FnPtr { dst, .. }
        | InstKind::StructSize { dst, .. }
        | InstKind::StructAlign { dst, .. }
        | InstKind::StructOffset { dst, .. }
        | InstKind::FieldPtr { dst, .. }
        | InstKind::FieldLen { dst, .. }
        | InstKind::FieldElemPtr { dst, .. }
        | InstKind::StaticPtr { dst, .. }
        | InstKind::StaticLen { dst, .. }
        | InstKind::StackAlloc { dst, .. }
        | InstKind::StackAllocStruct { dst, .. }
        | InstKind::AtomicLoadI64 { dst, .. }
        | InstKind::AtomicAddI64 { dst, .. }
        | InstKind::AtomicXchgI64 { dst, .. }
        | InstKind::AtomicCasI64 { dst, .. }
        | InstKind::ExternAddr { dst, .. }
        | InstKind::F32ToI64 { dst, .. }
        | InstKind::F32ToBits { dst, .. }
        | InstKind::MemLoadI8 { dst, .. }
        | InstKind::MemLoadI16 { dst, .. }
        | InstKind::MemLoadI32 { dst, .. }
        | InstKind::SextI8 { dst, .. }
        | InstKind::SextI16 { dst, .. }
        | InstKind::SextI32 { dst, .. }
        | InstKind::ZextU32 { dst, .. } => Some((dst.as_str(), Type::I64)),
        InstKind::ConstF32 { dst, .. }
        | InstKind::BinF32 { dst, .. }
        | InstKind::UnaryF32 { dst, .. }
        | InstKind::FmaF32 { dst, .. }
        | InstKind::SelectF32 { dst, .. }
        | InstKind::F32FromF64 { dst, .. }
        | InstKind::F32FromI64 { dst, .. }
        | InstKind::F32FromBits { dst, .. }
        | InstKind::MemLoadF32 { dst, .. } => Some((dst.as_str(), Type::F32)),
        InstKind::ConstF64 { dst, .. }
        | InstKind::BinF64 { dst, .. }
        | InstKind::UnaryF64 { dst, .. }
        | InstKind::FmaF64 { dst, .. }
        | InstKind::SelectF64 { dst, .. }
        | InstKind::F64FromI64 { dst, .. }
        | InstKind::F64FromF32 { dst, .. }
        | InstKind::F64FromBits { dst, .. }
        | InstKind::MemLoadF64 { dst, .. } => Some((dst.as_str(), Type::F64)),
        InstKind::ConstBool { dst, .. }
        | InstKind::CmpI64 { dst, .. }
        | InstKind::CmpF32 { dst, .. }
        | InstKind::CmpF64 { dst, .. }
        | InstKind::NotBool { dst, .. }
        | InstKind::BinBool { dst, .. } => Some((dst.as_str(), Type::Bool)),
        InstKind::V128Zero { dst }
        | InstKind::V128SplatU8 { dst, .. }
        | InstKind::V128SplatI64 { dst, .. }
        | InstKind::V128Load { dst, .. }
        | InstKind::V128Bin { dst, .. }
        | InstKind::V128Ext { dst, .. }
        | InstKind::V128Not { dst, .. } => Some((dst.as_str(), Type::V128)),
        InstKind::Call { dst, dst_ty, .. }
        | InstKind::CallPtr { dst, dst_ty, .. }
        | InstKind::FieldLoad { dst, dst_ty, .. }
        | InstKind::FieldElemLoad { dst, dst_ty, .. } => Some((dst.as_str(), *dst_ty)),
        InstKind::CallVoid { .. }
        | InstKind::CallPtrVoid { .. }
        | InstKind::CallSret { .. }
        | InstKind::CallPtrSret { .. }
        | InstKind::FieldStore { .. }
        | InstKind::FieldElemStore { .. }
        | InstKind::MemFree { .. }
        | InstKind::MemStoreU8 { .. }
        | InstKind::MemStoreU16 { .. }
        | InstKind::MemStoreU32 { .. }
        | InstKind::MemStoreI64 { .. }
        | InstKind::MemStoreF32 { .. }
        | InstKind::MemStoreF64 { .. }
        | InstKind::V128Store { .. }
        | InstKind::OsClose { .. }
        | InstKind::IoWriteStr { .. }
        | InstKind::IoWriteBuf { .. }
        | InstKind::IoWriteI64 { .. }
        | InstKind::IoWriteNl
        | InstKind::IoErrStr { .. }
        | InstKind::IoErrBuf { .. }
        | InstKind::AtomicStoreI64 { .. }
        | InstKind::AtomicFence => None,
    }
}

/// Returns the SSA destination name defined by `kind`, if any.
pub fn inst_dst(kind: &InstKind) -> Option<&str> {
    inst_def(kind).map(|(dst, _)| dst)
}

/// Returns a mutable reference to the SSA destination name defined by `kind`, if any.
pub fn inst_dst_mut(kind: &mut InstKind) -> Option<&mut String> {
    match kind {
        InstKind::ConstI64 { dst, .. }
        | InstKind::ConstBool { dst, .. }
        | InstKind::BinI64 { dst, .. }
        | InstKind::NegI64 { dst, .. }
        | InstKind::CtzI64 { dst, .. }
        | InstKind::CmpI64 { dst, .. }
        | InstKind::NotBool { dst, .. }
        | InstKind::BinBool { dst, .. }
        | InstKind::SelectI64 { dst, .. }
        | InstKind::Call { dst, .. }
        | InstKind::StrPtr { dst, .. }
        | InstKind::StrLen { dst, .. }
        | InstKind::MemAlloc { dst, .. }
        | InstKind::MemLoadU8 { dst, .. }
        | InstKind::MemLoadI64 { dst, .. }
        | InstKind::MemCstrLen { dst, .. }
        | InstKind::OsArgc { dst }
        | InstKind::OsArgv { dst, .. }
        | InstKind::OsEnv { dst, .. }
        | InstKind::OsOpenRo { dst, .. }
        | InstKind::OsOpenWo { dst, .. }
        | InstKind::OsRead { dst, .. }
        | InstKind::OsWrite { dst, .. }
        | InstKind::OsFileSize { dst, .. }
        | InstKind::OsMmapRo { dst, .. }
        | InstKind::V128Zero { dst }
        | InstKind::V128SplatU8 { dst, .. }
        | InstKind::V128SplatI64 { dst, .. }
        | InstKind::V128Load { dst, .. }
        | InstKind::V128Bin { dst, .. }
        | InstKind::V128Ext { dst, .. }
        | InstKind::V128Not { dst, .. }
        | InstKind::V128ToI64 { dst, .. }
        | InstKind::ConstF64 { dst, .. }
        | InstKind::BinF64 { dst, .. }
        | InstKind::UnaryF64 { dst, .. }
        | InstKind::FmaF64 { dst, .. }
        | InstKind::CmpF64 { dst, .. }
        | InstKind::SelectF64 { dst, .. }
        | InstKind::F64FromI64 { dst, .. }
        | InstKind::F64ToI64 { dst, .. }
        | InstKind::F64ToBits { dst, .. }
        | InstKind::F64FromBits { dst, .. }
        | InstKind::MemLoadU16 { dst, .. }
        | InstKind::MemLoadU32 { dst, .. }
        | InstKind::MemLoadF64 { dst, .. }
        | InstKind::FnPtr { dst, .. }
        | InstKind::CallPtr { dst, .. }
        | InstKind::StructSize { dst, .. }
        | InstKind::StructAlign { dst, .. }
        | InstKind::StructOffset { dst, .. }
        | InstKind::FieldPtr { dst, .. }
        | InstKind::FieldLoad { dst, .. }
        | InstKind::FieldLen { dst, .. }
        | InstKind::FieldElemPtr { dst, .. }
        | InstKind::FieldElemLoad { dst, .. }
        | InstKind::StaticPtr { dst, .. }
        | InstKind::StaticLen { dst, .. }
        | InstKind::StackAlloc { dst, .. }
        | InstKind::StackAllocStruct { dst, .. }
        | InstKind::AtomicLoadI64 { dst, .. }
        | InstKind::AtomicAddI64 { dst, .. }
        | InstKind::AtomicXchgI64 { dst, .. }
        | InstKind::AtomicCasI64 { dst, .. }
        | InstKind::ExternAddr { dst, .. }
        | InstKind::ConstF32 { dst, .. }
        | InstKind::BinF32 { dst, .. }
        | InstKind::UnaryF32 { dst, .. }
        | InstKind::FmaF32 { dst, .. }
        | InstKind::CmpF32 { dst, .. }
        | InstKind::SelectF32 { dst, .. }
        | InstKind::F32FromF64 { dst, .. }
        | InstKind::F64FromF32 { dst, .. }
        | InstKind::F32FromI64 { dst, .. }
        | InstKind::F32ToI64 { dst, .. }
        | InstKind::F32ToBits { dst, .. }
        | InstKind::F32FromBits { dst, .. }
        | InstKind::MemLoadF32 { dst, .. }
        | InstKind::MemLoadI8 { dst, .. }
        | InstKind::MemLoadI16 { dst, .. }
        | InstKind::MemLoadI32 { dst, .. }
        | InstKind::SextI8 { dst, .. }
        | InstKind::SextI16 { dst, .. }
        | InstKind::SextI32 { dst, .. }
        | InstKind::ZextU32 { dst, .. } => Some(dst),
        InstKind::CallVoid { .. }
        | InstKind::CallPtrVoid { .. }
        | InstKind::CallSret { .. }
        | InstKind::CallPtrSret { .. }
        | InstKind::FieldStore { .. }
        | InstKind::FieldElemStore { .. }
        | InstKind::AtomicStoreI64 { .. }
        | InstKind::AtomicFence
        | InstKind::MemFree { .. }
        | InstKind::MemStoreU8 { .. }
        | InstKind::MemStoreU16 { .. }
        | InstKind::MemStoreU32 { .. }
        | InstKind::MemStoreI64 { .. }
        | InstKind::MemStoreF32 { .. }
        | InstKind::MemStoreF64 { .. }
        | InstKind::V128Store { .. }
        | InstKind::OsClose { .. }
        | InstKind::IoWriteStr { .. }
        | InstKind::IoWriteBuf { .. }
        | InstKind::IoWriteI64 { .. }
        | InstKind::IoWriteNl
        | InstKind::IoErrStr { .. }
        | InstKind::IoErrBuf { .. } => None,
    }
}

/// Visits every SSA variable used (read) by `kind` in deterministic operand order.
pub fn visit_inst_uses<F: FnMut(&str)>(kind: &InstKind, mut f: F) {
    match kind {
        InstKind::ConstI64 { .. }
        | InstKind::ConstBool { .. }
        | InstKind::StrPtr { .. }
        | InstKind::StrLen { .. }
        | InstKind::OsArgc { .. }
        | InstKind::IoWriteStr { .. }
        | InstKind::IoWriteNl
        | InstKind::IoErrStr { .. }
        | InstKind::V128Zero { .. }
        | InstKind::ConstF32 { .. }
        | InstKind::ConstF64 { .. }
        | InstKind::FnPtr { .. }
        | InstKind::ExternAddr { .. }
        | InstKind::StructSize { .. }
        | InstKind::StructAlign { .. }
        | InstKind::StructOffset { .. }
        | InstKind::FieldLen { .. }
        | InstKind::StaticPtr { .. }
        | InstKind::StaticLen { .. }
        | InstKind::StackAlloc { .. }
        | InstKind::StackAllocStruct { .. }
        | InstKind::AtomicFence => {}
        InstKind::BinI64 { lhs, rhs, .. }
        | InstKind::CmpI64 { lhs, rhs, .. }
        | InstKind::BinBool { lhs, rhs, .. }
        | InstKind::V128Bin { lhs, rhs, .. }
        | InstKind::V128Ext { lhs, rhs, .. }
        | InstKind::BinF32 { lhs, rhs, .. }
        | InstKind::CmpF32 { lhs, rhs, .. }
        | InstKind::BinF64 { lhs, rhs, .. }
        | InstKind::CmpF64 { lhs, rhs, .. } => {
            f(lhs);
            f(rhs);
        }
        InstKind::NegI64 { src, .. }
        | InstKind::CtzI64 { src, .. }
        | InstKind::NotBool { src, .. }
        | InstKind::IoWriteI64 { src }
        | InstKind::V128SplatU8 { src, .. }
        | InstKind::V128SplatI64 { src, .. }
        | InstKind::V128Not { src, .. }
        | InstKind::V128ToI64 { src, .. }
        | InstKind::UnaryF32 { src, .. }
        | InstKind::F32FromF64 { src, .. }
        | InstKind::F64FromF32 { src, .. }
        | InstKind::F32FromI64 { src, .. }
        | InstKind::F32ToI64 { src, .. }
        | InstKind::F32ToBits { src, .. }
        | InstKind::F32FromBits { src, .. }
        | InstKind::UnaryF64 { src, .. }
        | InstKind::F64FromI64 { src, .. }
        | InstKind::F64ToI64 { src, .. }
        | InstKind::F64ToBits { src, .. }
        | InstKind::F64FromBits { src, .. }
        | InstKind::SextI8 { src, .. }
        | InstKind::SextI16 { src, .. }
        | InstKind::SextI32 { src, .. }
        | InstKind::ZextU32 { src, .. } => {
            f(src);
        }
        InstKind::FmaF32 { a, b, c, .. } | InstKind::FmaF64 { a, b, c, .. } => {
            f(a);
            f(b);
            f(c);
        }
        InstKind::MemAlloc { size, .. } => f(size),
        InstKind::MemFree { ptr, size } => {
            f(ptr);
            f(size);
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
            f(base);
            f(off);
        }
        InstKind::MemStoreU8 { base, off, val }
        | InstKind::MemStoreU16 { base, off, val }
        | InstKind::MemStoreU32 { base, off, val }
        | InstKind::MemStoreI64 { base, off, val }
        | InstKind::MemStoreF32 { base, off, val }
        | InstKind::MemStoreF64 { base, off, val }
        | InstKind::V128Store { base, off, val } => {
            f(base);
            f(off);
            f(val);
        }
        InstKind::MemCstrLen { ptr, .. } => f(ptr),
        InstKind::FieldPtr { base, .. } | InstKind::FieldLoad { base, .. } => f(base),
        InstKind::FieldStore { base, val, .. } => {
            f(base);
            f(val);
        }
        InstKind::FieldElemPtr { base, idx, .. } | InstKind::FieldElemLoad { base, idx, .. } => {
            f(base);
            f(idx);
        }
        InstKind::FieldElemStore { base, idx, val, .. } => {
            f(base);
            f(idx);
            f(val);
        }
        InstKind::AtomicLoadI64 { addr, .. } => f(addr),
        InstKind::AtomicStoreI64 { addr, val } | InstKind::AtomicXchgI64 { addr, val, .. } => {
            f(addr);
            f(val);
        }
        InstKind::AtomicAddI64 { addr, delta, .. } => {
            f(addr);
            f(delta);
        }
        InstKind::AtomicCasI64 {
            addr,
            expected,
            desired,
            ..
        } => {
            f(addr);
            f(expected);
            f(desired);
        }
        InstKind::OsArgv { idx, .. } => f(idx),
        InstKind::OsEnv { name_ptr, .. } => f(name_ptr),
        InstKind::OsOpenRo { path_ptr, .. } | InstKind::OsOpenWo { path_ptr, .. } => f(path_ptr),
        InstKind::OsRead { fd, buf, len, .. } | InstKind::OsWrite { fd, buf, len, .. } => {
            f(fd);
            f(buf);
            f(len);
        }
        InstKind::OsClose { fd } | InstKind::OsFileSize { fd, .. } => f(fd),
        InstKind::OsMmapRo { fd, len, .. } => {
            f(fd);
            f(len);
        }
        InstKind::IoWriteBuf { ptr, len } | InstKind::IoErrBuf { ptr, len } => {
            f(ptr);
            f(len);
        }
        InstKind::SelectI64 {
            cond,
            then_val,
            else_val,
            ..
        }
        | InstKind::SelectF32 {
            cond,
            then_val,
            else_val,
            ..
        }
        | InstKind::SelectF64 {
            cond,
            then_val,
            else_val,
            ..
        } => {
            f(cond);
            f(then_val);
            f(else_val);
        }
        InstKind::Call { args, .. } | InstKind::CallVoid { args, .. } => {
            for a in args {
                f(a);
            }
        }
        InstKind::CallSret { dst_ptr, args, .. } => {
            f(dst_ptr);
            for a in args {
                f(a);
            }
        }
        InstKind::CallPtr {
            callee_ptr, args, ..
        }
        | InstKind::CallPtrVoid { callee_ptr, args, .. } => {
            f(callee_ptr);
            for a in args {
                f(a);
            }
        }
        InstKind::CallPtrSret {
            dst_ptr,
            callee_ptr,
            args,
            ..
        } => {
            f(dst_ptr);
            f(callee_ptr);
            for a in args {
                f(a);
            }
        }
    }
}

/// Visits mutable references to every SSA variable used (read) by `kind`.
pub fn visit_inst_uses_mut<F: FnMut(&mut String)>(kind: &mut InstKind, mut f: F) {
    match kind {
        InstKind::ConstI64 { .. }
        | InstKind::ConstBool { .. }
        | InstKind::StrPtr { .. }
        | InstKind::StrLen { .. }
        | InstKind::OsArgc { .. }
        | InstKind::IoWriteStr { .. }
        | InstKind::IoWriteNl
        | InstKind::IoErrStr { .. }
        | InstKind::V128Zero { .. }
        | InstKind::ConstF32 { .. }
        | InstKind::ConstF64 { .. }
        | InstKind::FnPtr { .. }
        | InstKind::ExternAddr { .. }
        | InstKind::StructSize { .. }
        | InstKind::StructAlign { .. }
        | InstKind::StructOffset { .. }
        | InstKind::FieldLen { .. }
        | InstKind::StaticPtr { .. }
        | InstKind::StaticLen { .. }
        | InstKind::StackAlloc { .. }
        | InstKind::StackAllocStruct { .. }
        | InstKind::AtomicFence => {}
        InstKind::BinI64 { lhs, rhs, .. }
        | InstKind::CmpI64 { lhs, rhs, .. }
        | InstKind::BinBool { lhs, rhs, .. }
        | InstKind::V128Bin { lhs, rhs, .. }
        | InstKind::V128Ext { lhs, rhs, .. }
        | InstKind::BinF32 { lhs, rhs, .. }
        | InstKind::CmpF32 { lhs, rhs, .. }
        | InstKind::BinF64 { lhs, rhs, .. }
        | InstKind::CmpF64 { lhs, rhs, .. } => {
            f(lhs);
            f(rhs);
        }
        InstKind::NegI64 { src, .. }
        | InstKind::CtzI64 { src, .. }
        | InstKind::NotBool { src, .. }
        | InstKind::IoWriteI64 { src }
        | InstKind::V128SplatU8 { src, .. }
        | InstKind::V128SplatI64 { src, .. }
        | InstKind::V128Not { src, .. }
        | InstKind::V128ToI64 { src, .. }
        | InstKind::UnaryF32 { src, .. }
        | InstKind::F32FromF64 { src, .. }
        | InstKind::F64FromF32 { src, .. }
        | InstKind::F32FromI64 { src, .. }
        | InstKind::F32ToI64 { src, .. }
        | InstKind::F32ToBits { src, .. }
        | InstKind::F32FromBits { src, .. }
        | InstKind::UnaryF64 { src, .. }
        | InstKind::F64FromI64 { src, .. }
        | InstKind::F64ToI64 { src, .. }
        | InstKind::F64ToBits { src, .. }
        | InstKind::F64FromBits { src, .. }
        | InstKind::SextI8 { src, .. }
        | InstKind::SextI16 { src, .. }
        | InstKind::SextI32 { src, .. }
        | InstKind::ZextU32 { src, .. } => {
            f(src);
        }
        InstKind::FmaF32 { a, b, c, .. } | InstKind::FmaF64 { a, b, c, .. } => {
            f(a);
            f(b);
            f(c);
        }
        InstKind::MemAlloc { size, .. } => f(size),
        InstKind::MemFree { ptr, size } => {
            f(ptr);
            f(size);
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
            f(base);
            f(off);
        }
        InstKind::MemStoreU8 { base, off, val }
        | InstKind::MemStoreU16 { base, off, val }
        | InstKind::MemStoreU32 { base, off, val }
        | InstKind::MemStoreI64 { base, off, val }
        | InstKind::MemStoreF32 { base, off, val }
        | InstKind::MemStoreF64 { base, off, val }
        | InstKind::V128Store { base, off, val } => {
            f(base);
            f(off);
            f(val);
        }
        InstKind::MemCstrLen { ptr, .. } => f(ptr),
        InstKind::FieldPtr { base, .. } | InstKind::FieldLoad { base, .. } => f(base),
        InstKind::FieldStore { base, val, .. } => {
            f(base);
            f(val);
        }
        InstKind::FieldElemPtr { base, idx, .. } | InstKind::FieldElemLoad { base, idx, .. } => {
            f(base);
            f(idx);
        }
        InstKind::FieldElemStore { base, idx, val, .. } => {
            f(base);
            f(idx);
            f(val);
        }
        InstKind::AtomicLoadI64 { addr, .. } => f(addr),
        InstKind::AtomicStoreI64 { addr, val } | InstKind::AtomicXchgI64 { addr, val, .. } => {
            f(addr);
            f(val);
        }
        InstKind::AtomicAddI64 { addr, delta, .. } => {
            f(addr);
            f(delta);
        }
        InstKind::AtomicCasI64 {
            addr,
            expected,
            desired,
            ..
        } => {
            f(addr);
            f(expected);
            f(desired);
        }
        InstKind::OsArgv { idx, .. } => f(idx),
        InstKind::OsEnv { name_ptr, .. } => f(name_ptr),
        InstKind::OsOpenRo { path_ptr, .. } | InstKind::OsOpenWo { path_ptr, .. } => f(path_ptr),
        InstKind::OsRead { fd, buf, len, .. } | InstKind::OsWrite { fd, buf, len, .. } => {
            f(fd);
            f(buf);
            f(len);
        }
        InstKind::OsClose { fd } | InstKind::OsFileSize { fd, .. } => f(fd),
        InstKind::OsMmapRo { fd, len, .. } => {
            f(fd);
            f(len);
        }
        InstKind::IoWriteBuf { ptr, len } | InstKind::IoErrBuf { ptr, len } => {
            f(ptr);
            f(len);
        }
        InstKind::SelectI64 {
            cond,
            then_val,
            else_val,
            ..
        }
        | InstKind::SelectF32 {
            cond,
            then_val,
            else_val,
            ..
        }
        | InstKind::SelectF64 {
            cond,
            then_val,
            else_val,
            ..
        } => {
            f(cond);
            f(then_val);
            f(else_val);
        }
        InstKind::Call { args, .. } | InstKind::CallVoid { args, .. } => {
            for a in args {
                f(a);
            }
        }
        InstKind::CallSret { dst_ptr, args, .. } => {
            f(dst_ptr);
            for a in args {
                f(a);
            }
        }
        InstKind::CallPtr {
            callee_ptr, args, ..
        }
        | InstKind::CallPtrVoid { callee_ptr, args, .. } => {
            f(callee_ptr);
            for a in args {
                f(a);
            }
        }
        InstKind::CallPtrSret {
            dst_ptr,
            callee_ptr,
            args,
            ..
        } => {
            f(dst_ptr);
            f(callee_ptr);
            for a in args {
                f(a);
            }
        }
    }
}

/// Visits every SSA variable used by a block terminator.
pub fn visit_term_uses<F: FnMut(&str)>(kind: &TerminatorKind, mut f: F) {
    match kind {
        TerminatorKind::RetI64(v)
        | TerminatorKind::RetF32(v)
        | TerminatorKind::RetF64(v)
        | TerminatorKind::RetBool(v)
        | TerminatorKind::RetV128(v)
        | TerminatorKind::RetStruct { ptr: v, .. } => f(v),
        TerminatorKind::RetVoid => {}
        TerminatorKind::Br(tgt) => {
            for a in &tgt.args {
                f(a);
            }
        }
        TerminatorKind::Cbr {
            cond,
            then_target,
            else_target,
        } => {
            f(cond);
            for a in &then_target.args {
                f(a);
            }
            for a in &else_target.args {
                f(a);
            }
        }
    }
}

/// Visits mutable references to every SSA variable used by a block terminator.
pub fn visit_term_uses_mut<F: FnMut(&mut String)>(kind: &mut TerminatorKind, mut f: F) {
    match kind {
        TerminatorKind::RetI64(v)
        | TerminatorKind::RetF32(v)
        | TerminatorKind::RetF64(v)
        | TerminatorKind::RetBool(v)
        | TerminatorKind::RetV128(v)
        | TerminatorKind::RetStruct { ptr: v, .. } => f(v),
        TerminatorKind::RetVoid => {}
        TerminatorKind::Br(tgt) => {
            for a in &mut tgt.args {
                f(a);
            }
        }
        TerminatorKind::Cbr {
            cond,
            then_target,
            else_target,
        } => {
            f(cond);
            for a in &mut then_target.args {
                f(a);
            }
            for a in &mut else_target.args {
                f(a);
            }
        }
    }
}

pub fn resolve_alias<'a>(mut v: &'a str, aliases: &'a HashMap<String, String>) -> &'a str {
    let mut hops = 0;
    while let Some(next) = aliases.get(v) {
        v = next.as_str();
        hops += 1;
        if hops > 64 {
            break;
        }
    }
    v
}

fn rewrite_var(slot: &mut String, aliases: &HashMap<String, String>, transitive: bool) -> bool {
    if transitive {
        let resolved = resolve_alias(slot.as_str(), aliases);
        if resolved != slot.as_str() {
            *slot = resolved.to_string();
            true
        } else {
            false
        }
    } else if let Some(next) = aliases.get(slot.as_str()) {
        if next != slot {
            *slot = next.clone();
            true
        } else {
            false
        }
    } else {
        false
    }
}

/// Transitive alias rewrite on all uses of an instruction.
pub fn rewrite_uses_with_aliases(kind: &mut InstKind, aliases: &HashMap<String, String>) -> bool {
    if aliases.is_empty() {
        return false;
    }
    let mut changed = false;
    visit_inst_uses_mut(kind, |v| {
        changed |= rewrite_var(v, aliases, true);
    });
    changed
}

/// Transitive alias rewrite on all uses of a terminator.
pub fn rewrite_uses_in_term(kind: &mut TerminatorKind, aliases: &HashMap<String, String>) -> bool {
    if aliases.is_empty() {
        return false;
    }
    let mut changed = false;
    visit_term_uses_mut(kind, |v| {
        changed |= rewrite_var(v, aliases, true);
    });
    changed
}

/// Capture-avoiding simultaneous 1-hop variable renaming across a block (for TCO / loop rotation).
pub fn rename_vars_in_block(b: &mut Block, map: &HashMap<String, String>) {
    if map.is_empty() {
        return;
    }
    for inst in &mut b.insts {
        visit_inst_uses_mut(&mut inst.kind, |v| {
            let _ = rewrite_var(v, map, false);
        });
    }
    if let Some(ref mut term) = b.term {
        visit_term_uses_mut(&mut term.kind, |v| {
            let _ = rewrite_var(v, map, false);
        });
    }
}

/// Capture-avoiding simultaneous 1-hop variable renaming for an instruction's uses and def
/// (critical for inlining when a caller argument name matches a callee local name).
pub fn rename_def_and_uses_in_inst(kind: &mut InstKind, map: &HashMap<String, String>) {
    if map.is_empty() {
        return;
    }
    visit_inst_uses_mut(kind, |v| {
        let _ = rewrite_var(v, map, false);
    });
    if let Some(dst) = inst_dst_mut(kind) {
        if let Some(m) = map.get(dst.as_str()) {
            *dst = m.clone();
        }
    }
}
