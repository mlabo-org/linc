use std::collections::HashMap;

use crate::ir::{AbiType, Diagnostic, FieldType, Param, Type};
use crate::sema::layout::StructLayout;

pub const MAX_GPR_ARGS: usize = 8;
pub const MAX_FP_ARGS: usize = 8;
pub const MAX_STACK_ARG_BYTES: usize = 4096;

#[inline]
fn align_up(v: usize, align: usize) -> usize {
    debug_assert!(align.is_power_of_two());
    (v + align - 1) & !(align - 1)
}

/// Homogeneous Floating-point / Short-Vector Aggregate element bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HfaBase {
    F32,
    F64,
    V128,
}

impl HfaBase {
    pub fn elem_size(self) -> usize {
        match self {
            HfaBase::F32 => 4,
            HfaBase::F64 => 8,
            HfaBase::V128 => 16,
        }
    }
}

/// Darwin ARM64 composite classification derived from `StructLayout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructAbiClass {
    /// 1..=4 identical FP/SIMD leaves, tightly packed (`size == count * base.elem_size()`).
    Hfa {
        base: HfaBase,
        count: u8,
        size: usize,
        align: usize,
    },
    /// Non-HFA composite of 1..=16 bytes, passed/returned in `regs` (`1..=2`) GPRs.
    SmallGpr {
        regs: u8,
        size: usize,
        align: usize,
    },
    /// Non-HFA composite > 16 bytes, passed by pointer to caller-frame copy, returned via `x8`.
    LargeIndirect {
        size: usize,
        align: usize,
    },
}

/// Scalar/vector C-ABI kind carrying exact Darwin register extension & natural stack packing rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarAbiKind {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    Bool,
    F32,
    F64,
    V128,
}

impl ScalarAbiKind {
    /// Natural `(size, align)` in bytes on Apple Darwin ARM64 stack.
    pub fn size_align(self) -> (usize, usize) {
        match self {
            ScalarAbiKind::I8 | ScalarAbiKind::U8 | ScalarAbiKind::Bool => (1, 1),
            ScalarAbiKind::I16 | ScalarAbiKind::U16 => (2, 2),
            ScalarAbiKind::I32 | ScalarAbiKind::U32 | ScalarAbiKind::F32 => (4, 4),
            ScalarAbiKind::I64 | ScalarAbiKind::U64 | ScalarAbiKind::F64 => (8, 8),
            ScalarAbiKind::V128 => (16, 16),
        }
    }
}

/// Assigned Darwin ARM64 location for one parameter/argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiParamLoc {
    Gpr {
        reg: u32,
        kind: ScalarAbiKind,
    },
    FpReg {
        reg: u32,
        kind: ScalarAbiKind,
    },
    /// Overflow scalar packed at natural alignment on Apple Darwin ARM64 stack.
    StackScalar {
        byte_off: usize,
        kind: ScalarAbiKind,
    },
    /// HFA passed in `count` consecutive FP/SIMD regs `first_reg .. first_reg + count`.
    HfaRegs {
        first_reg: u32,
        base: HfaBase,
        count: u8,
        size: usize,
        align: usize,
    },
    /// HFA overflowed whole onto stack (no register/stack split).
    HfaStack {
        byte_off: usize,
        base: HfaBase,
        count: u8,
        size: usize,
        align: usize,
    },
    /// Small non-HFA struct (1..=16B) passed in `regs` consecutive GPRs `first_reg .. first_reg + regs`.
    SmallGprRegs {
        first_reg: u32,
        regs: u8,
        size: usize,
        align: usize,
    },
    /// Small non-HFA struct (1..=16B) overflowed whole onto stack (no register/stack split).
    SmallGprStack {
        byte_off: usize,
        size: usize,
        align: usize,
    },
    /// Large non-HFA struct (>16B): caller copies `size` bytes into `copy_slot_idx` and passes ptr in `x{reg}`.
    IndirectGpr {
        reg: u32,
        size: usize,
        align: usize,
        copy_slot_idx: usize,
    },
    /// Large non-HFA struct (>16B): caller copies `size` bytes into `copy_slot_idx` and passes 8B ptr at `byte_off`.
    IndirectStack {
        byte_off: usize,
        size: usize,
        align: usize,
        copy_slot_idx: usize,
    },
    /// Anonymous variadic (`...`) scalar argument on Apple Darwin ARM64: ALWAYS passed on the stack
    /// in an 8-byte-aligned 8-byte slot (`F32` promoted to `f64`, `Bool` zero-extended to 64/32 bits,
    /// `I64` and `F64` stored directly as 8 bytes).
    VariadicStack {
        byte_off: usize,
        kind: ScalarAbiKind,
    },
}

/// Assigned Darwin ARM64 location for a function's return value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiRetLoc {
    Void,
    Gpr0(ScalarAbiKind),
    Fp0(ScalarAbiKind),
    HfaRegs {
        base: HfaBase,
        count: u8,
        size: usize,
        align: usize,
    },
    SmallGprRegs {
        regs: u8,
        size: usize,
        align: usize,
    },
    /// Caller passes destination pointer in `x8` (does NOT consume `x0..x7`).
    IndirectX8 {
        size: usize,
        align: usize,
    },
}

/// Caller-frame scratch copy slot required for a `LargeIndirect` by-value struct argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndirectCopySlot {
    pub size: usize,
    pub align: usize,
}

/// Complete SSOT Darwin ARM64 calling-convention plan shared by `sema` and `arm64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbiFnPlan {
    pub params: Vec<AbiParamLoc>,
    pub ret: AbiRetLoc,
    pub gpr_used: usize,
    pub fp_used: usize,
    pub raw_stack_bytes: usize,
    pub stack_bytes_aligned16: usize,
    pub indirect_copy_slots: Vec<IndirectCopySlot>,
}

/// Classifies a `@Struct` according to the Apple Darwin ARM64 Procedure Call Standard:
/// HFA (`1..=4` identical FP/SIMD leaves, tightly packed), `SmallGpr` (`1..=16B`), or `LargeIndirect` (`>16B`).
pub fn classify_struct(
    struct_name: &str,
    layouts: &HashMap<String, StructLayout>,
) -> Option<StructAbiClass> {
    let layout = layouts.get(struct_name)?;
    let mut leaves: Vec<HfaBase> = Vec::with_capacity(4);
    if collect_hfa_leaves(layout, layouts, &mut leaves)
        && !leaves.is_empty()
        && leaves.len() <= 4
    {
        let base = leaves[0];
        if leaves.iter().all(|&b| b == base)
            && layout.size == leaves.len() * base.elem_size()
        {
            return Some(StructAbiClass::Hfa {
                base,
                count: leaves.len() as u8,
                size: layout.size,
                align: layout.align,
            });
        }
    }

    if layout.size <= 16 {
        let regs = layout.size.div_ceil(8).max(1) as u8;
        Some(StructAbiClass::SmallGpr {
            regs,
            size: layout.size,
            align: layout.align,
        })
    } else {
        Some(StructAbiClass::LargeIndirect {
            size: layout.size,
            align: layout.align,
        })
    }
}

fn collect_hfa_leaves(
    layout: &StructLayout,
    layouts: &HashMap<String, StructLayout>,
    out: &mut Vec<HfaBase>,
) -> bool {
    for f in &layout.fields {
        if !collect_field_hfa_leaves(&f.ty, layouts, out) {
            return false;
        }
    }
    true
}

fn collect_field_hfa_leaves(
    fty: &FieldType,
    layouts: &HashMap<String, StructLayout>,
    out: &mut Vec<HfaBase>,
) -> bool {
    if out.len() > 4 {
        return false;
    }
    match fty {
        FieldType::F32 => {
            if out.len() >= 4 {
                return false;
            }
            out.push(HfaBase::F32);
            true
        }
        FieldType::F64 => {
            if out.len() >= 4 {
                return false;
            }
            out.push(HfaBase::F64);
            true
        }
        FieldType::V128 => {
            if out.len() >= 4 {
                return false;
            }
            out.push(HfaBase::V128);
            true
        }
        FieldType::Struct(nested) => {
            let Some(nl) = layouts.get(nested) else {
                return false;
            };
            collect_hfa_leaves(nl, layouts, out)
        }
        FieldType::Array(elem, count) => {
            if *count == 0 || out.len() + *count > 4 {
                return false;
            }
            for _ in 0..*count {
                if !collect_field_hfa_leaves(elem, layouts, out) {
                    return false;
                }
            }
            true
        }
        FieldType::I8
        | FieldType::U8
        | FieldType::I16
        | FieldType::U16
        | FieldType::I32
        | FieldType::U32
        | FieldType::I64
        | FieldType::Bool => false,
    }
}

fn abi_to_scalar(ty: &AbiType) -> Option<ScalarAbiKind> {
    match ty {
        AbiType::I8 => Some(ScalarAbiKind::I8),
        AbiType::U8 => Some(ScalarAbiKind::U8),
        AbiType::I16 => Some(ScalarAbiKind::I16),
        AbiType::U16 => Some(ScalarAbiKind::U16),
        AbiType::I32 => Some(ScalarAbiKind::I32),
        AbiType::U32 => Some(ScalarAbiKind::U32),
        AbiType::I64 => Some(ScalarAbiKind::I64),
        AbiType::U64 => Some(ScalarAbiKind::U64),
        AbiType::Bool => Some(ScalarAbiKind::Bool),
        AbiType::F32 => Some(ScalarAbiKind::F32),
        AbiType::F64 => Some(ScalarAbiKind::F64),
        AbiType::V128 => Some(ScalarAbiKind::V128),
        AbiType::ValStruct(_) | AbiType::Void => None,
    }
}

/// Computes the complete Darwin ARM64 `AbiFnPlan` for a slice of parameter `AbiType`s and a return `AbiType`.
pub fn plan_types_abi(
    param_tys: &[AbiType],
    ret_abi: &AbiType,
    layouts: &HashMap<String, StructLayout>,
) -> Result<AbiFnPlan, String> {
    let ret = match ret_abi {
        AbiType::Void => AbiRetLoc::Void,
        AbiType::ValStruct(sname) => {
            let cls = classify_struct(sname, layouts)
                .ok_or_else(|| format!("unknown struct `@{}` in return ABI", sname))?;
            match cls {
                StructAbiClass::Hfa {
                    base,
                    count,
                    size,
                    align,
                } => AbiRetLoc::HfaRegs {
                    base,
                    count,
                    size,
                    align,
                },
                StructAbiClass::SmallGpr { regs, size, align } => {
                    AbiRetLoc::SmallGprRegs { regs, size, align }
                }
                StructAbiClass::LargeIndirect { size, align } => {
                    AbiRetLoc::IndirectX8 { size, align }
                }
            }
        }
        other => {
            let kind = abi_to_scalar(other).ok_or_else(|| "invalid return ABI type".to_string())?;
            match kind {
                ScalarAbiKind::F32 | ScalarAbiKind::F64 | ScalarAbiKind::V128 => {
                    AbiRetLoc::Fp0(kind)
                }
                _ => AbiRetLoc::Gpr0(kind),
            }
        }
    };

    let mut g_idx = 0usize;
    let mut v_idx = 0usize;
    let mut stack_off = 0usize;
    let mut params = Vec::with_capacity(param_tys.len());
    let mut indirect_copy_slots = Vec::new();

    for pty in param_tys {
        match pty {
            AbiType::Void => return Err("parameter cannot have `void` ABI type".to_string()),
            AbiType::ValStruct(sname) => {
                let cls = classify_struct(sname, layouts)
                    .ok_or_else(|| format!("unknown struct `@{}` in parameter ABI", sname))?;
                match cls {
                    StructAbiClass::Hfa {
                        base,
                        count,
                        size,
                        align,
                    } => {
                        let cnt = count as usize;
                        if v_idx + cnt <= MAX_FP_ARGS {
                            let first_reg = v_idx as u32;
                            v_idx += cnt;
                            params.push(AbiParamLoc::HfaRegs {
                                first_reg,
                                base,
                                count,
                                size,
                                align,
                            });
                        } else {
                            // No register/stack split: exhaust remaining FP/SIMD registers.
                            v_idx = MAX_FP_ARGS;
                            stack_off = align_up(stack_off, align.max(1));
                            let byte_off = stack_off;
                            stack_off += size;
                            params.push(AbiParamLoc::HfaStack {
                                byte_off,
                                base,
                                count,
                                size,
                                align,
                            });
                        }
                    }
                    StructAbiClass::SmallGpr { regs, size, align } => {
                        let cnt = regs as usize;
                        if g_idx + cnt <= MAX_GPR_ARGS {
                            let first_reg = g_idx as u32;
                            g_idx += cnt;
                            params.push(AbiParamLoc::SmallGprRegs {
                                first_reg,
                                regs,
                                size,
                                align,
                            });
                        } else {
                            // No register/stack split: exhaust remaining GPRs.
                            g_idx = MAX_GPR_ARGS;
                            stack_off = align_up(stack_off, align.max(1));
                            let byte_off = stack_off;
                            stack_off += size;
                            params.push(AbiParamLoc::SmallGprStack {
                                byte_off,
                                size,
                                align,
                            });
                        }
                    }
                    StructAbiClass::LargeIndirect { size, align } => {
                        let copy_slot_idx = indirect_copy_slots.len();
                        indirect_copy_slots.push(IndirectCopySlot { size, align });
                        if g_idx < MAX_GPR_ARGS {
                            let reg = g_idx as u32;
                            g_idx += 1;
                            params.push(AbiParamLoc::IndirectGpr {
                                reg,
                                size,
                                align,
                                copy_slot_idx,
                            });
                        } else {
                            stack_off = align_up(stack_off, 8);
                            let byte_off = stack_off;
                            stack_off += 8;
                            params.push(AbiParamLoc::IndirectStack {
                                byte_off,
                                size,
                                align,
                                copy_slot_idx,
                            });
                        }
                    }
                }
            }
            other => {
                let kind = abi_to_scalar(other).ok_or_else(|| "invalid parameter ABI type".to_string())?;
                match kind {
                    ScalarAbiKind::F32 | ScalarAbiKind::F64 | ScalarAbiKind::V128 => {
                        if v_idx < MAX_FP_ARGS {
                            let reg = v_idx as u32;
                            v_idx += 1;
                            params.push(AbiParamLoc::FpReg { reg, kind });
                        } else {
                            let (sz, al) = kind.size_align();
                            stack_off = align_up(stack_off, al);
                            let byte_off = stack_off;
                            stack_off += sz;
                            params.push(AbiParamLoc::StackScalar { byte_off, kind });
                        }
                    }
                    _ => {
                        if g_idx < MAX_GPR_ARGS {
                            let reg = g_idx as u32;
                            g_idx += 1;
                            params.push(AbiParamLoc::Gpr { reg, kind });
                        } else {
                            let (sz, al) = kind.size_align();
                            stack_off = align_up(stack_off, al);
                            let byte_off = stack_off;
                            stack_off += sz;
                            params.push(AbiParamLoc::StackScalar { byte_off, kind });
                        }
                    }
                }
            }
        }
    }

    let stack_bytes_aligned16 = if stack_off == 0 {
        0
    } else {
        align_up(stack_off, 16)
    };

    Ok(AbiFnPlan {
        params,
        ret,
        gpr_used: g_idx,
        fp_used: v_idx,
        raw_stack_bytes: stack_off,
        stack_bytes_aligned16,
        indirect_copy_slots,
    })
}

/// Computes the complete Darwin ARM64 `AbiFnPlan` for a `Function`, `ExternFn`, or `FnTypeDecl`.
pub fn plan_fn_abi(
    params: &[Param],
    ret_abi: &AbiType,
    layouts: &HashMap<String, StructLayout>,
) -> Result<AbiFnPlan, String> {
    let tys: Vec<AbiType> = params.iter().map(|p| p.abi_ty.clone()).collect();
    plan_types_abi(&tys, ret_abi, layouts)
}

/// Computes the complete Apple Darwin ARM64 `AbiFnPlan` for a variadic `extern fn` call site.
/// Fixed parameters use normal register / naturally-aligned stack placement; all anonymous
/// variadic (`...`) arguments are placed unconditionally on the stack in 8-byte-aligned 8-byte
/// slots (`VariadicStack`) without consuming remaining `x0..x7` / `v0..v7` registers.
pub fn plan_variadic_call_abi(
    fixed_params: &[Param],
    var_arg_types: &[Type],
    ret_abi: &AbiType,
    layouts: &HashMap<String, StructLayout>,
) -> Result<AbiFnPlan, String> {
    let mut plan = plan_fn_abi(fixed_params, ret_abi, layouts)?;
    let mut stack_off = plan.raw_stack_bytes;
    plan.params.reserve(var_arg_types.len());

    for &ty in var_arg_types {
        let kind = match ty {
            Type::I64 => ScalarAbiKind::I64,
            Type::F64 => ScalarAbiKind::F64,
            // C default argument promotions (Darwin ARM64): float -> double, bool -> u32 in 8B slot.
            Type::F32 => ScalarAbiKind::F32,
            Type::Bool => ScalarAbiKind::Bool,
            other => {
                return Err(format!(
                    "unsupported variadic argument type `{}` (only `i64`, `f64`, `f32`, `bool` are supported)",
                    other
                ));
            }
        };
        stack_off = align_up(stack_off, 8);
        let byte_off = stack_off;
        stack_off += 8;
        plan.params.push(AbiParamLoc::VariadicStack { byte_off, kind });
    }

    plan.raw_stack_bytes = stack_off;
    plan.stack_bytes_aligned16 = if stack_off == 0 {
        0
    } else {
        align_up(stack_off, 16)
    };
    Ok(plan)
}

/// Validates function/extern/fn.type ABI parameters & return type against Darwin ARM64 limits.
#[allow(clippy::too_many_arguments)]
pub fn validate_fn_abi_diags(
    params: &[Param],
    ret_abi: &AbiType,
    layouts: &HashMap<String, StructLayout>,
    kind_label: &str,
    name: &str,
    file: Option<&str>,
    line: usize,
    diags: &mut Vec<Diagnostic>,
) {
    match plan_fn_abi(params, ret_abi, layouts) {
        Ok(plan) => {
            if plan.stack_bytes_aligned16 > MAX_STACK_ARG_BYTES {
                diags.push(
                    Diagnostic::new(
                        "E_ABI_LIMIT",
                        line,
                        format!(
                            "{} `@{}` requires {} stack argument bytes (max {})",
                            kind_label, name, plan.stack_bytes_aligned16, MAX_STACK_ARG_BYTES
                        ),
                        "Pass large argument bundles via a struct pointer instead of overflowing the stack argument area.",
                    )
                    .with_opt_file(file),
                );
            }
        }
        Err(_) => {
            // Unknown struct errors are already reported explicitly by `sema::checker`.
        }
    }
}
