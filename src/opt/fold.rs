use std::collections::HashMap;

use crate::ir::visit::{rewrite_uses_in_term, rewrite_uses_with_aliases};
use crate::ir::*;
use crate::sema::layout::StructLayout;

use super::{collect_all_var_names, next_unique_var};

// ============================================================================
// 3. Constant Folding, Algebraic Simplification & Copy Propagation
// ============================================================================

pub(super) fn simplify_constants_and_algebra(
    f: &mut Function,
    struct_layouts: &HashMap<String, StructLayout>,
    static_sizes: &HashMap<String, usize>,
) -> bool {
    let mut const_i64: HashMap<String, i64> = HashMap::new();
    let mut const_bool: HashMap<String, bool> = HashMap::new();
    let mut const_f32: HashMap<String, u32> = HashMap::new();
    let mut const_f64: HashMap<String, u64> = HashMap::new();
    let mut aliases: HashMap<String, String> = HashMap::new();
    let mut changed = false;

    // Collect existing constants first (SSA guarantees unique global definition per function).
    for b in &f.blocks {
        for inst in &b.insts {
            match &inst.kind {
                InstKind::ConstI64 { dst, val } => {
                    const_i64.insert(dst.clone(), *val);
                }
                InstKind::ConstBool { dst, val } => {
                    const_bool.insert(dst.clone(), *val);
                }
                InstKind::ConstF32 { dst, bits } => {
                    const_f32.insert(dst.clone(), *bits);
                }
                InstKind::ConstF64 { dst, bits } => {
                    const_f64.insert(dst.clone(), *bits);
                }
                _ => {}
            }
        }
    }

    let mut fresh_counter = 0usize;
    let mut existing_vars = collect_all_var_names(f);

    for b in &mut f.blocks {
        let mut new_insts = Vec::with_capacity(b.insts.len());
        for mut inst in std::mem::take(&mut b.insts) {
            // Apply known aliases to uses in this instruction.
            if rewrite_uses_with_aliases(&mut inst.kind, &aliases) {
                changed = true;
            }

            let line = inst.line;
            match inst.kind {
                InstKind::ConstI64 { ref dst, val } => {
                    const_i64.insert(dst.clone(), val);
                    new_insts.push(inst);
                }
                InstKind::ConstBool { ref dst, val } => {
                    const_bool.insert(dst.clone(), val);
                    new_insts.push(inst);
                }
                InstKind::ConstF32 { ref dst, bits } => {
                    const_f32.insert(dst.clone(), bits);
                    new_insts.push(inst);
                }
                InstKind::ConstF64 { ref dst, bits } => {
                    const_f64.insert(dst.clone(), bits);
                    new_insts.push(inst);
                }
                InstKind::BinF32 { dst, op, lhs, rhs } => {
                    if let (Some(&lb), Some(&rb)) = (const_f32.get(&lhs), const_f32.get(&rhs)) {
                        let a = f32::from_bits(lb);
                        let b = f32::from_bits(rb);
                        let res = match op {
                            BinOpF32::Add => a + b,
                            BinOpF32::Sub => a - b,
                            BinOpF32::Mul => a * b,
                            BinOpF32::Div => a / b,
                        };
                        let bits = res.to_bits();
                        const_f32.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF32 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::BinF32 { dst, op, lhs, rhs },
                        });
                    }
                }
                InstKind::UnaryF32 { dst, op, src } => {
                    if let Some(&sb) = const_f32.get(&src) {
                        let bits = match op {
                            UnaryOpF32::Neg => sb ^ (1u32 << 31),
                            UnaryOpF32::Abs => sb & !(1u32 << 31),
                            UnaryOpF32::Sqrt => f32::from_bits(sb).sqrt().to_bits(),
                        };
                        const_f32.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF32 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::UnaryF32 { dst, op, src },
                        });
                    }
                }
                InstKind::FmaF32 { dst, a, b, c } => {
                    if let (Some(&ab), Some(&bb), Some(&cb)) =
                        (const_f32.get(&a), const_f32.get(&b), const_f32.get(&c))
                    {
                        let bits = f32::from_bits(ab)
                            .mul_add(f32::from_bits(bb), f32::from_bits(cb))
                            .to_bits();
                        const_f32.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF32 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::FmaF32 { dst, a, b, c },
                        });
                    }
                }
                InstKind::CmpF32 { dst, op, lhs, rhs } => {
                    if let (Some(&lb), Some(&rb)) = (const_f32.get(&lhs), const_f32.get(&rhs)) {
                        let a = f32::from_bits(lb);
                        let b = f32::from_bits(rb);
                        let val = match op {
                            CmpOpF32::Eq => a == b,
                            CmpOpF32::Ne => a != b,
                            CmpOpF32::Lt => a < b,
                            CmpOpF32::Le => a <= b,
                            CmpOpF32::Gt => a > b,
                            CmpOpF32::Ge => a >= b,
                        };
                        const_bool.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstBool { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::CmpF32 { dst, op, lhs, rhs },
                        });
                    }
                }
                InstKind::SelectF32 { dst, cond, then_val, else_val } => {
                    if let Some(c) = const_bool.get(&cond).copied() {
                        let chosen = if c { then_val } else { else_val };
                        if let Some(&v) = const_f32.get(&chosen) {
                            const_f32.insert(dst.clone(), v);
                        }
                        aliases.insert(dst, chosen);
                        changed = true;
                    } else if then_val == else_val {
                        if let Some(&v) = const_f32.get(&then_val) {
                            const_f32.insert(dst.clone(), v);
                        }
                        aliases.insert(dst, then_val);
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::SelectF32 { dst, cond, then_val, else_val },
                        });
                    }
                }
                InstKind::F32FromF64 { dst, src } => {
                    if let Some(&sb) = const_f64.get(&src) {
                        let bits = (f64::from_bits(sb) as f32).to_bits();
                        const_f32.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF32 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::F32FromF64 { dst, src },
                        });
                    }
                }
                InstKind::F64FromF32 { dst, src } => {
                    if let Some(&sb) = const_f32.get(&src) {
                        let bits = (f32::from_bits(sb) as f64).to_bits();
                        const_f64.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF64 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::F64FromF32 { dst, src },
                        });
                    }
                }
                InstKind::F32FromI64 { dst, src } => {
                    if let Some(&v) = const_i64.get(&src) {
                        let bits = (v as f32).to_bits();
                        const_f32.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF32 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::F32FromI64 { dst, src },
                        });
                    }
                }
                InstKind::F32ToI64 { dst, src } => {
                    if let Some(&sb) = const_f32.get(&src) {
                        let val = f32::from_bits(sb) as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::F32ToI64 { dst, src },
                        });
                    }
                }
                InstKind::F32ToBits { dst, src } => {
                    if let Some(&sb) = const_f32.get(&src) {
                        let val = (sb as u64) as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::F32ToBits { dst, src },
                        });
                    }
                }
                InstKind::F32FromBits { dst, src } => {
                    if let Some(&v) = const_i64.get(&src) {
                        let bits = v as u32;
                        const_f32.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF32 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::F32FromBits { dst, src },
                        });
                    }
                }
                InstKind::SextI8 { dst, src } => {
                    if let Some(&v) = const_i64.get(&src) {
                        let val = (v as i8) as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::SextI8 { dst, src },
                        });
                    }
                }
                InstKind::SextI16 { dst, src } => {
                    if let Some(&v) = const_i64.get(&src) {
                        let val = (v as i16) as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::SextI16 { dst, src },
                        });
                    }
                }
                InstKind::SextI32 { dst, src } => {
                    if let Some(&v) = const_i64.get(&src) {
                        let val = (v as i32) as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::SextI32 { dst, src },
                        });
                    }
                }
                InstKind::ZextU32 { dst, src } => {
                    if let Some(&v) = const_i64.get(&src) {
                        let val = (v as u32) as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ZextU32 { dst, src },
                        });
                    }
                }
                InstKind::BinF64 { dst, op, lhs, rhs } => {
                    if let (Some(&lb), Some(&rb)) = (const_f64.get(&lhs), const_f64.get(&rhs)) {
                        let a = f64::from_bits(lb);
                        let b = f64::from_bits(rb);
                        let res = match op {
                            BinOpF64::Add => a + b,
                            BinOpF64::Sub => a - b,
                            BinOpF64::Mul => a * b,
                            BinOpF64::Div => a / b,
                        };
                        let bits = res.to_bits();
                        const_f64.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF64 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::BinF64 { dst, op, lhs, rhs },
                        });
                    }
                }
                InstKind::UnaryF64 { dst, op, src } => {
                    if let Some(&sb) = const_f64.get(&src) {
                        let bits = match op {
                            UnaryOpF64::Neg => sb ^ (1u64 << 63),
                            UnaryOpF64::Abs => sb & !(1u64 << 63),
                            UnaryOpF64::Sqrt => f64::from_bits(sb).sqrt().to_bits(),
                        };
                        const_f64.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF64 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::UnaryF64 { dst, op, src },
                        });
                    }
                }
                InstKind::FmaF64 { dst, a, b, c } => {
                    if let (Some(&ab), Some(&bb), Some(&cb)) =
                        (const_f64.get(&a), const_f64.get(&b), const_f64.get(&c))
                    {
                        let bits = f64::from_bits(ab)
                            .mul_add(f64::from_bits(bb), f64::from_bits(cb))
                            .to_bits();
                        const_f64.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF64 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::FmaF64 { dst, a, b, c },
                        });
                    }
                }
                InstKind::CmpF64 { dst, op, lhs, rhs } => {
                    if let (Some(&lb), Some(&rb)) = (const_f64.get(&lhs), const_f64.get(&rhs)) {
                        let a = f64::from_bits(lb);
                        let b = f64::from_bits(rb);
                        let val = match op {
                            CmpOpF64::Eq => a == b,
                            CmpOpF64::Ne => a != b,
                            CmpOpF64::Lt => a < b,
                            CmpOpF64::Le => a <= b,
                            CmpOpF64::Gt => a > b,
                            CmpOpF64::Ge => a >= b,
                        };
                        const_bool.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstBool { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::CmpF64 { dst, op, lhs, rhs },
                        });
                    }
                }
                InstKind::F64FromI64 { dst, src } => {
                    if let Some(&v) = const_i64.get(&src) {
                        let bits = (v as f64).to_bits();
                        const_f64.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF64 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::F64FromI64 { dst, src },
                        });
                    }
                }
                InstKind::F64ToBits { dst, src } => {
                    if let Some(&sb) = const_f64.get(&src) {
                        let val = sb as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::F64ToBits { dst, src },
                        });
                    }
                }
                InstKind::F64FromBits { dst, src } => {
                    if let Some(&v) = const_i64.get(&src) {
                        let bits = v as u64;
                        const_f64.insert(dst.clone(), bits);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstF64 { dst, bits },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::F64FromBits { dst, src },
                        });
                    }
                }
                InstKind::BinI64 { dst, op, lhs, rhs } => {
                    let lc = const_i64.get(&lhs).copied();
                    let rc = const_i64.get(&rhs).copied();
                    if let (Some(a), Some(b)) = (lc, rc) {
                        let folded = match op {
                            BinOpI64::Add => Some(a.wrapping_add(b)),
                            BinOpI64::Sub => Some(a.wrapping_sub(b)),
                            BinOpI64::Mul => Some(a.wrapping_mul(b)),
                            BinOpI64::Div => (b != 0).then(|| a.wrapping_div(b)),
                            BinOpI64::Rem => (b != 0).then(|| a.wrapping_rem(b)),
                            BinOpI64::And => Some(a & b),
                            BinOpI64::Or => Some(a | b),
                            BinOpI64::Xor => Some(a ^ b),
                            BinOpI64::Shl => Some(a.wrapping_shl((b & 63) as u32)),
                            BinOpI64::Shr => Some(a.wrapping_shr((b & 63) as u32)),
                            BinOpI64::UShr => Some(((a as u64).wrapping_shr((b & 63) as u32)) as i64),
                        };
                        if let Some(v) = folded {
                            const_i64.insert(dst.clone(), v);
                            new_insts.push(Inst {
                                line,
                                kind: InstKind::ConstI64 { dst, val: v },
                            });
                            changed = true;
                            continue;
                        }
                    }

                    // Algebraic simplifications
                    let simplified: Option<Result<String, InstKind>> = match op {
                        BinOpI64::Add => {
                            if rc == Some(0) {
                                Some(Ok(lhs.clone()))
                            } else if lc == Some(0) {
                                Some(Ok(rhs.clone()))
                            } else {
                                None
                            }
                        }
                        BinOpI64::Sub => {
                            if rc == Some(0) {
                                Some(Ok(lhs.clone()))
                            } else if lhs == rhs {
                                Some(Err(InstKind::ConstI64 { dst: dst.clone(), val: 0 }))
                            } else {
                                None
                            }
                        }
                        BinOpI64::Mul => {
                            if rc == Some(0) || lc == Some(0) {
                                Some(Err(InstKind::ConstI64 { dst: dst.clone(), val: 0 }))
                            } else if rc == Some(1) {
                                Some(Ok(lhs.clone()))
                            } else if lc == Some(1) {
                                Some(Ok(rhs.clone()))
                            } else if rc == Some(-1) {
                                Some(Err(InstKind::NegI64 { dst: dst.clone(), src: lhs.clone() }))
                            } else if lc == Some(-1) {
                                Some(Err(InstKind::NegI64 { dst: dst.clone(), src: rhs.clone() }))
                            } else if let Some(k) = rc.and_then(exact_pow2_shift) {
                                // x * 2^k -> x << k
                                let k_var = next_unique_var(&mut existing_vars, &mut fresh_counter, "__sh");
                                const_i64.insert(k_var.clone(), k);
                                new_insts.push(Inst {
                                    line,
                                    kind: InstKind::ConstI64 { dst: k_var.clone(), val: k },
                                });
                                Some(Err(InstKind::BinI64 {
                                    dst: dst.clone(),
                                    op: BinOpI64::Shl,
                                    lhs: lhs.clone(),
                                    rhs: k_var,
                                }))
                            } else if let Some(k) = lc.and_then(exact_pow2_shift) {
                                let k_var = next_unique_var(&mut existing_vars, &mut fresh_counter, "__sh");
                                const_i64.insert(k_var.clone(), k);
                                new_insts.push(Inst {
                                    line,
                                    kind: InstKind::ConstI64 { dst: k_var.clone(), val: k },
                                });
                                Some(Err(InstKind::BinI64 {
                                    dst: dst.clone(),
                                    op: BinOpI64::Shl,
                                    lhs: rhs.clone(),
                                    rhs: k_var,
                                }))
                            } else {
                                None
                            }
                        }
                        BinOpI64::Div => {
                            if rc == Some(1) {
                                Some(Ok(lhs.clone()))
                            } else {
                                None
                            }
                        }
                        BinOpI64::Rem => {
                            if rc == Some(1) {
                                Some(Err(InstKind::ConstI64 { dst: dst.clone(), val: 0 }))
                            } else {
                                None
                            }
                        }
                        BinOpI64::And => {
                            if rc == Some(0) || lc == Some(0) {
                                Some(Err(InstKind::ConstI64 { dst: dst.clone(), val: 0 }))
                            } else if rc == Some(-1) || lhs == rhs {
                                Some(Ok(lhs.clone()))
                            } else if lc == Some(-1) {
                                Some(Ok(rhs.clone()))
                            } else {
                                None
                            }
                        }
                        BinOpI64::Or => {
                            if rc == Some(0) || lhs == rhs {
                                Some(Ok(lhs.clone()))
                            } else if lc == Some(0) {
                                Some(Ok(rhs.clone()))
                            } else if rc == Some(-1) || lc == Some(-1) {
                                Some(Err(InstKind::ConstI64 { dst: dst.clone(), val: -1 }))
                            } else {
                                None
                            }
                        }
                        BinOpI64::Xor => {
                            if rc == Some(0) {
                                Some(Ok(lhs.clone()))
                            } else if lc == Some(0) {
                                Some(Ok(rhs.clone()))
                            } else if lhs == rhs {
                                Some(Err(InstKind::ConstI64 { dst: dst.clone(), val: 0 }))
                            } else {
                                None
                            }
                        }
                        BinOpI64::Shl | BinOpI64::Shr | BinOpI64::UShr => {
                            if rc.map(|v| (v & 63) == 0).unwrap_or(false) {
                                Some(Ok(lhs.clone()))
                            } else {
                                None
                            }
                        }
                    };

                    match simplified {
                        Some(Ok(alias_target)) => {
                            if let Some(&v) = const_i64.get(&alias_target) {
                                const_i64.insert(dst.clone(), v);
                            }
                            aliases.insert(dst, alias_target);
                            changed = true;
                        }
                        Some(Err(new_kind)) => {
                            if let InstKind::ConstI64 { ref dst, val } = new_kind {
                                const_i64.insert(dst.clone(), val);
                            }
                            new_insts.push(Inst { line, kind: new_kind });
                            changed = true;
                        }
                        None => {
                            new_insts.push(Inst {
                                line,
                                kind: InstKind::BinI64 { dst, op, lhs, rhs },
                            });
                        }
                    }
                }
                InstKind::NegI64 { dst, src } => {
                    if let Some(a) = const_i64.get(&src).copied() {
                        let v = a.wrapping_neg();
                        const_i64.insert(dst.clone(), v);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val: v },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst { line, kind: InstKind::NegI64 { dst, src } });
                    }
                }
                InstKind::CtzI64 { dst, src } => {
                    if let Some(a) = const_i64.get(&src).copied() {
                        let v = (a as u64).trailing_zeros() as i64;
                        const_i64.insert(dst.clone(), v);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val: v },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst { line, kind: InstKind::CtzI64 { dst, src } });
                    }
                }
                InstKind::CmpI64 { dst, op, lhs, rhs } => {
                    if let (Some(a), Some(b)) = (const_i64.get(&lhs).copied(), const_i64.get(&rhs).copied()) {
                        let v = eval_cmp(op, a, b);
                        const_bool.insert(dst.clone(), v);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstBool { dst, val: v },
                        });
                        changed = true;
                    } else if lhs == rhs {
                        let v = matches!(op, CmpOpI64::Eq | CmpOpI64::Le | CmpOpI64::Ge);
                        const_bool.insert(dst.clone(), v);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstBool { dst, val: v },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::CmpI64 { dst, op, lhs, rhs },
                        });
                    }
                }
                InstKind::NotBool { dst, src } => {
                    if let Some(a) = const_bool.get(&src).copied() {
                        const_bool.insert(dst.clone(), !a);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstBool { dst, val: !a },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst { line, kind: InstKind::NotBool { dst, src } });
                    }
                }
                InstKind::BinBool { dst, op, lhs, rhs } => {
                    let lc = const_bool.get(&lhs).copied();
                    let rc = const_bool.get(&rhs).copied();
                    if let (Some(a), Some(b)) = (lc, rc) {
                        let v = match op {
                            BoolBinOp::And => a && b,
                            BoolBinOp::Or => a || b,
                        };
                        const_bool.insert(dst.clone(), v);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstBool { dst, val: v },
                        });
                        changed = true;
                    } else {
                        let res = match op {
                            BoolBinOp::And => {
                                if lc == Some(false) || rc == Some(false) {
                                    Some(Err(false))
                                } else if rc == Some(true) || lhs == rhs {
                                    Some(Ok(lhs.clone()))
                                } else if lc == Some(true) {
                                    Some(Ok(rhs.clone()))
                                } else {
                                    None
                                }
                            }
                            BoolBinOp::Or => {
                                if lc == Some(true) || rc == Some(true) {
                                    Some(Err(true))
                                } else if rc == Some(false) || lhs == rhs {
                                    Some(Ok(lhs.clone()))
                                } else if lc == Some(false) {
                                    Some(Ok(rhs.clone()))
                                } else {
                                    None
                                }
                            }
                        };
                        match res {
                            Some(Ok(target)) => {
                                if let Some(&v) = const_bool.get(&target) {
                                    const_bool.insert(dst.clone(), v);
                                }
                                aliases.insert(dst, target);
                                changed = true;
                            }
                            Some(Err(v)) => {
                                const_bool.insert(dst.clone(), v);
                                new_insts.push(Inst {
                                    line,
                                    kind: InstKind::ConstBool { dst, val: v },
                                });
                                changed = true;
                            }
                            None => new_insts.push(Inst {
                                line,
                                kind: InstKind::BinBool { dst, op, lhs, rhs },
                            }),
                        }
                    }
                }
                InstKind::SelectI64 { dst, cond, then_val, else_val } => {
                    if let Some(c) = const_bool.get(&cond).copied() {
                        let chosen = if c { then_val } else { else_val };
                        if let Some(&v) = const_i64.get(&chosen) {
                            const_i64.insert(dst.clone(), v);
                        }
                        aliases.insert(dst, chosen);
                        changed = true;
                    } else if then_val == else_val {
                        if let Some(&v) = const_i64.get(&then_val) {
                            const_i64.insert(dst.clone(), v);
                        }
                        aliases.insert(dst, then_val);
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::SelectI64 { dst, cond, then_val, else_val },
                        });
                    }
                }
                InstKind::StructSize { dst, struct_name } => {
                    if let Some(layout) = struct_layouts.get(&struct_name) {
                        let val = layout.size as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::StructSize { dst, struct_name },
                        });
                    }
                }
                InstKind::StructAlign { dst, struct_name } => {
                    if let Some(layout) = struct_layouts.get(&struct_name) {
                        let val = layout.align as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::StructAlign { dst, struct_name },
                        });
                    }
                }
                InstKind::StructOffset { dst, struct_name, field } => {
                    if let Some(fl) = struct_layouts.get(&struct_name).and_then(|l| l.field(&field)) {
                        let val = fl.offset as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::StructOffset { dst, struct_name, field },
                        });
                    }
                }
                InstKind::StaticLen { dst, name } => {
                    if let Some(&sz) = static_sizes.get(&name) {
                        let val = sz as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::StaticLen { dst, name },
                        });
                    }
                }
                InstKind::FieldPtr { dst, struct_name, field, base } => {
                    if let Some(fl) = struct_layouts.get(&struct_name).and_then(|l| l.field(&field)) {
                        if fl.offset == 0 {
                            if let Some(&v) = const_i64.get(&base) {
                                const_i64.insert(dst.clone(), v);
                            }
                            aliases.insert(dst, base);
                            changed = true;
                        } else {
                            new_insts.push(Inst {
                                line,
                                kind: InstKind::FieldPtr { dst, struct_name, field, base },
                            });
                        }
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::FieldPtr { dst, struct_name, field, base },
                        });
                    }
                }
                InstKind::FieldLen { dst, struct_name, field } => {
                    if let Some(len) = struct_layouts
                        .get(&struct_name)
                        .and_then(|l| l.field(&field))
                        .and_then(|fl| fl.ty.array_elem())
                        .map(|(_, len)| len)
                    {
                        let val = len as i64;
                        const_i64.insert(dst.clone(), val);
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::ConstI64 { dst, val },
                        });
                        changed = true;
                    } else {
                        new_insts.push(Inst {
                            line,
                            kind: InstKind::FieldLen { dst, struct_name, field },
                        });
                    }
                }
                InstKind::FieldElemPtr { dst, struct_name, field, base, idx } => {
                    if const_i64.get(&idx) == Some(&0) {
                        if let Some(fl) = struct_layouts.get(&struct_name).and_then(|l| l.field(&field)) {
                            if fl.offset == 0 {
                                if let Some(&v) = const_i64.get(&base) {
                                    const_i64.insert(dst.clone(), v);
                                }
                                aliases.insert(dst, base);
                            } else {
                                new_insts.push(Inst {
                                    line,
                                    kind: InstKind::FieldPtr { dst, struct_name, field, base },
                                });
                            }
                            changed = true;
                            continue;
                        }
                    }
                    new_insts.push(Inst {
                        line,
                        kind: InstKind::FieldElemPtr { dst, struct_name, field, base, idx },
                    });
                }
                other => {
                    new_insts.push(Inst { line, kind: other });
                }
            }
        }
        b.insts = new_insts;

        // Apply aliases & constant branch folding to terminator.
        if let Some(ref mut term) = b.term {
            if rewrite_uses_in_term(&mut term.kind, &aliases) {
                changed = true;
            }
            if let TerminatorKind::Cbr { cond, then_target, else_target } = &term.kind {
                if let Some(&c) = const_bool.get(cond) {
                    let chosen = if c { then_target.clone() } else { else_target.clone() };
                    term.kind = TerminatorKind::Br(chosen);
                    changed = true;
                } else if then_target == else_target {
                    term.kind = TerminatorKind::Br(then_target.clone());
                    changed = true;
                }
            }
        }
    }

    // Second sweep to propagate aliases into blocks that appeared earlier in block order.
    if !aliases.is_empty() {
        for b in &mut f.blocks {
            for inst in &mut b.insts {
                if rewrite_uses_with_aliases(&mut inst.kind, &aliases) {
                    changed = true;
                }
            }
            if let Some(ref mut term) = b.term {
                if rewrite_uses_in_term(&mut term.kind, &aliases) {
                    changed = true;
                }
            }
        }
    }

    changed
}

fn exact_pow2_shift(n: i64) -> Option<i64> {
    if n > 1 && (n as u64).is_power_of_two() {
        let k = (n as u64).trailing_zeros() as i64;
        if (1..=62).contains(&k) {
            return Some(k);
        }
    }
    None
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

// ============================================================================
// 4. Local Common Subexpression Elimination (CSE)
// ============================================================================

#[derive(Hash, PartialEq, Eq)]
enum ExprKey {
    ConstI64(i64),
    ConstBool(bool),
    BinI64(u8, String, String),
    NegI64(String),
    CtzI64(String),
    CmpI64(u8, String, String),
    NotBool(String),
    BinBool(u8, String, String),
    SelectI64(String, String, String),
    V128Zero,
    V128SplatU8(String),
    V128SplatI64(String),
    V128Bin(u8, String, String),
    V128Ext(String, String, u8),
    V128Not(String),
    V128ToI64(u8, String),
    ConstF64(u64),
    BinF64(u8, String, String),
    UnaryF64(u8, String),
    FmaF64(String, String, String),
    CmpF64(u8, String, String),
    SelectF64(String, String, String),
    F64FromI64(String),
    F64ToI64(String),
    F64ToBits(String),
    F64FromBits(String),
    ConstF32(u32),
    BinF32(u8, String, String),
    UnaryF32(u8, String),
    FmaF32(String, String, String),
    CmpF32(u8, String, String),
    SelectF32(String, String, String),
    F32FromF64(String),
    F64FromF32(String),
    F32FromI64(String),
    F32ToI64(String),
    F32ToBits(String),
    F32FromBits(String),
    SextI8(String),
    SextI16(String),
    SextI32(String),
    ZextU32(String),
    FnPtr(String),
    FieldPtr(String, String, String),
    FieldElemPtr(String, String, String, String),
    StaticPtr(String),
}

pub(super) fn local_cse(f: &mut Function) -> bool {
    let mut aliases: HashMap<String, String> = HashMap::new();
    let mut changed = false;

    for b in &mut f.blocks {
        let mut seen: HashMap<ExprKey, String> = HashMap::new();
        let mut new_insts = Vec::with_capacity(b.insts.len());

        for mut inst in std::mem::take(&mut b.insts) {
            if rewrite_uses_with_aliases(&mut inst.kind, &aliases) {
                changed = true;
            }
            let key_and_dst: Option<(ExprKey, String)> = match &inst.kind {
                InstKind::ConstI64 { dst, val } => Some((ExprKey::ConstI64(*val), dst.clone())),
                InstKind::ConstBool { dst, val } => Some((ExprKey::ConstBool(*val), dst.clone())),
                InstKind::BinI64 { dst, op, lhs, rhs } => {
                    // Skip Div/Rem in CSE so potential traps are never reordered or dropped.
                    if matches!(op, BinOpI64::Div | BinOpI64::Rem) {
                        None
                    } else {
                        let commutative = matches!(
                            op,
                            BinOpI64::Add | BinOpI64::Mul | BinOpI64::And | BinOpI64::Or | BinOpI64::Xor
                        );
                        let (a, c) = if commutative && lhs > rhs {
                            (rhs.clone(), lhs.clone())
                        } else {
                            (lhs.clone(), rhs.clone())
                        };
                        Some((ExprKey::BinI64(*op as u8, a, c), dst.clone()))
                    }
                }
                InstKind::NegI64 { dst, src } => Some((ExprKey::NegI64(src.clone()), dst.clone())),
                InstKind::CtzI64 { dst, src } => Some((ExprKey::CtzI64(src.clone()), dst.clone())),
                InstKind::CmpI64 { dst, op, lhs, rhs } => {
                    Some((ExprKey::CmpI64(*op as u8, lhs.clone(), rhs.clone()), dst.clone()))
                }
                InstKind::NotBool { dst, src } => Some((ExprKey::NotBool(src.clone()), dst.clone())),
                InstKind::BinBool { dst, op, lhs, rhs } => {
                    let (a, c) = if lhs > rhs {
                        (rhs.clone(), lhs.clone())
                    } else {
                        (lhs.clone(), rhs.clone())
                    };
                    Some((ExprKey::BinBool(*op as u8, a, c), dst.clone()))
                }
                InstKind::SelectI64 { dst, cond, then_val, else_val } => Some((
                    ExprKey::SelectI64(cond.clone(), then_val.clone(), else_val.clone()),
                    dst.clone(),
                )),
                InstKind::V128Zero { dst } => Some((ExprKey::V128Zero, dst.clone())),
                InstKind::V128SplatU8 { dst, src } => Some((ExprKey::V128SplatU8(src.clone()), dst.clone())),
                InstKind::V128SplatI64 { dst, src } => Some((ExprKey::V128SplatI64(src.clone()), dst.clone())),
                InstKind::V128Bin { dst, op, lhs, rhs } => {
                    let commutative = matches!(
                        op,
                        V128BinOp::AddU8
                            | V128BinOp::CmpEqU8
                            | V128BinOp::AddI64
                            | V128BinOp::And
                            | V128BinOp::Or
                            | V128BinOp::Xor
                    );
                    let (a, c) = if commutative && lhs > rhs {
                        (rhs.clone(), lhs.clone())
                    } else {
                        (lhs.clone(), rhs.clone())
                    };
                    Some((ExprKey::V128Bin(*op as u8, a, c), dst.clone()))
                }
                InstKind::V128Not { dst, src } => Some((ExprKey::V128Not(src.clone()), dst.clone())),
                InstKind::V128Ext { dst, lhs, rhs, idx } => {
                    Some((ExprKey::V128Ext(lhs.clone(), rhs.clone(), *idx), dst.clone()))
                }
                InstKind::V128ToI64 { dst, op, src } => {
                    Some((ExprKey::V128ToI64(*op as u8, src.clone()), dst.clone()))
                }
                InstKind::ConstF64 { dst, bits } => Some((ExprKey::ConstF64(*bits), dst.clone())),
                InstKind::BinF64 { dst, op, lhs, rhs } => {
                    Some((ExprKey::BinF64(*op as u8, lhs.clone(), rhs.clone()), dst.clone()))
                }
                InstKind::UnaryF64 { dst, op, src } => {
                    Some((ExprKey::UnaryF64(*op as u8, src.clone()), dst.clone()))
                }
                InstKind::FmaF64 { dst, a, b, c } => {
                    Some((ExprKey::FmaF64(a.clone(), b.clone(), c.clone()), dst.clone()))
                }
                InstKind::CmpF64 { dst, op, lhs, rhs } => {
                    Some((ExprKey::CmpF64(*op as u8, lhs.clone(), rhs.clone()), dst.clone()))
                }
                InstKind::SelectF64 { dst, cond, then_val, else_val } => Some((
                    ExprKey::SelectF64(cond.clone(), then_val.clone(), else_val.clone()),
                    dst.clone(),
                )),
                InstKind::F64FromI64 { dst, src } => Some((ExprKey::F64FromI64(src.clone()), dst.clone())),
                InstKind::F64ToI64 { dst, src } => Some((ExprKey::F64ToI64(src.clone()), dst.clone())),
                InstKind::F64ToBits { dst, src } => Some((ExprKey::F64ToBits(src.clone()), dst.clone())),
                InstKind::F64FromBits { dst, src } => Some((ExprKey::F64FromBits(src.clone()), dst.clone())),
                InstKind::ConstF32 { dst, bits } => Some((ExprKey::ConstF32(*bits), dst.clone())),
                InstKind::BinF32 { dst, op, lhs, rhs } => {
                    Some((ExprKey::BinF32(*op as u8, lhs.clone(), rhs.clone()), dst.clone()))
                }
                InstKind::UnaryF32 { dst, op, src } => {
                    Some((ExprKey::UnaryF32(*op as u8, src.clone()), dst.clone()))
                }
                InstKind::FmaF32 { dst, a, b, c } => {
                    Some((ExprKey::FmaF32(a.clone(), b.clone(), c.clone()), dst.clone()))
                }
                InstKind::CmpF32 { dst, op, lhs, rhs } => {
                    Some((ExprKey::CmpF32(*op as u8, lhs.clone(), rhs.clone()), dst.clone()))
                }
                InstKind::SelectF32 { dst, cond, then_val, else_val } => Some((
                    ExprKey::SelectF32(cond.clone(), then_val.clone(), else_val.clone()),
                    dst.clone(),
                )),
                InstKind::F32FromF64 { dst, src } => Some((ExprKey::F32FromF64(src.clone()), dst.clone())),
                InstKind::F64FromF32 { dst, src } => Some((ExprKey::F64FromF32(src.clone()), dst.clone())),
                InstKind::F32FromI64 { dst, src } => Some((ExprKey::F32FromI64(src.clone()), dst.clone())),
                InstKind::F32ToI64 { dst, src } => Some((ExprKey::F32ToI64(src.clone()), dst.clone())),
                InstKind::F32ToBits { dst, src } => Some((ExprKey::F32ToBits(src.clone()), dst.clone())),
                InstKind::F32FromBits { dst, src } => Some((ExprKey::F32FromBits(src.clone()), dst.clone())),
                InstKind::SextI8 { dst, src } => Some((ExprKey::SextI8(src.clone()), dst.clone())),
                InstKind::SextI16 { dst, src } => Some((ExprKey::SextI16(src.clone()), dst.clone())),
                InstKind::SextI32 { dst, src } => Some((ExprKey::SextI32(src.clone()), dst.clone())),
                InstKind::ZextU32 { dst, src } => Some((ExprKey::ZextU32(src.clone()), dst.clone())),
                InstKind::FnPtr { dst, callee } => Some((ExprKey::FnPtr(callee.clone()), dst.clone())),
                InstKind::FieldPtr { dst, struct_name, field, base } => Some((
                    ExprKey::FieldPtr(struct_name.clone(), field.clone(), base.clone()),
                    dst.clone(),
                )),
                InstKind::FieldElemPtr { dst, struct_name, field, base, idx } => Some((
                    ExprKey::FieldElemPtr(struct_name.clone(), field.clone(), base.clone(), idx.clone()),
                    dst.clone(),
                )),
                InstKind::StaticPtr { dst, name } => Some((ExprKey::StaticPtr(name.clone()), dst.clone())),
                _ => None,
            };

            if let Some((key, dst)) = key_and_dst {
                if let Some(prev) = seen.get(&key) {
                    aliases.insert(dst, prev.clone());
                    changed = true;
                    continue;
                }
                seen.insert(key, dst);
            }
            new_insts.push(inst);
        }
        b.insts = new_insts;
        if let Some(ref mut term) = b.term {
            if rewrite_uses_in_term(&mut term.kind, &aliases) {
                changed = true;
            }
        }
    }

    if !aliases.is_empty() {
        for b in &mut f.blocks {
            for inst in &mut b.insts {
                if rewrite_uses_with_aliases(&mut inst.kind, &aliases) {
                    changed = true;
                }
            }
            if let Some(ref mut term) = b.term {
                if rewrite_uses_in_term(&mut term.kind, &aliases) {
                    changed = true;
                }
            }
        }
    }

    changed
}
