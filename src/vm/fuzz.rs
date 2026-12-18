use std::collections::{HashMap, HashSet};

use crate::ir::{demangle_leaf, AbiType, Diagnostic, Effect, Param, Program, Type, ValueLit};

use super::{check_preconditions, eval_function, VmVal};

pub struct FuzzReport {
    pub diagnostics: Vec<Diagnostic>,
    pub tests_passed: usize,
    pub contract_samples_checked: usize,
}

/// Runs embedded `test` declarations and performs the automatic boundary-value
/// contract & trap counterexample sweep across all eligible `eff[pure]` functions.
/// Intended to be invoked after static verification (`sema::verify_static`) succeeds.
pub fn run_tests_and_fuzz(prog: &Program) -> FuzzReport {
    let empty = HashSet::new();
    run_tests_and_fuzz_filtered(prog, &empty)
}

/// Runs embedded `test` declarations and performs the automatic boundary-value
/// contract & trap counterexample sweep across all eligible `eff[pure]` functions,
/// skipping any `TestCase` or `Function` whose `file_id` is in `skip_file_ids`.
pub fn run_tests_and_fuzz_filtered(prog: &Program, skip_file_ids: &HashSet<u16>) -> FuzzReport {
    let mut diags = Vec::new();
    let fn_display: HashMap<&str, &str> = prog
        .functions
        .iter()
        .map(|f| (f.name.as_str(), f.display_name()))
        .collect();

    // 1. Run embedded tests via reference VM
    let mut tests_passed = 0usize;
    for t in &prog.tests {
        if skip_file_ids.contains(&t.file_id) {
            continue;
        }
        let test_file = prog.file_table.get(t.file_id);
        let callee_disp = fn_display
            .get(t.callee.as_str())
            .copied()
            .unwrap_or_else(|| demangle_leaf(&t.callee));
        let vm_args: Vec<VmVal> = t
            .args
            .iter()
            .map(|a| match a {
                ValueLit::I64(n) => VmVal::I64(*n),
                ValueLit::Bool(b) => VmVal::Bool(*b),
            })
            .collect();
        match eval_function(prog, &t.callee, &vm_args) {
            Ok((ret_val, _stdout)) => {
                let expected_vm = match t.expected {
                    ValueLit::I64(n) => VmVal::I64(n),
                    ValueLit::Bool(b) => VmVal::Bool(b),
                };
                if ret_val == expected_vm {
                    tests_passed += 1;
                } else {
                    diags.push(
                        Diagnostic::new(
                            "E_TEST_FAILED",
                            t.line,
                            format!("embedded test `{}` failed", t.name),
                            "Fix the implementation of the tested function or update the test expectation.",
                        )
                        .with_opt_file(test_file)
                        .with_expected_actual(expected_vm.to_string(), ret_val.to_string()),
                    );
                }
            }
            Err(err) => {
                diags.push(
                    Diagnostic::new(
                        "E_TEST_TRAP",
                        t.line,
                        format!("embedded test `{}` trapped: {}", t.name, err),
                        "Check for division by zero, contract violations, or unbounded recursion.",
                    )
                    .with_opt_file(test_file)
                    .with_counterexample(format!(
                        "@{}({})",
                        callee_disp,
                        t.args.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ")
                    )),
                );
            }
        }
    }

    // 2. Automatic boundary-value contract & trap counterexample sweep for pure functions
    let mut fuzz_checked = 0usize;
    for f in &prog.functions {
        if skip_file_ids.contains(&f.file_id) {
            continue;
        }
        if f.is_interface_stub || f.blocks.is_empty() {
            continue;
        }
        if f.effect != Effect::Pure {
            continue;
        }
        if f.params.is_empty() || f.params.len() > 2 {
            continue;
        }
        if f.params.iter().any(|p| matches!(p.abi_ty, AbiType::ValStruct(_)))
            || matches!(f.ret_abi, AbiType::ValStruct(_))
        {
            continue;
        }
        let fn_file = prog.file_table.get(f.file_id);
        let disp = f.display_name();
        let samples = boundary_samples_for_params(&f.params);
        let mut found_ce = false;
        for sample in samples {
            // Check preconditions first; only test inputs satisfying all `pre` contracts.
            if !check_preconditions(f, &sample) {
                continue;
            }
            fuzz_checked += 1;
            match eval_function(prog, &f.name, &sample) {
                Ok(_) => {}
                Err(err) => {
                    let arg_str = sample
                        .iter()
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    diags.push(
                        Diagnostic::new(
                            "E_CONTRACT_COUNTEREXAMPLE",
                            f.line,
                            format!(
                                "boundary sweep found failure in `@{}`: {}",
                                disp, err
                            ),
                            "Strengthen `pre` preconditions or fix edge-case handling in the function body.",
                        )
                        .with_opt_file(fn_file)
                        .with_counterexample(format!("@{}({})", disp, arg_str)),
                    );
                    found_ce = true;
                    break;
                }
            }
        }
        if found_ce {
            continue;
        }
    }

    FuzzReport {
        diagnostics: diags,
        tests_passed,
        contract_samples_checked: fuzz_checked,
    }
}

fn boundary_samples_for_params(params: &[Param]) -> Vec<Vec<VmVal>> {
    let i64_vals: &[i64] = &[0, 1, -1, 2, -2, 3, 5, 7, 10, -10, 16, 42];
    let bool_vals: &[bool] = &[false, true];

    let vals_for = |ty: Type| -> Vec<VmVal> {
        match ty {
            Type::I64 => i64_vals.iter().map(|&n| VmVal::I64(n)).collect(),
            Type::Bool => bool_vals.iter().map(|&b| VmVal::Bool(b)).collect(),
            Type::F32 | Type::F64 | Type::V128 | Type::Void => vec![],
        }
    };

    if params.len() == 1 {
        vals_for(params[0].ty).into_iter().map(|v| vec![v]).collect()
    } else {
        let a_list = vals_for(params[0].ty);
        let b_list = vals_for(params[1].ty);
        let mut out = Vec::new();
        for a in &a_list {
            for b in &b_list {
                out.push(vec![*a, *b]);
            }
        }
        out
    }
}
