use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{self, Command};

use crate::{arm64, frontend, ir, macho, opt, vm};

use super::{check_program_full, run_native_binary, FIB_SRC};

#[test]
fn test_parse_canon_idempotent() {
    let p1 = frontend::parse_program(FIB_SRC).expect("parse 1");
    let c1 = frontend::format_canonical(&p1);
    let p2 = frontend::parse_program(&c1).expect("parse 2");
    let c2 = frontend::format_canonical(&p2);
    assert_eq!(c1, c2, "canonicalizer must be idempotent");
}

#[test]
fn test_static_errors_effect_and_ssa() {
    let bad = r#"
module bad
fn @oops(%x:i64) -> i64 eff[pure]
  block @entry
    io.write_i64 %x
    %x:i64 = const.i64 1
    ret.i64 %x
end
"#;
    let prog = frontend::parse_program(bad).expect("parse bad");
    let rep = check_program_full(&prog);
    let codes: Vec<&str> = rep.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"E_EFFECT_VIOLATION"), "got {:?}", codes);
    assert!(codes.contains(&"E_SSA_REDEF"), "got {:?}", codes);
}

#[test]
fn test_boundary_counterexample_div_zero() {
    let bad = r#"
module bad_div
fn @inv(%x:i64) -> i64 eff[pure]
  block @entry
    %k:i64 = const.i64 100
    %r:i64 = div.i64 %k %x
    ret.i64 %r
end
"#;
    let prog = frontend::parse_program(bad).expect("parse bad_div");
    let rep = check_program_full(&prog);
    assert_eq!(rep.diagnostics.len(), 1);
    assert_eq!(rep.diagnostics[0].code, "E_CONTRACT_COUNTEREXAMPLE");
    assert_eq!(rep.diagnostics[0].counterexample.as_deref(), Some("@inv(0)"));
}

#[test]
fn test_arm64_native_matches_vm() {
    let prog = frontend::parse_program(FIB_SRC).expect("parse fib");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);
    assert_eq!(rep.tests_passed, 3);

    let (vm_code, vm_out) = vm::run_main(&prog).expect("vm run");
    assert_eq!(vm_code, 55);
    assert_eq!(vm_out, "fib(10)=55\n");

    let opt_prog = opt::optimize_program(&prog);
    let img = arm64::compile_program(&opt_prog).expect("arm64 compile");
    let mut out_path = env::temp_dir();
    out_path.push(format!("linc_test_fib_{}", process::id()));
    macho::write_macho_arm64(&out_path, &img.bytes, img.bss_size).expect("write macho");

    let (nat_code, nat_out) = run_native_binary(&out_path).expect("run native");
    let _ = fs::remove_file(&out_path);

    assert_eq!(nat_code, 55);
    assert_eq!(nat_out, "fib(10)=55\n");
}

#[test]
fn test_negative_and_i64_min_printing_and_recursion() {
    let src = r#"
module edge_test

const @sep:str = ","

fn @fact(%n:i64) -> i64 eff[pure]
  pre ge.i64 %n 0
  pre le.i64 %n 20
  post ge.i64 %ret 1
  block @entry
    %one:i64 = const.i64 1
    %le1:bool = le.i64 %n %one
    cbr %le1 @base @rec
  block @base
    %r1:i64 = const.i64 1
    ret.i64 %r1
  block @rec
    %d:i64 = const.i64 1
    %n1:i64 = sub.i64 %n %d
    %sub:i64 = call @fact(%n1)
    %prod:i64 = mul.i64 %n %sub
    ret.i64 %prod
end

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %neg:i64 = const.i64 -12345
    %min:i64 = const.i64 -9223372036854775808
    %five:i64 = const.i64 5
    %f5:i64 = call @fact(%five)
    io.write_i64 %z
    io.write_str @sep
    io.write_i64 %neg
    io.write_str @sep
    io.write_i64 %min
    io.write_str @sep
    io.write_i64 %f5
    io.write_nl
    ret.i64 %f5
end

test fact5 call @fact(5) == 120
"#;
    let prog = frontend::parse_program(src).expect("parse edge");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);

    let (vm_code, vm_out) = vm::run_main(&prog).expect("vm");
    let opt_prog = opt::optimize_program(&prog);
    let img = arm64::compile_program(&opt_prog).expect("arm64");
    let mut out_path = env::temp_dir();
    out_path.push(format!("linc_test_edge_{}", process::id()));
    macho::write_macho_arm64(&out_path, &img.bytes, img.bss_size).expect("macho");
    let (nat_code, nat_out) = run_native_binary(&out_path).expect("run native");
    let _ = fs::remove_file(&out_path);

    assert_eq!(vm_code, 120);
    assert_eq!(nat_code, 120);
    assert_eq!(vm_out, "0,-12345,-9223372036854775808,120\n");
    assert_eq!(nat_out, vm_out);
}

#[test]
fn test_optimizer_tco_inline_and_cycle_moves_native() {
    let src = r#"
module opt_stress

const @eq:str = "="

fn @add_mul(%a:i64, %b:i64, %c:i64) -> i64 eff[pure]
  block @entry
    %p:i64 = mul.i64 %a %b
    %s:i64 = add.i64 %p %c
    ret.i64 %s
end

# Self-tail-recursive GCD (exercises TCO + parallel cycle swap %b -> %a, %r -> %b)
fn @gcd(%a:i64, %b:i64) -> i64 eff[pure]
  pre ge.i64 %a 0
  pre ge.i64 %b 0
  block @entry
    %z:i64 = const.i64 0
    %is0:bool = eq.i64 %b %z
    cbr %is0 @done @step
  block @done
    ret.i64 %a
  block @step
    %r:i64 = rem.i64 %a %b
    %res:i64 = call @gcd(%b, %r)
    ret.i64 %res
end

# Explicit swap cycle in block args
fn @swap_loop(%x:i64, %y:i64, %n:i64) -> i64 eff[pure]
  pre ge.i64 %n 0
  block @entry
    br @lp(%x, %y, %n)
  block @lp(%a:i64, %b:i64, %k:i64)
    %z:i64 = const.i64 0
    %done:bool = le.i64 %k %z
    cbr %done @out(%a) @body(%a, %b, %k)
  block @body(%ca:i64, %cb:i64, %ck:i64)
    %one:i64 = const.i64 1
    %nk:i64 = sub.i64 %ck %one
    br @lp(%cb, %ca, %nk)
  block @out(%ans:i64)
    ret.i64 %ans
end

fn @main() -> i64 eff[io]
  block @entry
    %x:i64 = const.i64 1071
    %y:i64 = const.i64 462
    %g:i64 = call @gcd(%x, %y)
    %m:i64 = call @add_mul(%g, %g, %g)
    %ten:i64 = const.i64 10
    %twenty:i64 = const.i64 20
    %three:i64 = const.i64 3
    %sw:i64 = call @swap_loop(%ten, %twenty, %three)
    %tot:i64 = add.i64 %m %sw
    io.write_i64 %g
    io.write_str @eq
    io.write_i64 %tot
    io.write_nl
    ret.i64 %g
end

test gcd_basic call @gcd(1071, 462) == 21
test swap3 call @swap_loop(10, 20, 3) == 20
"#;
    let prog = frontend::parse_program(src).expect("parse opt_stress");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "orig diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt diags: {:?}", opt_rep.diagnostics);

    let (vm_code, vm_out) = vm::run_main(&prog).expect("vm orig");
    let (opt_vm_code, opt_vm_out) = vm::run_main(&opt_prog).expect("vm opt");
    assert_eq!(vm_code, opt_vm_code);
    assert_eq!(vm_out, opt_vm_out);

    let img = arm64::compile_program(&opt_prog).expect("arm64");
    let mut out_path = env::temp_dir();
    out_path.push(format!("linc_test_opt_{}", process::id()));
    macho::write_macho_arm64(&out_path, &img.bytes, img.bss_size).expect("macho");
    let (nat_code, nat_out) = run_native_binary(&out_path).expect("run native");
    let _ = fs::remove_file(&out_path);

    assert_eq!(nat_code, 21);
    assert_eq!(nat_out, vm_out);
}

#[test]
fn test_phase20_dse_f64_const_fold_fmov_imm_fcmp_zero_and_lit_pool() {
    let src = r#"module phase20_opt_fp
struct @Box
  a:i64
  b:i64
end

static @g_box:bytes[32]
const @sep:str = "|"

fn @observe(%p:i64) -> i64 eff[io]
  block @entry
    %v:i64 = field.load @Box.a %p
    ret.i64 %v
end

fn @dse_check(%p:i64, %alias:i64) -> i64 eff[io]
  block @entry
    %c1:i64 = const.i64 111
    %c2:i64 = const.i64 222
    %c3:i64 = const.i64 333
    %c4:i64 = const.i64 444
    %c5:i64 = const.i64 555
    # Dead store to @Box.a overwritten across non-overlapping @Box.b store -> MUST be eliminated!
    field.store @Box.a %p %c1
    field.store @Box.b %p %c2
    field.store @Box.a %p %c3
    # Store observed by @observe call -> MUST be preserved!
    %obs:i64 = call @observe(%p)
    # Store observed by aliased load -> MUST be preserved!
    field.store @Box.a %p %c4
    %al:i64 = field.load @Box.a %alias
    field.store @Box.a %p %c5
    %fin:i64 = field.load @Box.a %p
    %s1:i64 = add.i64 %obs %al
    %s2:i64 = add.i64 %s1 %fin
    ret.i64 %s2
end

fn @fp_const_and_cmp(%x:f64) -> i64 eff[pure]
  block @entry
    %z:f64 = const.f64 0.0
    %f1:f64 = const.f64 1.0
    %f28:f64 = const.f64 28.0
    %rad:f64 = const.f64 0.95
    # Compile-time foldable f64 constants (1.0 / 0.95, sqrt(4.0), fma)
    %inv_rad:f64 = div.f64 %f1 %rad
    %f4:f64 = const.f64 4.0
    %sq4:f64 = sqrt.f64 %f4
    %k_lit:f64 = const.f64 3.141592653589793
    %gtz:bool = gt.f64 %x %z
    %s0:f64 = fma.f64 %x %inv_rad %k_lit
    %s1:f64 = add.f64 %s0 %sq4
    %s2:f64 = add.f64 %s1 %f28
    %sel:f64 = select.f64 %gtz %s2 %f28
    %f100:f64 = const.f64 100.0
    %sc:f64 = mul.f64 %sel %f100
    %out:i64 = f64.to_i64 %sc
    ret.i64 %out
end

fn @main() -> i64 eff[io]
  block @entry
    %p:i64 = static.ptr @g_box
    %d:i64 = call @dse_check(%p, %p)
    %x1:f64 = const.f64 1.9
    %x2:f64 = const.f64 -0.5
    %fp1:i64 = call @fp_const_and_cmp(%x1)
    %fp2:i64 = call @fp_const_and_cmp(%x2)
    io.write_i64 %d
    io.write_str @sep
    io.write_i64 %fp1
    io.write_str @sep
    io.write_i64 %fp2
    io.write_nl
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let prog = frontend::parse_program(src).expect("parse phase20");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "phase20 diags: {:?}", rep.diagnostics);
    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm phase20");
    assert_eq!(vm_c, 0);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt phase20 diags: {:?}", opt_rep.diagnostics);

    // 1. Verify DSE eliminated the overwritten @Box.a store (%c1) in @dse_check (4 stores -> 3 stores)
    let f_dse = opt_prog.functions.iter().find(|f| f.name == "dse_check").expect("dse_check");
    let store_cnt: usize = f_dse
        .blocks
        .iter()
        .flat_map(|b| b.insts.iter())
        .filter(|i| matches!(i.kind, ir::InstKind::FieldStore { .. }))
        .count();
    assert_eq!(store_cnt, 3, "expected DSE to leave 3 stores in @dse_check, found {}", store_cnt);

    // 2. Verify IEEE-754 f64 constant folding eliminated div.f64 and sqrt.f64 in @fp_const_and_cmp
    let f_fp = opt_prog.functions.iter().find(|f| f.name == "fp_const_and_cmp").expect("fp_const_and_cmp");
    let has_div_or_sqrt = f_fp.blocks.iter().flat_map(|b| b.insts.iter()).any(|i| {
        matches!(
            i.kind,
            ir::InstKind::BinF64 { op: ir::BinOpF64::Div, .. }
                | ir::InstKind::UnaryF64 { op: ir::UnaryOpF64::Sqrt, .. }
        )
    });
    assert!(!has_div_or_sqrt, "expected f64 constant folding to eliminate div.f64/sqrt.f64");

    // 3. Compile both opt & noopt, verify exact VM == native parity, and check Apple `otool -tV`
    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile phase20");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_phase20_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho phase20");

        if tag == "noopt" {
            // On uninlined @fp_const_and_cmp, verify real ARM64 fmov #imm8, fcmp #0.0, and ldr d literal encodings!
            let dis = Command::new("/usr/bin/otool")
                .args(["-tV", bin.to_str().unwrap()])
                .output()
                .expect("otool");
            assert!(dis.status.success());
            let txt = String::from_utf8_lossy(&dis.stdout);
            assert!(txt.contains("fmov\td") && txt.contains("#28.00000000"), "missing fmov #28.0 in otool");
            assert!(txt.contains("fcmp\td") && txt.contains("#0.0"), "missing fcmp #0.0 in otool");
            assert!(txt.contains("ldr\td"), "missing ldr d literal in otool");
        }

        let (nc, no) = run_native_binary(&bin).expect("run phase20 native");
        let _ = fs::remove_file(&bin);
        assert_eq!(nc, 0, "phase20 exit != 0 ({})", tag);
        assert_eq!(no, vm_o, "phase20 stdout mismatch ({})", tag);
    }
}

#[test]
fn test_phase26_std_mem_str_tier0_vm_native_parity() {
    let entry = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/std_tier0_demo.linc");
    let prog = frontend::load_program_from_file(&entry).expect("load std_tier0_demo");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "std_tier0_demo diags: {:?}", rep.diagnostics);

    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm std_tier0_demo");
    assert_eq!(vm_c, 0);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt std_tier0_demo diags: {:?}", opt_rep.diagnostics);
    let (ovm_c, ovm_o) = vm::run_main(&opt_prog).expect("vm opt std_tier0_demo");
    assert_eq!(ovm_c, vm_c);
    assert_eq!(ovm_o, vm_o);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile std_tier0_demo");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_p26_tier0_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho std_tier0_demo");
        let (nc, no) = run_native_binary(&bin).expect("run std_tier0_demo native");
        let _ = fs::remove_file(&bin);
        assert_eq!(nc, 0, "std_tier0_demo exit != 0 ({})", tag);
        assert_eq!(no, vm_o, "std_tier0_demo stdout mismatch ({})", tag);
    }
}

#[test]
fn test_phase28_std_str_float_and_atomic_queue_vm_parity() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_p28_str_q_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir p28 str_q");
    let entry = dir.join("main.linc");

    let src = r#"module p28_str_q

import "std/result.linc" as res
import "std/str.linc" as s
import "std/sync.linc" as sync

const @s_f64_pos:str = "12.5"
const @s_f64_neg_exp:str = "-3.25e+2"
const @s_f32_val:str = "1.5"
const @s_bad:str = "12.3.4"
const @sep:str = "|"

fn @b2i(%b:bool) -> i64 eff[pure]
  block @entry
    %c1:i64 = const.i64 1
    %c0:i64 = const.i64 0
    %r:i64 = select.i64 %b %c1 %c0
    ret.i64 %r
end

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %c2:i64 = const.i64 2
    %c3:i64 = const.i64 3
    %c4:i64 = const.i64 4

    # 1. All stack.alloc / stack.alloc.struct at top of @entry
    %r1:i64 = stack.alloc.struct @res::Result
    %r2:i64 = stack.alloc.struct @res::Result
    %r3:i64 = stack.alloc.struct @res::Result
    %r4:i64 = stack.alloc.struct @res::Result
    %mem:i64 = stack.alloc 128 8
    %bb:i64 = stack.alloc.struct @res::ByteBuf
    %q:i64 = stack.alloc.struct @sync::AtomicQueue
    %qbuf:i64 = stack.alloc 32 8
    %out_v:i64 = stack.alloc 8 8

    %p1:i64 = str.ptr @s_f64_pos
    %l1:i64 = str.len @s_f64_pos
    call.void @s::str_parse_f64(%p1, %l1, %r1)
    %ok1:bool = field.load @res::Result.ok %r1
    %bits1:i64 = field.load @res::Result.val %r1

    %p2:i64 = str.ptr @s_f64_neg_exp
    %l2:i64 = str.len @s_f64_neg_exp
    call.void @s::str_parse_f64(%p2, %l2, %r2)
    %ok2:bool = field.load @res::Result.ok %r2
    %bits2:i64 = field.load @res::Result.val %r2
    %v2:f64 = f64.from_bits %bits2
    %v2_i:i64 = f64.to_i64 %v2

    %p3:i64 = str.ptr @s_f32_val
    %l3:i64 = str.len @s_f32_val
    call.void @s::str_parse_f32(%p3, %l3, %r3)
    %ok3:bool = field.load @res::Result.ok %r3
    %bits3:i64 = field.load @res::Result.val %r3

    %p4:i64 = str.ptr @s_bad
    %l4:i64 = str.len @s_bad
    call.void @s::str_parse_f64(%p4, %l4, %r4)
    %ok4:bool = field.load @res::Result.ok %r4

    %i_ok1:i64 = call @b2i(%ok1)
    %i_ok2:i64 = call @b2i(%ok2)
    %i_ok3:i64 = call @b2i(%ok3)
    %i_ok4:i64 = call @b2i(%ok4)

    io.write_i64 %i_ok1
    io.write_str @sep
    io.write_i64 %bits1
    io.write_str @sep
    io.write_i64 %i_ok2
    io.write_str @sep
    io.write_i64 %v2_i
    io.write_str @sep
    io.write_i64 %i_ok3
    io.write_str @sep
    io.write_i64 %bits3
    io.write_str @sep
    io.write_i64 %i_ok4
    io.write_nl

    # 2. str_format_f64 & str_format_f32 (negative, rounding, -0.0, NaN, Inf, -Inf)
    %c128:i64 = const.i64 128
    call.void @res::buf_init(%bb, %mem, %c128)

    %f_neg:f64 = const.f64 -1.25
    %fmt1:bool = call @s::str_format_f64(%bb, %f_neg, %c2)
    %pipe_ch:i64 = const.i64 124
    %sp1:bool = call @res::buf_push_u8(%bb, %pipe_ch)

    %f_rnd:f64 = const.f64 2.5
    %fmt2:bool = call @s::str_format_f64(%bb, %f_rnd, %z)
    %sp2:bool = call @res::buf_push_u8(%bb, %pipe_ch)

    %neg0_bits:i64 = const.i64 -9223372036854775808
    %f_neg0:f64 = f64.from_bits %neg0_bits
    %fmt3:bool = call @s::str_format_f64(%bb, %f_neg0, %c1)
    %sp3:bool = call @res::buf_push_u8(%bb, %pipe_ch)

    %nan_bits:i64 = const.i64 9221120237041090560
    %f_nan:f64 = f64.from_bits %nan_bits
    %fmt4:bool = call @s::str_format_f64(%bb, %f_nan, %c2)
    %sp4:bool = call @res::buf_push_u8(%bb, %pipe_ch)

    %inf_bits:i64 = const.i64 9218868437227405312
    %f_inf:f64 = f64.from_bits %inf_bits
    %fmt5:bool = call @s::str_format_f64(%bb, %f_inf, %c2)
    %sp5:bool = call @res::buf_push_u8(%bb, %pipe_ch)

    %ninf_bits:i64 = const.i64 -4503599627370496
    %f_ninf:f64 = f64.from_bits %ninf_bits
    %fmt6:bool = call @s::str_format_f64(%bb, %f_ninf, %c2)
    %sp6:bool = call @res::buf_push_u8(%bb, %pipe_ch)

    %f32_v:f32 = const.f32 3.75
    %fmt7:bool = call @s::str_format_f32(%bb, %f32_v, %c2)

    %bb_len:i64 = field.load @res::ByteBuf.len %bb
    io.write_buf %mem %bb_len
    io.write_nl

    # 3. @AtomicQueue: invalid init, push/full, pop/empty, wrap-around FIFO
    %bad_init:bool = call @sync::queue_init(%q, %qbuf, %c3)
    %ok_init:bool = call @sync::queue_init(%q, %qbuf, %c4)
    %empty_pop:bool = call @sync::queue_try_pop(%q, %out_v)

    %v10:i64 = const.i64 10
    %v20:i64 = const.i64 20
    %v30:i64 = const.i64 30
    %v40:i64 = const.i64 40
    %v50:i64 = const.i64 50
    %v60:i64 = const.i64 60

    %pu1:bool = call @sync::queue_try_push(%q, %v10)
    %pu2:bool = call @sync::queue_try_push(%q, %v20)
    %pu3:bool = call @sync::queue_try_push(%q, %v30)
    %pu4:bool = call @sync::queue_try_push(%q, %v40)
    %pu_full:bool = call @sync::queue_try_push(%q, %v50)
    %qlen_full:i64 = call @sync::queue_len(%q)

    %po1:bool = call @sync::queue_try_pop(%q, %out_v)
    %got1:i64 = mem.load.i64 %out_v %z
    %po2:bool = call @sync::queue_try_pop(%q, %out_v)
    %got2:i64 = mem.load.i64 %out_v %z

    # Wrap-around pushes
    %pu5:bool = call @sync::queue_try_push(%q, %v50)
    %pu6:bool = call @sync::queue_try_push(%q, %v60)
    %qlen_wrap:i64 = call @sync::queue_len(%q)

    %po3:bool = call @sync::queue_try_pop(%q, %out_v)
    %got3:i64 = mem.load.i64 %out_v %z
    %po4:bool = call @sync::queue_try_pop(%q, %out_v)
    %got4:i64 = mem.load.i64 %out_v %z
    %po5:bool = call @sync::queue_try_pop(%q, %out_v)
    %got5:i64 = mem.load.i64 %out_v %z
    %po6:bool = call @sync::queue_try_pop(%q, %out_v)
    %got6:i64 = mem.load.i64 %out_v %z
    %qlen_end:i64 = call @sync::queue_len(%q)

    %ibad:i64 = call @b2i(%bad_init)
    %iok:i64 = call @b2i(%ok_init)
    %iempt:i64 = call @b2i(%empty_pop)
    %ifull:i64 = call @b2i(%pu_full)
    %sum_a:i64 = add.i64 %got1 %got2
    %sum_b:i64 = add.i64 %got3 %got4
    %sum_c:i64 = add.i64 %got5 %got6
    %sum_ab:i64 = add.i64 %sum_a %sum_b
    %sum_all:i64 = add.i64 %sum_ab %sum_c

    io.write_i64 %ibad
    io.write_str @sep
    io.write_i64 %iok
    io.write_str @sep
    io.write_i64 %iempt
    io.write_str @sep
    io.write_i64 %ifull
    io.write_str @sep
    io.write_i64 %qlen_full
    io.write_str @sep
    io.write_i64 %qlen_wrap
    io.write_str @sep
    io.write_i64 %qlen_end
    io.write_str @sep
    io.write_i64 %sum_all
    io.write_nl

    ret.i64 %z
end
"#;

    fs::write(&entry, src).expect("write p28 str_q main");
    let prog = frontend::load_program_from_file(&entry).expect("load p28 str_q");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "p28 str_q diags: {:?}", rep.diagnostics);

    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm p28 str_q");
    assert_eq!(vm_c, 0);
    // 12.5_f64.to_bits() = 0x4029000000000000 = 4623225021330128896
    // 1.5_f32.to_bits()  = 0x3fc00000         = 1069547520
    let expected = format!(
        "1|{}|1|-325|1|{}|0\n-1.25|3|-0.0|NaN|Inf|-Inf|3.75\n0|1|0|0|4|4|0|210\n",
        12.5_f64.to_bits() as i64,
        1.5_f32.to_bits() as i64
    );
    assert_eq!(vm_o, expected, "unexpected p28 str_q VM output");

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt p28 str_q diags: {:?}", opt_rep.diagnostics);
    let (ovm_c, ovm_o) = vm::run_main(&opt_prog).expect("vm opt p28 str_q");
    assert_eq!(ovm_c, 0);
    assert_eq!(ovm_o, expected);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile p28 str_q");
        let bin = dir.join(format!("p28_str_q_{}", tag));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho p28 str_q");
        let (nc, no) = run_native_binary(&bin).expect("run p28 str_q native");
        assert_eq!(nc, 0, "p28 str_q exit != 0 ({})", tag);
        assert_eq!(no, expected, "p28 str_q stdout mismatch ({})", tag);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_loop_f64_const_hoist_and_closed_chain_licm() {
    let src = r#"module loop_fp_const_chain
fn @kernel(%n:i64, %y:f64) -> i64 eff[pure]
  block @entry
    %z:i64 = const.i64 0
    %acc0:i64 = const.i64 0
    br @loop(%z, %acc0)
  block @loop(%i:i64, %acc:i64)
    %done:bool = ge.i64 %i %n
    cbr %done @exit(%acc) @body
  block @body
    %c1:i64 = const.i64 1
    %mask:i64 = and.i64 %i %c1
    %z0:i64 = const.i64 0
    %is_even:bool = eq.i64 %mask %z0
    cbr %is_even @even @odd
  block @even
    %k_a:f64 = const.f64 0.5
    %k_b:f64 = const.f64 1.0
    %k_c:f64 = const.f64 255.0
    %k_d:f64 = const.f64 0.25
    %t0:f64 = fma.f64 %y %k_a %k_d
    %t1:f64 = mul.f64 %t0 %k_b
    %t2:f64 = add.f64 %t1 %k_a
    %t3:f64 = mul.f64 %t2 %k_c
    %iv:i64 = f64.to_i64 %t3
    %sh:i64 = const.i64 8
    %pk:i64 = shl.i64 %iv %sh
    %tag:i64 = const.i64 17
    %res_e:i64 = or.i64 %pk %tag
    br @join(%res_e)
  block @odd
    %k_one_dup:f64 = const.f64 1.0
    %fi:f64 = f64.from_i64 %i
    %s:f64 = add.f64 %fi %k_one_dup
    %res_o:i64 = f64.to_i64 %s
    br @join(%res_o)
  block @join(%v:i64)
    %nacc:i64 = add.i64 %acc %v
    %one:i64 = const.i64 1
    %ni:i64 = add.i64 %i %one
    br @loop(%ni, %nacc)
  block @exit(%out:i64)
    ret.i64 %out
end

fn @main() -> i64 eff[io]
  block @entry
    %n:i64 = const.i64 16
    %y:f64 = const.f64 0.75
    %r:i64 = call @kernel(%n, %y)
    io.write_i64 %r
    io.write_nl
    %n0:i64 = const.i64 0
    %r0:i64 = call @kernel(%n0, %y)
    io.write_i64 %r0
    io.write_nl
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let prog = crate::frontend::parse_program(src).expect("parse loop_fp_const_chain");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);
    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm noopt");
    assert_eq!(vm_c, 0);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt diags: {:?}", opt_rep.diagnostics);
    let (ovm_c, ovm_o) = vm::run_main(&opt_prog).expect("vm opt");
    assert_eq!(ovm_c, 0);
    assert_eq!(ovm_o, vm_o);

    // Duplicate `const.f64 1.0` inside @kernel must be deduplicated to @entry (0 outside block 0).
    let kfn = opt_prog.functions.iter().find(|f| f.name == "kernel").expect("kernel");
    let one_bits = 1.0_f64.to_bits();
    let outside_entry_ones = kfn.blocks[1..]
        .iter()
        .flat_map(|b| b.insts.iter())
        .filter(|i| matches!(i.kind, crate::ir::InstKind::ConstF64 { bits, .. } if bits == one_bits))
        .count();
    assert_eq!(outside_entry_ones, 0, "expected const.f64 1.0 hoisted to @entry");

    // Closed invariant chain in @even (7 compute ops -> 1 GPR) must be hoisted out of the loop.
    let outside_entry_fmas = kfn.blocks[1..]
        .iter()
        .flat_map(|b| b.insts.iter())
        .filter(|i| matches!(i.kind, crate::ir::InstKind::FmaF64 { .. }))
        .count();
    assert_eq!(outside_entry_fmas, 0, "expected invariant @even chain hoisted out of loop");

    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_fp_chain_{}", process::id()));
    let _ = fs::create_dir_all(&dir);
    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile loop_fp_const_chain");
        let bin = dir.join(format!("fp_chain_{}", tag));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho loop_fp_const_chain");
        let (nc, no) = run_native_binary(&bin).expect("run loop_fp_const_chain native");
        assert_eq!(nc, 0, "exit != 0 ({})", tag);
        assert_eq!(no, vm_o, "stdout mismatch ({})", tag);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_shifted_orr_and_orr_bitmask_imm64() {
    let src = r#"module orr_pack_test
fn @pack(%r:i64, %g:i64, %b:i64) -> i64 eff[pure]
  block @entry
    %s8:i64 = const.i64 8
    %s16:i64 = const.i64 16
    %gs:i64 = shl.i64 %g %s8
    %bs:i64 = shl.i64 %b %s16
    %rg:i64 = or.i64 %r %gs
    %rgb:i64 = or.i64 %rg %bs
    %a:i64 = const.i64 4278190080
    %rgba:i64 = or.i64 %rgb %a
    ret.i64 %rgba
end

fn @main() -> i64 eff[io]
  block @entry
    %r:i64 = const.i64 18
    %g:i64 = const.i64 52
    %b:i64 = const.i64 86
    %p:i64 = call @pack(%r, %g, %b)
    io.write_i64 %p
    io.write_nl
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let prog = crate::frontend::parse_program(src).expect("parse orr_pack_test");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);
    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm orr_pack_test");
    assert_eq!(vm_c, 0);

    let img = arm64::compile_program(&prog).expect("compile orr_pack_test");
    let mut bin = env::temp_dir();
    bin.push(format!("linc_test_orr_pack_{}", process::id()));
    macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .expect("macho orr_pack_test");
    let dis = Command::new("/usr/bin/otool")
        .args(["-tV", bin.to_str().unwrap()])
        .output()
        .expect("otool orr_pack_test");
    assert!(dis.status.success());
    let txt = String::from_utf8_lossy(&dis.stdout);
    assert!(txt.contains("orr\tx") && txt.contains("lsl #8"), "missing shifted orr in:\n{}", txt);
    assert!(txt.contains("#0xff000000"), "missing orr #0xff000000 imm in:\n{}", txt);
    let (nc, no) = run_native_binary(&bin).expect("run orr_pack_test native");
    let _ = fs::remove_file(&bin);
    assert_eq!(nc, 0);
    assert_eq!(no, vm_o);
}

#[test]
fn test_fccmp_and_tail_dup_loop_latch() {
    let src = r#"module fccmp_taildup_test
static @g_buf:bytes[64]

fn @score(%n:i64, %a:f64, %b:f64) -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %f0:f64 = const.f64 0.0
    %p:i64 = static.ptr @g_buf
    br @loop(%z, %f0)
  block @loop(%i:i64, %acc:f64)
    %done:bool = ge.i64 %i %n
    cbr %done @exit(%acc) @body
  block @body
    %c1:i64 = const.i64 1
    %m:i64 = and.i64 %i %c1
    %z0:i64 = const.i64 0
    %even:bool = eq.i64 %m %z0
    cbr %even @even_arm @odd_arm
  block @even_arm
    %fi:f64 = f64.from_i64 %i
    %va:f64 = sub.f64 %a %fi
    %vb:f64 = add.f64 %b %fi
    %z_f:f64 = const.f64 0.0
    %lt:bool = lt.f64 %va %z_f
    %gt:bool = gt.f64 %vb %z_f
    %both:bool = and.bool %lt %gt
    %v_hi:f64 = const.f64 3.5
    %v_lo:f64 = const.f64 1.25
    %pick:f64 = select.f64 %both %v_hi %v_lo
    mem.store.i64 %p %z %i
    br @join(%pick)
  block @odd_arm
    %c8:i64 = const.i64 8
    mem.store.i64 %p %c8 %i
    %fo:f64 = f64.from_i64 %i
    br @join(%fo)
  block @join(%delta:f64)
    %nacc:f64 = add.f64 %acc %delta
    %one:i64 = const.i64 1
    %ni:i64 = add.i64 %i %one
    br @loop(%ni, %nacc)
  block @exit(%out:f64)
    %r:i64 = f64.to_i64 %out
    ret.i64 %r
end

fn @main() -> i64 eff[io]
  block @entry
    %n:i64 = const.i64 10
    %neg:f64 = const.f64 1.5
    %pos:f64 = const.f64 -2.5
    %r1:i64 = call @score(%n, %neg, %pos)
    %r2:i64 = call @score(%n, %pos, %neg)
    io.write_i64 %r1
    io.write_nl
    io.write_i64 %r2
    io.write_nl
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let prog = crate::frontend::parse_program(src).expect("parse fccmp_taildup");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);
    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm noopt");
    assert_eq!(vm_c, 0);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt diags: {:?}", opt_rep.diagnostics);
    let (ovm_c, ovm_o) = vm::run_main(&opt_prog).expect("vm opt");
    assert_eq!(ovm_c, 0);
    assert_eq!(ovm_o, vm_o);

    let img = arm64::compile_program(&opt_prog).expect("compile fccmp_taildup");
    let mut bin = env::temp_dir();
    bin.push(format!("linc_test_fccmp_td_{}", process::id()));
    macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .expect("macho fccmp_taildup");
    let dis = Command::new("/usr/bin/otool")
        .args(["-tV", bin.to_str().unwrap()])
        .output()
        .expect("otool fccmp_taildup");
    assert!(dis.status.success());
    let txt = String::from_utf8_lossy(&dis.stdout);
    assert!(txt.contains("\tfccmp\td"), "missing fccmp in:\n{}", txt);
    let sfn = txt
        .split("_fn_score:")
        .nth(1)
        .and_then(|s| s.split("\n_").next())
        .unwrap_or(&txt);
    let blt_count = sfn.matches("\tb.lt\t").count() + sfn.matches("\tb.ge\t").count();
    assert!(blt_count >= 2, "expected tail-duplicated loop backedges in _fn_score:\n{}", sfn);
    let (nc, no) = run_native_binary(&bin).expect("run fccmp_taildup native");
    let _ = fs::remove_file(&bin);
    assert_eq!(nc, 0);
    assert_eq!(no, vm_o);
}

#[test]
fn test_loop_rotate_early_exit_param_dominance() {
    // Regression test for BUG-001: when a loop function with an early-exit block using the
    // loop induction parameter `%i` is inlined and loop-rotated, `%i` in the body-only early-exit
    // block must be renamed to `body_idx`'s rotated parameter (not `exit_idx`'s `__rotex`), so
    // SSA dominance and native execution stay exact.
    let src = r#"module bug001_loop_early_exit
static @buf:bytes[32]

fn @find_tag(%b:i64, %len:i64) -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %one:i64 = const.i64 1
    %two:i64 = const.i64 2
    %three:i64 = const.i64 3
    %twelve:i64 = const.i64 12
    %limit:i64 = sub.i64 %len %twelve
    %neg1:i64 = const.i64 -1
    %b0_exp:i64 = const.i64 0
    %b1_exp:i64 = const.i64 2
    %b2_exp:i64 = const.i64 192
    %b3_exp:i64 = const.i64 57
    br @loop(%z)
  block @loop(%i:i64)
    %done:bool = gt.i64 %i %limit
    cbr %done @not_found @check
  block @check
    %v0:i64 = mem.load.u8 %b %i
    %m0:bool = eq.i64 %v0 %b0_exp
    %i1:i64 = add.i64 %i %one
    cbr %m0 @c1 @next
  block @c1
    %v1:i64 = mem.load.u8 %b %i1
    %m1:bool = eq.i64 %v1 %b1_exp
    cbr %m1 @c2 @next
  block @c2
    %i2:i64 = add.i64 %i %two
    %v2:i64 = mem.load.u8 %b %i2
    %m2:bool = eq.i64 %v2 %b2_exp
    cbr %m2 @c3 @next
  block @c3
    %i3:i64 = add.i64 %i %three
    %v3:i64 = mem.load.u8 %b %i3
    %m3:bool = eq.i64 %v3 %b3_exp
    cbr %m3 @found @next
  block @found
    %four:i64 = const.i64 4
    %val_off:i64 = add.i64 %i %four
    ret.i64 %val_off
  block @next
    br @loop(%i1)
  block @not_found
    ret.i64 %neg1
end

fn @main() -> i64 eff[io]
  block @entry
    %b:i64 = static.ptr @buf
    %o8:i64 = const.i64 8
    %o9:i64 = const.i64 9
    %o10:i64 = const.i64 10
    %o11:i64 = const.i64 11
    %v0:i64 = const.i64 0
    %v1:i64 = const.i64 2
    %v2:i64 = const.i64 192
    %v3:i64 = const.i64 57
    mem.store.u8 %b %o8 %v0
    mem.store.u8 %b %o9 %v1
    mem.store.u8 %b %o10 %v2
    mem.store.u8 %b %o11 %v3
    %len:i64 = const.i64 32
    %off:i64 = call @find_tag(%b, %len)
    io.write_i64 %off
    io.write_nl
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let prog = crate::frontend::parse_program(src).expect("parse bug001");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);
    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm noopt");
    assert_eq!(vm_c, 0);
    assert_eq!(vm_o, "12\n");

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(
        opt_rep.diagnostics.is_empty(),
        "optimized IR must preserve SSA dominance: {:?}",
        opt_rep.diagnostics
    );
    let (ovm_c, ovm_o) = vm::run_main(&opt_prog).expect("vm opt");
    assert_eq!(ovm_c, 0);
    assert_eq!(ovm_o, "12\n");

    let img = arm64::compile_program(&opt_prog).expect("compile bug001 opt");
    let mut bin = env::temp_dir();
    bin.push(format!("linc_test_bug001_{}", process::id()));
    macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .expect("macho bug001");
    let (nc, no) = run_native_binary(&bin).expect("run bug001 native");
    let _ = fs::remove_file(&bin);
    assert_eq!(nc, 0);
    assert_eq!(no, "12\n");
}

#[test]
fn test_redef_dominating_block_param_no_dominance_cascade() {
    // Regression test for DIAG-001: redeclaring an already-dominating SSA variable as a child
    // block parameter must emit E_SSA_REDEF with a clear "already in scope" fix_hint and must NOT
    // emit cascading E_DOMINANCE_VIOLATION diagnostics on subsequent uses.
    let src = r#"module redef_cascade_test
fn @f(%x:i64) -> i64 eff[pure]
  block @entry
    %one:i64 = const.i64 1
    %y:i64 = add.i64 %x %one
    br @child(%y)
  block @child(%y:i64)
    %z:i64 = add.i64 %y %one
    br @grand(%y)
  block @grand(%y:i64)
    %w:i64 = add.i64 %y %z
    ret.i64 %w
end
"#;
    let prog = crate::frontend::parse_program(src).expect("parse redef_cascade_test");
    let rep = check_program_full(&prog);
    let redef_diags: Vec<_> = rep
        .diagnostics
        .iter()
        .filter(|d| d.code == "E_SSA_REDEF")
        .collect();
    let dom_diags: Vec<_> = rep
        .diagnostics
        .iter()
        .filter(|d| d.code == "E_DOMINANCE_VIOLATION")
        .collect();
    assert_eq!(redef_diags.len(), 2, "expected 2 E_SSA_REDEF, got {:?}", rep.diagnostics);
    assert!(
        dom_diags.is_empty(),
        "expected 0 cascading E_DOMINANCE_VIOLATION, got {:?}",
        dom_diags
    );
    assert!(
        redef_diags
            .iter()
            .all(|d| d.fix_hint.contains("already in scope from a dominating block")),
        "expected dominating-scope fix_hint, got {:?}",
        redef_diags
    );
}

#[test]
fn test_void_instruction_assigned_gives_clear_hint() {
    // Regression test for DIAG-004: assigning a void-effect instruction (e.g. os.close, call.void,
    // io.write_i64) must report a clear void-instruction diagnostic with an exact removal hint.
    let cases = [
        (
            "os.close",
            "module t\nfn @f(%fd:i64) -> i64 eff[io]\n  block @entry\n    %cl:i64 = os.close %fd\n    ret.i64 %fd\nend\n",
            "Omit `%cl:i64 =` and write `os.close %fd` as a standalone statement.",
        ),
        (
            "call.void",
            "module t\nfn @g() -> void eff[pure]\n  block @entry\n    ret.void\nend\nfn @f() -> i64 eff[pure]\n  block @entry\n    %r:i64 = call.void @g()\n    %z:i64 = const.i64 0\n    ret.i64 %z\nend\n",
            "Omit `%r:i64 =` and write `call.void @g()` as a standalone statement.",
        ),
        (
            "io.write_i64",
            "module t\nfn @f(%x:i64) -> i64 eff[io]\n  block @entry\n    %w:i64 = io.write_i64 %x\n    ret.i64 %x\nend\n",
            "Omit `%w:i64 =` and write `io.write_i64 %x` as a standalone statement.",
        ),
    ];
    for (op, src, expected_hint) in cases {
        let errs = crate::frontend::parse_program(src).expect_err("must fail parse");
        assert!(!errs.is_empty());
        let err = &errs[0];
        assert_eq!(err.code, "E_PARSE");
        assert!(
            err.message.contains(op) && err.message.contains("void instruction"),
            "unexpected message for {}: {:?}",
            op,
            err
        );
        assert_eq!(err.fix_hint, expected_hint);
    }
}

#[test]
fn test_check_cache_json_reports_cached_flag() {
    // Regression test for DIAG-003: full cache hit must expose `"cached": true` in JSON so
    // `contract_samples_checked: 0` is unambiguously distinguished from a cold 0-sample run.
    let full_hit = crate::check_report_to_json(true, &[], 0, 0, Some((25, 0)));
    assert!(full_hit.contains("\"cached\": true"), "json: {}", full_hit);
    assert!(full_hit.contains("\"cache_hits\": 25"), "json: {}", full_hit);
    assert!(full_hit.contains("\"cache_misses\": 0"), "json: {}", full_hit);

    let partial = crate::check_report_to_json(true, &[], 2, 10, Some((20, 5)));
    assert!(partial.contains("\"cached\": false"), "json: {}", partial);
}

#[test]
fn test_debug_checks_heap_leak_report_and_release_clean() {
    // Regression test for LANG-001b: `--debug-checks` tracks live `mem.alloc` / `mem.free`
    // atomically and emits JSON leak summary to stderr on exit iff leaks remain; `--release`
    // emits zero leak-tracking symbols or stderr output.
    let leak_src = r#"module leak_test
fn @main() -> i64 eff[io]
  block @entry
    %s1:i64 = const.i64 4096
    %s2:i64 = const.i64 8192
    %p1:i64 = mem.alloc %s1
    %p2:i64 = mem.alloc %s2
    mem.free %p1 %s1
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let clean_src = r#"module clean_test
fn @main() -> i64 eff[io]
  block @entry
    %s1:i64 = const.i64 4096
    %p1:i64 = mem.alloc %s1
    mem.free %p1 %s1
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;

    let leak_prog = crate::frontend::parse_program(leak_src).expect("parse leak");
    let dbg_img = arm64::compile_program_with_options(
        &leak_prog,
        arm64::CompileOptions { debug_checks: true, ..Default::default() },
    )
    .expect("compile leak dbg");
    let mut dbg_bin = env::temp_dir();
    dbg_bin.push(format!("linc_test_leak_dbg_{}", process::id()));
    macho::write_macho_arm64_ex(&dbg_bin, &dbg_img.bytes, &dbg_img.imports, &dbg_img.symbols, dbg_img.bss_size)
        .expect("macho leak dbg");
    let out = Command::new(&dbg_bin).output().expect("run leak dbg");
    let _ = fs::remove_file(&dbg_bin);
    assert_eq!(out.status.code(), Some(0));
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_str.contains("{\"linc_leak\":{\"live_allocs\":1,\"live_bytes\":8192}}"),
        "expected leak JSON on stderr, got: {:?}",
        stderr_str
    );

    // Clean program with `--debug-checks` must produce empty stderr.
    let clean_prog = crate::frontend::parse_program(clean_src).expect("parse clean");
    let clean_img = arm64::compile_program_with_options(
        &clean_prog,
        arm64::CompileOptions { debug_checks: true, ..Default::default() },
    )
    .expect("compile clean dbg");
    let mut clean_bin = env::temp_dir();
    clean_bin.push(format!("linc_test_clean_dbg_{}", process::id()));
    macho::write_macho_arm64_ex(&clean_bin, &clean_img.bytes, &clean_img.imports, &clean_img.symbols, clean_img.bss_size)
        .expect("macho clean dbg");
    let out_c = Command::new(&clean_bin).output().expect("run clean dbg");
    let _ = fs::remove_file(&clean_bin);
    assert_eq!(out_c.status.code(), Some(0));
    assert!(
        out_c.stderr.is_empty(),
        "clean program must not emit leak report, got: {:?}",
        String::from_utf8_lossy(&out_c.stderr)
    );

    // Release build (`debug_checks = false`) must have zero `__linc_leak_report` symbol and empty stderr.
    let rel_img = arm64::compile_program_with_options(
        &leak_prog,
        arm64::CompileOptions { debug_checks: false, ..Default::default() },
    )
    .expect("compile leak rel");
    assert!(
        !rel_img.symbols.iter().any(|(name, _)| name == "__linc_leak_report"),
        "release build must not contain __linc_leak_report"
    );
}

#[test]
fn test_std_objc_collection_and_selector_helpers_native() {
    // Regression test for LANG-001a: std/objc.linc collection, number, and selector helpers.
    let dir = env::temp_dir().join(format!("linc_test_std_objc_{}", process::id()));
    let _ = fs::create_dir_all(&dir);
    let main_path = dir.join("main.linc");
    let src = r#"module test_std_objc
import "std/objc.linc" as objc

const @k_num:str = "num"
const @k_flt:str = "flt"
const @k_flg:str = "flg"
const @s_hello:str = "hello"
const @cls_nsobj:str = "NSObject"

fn @main() -> i64 eff[io]
  block @entry
    %pool:i64 = call @objc::objc_autoreleasePoolPush()
    %arr:i64 = call @objc::objc_marr_new()
    %s:i64 = str.ptr @s_hello
    %ns:i64 = call @objc::objc_nsstring(%s)
    %slen:i64 = call @objc::objc_nsstring_len(%ns)
    call.void @objc::objc_marr_add(%arr, %ns)
    %n42:i64 = const.i64 42
    %num:i64 = call @objc::objc_num_i64(%n42)
    call.void @objc::objc_marr_add(%arr, %num)
    %cnt:i64 = call @objc::objc_arr_count(%arr)

    %d:i64 = call @objc::objc_mdict_new()
    %kn:i64 = str.ptr @k_num
    %kf:i64 = str.ptr @k_flt
    %kb:i64 = str.ptr @k_flg
    %fv:f64 = const.f64 3.5
    %nf:i64 = call @objc::objc_num_f64(%fv)
    %tb:bool = const.bool true
    %nb:i64 = call @objc::objc_num_bool(%tb)
    call.void @objc::objc_mdict_set_cstr_key(%d, %kn, %num)
    call.void @objc::objc_mdict_set_cstr_key(%d, %kf, %nf)
    call.void @objc::objc_mdict_set_cstr_key(%d, %kb, %nb)
    %dcnt:i64 = call @objc::objc_arr_count(%d)

    %co:i64 = str.ptr @cls_nsobj
    %obj:i64 = call @objc::objc_alloc_init(%co)
    call.void @objc::objc_release(%obj)

    %sum1:i64 = add.i64 %slen %cnt
    %sum2:i64 = add.i64 %sum1 %dcnt
    io.write_i64 %sum2
    io.write_nl
    call.void @objc::objc_autoreleasePoolPop(%pool)
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    fs::write(&main_path, src).expect("write std_objc test");
    let mut roots = std::collections::BTreeMap::new();
    roots.insert("std".to_string(), std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("std"));
    let prog = crate::frontend::load_program_with_roots(&main_path, &roots).expect("load std_objc");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);
    let img = arm64::compile_program(&prog).expect("compile std_objc");
    let bin = dir.join("std_objc_bin");
    macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size).expect("macho");
    let (code, stdout) = run_native_binary(&bin).expect("run std_objc");
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(code, 0);
    // slen("hello")=5 + arr_count=2 + dict_count=3 = 10
    assert_eq!(stdout, "10\n");
}

#[test]
fn test_std_bufio_and_json_dom_native() {
    // Regression test for std/bufio.linc (BufReader + DynBuf) and std/json_dom.linc
    // (RFC 8259 parser, surrogate pairs, RawJson, compact/pretty serializer, JArena reset).
    let dir = env::temp_dir().join(format!("linc_test_std_bufio_jdom_{}", process::id()));
    let _ = fs::create_dir_all(&dir);
    let main_path = dir.join("main.linc");
    let src = r#"module test_std_bufio_jdom
import "std/sys.linc" as sys
import "std/bufio.linc" as bufio
import "std/json_dom.linc" as jd

const @s_pipe_data:str = "hdr1\nhdr2\nBODY_DATA_123"
const @s_line1:str = "hdr1\n"
const @s_line2:str = "hdr2\n"
const @s_body:str = "BODY_DATA_123"

const @s_doc:str = "{\"emoji\":\"\\uD83D\\uDE00\",\"ok\":true,\"n\":-42,\"s\":\"a\\/b\\nc\"}"
const @s_k_emoji:str = "emoji"
const @s_k_ok:str = "ok"
const @s_k_n:str = "n"
const @s_k_s:str = "s"
const @s_k_raw:str = "raw"
const @s_exp_emoji:str = "😀"
const @s_exp_s:str = "a/b\nc"
const @s_raw_json:str = "[1,2,3]"
const @s_raw_compact:str = "{\"raw\":[1,2,3]}"
const @s_pretty_in:str = "{\"a\":1,\"b\":[true,null,[]]}"
const @s_pretty_exp:str = "{\n  \"a\": 1,\n  \"b\": [\n    true,\n    null,\n    []\n  ]\n}"

const @s_bad1:str = "[1,]"
const @s_bad2:str = "01"
const @s_bad3:str = "\"\\uD800\""
const @s_bad4:str = "\"\\uDC00\""
const @s_bad5:str = "true x"
const @s_bad6:str = "\"a\nb\""
const @s_ok:str = "OK\n"

fn @eq_bytes(%p1:i64, %l1:i64, %p2:i64, %l2:i64) -> bool eff[io]
  block @entry
    %z:i64 = const.i64 0
    %f:bool = const.bool false
    %same:bool = eq.i64 %l1 %l2
    cbr %same @cmp @ret_f
  block @cmp
    %rc:i64 = call @sys::c_memcmp(%p1, %p2, %l1)
    %ok:bool = eq.i64 %rc %z
    ret.bool %ok
  block @ret_f
    ret.bool %f
end

fn @is_rejected(%a:i64, %p:i64, %l:i64) -> bool eff[io]
  block @entry
    %z:i64 = const.i64 0
    call.void @jd::jarena_reset(%a)
    %v:i64 = call @jd::json_parse(%a, %p, %l)
    %ok:bool = eq.i64 %v %z
    ret.bool %ok
end

fn @main() -> i64 eff[io]
  block @entry
    %fds:i64 = stack.alloc 8 8
    %br:i64 = stack.alloc.struct @bufio::BufReader
    %line_db:i64 = stack.alloc.struct @bufio::DynBuf
    %out_db:i64 = stack.alloc.struct @bufio::DynBuf
    %body_buf:i64 = stack.alloc 32 8
    %out_len:i64 = stack.alloc 8 8
    %a:i64 = stack.alloc.struct @jd::JArena
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %c4:i64 = const.i64 4
    %c7:i64 = const.i64 7
    %c8:i64 = const.i64 8
    %c13:i64 = const.i64 13
    %c20:i64 = const.i64 20
    %c64:i64 = const.i64 64
    %c20000:i64 = const.i64 20000
    %n42:i64 = const.i64 -42
    %f:bool = const.bool false

    # 1. BufReader pipe test (cap=7 crosses buffer boundaries between read_line and read_exact)
    %pr:i64 = call @sys::c_pipe(%fds)
    %p_ok:bool = eq.i64 %pr %z
    cbr %p_ok @pipe_rw @fail1
  block @pipe_rw
    %rfd:i64 = mem.load.u32 %fds %z
    %wfd:i64 = mem.load.u32 %fds %c4
    %pdp:i64 = str.ptr @s_pipe_data
    %pdl:i64 = str.len @s_pipe_data
    %wok:bool = call @bufio::fd_write_all(%wfd, %pdp, %pdl)
    %crw:i64 = call @sys::c_close(%wfd)
    %ok_bi:bool = call @bufio::breader_init(%br, %rfd, %c7)
    %ok_ld:bool = call @bufio::dbuf_init(%line_db, %z)
    %ok_od:bool = call @bufio::dbuf_init(%out_db, %z)
    %n1:i64 = call @bufio::breader_read_line(%br, %line_db, %c64)
    %lp1:i64 = field.load @bufio::DynBuf.ptr %line_db
    %ll1:i64 = field.load @bufio::DynBuf.len %line_db
    %e1p:i64 = str.ptr @s_line1
    %e1l:i64 = str.len @s_line1
    %ok_l1:bool = call @eq_bytes(%lp1, %ll1, %e1p, %e1l)
    %n2:i64 = call @bufio::breader_read_line(%br, %line_db, %c64)
    %lp2:i64 = field.load @bufio::DynBuf.ptr %line_db
    %ll2:i64 = field.load @bufio::DynBuf.len %line_db
    %e2p:i64 = str.ptr @s_line2
    %e2l:i64 = str.len @s_line2
    %ok_l2:bool = call @eq_bytes(%lp2, %ll2, %e2p, %e2l)
    %re_rc:i64 = call @bufio::breader_read_exact(%br, %body_buf, %c13)
    %ok_re1:bool = eq.i64 %re_rc %c1
    %ebp:i64 = str.ptr @s_body
    %ebl:i64 = str.len @s_body
    %ok_re2:bool = call @eq_bytes(%body_buf, %c13, %ebp, %ebl)
    %eof_rc:i64 = call @bufio::breader_read_exact(%br, %body_buf, %c4)
    %ok_eof:bool = eq.i64 %eof_rc %z
    call.void @bufio::breader_free(%br)
    %crr:i64 = call @sys::c_close(%rfd)
    %b0:bool = and.bool %wok %ok_bi
    %b1:bool = and.bool %ok_ld %ok_od
    %b2:bool = and.bool %ok_l1 %ok_l2
    %b3:bool = and.bool %ok_re1 %ok_re2
    %b01:bool = and.bool %b0 %b1
    %b23:bool = and.bool %b2 %b3
    %b03:bool = and.bool %b01 %b23
    %b_all:bool = and.bool %b03 %ok_eof
    cbr %b_all @test_json @fail2

    # 2. json_dom parse, surrogate pair, RawJson, compact/pretty, RFC 8259 reject, jarena_reset
  block @test_json
    %ok_ja:bool = call @jd::jarena_init(%a, %z)
    cbr %ok_ja @parse_doc @fail3
  block @parse_doc
    %dp:i64 = str.ptr @s_doc
    %dl:i64 = str.len @s_doc
    %doc:i64 = call @jd::json_parse(%a, %dp, %dl)
    %ke:i64 = str.ptr @s_k_emoji
    %ko:i64 = str.ptr @s_k_ok
    %kn:i64 = str.ptr @s_k_n
    %ks:i64 = str.ptr @s_k_s
    %ep:i64 = call @jd::jobj_get_str_len(%doc, %ke, %out_len)
    %el:i64 = mem.load.i64 %out_len %z
    %eep:i64 = str.ptr @s_exp_emoji
    %eel:i64 = str.len @s_exp_emoji
    %ok_em:bool = call @eq_bytes(%ep, %el, %eep, %eel)
    %ok_bl:bool = call @jd::jobj_get_bool(%doc, %ko, %f)
    %got_n:i64 = call @jd::jobj_get_i64(%doc, %kn, %z)
    %ok_num:bool = eq.i64 %got_n %n42
    %sp:i64 = call @jd::jobj_get_str_len(%doc, %ks, %out_len)
    %sl:i64 = mem.load.i64 %out_len %z
    %esp:i64 = str.ptr @s_exp_s
    %esl:i64 = str.len @s_exp_s
    %ok_str:bool = call @eq_bytes(%sp, %sl, %esp, %esl)

    call.void @jd::jarena_reset(%a)
    %ro:i64 = call @jd::jval_object(%a)
    %kr:i64 = str.ptr @s_k_raw
    %rp:i64 = str.ptr @s_raw_json
    %rl:i64 = str.len @s_raw_json
    %rv:i64 = call @jd::jval_raw_json(%a, %rp, %rl)
    %osr:bool = call @jd::jobj_set(%a, %ro, %kr, %rv)
    call.void @bufio::dbuf_clear(%out_db)
    %owr:bool = call @jd::json_write_compact(%ro, %out_db)
    %wrp:i64 = field.load @bufio::DynBuf.ptr %out_db
    %wrl:i64 = field.load @bufio::DynBuf.len %out_db
    %rcp:i64 = str.ptr @s_raw_compact
    %rcl:i64 = str.len @s_raw_compact
    %ok_raw:bool = call @eq_bytes(%wrp, %wrl, %rcp, %rcl)

    call.void @jd::jarena_reset(%a)
    %pip:i64 = str.ptr @s_pretty_in
    %pil:i64 = str.len @s_pretty_in
    %pv:i64 = call @jd::json_parse(%a, %pip, %pil)
    call.void @bufio::dbuf_clear(%out_db)
    %owp:bool = call @jd::json_write_pretty(%pv, %out_db)
    %wpp:i64 = field.load @bufio::DynBuf.ptr %out_db
    %wpl:i64 = field.load @bufio::DynBuf.len %out_db
    %pep:i64 = str.ptr @s_pretty_exp
    %pel:i64 = str.len @s_pretty_exp
    %ok_pr:bool = call @eq_bytes(%wpp, %wpl, %pep, %pel)

    %x1p:i64 = str.ptr @s_bad1
    %x1l:i64 = str.len @s_bad1
    %rj1:bool = call @is_rejected(%a, %x1p, %x1l)
    %x2p:i64 = str.ptr @s_bad2
    %x2l:i64 = str.len @s_bad2
    %rj2:bool = call @is_rejected(%a, %x2p, %x2l)
    %x3p:i64 = str.ptr @s_bad3
    %x3l:i64 = str.len @s_bad3
    %rj3:bool = call @is_rejected(%a, %x3p, %x3l)
    %x4p:i64 = str.ptr @s_bad4
    %x4l:i64 = str.len @s_bad4
    %rj4:bool = call @is_rejected(%a, %x4p, %x4l)
    %x5p:i64 = str.ptr @s_bad5
    %x5l:i64 = str.len @s_bad5
    %rj5:bool = call @is_rejected(%a, %x5p, %x5l)
    %x6p:i64 = str.ptr @s_bad6
    %x6l:i64 = str.len @s_bad6
    %rj6:bool = call @is_rejected(%a, %x6p, %x6l)

    %j0:bool = and.bool %ok_em %ok_bl
    %j1:bool = and.bool %ok_num %ok_str
    %j2:bool = and.bool %ok_raw %ok_pr
    %j3:bool = and.bool %rj1 %rj2
    %j4:bool = and.bool %rj3 %rj4
    %j5:bool = and.bool %rj5 %rj6
    %ja0:bool = and.bool %j0 %j1
    %ja1:bool = and.bool %j2 %j3
    %ja2:bool = and.bool %j4 %j5
    %ja01:bool = and.bool %ja0 %ja1
    %j_all:bool = and.bool %ja01 %ja2
    cbr %j_all @stress(%z) @fail4

  block @stress(%i:i64)
    %done:bool = ge.i64 %i %c20
    cbr %done @finish @stress_step
  block @stress_step
    call.void @jd::jarena_reset(%a)
    %big:i64 = call @jd::jarena_alloc(%a, %c20000, %c8)
    %big_ok:bool = ne.i64 %big %z
    %ni:i64 = add.i64 %i %c1
    cbr %big_ok @stress(%ni) @fail5

  block @finish
    call.void @jd::jarena_free(%a)
    call.void @bufio::dbuf_free(%out_db)
    call.void @bufio::dbuf_free(%line_db)
    %okp:i64 = str.ptr @s_ok
    %okl:i64 = str.len @s_ok
    %w_ok:bool = call @bufio::fd_write_all(%c1, %okp, %okl)
    ret.i64 %z
  block @fail1
    %r1:i64 = const.i64 1
    ret.i64 %r1
  block @fail2
    %r2:i64 = const.i64 2
    ret.i64 %r2
  block @fail3
    %r3:i64 = const.i64 3
    ret.i64 %r3
  block @fail4
    %r4:i64 = const.i64 4
    ret.i64 %r4
  block @fail5
    %r5:i64 = const.i64 5
    ret.i64 %r5
end
"#;
    fs::write(&main_path, src).expect("write std_bufio_jdom test");
    let mut roots = std::collections::BTreeMap::new();
    roots.insert("std".to_string(), std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("std"));
    let prog = crate::frontend::load_program_with_roots(&main_path, &roots).expect("load std_bufio_jdom");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);
    let img = arm64::compile_program_with_options(
        &prog,
        arm64::CompileOptions { debug_checks: true, ..Default::default() },
    )
    .expect("compile std_bufio_jdom");
    let bin = dir.join("std_bufio_jdom_bin");
    macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size).expect("macho");
    let otool_out = Command::new("otool").arg("-L").arg(&bin).output().expect("otool -L");
    let otool_txt = String::from_utf8_lossy(&otool_out.stdout);
    let dylibs: Vec<&str> = otool_txt
        .lines()
        .skip(1)
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(dylibs.len(), 1, "expected only libSystem.B.dylib, got: {:?}", dylibs);
    assert!(dylibs[0].starts_with("/usr/lib/libSystem.B.dylib"), "got: {:?}", dylibs[0]);

    let run_out = Command::new(&bin).output().expect("run std_bufio_jdom");
    assert_eq!(run_out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&run_out.stdout), "OK\n");
    assert!(
        run_out.stderr.is_empty(),
        "expected empty stderr (0 leaks), got: {:?}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    let leaks_out = Command::new("leaks").arg("-atExit").arg("--").arg(&bin).output().expect("leaks -atExit");
    let leaks_txt = String::from_utf8_lossy(&leaks_out.stdout);
    assert!(
        leaks_txt.contains("0 leaks for 0 total leaked bytes."),
        "expected 0 leaks from /usr/bin/leaks, got:\n{}\nstderr:\n{}",
        leaks_txt,
        String::from_utf8_lossy(&leaks_out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_parse_val_struct_ssa_fix_hint_and_canon_write() {
    // 1. Writing `val(@cg::CGRect)` or `@cg::CGRect` as an SSA value type gives an actionable fix_hint.
    let bad_val_ty = r#"module bad_ssa_val
fn @demo() -> i64 eff[io]
  block @entry
    %r:val(@cg::CGRect) = const.i64 0
    ret.i64 %r
end
"#;
    let err1 = frontend::parse_program(bad_val_ty).expect_err("expected E_PARSE on val(@cg::CGRect)");
    assert_eq!(err1[0].code, "E_PARSE");
    assert!(err1[0].message.contains("unknown type `val(@cg::CGRect)`"), "got: {}", err1[0].message);
    assert!(
        err1[0].fix_hint.contains("signature-only")
            && err1[0].fix_hint.contains("stack.alloc.struct @cg::CGRect")
            && err1[0].fix_hint.contains("call.sret @cg::CGRect"),
        "expected actionable val(@Struct) fix_hint, got: {}",
        err1[0].fix_hint
    );

    let bad_blk_param = r#"module bad_blk_val
fn @demo() -> void eff[pure]
  block @entry
    br @next
  block @next(%p:@MyRect)
    ret.void
end
"#;
    let err2 = frontend::parse_program(bad_blk_param).expect_err("expected E_PARSE on @MyRect");
    assert_eq!(err2[0].code, "E_PARSE");
    assert!(
        err2[0].fix_hint.contains("stack.alloc.struct @MyRect"),
        "expected @MyRect hint, got: {}",
        err2[0].fix_hint
    );

    // Ordinary unknown SSA type keeps concise standard hint.
    let bad_plain = "module m\nfn @f() -> void eff[pure]\n  block @entry\n    %x:bogus = const.i64 1\n    ret.void\nend\n";
    let err3 = frontend::parse_program(bad_plain).expect_err("expected E_PARSE on bogus");
    assert_eq!(
        err3[0].fix_hint,
        "Supported SSA types are `i64`, `f32`, `f64`, `bool`, `v128`, and `void`."
    );

    // 2. `linc canon --write` / `-w` formats atomically in-place and never truncates invalid files.
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_canon_write_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir canon_write");

    let target = dir.join("sample.linc");
    let unformatted = "# leading comment\nmodule   sample_mod\n\n\nfn @main() -> i64 eff[pure]\n  block @entry\n      %z:i64 = const.i64 0\n      ret.i64 %z\nend\n";
    fs::write(&target, unformatted).expect("write unformatted");

    let rc = crate::cmd_canon(&["--write".to_string(), target.to_str().unwrap().to_string()]);
    assert_eq!(rc, 0, "cmd_canon --write failed");
    let after1 = fs::read_to_string(&target).expect("read after --write");
    let expected = "module sample_mod\n\nfn @main() -> i64 eff[pure]\n  block @entry\n    %z:i64 = const.i64 0\n    ret.i64 %z\nend\n";
    assert_eq!(after1, expected);

    // Verify no leftover *.linc.tmp files remain in directory
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .expect("read_dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".linc.tmp"))
        .collect();
    assert!(leftovers.is_empty(), "leftover tmp files: {:?}", leftovers);

    // `-w` after path is idempotent
    let rc2 = crate::cmd_canon(&[target.to_str().unwrap().to_string(), "-w".to_string()]);
    assert_eq!(rc2, 0, "cmd_canon <file> -w failed");
    assert_eq!(fs::read_to_string(&target).expect("read after -w"), expected);

    // Parse error with `--write` leaves original file untouched
    let broken_path = dir.join("broken.linc");
    let broken_src = "module broken\nfn @bad(\n";
    fs::write(&broken_path, broken_src).expect("write broken");
    let rc_bad = crate::cmd_canon(&["-w".to_string(), broken_path.to_str().unwrap().to_string()]);
    assert_eq!(rc_bad, 1);
    assert_eq!(
        fs::read_to_string(&broken_path).expect("read broken"),
        broken_src,
        "broken file must not be modified on parse failure"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_top_level_non_str_const_diagnostic_hint() {
    let bad_f64 = "module m\nconst @pi:f64 = 3.14\n";
    let err_f64 = frontend::parse_program(bad_f64).expect_err("expected E_PARSE on const @pi:f64");
    assert_eq!(err_f64[0].code, "E_PARSE");
    assert!(
        err_f64[0].fix_hint.contains("const.f64"),
        "expected const.f64 hint, got: {}",
        err_f64[0].fix_hint
    );

    let bad_i64 = "module m\nconst @limit:i64 = 10\n";
    let err_i64 = frontend::parse_program(bad_i64).expect_err("expected E_PARSE on const @limit:i64");
    assert_eq!(err_i64[0].code, "E_PARSE");
    assert!(
        err_i64[0].fix_hint.contains("const.i64"),
        "expected const.i64 hint, got: {}",
        err_i64[0].fix_hint
    );

    let bad_bool = "module m\nconst @flag:bool = true\n";
    let err_bool = frontend::parse_program(bad_bool).expect_err("expected E_PARSE on const @flag:bool");
    assert!(
        err_bool[0].fix_hint.contains("const.bool"),
        "expected const.bool hint, got: {}",
        err_bool[0].fix_hint
    );

    let bad_untyped = "module m\nconst @plain = \"x\"\n";
    let err_plain = frontend::parse_program(bad_untyped).expect_err("expected E_PARSE on untyped const");
    assert_eq!(
        err_plain[0].fix_hint,
        "Use `@name:str` on the left-hand side of `=`."
    );
}
