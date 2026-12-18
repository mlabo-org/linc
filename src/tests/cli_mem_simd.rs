use std::env;
use std::fs;
use std::process;

use crate::{arm64, frontend, macho, opt, vm};

use super::{check_program_full, run_native_binary, run_native_binary_full, run_native_binary_with_args};

#[test]
fn test_buffered_io_overflow_flush_matches_vm() {
    // Emit > 10 KiB of stdout so the 8 KiB BSS buffer flushes mid-run and at exit.
    let src = r#"
module io_overflow

const @chunk:str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"

fn @main() -> i64 eff[io]
  block @entry
    %i0:i64 = const.i64 0
    br @loop(%i0)
  block @loop(%i:i64)
    %lim:i64 = const.i64 160
    %done:bool = ge.i64 %i %lim
    cbr %done @end_blk @body(%i)
  block @body(%ci:i64)
    io.write_str @chunk
    %one:i64 = const.i64 1
    %ni:i64 = add.i64 %ci %one
    br @loop(%ni)
  block @end_blk
    %ok:i64 = const.i64 0
    ret.i64 %ok
end
"#;
    let prog = frontend::parse_program(src).expect("parse io_overflow");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);

    let (vm_code, vm_out) = vm::run_main(&prog).expect("vm");
    assert_eq!(vm_out.len(), 160 * 65);

    let opt_prog = opt::optimize_program(&prog);
    let img = arm64::compile_program(&opt_prog).expect("arm64");
    let mut out_path = env::temp_dir();
    out_path.push(format!("linc_test_io_ovf_{}", process::id()));
    macho::write_macho_arm64(&out_path, &img.bytes, img.bss_size).expect("macho");
    let (nat_code, nat_out) = run_native_binary(&out_path).expect("run native");
    let _ = fs::remove_file(&out_path);

    assert_eq!(nat_code, vm_code as i32);
    assert_eq!(nat_out, vm_out);
}

#[test]
fn test_linear_memory_and_swar_ops_native() {
    let src = r#"
module mem_swar_test

const @hello:str = "Hello, linc!"
const @sep:str = "|"

fn @main() -> i64 eff[io]
  block @entry
    %sz:i64 = const.i64 4096
    %buf:i64 = mem.alloc %sz
    %o0:i64 = const.i64 0
    %o8:i64 = const.i64 8
    %magic:i64 = const.i64 4919131752989213764
    mem.store.i64 %buf %o0 %magic
    %loaded:i64 = mem.load.i64 %buf %o0
    %b0:i64 = mem.load.u8 %buf %o0
    %k7:i64 = const.i64 7
    %b7:i64 = mem.load.u8 %buf %k7
    %s56:i64 = const.i64 56
    %top:i64 = ushr.i64 %loaded %s56
    %neg1:i64 = const.i64 -1
    %s60:i64 = const.i64 60
    %u4:i64 = ushr.i64 %neg1 %s60
    %v40:i64 = const.i64 40
    %tz:i64 = ctz.i64 %v40
    %tz0:i64 = ctz.i64 %o0
    %sp:i64 = str.ptr @hello
    %sl:i64 = str.len @hello
    %cl:i64 = mem.cstr_len %sp
    # Copy 4 bytes into buf+8 and emit via io.write_buf
    %cA:i64 = const.i64 65
    %cB:i64 = const.i64 66
    %cC:i64 = const.i64 67
    %cD:i64 = const.i64 68
    %o9:i64 = const.i64 9
    %o10:i64 = const.i64 10
    %o11:i64 = const.i64 11
    mem.store.u8 %buf %o8 %cA
    mem.store.u8 %buf %o9 %cB
    mem.store.u8 %buf %o10 %cC
    mem.store.u8 %buf %o11 %cD
    %p8:i64 = add.i64 %buf %o8
    %four:i64 = const.i64 4
    io.write_buf %p8 %four
    io.write_str @sep
    io.write_i64 %b0
    io.write_str @sep
    io.write_i64 %b7
    io.write_str @sep
    io.write_i64 %top
    io.write_str @sep
    io.write_i64 %u4
    io.write_str @sep
    io.write_i64 %tz
    io.write_str @sep
    io.write_i64 %tz0
    io.write_str @sep
    io.write_i64 %sl
    io.write_str @sep
    io.write_i64 %cl
    io.write_nl
    mem.free %buf %sz
    ret.i64 %o0
end
"#;
    let prog = frontend::parse_program(src).expect("parse mem_swar");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);

    let (vm_code, vm_out) = vm::run_main(&prog).expect("vm");
    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt diags: {:?}", opt_rep.diagnostics);

    let img = arm64::compile_program(&opt_prog).expect("arm64");
    let mut out_path = env::temp_dir();
    out_path.push(format!("linc_test_memswar_{}", process::id()));
    macho::write_macho_arm64(&out_path, &img.bytes, img.bss_size).expect("macho");
    let (nat_code, nat_out) = run_native_binary(&out_path).expect("run native");
    let _ = fs::remove_file(&out_path);

    assert_eq!(nat_code, vm_code as i32);
    assert_eq!(nat_out, vm_out);
    assert_eq!(nat_out, "ABCD|68|68|68|15|3|64|12|12\n");
}

#[test]
fn test_cli_args_and_file_io_mmap_native() {
    let src = r#"
module file_cli_test

const @payload:str = "alpha\nbeta\ngamma\n"
const @sep:str = ":"

fn @main() -> i64 eff[io]
  block @entry
    %ac:i64 = os.argc
    %i1:i64 = const.i64 1
    %path:i64 = os.argv %i1
    %plen:i64 = mem.cstr_len %path
    # Write payload to argv[1]
    %wfd:i64 = os.open_wo %path
    %pp:i64 = str.ptr @payload
    %pl:i64 = str.len @payload
    %wn:i64 = os.write %wfd %pp %pl
    os.close %wfd
    # Reopen read-only, check size, mmap_ro, count newlines, also test os.read
    %rfd:i64 = os.open_ro %path
    %fsz:i64 = os.file_size %rfd
    %mp:i64 = os.mmap_ro %rfd %fsz
    %z:i64 = const.i64 0
    br @scan(%z, %z)
  block @scan(%idx:i64, %nl:i64)
    %done:bool = ge.i64 %idx %fsz
    cbr %done @after_scan(%nl) @scan_body
  block @scan_body
    %ch:i64 = mem.load.u8 %mp %idx
    %ten:i64 = const.i64 10
    %is_nl:bool = eq.i64 %ch %ten
    %one:i64 = const.i64 1
    %zero:i64 = const.i64 0
    %inc:i64 = select.i64 %is_nl %one %zero
    %nnl:i64 = add.i64 %nl %inc
    %nidx:i64 = add.i64 %idx %one
    br @scan(%nidx, %nnl)
  block @after_scan(%lines:i64)
    %buf:i64 = mem.alloc %fsz
    %rn:i64 = os.read %rfd %buf %fsz
    os.close %rfd
    io.write_i64 %ac
    io.write_str @sep
    io.write_i64 %plen
    io.write_str @sep
    io.write_i64 %wn
    io.write_str @sep
    io.write_i64 %fsz
    io.write_str @sep
    io.write_i64 %lines
    io.write_str @sep
    io.write_i64 %rn
    io.write_str @sep
    io.write_buf %buf %rn
    mem.free %buf %fsz
    mem.free %mp %fsz
    %ok:i64 = const.i64 0
    ret.i64 %ok
end
"#;
    let prog = frontend::parse_program(src).expect("parse file_cli");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);

    let mut tmp_file = env::temp_dir();
    tmp_file.push(format!("linc_io_data_{}.txt", process::id()));
    let tmp_str = tmp_file.display().to_string();

    let vm_argv = vec!["file_cli_test".to_string(), tmp_str.clone()];
    let (vm_code, vm_out) = vm::run_main_with_args(&prog, &vm_argv).expect("vm");

    let opt_prog = opt::optimize_program(&prog);
    let img = arm64::compile_program(&opt_prog).expect("arm64");
    let mut bin_path = env::temp_dir();
    bin_path.push(format!("linc_test_filecli_{}", process::id()));
    macho::write_macho_arm64(&bin_path, &img.bytes, img.bss_size).expect("macho");
    let (nat_code, nat_out) =
        run_native_binary_with_args(&bin_path, std::slice::from_ref(&tmp_str)).expect("run native");
    let _ = fs::remove_file(&bin_path);
    let _ = fs::remove_file(&tmp_file);

    assert_eq!(nat_code, vm_code as i32);
    assert_eq!(nat_out, vm_out);
    assert!(nat_out.ends_with(":17:17:3:17:alpha\nbeta\ngamma\n"), "got {:?}", nat_out);
}

#[test]
fn test_neon_v128_all_ops_calls_and_spills_native() {
    let src = r#"
module neon_v128_test

const @sep:str = "|"
const @tag:str = "V"

# Non-trivial recursive/io helper taking and returning v128 to exercise AAPCS64 v0/v1 ABI + VSlot spill.
fn @vec_mix(%a:v128, %b:v128, %depth:i64) -> v128 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %is_base:bool = le.i64 %depth %z
    cbr %is_base @base @rec
  block @base
    io.write_str @tag
    %x:v128 = v128.xor %a %b
    ret.v128 %x
  block @rec
    %one:i64 = const.i64 1
    %nd:i64 = sub.i64 %depth %one
    %sum:v128 = v128.add.u8 %a %b
    %sub:v128 = v128.sub.u8 %b %a
    %res:v128 = call @vec_mix(%sum, %sub, %nd)
    # Keep %a live across recursive call (forces VSlot 16-byte stack spill & reload).
    %out:v128 = v128.xor %res %a
    ret.v128 %out
end

fn @main() -> i64 eff[io]
  block @entry
    %sz:i64 = const.i64 64
    %buf:i64 = mem.alloc %sz
    %i0:i64 = const.i64 0
    %k16:i64 = const.i64 16
    %k32:i64 = const.i64 32
    %k10:i64 = const.i64 10
    br @init_loop(%i0)
  block @init_loop(%i:i64)
    %done:bool = ge.i64 %i %k32
    cbr %done @after_init @init_body
  block @init_body
    %val:i64 = add.i64 %i %k10
    mem.store.u8 %buf %i %val
    %one:i64 = const.i64 1
    %ni:i64 = add.i64 %i %one
    br @init_loop(%ni)
  block @after_init
    # Overwrite specific bytes in first 16 bytes with 0x0A (10) at indices 1, 5, 15 (byte 0 is already 10)
    %i1:i64 = const.i64 1
    %i5:i64 = const.i64 5
    %i15:i64 = const.i64 15
    mem.store.u8 %buf %i1 %k10
    mem.store.u8 %buf %i5 %k10
    mem.store.u8 %buf %i15 %k10

    # Test scaled-imm12 v128.load (0 and 16) + register-offset v128.load (dyn off = 1)
    %v0:v128 = v128.load %buf %i0
    %v1:v128 = v128.load %buf %k16
    %v_unaligned:v128 = v128.load %buf %i1

    # Test v128.zero, splat.u8, splat.i64
    %vz:v128 = v128.zero
    %vnl:v128 = v128.splat.u8 %k10
    %magic:i64 = const.i64 1140071481932319848
    %vmag:v128 = v128.splat.i64 %magic

    # Test cmpeq.u8, sub.u8 accumulator, sum.u8, umaxv.u8, shrn4.i64
    %eq_nl:v128 = v128.cmpeq.u8 %v0 %vnl
    %acc1:v128 = v128.sub.u8 %vz %eq_nl
    %cnt_nl:i64 = v128.sum.u8 %acc1
    %max_eq:i64 = v128.umaxv.u8 %eq_nl
    %nib:i64 = v128.shrn4.i64 %eq_nl

    # Test cmpgt.u8 (count bytes in v1 > 30)
    %k30:i64 = const.i64 30
    %v30:v128 = v128.splat.u8 %k30
    %gt30:v128 = v128.cmpgt.u8 %v1 %v30
    %gt_acc:v128 = v128.sub.u8 %vz %gt30
    %cnt_gt:i64 = v128.sum.u8 %gt_acc

    # Test bitwise and/or/xor/not + v128.ext + add.i64/sub.i64 + low.i64/high.i64
    %vext3:v128 = v128.ext %v0 %v1 3
    %va:v128 = v128.and %v0 %v1
    %vo:v128 = v128.or %va %v_unaligned
    %vn:v128 = v128.not %vo
    %vx0:v128 = v128.xor %vn %vmag
    %vx:v128 = v128.xor %vx0 %vext3
    %vadd64:v128 = v128.add.i64 %vx %v1
    %vsub64:v128 = v128.sub.i64 %vadd64 %v0

    # Test v128.store (imm12 32 and reg-offset 48) and reload
    %k48:i64 = const.i64 48
    %k49:i64 = const.i64 49
    %one_s:i64 = const.i64 1
    %dyn48:i64 = sub.i64 %k49 %one_s
    v128.store %buf %k32 %vsub64
    v128.store %buf %dyn48 %vmag
    %r32:v128 = v128.load %buf %k32
    %r48:v128 = v128.load %buf %dyn48

    # Test v128 function call + VSlot spill across call + loop with v128 block param
    %k2:i64 = const.i64 2
    %mixed:v128 = call @vec_mix(%r32, %r48, %k2)
    br @vloop(%i0, %vz, %mixed)
  block @vloop(%li:i64, %lacc:v128, %lcur:v128)
    %k4:i64 = const.i64 4
    %ldone:bool = ge.i64 %li %k4
    cbr %ldone @vdone(%lacc) @vbody
  block @vbody
    %nlacc:v128 = v128.add.u8 %lacc %lcur
    %nlcur:v128 = v128.xor %lcur %vnl
    %one2:i64 = const.i64 1
    %nli:i64 = add.i64 %li %one2
    br @vloop(%nli, %nlacc, %nlcur)
  block @vdone(%final_v:v128)
    %lo:i64 = v128.low.i64 %final_v
    %hi:i64 = v128.high.i64 %final_v
    %fsum:i64 = v128.sum.u8 %final_v
    %fmax:i64 = v128.umaxv.u8 %final_v

    io.write_str @sep
    io.write_i64 %cnt_nl
    io.write_str @sep
    io.write_i64 %max_eq
    io.write_str @sep
    io.write_i64 %nib
    io.write_str @sep
    io.write_i64 %cnt_gt
    io.write_str @sep
    io.write_i64 %lo
    io.write_str @sep
    io.write_i64 %hi
    io.write_str @sep
    io.write_i64 %fsum
    io.write_str @sep
    io.write_i64 %fmax
    io.write_nl

    mem.free %buf %sz
    ret.i64 %i0
end
"#;
    let prog = frontend::parse_program(src).expect("parse neon_v128");
    let canon1 = frontend::format_canonical(&prog);
    let prog_re = frontend::parse_program(&canon1).expect("reparse canon neon_v128");
    assert_eq!(canon1, frontend::format_canonical(&prog_re), "canon not idempotent");

    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);

    let (vm_code, vm_out) = vm::run_main(&prog).expect("vm");

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt diags: {:?}", opt_rep.diagnostics);
    let (opt_vm_code, opt_vm_out) = vm::run_main(&opt_prog).expect("vm opt");
    assert_eq!(vm_code, opt_vm_code);
    assert_eq!(vm_out, opt_vm_out);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("arm64 neon");
        let mut bin_path = env::temp_dir();
        bin_path.push(format!("linc_test_neon_{}_{}", tag, process::id()));
        macho::write_macho_arm64(&bin_path, &img.bytes, img.bss_size).expect("macho");
        let (nat_code, nat_out) = run_native_binary(&bin_path).expect("run native neon");
        let _ = fs::remove_file(&bin_path);
        assert_eq!(nat_code, vm_code as i32, "exit mismatch ({})", tag);
        assert_eq!(nat_out, vm_out, "stdout mismatch ({})", tag);
    }
}

#[test]
fn test_phase8_env_stdin_stderr_and_ldp_stp_q_native() {
    let src = r#"
module phase8_test

const @k_home:str = "HOME"
const @k_missing:str = "__LINC_UNSET_KEY_99999__"
const @sep:str = "|"
const @err_hdr:str = "ERR:"

fn @main() -> i64 eff[io]
  block @entry
    # 1. Test os.env for HOME (present) and missing key (returns 0)
    %kp:i64 = str.ptr @k_home
    %hv:i64 = os.env %kp
    %hlen:i64 = mem.cstr_len %hv
    %mp:i64 = str.ptr @k_missing
    %mv:i64 = os.env %mp

    # 2. Test stdin streaming via os.read(0, buf, 64)
    %sz:i64 = const.i64 128
    %buf:i64 = mem.alloc %sz
    %fd0:i64 = const.i64 0
    %cap:i64 = const.i64 64
    %nread:i64 = os.read %fd0 %buf %cap

    # 3. Test adjacent v128.load (0, 16) -> ldp q and adjacent v128.store (64, 80) -> stp q
    %o0:i64 = const.i64 0
    %o16:i64 = const.i64 16
    %o64:i64 = const.i64 64
    %o80:i64 = const.i64 80
    %v0:v128 = v128.load %buf %o0
    %v1:v128 = v128.load %buf %o16
    %vx:v128 = v128.xor %v0 %v1
    v128.store %buf %o64 %v1
    v128.store %buf %o80 %vx
    %r64:v128 = v128.load %buf %o64
    %r80:v128 = v128.load %buf %o80
    %s64:i64 = v128.sum.u8 %r64
    %s80:i64 = v128.sum.u8 %r80

    # 4. Emit stdout + stderr
    io.write_buf %hv %hlen
    io.write_str @sep
    io.write_i64 %mv
    io.write_str @sep
    io.write_i64 %nread
    io.write_str @sep
    io.write_i64 %s64
    io.write_str @sep
    io.write_i64 %s80
    io.write_nl

    io.err_str @err_hdr
    io.err_buf %buf %nread

    mem.free %buf %sz
    ret.i64 %o0
end
"#;
    let prog = frontend::parse_program(src).expect("parse phase8");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);

    let stdin_payload = b"0123456789abcdefFEDCBA9876543210-tail\n";
    let vm_argv = vec!["phase8_test".to_string()];
    let (vm_code, vm_out, vm_err) =
        vm::run_main_full(&prog, &vm_argv, stdin_payload).expect("vm phase8");

    let opt_prog = opt::optimize_program(&prog);
    let img = arm64::compile_program(&opt_prog).expect("arm64 phase8");

    // Confirm generic ldp q and stp q pair fusion fired!
    assert!(
        img.listing.iter().any(|(_, _, s)| s.starts_with("ldp q")),
        "expected ldp q fusion in listing"
    );
    assert!(
        img.listing.iter().any(|(_, _, s)| s.starts_with("stp q")),
        "expected stp q fusion in listing"
    );

    let mut bin_path = env::temp_dir();
    bin_path.push(format!("linc_test_phase8_{}", process::id()));
    macho::write_macho_arm64(&bin_path, &img.bytes, img.bss_size).expect("macho");
    let (nat_code, nat_out, nat_err) =
        run_native_binary_full(&bin_path, &[], stdin_payload).expect("run native phase8");
    let _ = fs::remove_file(&bin_path);

    assert_eq!(nat_code, vm_code as i32);
    assert_eq!(nat_out, vm_out);
    assert_eq!(nat_err, vm_err);
    assert!(nat_err.starts_with("ERR:0123456789abcdef"), "got stderr {:?}", nat_err);
}

#[test]
fn test_phase9_f64_u16_u32_and_fn_ptr_native() {
    let src = r#"
module phase9_test

const @sep:str = "|"
const @cb:str = "CB:"

fn @eval_poly(%x:f64, %a:f64, %b:f64) -> f64 eff[pure]
  block @entry
    # a * x + b via exact hardware FMA
    %r:f64 = fma.f64 %a %x %b
    ret.f64 %r
end

fn @eval_hyp(%x:f64, %a:f64, %b:f64) -> f64 eff[pure]
  block @entry
    %xx:f64 = mul.f64 %x %x
    %aa:f64 = mul.f64 %a %a
    %s:f64 = add.f64 %xx %aa
    %sq:f64 = sqrt.f64 %s
    %r:f64 = sub.f64 %sq %b
    ret.f64 %r
end

fn @log_cb(%n:i64, %v:f64) -> void eff[io]
  block @entry
    io.write_str @cb
    io.write_i64 %n
    io.write_str @sep
    %iv:i64 = f64.to_i64 %v
    io.write_i64 %iv
    io.write_str @sep
    ret.void
end

fn @main() -> i64 eff[io]
  block @entry
    %sz:i64 = const.i64 128
    %buf:i64 = mem.alloc %sz
    %o0:i64 = const.i64 0
    %o2:i64 = const.i64 2
    %o4:i64 = const.i64 4
    %o8:i64 = const.i64 8
    %o16:i64 = const.i64 16
    %o24:i64 = const.i64 24
    %o32:i64 = const.i64 32

    # 1. Test u16 & u32 load/store (imm12 + dynamic reg offset, unsigned zero-extend)
    %v16:i64 = const.i64 51966
    %v32:i64 = const.i64 3735928559
    mem.store.u16 %buf %o2 %v16
    mem.store.u32 %buf %o4 %v32
    %r16:i64 = mem.load.u16 %buf %o2
    %r32:i64 = mem.load.u32 %buf %o4
    %dyn_o:i64 = add.i64 %o24 %o8
    mem.store.u32 %buf %dyn_o %v32
    %r32d:i64 = mem.load.u32 %buf %dyn_o

    # 2. Test f64 constants, arithmetic, neg, abs, sqrt, fma, conversions, memory
    %fx:f64 = const.f64 3.0
    %fa:f64 = const.f64 4.0
    %fb:f64 = const.f64 -1.5
    %absb:f64 = abs.f64 %fb
    %negb:f64 = neg.f64 %absb
    %div1:f64 = div.f64 %fa %fx
    mem.store.f64 %buf %o16 %div1
    %ld_f:f64 = mem.load.f64 %buf %o16
    %ld_bits:i64 = f64.to_bits %ld_f
    %rt_f:f64 = f64.from_bits %ld_bits
    %k1000:i64 = const.i64 1000
    %f1000:f64 = f64.from_i64 %k1000
    %scaled:f64 = mul.f64 %rt_f %f1000
    %scaled_i:i64 = f64.to_i64 %scaled

    # 3. Store function pointers in linear memory dispatch table and invoke via call.ptr / call.ptr.void
    %fp_poly:i64 = fn.ptr @eval_poly
    %fp_hyp:i64 = fn.ptr @eval_hyp
    %fp_cb:i64 = fn.ptr @log_cb
    mem.store.i64 %buf %o0 %fp_poly
    mem.store.i64 %buf %o8 %fp_hyp
    %t0:i64 = mem.load.i64 %buf %o0
    %t1:i64 = mem.load.i64 %buf %o8
    %p_res:f64 = call.ptr %t0(%fx, %fa, %negb)
    %h_res:f64 = call.ptr %t1(%fx, %fa, %absb)
    # Keep %p_res and %h_res live across indirect void call (exercises d8..d15 callee-saved!)
    %k7:i64 = const.i64 7
    call.ptr.void %fp_cb(%k7, %p_res)
    %comb:f64 = add.f64 %p_res %h_res
    %comb_bits:i64 = f64.to_bits %comb

    # 4. IEEE-754 NaN comparison torture test (eq/ne/lt/le/gt/ge + fused cbr + select.f64)
    %fz:f64 = const.f64 0.0
    %nan:f64 = div.f64 %fz %fz
    %c_eq:bool = eq.f64 %nan %nan
    %c_ne:bool = ne.f64 %nan %nan
    %c_lt:bool = lt.f64 %nan %fx
    %c_le:bool = le.f64 %nan %fx
    %c_gt:bool = gt.f64 %nan %fx
    %c_ge:bool = ge.f64 %nan %fx
    %k1:i64 = const.i64 1
    %b_eq:i64 = select.i64 %c_eq %k1 %o0
    %b_ne:i64 = select.i64 %c_ne %k1 %o0
    %b_lt:i64 = select.i64 %c_lt %k1 %o0
    %b_le:i64 = select.i64 %c_le %k1 %o0
    %b_gt:i64 = select.i64 %c_gt %k1 %o0
    %b_ge:i64 = select.i64 %c_ge %k1 %o0
    %k10:i64 = const.i64 10
    %n1:i64 = mul.i64 %b_eq %k10
    %n2:i64 = add.i64 %n1 %b_ne
    %n3:i64 = mul.i64 %n2 %k10
    %n4:i64 = add.i64 %n3 %b_lt
    %n5:i64 = mul.i64 %n4 %k10
    %n6:i64 = add.i64 %n5 %b_le
    %n7:i64 = mul.i64 %n6 %k10
    %n8:i64 = add.i64 %n7 %b_gt
    %n9:i64 = mul.i64 %n8 %k10
    %nan_mask:i64 = add.i64 %n9 %b_ge

    # Fused fcmp + select.f64 on NaN (lt.f64 nan 3.0 is false -> picks %fa = 4.0)
    %c_sel:bool = lt.f64 %nan %fx
    %fsel:f64 = select.f64 %c_sel %fx %fa
    %fsel_i:i64 = f64.to_i64 %fsel

    # Fused fcmp + cbr on NaN (le.f64 nan 3.0 is false -> branches to @nan_else)
    %c_br:bool = le.f64 %nan %fx
    cbr %c_br @nan_then @nan_else
  block @nan_then
    %bad:i64 = const.i64 999
    br @emit(%bad)
  block @nan_else
    %good:i64 = const.i64 42
    br @emit(%good)
  block @emit(%br_res:i64)
    io.write_i64 %r16
    io.write_str @sep
    io.write_i64 %r32
    io.write_str @sep
    io.write_i64 %r32d
    io.write_str @sep
    io.write_i64 %scaled_i
    io.write_str @sep
    io.write_i64 %comb_bits
    io.write_str @sep
    io.write_i64 %nan_mask
    io.write_str @sep
    io.write_i64 %fsel_i
    io.write_str @sep
    io.write_i64 %br_res
    io.write_nl

    mem.free %buf %sz
    ret.i64 %o0
end
"#;
    let prog = frontend::parse_program(src).expect("parse phase9");
    let canon1 = frontend::format_canonical(&prog);
    let prog_re = frontend::parse_program(&canon1).expect("reparse canon phase9");
    assert_eq!(canon1, frontend::format_canonical(&prog_re), "canon not idempotent");

    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);

    let (vm_code, vm_out) = vm::run_main(&prog).expect("vm phase9");
    assert!(vm_out.contains("|10000|4|42\n"), "unexpected NaN mask/select/cbr output: {:?}", vm_out);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt diags: {:?}", opt_rep.diagnostics);
    let (opt_vm_code, opt_vm_out) = vm::run_main(&opt_prog).expect("vm opt phase9");
    assert_eq!(vm_code, opt_vm_code);
    assert_eq!(vm_out, opt_vm_out);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("arm64 phase9");
        let mut bin_path = env::temp_dir();
        bin_path.push(format!("linc_test_phase9_{}_{}", tag, process::id()));
        macho::write_macho_arm64(&bin_path, &img.bytes, img.bss_size).expect("macho");
        let (nat_code, nat_out) = run_native_binary(&bin_path).expect("run native phase9");
        let _ = fs::remove_file(&bin_path);
        assert_eq!(nat_code, vm_code as i32, "exit mismatch ({})", tag);
        assert_eq!(nat_out, vm_out, "stdout mismatch ({})", tag);
    }
}
