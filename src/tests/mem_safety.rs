use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{self, Command};

use crate::{arm64, frontend, macho, opt, sema, vm};

fn compile_and_run_dbg(src: &str, name: &str, debug_checks: bool) -> (i32, String, String, arm64::CompiledImage) {
    let prog = frontend::parse_program(src).unwrap_or_else(|e| panic!("parse {}: {:?}", name, e));
    let opt_prog = opt::optimize_program(&prog);
    let img = arm64::compile_program_with_options(
        &opt_prog,
        arm64::CompileOptions { debug_checks, ..Default::default() },
    )
    .unwrap_or_else(|e| panic!("compile {}: {}", name, e));
    let mut bin_path = env::temp_dir();
    bin_path.push(format!("linc_p35_{}_{}", name, process::id()));
    macho::write_macho_arm64_ex(&bin_path, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .unwrap_or_else(|e| panic!("macho {}: {}", name, e));
    let out = Command::new(&bin_path)
        .output()
        .unwrap_or_else(|e| panic!("run {}: {}", name, e));
    let _ = fs::remove_file(&bin_path);
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        img,
    )
}

#[test]
fn test_phase35_static_mem_safety_all_diagnostics_and_no_false_positives() {
    // 1. E_STACK_ESCAPE: return stack pointer directly, via arithmetic, store into static/param, and even ret in main
    let escape_cases = [
        (
            "ret_direct",
            r#"module m
fn @bad() -> i64 eff[pure]
  block @entry
    %p:i64 = stack.alloc 16 8
    ret.i64 %p
end
"#,
        ),
        (
            "ret_derived",
            r#"module m
fn @bad() -> i64 eff[pure]
  block @entry
    %p:i64 = stack.alloc 32 8
    %c8:i64 = const.i64 8
    %q:i64 = add.i64 %p %c8
    ret.i64 %q
end
"#,
        ),
        (
            "store_to_static_in_helper",
            r#"module m
static @g:bytes[8]
fn @bad() -> void eff[io]
  block @entry
    %p:i64 = stack.alloc 16 8
    %g:i64 = static.ptr @g
    %z:i64 = const.i64 0
    mem.store.i64 %g %z %p
    ret.void
end
"#,
        ),
        (
            "store_to_out_param",
            r#"module m
fn @bad(%out:i64) -> void eff[io]
  block @entry
    %p:i64 = stack.alloc 16 8
    %z:i64 = const.i64 0
    mem.store.i64 %out %z %p
    ret.void
end
"#,
        ),
        (
            "ret_stack_in_main",
            r#"module m
fn @main() -> i64 eff[io]
  block @entry
    %p:i64 = stack.alloc 16 8
    ret.i64 %p
end
"#,
        ),
    ];
    for (tag, src) in escape_cases {
        let p = frontend::parse_program(src).expect("parse escape");
        let rep = sema::check_program_static(&p);
        assert!(
            rep.diagnostics.iter().any(|d| d.code == "E_STACK_ESCAPE"),
            "case {} expected E_STACK_ESCAPE, got {:?}",
            tag,
            rep.diagnostics
        );
    }

    // 2. E_STATIC_MEM_OOB: stack overflow, negative offset, v128 width OOB, static OOB, array elem OOB, io.write_buf OOB
    let oob_cases = [
        (
            "stack_width_oob",
            r#"module m
fn @f() -> i64 eff[io]
  block @entry
    %p:i64 = stack.alloc 16 8
    %off:i64 = const.i64 12
    %v:i64 = mem.load.i64 %p %off
    ret.i64 %v
end
"#,
        ),
        (
            "static_neg_oob",
            r#"module m
static @buf:bytes[32]
fn @f() -> i64 eff[io]
  block @entry
    %p:i64 = static.ptr @buf
    %off:i64 = const.i64 -1
    %v:i64 = mem.load.u8 %p %off
    ret.i64 %v
end
"#,
        ),
        (
            "v128_oob",
            r#"module m
fn @f() -> i64 eff[io]
  block @entry
    %p:i64 = stack.alloc 8 16
    %z:i64 = const.i64 0
    %v:v128 = v128.load %p %z
    %lo:i64 = v128.low.i64 %v
    ret.i64 %lo
end
"#,
        ),
        (
            "array_const_idx_oob",
            r#"module m
struct @S
  arr:i64[4]
end
fn @f(%p:i64) -> i64 eff[io]
  block @entry
    %i4:i64 = const.i64 4
    %v:i64 = field.elem_load @S.arr %p %i4
    ret.i64 %v
end
"#,
        ),
        (
            "io_write_buf_oob",
            r#"module m
fn @f() -> void eff[io]
  block @entry
    %p:i64 = stack.alloc 8 8
    %c16:i64 = const.i64 16
    io.write_buf %p %c16
    ret.void
end
"#,
        ),
    ];
    for (tag, src) in oob_cases {
        let p = frontend::parse_program(src).expect("parse oob");
        let rep = sema::check_program_static(&p);
        assert!(
            rep.diagnostics.iter().any(|d| d.code == "E_STATIC_MEM_OOB"),
            "case {} expected E_STATIC_MEM_OOB, got {:?}",
            tag,
            rep.diagnostics
        );
    }

    // 3. E_STRUCT_PTR_MISMATCH
    let mismatch_src = r#"module m
struct @A
  x:i64
end
struct @B
  y:f64
end
fn @f() -> f64 eff[io]
  block @entry
    %a:i64 = stack.alloc.struct @A
    %v:f64 = field.load @B.y %a
    ret.f64 %v
end
"#;
    let mp = frontend::parse_program(mismatch_src).expect("parse mismatch");
    let mrep = sema::check_program_static(&mp);
    assert!(
        mrep.diagnostics.iter().any(|d| d.code == "E_STRUCT_PTR_MISMATCH"),
        "expected E_STRUCT_PTR_MISMATCH, got {:?}",
        mrep.diagnostics
    );

    // 4. E_MEM_DOUBLE_FREE & E_MEM_USE_AFTER_FREE
    let df_src = r#"module m
fn @f(%cond:bool) -> void eff[io]
  block @entry
    %sz:i64 = const.i64 64
    %p:i64 = mem.alloc %sz
    cbr %cond @a @b
  block @a
    mem.free %p %sz
    br @join
  block @b
    mem.free %p %sz
    br @join
  block @join
    mem.free %p %sz
    ret.void
end
"#;
    let dfp = frontend::parse_program(df_src).expect("parse df");
    let dfrep = sema::check_program_static(&dfp);
    assert!(
        dfrep.diagnostics.iter().any(|d| d.code == "E_MEM_DOUBLE_FREE"),
        "expected E_MEM_DOUBLE_FREE, got {:?}",
        dfrep.diagnostics
    );

    let uaf_src = r#"module m
fn @f() -> i64 eff[io]
  block @entry
    %sz:i64 = const.i64 64
    %z:i64 = const.i64 0
    %p:i64 = mem.alloc %sz
    mem.free %p %sz
    %v:i64 = mem.load.i64 %p %z
    ret.i64 %v
end
"#;
    let uafp = frontend::parse_program(uaf_src).expect("parse uaf");
    let uafrep = sema::check_program_static(&uafp);
    assert!(
        uafrep.diagnostics.iter().any(|d| d.code == "E_MEM_USE_AFTER_FREE"),
        "expected E_MEM_USE_AFTER_FREE, got {:?}",
        uafrep.diagnostics
    );

    // 5. Soundness / zero false positives:
    //    - select/phi merging small stack buffer with heap buffer (offset 32 must NOT falsely fire E_STATIC_MEM_OOB)
    //    - C-style offset-0 embedded struct (@Derived accessed as @Base)
    //    - local stack ptr stored into another local stack slot
    //    - @main publishing its own stack.alloc.struct to static global
    //    - conditional free on only one branch + loop alloc/free
    let clean_src = r#"module clean_sound
struct @Base
  tag:i64
end
struct @Derived
  base:@Base
  extra:i64
end
static @g_main_state:bytes[8]

fn @merge_select(%use_heap:bool, %heap:i64) -> i64 eff[io]
  block @entry
    %small:i64 = stack.alloc 16 8
    %p:i64 = select.i64 %use_heap %heap %small
    %c32:i64 = const.i64 32
    %v:i64 = mem.load.i64 %p %c32
    ret.i64 %v
end

fn @embed_and_local_store(%cond:bool) -> i64 eff[io]
  block @entry
    %d:i64 = stack.alloc.struct @Derived
    %arr:i64 = stack.alloc 16 8
    %z:i64 = const.i64 0
    %c42:i64 = const.i64 42
    field.store @Base.tag %d %c42
    mem.store.i64 %arr %z %d
    %t:i64 = field.load @Base.tag %d
    %sz:i64 = const.i64 64
    %h:i64 = mem.alloc %sz
    cbr %cond @free_early @use_later
  block @free_early
    mem.free %h %sz
    br @done
  block @use_later
    mem.store.i64 %h %z %t
    mem.free %h %sz
    br @done
  block @done
    ret.i64 %t
end

fn @loop_alloc_free(%n:i64) -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    br @lp(%z)
  block @lp(%i:i64)
    %done:bool = ge.i64 %i %n
    cbr %done @exit @body
  block @body
    %sz:i64 = const.i64 64
    %p:i64 = mem.alloc %sz
    mem.store.i64 %p %z %i
    %v:i64 = mem.load.i64 %p %z
    mem.free %p %sz
    %one:i64 = const.i64 1
    %ni:i64 = add.i64 %i %one
    br @lp(%ni)
  block @exit
    ret.i64 %z
end

fn @main() -> i64 eff[io]
  block @entry
    %st:i64 = stack.alloc.struct @Derived
    %gp:i64 = static.ptr @g_main_state
    %z:i64 = const.i64 0
    mem.store.i64 %gp %z %st
    ret.i64 %z
end
"#;
    let cp = frontend::parse_program(clean_src).expect("parse clean");
    let crep = sema::check_program_static(&cp);
    assert!(
        crep.diagnostics.is_empty(),
        "clean program must have 0 diagnostics, got: {:?}",
        crep.diagnostics
    );
}

#[test]
fn test_phase35_debug_checks_bounds_alloc_tracker_leak_sites_and_release_clean() {
    // 1. Dynamic E_BOUNDS on stack.alloc (over-end and negative offset) and static buffer
    let dyn_oob_cases = [
        (
            "stack_hi",
            r#"module m
fn @get_off() -> i64 eff[pure]
  block @entry
    %o:i64 = const.i64 12
    ret.i64 %o
end
fn @main() -> i64 eff[io]
  block @entry
    %buf:i64 = stack.alloc 16 8
    %off:i64 = call @get_off()
    %v:i64 = mem.load.i64 %buf %off
    ret.i64 %v
end
"#,
        ),
        (
            "stack_neg",
            r#"module m
fn @get_off() -> i64 eff[pure]
  block @entry
    %o:i64 = const.i64 -4
    ret.i64 %o
end
fn @main() -> i64 eff[io]
  block @entry
    %buf:i64 = stack.alloc 16 8
    %off:i64 = call @get_off()
    %v:i64 = mem.load.u32 %buf %off
    ret.i64 %v
end
"#,
        ),
        (
            "static_hi",
            r#"module m
static @sb:bytes[24]
fn @get_off() -> i64 eff[pure]
  block @entry
    %o:i64 = const.i64 20
    ret.i64 %o
end
fn @main() -> i64 eff[io]
  block @entry
    %buf:i64 = static.ptr @sb
    %off:i64 = call @get_off()
    %v:i64 = mem.load.i64 %buf %off
    ret.i64 %v
end
"#,
        ),
    ];
    for (tag, src) in dyn_oob_cases {
        let (rc, _out, err, _) = compile_and_run_dbg(src, tag, true);
        assert_eq!(rc, 101, "{}: expected trap exit 101, stderr={}", tag, err);
        assert!(
            err.contains("\"linc_trap\":\"E_BOUNDS\""),
            "{}: expected E_BOUNDS JSON, got: {}",
            tag,
            err
        );
    }

    // 2. Live native E_DOUBLE_FREE, E_INVALID_FREE, E_FREE_SIZE_MISMATCH traps with backtraces
    let double_free_src = r#"module df_native
fn @do_free(%p:i64, %sz:i64) -> void eff[io]
  block @entry
    mem.free %p %sz
    ret.void
end
fn @main() -> i64 eff[io]
  block @entry
    %sz:i64 = const.i64 4096
    %p:i64 = mem.alloc %sz
    %fp:i64 = fn.ptr @do_free
    call.ptr.void %fp(%p, %sz)
    call.ptr.void %fp(%p, %sz)
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let (rc, _, err, _) = compile_and_run_dbg(double_free_src, "df", true);
    assert_eq!(rc, 101, "df expected 101, stderr={}", err);
    assert!(err.contains("\"linc_trap\":\"E_DOUBLE_FREE\""), "df err={}", err);
    assert!(err.contains("@do_free"), "df backtrace should include @do_free: {}", err);
    assert!(err.contains("@main"), "df backtrace should include @main: {}", err);

    let invalid_free_src = r#"module inv_native
static @g:bytes[64]
fn @main() -> i64 eff[io]
  block @entry
    %p:i64 = static.ptr @g
    %sz:i64 = const.i64 64
    mem.free %p %sz
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let (rc, _, err, _) = compile_and_run_dbg(invalid_free_src, "inv", true);
    assert_eq!(rc, 101, "inv expected 101, stderr={}", err);
    assert!(err.contains("\"linc_trap\":\"E_INVALID_FREE\""), "inv err={}", err);

    let size_mismatch_src = r#"module sm_native
fn @main() -> i64 eff[io]
  block @entry
    %s1:i64 = const.i64 4096
    %s2:i64 = const.i64 8192
    %p:i64 = mem.alloc %s1
    mem.free %p %s2
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let (rc, _, err, _) = compile_and_run_dbg(size_mismatch_src, "sm", true);
    assert_eq!(rc, 101, "sm expected 101, stderr={}", err);
    assert!(err.contains("\"linc_trap\":\"E_FREE_SIZE_MISMATCH\""), "sm err={}", err);

    // 3. Per-site leak reporting (`linc_leak_site`) + backward-compatible `linc_leak`
    let leak_sites_src = r#"module leak_sites
fn @alloc_helper() -> i64 eff[io]
  block @entry
    %s:i64 = const.i64 4096
    %p:i64 = mem.alloc %s
    ret.i64 %p
end
fn @main() -> i64 eff[io]
  block @entry
    %fp:i64 = fn.ptr @alloc_helper
    %p1:i64 = call.ptr %fp()
    %s2:i64 = const.i64 8192
    %p2:i64 = mem.alloc %s2
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let (rc, _, err, _) = compile_and_run_dbg(leak_sites_src, "lsites", true);
    assert_eq!(rc, 0, "lsites expected 0, stderr={}", err);
    assert!(
        err.contains("{\"linc_leak\":{\"live_allocs\":2,\"live_bytes\":12288}}"),
        "missing linc_leak summary: {}",
        err
    );
    assert!(
        err.contains("\"linc_leak_site\"") && err.contains("\"fn\":\"@alloc_helper\"") && err.contains("\"bytes\":4096"),
        "missing @alloc_helper linc_leak_site: {}",
        err
    );
    assert!(
        err.contains("\"linc_leak_site\"") && err.contains("\"fn\":\"@main\"") && err.contains("\"bytes\":8192"),
        "missing @main linc_leak_site: {}",
        err
    );

    // 4. Address reuse & >512 sequential alloc/free cycles under --debug-checks
    let reuse_src = r#"module reuse_loop
fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %n:i64 = const.i64 600
    br @lp(%z)
  block @lp(%i:i64)
    %done:bool = ge.i64 %i %n
    cbr %done @exit @step
  block @step
    %sz:i64 = const.i64 4096
    %p:i64 = mem.alloc %sz
    mem.store.i64 %p %z %i
    %v:i64 = mem.load.i64 %p %z
    mem.free %p %sz
    %one:i64 = const.i64 1
    %ni:i64 = add.i64 %i %one
    br @lp(%ni)
  block @exit
    ret.i64 %z
end
"#;
    let (rc, _, err, _) = compile_and_run_dbg(reuse_src, "reuse", true);
    assert_eq!(rc, 0, "reuse loop failed rc={}, stderr={}", rc, err);
    assert!(err.is_empty(), "reuse loop expected empty stderr, got: {}", err);

    // 5. os.mmap_ro + mem.free compatibility under --debug-checks (clean free -> empty stderr)
    let tmp_file = env::temp_dir().join(format!("linc_p35_mmap_{}.txt", process::id()));
    fs::write(&tmp_file, b"hello_phase35_mmap_tracker!").expect("write tmp mmap");
    let mmap_src = format!(
        r#"module mmap_dbg
const @path:str = "{}"
fn @main() -> i64 eff[io]
  block @entry
    %pp:i64 = str.ptr @path
    %fd:i64 = os.open_ro %pp
    %sz:i64 = os.file_size %fd
    %mp:i64 = os.mmap_ro %fd %sz
    os.close %fd
    %z:i64 = const.i64 0
    %b0:i64 = mem.load.u8 %mp %z
    mem.free %mp %sz
    %h:i64 = const.i64 104
    %ok:bool = eq.i64 %b0 %h
    %c1:i64 = const.i64 1
    %rc:i64 = select.i64 %ok %z %c1
    ret.i64 %rc
end
"#,
        tmp_file.display()
    );
    let (rc, _, err, _) = compile_and_run_dbg(&mmap_src, "mmap_clean", true);
    let _ = fs::remove_file(&tmp_file);
    assert_eq!(rc, 0, "mmap_clean rc={}, err={}", rc, err);
    assert!(err.is_empty(), "mmap_clean expected empty stderr, got: {}", err);

    // 6. Release build zero-overhead / zero-debug-symbols / zero-GOT invariant
    let (rc_rel, _, err_rel, rel_img) = compile_and_run_dbg(leak_sites_src, "rel_clean", false);
    assert_eq!(rc_rel, 0);
    assert!(err_rel.is_empty());
    assert!(rel_img.imports.is_empty(), "release must add 0 GOT imports");
    assert!(!rel_img.symbols.iter().any(|(s, _)| s == "__linc_panic_trap"));
    assert!(!rel_img.symbols.iter().any(|(s, _)| s == "__linc_leak_report"));
    assert!(!rel_img.symbols.iter().any(|(s, _)| s == "__linc_dbg_track_alloc"));
}

#[test]
fn test_phase35_debug_checks_multithreaded_alloc_free_stress_native() {
    let dir = env::temp_dir().join(format!("linc_p35_mt_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir mt");
    let main_path = dir.join("main.linc");
    let src = r#"module mt_alloc_stress
import "std/sys.linc" as sys

fn @worker(%arg:i64) -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %iters:i64 = const.i64 64
    br @lp(%z)
  block @lp(%i:i64)
    %done:bool = ge.i64 %i %iters
    cbr %done @exit @step
  block @step
    %sz:i64 = const.i64 4096
    %p:i64 = mem.alloc %sz
    %v:i64 = add.i64 %arg %i
    mem.store.i64 %p %z %v
    %got:i64 = mem.load.i64 %p %z
    mem.free %p %sz
    %one:i64 = const.i64 1
    %ni:i64 = add.i64 %i %one
    br @lp(%ni)
  block @exit
    ret.i64 %z
end

fn @main() -> i64 eff[io]
  block @entry
    %tids:i64 = stack.alloc 32 8
    %fp:i64 = fn.ptr @worker
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %c4:i64 = const.i64 4
    %c8:i64 = const.i64 8
    br @spawn(%z)
  block @spawn(%i:i64)
    %sdone:bool = ge.i64 %i %c4
    cbr %sdone @join_start @spawn_one
  block @spawn_one
    %off:i64 = mul.i64 %i %c8
    %slot:i64 = add.i64 %tids %off
    %rc:i64 = call @sys::c_pthread_create(%slot, %z, %fp, %i)
    %ni:i64 = add.i64 %i %c1
    br @spawn(%ni)
  block @join_start
    br @join(%z)
  block @join(%j:i64)
    %jdone:bool = ge.i64 %j %c4
    cbr %jdone @done @join_one
  block @join_one
    %off2:i64 = mul.i64 %j %c8
    %tid:i64 = mem.load.i64 %tids %off2
    %jrc:i64 = call @sys::c_pthread_join(%tid, %z)
    %nj:i64 = add.i64 %j %c1
    br @join(%nj)
  block @done
    ret.i64 %z
end
"#;
    fs::write(&main_path, src).expect("write mt main");
    let prog = frontend::load_program_from_file(&main_path).expect("load mt");
    let rep = sema::check_program_static(&prog);
    assert!(rep.diagnostics.is_empty(), "mt diags: {:?}", rep.diagnostics);
    let opt_prog = opt::optimize_program(&prog);
    let img = arm64::compile_program_with_options(
        &opt_prog,
        arm64::CompileOptions { debug_checks: true, ..Default::default() },
    )
    .expect("compile mt dbg");
    let bin = dir.join("mt_bin");
    macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .expect("write mt macho");
    let out = Command::new(&bin).output().expect("run mt bin");
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(
        out.status.code(),
        Some(0),
        "mt stress failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "mt stress expected empty stderr (0 leaks, 0 races), got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_phase35_vm_strict_region_parity_and_std_mem_span_and_realloc() {
    // 1. VM E_DOUBLE_FREE
    let df_vm = r#"module vm_df
fn @main() -> i64 eff[io]
  block @entry
    %sz:i64 = const.i64 64
    %p:i64 = mem.alloc %sz
    mem.free %p %sz
    mem.free %p %sz
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let err = vm::run_main(&frontend::parse_program(df_vm).unwrap()).unwrap_err();
    assert!(err.contains("E_DOUBLE_FREE"), "expected E_DOUBLE_FREE, got: {}", err);

    // 2. VM E_INVALID_FREE on static.ptr, stack.alloc, and unknown address
    let inv_static = r#"module vm_inv_s
static @s:bytes[16]
fn @main() -> i64 eff[io]
  block @entry
    %p:i64 = static.ptr @s
    %sz:i64 = const.i64 16
    mem.free %p %sz
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let err = vm::run_main(&frontend::parse_program(inv_static).unwrap()).unwrap_err();
    assert!(err.contains("E_INVALID_FREE"), "expected E_INVALID_FREE static, got: {}", err);

    let inv_stack = r#"module vm_inv_k
fn @main() -> i64 eff[io]
  block @entry
    %p:i64 = stack.alloc 16 8
    %sz:i64 = const.i64 16
    mem.free %p %sz
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let err = vm::run_main(&frontend::parse_program(inv_stack).unwrap()).unwrap_err();
    assert!(err.contains("E_INVALID_FREE"), "expected E_INVALID_FREE stack, got: {}", err);

    // 3. VM E_FREE_SIZE_MISMATCH
    let sm_vm = r#"module vm_sm
fn @main() -> i64 eff[io]
  block @entry
    %s1:i64 = const.i64 64
    %s2:i64 = const.i64 128
    %p:i64 = mem.alloc %s1
    mem.free %p %s2
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let err = vm::run_main(&frontend::parse_program(sm_vm).unwrap()).unwrap_err();
    assert!(
        err.contains("E_FREE_SIZE_MISMATCH"),
        "expected E_FREE_SIZE_MISMATCH, got: {}",
        err
    );

    // 4. VM E_USE_AFTER_FREE
    let uaf_vm = r#"module vm_uaf
fn @main() -> i64 eff[io]
  block @entry
    %sz:i64 = const.i64 64
    %z:i64 = const.i64 0
    %p:i64 = mem.alloc %sz
    mem.free %p %sz
    %v:i64 = mem.load.i64 %p %z
    ret.i64 %v
end
"#;
    let err = vm::run_main(&frontend::parse_program(uaf_vm).unwrap()).unwrap_err();
    assert!(err.contains("E_USE_AFTER_FREE"), "expected E_USE_AFTER_FREE, got: {}", err);

    // 5. VM null free is safe no-op
    let null_free = r#"module vm_nf
fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    mem.free %z %z
    ret.i64 %z
end
"#;
    let (rc, _) = vm::run_main(&frontend::parse_program(null_free).unwrap()).expect("null free ok");
    assert_eq!(rc, 0);

    // 6. Live native test of std/mem @MemSpan + std/sys @c_realloc
    let dir = PathBuf::from(env::temp_dir()).join(format!("linc_p35_std_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir std");
    let main_path = dir.join("main.linc");
    let std_src = r#"module p35_std_test
import "std/mem.linc" as mem
import "std/sys.linc" as sys

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %c16:i64 = const.i64 16
    %c64:i64 = const.i64 64
    %c56:i64 = const.i64 56
    %c60:i64 = const.i64 60
    %magic1:i64 = const.i64 987654321
    %magic2:i64 = const.i64 112233445566
    %p1:i64 = call @sys::c_malloc(%c16)
    %sp:i64 = stack.alloc.struct @mem::MemSpan
    %out:i64 = stack.alloc 8 8
    call.void @mem::span_init(%sp, %p1, %c16)
    %ok1:bool = call @mem::span_store_i64(%sp, %z, %magic1)
    %p2:i64 = call @sys::c_realloc(%p1, %c64)
    call.void @mem::span_init(%sp, %p2, %c64)
    %ok2:bool = call @mem::span_load_i64(%sp, %z, %out)
    %v1:i64 = mem.load.i64 %out %z
    %ok3:bool = call @mem::span_store_i64(%sp, %c56, %magic2)
    %oob:bool = call @mem::span_store_i64(%sp, %c60, %magic2)
    %ok4:bool = call @mem::span_load_i64(%sp, %c56, %out)
    %v2:i64 = mem.load.i64 %out %z
    call.void @sys::c_free(%p2)
    %eq1:bool = eq.i64 %v1 %magic1
    %eq2:bool = eq.i64 %v2 %magic2
    %no_oob:bool = not.bool %oob
    %a1:bool = and.bool %ok1 %ok2
    %a2:bool = and.bool %ok3 %ok4
    %a3:bool = and.bool %eq1 %eq2
    %a4:bool = and.bool %a1 %a2
    %a5:bool = and.bool %a3 %no_oob
    %all:bool = and.bool %a4 %a5
    %rc:i64 = select.i64 %all %z %c1
    ret.i64 %rc
end
"#;
    fs::write(&main_path, std_src).expect("write std_src");
    let prog = frontend::load_program_from_file(&main_path).expect("load std_src");
    let rep = sema::check_program_static(&prog);
    assert!(rep.diagnostics.is_empty(), "std_src diags: {:?}", rep.diagnostics);
    let opt_prog = opt::optimize_program(&prog);
    let img = arm64::compile_program_with_options(
        &opt_prog,
        arm64::CompileOptions { debug_checks: true, ..Default::default() },
    )
    .expect("compile std_src");
    let bin = dir.join("std_bin");
    macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .expect("macho std_src");
    let out = Command::new(&bin).output().expect("run std_bin");
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(0), "std_bin failed: {:?}", out);
}

#[test]
fn test_phase35_edge_cases_overflow_mmap_sret_field_and_loop_widening() {
    // 1a. Loop widening in Pass 1 BinI64::Add/Sub must not leave stale KnownBuf (0 false positives)
    let loop_widen_buf = r#"module m
static @small:bytes[16]
static @big:bytes[64]
fn @test() -> i64 eff[io]
  block @entry
    %p0:i64 = static.ptr @small
    %z:i64 = const.i64 0
    br @lp(%p0, %z)
  block @lp(%p:i64, %i:i64)
    %c16:i64 = const.i64 16
    %q:i64 = add.i64 %p %c16
    %use_big:bool = gt.i64 %i %z
    cbr %use_big @do_load @next
  block @do_load
    %v:i64 = mem.load.i64 %q %z
    ret.i64 %v
  block @next
    %p1:i64 = static.ptr @big
    %one:i64 = const.i64 1
    %ni:i64 = add.i64 %i %one
    br @lp(%p1, %ni)
end
"#;
    let rep = sema::check_program_static(&frontend::parse_program(loop_widen_buf).unwrap());
    assert!(rep.diagnostics.is_empty(), "loop widen static buf: {:?}", rep.diagnostics);

    // 1b. Loop widening in Pass 1 BinI64::Add must not leave stale AllocRoot (0 false positive UAF)
    let loop_widen_alloc = r#"module m
fn @test() -> i64 eff[io]
  block @entry
    %sz:i64 = const.i64 64
    %z:i64 = const.i64 0
    %h1:i64 = mem.alloc %sz
    mem.free %h1 %sz
    br @lp(%h1, %z)
  block @lp(%p:i64, %i:i64)
    %q:i64 = add.i64 %p %z
    %is1:bool = gt.i64 %i %z
    cbr %is1 @use_q @swap
  block @swap
    %h2:i64 = mem.alloc %sz
    %one:i64 = const.i64 1
    br @lp(%h2, %one)
  block @use_q
    %v:i64 = mem.load.i64 %q %z
    mem.free %p %sz
    ret.i64 %v
end
"#;
    let rep = sema::check_program_static(&frontend::parse_program(loop_widen_alloc).unwrap());
    assert!(rep.diagnostics.is_empty(), "loop widen alloc_root: {:?}", rep.diagnostics);

    // 2a. CallSret undersized stack buffer -> E_STATIC_MEM_OOB
    let sret_oob = r#"module m
struct @Big
  a:i64
  b:i64
  c:i64
  d:i64
end
fn @make_big() -> val(@Big) eff[io]
  block @entry
    %s:i64 = stack.alloc.struct @Big
    ret.struct @Big %s
end
fn @caller() -> i64 eff[io]
  block @entry
    %tiny:i64 = stack.alloc 4 8
    call.sret @Big %tiny @make_big()
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let rep = sema::check_program_static(&frontend::parse_program(sret_oob).unwrap());
    assert!(
        rep.diagnostics.iter().any(|d| d.code == "E_STATIC_MEM_OOB"),
        "expected E_STATIC_MEM_OOB on undersized call.sret, got {:?}",
        rep.diagnostics
    );

    // 2b. RetStruct mismatched struct pointer -> E_STRUCT_PTR_MISMATCH
    let ret_struct_mismatch = r#"module m
struct @A
  a:i64
end
struct @B
  b:f64
end
fn @bad_ret() -> val(@B) eff[io]
  block @entry
    %a:i64 = stack.alloc.struct @A
    ret.struct @B %a
end
"#;
    let rep = sema::check_program_static(&frontend::parse_program(ret_struct_mismatch).unwrap());
    assert!(
        rep.diagnostics.iter().any(|d| d.code == "E_STRUCT_PTR_MISMATCH"),
        "expected E_STRUCT_PTR_MISMATCH on ret.struct, got {:?}",
        rep.diagnostics
    );

    // 3. PtrState::has_provenance preserves KnownStruct across add.i64 %in 0
    let known_struct_add0 = r#"module m
struct @Inner
  x:i64
end
struct @Outer
  inner:@Inner
end
struct @Wrong
  y:f64
end
fn @get_ptr() -> i64 eff[io]
  block @entry
    %sz:i64 = const.i64 64
    %p:i64 = mem.alloc %sz
    ret.i64 %p
end
fn @bad() -> f64 eff[io]
  block @entry
    %p:i64 = call @get_ptr()
    %in:i64 = field.ptr @Outer.inner %p
    %z:i64 = const.i64 0
    %alias:i64 = add.i64 %in %z
    %v:f64 = field.load @Wrong.y %alias
    ret.f64 %v
end
"#;
    let rep = sema::check_program_static(&frontend::parse_program(known_struct_add0).unwrap());
    assert!(
        rep.diagnostics.iter().any(|d| d.code == "E_STRUCT_PTR_MISMATCH"),
        "expected E_STRUCT_PTR_MISMATCH after field.ptr + 0, got {:?}",
        rep.diagnostics
    );

    // 4a. >512 simultaneous live allocations (520 + 1 ptr table = 521) freed in reverse order -> 0 leaks
    let over512_clean = r#"module over512_clean
fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %one:i64 = const.i64 1
    %c8:i64 = const.i64 8
    %n:i64 = const.i64 520
    %sz:i64 = const.i64 4096
    %tbl_sz:i64 = mul.i64 %n %c8
    %tbl:i64 = mem.alloc %tbl_sz
    br @alloc_lp(%z)
  block @alloc_lp(%i:i64)
    %done:bool = ge.i64 %i %n
    cbr %done @free_start @alloc_step
  block @alloc_step
    %p:i64 = mem.alloc %sz
    mem.store.i64 %p %z %i
    %off:i64 = mul.i64 %i %c8
    mem.store.i64 %tbl %off %p
    %ni:i64 = add.i64 %i %one
    br @alloc_lp(%ni)
  block @free_start
    %last:i64 = sub.i64 %n %one
    br @free_lp(%last)
  block @free_lp(%j:i64)
    %fdone:bool = lt.i64 %j %z
    cbr %fdone @cleanup @free_step
  block @free_step
    %off2:i64 = mul.i64 %j %c8
    %p2:i64 = mem.load.i64 %tbl %off2
    mem.free %p2 %sz
    %nj:i64 = sub.i64 %j %one
    br @free_lp(%nj)
  block @cleanup
    mem.free %tbl %tbl_sz
    ret.i64 %z
end
"#;
    let (rc, _, err, _) = compile_and_run_dbg(over512_clean, "over512_clean", true);
    assert_eq!(rc, 0, "over512_clean rc={}, err={}", rc, err);
    assert!(err.is_empty(), "over512_clean expected empty stderr, got: {}", err);

    // 4b. 520 simultaneous leaks -> summary reports 520 + 512 complete linc_leak_site JSON lines across 4KiB flushes
    let over512_leak = r#"module over512_leak
fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %one:i64 = const.i64 1
    %n:i64 = const.i64 520
    %sz:i64 = const.i64 4096
    br @lp(%z)
  block @lp(%i:i64)
    %done:bool = ge.i64 %i %n
    cbr %done @exit @step
  block @step
    %p:i64 = mem.alloc %sz
    %ni:i64 = add.i64 %i %one
    br @lp(%ni)
  block @exit
    ret.i64 %z
end
"#;
    let (rc, _, err, _) = compile_and_run_dbg(over512_leak, "over512_leak", true);
    assert_eq!(rc, 0);
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines.len(), 513, "expected 1 summary + 512 site lines, got {}", lines.len());
    assert!(lines[0].contains("\"live_allocs\":520") && lines[0].contains("\"live_bytes\":2129920"));
    assert!(
        lines.iter().all(|l| l.starts_with('{') && l.ends_with("}}")),
        "truncated or malformed leak JSON line across 4KiB flushes"
    );

    // 5a. Failed os.mmap_ro (invalid fd / zero len) returns -errno matching VM and records 0 leaks
    let tmp_file = env::temp_dir().join(format!("linc_p35_edge_mmap_{}.txt", process::id()));
    fs::write(&tmp_file, b"edge_mmap_data_12345").unwrap();
    let mmap_fail = format!(
        r#"module mmap_fail_dbg
const @path:str = "{}"
fn @main() -> i64 eff[io]
  block @entry
    %neg1:i64 = const.i64 -1
    %neg22:i64 = const.i64 -22
    %c16:i64 = const.i64 16
    %z:i64 = const.i64 0
    %r1:i64 = os.mmap_ro %neg1 %c16
    %pp:i64 = str.ptr @path
    %fd:i64 = os.open_ro %pp
    %r2:i64 = os.mmap_ro %fd %z
    os.close %fd
    %ok1:bool = lt.i64 %r1 %z
    %ok2:bool = eq.i64 %r2 %neg22
    %ok:bool = and.bool %ok1 %ok2
    %c1:i64 = const.i64 1
    %rc:i64 = select.i64 %ok %z %c1
    ret.i64 %rc
end
"#,
        tmp_file.display()
    );
    let (vm_rc, _) = vm::run_main(&frontend::parse_program(&mmap_fail).unwrap()).expect("vm mmap_fail");
    assert_eq!(vm_rc, 0, "vm mmap_fail expected 0");
    let (rc, _, err, _) = compile_and_run_dbg(&mmap_fail, "mmap_fail", true);
    assert_eq!(rc, 0, "native --debug-checks mmap_fail rc={}, err={}", rc, err);
    assert!(err.is_empty(), "failed os.mmap_ro must not leak: {}", err);
    let (rc_rel, _, err_rel, _) = compile_and_run_dbg(&mmap_fail, "mmap_fail_rel", false);
    assert_eq!(rc_rel, 0, "native --release mmap_fail rc={}, err={}", rc_rel, err_rel);

    // 5b. Leaked os.mmap_ro emits both linc_leak and linc_leak_site
    let mmap_leak = format!(
        r#"module mmap_leak_dbg
const @path:str = "{}"
fn @map_it() -> i64 eff[io]
  block @entry
    %pp:i64 = str.ptr @path
    %fd:i64 = os.open_ro %pp
    %sz:i64 = os.file_size %fd
    %mp:i64 = os.mmap_ro %fd %sz
    os.close %fd
    ret.i64 %mp
end
fn @main() -> i64 eff[io]
  block @entry
    %fp:i64 = fn.ptr @map_it
    %mp:i64 = call.ptr %fp()
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#,
        tmp_file.display()
    );
    let (rc, _, err, _) = compile_and_run_dbg(&mmap_leak, "mmap_leak", true);
    let _ = fs::remove_file(&tmp_file);
    assert_eq!(rc, 0);
    assert!(err.contains("\"live_allocs\":1,\"live_bytes\":20"), "mmap_leak err={}", err);
    assert!(err.contains("\"linc_leak_site\"") && err.contains("\"fn\":\"@map_it\""), "mmap_leak err={}", err);

    // 6. Derived base_off bounds checks (valid negative offset, i64::MAX wraparound, field.elem_ptr, undersized field.elem_load, atomic)
    let base_off_valid = r#"module base_off_valid
fn @get_neg8() -> i64 eff[pure]
  block @entry
    %o:i64 = const.i64 -8
    ret.i64 %o
end
fn @main() -> i64 eff[io]
  block @entry
    %buf:i64 = stack.alloc 16 8
    %z:i64 = const.i64 0
    %c8:i64 = const.i64 8
    %magic:i64 = const.i64 777
    mem.store.i64 %buf %z %magic
    %mid:i64 = add.i64 %buf %c8
    %off:i64 = call @get_neg8()
    %v:i64 = mem.load.i64 %mid %off
    %ok:bool = eq.i64 %v %magic
    %c1:i64 = const.i64 1
    %rc:i64 = select.i64 %ok %z %c1
    ret.i64 %rc
end
"#;
    let (rc, _, err, _) = compile_and_run_dbg(base_off_valid, "base_off_ok", true);
    assert_eq!(rc, 0, "base_off_ok rc={}, err={}", rc, err);
    assert!(err.is_empty());

    let trap_cases = [
        (
            "base_off_imax",
            r#"module base_off_imax
fn @get_imax() -> i64 eff[pure]
  block @entry
    %o:i64 = const.i64 9223372036854775807
    ret.i64 %o
end
fn @main() -> i64 eff[io]
  block @entry
    %buf:i64 = stack.alloc 16 8
    %c8:i64 = const.i64 8
    %mid:i64 = add.i64 %buf %c8
    %off:i64 = call @get_imax()
    %v:i64 = mem.load.u8 %mid %off
    ret.i64 %v
end
"#,
        ),
        (
            "fep_idx1_oob",
            r#"module fep_idx1_oob
struct @S
  arr:i64[2]
end
fn @get_off() -> i64 eff[pure]
  block @entry
    %o:i64 = const.i64 8
    ret.i64 %o
end
fn @main() -> i64 eff[io]
  block @entry
    %s:i64 = stack.alloc.struct @S
    %one:i64 = const.i64 1
    %ep:i64 = field.elem_ptr @S.arr %s %one
    %off:i64 = call @get_off()
    %v:i64 = mem.load.i64 %ep %off
    ret.i64 %v
end
"#,
        ),
        (
            "fel_undersized_oob",
            r#"module fel_oob
struct @Big
  arr:i64[4]
end
fn @get_idx() -> i64 eff[pure]
  block @entry
    %i:i64 = const.i64 2
    ret.i64 %i
end
fn @main() -> i64 eff[io]
  block @entry
    %buf:i64 = stack.alloc 16 8
    %idx:i64 = call @get_idx()
    %v:i64 = field.elem_load @Big.arr %buf %idx
    ret.i64 %v
end
"#,
        ),
        (
            "atom_undersized_oob",
            r#"module atom_oob
fn @main() -> i64 eff[io]
  block @entry
    %buf:i64 = stack.alloc 4 8
    %v:i64 = atomic.load.i64 %buf
    ret.i64 %v
end
"#,
        ),
    ];
    for (tag, src) in trap_cases {
        let (rc, _, err, _) = compile_and_run_dbg(src, tag, true);
        assert_eq!(rc, 101, "{}: expected trap 101, stderr={}", tag, err);
        assert!(err.contains("\"linc_trap\":\"E_BOUNDS\""), "{}: err={}", tag, err);
    }
}
