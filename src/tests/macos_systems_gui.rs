use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

use crate::{arm64, bundle, frontend, macho, opt, project, vm};

use super::{check_program_full, run_native_binary, run_native_binary_full};

#[test]
fn test_phase12_atomics_vm_parity_and_multicore_pthread_native() {
    // 1. Single-thread VM == native parity across all 6 atomic instructions
    let atomic_src = r#"module atomic_parity
static @g_cell:bytes[16]
const @sep:str = "|"

fn @main() -> i64 eff[io]
  block @entry
    %p:i64 = static.ptr @g_cell
    %c10:i64 = const.i64 10
    %c5:i64 = const.i64 5
    %c15:i64 = const.i64 15
    %c99:i64 = const.i64 99
    %c42:i64 = const.i64 42
    %c777:i64 = const.i64 777
    atomic.store.i64 %p %c10
    atomic.fence
    %v0:i64 = atomic.load.i64 %p
    %old_add:i64 = atomic.add.i64 %p %c5
    # CAS fail (expected 10, actual 15) -> returns 15, leaves 15
    %cas_fail:i64 = atomic.cas.i64 %p %c10 %c99
    # CAS succeed (expected 15, actual 15) -> returns 15, writes 42
    %cas_ok:i64 = atomic.cas.i64 %p %c15 %c42
    %v_after_cas:i64 = atomic.load.i64 %p
    %old_xchg:i64 = atomic.xchg.i64 %p %c777
    %v_final:i64 = atomic.load.i64 %p

    io.write_i64 %v0
    io.write_str @sep
    io.write_i64 %old_add
    io.write_str @sep
    io.write_i64 %cas_fail
    io.write_str @sep
    io.write_i64 %cas_ok
    io.write_str @sep
    io.write_i64 %v_after_cas
    io.write_str @sep
    io.write_i64 %old_xchg
    io.write_str @sep
    io.write_i64 %v_final
    io.write_nl

    %c0:i64 = const.i64 0
    ret.i64 %c0
end
"#;
    let aprog = frontend::parse_program(atomic_src).expect("parse atomics");
    let canon1 = frontend::format_canonical(&aprog);
    let aprog_re = frontend::parse_program(&canon1).expect("reparse atomics");
    assert_eq!(canon1, frontend::format_canonical(&aprog_re), "atomic canon not idempotent");
    let arep = check_program_full(&aprog);
    assert!(arep.diagnostics.is_empty(), "atomic diags: {:?}", arep.diagnostics);
    let (vm_c, vm_o) = vm::run_main(&aprog).expect("vm atomics");
    assert_eq!(vm_o, "10|10|15|15|42|42|777\n");

    let aopt = opt::optimize_program(&aprog);
    for (tag, p) in [("opt", &aopt), ("noopt", &aprog)] {
        let img = arm64::compile_program(p).expect("arm64 atomics");
        let mut bin_path = env::temp_dir();
        bin_path.push(format!("linc_test_phase12_atomic_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin_path, &img.bytes, &img.imports, &img.symbols, img.bss_size).expect("macho");
        let (nc, no) = run_native_binary(&bin_path).expect("run native atomics");
        let _ = fs::remove_file(&bin_path);
        assert_eq!(nc, vm_c as i32, "atomic exit mismatch ({})", tag);
        assert_eq!(no, vm_o, "atomic stdout mismatch ({})", tag);
    }

    // 2. Live 4-thread multicore pthread + lock-free CAS/LDADDAL showcase
    let mt_path = Path::new("examples/ffi/pthread_atomics.linc");
    let mt_prog = frontend::load_program_from_file(mt_path).expect("load pthread_atomics");
    let mt_rep = check_program_full(&mt_prog);
    assert!(mt_rep.diagnostics.is_empty(), "pthread diags: {:?}", mt_rep.diagnostics);
    let mt_opt = opt::optimize_program(&mt_prog);
    let mt_img = arm64::compile_program(&mt_opt).expect("compile pthread_atomics");
    let mut mt_bin = env::temp_dir();
    mt_bin.push(format!("linc_test_phase12_mt_{}", process::id()));
    let bin_bytes = macho::write_macho_arm64_ex(&mt_bin, &mt_img.bytes, &mt_img.imports, &mt_img.symbols, mt_img.bss_size).expect("macho mt");
    let _ = bin_bytes;
    let (mt_code, mt_out) = run_native_binary(&mt_bin).expect("run pthread_atomics");
    let _ = fs::remove_file(&mt_bin);
    assert_eq!(mt_code, 0, "pthread_atomics exit != 0, out={}", mt_out);
    assert_eq!(mt_out, "add_sum=200000 cas_sum=500000 done=4 xchg_ok=1\n");
}

#[test]
fn test_phase12_native_macos_gui_window_smoke() {
    let gui_path = Path::new("examples/gui/raymarch_window.linc");
    let prog = frontend::load_program_from_file(gui_path).expect("load raymarch_window");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "gui diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "gui opt diags: {:?}", opt_rep.diagnostics);

    let img = arm64::compile_program(&opt_prog).expect("compile raymarch_window");
    let mut gui_bin = env::temp_dir();
    gui_bin.push(format!("linc_test_phase12_gui_{}", process::id()));
    let bin_bytes = macho::write_macho_arm64_ex(&gui_bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .expect("macho gui");
    // Even with 1.2 MiB static RGBA framebuffer + AppKit + CoreGraphics + libobjc FFI, binary stays ~33 KiB!
    assert!(bin_bytes <= 40_960, "gui binary unexpectedly large: {} B", bin_bytes);

    let (code, stdout, stderr) =
        run_native_binary_full(&gui_bin, &["--smoke".to_string()], &[]).expect("run gui --smoke");
    let _ = fs::remove_file(&gui_bin);
    assert_eq!(code, 0, "gui smoke exit != 0; stdout={} stderr={}", stdout, stderr);
    assert!(
        stdout.contains("\"ok\":true,\"width\":640,\"height\":480") && stdout.contains("\"gui_ready\":true"),
        "unexpected gui smoke output: {}",
        stdout
    );
}

#[test]
fn test_phase12_live_3d_studio_app_and_callbacks() {
    let app_path = Path::new("examples/apps/linc_live_studio/main.linc");
    let prog = frontend::load_program_from_file(app_path).expect("load live_studio");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "live_studio diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "live_studio opt diags: {:?}", opt_rep.diagnostics);

    let img = arm64::compile_program(&opt_prog).expect("compile live_studio");
    let mut app_bin = env::temp_dir();
    app_bin.push(format!("linc_test_live_studio_{}", process::id()));
    let bin_bytes = macho::write_macho_arm64_ex(&app_bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .expect("macho live_studio");
    assert!(bin_bytes <= 65_536, "live_studio binary unexpectedly large: {} B", bin_bytes);

    let (code, stdout, stderr) =
        run_native_binary_full(&app_bin, &["--bench".to_string()], &[]).expect("run live_studio --bench");
    let _ = fs::remove_file(&app_bin);
    assert_eq!(code, 0, "live_studio --bench exit != 0; stdout={} stderr={}", stdout, stderr);
    assert!(
        stdout.contains("\"exact_pixel_match\":true")
            && stdout.contains("\"callbacks_verified\":true")
            && stdout.contains("\"widgets_ready\":true"),
        "unexpected live_studio output: {}",
        stdout
    );
}

#[test]
fn test_phase16_sqlite_and_loopback_http_server_native() {
    let entry = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples/apps/linc_kv_httpd/main.linc");
    let prog = frontend::load_program_from_file(&entry).expect("load linc_kv_httpd");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "linc_kv_httpd diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt linc_kv_httpd diags: {:?}", opt_rep.diagnostics);

    let expected_body =
        "body={\"notes\":[{\"id\":1,\"title\":\"linc-arm64\",\"score\":100},{\"id\":2,\"title\":\"sqlite-ffi\",\"score\":250},{\"id\":3,\"title\":\"tcp-loopback\",\"score\":420}]}";

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile linc_kv_httpd");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_phase16_kv_httpd_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho linc_kv_httpd");

        if tag == "opt" {
            let di = Command::new("/usr/bin/dyld_info")
                .args(["-fixups", bin.to_str().unwrap()])
                .output()
                .expect("dyld_info");
            assert!(di.status.success());
            let dit = String::from_utf8_lossy(&di.stdout);
            assert!(dit.contains("libsqlite3/_sqlite3_prepare_v2"), "missing sqlite3 fixup: {}", dit);
            assert!(dit.contains("libSystem/_socket"), "missing socket fixup: {}", dit);
        }

        let (code, out) = run_native_binary(&bin).expect("run linc_kv_httpd");
        let _ = fs::remove_file(&bin);
        assert_eq!(code, 0, "linc_kv_httpd exit != 0 ({}): {}", tag, out);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "unexpected output lines ({}): {:?}", tag, lines);
        assert!(lines[0].starts_with("sqlite="), "missing sqlite version ({}): {}", tag, lines[0]);
        assert!(lines[0].contains(" port="), "missing port ({}): {}", tag, lines[0]);
        assert!(lines[0].contains(" rx_bytes=230"), "unexpected rx_bytes ({}): {}", tag, lines[0]);
        assert_eq!(lines[1], expected_body, "JSON body mismatch ({})", tag);
    }
}

#[test]
fn test_phase17_metal_gpu_compute_1m_native() {
    let entry = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples/apps/linc_metal_gpu/main.linc");
    let prog = frontend::load_program_from_file(&entry).expect("load linc_metal_gpu");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "linc_metal_gpu diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt linc_metal_gpu diags: {:?}", opt_rep.diagnostics);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile linc_metal_gpu");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_phase17_metal_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho linc_metal_gpu");

        if tag == "opt" {
            let di = Command::new("/usr/bin/dyld_info")
                .args(["-fixups", bin.to_str().unwrap()])
                .output()
                .expect("dyld_info");
            assert!(di.status.success());
            let dit = String::from_utf8_lossy(&di.stdout);
            assert!(
                dit.contains("Metal/_MTLCreateSystemDefaultDevice"),
                "missing Metal fixup: {}",
                dit
            );
        }

        let (code, out) = run_native_binary(&bin).expect("run linc_metal_gpu");
        let _ = fs::remove_file(&bin);
        assert_eq!(code, 0, "linc_metal_gpu exit != 0 ({}): {}", tag, out);
        assert!(out.starts_with("gpu="), "missing gpu name ({}): {}", tag, out);
        assert!(
            out.contains(" elems=1048576 ") && out.contains(" mismatches=0 "),
            "GPU verification failed ({}): {}",
            tag,
            out
        );
        assert!(
            out.contains(" fnv64=-9175558000749599963\n"),
            "GPU hash mismatch ({}): {}",
            tag,
            out
        );
    }
}

#[test]
fn test_phase18_metal_gpu_window_smoke_and_bench_native() {
    let entry = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples/apps/linc_metal_window/main.linc");
    let prog = frontend::load_program_from_file(&entry).expect("load linc_metal_window");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "linc_metal_window diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt linc_metal_window diags: {:?}", opt_rep.diagnostics);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile linc_metal_window");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_phase18_metal_win_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho linc_metal_window");

        if tag == "opt" {
            let di = Command::new("/usr/bin/dyld_info")
                .args(["-fixups", bin.to_str().unwrap()])
                .output()
                .expect("dyld_info");
            assert!(di.status.success());
            let dit = String::from_utf8_lossy(&di.stdout);
            assert!(dit.contains("Metal/_MTLCreateSystemDefaultDevice"), "missing Metal fixup");
            assert!(dit.contains("AppKit/_NSApplicationLoad"), "missing AppKit fixup");
            assert!(dit.contains("CoreGraphics/_CGImageCreate"), "missing CGImageCreate fixup");
        }

        let smoke = Command::new(&bin).arg("--smoke").output().expect("run --smoke");
        assert!(smoke.status.success(), "--smoke failed ({}): {}", tag, String::from_utf8_lossy(&smoke.stderr));
        let s_out = String::from_utf8_lossy(&smoke.stdout);
        assert!(s_out.contains("gui_ready=1"), "missing gui_ready=1 ({}): {}", tag, s_out);
        let m0 = s_out
            .split("mode0_hash=")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .unwrap_or("");
        let m1 = s_out
            .split("mode1_hash=")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .unwrap_or("");
        assert!(!m0.is_empty() && !m1.is_empty() && m0 != m1, "shader toggle hash mismatch ({}): {}", tag, s_out);

        let bench = Command::new(&bin).arg("--bench").output().expect("run --bench");
        let _ = fs::remove_file(&bin);
        assert!(bench.status.success(), "--bench failed ({})", tag);
        let b_out = String::from_utf8_lossy(&bench.stdout);
        assert!(b_out.contains("frames=60 ") && b_out.contains(" hash="), "unexpected --bench output ({}): {}", tag, b_out);
    }
}

#[test]
fn test_phase19_macos_keychain_security_framework_native() {
    let entry = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples/ffi/keychain_probe.linc");
    let prog = frontend::load_program_from_file(&entry).expect("load keychain_probe");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "keychain_probe diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt keychain_probe diags: {:?}", opt_rep.diagnostics);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile keychain_probe");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_phase19_keychain_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho keychain_probe");

        if tag == "opt" {
            let di = Command::new("/usr/bin/dyld_info")
                .args(["-fixups", bin.to_str().unwrap()])
                .output()
                .expect("dyld_info");
            assert!(di.status.success());
            let dit = String::from_utf8_lossy(&di.stdout);
            assert!(
                dit.contains("Security/_SecItemCopyMatching")
                    && dit.contains("Security/_SecCopyErrorMessageString")
                    && dit.contains("Security/_kSecClass")
                    && dit.contains("CoreFoundation/_kCFBooleanTrue"),
                "missing Security/CoreFoundation extern static fixups: {}",
                dit
            );
            // Verify extern static `_kSecClass` is a pure GOT data bind (no branch stub for it)
            let stub_count = img.symbols.iter().filter(|(n, _)| n.starts_with("__ext_stub_")).count();
            assert!(
                stub_count < img.imports.len(),
                "expected fewer stubs ({}) than total GOT imports ({}) because extern statics have no stubs",
                stub_count,
                img.imports.len()
            );
        }

        let (code, out) = run_native_binary(&bin).expect("run keychain_probe");
        let _ = fs::remove_file(&bin);
        assert_eq!(code, 0, "keychain_probe exit != 0 ({}): {}", tag, out);
        assert!(
            out.starts_with("osstatus=-25300 msg="),
            "unexpected keychain_probe output ({}): {}",
            tag,
            out
        );
    }
}

#[test]
fn test_phase24_live_appkit_bounds_sret_and_drawrect_callback_native() {
    let src = r#"module phase24_appkit_abi

import "std/objc.linc" as objc

struct @CGPoint
  x:f64
  y:f64
end

struct @CGSize
  w:f64
  h:f64
end

struct @CGRect
  origin:@CGPoint
  size:@CGSize
end

extern "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit" fn @NSApplicationLoad() -> bool
extern "/usr/lib/libobjc.A.dylib" fn @msg_init_frame(%obj:i64, %sel:i64, %frame:val(@CGRect)) -> i64 as "_objc_msgSend"
extern "/usr/lib/libobjc.A.dylib" fn @msg_get_rect(%obj:i64, %sel:i64) -> val(@CGRect) as "_objc_msgSend"
extern "/usr/lib/libobjc.A.dylib" fn @msg_draw_rect(%obj:i64, %sel:i64, %dirty:val(@CGRect)) -> void as "_objc_msgSend"

static @g_cb_rect:bytes[32]

const @cls_nsview:str = "NSView"
const @cls_custom:str = "LincAbiDrawView"
const @sel_alloc:str = "alloc"
const @sel_init_frame:str = "initWithFrame:"
const @sel_bounds:str = "bounds"
const @sel_draw_rect:str = "drawRect:"
const @draw_types:str = "v@:{CGRect={CGPoint=dd}{CGSize=dd}}"
const @sep:str = "|"

fn @my_draw_rect(%self:i64, %cmd:i64, %dirty:val(@CGRect)) -> void eff[io]
  block @entry
    %dst:i64 = static.ptr @g_cb_rect
    %so:i64 = field.ptr @CGRect.origin %dirty
    %ss:i64 = field.ptr @CGRect.size %dirty
    %do:i64 = field.ptr @CGRect.origin %dst
    %ds:i64 = field.ptr @CGRect.size %dst
    %x:f64 = field.load @CGPoint.x %so
    %y:f64 = field.load @CGPoint.y %so
    %w:f64 = field.load @CGSize.w %ss
    %h:f64 = field.load @CGSize.h %ss
    field.store @CGPoint.x %do %x
    field.store @CGPoint.y %do %y
    field.store @CGSize.w %ds %w
    field.store @CGSize.h %ds %h
    ret.void
end

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %pool:i64 = call @objc::objc_autoreleasePoolPush()
    %loaded:bool = call @NSApplicationLoad()

    %nsview_s:i64 = str.ptr @cls_nsview
    %nsview_cls:i64 = call @objc::objc_getClass(%nsview_s)
    %custom_s:i64 = str.ptr @cls_custom
    %custom_cls:i64 = call @objc::objc_allocateClassPair(%nsview_cls, %custom_s, %z)

    %s_draw:i64 = str.ptr @sel_draw_rect
    %sel_draw:i64 = call @objc::sel_registerName(%s_draw)
    %imp_draw:i64 = fn.ptr @my_draw_rect
    %types_p:i64 = str.ptr @draw_types
    %added:bool = call @objc::class_addMethod(%custom_cls, %sel_draw, %imp_draw, %types_p)
    call.void @objc::objc_registerClassPair(%custom_cls)

    %s_alloc:i64 = str.ptr @sel_alloc
    %sel_alloc:i64 = call @objc::sel_registerName(%s_alloc)
    %s_initf:i64 = str.ptr @sel_init_frame
    %sel_initf:i64 = call @objc::sel_registerName(%s_initf)
    %s_bnds:i64 = str.ptr @sel_bounds
    %sel_bnds:i64 = call @objc::sel_registerName(%s_bnds)

    %frame:i64 = stack.alloc.struct @CGRect
    %fo:i64 = field.ptr @CGRect.origin %frame
    %fs:i64 = field.ptr @CGRect.size %frame
    %fx:f64 = const.f64 12.5
    %fy:f64 = const.f64 24.5
    %fw:f64 = const.f64 320.0
    %fh:f64 = const.f64 240.0
    field.store @CGPoint.x %fo %fx
    field.store @CGPoint.y %fo %fy
    field.store @CGSize.w %fs %fw
    field.store @CGSize.h %fs %fh

    %raw_v:i64 = call @objc::objc_msg0(%custom_cls, %sel_alloc)
    %view:i64 = call @msg_init_frame(%raw_v, %sel_initf, %frame)

    # 1. Call real AppKit [view bounds] returning 32-byte NSRect in d0..d3 via call.sret!
    %bnds:i64 = stack.alloc.struct @CGRect
    call.sret @CGRect %bnds @msg_get_rect(%view, %sel_bnds)
    %bo:i64 = field.ptr @CGRect.origin %bnds
    %bs:i64 = field.ptr @CGRect.size %bnds
    %bx:f64 = field.load @CGPoint.x %bo
    %by:f64 = field.load @CGPoint.y %bo
    %bw:f64 = field.load @CGSize.w %bs
    %bh:f64 = field.load @CGSize.h %bs

    # 2. Invoke our custom linc drawRect: IMP callback via objc_msgSend passing val(@CGRect)!
    %dirty:i64 = stack.alloc.struct @CGRect
    %do_p:i64 = field.ptr @CGRect.origin %dirty
    %ds_p:i64 = field.ptr @CGRect.size %dirty
    %dx:f64 = const.f64 10.5
    %dy:f64 = const.f64 20.25
    %dw:f64 = const.f64 400.0
    %dh:f64 = const.f64 300.5
    field.store @CGPoint.x %do_p %dx
    field.store @CGPoint.y %do_p %dy
    field.store @CGSize.w %ds_p %dw
    field.store @CGSize.h %ds_p %dh
    call.void @msg_draw_rect(%view, %sel_draw, %dirty)

    %cb:i64 = static.ptr @g_cb_rect
    %co:i64 = field.ptr @CGRect.origin %cb
    %cs:i64 = field.ptr @CGRect.size %cb
    %cx:f64 = field.load @CGPoint.x %co
    %cy:f64 = field.load @CGPoint.y %co
    %cw:f64 = field.load @CGSize.w %cs
    %ch:f64 = field.load @CGSize.h %cs

    %k100:f64 = const.f64 100.0
    %bxi:i64 = f64.to_i64 %bx
    %byi:i64 = f64.to_i64 %by
    %bwi:i64 = f64.to_i64 %bw
    %bhi:i64 = f64.to_i64 %bh
    %cxs:f64 = mul.f64 %cx %k100
    %cys:f64 = mul.f64 %cy %k100
    %cws:f64 = mul.f64 %cw %k100
    %chs:f64 = mul.f64 %ch %k100
    %cxi:i64 = f64.to_i64 %cxs
    %cyi:i64 = f64.to_i64 %cys
    %cwi:i64 = f64.to_i64 %cws
    %chi:i64 = f64.to_i64 %chs

    io.write_i64 %bxi
    io.write_str @sep
    io.write_i64 %byi
    io.write_str @sep
    io.write_i64 %bwi
    io.write_str @sep
    io.write_i64 %bhi
    io.write_str @sep
    io.write_i64 %cxi
    io.write_str @sep
    io.write_i64 %cyi
    io.write_str @sep
    io.write_i64 %cwi
    io.write_str @sep
    io.write_i64 %chi
    io.write_nl

    call.void @objc::objc_release(%view)
    call.void @objc::objc_autoreleasePoolPop(%pool)
    ret.i64 %z
end
"#;
    let mut tmp_src = env::temp_dir();
    tmp_src.push(format!("linc_test_phase24_appkit_{}.linc", process::id()));
    fs::write(&tmp_src, src).expect("write appkit abi tmp");
    let prog = frontend::load_program_from_file(&tmp_src).expect("load appkit abi");
    let _ = fs::remove_file(&tmp_src);

    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "appkit abi diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt appkit abi diags: {:?}", opt_rep.diagnostics);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile appkit abi");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_phase24_appkit_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho appkit abi");
        let (code, out) = run_native_binary(&bin).expect("run appkit abi");
        let _ = fs::remove_file(&bin);
        assert_eq!(code, 0, "appkit abi exit != 0 ({}): {}", tag, out);
        assert_eq!(out, "0|0|320|240|1050|2025|40000|30050\n", "appkit abi mismatch ({})", tag);
    }
}

#[test]
fn test_phase25_app_bundle_package_and_codesign_verify() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_phase25_bundle_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/ui")).expect("mkdir src");
    fs::create_dir_all(dir.join("assets")).expect("mkdir assets");

    fs::write(dir.join("assets/hello.txt"), "bundled-resource-ok\n").expect("write asset");
    fs::write(
        dir.join("src/ui/msg.linc"),
        "module msg\npub const @greeting:str = \"linc-bundle-ok\"\n",
    )
    .expect("write msg");
    fs::write(
        dir.join("src/main.linc"),
        r#"module main
import "ui/msg.linc" as ui
fn @main() -> i64 eff[io]
  block @entry
    io.write_str @ui::greeting
    io.write_nl
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#,
    )
    .expect("write main");

    fs::write(
        dir.join("linc.toml"),
        r#"[package]
name = "linc-demo-app"
version = "1.0.0"
entry = "src/main.linc"
kind = "gui"
min_macos = "14.0"

[paths]
ui = "src/ui"

[bundle]
app_name = "LincDemoApp"
bundle_id = "org.mlabo.linc-demo-app"
resources = ["assets/hello.txt"]
high_resolution = true
menu_bar_only = true
"#,
    )
    .expect("write toml");

    let spec = project::resolve_project_input(&dir).expect("resolve gui project");
    let prog = frontend::load_program_with_roots(&spec.entry_path, &spec.module_roots).expect("load gui proj");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program_with_options(&prog, false);
    let img = arm64::compile_program_with_options(
        &opt_prog,
        arm64::CompileOptions { debug_checks: false, ..Default::default() },
    )
        .expect("compile");
    let tmp_bin = dir.join("linc-demo-app.bin");
    macho::write_macho_arm64_with_minos(&tmp_bin, &img.bytes, &img.imports, &img.symbols, img.bss_size, spec.min_macos)
        .expect("macho");

    let out_app = dir.join("dist/LincDemoApp.app");
    let art = bundle::package_app_bundle(&spec, &tmp_bin, &out_app).expect("package_app_bundle");
    let _ = fs::remove_file(&tmp_bin);

    // 1. Validate Info.plist with Apple plutil -lint
    let pl = Command::new("/usr/bin/plutil")
        .args(["-lint", art.plist_path.to_str().unwrap()])
        .output()
        .expect("plutil");
    assert!(pl.status.success(), "plutil -lint failed: {}", String::from_utf8_lossy(&pl.stderr));
    let plist_txt = fs::read_to_string(&art.plist_path).expect("read plist");
    assert!(plist_txt.contains("org.mlabo.linc-demo-app"), "missing bundle_id");
    assert!(plist_txt.contains("NSHighResolutionCapable"), "missing NSHighResolutionCapable");
    assert!(plist_txt.contains("LSUIElement"), "missing LSUIElement");
    assert!(plist_txt.contains("14.0"), "missing LSMinimumSystemVersion");

    // 2. Verify inside-out codesign via Apple codesign --verify --deep --strict
    let cs = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", art.app_path.to_str().unwrap()])
        .output()
        .expect("codesign verify");
    assert!(
        cs.status.success(),
        "codesign verify failed: {}",
        String::from_utf8_lossy(&cs.stderr)
    );

    // 3. Verify bundled resource
    let res_txt = fs::read_to_string(art.app_path.join("Contents/Resources/hello.txt")).expect("read res");
    assert_eq!(res_txt, "bundled-resource-ok\n");

    // 4. Execute packaged Mach-O binary live
    let (code, out) = run_native_binary(&art.executable_path).expect("run bundled exec");
    assert_eq!(code, 0);
    assert_eq!(out, "linc-bundle-ok\n");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase26_packaged_v1_showcase_app_bundle_e2e() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let proj_dir = manifest_dir.join("examples/apps/linc_v1_showcase");
    let spec = project::resolve_project_input(&proj_dir).expect("resolve linc_v1_showcase");
    let prog = frontend::load_program_with_roots(&spec.entry_path, &spec.module_roots)
        .expect("load linc_v1_showcase");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "showcase diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program_with_options(&prog, false);
    let img = arm64::compile_program_with_options(
        &opt_prog,
        arm64::CompileOptions { debug_checks: false, ..Default::default() },
    )
        .expect("compile linc_v1_showcase");

    let mut out_dir = env::temp_dir();
    out_dir.push(format!("linc_test_p26_showcase_{}", process::id()));
    let _ = fs::remove_dir_all(&out_dir);
    fs::create_dir_all(&out_dir).expect("mkdir out_dir");

    let tmp_bin = out_dir.join("linc-v1-showcase.bin");
    macho::write_macho_arm64_with_minos(&tmp_bin, &img.bytes, &img.imports, &img.symbols, img.bss_size, spec.min_macos)
        .expect("macho showcase");

    let out_app = out_dir.join("LincV1Showcase.app");
    let art = bundle::package_app_bundle(&spec, &tmp_bin, &out_app).expect("package showcase");
    let _ = fs::remove_file(&tmp_bin);

    // 1. plutil -lint
    let pl = Command::new("/usr/bin/plutil")
        .args(["-lint", art.plist_path.to_str().unwrap()])
        .output()
        .expect("plutil");
    assert!(pl.status.success(), "plutil failed: {}", String::from_utf8_lossy(&pl.stderr));

    // 2. codesign --verify --deep --strict
    let cs = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", art.app_path.to_str().unwrap()])
        .output()
        .expect("codesign verify");
    assert!(cs.status.success(), "codesign failed: {}", String::from_utf8_lossy(&cs.stderr));

    // 3. dyld_info -fixups links all 7 macOS frameworks/dylibs
    let di = Command::new("/usr/bin/dyld_info")
        .args(["-fixups", art.executable_path.to_str().unwrap()])
        .output()
        .expect("dyld_info");
    assert!(di.status.success());
    let dit = String::from_utf8_lossy(&di.stdout);
    for fw in ["AppKit/", "CoreGraphics/", "QuartzCore/", "Metal/", "CoreFoundation/", "libobjc/", "libSystem/"] {
        assert!(dit.contains(fw), "missing {} fixup in showcase:\n{}", fw, dit);
    }

    // 4. Live execution of packaged .app in --smoke mode
    let (code, stdout, stderr) =
        run_native_binary_full(&art.executable_path, &["--smoke".to_string()], &[])
            .expect("run showcase --smoke");
    let _ = fs::remove_dir_all(&out_dir);
    assert_eq!(code, 0, "showcase --smoke exit != 0; stdout={} stderr={}", stdout, stderr);
    assert_eq!(
        stdout,
        "arena_rem=208 parse=-420 utf8=7 mutex_ok=1 kq_ok=1 cf_ok=1 cg_area=200 mtl_ok=1\ngui_ok=1 bounds=640x480 scale_x10=20 draw=1053100 banner_ok=1\n",
        "unexpected showcase output: {:?}",
        stdout
    );
}

#[test]
fn test_phase28_std_sys_stat_spawn_and_appkit_controls_native() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_p28_sys_gui_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir p28 sys_gui");

    let probe_file = dir.join("probe.txt");
    fs::write(&probe_file, "hello-linc-p28\n").expect("write probe file"); // 15 bytes

    let src = format!(
        r#"module p28_sys_gui

import "std/sys.linc" as sys
import "std/sync.linc" as sync
import "std/objc.linc" as objc
import "std/appkit.linc" as app

const @probe_path:str = "{}"
const @tmp_dir:str = "/private/tmp"
const @bin_true:str = "/usr/bin/true"
const @win_title:str = "P28Controls"
const @btn_title:str = "Go"
const @btn_title2:str = "Run"
const @btn_act:str = "onClick:"
const @tf_init:str = "hello"
const @tf_next:str = "world"
const @lbl_text:str = "Status"
const @del_cls:str = "LincP28TestWinDelegate"
const @cls_pb:str = "NSPasteboard"
const @sel_pb_uniq:str = "pasteboardWithUniqueName"
const @sel_pb_rel:str = "releaseGlobally"
const @pb_val:str = "linc-p28-pb"
const @sep:str = "|"

fn @b2i(%b:bool) -> i64 eff[pure]
  block @entry
    %c1:i64 = const.i64 1
    %c0:i64 = const.i64 0
    %r:i64 = select.i64 %b %c1 %c0
    ret.i64 %r
end

fn @worker(%arg:i64) -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %c42:i64 = const.i64 42
    atomic.store.i64 %arg %c42
    ret.i64 %z
end

fn @on_close(%self:i64, %cmd:i64, %note:i64) -> void eff[io]
  block @entry
    ret.void
end

fn @on_resize(%self:i64, %cmd:i64, %note:i64) -> void eff[io]
  block @entry
    ret.void
end

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %c8:i64 = const.i64 8

    # 1. struct.size @sys::Stat == 144 + c_stat on probe file & /private/tmp
    %stat_sz:i64 = struct.size @sys::Stat
    %st:i64 = stack.alloc.struct @sys::Stat
    %pp:i64 = str.ptr @probe_path
    %rc_st:i64 = call @sys::c_stat(%pp, %st)
    %f_size:i64 = field.load @sys::Stat.st_size %st
    %f_mode:i64 = field.load @sys::Stat.st_mode %st
    %is_reg:bool = call @sys::stat_is_reg(%f_mode)

    %st_d:i64 = stack.alloc.struct @sys::Stat
    %dp:i64 = str.ptr @tmp_dir
    %rc_std:i64 = call @sys::c_stat(%dp, %st_d)
    %d_mode:i64 = field.load @sys::Stat.st_mode %st_d
    %is_dir:bool = call @sys::stat_is_dir(%d_mode)

    # 2. c_posix_spawn /usr/bin/true + c_waitpid
    %pid_slot:i64 = stack.alloc 8 8
    %wstatus_slot:i64 = stack.alloc 8 8
    %argv_arr:i64 = stack.alloc 16 8
    %envp_arr:i64 = stack.alloc 8 8
    %true_p:i64 = str.ptr @bin_true
    mem.store.i64 %argv_arr %z %true_p
    mem.store.i64 %argv_arr %c8 %z
    mem.store.i64 %envp_arr %z %z
    %rc_sp:i64 = call @sys::c_posix_spawn(%pid_slot, %true_p, %z, %z, %argv_arr, %envp_arr)
    %child_pid:i64 = mem.load.i32 %pid_slot %z
    %wp:i64 = call @sys::c_waitpid(%child_pid, %wstatus_slot, %z)
    %wstatus:i64 = mem.load.i32 %wstatus_slot %z
    %wp_ok:bool = eq.i64 %wp %child_pid

    # 3. std/sync thread_spawn + thread_join
    %tid_slot:i64 = stack.alloc 8 8
    %cell:i64 = stack.alloc 8 8
    atomic.store.i64 %cell %z
    %wfn:i64 = fn.ptr @worker
    %rc_th1:i64 = call @sync::thread_spawn(%tid_slot, %wfn, %cell)
    %tid:i64 = mem.load.i64 %tid_slot %z
    %rc_th2:i64 = call @sync::thread_join(%tid)
    %cell_val:i64 = atomic.load.i64 %cell

    # 4. std/appkit controls, delegate class & unique pasteboard
    %pool:i64 = call @objc::objc_autoreleasePoolPush()
    %app_obj:i64 = call @app::app_shared()
    %style:i64 = const.i64 15
    %f0:f64 = const.f64 0.0
    %w400:f64 = const.f64 400.0
    %h300:f64 = const.f64 300.0
    %wt:i64 = str.ptr @win_title
    %win:i64 = call @app::app_create_window(%f0, %f0, %w400, %h300, %style, %wt)
    %cv:i64 = call @app::app_window_content_view(%win)

    %x10:f64 = const.f64 10.0
    %y10:f64 = const.f64 10.0
    %y50:f64 = const.f64 50.0
    %y90:f64 = const.f64 90.0
    %bw:f64 = const.f64 120.0
    %bh:f64 = const.f64 28.0

    %bt1:i64 = str.ptr @btn_title
    %bact:i64 = str.ptr @btn_act
    %btn:i64 = call @app::app_button_create(%x10, %y10, %bw, %bh, %bt1, %z, %bact)
    %bt2:i64 = str.ptr @btn_title2
    call.void @app::app_control_set_title(%btn, %bt2)
    call.void @app::app_view_add_subview(%cv, %btn)

    %tfi:i64 = str.ptr @tf_init
    %tf:i64 = call @app::app_textfield_create(%x10, %y50, %bw, %bh, %tfi)
    %tfn:i64 = str.ptr @tf_next
    call.void @app::app_control_set_string(%tf, %tfn)
    call.void @app::app_view_add_subview(%cv, %tf)
    %tf_utf8:i64 = call @app::app_control_string_utf8(%tf)
    %tf_len:i64 = mem.cstr_len %tf_utf8

    %lt:i64 = str.ptr @lbl_text
    %lbl:i64 = call @app::app_label_create(%x10, %y90, %bw, %bh, %lt)
    call.void @app::app_view_add_subview(%cv, %lbl)
    %lbl_utf8:i64 = call @app::app_control_string_utf8(%lbl)
    %lbl_len:i64 = mem.cstr_len %lbl_utf8

    %dname:i64 = str.ptr @del_cls
    %ic:i64 = fn.ptr @on_close
    %ir:i64 = fn.ptr @on_resize
    %dcls:i64 = call @app::app_register_window_delegate_class(%dname, %ic, %ir)
    %dcls_ok:bool = ne.i64 %dcls %z

    %gpb:i64 = call @app::app_pasteboard_general()
    %gpb_ok:bool = ne.i64 %gpb %z

    # Use pasteboardWithUniqueName + releaseGlobally so user clipboard is untouched
    %pb_cls_s:i64 = str.ptr @cls_pb
    %pb_cls:i64 = call @objc::objc_getClass(%pb_cls_s)
    %sel_u_s:i64 = str.ptr @sel_pb_uniq
    %sel_u:i64 = call @objc::sel_registerName(%sel_u_s)
    %upb:i64 = call @objc::objc_msg0(%pb_cls, %sel_u)
    %pb_s:i64 = str.ptr @pb_val
    %pb_set:bool = call @app::app_pasteboard_set_string(%upb, %pb_s)
    %pb_got:i64 = call @app::app_pasteboard_get_string_utf8(%upb)
    %pb_len:i64 = mem.cstr_len %pb_got
    %sel_r_s:i64 = str.ptr @sel_pb_rel
    %sel_r:i64 = call @objc::sel_registerName(%sel_r_s)
    call.void @objc::objc_msg_void0(%upb, %sel_r)

    %i_reg:i64 = call @b2i(%is_reg)
    %i_dir:i64 = call @b2i(%is_dir)
    %i_wp:i64 = call @b2i(%wp_ok)
    %i_dcls:i64 = call @b2i(%dcls_ok)
    %i_gpb:i64 = call @b2i(%gpb_ok)
    %i_pbset:i64 = call @b2i(%pb_set)

    io.write_i64 %stat_sz
    io.write_str @sep
    io.write_i64 %rc_st
    io.write_str @sep
    io.write_i64 %f_size
    io.write_str @sep
    io.write_i64 %i_reg
    io.write_str @sep
    io.write_i64 %rc_std
    io.write_str @sep
    io.write_i64 %i_dir
    io.write_str @sep
    io.write_i64 %rc_sp
    io.write_str @sep
    io.write_i64 %i_wp
    io.write_str @sep
    io.write_i64 %wstatus
    io.write_str @sep
    io.write_i64 %rc_th1
    io.write_str @sep
    io.write_i64 %rc_th2
    io.write_str @sep
    io.write_i64 %cell_val
    io.write_nl

    io.write_buf %tf_utf8 %tf_len
    io.write_str @sep
    io.write_buf %lbl_utf8 %lbl_len
    io.write_str @sep
    io.write_i64 %i_dcls
    io.write_str @sep
    io.write_i64 %i_gpb
    io.write_str @sep
    io.write_i64 %i_pbset
    io.write_str @sep
    io.write_buf %pb_got %pb_len
    io.write_nl

    call.void @objc::objc_autoreleasePoolPop(%pool)
    ret.i64 %z
end
"#,
        probe_file.to_str().unwrap()
    );

    let entry = dir.join("main.linc");
    fs::write(&entry, &src).expect("write p28 sys_gui main");
    let prog = frontend::load_program_from_file(&entry).expect("load p28 sys_gui");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "p28 sys_gui diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt p28 sys_gui diags: {:?}", opt_rep.diagnostics);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile p28 sys_gui");
        let bin = dir.join(format!("p28_sys_gui_{}", tag));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho p28 sys_gui");
        let (nc, no, ne) =
            run_native_binary_full(&bin, &[], &[]).expect("run p28 sys_gui native");
        assert_eq!(nc, 0, "p28 sys_gui exit != 0 ({}) stderr={}", tag, ne);
        assert_eq!(
            no,
            "144|0|15|1|0|1|0|1|0|0|0|42\nworld|Status|1|1|1|linc-p28-pb\n",
            "p28 sys_gui stdout mismatch ({})",
            tag
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase30_dl_gcd_block_compression_json_native() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_p30_core_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir p30 core");

    let src = r#"module p30_core_test

import "std/sys.linc" as sys
import "std/dl.linc" as dl
import "std/gcd.linc" as gcd
import "std/block.linc" as blk
import "std/compression.linc" as cmp
import "std/json.linc" as json
import "std/objc.linc" as objc
import "std/result.linc" as res

fn.type @GetPidFn = () -> i32 eff[io]

struct @GcdWorkCtx
  sem:i64
  out_val:i64
end

const @lib_sys:str = "/usr/lib/libSystem.B.dylib"
const @sym_getpid:str = "getpid"
const @sample_data:str = "linc-phase30-compression-payload-0123456789-linc-phase30-compression-payload-0123456789-linc-phase30-compression-payload-0123456789"
const @sample_json:str = "{\"lang\":\"linc\",\"phase\":30,\"items\":[\"dl\",\"gcd\",\"block\",\"compression\",\"json\"]}"
const @key_lang:str = "lang"
const @key_items:str = "items"
const @sep:str = "|"

fn @b2i(%b:bool) -> i64 eff[pure]
  block @entry
    %c1:i64 = const.i64 1
    %c0:i64 = const.i64 0
    %r:i64 = select.i64 %b %c1 %c0
    ret.i64 %r
end

fn @gcd_fn_cb(%ctx:i64) -> void eff[io]
  block @entry
    %v:i64 = const.i64 111
    %op:i64 = field.ptr @GcdWorkCtx.out_val %ctx
    atomic.store.i64 %op %v
    %sem:i64 = field.load @GcdWorkCtx.sem %ctx
    %s:i64 = call @gcd::dispatch_semaphore_signal(%sem)
    ret.void
end

fn @gcd_block_cb(%self_blk:i64) -> void eff[io]
  block @entry
    %ctx:i64 = call @blk::block1_ctx(%self_blk)
    %v:i64 = const.i64 222
    %op:i64 = field.ptr @GcdWorkCtx.out_val %ctx
    atomic.store.i64 %op %v
    %sem:i64 = field.load @GcdWorkCtx.sem %ctx
    %s:i64 = call @gcd::dispatch_semaphore_signal(%sem)
    ret.void
end

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0

    # 1. std/dl: dlopen + dlsym("getpid") + call.ptr == c_getpid()
    %lp:i64 = str.ptr @lib_sys
    %h:i64 = call @dl::dl_open_now(%lp)
    %sp:i64 = str.ptr @sym_getpid
    %fp:i64 = call @dl::dlsym(%h, %sp)
    %pid_dl:i64 = call.ptr @GetPidFn %fp()
    %pid_sys:i64 = call @sys::c_getpid()
    %pid_eq:bool = eq.i64 %pid_dl %pid_sys
    %pid_pos:bool = gt.i64 %pid_dl %z
    %dl_ok:bool = and.bool %pid_eq %pid_pos
    %dlc:i64 = call @dl::dlclose(%h)

    # 2. std/gcd + std/block: dispatch_async_f + dispatch_async (@Block1 with capture)
    %q:i64 = call @gcd::dispatch_get_global_queue(%z, %z)
    %sem1:i64 = call @gcd::dispatch_semaphore_create(%z)
    %ctx1:i64 = stack.alloc.struct @GcdWorkCtx
    field.store @GcdWorkCtx.sem %ctx1 %sem1
    %op1:i64 = field.ptr @GcdWorkCtx.out_val %ctx1
    atomic.store.i64 %op1 %z
    %fn_cb:i64 = fn.ptr @gcd_fn_cb
    call.void @gcd::dispatch_async_f(%q, %ctx1, %fn_cb)
    %w1:i64 = call @gcd::gcd_wait_forever(%sem1)
    %v1:i64 = atomic.load.i64 %op1
    call.void @gcd::gcd_release(%sem1)

    %sem2:i64 = call @gcd::dispatch_semaphore_create(%z)
    %ctx2:i64 = stack.alloc.struct @GcdWorkCtx
    field.store @GcdWorkCtx.sem %ctx2 %sem2
    %op2:i64 = field.ptr @GcdWorkCtx.out_val %ctx2
    atomic.store.i64 %op2 %z
    %b1:i64 = stack.alloc.struct @blk::Block1
    %blk_cb:i64 = fn.ptr @gcd_block_cb
    call.void @blk::block1_init_stack(%b1, %blk_cb, %ctx2)
    call.void @gcd::dispatch_async(%q, %b1)
    %w2:i64 = call @gcd::gcd_wait_forever(%sem2)
    %v2:i64 = atomic.load.i64 %op2
    call.void @gcd::gcd_release(%sem2)

    # 3. std/compression: LZFSE / ZLIB / LZ4 roundtrip exact match
    %src_p:i64 = str.ptr @sample_data
    %src_len:i64 = str.len @sample_data
    %cap:i64 = const.i64 512
    %enc_buf:i64 = stack.alloc 512 16
    %dec_buf:i64 = stack.alloc 512 16

    %lzfse_en:i64 = call @cmp::compress_lzfse(%enc_buf, %cap, %src_p, %src_len)
    %lzfse_dn:i64 = call @cmp::decompress_lzfse(%dec_buf, %cap, %enc_buf, %lzfse_en)
    %lzfse_eq:bool = call @res::slice_eq(%dec_buf, %lzfse_dn, %src_p, %src_len)

    %zlib_en:i64 = call @cmp::compress_zlib(%enc_buf, %cap, %src_p, %src_len)
    %zlib_dn:i64 = call @cmp::decompress_zlib(%dec_buf, %cap, %enc_buf, %zlib_en)
    %zlib_eq:bool = call @res::slice_eq(%dec_buf, %zlib_dn, %src_p, %src_len)

    %lz4_en:i64 = call @cmp::compress_lz4(%enc_buf, %cap, %src_p, %src_len)
    %lz4_dn:i64 = call @cmp::decompress_lz4(%dec_buf, %cap, %enc_buf, %lz4_en)
    %lz4_eq:bool = call @res::slice_eq(%dec_buf, %lz4_dn, %src_p, %src_len)

    # 4. std/json: NSJSONSerialization parse, is_valid, dict_get, array_count/get, stringify
    %pool:i64 = call @objc::objc_autoreleasePoolPush()
    %jp:i64 = str.ptr @sample_json
    %jlen:i64 = str.len @sample_json
    %err_slot:i64 = stack.alloc 8 8
    %jobj:i64 = call @json::json_parse_utf8(%jp, %jlen, %err_slot)
    %jvalid:bool = call @json::json_is_valid(%jobj)
    %kl:i64 = str.ptr @key_lang
    %lang_obj:i64 = call @json::json_dict_get_cstr(%jobj, %kl)
    %lang_u8:i64 = call @json::json_obj_to_utf8(%lang_obj)
    %lang_len:i64 = mem.cstr_len %lang_u8
    %ki:i64 = str.ptr @key_items
    %arr:i64 = call @json::json_dict_get_cstr(%jobj, %ki)
    %arr_cnt:i64 = call @json::json_array_count(%arr)
    %c2:i64 = const.i64 2
    %item2:i64 = call @json::json_array_get(%arr, %c2)
    %item2_u8:i64 = call @json::json_obj_to_utf8(%item2)
    %item2_len:i64 = mem.cstr_len %item2_u8
    %f_false:bool = const.bool false
    %str_u8:i64 = call @json::json_stringify_utf8(%jobj, %f_false, %err_slot)
    %str_len:i64 = mem.cstr_len %str_u8
    %str_ok:bool = gt.i64 %str_len %z

    %i_dl:i64 = call @b2i(%dl_ok)
    %i_lzfse:i64 = call @b2i(%lzfse_eq)
    %i_zlib:i64 = call @b2i(%zlib_eq)
    %i_lz4:i64 = call @b2i(%lz4_eq)
    %i_jv:i64 = call @b2i(%jvalid)
    %i_so:i64 = call @b2i(%str_ok)

    io.write_i64 %i_dl
    io.write_str @sep
    io.write_i64 %v1
    io.write_str @sep
    io.write_i64 %v2
    io.write_str @sep
    io.write_i64 %i_lzfse
    io.write_str @sep
    io.write_i64 %i_zlib
    io.write_str @sep
    io.write_i64 %i_lz4
    io.write_str @sep
    io.write_i64 %i_jv
    io.write_str @sep
    io.write_buf %lang_u8 %lang_len
    io.write_str @sep
    io.write_i64 %arr_cnt
    io.write_str @sep
    io.write_buf %item2_u8 %item2_len
    io.write_str @sep
    io.write_i64 %i_so
    io.write_nl

    call.void @objc::objc_autoreleasePoolPop(%pool)
    ret.i64 %z
end
"#;

    let entry = dir.join("main.linc");
    fs::write(&entry, src).expect("write p30 core main");
    let prog = frontend::load_program_from_file(&entry).expect("load p30 core");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "p30 core diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt p30 core diags: {:?}", opt_rep.diagnostics);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile p30 core");
        let bin = dir.join(format!("p30_core_{}", tag));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho p30 core");
        let (nc, no, ne) =
            run_native_binary_full(&bin, &[], &[]).expect("run p30 core native");
        assert_eq!(nc, 0, "p30 core exit != 0 ({}) stderr={}", tag, ne);
        assert_eq!(
            no,
            "1|111|222|1|1|1|1|linc|5|block|1\n",
            "p30 core stdout mismatch ({})",
            tag
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase30_http_loopback_and_webview_bundle_e2e() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_p30_http_wv_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir p30 http_wv");

    // 1. std/http: same-process pthread local loopback TCP server (127.0.0.1:0, zero external network!)
    let http_src = r#"module p30_http_loopback

import "std/sys.linc" as sys
import "std/sync.linc" as sync
import "std/http.linc" as http
import "std/objc.linc" as objc
import "std/result.linc" as res

struct @SockAddrIn
  sin_len:u8
  sin_family:u8
  sin_port:u16
  sin_addr:u32
  sin_zero:u8[8]
end

const @http_resp:str = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 16\r\nConnection: close\r\n\r\nhello-linc-http!"
const @url_pfx:str = "http://127.0.0.1:"
const @url_sfx:str = "/ping"
const @sep:str = "|"

fn @b2i(%b:bool) -> i64 eff[pure]
  block @entry
    %c1:i64 = const.i64 1
    %c0:i64 = const.i64 0
    %r:i64 = select.i64 %b %c1 %c0
    ret.i64 %r
end

fn @server_thread(%listen_fd:i64) -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %req_buf:i64 = stack.alloc 1024 8
    %c1024:i64 = const.i64 1024
    %cfd:i64 = call @sys::c_accept(%listen_fd, %z, %z)
    %ok:bool = ge.i64 %cfd %z
    cbr %ok @handle @done
  block @handle
    %rn:i64 = call @sys::c_recv(%cfd, %req_buf, %c1024, %z)
    %rp:i64 = str.ptr @http_resp
    %rlen:i64 = str.len @http_resp
    %sn:i64 = call @sys::c_send(%cfd, %rp, %rlen, %z)
    %c2:i64 = const.i64 2
    %sd:i64 = call @sys::c_shutdown(%cfd, %c2)
    %cl:i64 = call @sys::c_close(%cfd)
    br @done
  block @done
    ret.i64 %z
end

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %c2:i64 = const.i64 2
    %c4:i64 = const.i64 4
    %c16:i64 = const.i64 16

    # Create IPv4 TCP socket bound to 127.0.0.1:0
    %sfd:i64 = call @sys::c_socket(%c2, %c1, %z)
    %one_slot:i64 = stack.alloc 4 4
    mem.store.u32 %one_slot %z %c1
    %sol_sock:i64 = const.i64 65535
    %so_reuse:i64 = const.i64 4
    %ro:i64 = call @sys::c_setsockopt(%sfd, %sol_sock, %so_reuse, %one_slot, %c4)

    %sa:i64 = stack.alloc.struct @SockAddrIn
    %clr:i64 = call @sys::c_memset(%sa, %z, %c16)
    field.store @SockAddrIn.sin_len %sa %c16
    field.store @SockAddrIn.sin_family %sa %c2
    field.store @SockAddrIn.sin_port %sa %z
    # 127.0.0.1 in network byte order = 0x0100007F (16777343)
    %loopback:i64 = const.i64 16777343
    field.store @SockAddrIn.sin_addr %sa %loopback

    %rb:i64 = call @sys::c_bind(%sfd, %sa, %c16)
    %rl:i64 = call @sys::c_listen(%sfd, %c4)

    %sa_out:i64 = stack.alloc.struct @SockAddrIn
    %sa_len:i64 = stack.alloc 4 4
    mem.store.u32 %sa_len %z %c16
    %rg:i64 = call @sys::c_getsockname(%sfd, %sa_out, %sa_len)
    %port_be:i64 = field.load @SockAddrIn.sin_port %sa_out
    %c8:i64 = const.i64 8
    %c255:i64 = const.i64 255
    %hi:i64 = and.i64 %port_be %c255
    %hi_s:i64 = shl.i64 %hi %c8
    %lo:i64 = ushr.i64 %port_be %c8
    %lo_m:i64 = and.i64 %lo %c255
    %port:i64 = or.i64 %hi_s %lo_m

    # Spawn single-request loopback server thread
    %tid_slot:i64 = stack.alloc 8 8
    %srv_fn:i64 = fn.ptr @server_thread
    %rt:i64 = call @sync::thread_spawn(%tid_slot, %srv_fn, %sfd)
    %tid:i64 = mem.load.i64 %tid_slot %z

    # Build URL "http://127.0.0.1:<port>/ping\0"
    %url_mem:i64 = stack.alloc 64 8
    %url_buf:i64 = stack.alloc.struct @res::ByteBuf
    %c64:i64 = const.i64 64
    call.void @res::buf_init(%url_buf, %url_mem, %c64)
    %pfx_p:i64 = str.ptr @url_pfx
    %pfx_l:i64 = str.len @url_pfx
    %u1:bool = call @res::buf_push_bytes(%url_buf, %pfx_p, %pfx_l)
    %u2:bool = call @res::buf_push_i64(%url_buf, %port)
    %sfx_p:i64 = str.ptr @url_sfx
    %sfx_l:i64 = str.len @url_sfx
    %u3:bool = call @res::buf_push_bytes(%url_buf, %sfx_p, %sfx_l)
    %u4:bool = call @res::buf_push_u8(%url_buf, %z)

    %pool:i64 = call @objc::objc_autoreleasePoolPush()
    %resp:i64 = stack.alloc.struct @http::HttpResponse
    %ok:bool = call @http::http_get_sync(%url_mem, %resp)
    %status:i64 = field.load @http::HttpResponse.status_code %resp
    %bptr:i64 = field.load @http::HttpResponse.body_ptr %resp
    %blen:i64 = field.load @http::HttpResponse.body_len %resp

    %i_ok:i64 = call @b2i(%ok)
    io.write_i64 %i_ok
    io.write_str @sep
    io.write_i64 %status
    io.write_str @sep
    io.write_i64 %blen
    io.write_str @sep
    io.write_buf %bptr %blen
    io.write_nl

    call.void @http::http_response_release(%resp)
    call.void @objc::objc_autoreleasePoolPop(%pool)

    %rj:i64 = call @sync::thread_join(%tid)
    %rc:i64 = call @sys::c_close(%sfd)
    ret.i64 %z
end
"#;

    let http_entry = dir.join("http_loopback.linc");
    fs::write(&http_entry, http_src).expect("write http_loopback");
    let http_prog = frontend::load_program_from_file(&http_entry).expect("load http_loopback");
    let http_rep = check_program_full(&http_prog);
    assert!(http_rep.diagnostics.is_empty(), "http_loopback diags: {:?}", http_rep.diagnostics);
    let http_opt = opt::optimize_program(&http_prog);
    let http_img = arm64::compile_program(&http_opt).expect("compile http_loopback");
    let http_bin = dir.join("http_loopback_bin");
    macho::write_macho_arm64_ex(&http_bin, &http_img.bytes, &http_img.imports, &http_img.symbols, http_img.bss_size)
        .expect("macho http_loopback");
    let (h_code, h_out, h_err) =
        run_native_binary_full(&http_bin, &[], &[]).expect("run http_loopback");
    assert_eq!(h_code, 0, "http_loopback exit != 0; stderr={}", h_err);
    assert_eq!(h_out, "1|200|16|hello-linc-http!\n", "http_loopback mismatch: {:?}", h_out);

    // 2. examples/apps/linc_webview_demo bundle E2E + LC_RPATH + WebKit fixup + --smoke
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let wv_dir = manifest_dir.join("examples/apps/linc_webview_demo");
    let wv_spec = project::resolve_project_input(&wv_dir).expect("resolve linc_webview_demo");
    let wv_prog = frontend::load_program_with_roots(&wv_spec.entry_path, &wv_spec.module_roots)
        .expect("load linc_webview_demo");
    let wv_rep = check_program_full(&wv_prog);
    assert!(wv_rep.diagnostics.is_empty(), "webview diags: {:?}", wv_rep.diagnostics);

    let bundle_rpaths = vec!["@executable_path/../Frameworks".to_string()];
    let wv_opt = opt::optimize_program_with_options(&wv_prog, false);
    let wv_img = arm64::compile_program_with_options(
        &wv_opt,
        arm64::CompileOptions {
            debug_checks: false,
            rpaths: bundle_rpaths.clone(),
            dylib_install_name: None,
            meta_len: 0,
        },
    )
    .expect("compile linc_webview_demo");
    let wv_tmp_bin = dir.join("linc-webview-demo.bin");
    macho::write_macho_arm64_with_options(
        &wv_tmp_bin,
        &wv_img.bytes,
        &wv_img.imports,
        &wv_img.symbols,
        wv_img.bss_size,
        wv_spec.min_macos,
        &bundle_rpaths,
    )
    .expect("macho linc_webview_demo");

    let wv_app = dir.join("LincWebViewDemo.app");
    let wv_art = bundle::package_app_bundle(&wv_spec, &wv_tmp_bin, &wv_app).expect("package webview");
    let _ = fs::remove_file(&wv_tmp_bin);

    // plutil -lint
    let pl = Command::new("/usr/bin/plutil")
        .args(["-lint", wv_art.plist_path.to_str().unwrap()])
        .output()
        .expect("plutil");
    assert!(pl.status.success(), "plutil failed: {}", String::from_utf8_lossy(&pl.stderr));

    // codesign --verify --deep --strict
    let cs = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", wv_art.app_path.to_str().unwrap()])
        .output()
        .expect("codesign");
    assert!(cs.status.success(), "codesign verify failed: {}", String::from_utf8_lossy(&cs.stderr));

    // otool -l checks LC_RPATH @executable_path/../Frameworks
    let ot = Command::new("/usr/bin/otool")
        .args(["-l", wv_art.executable_path.to_str().unwrap()])
        .output()
        .expect("otool -l");
    assert!(ot.status.success());
    let ot_txt = String::from_utf8_lossy(&ot.stdout);
    assert!(
        ot_txt.contains("LC_RPATH") && ot_txt.contains("@executable_path/../Frameworks"),
        "missing LC_RPATH in webview binary:\n{}",
        ot_txt
    );

    // dyld_info -fixups checks WebKit linkage
    let di = Command::new("/usr/bin/dyld_info")
        .args(["-fixups", wv_art.executable_path.to_str().unwrap()])
        .output()
        .expect("dyld_info");
    assert!(di.status.success());
    let dit = String::from_utf8_lossy(&di.stdout);
    assert!(
        dit.contains("WebKit/_OBJC_CLASS_$_WKWebView"),
        "missing WebKit fixup:\n{}",
        dit
    );

    // Live --smoke execution
    let (sc, so, se) = run_native_binary_full(
        &wv_art.executable_path,
        &["--smoke".to_string()],
        &[],
    )
    .expect("run webview --smoke");
    assert_eq!(sc, 0, "webview --smoke exit != 0; stdout={} stderr={}", so, se);
    assert_eq!(
        so,
        "webview_ok=1 cfg_ok=1 handler_ok=1 nav_ok=1 eval_ok=1\n",
        "unexpected webview --smoke output: {:?}",
        so
    );

    // 3. linc.toml rpaths & frameworks parsing + missing framework clear error
    let fw_dir = dir.join("fw_proj");
    fs::create_dir_all(&fw_dir).expect("mkdir fw_proj");
    fs::write(
        fw_dir.join("main.linc"),
        "module fw_proj\nfn @main() -> i64 eff[io]\n  block @entry\n    %z:i64 = const.i64 0\n    ret.i64 %z\nend\n",
    )
    .expect("write fw main");
    fs::write(
        fw_dir.join("linc.toml"),
        r#"[package]
name = "fw-proj"
version = "0.1.0"
entry = "main.linc"
kind = "gui"
min_macos = "14.0"
rpaths = ["@loader_path/../Frameworks", "@executable_path/../Frameworks"]

[bundle]
app_name = "FwProj"
bundle_id = "org.mlabo.fw-proj"
frameworks = ["libs/libmissing.dylib"]
high_resolution = true
menu_bar_only = false
"#,
    )
    .expect("write fw toml");
    let fw_spec = project::resolve_project_input(&fw_dir).expect("resolve fw_proj");
    assert_eq!(
        fw_spec.rpaths,
        vec![
            "@loader_path/../Frameworks".to_string(),
            "@executable_path/../Frameworks".to_string()
        ]
    );
    assert_eq!(
        fw_spec.bundle.as_ref().unwrap().frameworks,
        vec![fw_spec.root_dir.join("libs/libmissing.dylib")]
    );
    let fw_err = bundle::package_app_bundle(&fw_spec, &wv_art.executable_path, &dir.join("FwProj.app"))
        .expect_err("expected missing framework error");
    assert!(
        fw_err.contains("libmissing.dylib"),
        "expected error mentioning missing framework, got: {}",
        fw_err
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase31_mh_dylib_exports_dlopen_and_app_framework_e2e() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_p31_dylib_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir p31 dylib");

    // 1. Pure linc MH_DYLIB source (no @main, 4 pub fn exports: i64, f64, BSS static, libSystem GOT)
    let math_src = r#"module lincmath

import "std/sys.linc" as sys

static @g_counter:bytes[8]

pub fn @add_i64(%a:i64, %b:i64) -> i64 eff[pure]
  block @entry
    %s:i64 = add.i64 %a %b
    ret.i64 %s
end

pub fn @mix_f64(%a:f64, %b:f64) -> f64 eff[pure]
  block @entry
    %c2:f64 = const.f64 2.0
    %m:f64 = mul.f64 %a %c2
    %s:f64 = add.f64 %m %b
    ret.f64 %s
end

pub fn @bump_counter(%delta:i64) -> i64 eff[io]
  block @entry
    %p:i64 = static.ptr @g_counter
    %z:i64 = const.i64 0
    %cur:i64 = mem.load.i64 %p %z
    %nxt:i64 = add.i64 %cur %delta
    mem.store.i64 %p %z %nxt
    ret.i64 %nxt
end

pub fn @lib_pid() -> i64 eff[io]
  block @entry
    %pid:i64 = call @sys::c_getpid()
    ret.i64 %pid
end

pub fn @_under(%x:i64) -> i64 eff[pure]
  block @entry
    %c1:i64 = const.i64 1
    %r:i64 = add.i64 %x %c1
    ret.i64 %r
end

pub fn @__dunder(%x:i64) -> i64 eff[pure]
  block @entry
    %c2:i64 = const.i64 2
    %r:i64 = add.i64 %x %c2
    ret.i64 %r
end
"#;
    let math_path = dir.join("math.linc");
    fs::write(&math_path, math_src).expect("write math.linc");

    let math_prog = frontend::load_program_from_file(&math_path).expect("load math.linc");
    let math_rep = check_program_full(&math_prog);
    assert!(math_rep.diagnostics.is_empty(), "math diags: {:?}", math_rep.diagnostics);

    let install_name = "@rpath/liblincmath.dylib";
    let math_opt = opt::optimize_program_with_options(&math_prog, false);
    let math_img = arm64::compile_program_with_options(
        &math_opt,
        arm64::CompileOptions {
            debug_checks: false,
            rpaths: Vec::new(),
            dylib_install_name: Some(install_name.to_string()),
            meta_len: 0,
        },
    )
    .expect("compile liblincmath.dylib");

    let dylib_path = dir.join("liblincmath.dylib");
    macho::write_macho_dylib_arm64(
        &dylib_path,
        &math_img.bytes,
        &math_img.imports,
        &math_img.symbols,
        math_img.bss_size,
        (14, 0),
        &[],
        install_name,
    )
    .expect("write liblincmath.dylib");

    // 2. Inspect Mach-O dylib via otool -hv, otool -D, dyld_info -exports, nm -gU, codesign --verify --strict
    let hv = Command::new("/usr/bin/otool")
        .args(["-hv", dylib_path.to_str().unwrap()])
        .output()
        .expect("otool -hv");
    assert!(hv.status.success());
    let hv_txt = String::from_utf8_lossy(&hv.stdout);
    assert!(hv_txt.contains("DYLIB"), "expected DYLIB in otool -hv:\n{}", hv_txt);

    let od = Command::new("/usr/bin/otool")
        .args(["-D", dylib_path.to_str().unwrap()])
        .output()
        .expect("otool -D");
    assert!(od.status.success());
    let od_txt = String::from_utf8_lossy(&od.stdout);
    assert!(od_txt.contains(install_name), "expected install_name in otool -D:\n{}", od_txt);

    let de = Command::new("/usr/bin/dyld_info")
        .args(["-exports", dylib_path.to_str().unwrap()])
        .output()
        .expect("dyld_info -exports");
    assert!(de.status.success());
    let de_txt = String::from_utf8_lossy(&de.stdout);
    for sym in ["_add_i64", "_mix_f64", "_bump_counter", "_lib_pid", "__under", "___dunder"] {
        assert!(de_txt.contains(sym), "missing {} in dyld_info -exports:\n{}", sym, de_txt);
    }

    let nm = Command::new("/usr/bin/nm")
        .args(["-gU", dylib_path.to_str().unwrap()])
        .output()
        .expect("nm -gU");
    assert!(nm.status.success());
    let nm_txt = String::from_utf8_lossy(&nm.stdout);
    for sym in ["_add_i64", "_mix_f64", "_bump_counter", "_lib_pid", "__under", "___dunder"] {
        assert!(nm_txt.contains(sym), "missing {} in nm -gU:\n{}", sym, nm_txt);
    }

    let cs_lib = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", dylib_path.to_str().unwrap()])
        .output()
        .expect("codesign verify dylib");
    assert!(
        cs_lib.status.success(),
        "dylib codesign verify failed: {}",
        String::from_utf8_lossy(&cs_lib.stderr)
    );

    // 3. Separate linc binary dynamically loads liblincmath.dylib via std/dl (dlopen + dlsym)
    let dl_caller_src = format!(
        r#"module dl_caller

import "std/dl.linc" as dl
import "std/sys.linc" as sys

fn.type @AddFn = (%a:i64, %b:i64) -> i64 eff[io]
fn.type @MixFn = (%a:f64, %b:f64) -> f64 eff[io]
fn.type @BumpFn = (%d:i64) -> i64 eff[io]
fn.type @PidFn = () -> i64 eff[io]

const @lib_path:str = "{}"
const @s_add:str = "add_i64"
const @s_mix:str = "mix_f64"
const @s_bump:str = "bump_counter"
const @s_pid:str = "lib_pid"
const @s_under:str = "_under"
const @s_dunder:str = "__dunder"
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
    %lp:i64 = str.ptr @lib_path
    %h:i64 = call @dl::dl_open_now(%lp)

    %p_add:i64 = str.ptr @s_add
    %f_add:i64 = call @dl::dlsym(%h, %p_add)
    %p_mix:i64 = str.ptr @s_mix
    %f_mix:i64 = call @dl::dlsym(%h, %p_mix)
    %p_bump:i64 = str.ptr @s_bump
    %f_bump:i64 = call @dl::dlsym(%h, %p_bump)
    %p_pid:i64 = str.ptr @s_pid
    %f_pid:i64 = call @dl::dlsym(%h, %p_pid)
    %p_under:i64 = str.ptr @s_under
    %f_under:i64 = call @dl::dlsym(%h, %p_under)
    %p_dunder:i64 = str.ptr @s_dunder
    %f_dunder:i64 = call @dl::dlsym(%h, %p_dunder)

    %a:i64 = const.i64 19
    %b:i64 = const.i64 23
    %sum:i64 = call.ptr @AddFn %f_add(%a, %b)

    %fa:f64 = const.f64 3.5
    %fb:f64 = const.f64 1.5
    %mix:f64 = call.ptr @MixFn %f_mix(%fa, %fb)
    %k10:f64 = const.f64 10.0
    %mix10:f64 = mul.f64 %mix %k10
    %mix_i:i64 = f64.to_i64 %mix10

    %c5:i64 = const.i64 5
    %c7:i64 = const.i64 7
    %b1:i64 = call.ptr @BumpFn %f_bump(%c5)
    %b2:i64 = call.ptr @BumpFn %f_bump(%c7)

    %pid_lib:i64 = call.ptr @PidFn %f_pid()
    %pid_self:i64 = call @sys::c_getpid()
    %pid_ok:bool = eq.i64 %pid_lib %pid_self
    %i_pid:i64 = call @b2i(%pid_ok)

    %c10:i64 = const.i64 10
    %u1:i64 = call.ptr @BumpFn %f_under(%c10)
    %u2:i64 = call.ptr @BumpFn %f_dunder(%c10)

    %dlc:i64 = call @dl::dlclose(%h)

    io.write_i64 %sum
    io.write_str @sep
    io.write_i64 %mix_i
    io.write_str @sep
    io.write_i64 %b1
    io.write_str @sep
    io.write_i64 %b2
    io.write_str @sep
    io.write_i64 %i_pid
    io.write_str @sep
    io.write_i64 %u1
    io.write_str @sep
    io.write_i64 %u2
    io.write_nl
    ret.i64 %z
end
"#,
        dylib_path.to_str().unwrap()
    );
    let dl_src_path = dir.join("dl_caller.linc");
    fs::write(&dl_src_path, &dl_caller_src).expect("write dl_caller");
    let dl_prog = frontend::load_program_from_file(&dl_src_path).expect("load dl_caller");
    let dl_rep = check_program_full(&dl_prog);
    assert!(dl_rep.diagnostics.is_empty(), "dl_caller diags: {:?}", dl_rep.diagnostics);
    let dl_opt = opt::optimize_program(&dl_prog);
    let dl_img = arm64::compile_program(&dl_opt).expect("compile dl_caller");
    let dl_bin = dir.join("dl_caller_bin");
    macho::write_macho_arm64_ex(&dl_bin, &dl_img.bytes, &dl_img.imports, &dl_img.symbols, dl_img.bss_size)
        .expect("macho dl_caller");
    let (dc, do_out, de_err) =
        run_native_binary_full(&dl_bin, &[], &[]).expect("run dl_caller");
    assert_eq!(dc, 0, "dl_caller exit != 0; stderr={}", de_err);
    assert_eq!(do_out, "42|85|5|12|1|11|12\n", "dl_caller stdout mismatch: {:?}", do_out);

    // 4. Separate .app project bundles liblincmath.dylib in Contents/Frameworks/ and links via @rpath
    let app_proj = dir.join("math_app");
    fs::create_dir_all(&app_proj).expect("mkdir math_app");
    fs::copy(&dylib_path, app_proj.join("liblincmath.dylib")).expect("copy dylib to app_proj");
    fs::write(
        app_proj.join("linc.toml"),
        r#"[package]
name = "linc-math-app"
version = "1.0.0"
entry = "main.linc"
kind = "gui"
min_macos = "14.0"

[bundle]
app_name = "LincMathApp"
bundle_id = "org.mlabo.linc-math-app"
frameworks = ["liblincmath.dylib"]
high_resolution = true
menu_bar_only = false
"#,
    )
    .expect("write math_app toml");
    fs::write(
        app_proj.join("main.linc"),
        r#"module math_app_main

import "std/sys.linc" as sys

extern "@rpath/liblincmath.dylib" fn @add_i64(%a:i64, %b:i64) -> i64 as "_add_i64"
extern "@rpath/liblincmath.dylib" fn @mix_f64(%a:f64, %b:f64) -> f64 as "_mix_f64"
extern "@rpath/liblincmath.dylib" fn @bump_counter(%d:i64) -> i64 as "_bump_counter"
extern "@rpath/liblincmath.dylib" fn @lib_pid() -> i64 as "_lib_pid"
extern "@rpath/liblincmath.dylib" fn @_under(%x:i64) -> i64
extern "@rpath/liblincmath.dylib" fn @__dunder(%x:i64) -> i64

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
    %c20:i64 = const.i64 20
    %c22:i64 = const.i64 22
    %sum:i64 = call @add_i64(%c20, %c22)

    %fa:f64 = const.f64 4.25
    %fb:f64 = const.f64 1.5
    %mix:f64 = call @mix_f64(%fa, %fb)
    %k10:f64 = const.f64 10.0
    %mix10:f64 = mul.f64 %mix %k10
    %mix_i:i64 = f64.to_i64 %mix10

    %c10:i64 = const.i64 10
    %c3:i64 = const.i64 3
    %b1:i64 = call @bump_counter(%c10)
    %b2:i64 = call @bump_counter(%c3)

    %pid_lib:i64 = call @lib_pid()
    %pid_self:i64 = call @sys::c_getpid()
    %pid_ok:bool = eq.i64 %pid_lib %pid_self
    %i_pid:i64 = call @b2i(%pid_ok)

    %u1:i64 = call @_under(%c10)
    %u2:i64 = call @__dunder(%c10)

    io.write_i64 %sum
    io.write_str @sep
    io.write_i64 %mix_i
    io.write_str @sep
    io.write_i64 %b1
    io.write_str @sep
    io.write_i64 %b2
    io.write_str @sep
    io.write_i64 %i_pid
    io.write_str @sep
    io.write_i64 %u1
    io.write_str @sep
    io.write_i64 %u2
    io.write_nl
    ret.i64 %z
end
"#,
    )
    .expect("write math_app main.linc");

    let app_spec = project::resolve_project_input(&app_proj).expect("resolve math_app");
    let app_prog = frontend::load_program_with_roots(&app_spec.entry_path, &app_spec.module_roots)
        .expect("load math_app");
    let app_rep = check_program_full(&app_prog);
    assert!(app_rep.diagnostics.is_empty(), "math_app diags: {:?}", app_rep.diagnostics);

    let bundle_rpaths = vec!["@executable_path/../Frameworks".to_string()];
    let app_opt = opt::optimize_program_with_options(&app_prog, false);
    let app_img = arm64::compile_program_with_options(
        &app_opt,
        arm64::CompileOptions {
            debug_checks: false,
            rpaths: bundle_rpaths.clone(),
            dylib_install_name: None,
            meta_len: 0,
        },
    )
    .expect("compile math_app");
    let app_tmp_bin = dir.join("linc-math-app.bin");
    macho::write_macho_arm64_with_options(
        &app_tmp_bin,
        &app_img.bytes,
        &app_img.imports,
        &app_img.symbols,
        app_img.bss_size,
        app_spec.min_macos,
        &bundle_rpaths,
    )
    .expect("macho math_app");

    let out_app = dir.join("LincMathApp.app");
    let art = bundle::package_app_bundle(&app_spec, &app_tmp_bin, &out_app).expect("package math_app");
    let _ = fs::remove_file(&app_tmp_bin);

    // plutil -lint
    let pl = Command::new("/usr/bin/plutil")
        .args(["-lint", art.plist_path.to_str().unwrap()])
        .output()
        .expect("plutil");
    assert!(pl.status.success(), "plutil failed: {}", String::from_utf8_lossy(&pl.stderr));

    // Verify inner Contents/Frameworks/liblincmath.dylib signature and outer .app signature
    let bundled_dylib = art.app_path.join("Contents/Frameworks/liblincmath.dylib");
    assert!(bundled_dylib.exists(), "missing bundled liblincmath.dylib");
    let cs_inner = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", bundled_dylib.to_str().unwrap()])
        .output()
        .expect("codesign inner dylib");
    assert!(
        cs_inner.status.success(),
        "inner dylib codesign failed: {}",
        String::from_utf8_lossy(&cs_inner.stderr)
    );
    let cs_outer = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", art.app_path.to_str().unwrap()])
        .output()
        .expect("codesign outer app");
    assert!(
        cs_outer.status.success(),
        "outer app codesign failed: {}",
        String::from_utf8_lossy(&cs_outer.stderr)
    );

    // Execute packaged .app binary live — dyld resolves @rpath/liblincmath.dylib from Contents/Frameworks/!
    let (ac, ao, ae) =
        run_native_binary_full(&art.executable_path, &[], &[]).expect("run math_app");
    assert_eq!(ac, 0, "math_app exit != 0; stderr={}", ae);
    assert_eq!(ao, "42|100|10|13|1|11|12\n", "math_app stdout mismatch: {:?}", ao);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase31_extern_weak_missing_dylib_native() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_p31_weak_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir p31 weak");

    let weak_src = r#"module p31_weak_test

extern weak "/nonexistent/liblinc_nope.dylib" static @nope_sym:i64 as "_nope_sym"
extern weak "/nonexistent/liblinc_nope.dylib" fn @nope() -> i64 as "_nope"

const @lbl:str = "weak_addr="

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %addr:i64 = extern.addr @nope_sym
    %is_null:bool = eq.i64 %addr %z
    cbr %is_null @ok @call_nope
  block @call_nope
    %v:i64 = call @nope()
    io.write_i64 %v
    io.write_nl
    ret.i64 %z
  block @ok
    io.write_str @lbl
    io.write_i64 %addr
    io.write_nl
    ret.i64 %z
end
"#;

    // 1. Verify canon idempotency preserves `extern weak`
    let parsed = frontend::parse_program(weak_src).expect("parse weak_src");
    let c1 = frontend::format_canonical(&parsed);
    assert!(c1.contains("extern weak \"/nonexistent/liblinc_nope.dylib\""), "canon dropped weak:\n{}", c1);
    let reparsed = frontend::parse_program(&c1).expect("reparse weak_src");
    let c2 = frontend::format_canonical(&reparsed);
    assert_eq!(c1, c2, "weak canon not idempotent");

    let src_path = dir.join("weak.linc");
    fs::write(&src_path, weak_src).expect("write weak.linc");
    let prog = frontend::load_program_from_file(&src_path).expect("load weak.linc");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "weak diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let img = arm64::compile_program(&opt_prog).expect("compile weak.linc");
    let bin = dir.join("weak_bin");
    macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .expect("macho weak_bin");

    // 2. Verify otool -L marks /nonexistent/liblinc_nope.dylib as weak
    let ol = Command::new("/usr/bin/otool")
        .args(["-L", bin.to_str().unwrap()])
        .output()
        .expect("otool -L");
    assert!(ol.status.success());
    let ol_txt = String::from_utf8_lossy(&ol.stdout);
    let nope_line = ol_txt
        .lines()
        .find(|l| l.contains("/nonexistent/liblinc_nope.dylib"))
        .unwrap_or("");
    assert!(
        nope_line.contains("weak"),
        "expected (weak) on /nonexistent/liblinc_nope.dylib in otool -L:\n{}",
        ol_txt
    );

    // 3. Verify dyld_info -fixups marks weak imports
    let di = Command::new("/usr/bin/dyld_info")
        .args(["-fixups", bin.to_str().unwrap()])
        .output()
        .expect("dyld_info -fixups");
    assert!(di.status.success());
    let di_txt = String::from_utf8_lossy(&di.stdout);
    assert!(
        di_txt.contains("weak") && di_txt.contains("_nope_sym") && di_txt.contains("_nope"),
        "expected weak fixups for _nope_sym and _nope:\n{}",
        di_txt
    );

    // 4. Execute live — dyld must NOT crash on missing weak dylib, and extern.addr == 0!
    let (wc, wo, we) = run_native_binary_full(&bin, &[], &[]).expect("run weak_bin");
    assert_eq!(wc, 0, "weak_bin exit != 0; stderr={}", we);
    assert_eq!(wo, "weak_addr=0\n", "weak_bin stdout mismatch: {:?}", wo);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase32_llm_std_foundation_math_sys_metal_native() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_p32_llm_std_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir p32");

    // Prepare a 16 KiB test weight/data file on disk for mmap/pread/MTLIOCommandQueue verification.
    let data_path = dir.join("weights.bin");
    let mut data_bytes = vec![0u8; 16384];
    for i in 0..4096u32 {
        let v = i.wrapping_mul(2654435761u32) ^ 0x5A5A_1234u32;
        data_bytes[i as usize * 4..i as usize * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    fs::write(&data_path, &data_bytes).expect("write weights.bin");

    let src = r##"module p32_llm_std_test

import "std/sys.linc" as sys
import "std/objc.linc" as objc
import "std/math.linc" as math
import "std/metal.linc" as mtl

const @msl_src:str = "#include <metal_stdlib>\nusing namespace metal;\nstruct ScaleParams { uint count; float scale; float bias; };\nkernel void tiled_dot(device const float* a [[buffer(0)]], device const float* b [[buffer(1)]], device float* partial [[buffer(2)]], threadgroup float* scratch [[threadgroup(0)]], uint lid [[thread_position_in_threadgroup]], uint gid [[thread_position_in_grid]], uint tgid [[threadgroup_position_in_grid]], uint tg_size [[threads_per_threadgroup]]) {\n    scratch[lid] = a[gid] * b[gid];\n    threadgroup_barrier(mem_flags::mem_threadgroup);\n    for (uint s = tg_size / 2; s > 0; s >>= 1) {\n        if (lid < s) scratch[lid] += scratch[lid + s];\n        threadgroup_barrier(mem_flags::mem_threadgroup);\n    }\n    if (lid == 0) partial[tgid] = scratch[0];\n}\nkernel void affine_u32(device const float* inp [[buffer(0)]], device float* out [[buffer(1)]], constant ScaleParams& p [[buffer(2)]], uint gid [[thread_position_in_grid]]) {\n    if (gid < p.count) out[gid] = inp[gid] * p.scale + p.bias;\n}\n"

const @fn_dot:str = "tiled_dot"
const @fn_aff:str = "affine_u32"
const @sep:str = "|"

struct @ScaleParams
  count:u32
  scale:f32
  bias:f32
end

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %one:i64 = const.i64 1
    %two:i64 = const.i64 2
    %pool:i64 = call @objc::objc_autoreleasePoolPush()

    # 1. std/math: libm + FP16/BF16 + Xoshiro256** PRNG
    %f0:f32 = const.f32 0.0
    %f1_5:f32 = const.f32 1.5
    %e0:f32 = call @math::expf(%f0)
    %e15:f32 = call @math::expf(%f1_5)
    %l15:f32 = call @math::logf(%e15)
    %c0:f32 = call @math::cosf(%f0)
    %t0:f32 = call @math::tanhf(%f0)
    %diff_l:f32 = sub.f32 %l15 %f1_5
    %adiff_l:f32 = abs.f32 %diff_l
    %eps:f32 = const.f32 0.0001
    %f1:f32 = const.f32 1.0
    %ok_e0:bool = eq.f32 %e0 %f1
    %ok_l15:bool = lt.f32 %adiff_l %eps
    %ok_c0:bool = eq.f32 %c0 %f1
    %ok_t0:bool = eq.f32 %t0 %f0
    %h_15:i64 = call @math::f32_to_f16(%f1_5)
    %rt_15:f32 = call @math::f16_to_f32(%h_15)
    %ok_f16:bool = eq.f32 %rt_15 %f1_5
    %bf_15:i64 = call @math::f32_to_bf16(%f1_5)
    %rt_bf:f32 = call @math::bf16_to_f32(%bf_15)
    %ok_bf16:bool = eq.f32 %rt_bf %f1_5

    %rng:i64 = stack.alloc.struct @math::Rng256
    %seed:i64 = const.i64 123456789
    call.void @math::rng_seed(%rng, %seed)
    %r0:i64 = call @math::rng_next_u64(%rng)
    %r1:i64 = call @math::rng_next_u64(%rng)
    %rf:f32 = call @math::rng_next_f32(%rng)
    %ok_rng_ne:bool = ne.i64 %r0 %r1
    %ok_rf_lo:bool = ge.f32 %rf %f0
    %ok_rf_hi:bool = lt.f32 %rf %f1
    %m0:bool = and.bool %ok_e0 %ok_l15
    %m1:bool = and.bool %ok_c0 %ok_t0
    %m2:bool = and.bool %ok_f16 %ok_bf16
    %m3:bool = and.bool %ok_rng_ne %ok_rf_lo
    %m4:bool = and.bool %m0 %m1
    %m5:bool = and.bool %m2 %m3
    %m6:bool = and.bool %m4 %m5
    %math_ok:bool = and.bool %m6 %ok_rf_hi

    # 2. std/sys: page_size, memsize, phys_footprint, mmap/madvise/pread/munmap, posix_memalign
    %ps:i64 = call @sys::sys_page_size()
    %memsz:i64 = call @sys::sys_memsize_bytes()
    %fp:i64 = call @sys::sys_phys_footprint()
    %path_p:i64 = os.argv %one
    %fd:i64 = call @sys::c_open(%path_p, %z)
    %c16k:i64 = const.i64 16384
    %mm:i64 = call @sys::sys_mmap_file_ro(%fd, %c16k, %z)
    %adv1:i64 = call @sys::sys_madvise_willneed(%mm, %c16k)
    %mm_w0:i64 = mem.load.u32 %mm %z
    %c4092:i64 = const.i64 4092
    %c4:i64 = const.i64 4
    %mm_last:i64 = mem.load.u32 %mm %c4092
    %pr_buf:i64 = stack.alloc 8 8
    %pr_n:i64 = call @sys::c_pread(%fd, %pr_buf, %c4, %c4092)
    %pr_val:i64 = mem.load.u32 %pr_buf %z
    %adv2:i64 = call @sys::sys_madvise_dontneed(%mm, %c16k)
    %unm:i64 = call @sys::c_munmap(%mm, %c16k)
    %cl:i64 = call @sys::c_close(%fd)

    %ok_ps:bool = eq.i64 %ps %c16k
    %ok_mem:bool = gt.i64 %memsz %z
    %ok_fp:bool = gt.i64 %fp %z
    %ok_pr:bool = eq.i64 %pr_n %c4
    %ok_pr_eq:bool = eq.i64 %pr_val %mm_last
    %ok_adv:bool = eq.i64 %adv1 %z
    %ok_adv2:bool = eq.i64 %adv2 %z
    %ok_unm:bool = eq.i64 %unm %z
    %ok_cl:bool = eq.i64 %cl %z
    %s0:bool = and.bool %ok_ps %ok_mem
    %s1:bool = and.bool %ok_fp %ok_pr
    %s2:bool = and.bool %ok_pr_eq %ok_adv
    %s3:bool = and.bool %ok_adv2 %ok_unm
    %s4:bool = and.bool %s0 %s1
    %s5:bool = and.bool %s2 %s3
    %s6:bool = and.bool %s4 %s5
    %sys_ok:bool = and.bool %s6 %ok_cl

    # 3. std/metal: device queries, lib/PSO split, NoCopy buffer, threadgroup reduction + 1-CB barrier + Blit + SharedEvent + IOQueue
    %err_p:i64 = stack.alloc 8 8
    %groups_p:i64 = stack.alloc.struct @mtl::MTLSize
    %tg_p:i64 = stack.alloc.struct @mtl::MTLSize
    %params_p:i64 = stack.alloc.struct @ScaleParams

    %dev:i64 = call @mtl::MTLCreateSystemDefaultDevice()
    %rec_ws:i64 = call @mtl::mtl_device_recommended_max_working_set(%dev)
    %unified:bool = call @mtl::mtl_device_has_unified_memory(%dev)
    %c1007:i64 = const.i64 1007
    %fam7:bool = call @mtl::mtl_device_supports_family(%dev, %c1007)
    %q:i64 = call @mtl::mtl_new_queue(%dev)

    %src_p:i64 = str.ptr @msl_src
    %lib:i64 = call @mtl::mtl_new_library_from_source(%dev, %src_p, %err_p)
    %fn1_p:i64 = str.ptr @fn_dot
    %fn2_p:i64 = str.ptr @fn_aff
    %pso_dot:i64 = call @mtl::mtl_new_pso_from_library(%dev, %lib, %fn1_p, %err_p)
    %pso_aff:i64 = call @mtl::mtl_new_pso_from_library(%dev, %lib, %fn2_p, %err_p)
    %simd_w:i64 = call @mtl::mtl_pso_simd_width(%pso_dot)
    %max_tg:i64 = call @mtl::mtl_pso_max_threads_per_tg(%pso_dot)

    # Zero-copy 16 KiB aligned CPU memory wrapped directly as MTLBuffer (NoCopy)
    %a_mem:i64 = call @sys::sys_aligned_alloc(%c16k, %c16k)
    %b_mem:i64 = call @sys::sys_aligned_alloc(%c16k, %c16k)
    %c256:i64 = const.i64 256
    br @fill_ab(%z)

  block @fill_ab(%i:i64)
    %done:bool = ge.i64 %i %c256
    cbr %done @run_gpu @fill_step

  block @fill_step
    %off:i64 = mul.i64 %i %c4
    %fi:f32 = f32.from_i64 %i
    %f_one:f32 = const.f32 1.0
    %va:f32 = add.f32 %fi %f_one
    %f_two:f32 = const.f32 2.0
    mem.store.f32 %a_mem %off %va
    mem.store.f32 %b_mem %off %f_two
    %ni:i64 = add.i64 %i %one
    br @fill_ab(%ni)

  block @run_gpu
    %buf_a:i64 = call @mtl::mtl_new_buffer_no_copy(%dev, %a_mem, %c16k, %z)
    %buf_b:i64 = call @mtl::mtl_new_buffer_no_copy(%dev, %b_mem, %c16k, %z)
    %len_a:i64 = call @mtl::mtl_buffer_length(%buf_a)
    %buf_part:i64 = call @mtl::mtl_new_buffer(%dev, %c16k, %z)
    %buf_out:i64 = call @mtl::mtl_new_buffer(%dev, %c16k, %z)
    %buf_copy:i64 = call @mtl::mtl_new_buffer(%dev, %c16k, %z)
    %cur_alloc:i64 = call @mtl::mtl_device_current_allocated_size(%dev)

    %ev:i64 = call @mtl::mtl_new_shared_event(%dev)
    %cb:i64 = call @mtl::mtl_command_buffer(%q)

    # Blit fill buf_copy with 0xAB before overwriting first 16 bytes later
    %blit0:i64 = call @mtl::mtl_blit_encoder(%cb)
    %c171:i64 = const.i64 171
    call.void @mtl::mtl_blit_fill_buffer(%blit0, %buf_copy, %z, %c16k, %c171)
    call.void @mtl::mtl_end_encoding(%blit0)

    # Single compute encoder: Kernel 1 (threadgroup shared mem dot of 256 elems) -> barrier -> Kernel 2 (setBytes affine)
    %enc:i64 = call @mtl::mtl_compute_encoder(%cb)
    call.void @mtl::mtl_set_pso(%enc, %pso_dot)
    call.void @mtl::mtl_set_buffer(%enc, %buf_a, %z, %z)
    call.void @mtl::mtl_set_buffer(%enc, %buf_b, %z, %one)
    call.void @mtl::mtl_set_buffer(%enc, %buf_part, %z, %two)
    %tg_mem_bytes:i64 = const.i64 1024
    call.void @mtl::mtl_set_threadgroup_memory(%enc, %tg_mem_bytes, %z)
    call.void @mtl::mtl_size_set(%groups_p, %one, %one, %one)
    call.void @mtl::mtl_size_set(%tg_p, %c256, %one, %one)
    call.void @mtl::mtl_dispatch_threadgroups(%enc, %groups_p, %tg_p)

    # Barrier inside same compute encoder (MTLBarrierScopeBuffers = 1)
    call.void @mtl::mtl_memory_barrier(%enc, %one)

    # Kernel 2: out[0] = partial[0] * 3.0 + 10.0  (sum(1..256)*2 = 65792 -> 65792*3 + 10 = 197386)
    %f3:f32 = const.f32 3.0
    %f10:f32 = const.f32 10.0
    field.store @ScaleParams.count %params_p %one
    field.store @ScaleParams.scale %params_p %f3
    field.store @ScaleParams.bias %params_p %f10
    %psz:i64 = struct.size @ScaleParams
    call.void @mtl::mtl_set_pso(%enc, %pso_aff)
    call.void @mtl::mtl_set_buffer(%enc, %buf_part, %z, %z)
    call.void @mtl::mtl_set_buffer(%enc, %buf_out, %z, %one)
    call.void @mtl::mtl_set_bytes(%enc, %params_p, %psz, %two)
    call.void @mtl::mtl_size_set(%groups_p, %one, %one, %one)
    call.void @mtl::mtl_size_set(%tg_p, %one, %one, %one)
    call.void @mtl::mtl_dispatch_threadgroups(%enc, %groups_p, %tg_p)
    call.void @mtl::mtl_end_encoding(%enc)

    # Blit copy 16 bytes from buf_out -> buf_copy
    %blit1:i64 = call @mtl::mtl_blit_encoder(%cb)
    %c16:i64 = const.i64 16
    call.void @mtl::mtl_blit_copy_buffer(%blit1, %buf_out, %z, %buf_copy, %z, %c16)
    call.void @mtl::mtl_end_encoding(%blit1)

    # Signal SharedEvent = 42, commit, wait via SharedEvent + waitUntilCompleted for GPU timings
    %c42:i64 = const.i64 42
    %c5000:i64 = const.i64 5000
    call.void @mtl::mtl_cb_signal_event(%cb, %ev, %c42)
    call.void @mtl::mtl_commit(%cb)
    %ev_waited:bool = call @mtl::mtl_shared_event_wait(%ev, %c42, %c5000)
    call.void @mtl::mtl_wait_completed(%cb)
    %ev_val1:i64 = call @mtl::mtl_shared_event_value(%ev)
    %gpu_t0:f64 = call @mtl::mtl_cb_gpu_start_time(%cb)
    %gpu_t1:f64 = call @mtl::mtl_cb_gpu_end_time(%cb)
    %ok_gpu_t:bool = ge.f64 %gpu_t1 %gpu_t0

    %p_copy:i64 = call @mtl::mtl_buffer_contents(%buf_copy)
    %got_f:f32 = mem.load.f32 %p_copy %z
    %got_i:i64 = f32.to_i64 %got_f
    %fill_byte:i64 = mem.load.u8 %p_copy %c16

    # 4. MTLIOCommandQueue: direct file -> GPU buffer load with SharedEvent = 99
    %io_q:i64 = call @mtl::mtl_new_io_queue(%dev, %z, %z, %err_p)
    %io_h:i64 = call @mtl::mtl_new_io_file_handle(%dev, %path_p, %err_p)
    %buf_io:i64 = call @mtl::mtl_new_buffer(%dev, %c16k, %z)
    %io_cb:i64 = call @mtl::mtl_io_command_buffer(%io_q)
    call.void @mtl::mtl_io_load_buffer(%io_cb, %buf_io, %z, %c16k, %io_h, %z)
    call.void @mtl::mtl_io_add_barrier(%io_cb)
    %c99:i64 = const.i64 99
    call.void @mtl::mtl_io_signal_event(%io_cb, %ev, %c99)
    call.void @mtl::mtl_io_commit(%io_cb)
    call.void @mtl::mtl_io_wait_completed(%io_cb)
    %io_st:i64 = call @mtl::mtl_io_status(%io_cb)
    %ev_val2:i64 = call @mtl::mtl_shared_event_value(%ev)
    %p_io:i64 = call @mtl::mtl_buffer_contents(%buf_io)
    %io_w0:i64 = mem.load.u32 %p_io %z
    %io_last:i64 = mem.load.u32 %p_io %c4092

    %ok_io_match:bool = eq.i64 %io_w0 %mm_w0
    %ok_io_last:bool = eq.i64 %io_last %mm_last
    %ok_rec:bool = gt.i64 %rec_ws %z
    %ok_alloc:bool = gt.i64 %cur_alloc %z
    %ok_len_a:bool = eq.i64 %len_a %c16k
    %ok_max_tg:bool = ge.i64 %max_tg %c256

    %b_math:i64 = select.i64 %math_ok %one %z
    %b_sys:i64 = select.i64 %sys_ok %one %z
    %b_uni:i64 = select.i64 %unified %one %z
    %b_fam:i64 = select.i64 %fam7 %one %z
    %b_rec:i64 = select.i64 %ok_rec %one %z
    %b_alloc:i64 = select.i64 %ok_alloc %one %z
    %b_lena:i64 = select.i64 %ok_len_a %one %z
    %b_maxtg:i64 = select.i64 %ok_max_tg %one %z
    %b_evw:i64 = select.i64 %ev_waited %one %z
    %b_gput:i64 = select.i64 %ok_gpu_t %one %z
    %b_iom:i64 = select.i64 %ok_io_match %one %z
    %b_iol:i64 = select.i64 %ok_io_last %one %z

    io.write_i64 %b_math
    io.write_str @sep
    io.write_i64 %b_sys
    io.write_str @sep
    io.write_i64 %b_uni
    io.write_str @sep
    io.write_i64 %b_fam
    io.write_str @sep
    io.write_i64 %b_rec
    io.write_str @sep
    io.write_i64 %b_alloc
    io.write_str @sep
    io.write_i64 %b_lena
    io.write_str @sep
    io.write_i64 %b_maxtg
    io.write_str @sep
    io.write_i64 %simd_w
    io.write_str @sep
    io.write_i64 %got_i
    io.write_str @sep
    io.write_i64 %fill_byte
    io.write_str @sep
    io.write_i64 %b_evw
    io.write_str @sep
    io.write_i64 %ev_val1
    io.write_str @sep
    io.write_i64 %b_gput
    io.write_str @sep
    io.write_i64 %io_st
    io.write_str @sep
    io.write_i64 %ev_val2
    io.write_str @sep
    io.write_i64 %b_iom
    io.write_str @sep
    io.write_i64 %b_iol
    io.write_nl

    # Cleanup
    call.void @objc::objc_release(%buf_io)
    call.void @objc::objc_release(%io_h)
    call.void @objc::objc_release(%io_q)
    call.void @objc::objc_release(%ev)
    call.void @objc::objc_release(%buf_copy)
    call.void @objc::objc_release(%buf_out)
    call.void @objc::objc_release(%buf_part)
    call.void @objc::objc_release(%buf_b)
    call.void @objc::objc_release(%buf_a)
    call.void @objc::objc_release(%pso_aff)
    call.void @objc::objc_release(%pso_dot)
    call.void @objc::objc_release(%lib)
    call.void @objc::objc_release(%q)
    call.void @objc::objc_release(%dev)
    call.void @sys::c_free(%b_mem)
    call.void @sys::c_free(%a_mem)
    call.void @objc::objc_autoreleasePoolPop(%pool)
    ret.i64 %z
end
"##;

    let src_path = dir.join("p32.linc");
    fs::write(&src_path, src).expect("write p32.linc");
    let prog = frontend::load_program_from_file(&src_path).expect("load p32.linc");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "p32 diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "p32 opt diags: {:?}", opt_rep.diagnostics);

    let expected = "1|1|1|1|1|1|1|1|32|197386|171|1|42|1|3|99|1|1\n";
    let arg_path = data_path.to_str().unwrap().to_string();

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile p32");
        let bin = dir.join(format!("p32_bin_{}", tag));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho p32");
        let (code, out, err) =
            run_native_binary_full(&bin, std::slice::from_ref(&arg_path), &[]).expect("run p32");
        assert_eq!(code, 0, "p32 exit != 0 ({}); stdout={} stderr={}", tag, out, err);
        assert_eq!(out, expected, "p32 output mismatch ({})", tag);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase33_std_appkit_widget_helpers_native() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_p33_appkit_widgets_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir p33");

    let src = r##"module p33_appkit_widgets

import "std/objc.linc" as objc
import "std/cg.linc" as cg
import "std/appkit.linc" as app

extern "/usr/lib/libobjc.A.dylib" fn @msg_ptr_bool(%recv:i64, %sel:i64, %a0:i64, %a1:bool) -> i64 as "_objc_msgSend"

const @win_title:str = "P33Widget"
const @lbl_text:str = "Clock"
const @mi_top:str = "Always On Top"
const @mi_quit:str = "Quit"
const @sel_order:str = "orderFront:"
const @key_q:str = "q"
const @sep:str = "|"

const @cls_nsgfxctx:str = "NSGraphicsContext"
const @sel_red:str = "redComponent"
const @sel_alpha:str = "alphaComponent"
const @sel_pt_size:str = "pointSize"
const @sel_is_movable_bg:str = "isMovableByWindowBackground"
const @sel_bg_color:str = "backgroundColor"
const @sel_font:str = "font"
const @sel_alignment:str = "alignment"
const @sel_text_color:str = "textColor"
const @sel_state:str = "state"
const @sel_num_items:str = "numberOfItems"
const @sel_menu:str = "menu"
const @sel_gc_with_cg:str = "graphicsContextWithCGContext:flipped:"
const @sel_save_gs:str = "saveGraphicsState"
const @sel_restore_gs:str = "restoreGraphicsState"
const @sel_set_curr_ctx:str = "setCurrentContext:"

fn @b2i(%b:bool) -> i64 eff[pure]
  block @entry
    %c1:i64 = const.i64 1
    %c0:i64 = const.i64 0
    %r:i64 = select.i64 %b %c1 %c0
    ret.i64 %r
end

fn @f64_pct(%v:f64) -> i64 eff[pure]
  block @entry
    %c100:f64 = const.f64 100.0
    %c05:f64 = const.f64 0.5
    %scaled:f64 = mul.f64 %v %c100
    %rounded:f64 = add.f64 %scaled %c05
    %i:i64 = f64.to_i64 %rounded
    ret.i64 %i
end

fn @main() -> i64 eff[io]
  block @entry
    %pool:i64 = call @objc::objc_autoreleasePoolPush()
    %z:i64 = const.i64 0
    %tbool:bool = const.bool true
    %fbool:bool = const.bool false

    # 1. NSColor & NSFont helpers before app_shared() (proves AppKit anchor works standalone)
    %r25:f64 = const.f64 0.25
    %g50:f64 = const.f64 0.50
    %b75:f64 = const.f64 0.75
    %a50:f64 = const.f64 0.50
    %c_srgb:i64 = call @app::app_color_srgb(%r25, %g50, %b75, %a50)
    %c_clear:i64 = call @app::app_color_clear()

    %s_red_p:i64 = str.ptr @sel_red
    %sel_red:i64 = call @objc::sel_registerName(%s_red_p)
    %s_alp_p:i64 = str.ptr @sel_alpha
    %sel_alp:i64 = call @objc::sel_registerName(%s_alp_p)
    %red_f:f64 = call @objc::objc_msg_f64_0(%c_srgb, %sel_red)
    %alp_f:f64 = call @objc::objc_msg_f64_0(%c_srgb, %sel_alp)
    %clr_a_f:f64 = call @objc::objc_msg_f64_0(%c_clear, %sel_alp)
    %red_pct:i64 = call @f64_pct(%red_f)
    %alp_pct:i64 = call @f64_pct(%alp_f)
    %clr_a_pct:i64 = call @f64_pct(%clr_a_f)

    %fs14:f64 = const.f64 14.0
    %fw30:f64 = const.f64 0.30
    %fs46:f64 = const.f64 46.0
    %fw40:f64 = const.f64 0.40
    %fs12:f64 = const.f64 12.0
    %fw00:f64 = const.f64 0.0
    %f_sys:i64 = call @app::app_font_system(%fs14, %fw30)
    %f_mdig:i64 = call @app::app_font_monospaced_digit(%fs46, %fw40)
    %f_mono:i64 = call @app::app_font_monospaced(%fs12, %fw00)

    %s_ps_p:i64 = str.ptr @sel_pt_size
    %sel_ps:i64 = call @objc::sel_registerName(%s_ps_p)
    %ps1_f:f64 = call @objc::objc_msg_f64_0(%f_sys, %sel_ps)
    %ps2_f:f64 = call @objc::objc_msg_f64_0(%f_mdig, %sel_ps)
    %ps3_f:f64 = call @objc::objc_msg_f64_0(%f_mono, %sel_ps)
    %ps1:i64 = f64.to_i64 %ps1_f
    %ps2:i64 = f64.to_i64 %ps2_f
    %ps3:i64 = f64.to_i64 %ps3_f

    # 2. Window movable-by-background & backgroundColor
    %app_obj:i64 = call @app::app_shared()
    %f0:f64 = const.f64 0.0
    %w164:f64 = const.f64 164.0
    %wt:i64 = str.ptr @win_title
    %win:i64 = call @app::app_create_window(%f0, %f0, %w164, %w164, %z, %wt)

    %s_mb_p:i64 = str.ptr @sel_is_movable_bg
    %sel_mb:i64 = call @objc::sel_registerName(%s_mb_p)
    call.void @app::app_window_set_movable_by_background(%win, %tbool)
    %mov_on:bool = call @objc::objc_msg_bool0(%win, %sel_mb)
    call.void @app::app_window_set_movable_by_background(%win, %fbool)
    %mov_off:bool = call @objc::objc_msg_bool0(%win, %sel_mb)

    call.void @app::app_window_set_background_color(%win, %c_srgb)
    %s_bg_p:i64 = str.ptr @sel_bg_color
    %got_bg:i64 = call @objc::objc_call0(%win, %s_bg_p)
    %bg_a_f:f64 = call @objc::objc_msg_f64_0(%got_bg, %sel_alp)
    %bg_a_pct:i64 = call @f64_pct(%bg_a_f)

    # 3. Control & TextField styling (font, alignment, textColor)
    %x8:f64 = const.f64 8.0
    %w120:f64 = const.f64 120.0
    %h24:f64 = const.f64 24.0
    %lt:i64 = str.ptr @lbl_text
    %lbl:i64 = call @app::app_label_create(%x8, %x8, %w120, %h24, %lt)
    call.void @app::app_control_set_font(%lbl, %f_mdig)
    %align_center:i64 = const.i64 1
    call.void @app::app_control_set_alignment(%lbl, %align_center)
    call.void @app::app_textfield_set_text_color(%lbl, %c_srgb)

    %s_fn_p:i64 = str.ptr @sel_font
    %got_font:i64 = call @objc::objc_call0(%lbl, %s_fn_p)
    %got_fps_f:f64 = call @objc::objc_msg_f64_0(%got_font, %sel_ps)
    %got_fps:i64 = f64.to_i64 %got_fps_f

    %s_al_p:i64 = str.ptr @sel_alignment
    %got_align:i64 = call @objc::objc_call0(%lbl, %s_al_p)

    %s_tc_p:i64 = str.ptr @sel_text_color
    %got_tc:i64 = call @objc::objc_call0(%lbl, %s_tc_p)
    %tc_r_f:f64 = call @objc::objc_msg_f64_0(%got_tc, %sel_red)
    %tc_r_pct:i64 = call @f64_pct(%tc_r_f)

    # 4. Context menu helpers & view setMenu:
    %menu:i64 = call @app::app_menu_create()
    %t_top:i64 = str.ptr @mi_top
    %act_ord:i64 = str.ptr @sel_order
    %mi1:i64 = call @app::app_menu_add_item(%menu, %t_top, %win, %act_ord, %z)
    %c1:i64 = const.i64 1
    call.void @app::app_menu_item_set_state(%mi1, %c1)
    call.void @app::app_menu_add_separator(%menu)
    %t_quit:i64 = str.ptr @mi_quit
    %kq:i64 = str.ptr @key_q
    %mi2:i64 = call @app::app_menu_add_item(%menu, %t_quit, %z, %z, %kq)

    %s_st_p:i64 = str.ptr @sel_state
    %got_state:i64 = call @objc::objc_call0(%mi1, %s_st_p)
    %s_ni_p:i64 = str.ptr @sel_num_items
    %got_nitems:i64 = call @objc::objc_call0(%menu, %s_ni_p)

    %cv:i64 = call @app::app_window_content_view(%win)
    call.void @app::app_view_set_menu(%cv, %menu)
    %s_mn_p:i64 = str.ptr @sel_menu
    %got_menu:i64 = call @objc::objc_call0(%cv, %s_mn_p)
    %menu_eq:bool = eq.i64 %got_menu %menu

    # 5. app_screen_frame (null-guard zero rect + live screen if present)
    %sf_null:i64 = stack.alloc.struct @cg::CGRect
    call.sret @cg::CGRect %sf_null @app::app_screen_frame(%z)
    %sf_nw:f64 = call @cg::cg_rect_width(%sf_null)
    %sf_nw_z:bool = eq.f64 %sf_nw %f0

    %scr:i64 = call @app::app_screen_main()
    %sf_live:i64 = stack.alloc.struct @cg::CGRect
    %has_scr:bool = ne.i64 %scr %z
    cbr %has_scr @chk_scr @scr_ok(%tbool)
  block @chk_scr
    call.sret @cg::CGRect %sf_live @app::app_screen_frame(%scr)
    %sw:f64 = call @cg::cg_rect_width(%sf_live)
    %sh:f64 = call @cg::cg_rect_height(%sf_live)
    %sw_pos:bool = gt.f64 %sw %f0
    %sh_pos:bool = gt.f64 %sh %f0
    %s_both:bool = and.bool %sw_pos %sh_pos
    br @scr_ok(%s_both)

  block @scr_ok(%scr_pass:bool)
    # 6. app_graphics_current_cgcontext (0 outside, exact CGContext inside pushed NSGraphicsContext)
    %cg_before:i64 = call @app::app_graphics_current_cgcontext()
    %cg_b_z:bool = eq.i64 %cg_before %z

    %cs:i64 = call @cg::CGColorSpaceCreateDeviceRGB()
    %c16:i64 = const.i64 16
    %c8:i64 = const.i64 8
    %c64:i64 = const.i64 64
    %binfo:i64 = const.i64 2
    %bm_ctx:i64 = call @cg::CGBitmapContextCreate(%z, %c16, %c16, %c8, %c64, %cs, %binfo)

    %cn_gc:i64 = str.ptr @cls_nsgfxctx
    %cls_gc:i64 = call @objc::objc_getClass(%cn_gc)
    %s_sgs:i64 = str.ptr @sel_save_gs
    call.void @objc::objc_call_void0(%cls_gc, %s_sgs)
    %s_wcg_p:i64 = str.ptr @sel_gc_with_cg
    %sel_wcg:i64 = call @objc::sel_registerName(%s_wcg_p)
    %ns_gc:i64 = call @msg_ptr_bool(%cls_gc, %sel_wcg, %bm_ctx, %fbool)
    %s_scc:i64 = str.ptr @sel_set_curr_ctx
    call.void @objc::objc_call_void1(%cls_gc, %s_scc, %ns_gc)

    %cg_inside:i64 = call @app::app_graphics_current_cgcontext()
    %cg_match:bool = eq.i64 %cg_inside %bm_ctx

    %s_rgs:i64 = str.ptr @sel_restore_gs
    call.void @objc::objc_call_void0(%cls_gc, %s_rgs)
    %cg_after:i64 = call @app::app_graphics_current_cgcontext()
    %cg_a_z:bool = eq.i64 %cg_after %z

    call.void @cg::CGContextRelease(%bm_ctx)
    call.void @cg::CGColorSpaceRelease(%cs)

    # 7. Null-guard safety checks (must not crash)
    call.void @app::app_window_set_movable_by_background(%z, %tbool)
    call.void @app::app_window_set_background_color(%z, %z)
    call.void @app::app_control_set_font(%z, %z)
    call.void @app::app_control_set_alignment(%z, %c1)
    call.void @app::app_textfield_set_text_color(%z, %z)
    %mi_nil:i64 = call @app::app_menu_add_item(%z, %z, %z, %z, %z)
    %mi_nil_z:bool = eq.i64 %mi_nil %z
    call.void @app::app_menu_add_separator(%z)
    call.void @app::app_menu_item_set_state(%z, %c1)
    call.void @app::app_view_set_menu(%z, %z)

    %i_mon:i64 = call @b2i(%mov_on)
    %i_moff:i64 = call @b2i(%mov_off)
    %i_meq:i64 = call @b2i(%menu_eq)
    %i_sfnz:i64 = call @b2i(%sf_nw_z)
    %i_scr:i64 = call @b2i(%scr_pass)
    %i_cgb:i64 = call @b2i(%cg_b_z)
    %i_cgm:i64 = call @b2i(%cg_match)
    %i_cga:i64 = call @b2i(%cg_a_z)
    %i_minz:i64 = call @b2i(%mi_nil_z)

    io.write_i64 %red_pct
    io.write_str @sep
    io.write_i64 %alp_pct
    io.write_str @sep
    io.write_i64 %clr_a_pct
    io.write_str @sep
    io.write_i64 %ps1
    io.write_str @sep
    io.write_i64 %ps2
    io.write_str @sep
    io.write_i64 %ps3
    io.write_str @sep
    io.write_i64 %i_mon
    io.write_str @sep
    io.write_i64 %i_moff
    io.write_str @sep
    io.write_i64 %bg_a_pct
    io.write_str @sep
    io.write_i64 %got_fps
    io.write_str @sep
    io.write_i64 %got_align
    io.write_str @sep
    io.write_i64 %tc_r_pct
    io.write_str @sep
    io.write_i64 %got_state
    io.write_str @sep
    io.write_i64 %got_nitems
    io.write_str @sep
    io.write_i64 %i_meq
    io.write_str @sep
    io.write_i64 %i_sfnz
    io.write_str @sep
    io.write_i64 %i_scr
    io.write_str @sep
    io.write_i64 %i_cgb
    io.write_str @sep
    io.write_i64 %i_cgm
    io.write_str @sep
    io.write_i64 %i_cga
    io.write_str @sep
    io.write_i64 %i_minz
    io.write_nl

    call.void @objc::objc_autoreleasePoolPop(%pool)
    ret.i64 %z
end
"##;

    let src_path = dir.join("p33.linc");
    fs::write(&src_path, src).expect("write p33.linc");
    let prog = frontend::load_program_from_file(&src_path).expect("load p33.linc");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "p33 diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "p33 opt diags: {:?}", opt_rep.diagnostics);

    let expected = "25|50|0|14|46|12|1|0|50|46|1|25|1|3|1|1|1|1|1|1|1\n";

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile p33");
        let bin = dir.join(format!("p33_bin_{}", tag));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho p33");
        let (code, out, err) =
            run_native_binary_full(&bin, &[], &[]).expect("run p33");
        assert_eq!(code, 0, "p33 exit != 0 ({}); stdout={} stderr={}", tag, out, err);
        assert_eq!(out, expected, "p33 output mismatch ({})", tag);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase34_webkit_dir_scheme_autoplay_and_appkit_sizing_native() {
    use std::os::unix::fs::symlink;

    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_p34_wk_app_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    let dir_a = dir.join("site_a");
    let dir_b = dir.join("site_b");
    fs::create_dir_all(&dir_a).expect("mkdir site_a");
    fs::create_dir_all(&dir_b).expect("mkdir site_b");

    let secret_outside = dir.join("outside_secret.txt");
    fs::write(&secret_outside, "TOP_SECRET").expect("write outside_secret");
    symlink(&secret_outside, dir_a.join("escape_link.txt")).expect("symlink outside_secret");

    // Populate site_a with index.html, ES module chain (mod.mjs -> sub.js), JSON, WASM, M4A, WOFF2, WEBP
    fs::write(
        dir_a.join("index.html"),
        r#"<!doctype html><html><head><meta charset="utf-8"></head><body><script type="module" src="/mod.mjs"></script></body></html>"#,
    )
    .expect("write site_a/index.html");
    fs::write(
        dir_a.join("sub.js"),
        "export const TAG = 'esm_ok';\n",
    )
    .expect("write site_a/sub.js");
    fs::write(
        dir_a.join("data.json"),
        r#"{"tiles":136}"#,
    )
    .expect("write site_a/data.json");
    fs::write(dir_a.join("mod.wasm"), [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
        .expect("write site_a/mod.wasm");
    fs::write(dir_a.join("clip.m4a"), b"m4a").expect("write site_a/clip.m4a");
    fs::write(dir_a.join("ui.woff2"), b"w2").expect("write site_a/ui.woff2");
    fs::write(dir_a.join("tile.webp"), b"wp").expect("write site_a/tile.webp");
    fs::write(dir_a.join("foo..bar.txt"), b"dots").expect("write site_a/foo..bar.txt");

    // Populate site_b on a second custom scheme to prove per-handler associated-object root isolation
    fs::write(dir_b.join("info.json"), r#"{"room":"east"}"#).expect("write site_b/info.json");

    fs::write(
        dir_a.join("mod.mjs"),
        r#"import { TAG } from './sub.js';
async function checkStatus(url) {
  try {
    const r = await fetch(url);
    return String(r.status);
  } catch (_) {
    return 'ERR';
  }
}
(async () => {
  try {
    const rJson = await fetch('/data.json');
    const j = await rJson.json();
    const ctJson = rJson.headers.get('content-type') || '';
    const cors = rJson.headers.get('access-control-allow-origin') || '';
    const cc = rJson.headers.get('cache-control') || '';
    const rWasm = await fetch('/mod.wasm');
    const rM4a = await fetch('/clip.m4a');
    const rWoff = await fetch('/ui.woff2');
    const rWebp = await fetch('/tile.webp');
    const rSiteB = await fetch('lincb://peer/info.json');
    const jB = await rSiteB.json();
    const st404 = await checkStatus('/no_such_file.png');
    const stSym = await checkStatus('/escape_link.txt');
    const stDot = await checkStatus('/foo..bar.txt');
    const report = [
      TAG,
      j.tiles,
      ctJson,
      cors,
      cc,
      rWasm.headers.get('content-type'),
      rM4a.headers.get('content-type'),
      rWoff.headers.get('content-type'),
      rWebp.headers.get('content-type'),
      jB.room,
      st404,
      stSym,
      stDot,
    ].join('|');
    window.webkit.messageHandlers.probe.postMessage(report);
  } catch (e) {
    window.webkit.messageHandlers.probe.postMessage('JS_EXC:' + String(e));
  }
})();
"#,
    )
    .expect("write site_a/mod.mjs");

    let src = format!(
        r#"module p34_wk_app_test

import "std/appkit.linc" as app
import "std/cg.linc" as cg
import "std/objc.linc" as objc
import "std/sys.linc" as sys
import "std/webkit.linc" as wk

static @g_done:bytes[8]
static @g_msg_buf:bytes[512]
static @g_msg_len:bytes[8]

const @dir_a:str = "{}"
const @dir_b:str = "{}"
const @sch_http:str = "http"
const @sch_a:str = "linca"
const @sch_b:str = "lincb"
const @boot_url:str = "linca://app/"
const @handler_cls:str = "P34ProbeMsgHandler"
const @handler_name:str = "probe"
const @win_title:str = "P34Offscreen"
const @cls_nsrunloop:str = "NSRunLoop"
const @cls_nsdate:str = "NSDate"
const @sel_curr_rl:str = "currentRunLoop"
const @sel_date_since_now:str = "dateWithTimeIntervalSinceNow:"
const @sel_run_until:str = "runUntilDate:"
const @sel_media_types:str = "mediaTypesRequiringUserActionForPlayback"
const @sel_min_size:str = "minSize"
const @sel_autoresizing:str = "autoresizingMask"
const @sel_alloc:str = "alloc"
const @sel_init:str = "init"
const @sep:str = "|"

extern "/usr/lib/libobjc.A.dylib" fn @msg_ret_size(%recv:i64, %sel:i64) -> val(@cg::CGSize) as "_objc_msgSend"

fn @b2i(%b:bool) -> i64 eff[pure]
  block @entry
    %c1:i64 = const.i64 1
    %c0:i64 = const.i64 0
    %r:i64 = select.i64 %b %c1 %c0
    ret.i64 %r
end

fn @on_script_msg(%self:i64, %cmd:i64, %ucc:i64, %msg:i64) -> void eff[io]
  block @entry
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %cap:i64 = const.i64 511
    %u8:i64 = call @wk::wk_message_body_utf8(%msg)
    %ok:bool = ne.i64 %u8 %z
    cbr %ok @copy @mark_done
  block @copy
    %n0:i64 = mem.cstr_len %u8
    %gt:bool = gt.i64 %n0 %cap
    %n:i64 = select.i64 %gt %cap %n0
    %dst:i64 = static.ptr @g_msg_buf
    %mc:i64 = call @sys::c_memcpy(%dst, %u8, %n)
    mem.store.u8 %dst %n %z
    %lp:i64 = static.ptr @g_msg_len
    mem.store.i64 %lp %z %n
    br @mark_done
  block @mark_done
    %dp:i64 = static.ptr @g_done
    mem.store.i64 %dp %z %c1
    ret.void
end

fn @main() -> i64 eff[io]
  block @entry
    %frame:i64 = stack.alloc.struct @cg::CGRect
    %got_min:i64 = stack.alloc.struct @cg::CGSize
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %c15:i64 = const.i64 15
    %c18:i64 = const.i64 18
    %c400:i64 = const.i64 400
    %f0:f64 = const.f64 0.0
    %fw:f64 = const.f64 800.0
    %fh:f64 = const.f64 600.0
    %min_w:f64 = const.f64 980.0
    %min_h:f64 = const.f64 680.0
    %dt:f64 = const.f64 0.01

    %pool:i64 = call @objc::objc_autoreleasePoolPush()
    %app_obj:i64 = call @app::app_shared()

    # Null-guard smoke checks
    %da_p:i64 = str.ptr @dir_a
    %db_p:i64 = str.ptr @dir_b
    %sa_p:i64 = str.ptr @sch_a
    %sb_p:i64 = str.ptr @sch_b
    %sh_p:i64 = str.ptr @sch_http
    %ng1:bool = call @wk::wk_config_set_dir_scheme_handler(%z, %sa_p, %da_p)
    call.void @wk::wk_config_allow_media_autoplay(%z)
    %ng2:i64 = call @wk::wk_load_url(%z, %sa_p)
    call.void @app::app_window_set_min_size(%z, %min_w, %min_h)
    call.void @app::app_view_set_autoresizing(%z, %c18)

    %cfg:i64 = call @wk::wk_config_create()
    # Builtin scheme ("http") must return false without throwing
    %ok_http:bool = call @wk::wk_config_set_dir_scheme_handler(%cfg, %sh_p, %da_p)
    # Register two distinct schemes on the same config
    %ok_a:bool = call @wk::wk_config_set_dir_scheme_handler(%cfg, %sa_p, %da_p)
    # Duplicate scheme registration on same config must return false without throwing
    %ok_dup:bool = call @wk::wk_config_set_dir_scheme_handler(%cfg, %sa_p, %da_p)
    %ok_b:bool = call @wk::wk_config_set_dir_scheme_handler(%cfg, %sb_p, %db_p)

    call.void @wk::wk_config_allow_media_autoplay(%cfg)
    %smt_p:i64 = str.ptr @sel_media_types
    %media_types:i64 = call @objc::objc_call0(%cfg, %smt_p)

    # Register script message handler for async completion
    %hcls_p:i64 = str.ptr @handler_cls
    %imp_msg:i64 = fn.ptr @on_script_msg
    %hcls:i64 = call @wk::wk_register_script_handler_class(%hcls_p, %imp_msg)
    %hobj:i64 = call @objc::objc_alloc_init(%hcls_p)
    %hname_p:i64 = str.ptr @handler_name
    call.void @wk::wk_config_add_script_handler(%cfg, %hobj, %hname_p)

    # Offscreen NSWindow (never ordered front or activated -> zero user focus steal)
    %wt_p:i64 = str.ptr @win_title
    %win:i64 = call @app::app_create_window(%f0, %f0, %fw, %fh, %c15, %wt_p)
    call.void @app::app_window_set_min_size(%win, %min_w, %min_h)
    %sms_p:i64 = str.ptr @sel_min_size
    %sel_ms:i64 = call @objc::sel_registerName(%sms_p)
    call.sret @cg::CGSize %got_min @msg_ret_size(%win, %sel_ms)
    %gw:f64 = field.load @cg::CGSize.width %got_min
    %gh:f64 = field.load @cg::CGSize.height %got_min
    %gw_i:i64 = f64.to_i64 %gw
    %gh_i:i64 = f64.to_i64 %gh

    call.void @cg::cg_rect_set(%frame, %f0, %f0, %fw, %fh)
    %wv:i64 = call @wk::wk_webview_create(%cfg, %frame)
    call.void @app::app_view_set_autoresizing(%wv, %c18)
    %sar_p:i64 = str.ptr @sel_autoresizing
    %got_mask:i64 = call @objc::objc_call0(%wv, %sar_p)

    call.void @app::app_window_set_content_view(%win, %wv)
    %bu_p:i64 = str.ptr @boot_url
    %nav:i64 = call @wk::wk_load_url(%wv, %bu_p)
    %nav_ok:bool = ne.i64 %nav %z

    %crl_p:i64 = str.ptr @cls_nsrunloop
    %cls_rl:i64 = call @objc::objc_getClass(%crl_p)
    %scrl_p:i64 = str.ptr @sel_curr_rl
    %rl:i64 = call @objc::objc_call0(%cls_rl, %scrl_p)
    %cdt_p:i64 = str.ptr @cls_nsdate
    %cls_dt:i64 = call @objc::objc_getClass(%cdt_p)
    %sds_p:i64 = str.ptr @sel_date_since_now
    %sel_ds:i64 = call @objc::sel_registerName(%sds_p)
    %sru_p:i64 = str.ptr @sel_run_until
    %dp:i64 = static.ptr @g_done
    br @spin(%z)

  block @spin(%iter:i64)
    %done_v:i64 = mem.load.i64 %dp %z
    %is_done:bool = ne.i64 %done_v %z
    cbr %is_done @finish @chk_timeout(%iter)
  block @chk_timeout(%it:i64)
    %timed_out:bool = ge.i64 %it %c400
    cbr %timed_out @finish @pump(%it)
  block @pump(%it2:i64)
    %step_pool:i64 = call @objc::objc_autoreleasePoolPush()
    %until:i64 = call @objc::objc_msg_f64_1(%cls_dt, %sel_ds, %dt)
    call.void @objc::objc_call_void1(%rl, %sru_p, %until)
    call.void @objc::objc_autoreleasePoolPop(%step_pool)
    %nit:i64 = add.i64 %it2 %c1
    br @spin(%nit)

  block @finish
    %i_ng1:i64 = call @b2i(%ng1)
    %i_http:i64 = call @b2i(%ok_http)
    %i_a:i64 = call @b2i(%ok_a)
    %i_dup:i64 = call @b2i(%ok_dup)
    %i_b:i64 = call @b2i(%ok_b)
    %i_nav:i64 = call @b2i(%nav_ok)

    io.write_i64 %i_ng1
    io.write_str @sep
    io.write_i64 %ng2
    io.write_str @sep
    io.write_i64 %i_http
    io.write_str @sep
    io.write_i64 %i_a
    io.write_str @sep
    io.write_i64 %i_dup
    io.write_str @sep
    io.write_i64 %i_b
    io.write_str @sep
    io.write_i64 %media_types
    io.write_str @sep
    io.write_i64 %gw_i
    io.write_str @sep
    io.write_i64 %gh_i
    io.write_str @sep
    io.write_i64 %got_mask
    io.write_str @sep
    io.write_i64 %i_nav
    io.write_nl

    %mp:i64 = static.ptr @g_msg_buf
    %lp:i64 = static.ptr @g_msg_len
    %mlen:i64 = mem.load.i64 %lp %z
    io.write_buf %mp %mlen
    io.write_nl

    call.void @objc::objc_autoreleasePoolPop(%pool)
    ret.i64 %z
end
"#,
        dir_a.display(),
        dir_b.display()
    );

    let src_path = dir.join("p34.linc");
    fs::write(&src_path, &src).expect("write p34.linc");
    let prog = frontend::load_program_from_file(&src_path).expect("load p34.linc");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "p34 diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "p34 opt diags: {:?}", opt_rep.diagnostics);

    let expected = concat!(
        "0|0|0|1|0|1|0|980|680|18|1\n",
        "esm_ok|136|application/json; charset=utf-8|*|no-cache|application/wasm|audio/mp4|font/woff2|image/webp|east|404|403|403\n"
    );

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile p34");
        let bin = dir.join(format!("p34_bin_{}", tag));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho p34");
        let (code, out, err) =
            run_native_binary_full(&bin, &[], &[]).expect("run p34");
        assert_eq!(code, 0, "p34 exit != 0 ({}); stdout={} stderr={}", tag, out, err);
        assert_eq!(out, expected, "p34 output mismatch ({})", tag);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_webkit_navigation_history_delegate_and_appkit_target_action() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_wk_nav_ta_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    let site_dir = dir.join("site");
    fs::create_dir_all(&site_dir).expect("mkdir site");

    fs::write(
        site_dir.join("page1.html"),
        "<!doctype html><html><head><title>Page One</title></head><body><h1>One</h1></body></html>",
    )
    .expect("write page1.html");
    fs::write(
        site_dir.join("page2.html"),
        "<!doctype html><html><head><title>Page Two</title></head><body><h1>Two</h1></body></html>",
    )
    .expect("write page2.html");

    let src = format!(
        r#"module wk_nav_ta_test

import "std/appkit.linc" as app
import "std/cg.linc" as cg
import "std/objc.linc" as objc
import "std/webkit.linc" as wk

static @g_nav_counts:bytes[40]
static @g_submit_cnt:bytes[8]

const @site_dir:str = "{}"
const @sch_nav:str = "lincnav"
const @url1:str = "lincnav://app/page1.html"
const @url2:str = "lincnav://app/page2.html"
const @del_cls:str = "LincNavTestDelegate"
const @tgt_cls:str = "LincNavTestSubmitTarget"
const @cls_nsobject:str = "NSObject"
const @sel_on_submit:str = "onSubmit:"
const @enc_submit:str = "v@:@"
const @sel_target:str = "target"
const @sel_action:str = "action"
const @sel_send_action:str = "sendAction:to:"
const @win_title:str = "NavOffscreen"
const @tf_init:str = "initial"
const @cls_nsrunloop:str = "NSRunLoop"
const @cls_nsdate:str = "NSDate"
const @sel_curr_rl:str = "currentRunLoop"
const @sel_date_since_now:str = "dateWithTimeIntervalSinceNow:"
const @sel_run_until:str = "runUntilDate:"
const @sep:str = "|"
const @nil_str:str = "<nil>"

fn @b2i(%b:bool) -> i64 eff[pure]
  block @entry
    %c1:i64 = const.i64 1
    %c0:i64 = const.i64 0
    %r:i64 = select.i64 %b %c1 %c0
    ret.i64 %r
end

fn @write_cstr(%p:i64) -> void eff[io]
  block @entry
    %z:i64 = const.i64 0
    %ok:bool = ne.i64 %p %z
    cbr %ok @emit @emit_nil
  block @emit
    %n:i64 = mem.cstr_len %p
    io.write_buf %p %n
    ret.void
  block @emit_nil
    io.write_str @nil_str
    ret.void
end

fn @bump_nav(%off:i64) -> void eff[io]
  block @entry
    %c1:i64 = const.i64 1
    %base:i64 = static.ptr @g_nav_counts
    %cur:i64 = mem.load.i64 %base %off
    %nxt:i64 = add.i64 %cur %c1
    mem.store.i64 %base %off %nxt
    ret.void
end

fn @on_did_start(%self:i64, %cmd:i64, %wv:i64, %nav:i64) -> void eff[io]
  block @entry
    %off:i64 = const.i64 0
    call.void @bump_nav(%off)
    ret.void
end

fn @on_did_commit(%self:i64, %cmd:i64, %wv:i64, %nav:i64) -> void eff[io]
  block @entry
    %off:i64 = const.i64 8
    call.void @bump_nav(%off)
    ret.void
end

fn @on_did_finish(%self:i64, %cmd:i64, %wv:i64, %nav:i64) -> void eff[io]
  block @entry
    %off:i64 = const.i64 16
    call.void @bump_nav(%off)
    ret.void
end

fn @on_did_fail_prov(%self:i64, %cmd:i64, %wv:i64, %nav:i64, %err:i64) -> void eff[io]
  block @entry
    %off:i64 = const.i64 24
    call.void @bump_nav(%off)
    ret.void
end

fn @on_did_fail(%self:i64, %cmd:i64, %wv:i64, %nav:i64, %err:i64) -> void eff[io]
  block @entry
    %off:i64 = const.i64 32
    call.void @bump_nav(%off)
    ret.void
end

fn @on_submit(%self:i64, %cmd:i64, %sender:i64) -> void eff[io]
  block @entry
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %p:i64 = static.ptr @g_submit_cnt
    %cur:i64 = mem.load.i64 %p %z
    %nxt:i64 = add.i64 %cur %c1
    mem.store.i64 %p %z %nxt
    ret.void
end

fn @pump_until_finish(%rl:i64, %cls_dt:i64, %sel_ds:i64, %target_fin:i64) -> void eff[io]
  block @entry
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %c16:i64 = const.i64 16
    %c400:i64 = const.i64 400
    %dt:f64 = const.f64 0.01
    %sru_p:i64 = str.ptr @sel_run_until
    %base:i64 = static.ptr @g_nav_counts
    br @spin(%z)
  block @spin(%it:i64)
    %fin:i64 = mem.load.i64 %base %c16
    %reached:bool = ge.i64 %fin %target_fin
    cbr %reached @done @chk_to(%it)
  block @chk_to(%it1:i64)
    %to:bool = ge.i64 %it1 %c400
    cbr %to @done @step(%it1)
  block @step(%it2:i64)
    %sp:i64 = call @objc::objc_autoreleasePoolPush()
    %until:i64 = call @objc::objc_msg_f64_1(%cls_dt, %sel_ds, %dt)
    call.void @objc::objc_call_void1(%rl, %sru_p, %until)
    call.void @objc::objc_autoreleasePoolPop(%sp)
    %nit:i64 = add.i64 %it2 %c1
    br @spin(%nit)
  block @done
    ret.void
end

fn @main() -> i64 eff[io]
  block @entry
    %frame:i64 = stack.alloc.struct @cg::CGRect
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %c2:i64 = const.i64 2
    %c3:i64 = const.i64 3
    %c4:i64 = const.i64 4
    %c5:i64 = const.i64 5
    %c6:i64 = const.i64 6
    %c8:i64 = const.i64 8
    %c15:i64 = const.i64 15
    %c16:i64 = const.i64 16
    %f0:f64 = const.f64 0.0
    %fw:f64 = const.f64 640.0
    %fh:f64 = const.f64 480.0
    %tw:f64 = const.f64 200.0
    %th:f64 = const.f64 24.0

    %pool:i64 = call @objc::objc_autoreleasePoolPush()
    %app_obj:i64 = call @app::app_shared()

    # 1. Null-guard smoke checks
    call.void @app::app_control_set_target_action(%z, %z, %z)
    %ng_cb:bool = call @wk::wk_can_go_back(%z)
    %ng_cf:bool = call @wk::wk_can_go_forward(%z)
    %ng_il:bool = call @wk::wk_is_loading(%z)
    %ng_gb:i64 = call @wk::wk_go_back(%z)
    %ng_gf:i64 = call @wk::wk_go_forward(%z)
    %ng_rl:i64 = call @wk::wk_reload(%z)
    call.void @wk::wk_stop_loading(%z)
    %ng_url:i64 = call @wk::wk_url_utf8(%z)
    %ng_ttl:i64 = call @wk::wk_title_utf8(%z)
    %ng_bfl:i64 = call @wk::wk_back_forward_list(%z)
    %ng_bl:i64 = call @wk::wk_bf_back_list(%z)
    %ng_fl:i64 = call @wk::wk_bf_forward_list(%z)
    %ng_ci:i64 = call @wk::wk_bf_current_item(%z)
    %ng_iu:i64 = call @wk::wk_bf_item_url_utf8(%z)
    %ng_it:i64 = call @wk::wk_bf_item_title_utf8(%z)
    %ng_gi:i64 = call @wk::wk_go_to_bf_item(%z, %z)
    call.void @wk::wk_webview_set_navigation_delegate(%z, %z)

    # 2. AppKit app_control_set_target_action on NSTextField
    %sup_p:i64 = str.ptr @cls_nsobject
    %sup:i64 = call @objc::objc_getClass(%sup_p)
    %tc_p:i64 = str.ptr @tgt_cls
    %tcls:i64 = call @objc::objc_allocateClassPair(%sup, %tc_p, %z)
    %act_cstr:i64 = str.ptr @sel_on_submit
    %act_sel:i64 = call @objc::sel_registerName(%act_cstr)
    %imp_sub:i64 = fn.ptr @on_submit
    %enc_sub:i64 = str.ptr @enc_submit
    %added_sub:bool = call @objc::class_addMethod(%tcls, %act_sel, %imp_sub, %enc_sub)
    call.void @objc::objc_registerClassPair(%tcls)
    %tgt_obj:i64 = call @objc::objc_alloc_init(%tc_p)

    %tfi_p:i64 = str.ptr @tf_init
    %tf:i64 = call @app::app_textfield_create(%f0, %f0, %tw, %th, %tfi_p)
    call.void @app::app_control_set_target_action(%tf, %tgt_obj, %act_cstr)
    %st_p:i64 = str.ptr @sel_target
    %got_tgt:i64 = call @objc::objc_call0(%tf, %st_p)
    %sa_p:i64 = str.ptr @sel_action
    %got_act:i64 = call @objc::objc_call0(%tf, %sa_p)
    %tgt_eq:bool = eq.i64 %got_tgt %tgt_obj
    %act_eq:bool = eq.i64 %got_act %act_sel

    %ssa_p:i64 = str.ptr @sel_send_action
    %sel_ssa:i64 = call @objc::sel_registerName(%ssa_p)
    %sent:bool = call @objc::objc_msg_bool2(%tf, %sel_ssa, %got_act, %got_tgt)
    %sc_p:i64 = static.ptr @g_submit_cnt
    %sub_cnt:i64 = mem.load.i64 %sc_p %z

    # Clear target/action via 0, 0
    call.void @app::app_control_set_target_action(%tf, %z, %z)
    %clr_tgt:i64 = call @objc::objc_call0(%tf, %st_p)
    %clr_act:i64 = call @objc::objc_call0(%tf, %sa_p)
    %clr_ok1:bool = eq.i64 %clr_tgt %z
    %clr_ok2:bool = eq.i64 %clr_act %z
    %clr_ok:bool = and.bool %clr_ok1 %clr_ok2

    # 3. WebKit navigation, backForwardList, and WKNavigationDelegate
    %cfg:i64 = call @wk::wk_config_create()
    %sch_p:i64 = str.ptr @sch_nav
    %dir_p:i64 = str.ptr @site_dir
    %sch_ok:bool = call @wk::wk_config_set_dir_scheme_handler(%cfg, %sch_p, %dir_p)

    %dc_p:i64 = str.ptr @del_cls
    %imp_st:i64 = fn.ptr @on_did_start
    %imp_cm:i64 = fn.ptr @on_did_commit
    %imp_fn:i64 = fn.ptr @on_did_finish
    %imp_fp:i64 = fn.ptr @on_did_fail_prov
    %imp_fl:i64 = fn.ptr @on_did_fail
    %dcls:i64 = call @wk::wk_register_navigation_delegate_class(%dc_p, %imp_st, %imp_cm, %imp_fn, %imp_fp, %imp_fl)
    %dobj:i64 = call @objc::objc_alloc_init(%dc_p)

    %wt_p:i64 = str.ptr @win_title
    %win:i64 = call @app::app_create_window(%f0, %f0, %fw, %fh, %c15, %wt_p)
    call.void @cg::cg_rect_set(%frame, %f0, %f0, %fw, %fh)
    %wv:i64 = call @wk::wk_webview_create(%cfg, %frame)
    call.void @wk::wk_webview_set_navigation_delegate(%wv, %dobj)
    call.void @app::app_window_set_content_view(%win, %wv)

    %crl_p:i64 = str.ptr @cls_nsrunloop
    %cls_rl:i64 = call @objc::objc_getClass(%crl_p)
    %scrl_p:i64 = str.ptr @sel_curr_rl
    %rl:i64 = call @objc::objc_call0(%cls_rl, %scrl_p)
    %cdt_p:i64 = str.ptr @cls_nsdate
    %cls_dt:i64 = call @objc::objc_getClass(%cdt_p)
    %sds_p:i64 = str.ptr @sel_date_since_now
    %sel_ds:i64 = call @objc::sel_registerName(%sds_p)

    # Step A: load page1
    %u1_p:i64 = str.ptr @url1
    %nav1:i64 = call @wk::wk_load_url(%wv, %u1_p)
    call.void @pump_until_finish(%rl, %cls_dt, %sel_ds, %c1)
    %cb1:bool = call @wk::wk_can_go_back(%wv)
    %cf1:bool = call @wk::wk_can_go_forward(%wv)
    %cur_u1:i64 = call @wk::wk_url_utf8(%wv)
    %cur_t1:i64 = call @wk::wk_title_utf8(%wv)

    # Step B: load page2
    %u2_p:i64 = str.ptr @url2
    %nav2:i64 = call @wk::wk_load_url(%wv, %u2_p)
    call.void @pump_until_finish(%rl, %cls_dt, %sel_ds, %c2)
    %cb2:bool = call @wk::wk_can_go_back(%wv)
    %cf2:bool = call @wk::wk_can_go_forward(%wv)
    %cur_u2:i64 = call @wk::wk_url_utf8(%wv)
    %cur_t2:i64 = call @wk::wk_title_utf8(%wv)

    %bfl:i64 = call @wk::wk_back_forward_list(%wv)
    %bl2:i64 = call @wk::wk_bf_back_list(%bfl)
    %fl2:i64 = call @wk::wk_bf_forward_list(%bfl)
    %bl2_n:i64 = call @objc::objc_arr_count(%bl2)
    %fl2_n:i64 = call @objc::objc_arr_count(%fl2)
    %b_item0:i64 = call @objc::objc_arr_get(%bl2, %z)
    %b_item0_u:i64 = call @wk::wk_bf_item_url_utf8(%b_item0)
    %b_item0_t:i64 = call @wk::wk_bf_item_title_utf8(%b_item0)
    %cur_it2:i64 = call @wk::wk_bf_current_item(%bfl)
    %cur_it2_u:i64 = call @wk::wk_bf_item_url_utf8(%cur_it2)

    # Step C: goBack -> page1
    %nav3:i64 = call @wk::wk_go_back(%wv)
    call.void @pump_until_finish(%rl, %cls_dt, %sel_ds, %c3)
    %cb3:bool = call @wk::wk_can_go_back(%wv)
    %cf3:bool = call @wk::wk_can_go_forward(%wv)
    %cur_u3:i64 = call @wk::wk_url_utf8(%wv)
    %fl3:i64 = call @wk::wk_bf_forward_list(%bfl)
    %fl3_n:i64 = call @objc::objc_arr_count(%fl3)

    # Step D: goForward -> page2
    %nav4:i64 = call @wk::wk_go_forward(%wv)
    call.void @pump_until_finish(%rl, %cls_dt, %sel_ds, %c4)
    %cb4:bool = call @wk::wk_can_go_back(%wv)
    %cf4:bool = call @wk::wk_can_go_forward(%wv)
    %cur_u4:i64 = call @wk::wk_url_utf8(%wv)

    # Step E: goToBackForwardListItem -> backList[0] (page1)
    %bl4:i64 = call @wk::wk_bf_back_list(%bfl)
    %target_it:i64 = call @objc::objc_arr_get(%bl4, %z)
    %nav5:i64 = call @wk::wk_go_to_bf_item(%wv, %target_it)
    call.void @pump_until_finish(%rl, %cls_dt, %sel_ds, %c5)
    %cur_u5:i64 = call @wk::wk_url_utf8(%wv)

    # Step F: reload -> page1
    %nav6:i64 = call @wk::wk_reload(%wv)
    call.void @pump_until_finish(%rl, %cls_dt, %sel_ds, %c6)
    %cur_u6:i64 = call @wk::wk_url_utf8(%wv)
    %is_load_end:bool = call @wk::wk_is_loading(%wv)

    %nc_p:i64 = static.ptr @g_nav_counts
    %n_start:i64 = mem.load.i64 %nc_p %z
    %n_commit:i64 = mem.load.i64 %nc_p %c8
    %n_finish:i64 = mem.load.i64 %nc_p %c16

    # Line 1: null guards + target/action results
    %i_ng_cb:i64 = call @b2i(%ng_cb)
    %i_ng_cf:i64 = call @b2i(%ng_cf)
    %i_ng_il:i64 = call @b2i(%ng_il)
    %i_teq:i64 = call @b2i(%tgt_eq)
    %i_aeq:i64 = call @b2i(%act_eq)
    %i_sent:i64 = call @b2i(%sent)
    %i_clr:i64 = call @b2i(%clr_ok)
    %i_sch:i64 = call @b2i(%sch_ok)

    io.write_i64 %i_ng_cb
    io.write_str @sep
    io.write_i64 %i_ng_cf
    io.write_str @sep
    io.write_i64 %i_ng_il
    io.write_str @sep
    io.write_i64 %ng_gb
    io.write_str @sep
    io.write_i64 %ng_gf
    io.write_str @sep
    io.write_i64 %ng_rl
    io.write_str @sep
    io.write_i64 %ng_url
    io.write_str @sep
    io.write_i64 %ng_ttl
    io.write_str @sep
    io.write_i64 %ng_bfl
    io.write_str @sep
    io.write_i64 %ng_bl
    io.write_str @sep
    io.write_i64 %ng_fl
    io.write_str @sep
    io.write_i64 %ng_ci
    io.write_str @sep
    io.write_i64 %ng_iu
    io.write_str @sep
    io.write_i64 %ng_it
    io.write_str @sep
    io.write_i64 %ng_gi
    io.write_str @sep
    io.write_i64 %i_teq
    io.write_str @sep
    io.write_i64 %i_aeq
    io.write_str @sep
    io.write_i64 %i_sent
    io.write_str @sep
    io.write_i64 %sub_cnt
    io.write_str @sep
    io.write_i64 %i_clr
    io.write_str @sep
    io.write_i64 %i_sch
    io.write_nl

    # Line 2: Step A & B navigation state & backForwardList
    %i_cb1:i64 = call @b2i(%cb1)
    %i_cf1:i64 = call @b2i(%cf1)
    %i_cb2:i64 = call @b2i(%cb2)
    %i_cf2:i64 = call @b2i(%cf2)
    io.write_i64 %i_cb1
    io.write_str @sep
    io.write_i64 %i_cf1
    io.write_str @sep
    call.void @write_cstr(%cur_u1)
    io.write_str @sep
    call.void @write_cstr(%cur_t1)
    io.write_str @sep
    io.write_i64 %i_cb2
    io.write_str @sep
    io.write_i64 %i_cf2
    io.write_str @sep
    call.void @write_cstr(%cur_u2)
    io.write_str @sep
    call.void @write_cstr(%cur_t2)
    io.write_str @sep
    io.write_i64 %bl2_n
    io.write_str @sep
    io.write_i64 %fl2_n
    io.write_str @sep
    call.void @write_cstr(%b_item0_u)
    io.write_str @sep
    call.void @write_cstr(%b_item0_t)
    io.write_str @sep
    call.void @write_cstr(%cur_it2_u)
    io.write_nl

    # Line 3: Step C, D, E, F & delegate counters
    %i_cb3:i64 = call @b2i(%cb3)
    %i_cf3:i64 = call @b2i(%cf3)
    %i_cb4:i64 = call @b2i(%cb4)
    %i_cf4:i64 = call @b2i(%cf4)
    %i_le:i64 = call @b2i(%is_load_end)
    %s_ok:bool = ge.i64 %n_start %c6
    %c_ok:bool = ge.i64 %n_commit %c6
    %i_sok:i64 = call @b2i(%s_ok)
    %i_cok:i64 = call @b2i(%c_ok)
    io.write_i64 %i_cb3
    io.write_str @sep
    io.write_i64 %i_cf3
    io.write_str @sep
    call.void @write_cstr(%cur_u3)
    io.write_str @sep
    io.write_i64 %fl3_n
    io.write_str @sep
    io.write_i64 %i_cb4
    io.write_str @sep
    io.write_i64 %i_cf4
    io.write_str @sep
    call.void @write_cstr(%cur_u4)
    io.write_str @sep
    call.void @write_cstr(%cur_u5)
    io.write_str @sep
    call.void @write_cstr(%cur_u6)
    io.write_str @sep
    io.write_i64 %i_le
    io.write_str @sep
    io.write_i64 %i_sok
    io.write_str @sep
    io.write_i64 %i_cok
    io.write_str @sep
    io.write_i64 %n_finish
    io.write_nl

    call.void @objc::objc_autoreleasePoolPop(%pool)
    ret.i64 %z
end
"#,
        site_dir.display()
    );

    let src_path = dir.join("wk_nav_ta.linc");
    fs::write(&src_path, &src).expect("write wk_nav_ta.linc");
    let prog = frontend::load_program_from_file(&src_path).expect("load wk_nav_ta.linc");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "wk_nav_ta diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "wk_nav_ta opt diags: {:?}", opt_rep.diagnostics);

    let expected = concat!(
        "0|0|0|0|0|0|0|0|0|0|0|0|0|0|0|1|1|1|1|1|1\n",
        "0|0|lincnav://app/page1.html|Page One|1|0|lincnav://app/page2.html|Page Two|1|0|lincnav://app/page1.html|Page One|lincnav://app/page2.html\n",
        "0|1|lincnav://app/page1.html|1|1|0|lincnav://app/page2.html|lincnav://app/page1.html|lincnav://app/page1.html|0|1|1|6\n"
    );

    let img = arm64::compile_program(&opt_prog).expect("compile wk_nav_ta");
    let bin = dir.join("wk_nav_ta_bin");
    macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .expect("macho wk_nav_ta");
    let (code, out, err) = run_native_binary_full(&bin, &[], &[]).expect("run wk_nav_ta");
    assert_eq!(code, 0, "wk_nav_ta exit != 0; stdout={} stderr={}", out, err);
    assert_eq!(out, expected, "wk_nav_ta output mismatch");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_bundle_output_path_safety_guards() {
    let base = env::temp_dir().join(format!("linc_bundle_guard_{}", process::id()));
    let _ = fs::remove_dir_all(&base);
    let proj_dir = base.join("src_proj");
    let res_dir = proj_dir.join("assets");
    let dist_dir = base.join("dist");
    fs::create_dir_all(&res_dir).expect("mkdir assets");
    fs::create_dir_all(&dist_dir).expect("mkdir dist");

    fs::write(
        proj_dir.join("main.linc"),
        "module main\nfn @main() -> i64 eff[pure]\n  block @entry\n    %z:i64 = const.i64 0\n    ret.i64 %z\nend\n",
    )
    .expect("write main.linc");
    fs::write(res_dir.join("keep.txt"), "keep-me\n").expect("write asset");
    fs::write(
        proj_dir.join("linc.toml"),
        r#"[package]
name = "safe-demo"
version = "0.1.0"
entry = "main.linc"
kind = "gui"

[bundle]
app_name = "SafeDemo"
bundle_id = "org.mlabo.safe-demo"
resources = ["assets"]
"#,
    )
    .expect("write linc.toml");

    let spec = project::resolve_project_input(&proj_dir).expect("resolve spec");
    let prog = frontend::load_program_with_roots(&spec.entry_path, &spec.module_roots)
        .expect("load prog");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);
    let img = arm64::compile_program(&prog).expect("compile");
    let tmp_bin = base.join("safe-demo.bin");
    macho::write_macho_arm64_with_minos(
        &tmp_bin,
        &img.bytes,
        &img.imports,
        &img.symbols,
        img.bss_size,
        spec.min_macos,
    )
    .expect("emit macho");

    // 1. Existing project directory passed as -o must be refused without touching sources.
    let err_proj = bundle::package_app_bundle(&spec, &tmp_bin, &proj_dir)
        .expect_err("must refuse project root as -o");
    assert!(err_proj.contains("SafeDemo.app"), "expected hint: {}", err_proj);
    assert!(proj_dir.join("main.linc").is_file(), "source must survive");
    assert!(proj_dir.join("linc.toml").is_file(), "manifest must survive");

    // 2. Existing parent directory (dist/) passed as -o must be refused without wiping files.
    let sentinel = dist_dir.join("precious.txt");
    fs::write(&sentinel, "do-not-delete").expect("write sentinel");
    let err_dist = bundle::package_app_bundle(&spec, &tmp_bin, &dist_dir)
        .expect_err("must refuse existing parent dir");
    assert!(
        err_dist.contains("SafeDemo.app"),
        "expected SafeDemo.app hint: {}",
        err_dist
    );
    assert_eq!(
        fs::read_to_string(&sentinel).expect("sentinel survived"),
        "do-not-delete"
    );

    // 3. Non-existent path missing .app suffix and empty-stem .app must be refused.
    let err_noext = bundle::package_app_bundle(&spec, &tmp_bin, &dist_dir.join("SafeDemo"))
        .expect_err("must refuse missing .app");
    assert!(
        err_noext.contains("SafeDemo.app"),
        "expected .app suggestion: {}",
        err_noext
    );
    let err_dotapp = bundle::package_app_bundle(&spec, &tmp_bin, &dist_dir.join(".app"))
        .expect_err("must refuse bare .app");
    assert!(err_dotapp.contains("SafeDemo.app"), "err: {}", err_dotapp);

    // 4. Project whose own folder is literally named Something.app must never wipe itself.
    let dot_app_proj = base.join("SourceNamed.app");
    fs::create_dir_all(&dot_app_proj).expect("mkdir SourceNamed.app");
    fs::write(
        dot_app_proj.join("main.linc"),
        "module main\nfn @main() -> i64 eff[pure]\n  block @entry\n    %z:i64 = const.i64 0\n    ret.i64 %z\nend\n",
    )
    .expect("write dot_app main");
    fs::write(
        dot_app_proj.join("linc.toml"),
        r#"[package]
name = "source-named"
entry = "main.linc"
kind = "gui"

[bundle]
app_name = "SourceNamed"
bundle_id = "org.mlabo.source-named"
"#,
    )
    .expect("write dot_app toml");
    let dot_app_spec = project::resolve_project_input(&dot_app_proj).expect("resolve dot_app");
    let err_self = bundle::package_app_bundle(&dot_app_spec, &tmp_bin, &dot_app_proj)
        .expect_err("must refuse wiping .app-named project root");
    assert!(err_self.contains("overlaps or contains"), "err: {}", err_self);
    assert!(dot_app_proj.join("main.linc").is_file(), "source must survive");

    // 5. Existing non-bundle directory ending in .app must be refused (non-bundle files & partial Contents).
    let fake_app = dist_dir.join("NotABundle.app");
    fs::create_dir_all(&fake_app).expect("mkdir fake_app");
    fs::write(fake_app.join("notes.txt"), "keep").expect("write notes");
    let err_fake = bundle::package_app_bundle(&spec, &tmp_bin, &fake_app)
        .expect_err("must refuse non-bundle .app dir");
    assert!(
        err_fake.contains("unexpected top-level entry"),
        "err: {}",
        err_fake
    );
    assert!(fake_app.join("notes.txt").is_file(), "fake_app notes must survive");

    let partial_app = dist_dir.join("Partial.app");
    fs::create_dir_all(partial_app.join("Contents")).expect("mkdir partial Contents");
    fs::write(partial_app.join("Contents/data.txt"), "keep").expect("write partial data");
    let err_partial = bundle::package_app_bundle(&spec, &tmp_bin, &partial_app)
        .expect_err("must refuse partial Contents dir without Info.plist/MacOS");
    assert!(err_partial.contains("missing `Contents/Info.plist`"), "err: {}", err_partial);
    assert!(partial_app.join("Contents/data.txt").is_file());

    // 6. Symlink and regular file ending in .app must be refused.
    let link_target = base.join("real_target");
    fs::create_dir_all(&link_target).expect("mkdir link_target");
    fs::write(link_target.join("safe.txt"), "ok").expect("write safe.txt");
    let link_app = dist_dir.join("Link.app");
    std::os::unix::fs::symlink(&link_target, &link_app).expect("symlink");
    let err_link = bundle::package_app_bundle(&spec, &tmp_bin, &link_app)
        .expect_err("must refuse symlink .app");
    assert!(err_link.contains("symlink"), "err: {}", err_link);
    assert!(link_target.join("safe.txt").is_file());

    let file_app = dist_dir.join("Regular.app");
    fs::write(&file_app, "not-a-dir").expect("write file_app");
    let err_file = bundle::package_app_bundle(&spec, &tmp_bin, &file_app)
        .expect_err("must refuse regular file .app");
    assert!(err_file.contains("non-directory"), "err: {}", err_file);
    assert_eq!(fs::read_to_string(&file_app).expect("read"), "not-a-dir");

    // 7. Placing output inside a declared resource directory must be refused (prevents recursive copy).
    let err_in_res = bundle::package_app_bundle(&spec, &tmp_bin, &res_dir.join("SafeDemo.app"))
        .expect_err("must refuse output inside resource dir");
    assert!(err_in_res.contains("bundle input directory"), "err: {}", err_in_res);

    // 8. Valid build with trailing slash succeeds and cleans up temp staging dirs.
    let trailing_app = PathBuf::from(format!("{}/", dist_dir.join("SafeDemo.app").display()));
    let art1 = bundle::package_app_bundle(&spec, &tmp_bin, &trailing_app)
        .expect("valid bundle with trailing slash");
    assert!(art1.plist_path.is_file());
    assert!(art1.executable_path.is_file());
    assert_eq!(
        fs::read_to_string(art1.app_path.join("Contents/Resources/assets/keep.txt"))
            .expect("bundled asset"),
        "keep-me\n"
    );

    // 9. Re-bundling over a recognized existing .app (even with Finder .DS_Store) succeeds cleanly.
    fs::write(art1.app_path.join(".DS_Store"), "finder").expect("write .DS_Store");
    let art2 = bundle::package_app_bundle(&spec, &tmp_bin, &dist_dir.join("SafeDemo.app"))
        .expect("re-bundle over recognized .app");
    assert!(art2.plist_path.is_file());
    assert!(!art2.app_path.join(".DS_Store").exists(), "old bundle replaced");

    // 10. Replacing a pre-existing empty .app directory succeeds cleanly.
    let empty_app = dist_dir.join("Empty.app");
    fs::create_dir_all(&empty_app).expect("mkdir empty_app");
    let art3 = bundle::package_app_bundle(&spec, &tmp_bin, &empty_app)
        .expect("bundle into empty .app dir");
    assert!(art3.plist_path.is_file());

    // Confirm no leftover *.linc.tmp or *.linc.old entries remain in dist/.
    for entry in fs::read_dir(&dist_dir).expect("read dist") {
        let name = entry.expect("entry").file_name().to_string_lossy().into_owned();
        assert!(
            !name.ends_with(".linc.tmp") && !name.ends_with(".linc.old"),
            "unexpected leftover temp entry: {}",
            name
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_appkit_bottom_left_layout_and_autoresizing_resize_native() {
    let dir = env::temp_dir().join(format!("linc_appkit_autoresize_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let src = r#"module appkit_autoresize_test

import "std/appkit.linc" as app
import "std/cg.linc" as cg
import "std/objc.linc" as objc

const @title:str = "AutoresizeTest"
const @btn_l:str = "Back"
const @btn_r:str = "Go"
const @addr_s:str = "https://example.com"
const @sep:str = "|"

fn @write_rect(%r:i64) -> void eff[io]
  block @entry
    %orig:i64 = field.ptr @cg::CGRect.origin %r
    %sz:i64 = field.ptr @cg::CGRect.size %r
    %x:f64 = field.load @cg::CGPoint.x %orig
    %y:f64 = field.load @cg::CGPoint.y %orig
    %w:f64 = field.load @cg::CGSize.width %sz
    %h:f64 = field.load @cg::CGSize.height %sz
    %ix:i64 = f64.to_i64 %x
    %iy:i64 = f64.to_i64 %y
    %iw:i64 = f64.to_i64 %w
    %ih:i64 = f64.to_i64 %h
    io.write_i64 %ix
    io.write_str @sep
    io.write_i64 %iy
    io.write_str @sep
    io.write_i64 %iw
    io.write_str @sep
    io.write_i64 %ih
    io.write_nl
    ret.void
end

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %pool:i64 = call @objc::objc_autoreleasePoolPush()
    %app_obj:i64 = call @app::app_shared()

    # Print all 10 autoresizing bit/preset helpers
    %m_minx:i64 = call @app::app_autoresize_min_x_margin()
    %m_w:i64 = call @app::app_autoresize_width_sizable()
    %m_maxx:i64 = call @app::app_autoresize_max_x_margin()
    %m_miny:i64 = call @app::app_autoresize_min_y_margin()
    %m_h:i64 = call @app::app_autoresize_height_sizable()
    %m_maxy:i64 = call @app::app_autoresize_max_y_margin()
    %m_fill:i64 = call @app::app_autoresize_fill()
    %m_tw:i64 = call @app::app_autoresize_top_width()
    %m_tl:i64 = call @app::app_autoresize_top_left()
    %m_tr:i64 = call @app::app_autoresize_top_right()

    io.write_i64 %m_minx
    io.write_str @sep
    io.write_i64 %m_w
    io.write_str @sep
    io.write_i64 %m_maxx
    io.write_str @sep
    io.write_i64 %m_miny
    io.write_str @sep
    io.write_i64 %m_h
    io.write_str @sep
    io.write_i64 %m_maxy
    io.write_str @sep
    io.write_i64 %m_fill
    io.write_str @sep
    io.write_i64 %m_tw
    io.write_str @sep
    io.write_i64 %m_tl
    io.write_str @sep
    io.write_i64 %m_tr
    io.write_nl

    # Create a borderless window (style=0) so window frame == content rect (800x560)
    %f0:f64 = const.f64 0.0
    %w800:f64 = const.f64 800.0
    %h560:f64 = const.f64 560.0
    %t_p:i64 = str.ptr @title
    %win:i64 = call @app::app_create_window(%f0, %f0, %w800, %h560, %z, %t_p)

    # Bottom-left NSView layout: top bar at y=516 (h=44, controls at y=524, h=28), main at y=0 (h=516)
    %root:i64 = call @app::app_view_container_create(%f0, %f0, %w800, %h560)
    call.void @app::app_window_set_content_view(%win, %root)

    %h516:f64 = const.f64 516.0
    %main_v:i64 = call @app::app_view_container_create(%f0, %f0, %w800, %h516)
    call.void @app::app_view_set_autoresizing(%main_v, %m_fill)
    call.void @app::app_view_add_subview(%root, %main_v)

    %y524:f64 = const.f64 524.0
    %h28:f64 = const.f64 28.0
    %x10:f64 = const.f64 10.0
    %w72:f64 = const.f64 72.0
    %bl_p:i64 = str.ptr @btn_l
    %left_b:i64 = call @app::app_button_create(%x10, %y524, %w72, %h28, %bl_p, %z, %z)
    call.void @app::app_view_set_autoresizing(%left_b, %m_tl)
    call.void @app::app_view_add_subview(%root, %left_b)

    %x90:f64 = const.f64 90.0
    %w620:f64 = const.f64 620.0
    %as_p:i64 = str.ptr @addr_s
    %addr:i64 = call @app::app_textfield_create(%x90, %y524, %w620, %h28, %as_p)
    call.void @app::app_view_set_autoresizing(%addr, %m_tw)
    call.void @app::app_view_add_subview(%root, %addr)

    %x718:f64 = const.f64 718.0
    %br_p:i64 = str.ptr @btn_r
    %right_b:i64 = call @app::app_button_create(%x718, %y524, %w72, %h28, %br_p, %z, %z)
    call.void @app::app_view_set_autoresizing(%right_b, %m_tr)
    call.void @app::app_view_add_subview(%root, %right_b)

    # Grow window by +200 width, +140 height -> 1000x700
    %new_rect:i64 = stack.alloc.struct @cg::CGRect
    %w1000:f64 = const.f64 1000.0
    %h700:f64 = const.f64 700.0
    call.void @cg::cg_rect_set(%new_rect, %f0, %f0, %w1000, %h700)
    %bfalse:bool = const.bool false
    call.void @app::app_window_set_frame(%win, %new_rect, %bfalse)

    %rf_main:i64 = stack.alloc.struct @cg::CGRect
    %rf_left:i64 = stack.alloc.struct @cg::CGRect
    %rf_addr:i64 = stack.alloc.struct @cg::CGRect
    %rf_right:i64 = stack.alloc.struct @cg::CGRect
    call.sret @cg::CGRect %rf_main @app::app_view_frame(%main_v)
    call.sret @cg::CGRect %rf_left @app::app_view_frame(%left_b)
    call.sret @cg::CGRect %rf_addr @app::app_view_frame(%addr)
    call.sret @cg::CGRect %rf_right @app::app_view_frame(%right_b)

    call.void @write_rect(%rf_main)
    call.void @write_rect(%rf_left)
    call.void @write_rect(%rf_addr)
    call.void @write_rect(%rf_right)

    call.void @objc::objc_autoreleasePoolPop(%pool)
    ret.i64 %z
end
"#;

    let src_path = dir.join("autoresize.linc");
    fs::write(&src_path, src).expect("write autoresize.linc");
    let prog = frontend::load_program_from_file(&src_path).expect("load autoresize.linc");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let img = arm64::compile_program(&opt_prog).expect("compile autoresize");
    let bin = dir.join("autoresize_bin");
    macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .expect("emit macho");
    let (code, out, err) = run_native_binary_full(&bin, &[], &[]).expect("run autoresize");
    assert_eq!(code, 0, "exit != 0; stdout={} stderr={}", out, err);

    let expected = concat!(
        "1|2|4|8|16|32|18|10|8|9\n",
        "0|0|1000|656\n",
        "10|664|72|28\n",
        "90|664|820|28\n",
        "918|664|72|28\n"
    );
    assert_eq!(out, expected, "unexpected resized frames:\n{}", out);

    let _ = fs::remove_dir_all(&dir);
}
