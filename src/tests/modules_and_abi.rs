use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{self, Command};

use crate::{arm64, frontend, ir, macho, opt, project, sema, vm};

use super::{check_program_full, run_native_binary, run_native_binary_full};

#[test]
fn test_phase10_imports_structs_and_statics_native() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_phase10_dir_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("sub")).expect("mkdir");

    // Diamond import: main -> left & right -> sub/base.linc (plus main -> sub/base.linc for non-transitive call)
    fs::write(
        dir.join("sub/base.linc"),
        r#"module base

pub struct @Inner
  flag:bool
  pad_u16:u16
  code:u32
  val:f64
end

pub struct @Outer
  head:u8
  inner:@Inner
  vec:v128
  tail:u8
end

pub fn @outer_metrics() -> i64 eff[pure]
  block @entry
    %sz:i64 = struct.size @Outer
    %al:i64 = struct.align @Outer
    %o_in:i64 = struct.offset @Outer.inner
    %o_vec:i64 = struct.offset @Outer.vec
    %o_tail:i64 = struct.offset @Outer.tail
    %c1000:i64 = const.i64 1000
    %t0:i64 = mul.i64 %sz %c1000
    %t1:i64 = add.i64 %t0 %al
    %t2:i64 = add.i64 %t1 %o_in
    %t3:i64 = add.i64 %t2 %o_vec
    %t4:i64 = add.i64 %t3 %o_tail
    ret.i64 %t4
end

test base_layout call @outer_metrics() == 64104
"#,
    )
    .expect("write base");

    fs::write(
        dir.join("left.linc"),
        r#"module left
import "sub/base.linc" as base

pub fn @fill_outer(%p:i64) -> void eff[io]
  block @entry
    %h:i64 = const.i64 19
    field.store @base::Outer.head %p %h
    %in_p:i64 = field.ptr @base::Outer.inner %p
    # Store non-1 non-zero byte (0x77) into bool field via mem.store.u8 to test normalization to true(1).
    %z:i64 = const.i64 0
    %b77:i64 = const.i64 119
    mem.store.u8 %in_p %z %b77
    %u16v:i64 = const.i64 4660
    field.store @base::Inner.pad_u16 %in_p %u16v
    %u32v:i64 = const.i64 305419896
    field.store @base::Inner.code %in_p %u32v
    %fv:f64 = const.f64 2.5
    field.store @base::Inner.val %in_p %fv
    %s5:i64 = const.i64 5
    %v:v128 = v128.splat.u8 %s5
    field.store @base::Outer.vec %p %v
    %tv:i64 = const.i64 251
    field.store @base::Outer.tail %p %tv
    ret.void
end
"#,
    )
    .expect("write left");

    fs::write(
        dir.join("right.linc"),
        r#"module right
import "sub/base.linc" as b

pub fn @read_outer_sum(%p:i64) -> i64 eff[io]
  block @entry
    %h:i64 = field.load @b::Outer.head %p
    %in_p:i64 = field.ptr @b::Outer.inner %p
    %fl:bool = field.load @b::Inner.flag %in_p
    %u16v:i64 = field.load @b::Inner.pad_u16 %in_p
    %u32v:i64 = field.load @b::Inner.code %in_p
    %fv:f64 = field.load @b::Inner.val %in_p
    %f10:f64 = const.f64 10.0
    %fm:f64 = mul.f64 %fv %f10
    %fi:i64 = f64.to_i64 %fm
    %vv:v128 = field.load @b::Outer.vec %p
    %vs:i64 = v128.sum.u8 %vv
    %tv:i64 = field.load @b::Outer.tail %p
    %c1:i64 = const.i64 1
    %c0:i64 = const.i64 0
    %fli:i64 = select.i64 %fl %c1 %c0
    %s0:i64 = add.i64 %h %fli
    %s1:i64 = add.i64 %s0 %u16v
    %s2:i64 = add.i64 %s1 %u32v
    %s3:i64 = add.i64 %s2 %fi
    %s4:i64 = add.i64 %s3 %vs
    %s5:i64 = add.i64 %s4 %tv
    ret.i64 %s5
end
"#,
    )
    .expect("write right");

    let entry_path = dir.join("entry.linc");
    let entry_src = r#"module entry
import "sub/base.linc" as base
import "left.linc" as left
import "right.linc" as right

static @g_big:bytes[81920]
static @g_obj:bytes[128]

const @sep:str = "|"

fn @main() -> i64 eff[io]
  block @entry
    %obj:i64 = static.ptr @g_obj
    call.void @left::fill_outer(%obj)
    %sum:i64 = call @right::read_outer_sum(%obj)

    %big:i64 = static.ptr @g_big
    %blen:i64 = static.len @g_big
    %off_mid:i64 = const.i64 40960
    %off_end:i64 = const.i64 81912
    %z_before:i64 = mem.load.i64 %big %off_end
    %magic:i64 = const.i64 123456789
    mem.store.i64 %big %off_mid %magic
    mem.store.i64 %big %off_end %sum
    %r_mid:i64 = mem.load.i64 %big %off_mid
    %r_end:i64 = mem.load.i64 %big %off_end
    %m:i64 = call @base::outer_metrics()

    io.write_i64 %m
    io.write_str @sep
    io.write_i64 %z_before
    io.write_str @sep
    io.write_i64 %blen
    io.write_str @sep
    io.write_i64 %r_mid
    io.write_str @sep
    io.write_i64 %r_end
    io.write_nl

    %c0:i64 = const.i64 0
    ret.i64 %c0
end
"#;
    fs::write(&entry_path, entry_src).expect("write entry");

    // Canon idempotence on entry file
    let parsed_single = frontend::parse_program(entry_src).expect("parse entry");
    let canon1 = frontend::format_canonical(&parsed_single);
    let reparsed = frontend::parse_program(&canon1).expect("reparse canon");
    assert_eq!(canon1, frontend::format_canonical(&reparsed), "canon not idempotent");

    // Load with diamond import deduplication
    let prog = frontend::load_program_from_file(&entry_path).expect("load diamond");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "phase10 diags: {:?}", rep.diagnostics);
    assert_eq!(rep.tests_passed, 1, "imported base test should run once");

    let (vm_code, vm_out) = vm::run_main(&prog).expect("vm phase10");
    assert!(vm_out.starts_with("64104|0|81920|123456789|"), "unexpected out: {}", vm_out);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt diags: {:?}", opt_rep.diagnostics);
    let (opt_vm_code, opt_vm_out) = vm::run_main(&opt_prog).expect("vm opt phase10");
    assert_eq!(vm_code, opt_vm_code);
    assert_eq!(vm_out, opt_vm_out);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("arm64 phase10");
        assert!(img.bss_size >= 81920 + 128, "bss_size should cover 80 KiB static");
        let mut bin_path = env::temp_dir();
        bin_path.push(format!("linc_test_phase10_{}_{}", tag, process::id()));
        let bin_bytes = macho::write_macho_arm64(&bin_path, &img.bytes, img.bss_size).expect("macho");
        // 80 KiB static BSS must cost 0 bytes on disk!
        assert!(bin_bytes <= 16_800, "zero-fill static bloated binary to {} B", bin_bytes);
        let (nat_code, nat_out) = run_native_binary(&bin_path).expect("run native phase10");
        let _ = fs::remove_file(&bin_path);
        assert_eq!(nat_code, vm_code as i32, "exit mismatch ({})", tag);
        assert_eq!(nat_out, vm_out, "stdout mismatch ({})", tag);
    }

    // Cycle detection test
    fs::write(dir.join("cyc_a.linc"), "module cyc_a\nimport \"cyc_b.linc\" as b\n").expect("w");
    fs::write(dir.join("cyc_b.linc"), "module cyc_b\nimport \"cyc_a.linc\" as a\n").expect("w");
    let cyc_err = frontend::load_program_from_file(&dir.join("cyc_a.linc")).unwrap_err();
    assert!(cyc_err.iter().any(|d| d.code == "E_IMPORT_CYCLE"), "expected E_IMPORT_CYCLE, got {:?}", cyc_err);

    // Missing import test
    fs::write(dir.join("missing.linc"), "module missing\nimport \"does_not_exist.linc\" as m\n").expect("w");
    let miss_err = frontend::load_program_from_file(&dir.join("missing.linc")).unwrap_err();
    assert!(miss_err.iter().any(|d| d.code == "E_IMPORT_NOT_FOUND"), "expected E_IMPORT_NOT_FOUND, got {:?}", miss_err);

    // Recursive struct cycle test
    let cyc_struct = frontend::parse_program("module cs\nstruct @Node\n  next:@Node\nend\n").expect("parse");
    let cs_rep = check_program_full(&cyc_struct);
    assert!(cs_rep.diagnostics.iter().any(|d| d.code == "E_STRUCT_CYCLE"), "expected E_STRUCT_CYCLE, got {:?}", cs_rep.diagnostics);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase11_macho_dynamic_ffi_and_objc_native() {
    let src = r#"module phase11_ffi

const @hello:str = "Hello from pure linc Mach-O FFI!"
const @hello2:str = "Hello from pure linc Mach-O FFI!"
const @other:str = "different"
const @cls_nsstring:str = "NSString"
const @sel_str_utf8:str = "stringWithUTF8String:"
const @sel_len:str = "length"
const @sel_utf8:str = "UTF8String"
const @sel_eq:str = "isEqualToString:"
const @sep:str = "|"

extern "/usr/lib/libSystem.B.dylib" fn @c_strlen(%s:i64) -> i64 as "_strlen"
extern "/usr/lib/libSystem.B.dylib" fn @c_malloc(%n:i64) -> i64 as "_malloc"
extern "/usr/lib/libSystem.B.dylib" fn @c_free(%p:i64) -> void as "_free"
extern "/usr/lib/libSystem.B.dylib" fn @cos(%x:f64) -> f64
extern "/usr/lib/libSystem.B.dylib" fn @sin(%x:f64) -> f64

extern "/usr/lib/libobjc.A.dylib" fn @objc_getClass(%name:i64) -> i64
extern "/usr/lib/libobjc.A.dylib" fn @sel_registerName(%name:i64) -> i64
extern "/usr/lib/libobjc.A.dylib" fn @msg_id_ptr(%obj:i64, %sel:i64, %a:i64) -> i64 as "_objc_msgSend"
extern "/usr/lib/libobjc.A.dylib" fn @msg_id(%obj:i64, %sel:i64) -> i64 as "_objc_msgSend"
extern "/usr/lib/libobjc.A.dylib" fn @msg_bool_id(%obj:i64, %sel:i64, %a:i64) -> bool as "_objc_msgSend"

extern "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation" fn @NSStringFromSelector(%sel:i64) -> i64

fn @main() -> i64 eff[io]
  block @entry
    # 1. libSystem C FFI (direct call + indirect call via fn.ptr + f64 trig + malloc/free)
    %s:i64 = str.ptr @hello
    %len1:i64 = call @c_strlen(%s)
    %fp_strlen:i64 = fn.ptr @c_strlen
    %len2:i64 = call.ptr %fp_strlen(%s)

    %angle:f64 = const.f64 1.0
    %cv:f64 = call @cos(%angle)
    %sv:f64 = call @sin(%angle)
    %c2:f64 = mul.f64 %cv %cv
    %s2:f64 = mul.f64 %sv %sv
    %one:f64 = add.f64 %c2 %s2
    %scale:f64 = const.f64 1000000.0
    %one_scaled:f64 = mul.f64 %one %scale
    %trig_id:i64 = f64.to_i64 %one_scaled

    %sz:i64 = const.i64 64
    %heap:i64 = call @c_malloc(%sz)
    %z0:i64 = const.i64 0
    %magic:i64 = const.i64 777
    mem.store.i64 %heap %z0 %magic
    %heap_rd:i64 = mem.load.i64 %heap %z0
    call.void @c_free(%heap)

    # 2. Live Objective-C + Foundation.framework runtime call via LC_DYLD_CHAINED_FIXUPS
    %sel_s_p:i64 = str.ptr @sel_str_utf8
    %sel_s:i64 = call @sel_registerName(%sel_s_p)
    %sel_l_p:i64 = str.ptr @sel_len
    %sel_l:i64 = call @sel_registerName(%sel_l_p)
    %sel_u_p:i64 = str.ptr @sel_utf8
    %sel_u:i64 = call @sel_registerName(%sel_u_p)
    %sel_e_p:i64 = str.ptr @sel_eq
    %sel_e:i64 = call @sel_registerName(%sel_e_p)

    # Touch Foundation symbol so Foundation.framework is linked and NSString exists
    %sel_ns:i64 = call @NSStringFromSelector(%sel_l)
    %sel_ns_len:i64 = call @msg_id(%sel_ns, %sel_l)

    %cls_p:i64 = str.ptr @cls_nsstring
    %cls:i64 = call @objc_getClass(%cls_p)
    %ns1:i64 = call @msg_id_ptr(%cls, %sel_s, %s)
    %s2_p:i64 = str.ptr @hello2
    %ns2:i64 = call @msg_id_ptr(%cls, %sel_s, %s2_p)
    %so_p:i64 = str.ptr @other
    %ns3:i64 = call @msg_id_ptr(%cls, %sel_s, %so_p)

    %ns_len:i64 = call @msg_id(%ns1, %sel_l)
    %utf8:i64 = call @msg_id(%ns1, %sel_u)
    %eq_true:bool = call @msg_bool_id(%ns1, %sel_e, %ns2)
    %eq_false:bool = call @msg_bool_id(%ns1, %sel_e, %ns3)

    %c1:i64 = const.i64 1
    %eq_t_i:i64 = select.i64 %eq_true %c1 %z0
    %eq_f_i:i64 = select.i64 %eq_false %c1 %z0

    io.write_i64 %len1
    io.write_str @sep
    io.write_i64 %len2
    io.write_str @sep
    io.write_i64 %trig_id
    io.write_str @sep
    io.write_i64 %heap_rd
    io.write_str @sep
    io.write_i64 %sel_ns_len
    io.write_str @sep
    io.write_i64 %ns_len
    io.write_str @sep
    io.write_i64 %eq_t_i
    io.write_str @sep
    io.write_i64 %eq_f_i
    io.write_str @sep
    io.write_buf %utf8 %ns_len
    io.write_nl

    ret.i64 %z0
end
"#;
    let prog = frontend::parse_program(src).expect("parse phase11");
    let canon1 = frontend::format_canonical(&prog);
    let prog_re = frontend::parse_program(&canon1).expect("reparse canon phase11");
    assert_eq!(canon1, frontend::format_canonical(&prog_re), "canon not idempotent");

    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "phase11 diags: {:?}", rep.diagnostics);

    // Calling an extern from eff[pure] must fail with E_EFFECT_VIOLATION.
    let bad_pure = r#"module bad
extern "/usr/lib/libSystem.B.dylib" fn @strlen(%s:i64) -> i64
fn @p(%x:i64) -> i64 eff[pure]
  block @entry
    %n:i64 = call @strlen(%x)
    ret.i64 %n
end
"#;
    let bad_prog = frontend::parse_program(bad_pure).expect("parse bad_pure");
    let bad_rep = check_program_full(&bad_prog);
    assert!(
        bad_rep.diagnostics.iter().any(|d| d.code == "E_EFFECT_VIOLATION"),
        "expected E_EFFECT_VIOLATION, got {:?}",
        bad_rep.diagnostics
    );

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt diags: {:?}", opt_rep.diagnostics);

    let expected_out = "32|32|1000000|777|6|32|1|0|Hello from pure linc Mach-O FFI!\n";
    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("arm64 phase11");
        // 3 aliases of _objc_msgSend must be deduplicated into 1 GOT entry -> 9 unique imports total!
        assert_eq!(img.imports.len(), 9, "expected 9 deduplicated GOT imports, got {:?}", img.imports);
        let mut bin_path = env::temp_dir();
        bin_path.push(format!("linc_test_phase11_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin_path, &img.bytes, &img.imports, &img.symbols, img.bss_size).expect("macho phase11");
        let (nat_code, nat_out) = run_native_binary(&bin_path).expect("run native phase11");
        let _ = fs::remove_file(&bin_path);
        assert_eq!(nat_code, 0, "nonzero exit ({})", tag);
        assert_eq!(nat_out, expected_out, "stdout mismatch ({})", tag);
    }
}

#[test]
fn test_phase14_licm_symtab_long_adrp_and_11arg_ffi_native() {
    // 1. LICM test: multi-step loop-invariant i64 + f64 chain hoisted out of hot loop to preheader
    let licm_src = r#"module licm_test

fn @sum_scaled(%n:i64, %k:i64) -> i64 eff[pure]
  block @entry
    %c0:i64 = const.i64 0
    %c1:i64 = const.i64 1
    br @loop(%c0, %c0)

  block @loop(%i:i64, %acc:i64)
    %ok:bool = lt.i64 %i %n
    cbr %ok @body @exit

  block @body
    # Deliberately placed inside the loop: invariant chain depends only on %k
    %c7:i64 = const.i64 7
    %c13:i64 = const.i64 13
    %inv1:i64 = mul.i64 %k %c7
    %inv2:i64 = add.i64 %inv1 %c13
    %inv_f:f64 = f64.from_i64 %inv2
    %f2:f64 = const.f64 2.0
    %inv_f2:f64 = mul.f64 %inv_f %f2
    %inv_i:i64 = f64.to_i64 %inv_f2
    %nacc:i64 = add.i64 %acc %inv_i
    %ni:i64 = add.i64 %i %c1
    br @loop(%ni, %nacc)

  block @exit
    ret.i64 %acc
end

fn @main() -> i64 eff[io]
  block @entry
    %n:i64 = const.i64 100
    %k:i64 = const.i64 5
    %r:i64 = call @sum_scaled(%n, %k)
    io.write_i64 %r
    io.write_nl
    %z:i64 = const.i64 0
    ret.i64 %z
end

test t_licm call @sum_scaled(10, 5) == 960
"#;
    let lprog = frontend::parse_program(licm_src).expect("parse licm");
    let lrep = check_program_full(&lprog);
    assert!(lrep.diagnostics.is_empty(), "licm diags: {:?}", lrep.diagnostics);
    let (vm_c, vm_o) = vm::run_main(&lprog).expect("vm licm");
    assert_eq!(vm_o, "9600\n");

    let lopt = opt::optimize_program(&lprog);
    let lorep = check_program_full(&lopt);
    assert!(lorep.diagnostics.is_empty(), "licm opt diags: {:?}", lorep.diagnostics);
    let (opt_vm_c, opt_vm_o) = vm::run_main(&lopt).expect("vm opt licm");
    assert_eq!(vm_c, opt_vm_c);
    assert_eq!(vm_o, opt_vm_o);

    // Verify the invariant f64 chain was hoisted out of the loop body into a preheader!
    let f_sum = lopt.functions.iter().find(|f| f.name == "sum_scaled").expect("sum_scaled");
    let body_blk = f_sum
        .blocks
        .iter()
        .find(|b| b.label.contains("body") || !b.params.is_empty())
        .expect("loop block");
    let has_hoisted_f64_in_loop = body_blk.insts.iter().any(|inst| {
        matches!(inst.kind, ir::InstKind::F64FromI64 { .. } | ir::InstKind::BinF64 { .. })
    });
    assert!(
        !has_hoisted_f64_in_loop,
        "LICM failed to hoist invariant f64 chain out of loop block @{}: {:?}",
        body_blk.label,
        body_blk.insts
    );

    // 2. LC_SYMTAB verification via Apple `nm` + native LICM execution
    let limg = arm64::compile_program(&lopt).expect("compile licm");
    let mut lbin = env::temp_dir();
    lbin.push(format!("linc_test_phase14_licm_{}", process::id()));
    macho::write_macho_arm64_ex(&lbin, &limg.bytes, &limg.imports, &limg.symbols, limg.bss_size)
        .expect("macho licm");
    let (nat_c, nat_o) = run_native_binary(&lbin).expect("run licm native");
    assert_eq!(nat_c, 0);
    assert_eq!(nat_o, vm_o);

    let nm_out = Command::new("/usr/bin/nm")
        .arg(&lbin)
        .output()
        .expect("run nm");
    let _ = fs::remove_file(&lbin);
    assert!(nm_out.status.success(), "nm failed: {}", String::from_utf8_lossy(&nm_out.stderr));
    let nm_txt = String::from_utf8_lossy(&nm_out.stdout);
    assert!(nm_txt.contains("_linc_entry"), "missing _linc_entry in nm: {}", nm_txt);
    assert!(nm_txt.contains("_fn_main"), "missing _fn_main in nm: {}", nm_txt);

    // 3. 11-argument CoreGraphics `CGImageCreate` FFI test (8 GPR regs + 3 stack args!)
    let ffi11_src = r#"module ffi_11args
static @g_pix:bytes[12288]
const @sep:str = "|"

extern "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics" fn @CGColorSpaceCreateDeviceRGB() -> i64
extern "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics" fn @CGColorSpaceRelease(%cs:i64) -> void
extern "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics" fn @CGDataProviderCreateWithData(%info:i64, %data:i64, %size:i64, %rel:i64) -> i64
extern "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics" fn @CGDataProviderRelease(%p:i64) -> void
extern "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics" fn @CGImageCreate(%w:i64, %h:i64, %bpc:i64, %bpp:i64, %bpr:i64, %cs:i64, %info:i64, %prov:i64, %decode:i64, %interp:i64, %intent:i64) -> i64
extern "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics" fn @CGImageGetWidth(%img:i64) -> i64
extern "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics" fn @CGImageGetHeight(%img:i64) -> i64
extern "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics" fn @CGImageGetBitsPerPixel(%img:i64) -> i64
extern "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics" fn @CGImageRelease(%img:i64) -> void

fn @main() -> i64 eff[io]
  block @entry
    %buf:i64 = static.ptr @g_pix
    %sz:i64 = static.len @g_pix
    %z0:i64 = const.i64 0
    %w:i64 = const.i64 64
    %h:i64 = const.i64 48
    %bpc:i64 = const.i64 8
    %bpp:i64 = const.i64 32
    %bpr:i64 = const.i64 256
    %bmp_info:i64 = const.i64 1

    %cs:i64 = call @CGColorSpaceCreateDeviceRGB()
    %prov:i64 = call @CGDataProviderCreateWithData(%z0, %buf, %sz, %z0)
    # 11 arguments: 8 in x0..x7 + 3 on the 16-byte-aligned stack!
    %img:i64 = call @CGImageCreate(%w, %h, %bpc, %bpp, %bpr, %cs, %bmp_info, %prov, %z0, %z0, %z0)
    %gw:i64 = call @CGImageGetWidth(%img)
    %gh:i64 = call @CGImageGetHeight(%img)
    %gbpp:i64 = call @CGImageGetBitsPerPixel(%img)

    call.void @CGImageRelease(%img)
    call.void @CGDataProviderRelease(%prov)
    call.void @CGColorSpaceRelease(%cs)

    io.write_i64 %gw
    io.write_str @sep
    io.write_i64 %gh
    io.write_str @sep
    io.write_i64 %gbpp
    io.write_nl
    ret.i64 %z0
end
"#;
    let fprog = frontend::parse_program(ffi11_src).expect("parse ffi11");
    let frep = check_program_full(&fprog);
    assert!(frep.diagnostics.is_empty(), "ffi11 diags: {:?}", frep.diagnostics);
    let fopt = opt::optimize_program(&fprog);

    for (tag, p) in [("opt", &fopt), ("noopt", &fprog)] {
        let fimg = arm64::compile_program(p).expect("compile ffi11");
        let mut fbin = env::temp_dir();
        fbin.push(format!("linc_test_phase14_ffi11_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&fbin, &fimg.bytes, &fimg.imports, &fimg.symbols, fimg.bss_size)
            .expect("macho ffi11");
        let (fc, fo) = run_native_binary(&fbin).expect("run ffi11 native");
        let _ = fs::remove_file(&fbin);
        assert_eq!(fc, 0, "ffi11 exit != 0 ({})", tag);
        assert_eq!(fo, "64|48|32\n", "ffi11 stdout mismatch ({})", tag);
    }
}

#[test]
fn test_phase15_arrays_stack_args_load_fwd_and_std_native() {
    // 1. Struct inline arrays + 12-arg & 10-f64 internal calls + std/result.linc VM == native parity
    let demo_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/std_array_demo.linc");
    let prog = frontend::load_program_from_file(&demo_path).expect("load std_array_demo");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "std_array_demo diags: {:?}", rep.diagnostics);
    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm std_array_demo");
    assert_eq!(vm_c, 0);
    // MatPacket: tag(0,1) + pad_bytes[5](1,5) + pad2 + weights[4](8,32) + pts[3](40,48) + flags[4](88,4) + pad4 = 96
    // total_f = (1.5+2.5+3.5+4.5) + (1.5+2.5+3.5+4.5+1.5+4.5) = 12 + 18 = 30
    // sum_12_mixed = 55 + 4 = 59; sum_10_f64 = 12 + 12 + 4 = 28; colon pos = 8; ok = 1
    assert_eq!(vm_o, "96|30|59|28|8|1|linc-p15:-9223372036854775808\n");

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt std_array_demo diags: {:?}", opt_rep.diagnostics);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile std_array_demo");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_phase15_demo_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho std_array_demo");
        let (nc, no) = run_native_binary(&bin).expect("run std_array_demo native");
        let _ = fs::remove_file(&bin);
        assert_eq!(nc, 0, "std_array_demo exit != 0 ({})", tag);
        assert_eq!(no, vm_o, "std_array_demo stdout mismatch ({})", tag);
    }

    // 2. Intra-block Store-to-Load forwarding & Load CSE:
    //    Verify IR actually eliminates redundant loads AND preserves exact soundness on:
    //    (a) sub-word u8/u16/u32 store truncation, (b) aliasing pointer stores,
    //    (c) non-overlapping sibling fields & distinct statics, (d) call/atomic invalidation.
    let fwd_src = r#"module load_fwd_test
struct @Pair
  a:i64
  b:i64
  small:u8
  half:u16
  word:u32
end

static @g_s1:bytes[32]
static @g_s2:bytes[32]
const @sep:str = "|"

fn @mutate_pair(%p:i64) -> void eff[io]
  block @entry
    %v:i64 = const.i64 999
    field.store @Pair.a %p %v
    ret.void
end

fn @check_fwd(%p:i64, %alias_p:i64, %hi_u8:i64, %hi_u16:i64, %hi_u32:i64) -> i64 eff[io]
  block @entry
    %v10:i64 = const.i64 10
    %v20:i64 = const.i64 20
    # Store a, store sibling b (non-overlapping!), reload a -> MUST forward %v10!
    field.store @Pair.a %p %v10
    field.store @Pair.b %p %v20
    %a_fwd:i64 = field.load @Pair.a %p
    %b_fwd:i64 = field.load @Pair.b %p

    # Distinct statics: store @g_s1, store @g_s2 (disjoint!), reload @g_s1 -> MUST forward!
    %s1:i64 = static.ptr @g_s1
    %s2:i64 = static.ptr @g_s2
    %z:i64 = const.i64 0
    %v77:i64 = const.i64 77
    %v88:i64 = const.i64 88
    mem.store.i64 %s1 %z %v77
    mem.store.i64 %s2 %z %v88
    %s1_fwd:i64 = mem.load.i64 %s1 %z

    # Sub-word truncation soundness: store 0x1234 into u8, 0x12345 into u16, 0x100000007 into u32
    field.store @Pair.small %p %hi_u8
    %u8_v:i64 = field.load @Pair.small %p
    field.store @Pair.half %p %hi_u16
    %u16_v:i64 = field.load @Pair.half %p
    field.store @Pair.word %p %hi_u32
    %u32_v:i64 = field.load @Pair.word %p

    # Aliasing pointer invalidation: store via %alias_p MUST invalidate cached @Pair.a on %p!
    %v555:i64 = const.i64 555
    field.store @Pair.a %alias_p %v555
    %a_after_alias:i64 = field.load @Pair.a %p

    # Call invalidation: @mutate_pair writes 999 into @Pair.a -> reload MUST read 999!
    call.void @mutate_pair(%p)
    %a_after_call:i64 = field.load @Pair.a %p

    %r1:i64 = add.i64 %a_fwd %b_fwd
    %r2:i64 = add.i64 %r1 %s1_fwd
    %r3:i64 = add.i64 %r2 %u8_v
    %r4:i64 = add.i64 %r3 %u16_v
    %r5:i64 = add.i64 %r4 %u32_v
    %r6:i64 = add.i64 %r5 %a_after_alias
    %r7:i64 = add.i64 %r6 %a_after_call
    ret.i64 %r7
end

fn @main() -> i64 eff[io]
  block @entry
    %sz:i64 = struct.size @Pair
    %p:i64 = mem.alloc %sz
    %hi8:i64 = const.i64 4660
    %hi16:i64 = const.i64 74565
    %hi32:i64 = const.i64 4294967303
    %res:i64 = call @check_fwd(%p, %p, %hi8, %hi16, %hi32)
    mem.free %p %sz
    io.write_i64 %res
    io.write_nl
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let fprog = frontend::parse_program(fwd_src).expect("parse fwd");
    let frep = check_program_full(&fprog);
    assert!(frep.diagnostics.is_empty(), "fwd diags: {:?}", frep.diagnostics);
    let (fvm_c, fvm_o) = vm::run_main(&fprog).expect("vm fwd");
    assert_eq!(fvm_c, 0);
    // 10 + 20 + 77 + (4660 & 0xff = 52) + (74565 & 0xffff = 9029) + 7 + 555 + 999 = 10749
    assert_eq!(fvm_o, "10749\n");

    let fopt = opt::optimize_program(&fprog);
    let fopt_rep = check_program_full(&fopt);
    assert!(fopt_rep.diagnostics.is_empty(), "opt fwd diags: {:?}", fopt_rep.diagnostics);

    // Verify in optimized IR that @check_fwd eliminated all 6 forwarded loads (a_fwd, b_fwd,
    // s1_fwd, u8_v, u16_v, u32_v), leaving ONLY the 2 real loads after alias & call!
    let f_chk = fopt.functions.iter().find(|f| f.name == "check_fwd").expect("check_fwd");
    let load_count: usize = f_chk
        .blocks
        .iter()
        .flat_map(|b| b.insts.iter())
        .filter(|inst| {
            matches!(
                inst.kind,
                ir::InstKind::FieldLoad { .. } | ir::InstKind::MemLoadI64 { .. }
            )
        })
        .count();
    assert!(
        load_count <= 2,
        "expected <= 2 remaining loads in @check_fwd after forwarding, found {}: {:?}",
        load_count,
        f_chk.blocks
    );

    let fimg = arm64::compile_program(&fopt).expect("compile fwd");
    let mut fbin = env::temp_dir();
    fbin.push(format!("linc_test_phase15_fwd_{}", process::id()));
    macho::write_macho_arm64_ex(&fbin, &fimg.bytes, &fimg.imports, &fimg.symbols, fimg.bss_size)
        .expect("macho fwd");
    let (fnc, fno) = run_native_binary(&fbin).expect("run fwd native");
    let _ = fs::remove_file(&fbin);
    assert_eq!(fnc, 0);
    assert_eq!(fno, fvm_o);

    // 3. Live test importing `std/sys.linc` + `std/objc.linc` (verifying reachable-only GOT linking
    //    and live macOS clock + NSString round-trip)
    let std_ffi_src = r#"module std_ffi_smoke
import "std/sys.linc" as sys
import "std/objc.linc" as objc

const @hello:str = "linc-std-ok"
const @sep:str = "|"

fn @main() -> i64 eff[io]
  block @entry
    %t0:i64 = call @sys::sys_uptime_ns()
    %pool:i64 = call @objc::objc_autoreleasePoolPush()
    %hp:i64 = str.ptr @hello
    %ns:i64 = call @objc::objc_nsstring(%hp)
    %u8:i64 = call @objc::objc_nsstring_utf8(%ns)
    %len:i64 = call @sys::c_strlen(%u8)
    io.write_buf %u8 %len
    io.write_str @sep
    %pos:bool = gt.i64 %t0 %len
    %one:i64 = const.i64 1
    %zero:i64 = const.i64 0
    %ok:i64 = select.i64 %pos %one %zero
    io.write_i64 %ok
    io.write_nl
    call.void @objc::objc_autoreleasePoolPop(%pool)
    ret.i64 %zero
end
"#;
    let mut tmp_src = env::temp_dir();
    tmp_src.push(format!("linc_test_phase15_std_ffi_{}.linc", process::id()));
    fs::write(&tmp_src, std_ffi_src).expect("write std_ffi tmp");
    let s_prog = frontend::load_program_from_file(&tmp_src).expect("load std_ffi");
    let _ = fs::remove_file(&tmp_src);
    let s_rep = check_program_full(&s_prog);
    assert!(s_rep.diagnostics.is_empty(), "std_ffi diags: {:?}", s_rep.diagnostics);
    let s_opt = opt::optimize_program(&s_prog);
    let s_img = arm64::compile_program(&s_opt).expect("compile std_ffi");
    // Reachable-only GOT check: std/sys + std/objc declare 35+ externs, but only ~7 are used!
    assert!(
        s_img.imports.len() <= 10,
        "reachable-only GOT linking failed: imported {} symbols",
        s_img.imports.len()
    );
    let mut sbin = env::temp_dir();
    sbin.push(format!("linc_test_phase15_std_ffi_bin_{}", process::id()));
    macho::write_macho_arm64_ex(&sbin, &s_img.bytes, &s_img.imports, &s_img.symbols, s_img.bss_size)
        .expect("macho std_ffi");
    let (sc, so) = run_native_binary(&sbin).expect("run std_ffi native");
    let _ = fs::remove_file(&sbin);
    assert_eq!(sc, 0);
    assert_eq!(so, "linc-std-ok|1\n");
}

#[test]
fn test_phase22_namespaces_pub_mangling_got_dedup_and_module_check() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_phase22_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir phase22");

    // 1. Two modules with identical private symbol names (@sep, @scratch, @helper)
    //    AND identical private `extern fn @c_strlen` -> zero E_DUP_SYMBOL and 1 deduplicated GOT slot!
    fs::write(
        dir.join("mod_a.linc"),
        r#"module mod_a

const @sep:str = "AAA"
static @scratch:bytes[16]
extern "/usr/lib/libSystem.B.dylib" fn @c_strlen(%s:i64) -> i64 as "_strlen"

fn @helper(%x:i64) -> i64 eff[pure]
  block @entry
    %k:i64 = const.i64 10
    %r:i64 = add.i64 %x %k
    ret.i64 %r
end

pub fn @run_a(%x:i64) -> i64 eff[io]
  block @entry
    %p:i64 = str.ptr @sep
    %n:i64 = call @c_strlen(%p)
    %h:i64 = call @helper(%x)
    %buf:i64 = static.ptr @scratch
    %z:i64 = const.i64 0
    mem.store.i64 %buf %z %h
    %rd:i64 = mem.load.i64 %buf %z
    %tot:i64 = add.i64 %rd %n
    ret.i64 %tot
end
"#,
    )
    .expect("write mod_a");

    fs::write(
        dir.join("mod_b.linc"),
        r#"module mod_b

const @sep:str = "BBBBB"
static @scratch:bytes[16]
extern "/usr/lib/libSystem.B.dylib" fn @c_strlen(%s:i64) -> i64 as "_strlen"

fn @helper(%x:i64) -> i64 eff[pure]
  block @entry
    %k:i64 = const.i64 200
    %r:i64 = add.i64 %x %k
    ret.i64 %r
end

pub fn @run_b(%x:i64) -> i64 eff[io]
  block @entry
    %p:i64 = str.ptr @sep
    %n:i64 = call @c_strlen(%p)
    %h:i64 = call @helper(%x)
    %buf:i64 = static.ptr @scratch
    %z:i64 = const.i64 0
    mem.store.i64 %buf %z %h
    %rd:i64 = mem.load.i64 %buf %z
    %tot:i64 = add.i64 %rd %n
    ret.i64 %tot
end
"#,
    )
    .expect("write mod_b");

    let entry = dir.join("main.linc");
    let main_src = r#"module p22_main

import "mod_a.linc" as a
import "mod_b.linc" as b

const @sep:str = "|"
static @scratch:bytes[16]

fn @main() -> i64 eff[io]
  block @entry
    %v:i64 = const.i64 7
    %ra:i64 = call @a::run_a(%v)
    %rb:i64 = call @b::run_b(%v)
    %buf:i64 = static.ptr @scratch
    %z:i64 = const.i64 0
    mem.store.i64 %buf %z %ra
    %rd:i64 = mem.load.i64 %buf %z
    io.write_i64 %rd
    io.write_str @sep
    io.write_i64 %rb
    io.write_nl
    ret.i64 %z
end
"#;
    fs::write(&entry, main_src).expect("write main");

    // Canon idempotence with `import ... as ...` + `@alias::sym`
    let parsed_main = frontend::parse_program(main_src).expect("parse p22_main");
    let c1 = frontend::format_canonical(&parsed_main);
    let c2 = frontend::format_canonical(&frontend::parse_program(&c1).expect("reparse p22_main"));
    assert_eq!(c1, c2, "canon not idempotent for aliased imports");

    let prog = frontend::load_program_from_file(&entry).expect("load p22_main");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "p22_main diags: {:?}", rep.diagnostics);

    // Compile unoptimized so @run_a and @run_b are NOT inlined and appear in `nm`!
    let img = arm64::compile_program(&prog).expect("compile p22_main");
    // Both mod_a and mod_b declare _strlen -> must deduplicate to 1 GOT import!
    assert_eq!(img.imports.len(), 1, "expected 1 deduplicated GOT import, got {:?}", img.imports);

    let mut bin = env::temp_dir();
    bin.push(format!("linc_test_phase22_bin_{}", process::id()));
    macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
        .expect("macho p22_main");

    // Verify `nm` shows _fn_main (external) and bijective _L<k>_...__run_a / __run_b (no _fn_L double prefix)
    let nm_out = Command::new("/usr/bin/nm").arg(&bin).output().expect("nm");
    assert!(nm_out.status.success());
    let nm_txt = String::from_utf8_lossy(&nm_out.stdout);
    assert!(nm_txt.contains(" T _fn_main"), "expected external _fn_main in nm:\n{}", nm_txt);
    assert!(nm_txt.contains("__run_a"), "expected mangled __run_a in nm:\n{}", nm_txt);
    assert!(nm_txt.contains("__run_b"), "expected mangled __run_b in nm:\n{}", nm_txt);
    assert!(!nm_txt.contains("_fn_L"), "must not double-prefix mangled symbols with _fn_:\n{}", nm_txt);

    // Verify `dyld_info -fixups` shows exactly ONE _strlen GOT slot
    let di = Command::new("/usr/bin/dyld_info")
        .args(["-fixups", bin.to_str().unwrap()])
        .output()
        .expect("dyld_info");
    assert!(di.status.success());
    let dit = String::from_utf8_lossy(&di.stdout);
    let strlen_count = dit.matches("_strlen").count();
    assert_eq!(strlen_count, 1, "expected exactly 1 deduplicated _strlen fixup, got:\n{}", dit);

    let (code, out) = run_native_binary(&bin).expect("run p22_main");
    let _ = fs::remove_file(&bin);
    assert_eq!(code, 0);
    // run_a(7) = (7 + 10) + 3 = 20; run_b(7) = (7 + 200) + 5 = 212
    assert_eq!(out, "20|212\n");

    // 2. Private symbol access -> E_PRIVATE_SYMBOL with caller file/line and target file/line in fix_hint
    let priv_caller = dir.join("priv_caller.linc");
    fs::write(
        &priv_caller,
        r#"module priv_caller
import "mod_a.linc" as a
fn @main() -> i64 eff[pure]
  block @entry
    %v:i64 = const.i64 1
    %r:i64 = call @a::helper(%v)
    ret.i64 %r
end
"#,
    )
    .expect("write priv_caller");
    let priv_err = frontend::load_program_from_file(&priv_caller).unwrap_err();
    let pd = priv_err
        .iter()
        .find(|d| d.code == "E_PRIVATE_SYMBOL")
        .expect("expected E_PRIVATE_SYMBOL");
    assert!(
        pd.file.as_deref().unwrap_or("").contains("priv_caller.linc"),
        "expected caller file in diagnostic, got {:?}",
        pd.file
    );
    assert_eq!(pd.line, 6, "expected call line 6, got {}", pd.line);
    assert!(
        pd.fix_hint.contains("mod_a.linc") && pd.fix_hint.contains("pub"),
        "expected target file & pub in fix_hint, got {:?}",
        pd.fix_hint
    );
    assert!(pd.to_json().contains("\"file\":"), "expected \"file\" in JSON: {}", pd.to_json());

    // 3. Non-transitive import rejection -> E_UNKNOWN_ALIAS
    fs::write(
        dir.join("mid.linc"),
        "module mid\nimport \"mod_a.linc\" as a\npub fn @fwd(%x:i64) -> i64 eff[io]\n  block @entry\n    %r:i64 = call @a::run_a(%x)\n    ret.i64 %r\nend\n",
    )
    .expect("write mid");
    let top_trans = dir.join("top_trans.linc");
    fs::write(
        &top_trans,
        "module top_trans\nimport \"mid.linc\" as m\nfn @main() -> i64 eff[io]\n  block @entry\n    %v:i64 = const.i64 1\n    %r:i64 = call @a::run_a(%v)\n    ret.i64 %r\nend\n",
    )
    .expect("write top_trans");
    let trans_err = frontend::load_program_from_file(&top_trans).unwrap_err();
    assert!(
        trans_err.iter().any(|d| d.code == "E_UNKNOWN_ALIAS" && d.file.as_deref().unwrap_or("").contains("top_trans.linc")),
        "expected E_UNKNOWN_ALIAS with top_trans.linc file, got {:?}",
        trans_err
    );

    // 4. Bare import syntax error (E_IMPORT_SYNTAX), `pub test` rejection, and duplicate alias (E_DUP_ALIAS)
    let bare_err = frontend::parse_program("module b\nimport \"mod_a.linc\"\n").unwrap_err();
    assert!(
        bare_err.iter().any(|d| d.code == "E_IMPORT_SYNTAX"),
        "expected E_IMPORT_SYNTAX, got {:?}",
        bare_err
    );
    let pub_test_err = frontend::parse_program("module pt\npub test t call @f() == 1\n").unwrap_err();
    assert!(!pub_test_err.is_empty(), "expected error on `pub test`");

    let dup_alias = dir.join("dup_alias.linc");
    fs::write(
        &dup_alias,
        "module dup_alias\nimport \"mod_a.linc\" as x\nimport \"mod_b.linc\" as x\n",
    )
    .expect("write dup_alias");
    let dup_err = frontend::load_program_from_file(&dup_alias).unwrap_err();
    assert!(
        dup_err.iter().any(|d| d.code == "E_DUP_ALIAS"),
        "expected E_DUP_ALIAS, got {:?}",
        dup_err
    );

    // 5. Bijective mangling proof: `a_b::c` != `a::b_c` and strictly `[A-Za-z0-9_]`
    let m1 = frontend::resolve::mangle_symbol(&["a_b".to_string()], "c");
    let m2 = frontend::resolve::mangle_symbol(&["a".to_string()], "b_c");
    assert_ne!(m1, m2, "bijective mangling collision!");
    assert!(ir::is_mangled_symbol(&m1), "expected valid mangled symbol: {}", m1);
    assert!(ir::is_mangled_symbol(&m2), "expected valid mangled symbol: {}", m2);
    assert!(m1.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));

    // 6. `linc check --module` isolation: dep has broken body (effect error in eff[pure]) & failing test,
    //    yet checking consumer via `load_module_for_interface_check` + `sema::check_program_static` PASSES!
    fs::write(
        dir.join("broken_dep.linc"),
        r#"module broken_dep

pub fn @api(%x:i64) -> i64 eff[pure]
  block @entry
    io.write_i64 %x
    ret.i64 %x
end

fn @secret() -> i64 eff[pure]
  block @entry
    %z:i64 = const.i64 0
    ret.i64 %z
end

test bad_dep_test call @secret() == 999
"#,
    )
    .expect("write broken_dep");

    let mod_consumer = dir.join("consumer.linc");
    fs::write(
        &mod_consumer,
        r#"module consumer
import "broken_dep.linc" as dep

fn @use_api(%n:i64) -> i64 eff[pure]
  block @entry
    %r:i64 = call @dep::api(%n)
    ret.i64 %r
end
"#,
    )
    .expect("write consumer");

    // Full check fails because broken_dep's body violates eff[pure]
    let full_prog = frontend::load_program_from_file(&mod_consumer).expect("load full consumer");
    let full_rep = check_program_full(&full_prog);
    assert!(
        full_rep.diagnostics.iter().any(|d| d.code == "E_EFFECT_VIOLATION"
            && d.file.as_deref().unwrap_or("").contains("broken_dep.linc")),
        "expected E_EFFECT_VIOLATION in broken_dep.linc on full check, got {:?}",
        full_rep.diagnostics
    );

    // Module-level interface check ignores broken_dep's body & tests and succeeds!
    let iface_prog = frontend::load_module_for_interface_check(&mod_consumer)
        .expect("load_module_for_interface_check");
    let iface_rep = sema::check_program_static(&iface_prog);
    assert!(
        iface_rep.diagnostics.is_empty(),
        "module interface check should pass, got {:?}",
        iface_rep.diagnostics
    );

    // Module-level check still rejects private symbol access in broken_dep!
    let bad_consumer = dir.join("bad_consumer.linc");
    fs::write(
        &bad_consumer,
        "module bad_consumer\nimport \"broken_dep.linc\" as dep\nfn @f() -> i64 eff[pure]\n  block @entry\n    %r:i64 = call @dep::secret()\n    ret.i64 %r\nend\n",
    )
    .expect("write bad_consumer");
    let bad_iface_err = frontend::load_module_for_interface_check(&bad_consumer).unwrap_err();
    assert!(
        bad_iface_err.iter().any(|d| d.code == "E_PRIVATE_SYMBOL"),
        "expected E_PRIVATE_SYMBOL in --module check, got {:?}",
        bad_iface_err
    );

    // 7. VM counterexample diagnostic carries `"file"` and clean display_name `@safe_ratio(0, 0)`
    let bad_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/bad_contract.linc");
    let bad_prog = frontend::load_program_from_file(&bad_path).expect("load bad_contract");
    let bad_rep = check_program_full(&bad_prog);
    assert_eq!(bad_rep.diagnostics.len(), 1);
    assert_eq!(bad_rep.diagnostics[0].code, "E_CONTRACT_COUNTEREXAMPLE");
    assert_eq!(bad_rep.diagnostics[0].counterexample.as_deref(), Some("@safe_ratio(0, 0)"));
    assert!(
        bad_rep.diagnostics[0].file.as_deref().unwrap_or("").ends_with("bad_contract.linc"),
        "expected bad_contract.linc file in counterexample diag: {:?}",
        bad_rep.diagnostics[0]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase23_stack_alloc_reentrant_large_frame_opt_and_dangling_vm() {
    // 1. Recursive reentrant stack.alloc + stack.alloc.struct + large >8KiB frame with 10 args
    //    (8 GPR + 2 stack args) + callee-saved regs + small frame 1-inst `add x, sp, #off` check.
    let src = r#"module phase23_stack_alloc

struct @Pair
  a:i64
  b:i64
end

const @sep:str = "|"

fn @small_frame(%x:i64) -> i64 eff[io]
  block @entry
    %p:i64 = stack.alloc 16 8
    %z:i64 = const.i64 0
    %c7:i64 = const.i64 7
    %v:i64 = add.i64 %x %c7
    mem.store.i64 %p %z %v
    %r:i64 = mem.load.i64 %p %z
    ret.i64 %r
end

fn @touch_pair(%p:i64, %delta:i64) -> i64 eff[io]
  block @entry
    %a:i64 = field.load @Pair.a %p
    %b:i64 = field.load @Pair.b %p
    %s:i64 = add.i64 %a %b
    %r:i64 = add.i64 %s %delta
    ret.i64 %r
end

fn @rec_stack(%n:i64, %parent_ptr:i64) -> i64 eff[io]
  block @entry
    %box:i64 = stack.alloc.struct @Pair
    %raw:i64 = stack.alloc 16 16
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %c10:i64 = const.i64 10
    %c100:i64 = const.i64 100
    %bval:i64 = mul.i64 %n %c10
    %rval:i64 = mul.i64 %n %c100
    field.store @Pair.a %box %n
    field.store @Pair.b %box %bval
    mem.store.i64 %raw %z %rval
    %distinct:bool = ne.i64 %box %parent_ptr
    %d_inc:i64 = select.i64 %distinct %c1 %z
    %is_base:bool = le.i64 %n %z
    cbr %is_base @base @rec
  block @base
    %ba:i64 = field.load @Pair.a %box
    %bb:i64 = field.load @Pair.b %box
    %br:i64 = mem.load.i64 %raw %z
    %s0:i64 = add.i64 %ba %bb
    %s1:i64 = add.i64 %s0 %br
    %s2:i64 = add.i64 %s1 %d_inc
    ret.i64 %s2
  block @rec
    %n1:i64 = sub.i64 %n %c1
    %sub_res:i64 = call @rec_stack(%n1, %box)
    # Reload own frame locals AFTER recursive return to verify zero clobber
    %ra:i64 = field.load @Pair.a %box
    %rb:i64 = field.load @Pair.b %box
    %rr:i64 = mem.load.i64 %raw %z
    %t0:i64 = add.i64 %sub_res %ra
    %t1:i64 = add.i64 %t0 %rb
    %t2:i64 = add.i64 %t1 %rr
    %t3:i64 = add.i64 %t2 %d_inc
    ret.i64 %t3
end

fn @big_frame_10args(%a0:i64, %a1:i64, %a2:i64, %a3:i64, %a4:i64, %a5:i64, %a6:i64, %a7:i64, %a8:i64, %a9:i64) -> i64 eff[io]
  block @entry
    %big:i64 = stack.alloc 8192 16
    %tail:i64 = stack.alloc.struct @Pair
    %z:i64 = const.i64 0
    %mid:i64 = const.i64 4096
    %end_off:i64 = const.i64 8184
    mem.store.i64 %big %z %a0
    mem.store.i64 %big %mid %a8
    mem.store.i64 %big %end_off %a9
    field.store @Pair.a %tail %a1
    field.store @Pair.b %tail %a2
    # Live call across large frame + callee-saved regs
    %t_sum:i64 = call @touch_pair(%tail, %a3)
    %r0:i64 = mem.load.i64 %big %z
    %rm:i64 = mem.load.i64 %big %mid
    %re:i64 = mem.load.i64 %big %end_off
    # Verify 16-byte alignment on %big
    %m15:i64 = const.i64 15
    %al_rem:i64 = and.i64 %big %m15
    %s1:i64 = add.i64 %r0 %t_sum
    %s2:i64 = add.i64 %s1 %a4
    %s3:i64 = add.i64 %s2 %a5
    %s4:i64 = add.i64 %s3 %a6
    %s5:i64 = add.i64 %s4 %a7
    %s6:i64 = add.i64 %s5 %rm
    %s7:i64 = add.i64 %s6 %re
    %s8:i64 = add.i64 %s7 %al_rem
    ret.i64 %s8
end

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %c2:i64 = const.i64 2
    %c3:i64 = const.i64 3
    %c4:i64 = const.i64 4
    %c5:i64 = const.i64 5
    %c6:i64 = const.i64 6
    %c7:i64 = const.i64 7
    %c8:i64 = const.i64 8
    %c9:i64 = const.i64 9
    %c10:i64 = const.i64 10
    %sm:i64 = call @small_frame(%c5)
    %rc:i64 = call @rec_stack(%c5, %z)
    %bf:i64 = call @big_frame_10args(%c1, %c2, %c3, %c4, %c5, %c6, %c7, %c8, %c9, %c10)
    io.write_i64 %sm
    io.write_str @sep
    io.write_i64 %rc
    io.write_str @sep
    io.write_i64 %bf
    io.write_nl
    ret.i64 %z
end
"#;
    let prog = frontend::parse_program(src).expect("parse phase23");
    let c1 = frontend::format_canonical(&prog);
    let c2 = frontend::format_canonical(&frontend::parse_program(&c1).expect("reparse phase23"));
    assert_eq!(c1, c2, "canon not idempotent for stack.alloc");

    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "phase23 diags: {:?}", rep.diagnostics);

    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm phase23");
    assert_eq!(vm_c, 0);
    // sm = 12; rec_stack(5): sum_{k=0..5}(111*k + 1) = 111*15 + 6 = 1671; big_frame_10args = 1+..+10 = 55
    assert_eq!(vm_o, "12|1671|55\n");

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt phase23 diags: {:?}", opt_rep.diagnostics);
    let (ovm_c, ovm_o) = vm::run_main(&opt_prog).expect("vm opt phase23");
    assert_eq!(ovm_c, vm_c);
    assert_eq!(ovm_o, vm_o);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile phase23");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_phase23_rec_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho phase23");

        if tag == "noopt" {
            // Confirm small_frame uses 1-instruction `add x..., sp, #...` (or `mov x..., sp` at offset 0)
            let dis = Command::new("/usr/bin/otool")
                .args(["-tV", bin.to_str().unwrap()])
                .output()
                .expect("otool phase23");
            assert!(dis.status.success());
            let txt = String::from_utf8_lossy(&dis.stdout);
            assert!(
                txt.contains("sp, #") || txt.contains(", sp"),
                "expected SP-relative stack.alloc addressing in otool:\n{}",
                txt
            );
        }

        let (nc, no) = run_native_binary(&bin).expect("run phase23 native");
        let _ = fs::remove_file(&bin);
        assert_eq!(nc, 0, "phase23 exit != 0 ({})", tag);
        assert_eq!(no, vm_o, "phase23 stdout mismatch ({})", tag);
    }

    // 2. Static diagnostics: E_STACK_ALLOC_NON_ENTRY & E_STACK_ALLOC_INVALID
    let non_entry_src = r#"module bad_non_entry
struct @S
  x:i64
end
fn @f(%b:bool) -> i64 eff[pure]
  block @entry
    cbr %b @later @done
  block @later
    %p:i64 = stack.alloc 8 8
    %q:i64 = stack.alloc.struct @S
    %r:i64 = add.i64 %p %q
    ret.i64 %r
  block @done
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let ne_prog = frontend::parse_program(non_entry_src).expect("parse non_entry");
    let ne_rep = sema::check_program_static(&ne_prog);
    let ne_count = ne_rep.diagnostics.iter().filter(|d| d.code == "E_STACK_ALLOC_NON_ENTRY").count();
    assert_eq!(ne_count, 2, "expected 2 E_STACK_ALLOC_NON_ENTRY, got {:?}", ne_rep.diagnostics);

    for (size, align) in [(0, 8), (65537, 8), (16, 3), (16, 32)] {
        let bad_inv = format!(
            "module bad_inv\nfn @f() -> i64 eff[pure]\n  block @entry\n    %p:i64 = stack.alloc {} {}\n    ret.i64 %p\nend\n",
            size, align
        );
        let ip = frontend::parse_program(&bad_inv).expect("parse bad_inv");
        let ir = sema::check_program_static(&ip);
        assert!(
            ir.diagnostics.iter().any(|d| d.code == "E_STACK_ALLOC_INVALID"),
            "expected E_STACK_ALLOC_INVALID for ({}, {}), got {:?}",
            size,
            align,
            ir.diagnostics
        );
    }

    // 3. VM E_DANGLING_STACK_PTR trap when returning & dereferencing a frame-local stack.alloc pointer
    let dangling_src = r#"module dangling_test
fn @leak() -> i64 eff[pure]
  block @entry
    %p:i64 = stack.alloc 16 8
    ret.i64 %p
end
fn @main() -> i64 eff[io]
  block @entry
    %p:i64 = call @leak()
    %z:i64 = const.i64 0
    %v:i64 = mem.load.i64 %p %z
    ret.i64 %v
end
"#;
    let dprog = frontend::parse_program(dangling_src).expect("parse dangling");
    let drep = sema::check_program_static(&dprog);
    assert!(
        drep.diagnostics.iter().any(|d| d.code == "E_STACK_ESCAPE"),
        "expected static E_STACK_ESCAPE for returning stack.alloc pointer, got: {:?}",
        drep.diagnostics
    );
    let derr = vm::run_main(&dprog).unwrap_err();
    assert!(
        derr.contains("E_DANGLING_STACK_PTR"),
        "expected E_DANGLING_STACK_PTR VM trap, got: {}",
        derr
    );

    // 4. Optimizer MemBase::StackSlot non-aliasing, forwarding, DSE, and call-escape invalidation
    let opt_mem_src = r#"module opt_stack_slot
struct @Pair
  a:i64
  b:i64
end

fn @clobber(%p:i64) -> void eff[io]
  block @entry
    %c999:i64 = const.i64 999
    field.store @Pair.a %p %c999
    ret.void
end

fn @opt_stack_test() -> i64 eff[io]
  block @entry
    %s1:i64 = stack.alloc.struct @Pair
    %s2:i64 = stack.alloc.struct @Pair
    %c111:i64 = const.i64 111
    %c222:i64 = const.i64 222
    %c333:i64 = const.i64 333
    # Dead store 111 to non-escaped %s1.a overwritten by 222 -> MUST be eliminated by DSE!
    field.store @Pair.a %s1 %c111
    field.store @Pair.a %s2 %c333
    field.store @Pair.a %s1 %c222
    # %s2 escapes into opaque indirect call @clobber (writes 999), %s1 does NOT escape!
    %fp:i64 = fn.ptr @clobber
    call.ptr.void %fp(%s2)
    # %s1.a MUST forward 222 across call (zero load); %s2.a MUST reload 999!
    %v1:i64 = field.load @Pair.a %s1
    %v2:i64 = field.load @Pair.a %s2
    %sum:i64 = add.i64 %v1 %v2
    ret.i64 %sum
end

fn @main() -> i64 eff[io]
  block @entry
    %r:i64 = call @opt_stack_test()
    io.write_i64 %r
    io.write_nl
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let mprog = frontend::parse_program(opt_mem_src).expect("parse opt_stack_slot");
    let mrep = check_program_full(&mprog);
    assert!(mrep.diagnostics.is_empty(), "opt_stack_slot diags: {:?}", mrep.diagnostics);
    let (mvm_c, mvm_o) = vm::run_main(&mprog).expect("vm opt_stack_slot");
    assert_eq!(mvm_c, 0);
    assert_eq!(mvm_o, "1221\n");

    let mopt = opt::optimize_program(&mprog);
    let mopt_rep = check_program_full(&mopt);
    assert!(mopt_rep.diagnostics.is_empty(), "opt_stack_slot opt diags: {:?}", mopt_rep.diagnostics);

    // Confirm non-escaped %s1 forwarded across call & dead store 111 eliminated
    let f_ost = mopt
        .functions
        .iter()
        .find(|f| f.name == "opt_stack_test")
        .expect("opt_stack_test");
    let loads: usize = f_ost
        .blocks
        .iter()
        .flat_map(|b| b.insts.iter())
        .filter(|i| matches!(i.kind, ir::InstKind::FieldLoad { .. }))
        .count();
    let stores: usize = f_ost
        .blocks
        .iter()
        .flat_map(|b| b.insts.iter())
        .filter(|i| matches!(i.kind, ir::InstKind::FieldStore { .. }))
        .count();
    assert!(loads <= 1, "expected <= 1 FieldLoad in @opt_stack_test after StackSlot forwarding, found {}", loads);
    assert!(stores <= 2, "expected <= 2 FieldStore in @opt_stack_test after StackSlot DSE, found {}", stores);

    let mimg = arm64::compile_program(&mopt).expect("compile opt_stack_slot");
    let mut mbin = env::temp_dir();
    mbin.push(format!("linc_test_phase23_opt_{}", process::id()));
    macho::write_macho_arm64_ex(&mbin, &mimg.bytes, &mimg.imports, &mimg.symbols, mimg.bss_size)
        .expect("macho opt_stack_slot");
    let (mnc, mno) = run_native_binary(&mbin).expect("run opt_stack_slot native");
    let _ = fs::remove_file(&mbin);
    assert_eq!(mnc, 0);
    assert_eq!(mno, mvm_o);
}

#[test]
fn test_phase24_f32_full_ops_nan_struct_and_otool_parity() {
    let src = r#"module phase24_f32

struct @Vec3f
  x:f32
  y:f32
  z:f32
end

const @sep:str = "|"

fn @f32_helper(%a:f32, %b:f32, %c:f32) -> f32 eff[pure]
  block @entry
    %f28:f32 = const.f32 28.0
    %k_pi:f32 = const.f32 3.1415927
    %z:f32 = const.f32 0.0
    %gtz:bool = gt.f32 %a %z
    %m:f32 = fma.f32 %a %b %c
    %s:f32 = add.f32 %m %f28
    %t:f32 = add.f32 %s %k_pi
    %sel:f32 = select.f32 %gtz %t %f28
    ret.f32 %sel
end

fn @f32_keep_across_call(%x:f32, %y:f32) -> f32 eff[pure]
  block @entry
    %c1:f32 = const.f32 1.5
    %h:f32 = call @f32_helper(%x, %y, %c1)
    %r:f32 = add.f32 %h %x
    ret.f32 %r
end

fn @main() -> i64 eff[io]
  block @entry
    %v:i64 = stack.alloc.struct @Vec3f
    %raw:i64 = stack.alloc 16 4
    %z:i64 = const.i64 0
    %c4:i64 = const.i64 4
    %c1:i64 = const.i64 1
    %c10:i64 = const.i64 10

    %fx:f32 = const.f32 3.0
    %fy:f32 = const.f32 4.0
    %fn15:f32 = const.f32 -1.5
    %abs_v:f32 = abs.f32 %fn15
    %neg_v:f32 = neg.f32 %abs_v
    %xx:f32 = mul.f32 %fx %fx
    %yy:f32 = mul.f32 %fy %fy
    %hyp2:f32 = add.f32 %xx %yy
    %hyp:f32 = sqrt.f32 %hyp2
    %div_v:f32 = div.f32 %hyp %fy
    %sub_v:f32 = sub.f32 %div_v %neg_v

    field.store @Vec3f.x %v %fx
    field.store @Vec3f.y %v %fy
    field.store @Vec3f.z %v %sub_v
    %lx:f32 = field.load @Vec3f.x %v
    %lz:f32 = field.load @Vec3f.z %v

    mem.store.f32 %raw %z %lz
    mem.store.f32 %raw %c4 %lx
    %m0:f32 = mem.load.f32 %raw %z
    %m1:f32 = mem.load.f32 %raw %c4
    %m0_bits:i64 = f32.to_bits %m0
    %m0_rt:f32 = f32.from_bits %m0_bits
    %m0_d:f64 = f64.from_f32 %m0_rt
    %m0_back:f32 = f32.from_f64 %m0_d
    %k100:i64 = const.i64 100
    %f100:f32 = f32.from_i64 %k100
    %scaled:f32 = mul.f32 %m0_back %f100
    %scaled_i:i64 = f32.to_i64 %scaled

    %kept:f32 = call @f32_keep_across_call(%m1, %fy)
    %kept_bits:i64 = f32.to_bits %kept

    # NaN comparison torture test in f32
    %fz:f32 = const.f32 0.0
    %nan:f32 = div.f32 %fz %fz
    %c_eq:bool = eq.f32 %nan %nan
    %c_ne:bool = ne.f32 %nan %nan
    %c_lt:bool = lt.f32 %nan %fx
    %c_le:bool = le.f32 %nan %fx
    %c_gt:bool = gt.f32 %nan %fx
    %c_ge:bool = ge.f32 %nan %fx
    %b0:i64 = select.i64 %c_eq %c1 %z
    %b1:i64 = select.i64 %c_ne %c1 %z
    %b2:i64 = select.i64 %c_lt %c1 %z
    %b3:i64 = select.i64 %c_le %c1 %z
    %b4:i64 = select.i64 %c_gt %c1 %z
    %b5:i64 = select.i64 %c_ge %c1 %z
    %n1:i64 = mul.i64 %b0 %c10
    %n2:i64 = add.i64 %n1 %b1
    %n3:i64 = mul.i64 %n2 %c10
    %n4:i64 = add.i64 %n3 %b2
    %n5:i64 = mul.i64 %n4 %c10
    %n6:i64 = add.i64 %n5 %b3
    %n7:i64 = mul.i64 %n6 %c10
    %n8:i64 = add.i64 %n7 %b4
    %n9:i64 = mul.i64 %n8 %c10
    %nan_mask:i64 = add.i64 %n9 %b5

    %sz:i64 = struct.size @Vec3f
    io.write_i64 %sz
    io.write_str @sep
    io.write_i64 %scaled_i
    io.write_str @sep
    io.write_i64 %kept_bits
    io.write_str @sep
    io.write_i64 %nan_mask
    io.write_nl
    ret.i64 %z
end
"#;
    let prog = frontend::parse_program(src).expect("parse phase24 f32");
    let c1 = frontend::format_canonical(&prog);
    let c2 = frontend::format_canonical(&frontend::parse_program(&c1).expect("reparse f32"));
    assert_eq!(c1, c2, "canon not idempotent for f32");

    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "f32 diags: {:?}", rep.diagnostics);

    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm f32");
    assert_eq!(vm_c, 0);
    assert!(vm_o.starts_with("12|275|") && vm_o.ends_with("|10000\n"), "unexpected f32 out: {}", vm_o);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt f32 diags: {:?}", opt_rep.diagnostics);
    let (ovm_c, ovm_o) = vm::run_main(&opt_prog).expect("vm opt f32");
    assert_eq!(ovm_c, vm_c);
    assert_eq!(ovm_o, vm_o);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile f32");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_phase24_f32_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho f32");

        if tag == "noopt" {
            let dis = Command::new("/usr/bin/otool")
                .args(["-tV", bin.to_str().unwrap()])
                .output()
                .expect("otool f32");
            assert!(dis.status.success());
            let txt = String::from_utf8_lossy(&dis.stdout);
            assert!(txt.contains("fmov\ts") && txt.contains("#28.00000000"), "missing fmov s #28.0 in otool");
            assert!(txt.contains("fcmp\ts") && txt.contains("#0.0"), "missing fcmp s #0.0 in otool");
            assert!(txt.contains("ldr\ts"), "missing ldr s literal in otool");
        }

        let (nc, no) = run_native_binary(&bin).expect("run f32 native");
        let _ = fs::remove_file(&bin);
        assert_eq!(nc, 0, "f32 exit != 0 ({})", tag);
        assert_eq!(no, vm_o, "f32 stdout mismatch ({})", tag);
    }
}

#[test]
fn test_phase24_narrow_ints_signed_loads_and_darwin_packed_stack_abi() {
    // 1. VM == Native parity for signed sub-word loads, sext/zext, signed struct fields,
    //    narrow C-ABI register params/returns, and Darwin natural-alignment packed stack args!
    let src = r#"module phase24_narrow

struct @SignedRec
  a:i8
  b:i16
  c:i32
  d:u8
end

const @sep:str = "|"

fn @ret_i8(%x:i64) -> i8 eff[pure]
  block @entry
    ret.i64 %x
end

fn @ret_u8(%x:i64) -> u8 eff[pure]
  block @entry
    ret.i64 %x
end

fn @ret_i16(%x:i64) -> i16 eff[pure]
  block @entry
    ret.i64 %x
end

# 8 GPR args (%g0..%g7) + 6 Darwin natural-alignment packed stack args:
# s0:i8 (off 0), s1:u8 (off 1), s2:i16 (off 2), s3:i32 (off 4), s4:i8 (off 8), s5:i64 (off 16)
fn @packed_stack_sum(%g0:i8, %g1:u8, %g2:i16, %g3:u16, %g4:i32, %g5:u32, %g6:i64, %g7:i8, %s0:i8, %s1:u8, %s2:i16, %s3:i32, %s4:i8, %s5:i64) -> i32 eff[pure]
  block @entry
    %t0:i64 = add.i64 %g0 %g1
    %t1:i64 = add.i64 %t0 %g2
    %t2:i64 = add.i64 %t1 %g3
    %t3:i64 = add.i64 %t2 %g4
    %t4:i64 = add.i64 %t3 %g5
    %t5:i64 = add.i64 %t4 %g6
    %t6:i64 = add.i64 %t5 %g7
    %t7:i64 = add.i64 %t6 %s0
    %t8:i64 = add.i64 %t7 %s1
    %t9:i64 = add.i64 %t8 %s2
    %t10:i64 = add.i64 %t9 %s3
    %t11:i64 = add.i64 %t10 %s4
    %t12:i64 = add.i64 %t11 %s5
    ret.i64 %t12
end

fn @main() -> i64 eff[io]
  block @entry
    %buf:i64 = stack.alloc 32 8
    %rec:i64 = stack.alloc.struct @SignedRec
    %z:i64 = const.i64 0
    %o2:i64 = const.i64 2
    %o4:i64 = const.i64 4

    # Signed loads on negative sub-word values
    %v_i8:i64 = const.i64 251
    %v_i16:i64 = const.i64 64302
    %v_i32:i64 = const.i64 4294867296
    mem.store.u8 %buf %z %v_i8
    mem.store.u16 %buf %o2 %v_i16
    mem.store.u32 %buf %o4 %v_i32
    %l8:i64 = mem.load.i8 %buf %z
    %l16:i64 = mem.load.i16 %buf %o2
    %l32:i64 = mem.load.i32 %buf %o4

    # sext/zext width helpers
    %s8:i64 = sext.i8 %v_i8
    %s16:i64 = sext.i16 %v_i16
    %s32:i64 = sext.i32 %v_i32
    %neg1:i64 = const.i64 -1
    %z32:i64 = zext.u32 %neg1

    # Signed struct fields
    field.store @SignedRec.a %rec %v_i8
    field.store @SignedRec.b %rec %v_i16
    field.store @SignedRec.c %rec %v_i32
    field.store @SignedRec.d %rec %v_i8
    %fa:i64 = field.load @SignedRec.a %rec
    %fb:i64 = field.load @SignedRec.b %rec
    %fc:i64 = field.load @SignedRec.c %rec
    %fd:i64 = field.load @SignedRec.d %rec

    # Narrow returns & high-bit truncation
    %hi_i8:i64 = const.i64 486
    %r_i8:i64 = call @ret_i8(%hi_i8)
    %r_u8:i64 = call @ret_u8(%hi_i8)
    %hi_i16:i64 = const.i64 130751
    %r_i16:i64 = call @ret_i16(%hi_i16)

    # 14-arg mixed narrow GPR + Darwin packed stack call
    %k100:i64 = const.i64 100
    %k200:i64 = const.i64 200
    %k300:i64 = const.i64 300
    %k400:i64 = const.i64 400
    %k500:i64 = const.i64 500
    %ps:i64 = call @packed_stack_sum(%v_i8, %v_i8, %v_i16, %k100, %v_i32, %k200, %k300, %v_i8, %v_i8, %v_i8, %v_i16, %v_i32, %v_i8, %k500)

    io.write_i64 %l8
    io.write_str @sep
    io.write_i64 %l16
    io.write_str @sep
    io.write_i64 %l32
    io.write_str @sep
    io.write_i64 %s8
    io.write_str @sep
    io.write_i64 %s16
    io.write_str @sep
    io.write_i64 %s32
    io.write_str @sep
    io.write_i64 %z32
    io.write_str @sep
    io.write_i64 %fa
    io.write_str @sep
    io.write_i64 %fb
    io.write_str @sep
    io.write_i64 %fc
    io.write_str @sep
    io.write_i64 %fd
    io.write_str @sep
    io.write_i64 %r_i8
    io.write_str @sep
    io.write_i64 %r_u8
    io.write_str @sep
    io.write_i64 %r_i16
    io.write_str @sep
    io.write_i64 %ps
    io.write_nl
    ret.i64 %z
end
"#;
    let prog = frontend::parse_program(src).expect("parse phase24 narrow");
    let c1 = frontend::format_canonical(&prog);
    let c2 = frontend::format_canonical(&frontend::parse_program(&c1).expect("reparse narrow"));
    assert_eq!(c1, c2, "canon not idempotent for narrow ints");

    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "narrow diags: {:?}", rep.diagnostics);
    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm narrow");
    assert_eq!(vm_c, 0);
    // l8=-5, l16=-1234, l32=-100000, z32=4294967295, r_i8=486->0xE6=-26, r_u8=230, r_i16=130751->0xFEBF=-321
    assert!(
        vm_o.starts_with("-5|-1234|-100000|-5|-1234|-100000|4294967295|-5|-1234|-100000|251|-26|230|-321|"),
        "unexpected narrow out: {}",
        vm_o
    );

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt narrow diags: {:?}", opt_rep.diagnostics);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile narrow");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_phase24_narrow_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho narrow");
        let (nc, no) = run_native_binary(&bin).expect("run narrow native");
        let _ = fs::remove_file(&bin);
        assert_eq!(nc, 0, "narrow exit != 0 ({})", tag);
        assert_eq!(no, vm_o, "narrow stdout mismatch ({})", tag);
    }

    // 2. Live libSystem C FFI returning negative `i32` (`close(-99) == -1` sign-extended to -1_i64 automatically!)
    let ffi_i32_src = r#"module ffi_i32_ret
extern "/usr/lib/libSystem.B.dylib" fn @c_close(%fd:i32) -> i32 as "_close"
fn @main() -> i64 eff[io]
  block @entry
    %bad:i64 = const.i64 -99
    %rc:i64 = call @c_close(%bad)
    io.write_i64 %rc
    io.write_nl
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let fprog = frontend::parse_program(ffi_i32_src).expect("parse ffi_i32");
    let frep = check_program_full(&fprog);
    assert!(frep.diagnostics.is_empty(), "ffi_i32 diags: {:?}", frep.diagnostics);
    let fimg = arm64::compile_program(&opt::optimize_program(&fprog)).expect("compile ffi_i32");
    let mut fbin = env::temp_dir();
    fbin.push(format!("linc_test_phase24_ffi_i32_{}", process::id()));
    macho::write_macho_arm64_ex(&fbin, &fimg.bytes, &fimg.imports, &fimg.symbols, fimg.bss_size)
        .expect("macho ffi_i32");
    let (fc, fo) = run_native_binary(&fbin).expect("run ffi_i32");
    let _ = fs::remove_file(&fbin);
    assert_eq!(fc, 0);
    assert_eq!(fo, "-1\n");
}

#[test]
fn test_phase24_composite_val_struct_sret_and_fn_type_abi() {
    let src = r#"module phase24_composite_abi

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

struct @Float4
  x:f32
  y:f32
  z:f32
  w:f32
end

struct @Odd5
  a:u32
  b:u8
end

struct @Odd12
  a:i64
  b:i32
end

struct @Span16
  ptr:i64
  len:i64
end

struct @Big40
  a:i64
  b:i64
  c:i64
  d:i64
  e:i64
end

fn.type @RectTransform = (%r:val(@CGRect), %scale:f64) -> val(@CGRect) eff[io]
fn.type @NarrowCb = (%a:i8, %b:i32) -> i16 eff[pure]
fn.type @VoidLargeCb = (%big:val(@Big40), %out_ptr:i64) -> void eff[io]

const @sep:str = "|"

fn @scale_rect(%r:val(@CGRect), %scale:f64) -> val(@CGRect) eff[io]
  block @entry
    %out:i64 = stack.alloc.struct @CGRect
    %ro:i64 = field.ptr @CGRect.origin %r
    %rs:i64 = field.ptr @CGRect.size %r
    %oo:i64 = field.ptr @CGRect.origin %out
    %os:i64 = field.ptr @CGRect.size %out
    %x:f64 = field.load @CGPoint.x %ro
    %y:f64 = field.load @CGPoint.y %ro
    %w:f64 = field.load @CGSize.w %rs
    %h:f64 = field.load @CGSize.h %rs
    %nw:f64 = mul.f64 %w %scale
    %nh:f64 = mul.f64 %h %scale
    # Mutate incoming by-value %r to verify caller isolation!
    %z0:f64 = const.f64 0.0
    field.store @CGPoint.x %ro %z0
    field.store @CGPoint.x %oo %x
    field.store @CGPoint.y %oo %y
    field.store @CGSize.w %os %nw
    field.store @CGSize.h %os %nh
    ret.struct @CGRect %out
end

fn @add_f4(%a:val(@Float4), %b:val(@Float4)) -> val(@Float4) eff[io]
  block @entry
    %out:i64 = stack.alloc.struct @Float4
    %ax:f32 = field.load @Float4.x %a
    %ay:f32 = field.load @Float4.y %a
    %az:f32 = field.load @Float4.z %a
    %aw:f32 = field.load @Float4.w %a
    %bx:f32 = field.load @Float4.x %b
    %by:f32 = field.load @Float4.y %b
    %bz:f32 = field.load @Float4.z %b
    %bw:f32 = field.load @Float4.w %b
    %rx:f32 = add.f32 %ax %bx
    %ry:f32 = add.f32 %ay %by
    %rz:f32 = add.f32 %az %bz
    %rw:f32 = add.f32 %aw %bw
    field.store @Float4.x %out %rx
    field.store @Float4.y %out %ry
    field.store @Float4.z %out %rz
    field.store @Float4.w %out %rw
    ret.struct @Float4 %out
end

# HFA no-split overflow: 6 f64s (v_idx=6) + 4-reg HFA CGRect -> ENTIRE CGRect on stack, trailing f64 ALSO on stack!
fn @hfa_overflow(%f0:f64, %f1:f64, %f2:f64, %f3:f64, %f4:f64, %f5:f64, %r:val(@CGRect), %tail:f64) -> i64 eff[io]
  block @entry
    %ro:i64 = field.ptr @CGRect.origin %r
    %rs:i64 = field.ptr @CGRect.size %r
    %x:f64 = field.load @CGPoint.x %ro
    %y:f64 = field.load @CGPoint.y %ro
    %w:f64 = field.load @CGSize.w %rs
    %h:f64 = field.load @CGSize.h %rs
    %s0:f64 = add.f64 %f0 %f1
    %s1:f64 = add.f64 %s0 %f2
    %s2:f64 = add.f64 %s1 %f3
    %s3:f64 = add.f64 %s2 %f4
    %s4:f64 = add.f64 %s3 %f5
    %s5:f64 = add.f64 %s4 %x
    %s6:f64 = add.f64 %s5 %y
    %s7:f64 = add.f64 %s6 %w
    %s8:f64 = add.f64 %s7 %h
    %s9:f64 = add.f64 %s8 %tail
    %res:i64 = f64.to_i64 %s9
    ret.i64 %res
end

# Odd-size SmallGpr (5B and 12B) + 16B Span16 no-split overflow (7 GPRs + 2-reg Span16 -> stack!)
fn @bump_odd5(%v:val(@Odd5)) -> val(@Odd5) eff[io]
  block @entry
    %out:i64 = stack.alloc.struct @Odd5
    %a:i64 = field.load @Odd5.a %v
    %b:i64 = field.load @Odd5.b %v
    %c1:i64 = const.i64 1
    %na:i64 = add.i64 %a %c1
    %nb:i64 = add.i64 %b %c1
    field.store @Odd5.a %out %na
    field.store @Odd5.b %out %nb
    ret.struct @Odd5 %out
end

fn @bump_odd12(%v:val(@Odd12)) -> val(@Odd12) eff[io]
  block @entry
    %out:i64 = stack.alloc.struct @Odd12
    %a:i64 = field.load @Odd12.a %v
    %b:i64 = field.load @Odd12.b %v
    %c10:i64 = const.i64 10
    %na:i64 = add.i64 %a %c10
    %nb:i64 = sub.i64 %b %c10
    field.store @Odd12.a %out %na
    field.store @Odd12.b %out %nb
    ret.struct @Odd12 %out
end

fn @gpr_overflow(%g0:i64, %g1:i64, %g2:i64, %g3:i64, %g4:i64, %g5:i64, %g6:i64, %sp:val(@Span16), %tail:i64) -> val(@Span16) eff[io]
  block @entry
    %out:i64 = stack.alloc.struct @Span16
    %p:i64 = field.load @Span16.ptr %sp
    %l:i64 = field.load @Span16.len %sp
    %s0:i64 = add.i64 %g0 %g1
    %s1:i64 = add.i64 %s0 %g2
    %s2:i64 = add.i64 %s1 %g3
    %s3:i64 = add.i64 %s2 %g4
    %s4:i64 = add.i64 %s3 %g5
    %s5:i64 = add.i64 %s4 %g6
    %np:i64 = add.i64 %p %s5
    %nl:i64 = add.i64 %l %tail
    field.store @Span16.ptr %out %np
    field.store @Span16.len %out %nl
    ret.struct @Span16 %out
end

fn @small_helper(%x:i64) -> i64 eff[pure]
  block @entry
    %c3:i64 = const.i64 3
    %r:i64 = mul.i64 %x %c3
    ret.i64 %r
end

# LargeIndirect (40B): passed by caller copy ptr, returned via x8 (saved across nested call!)
fn @transform_big40(%in_b:val(@Big40)) -> val(@Big40) eff[io]
  block @entry
    %out:i64 = stack.alloc.struct @Big40
    %a:i64 = field.load @Big40.a %in_b
    %b:i64 = field.load @Big40.b %in_b
    %c:i64 = field.load @Big40.c %in_b
    %d:i64 = field.load @Big40.d %in_b
    %e:i64 = field.load @Big40.e %in_b
    # Mutate %in_b to verify caller's original Big40 is NOT overwritten!
    %z:i64 = const.i64 0
    field.store @Big40.a %in_b %z
    # Nested call before ret.struct proves x8 was saved in prologue!
    %na:i64 = call @small_helper(%a)
    %nb:i64 = call @small_helper(%b)
    field.store @Big40.a %out %na
    field.store @Big40.b %out %nb
    field.store @Big40.c %out %c
    field.store @Big40.d %out %d
    field.store @Big40.e %out %e
    ret.struct @Big40 %out
end

fn @narrow_cb_impl(%a:i8, %b:i32) -> i16 eff[pure]
  block @entry
    %s:i64 = add.i64 %a %b
    ret.i64 %s
end

fn @void_large_cb_impl(%big:val(@Big40), %out_ptr:i64) -> void eff[io]
  block @entry
    %a:i64 = field.load @Big40.a %big
    %e:i64 = field.load @Big40.e %big
    %s:i64 = add.i64 %a %e
    %z:i64 = const.i64 0
    mem.store.i64 %out_ptr %z %s
    ret.void
end

fn @main() -> i64 eff[io]
  block @entry
    %r_in:i64 = stack.alloc.struct @CGRect
    %r_out:i64 = stack.alloc.struct @CGRect
    %f4_a:i64 = stack.alloc.struct @Float4
    %f4_b:i64 = stack.alloc.struct @Float4
    %f4_o:i64 = stack.alloc.struct @Float4
    %o5_in:i64 = stack.alloc.struct @Odd5
    %o5_out:i64 = stack.alloc.struct @Odd5
    %o12_in:i64 = stack.alloc.struct @Odd12
    %o12_out:i64 = stack.alloc.struct @Odd12
    %sp_in:i64 = stack.alloc.struct @Span16
    %sp_out:i64 = stack.alloc.struct @Span16
    %b40_in:i64 = stack.alloc.struct @Big40
    %b40_out:i64 = stack.alloc.struct @Big40
    %cb_slot:i64 = stack.alloc 8 8
    %z:i64 = const.i64 0

    # 1. CGRect HFA via typed call.ptr.sret @RectTransform
    %ro:i64 = field.ptr @CGRect.origin %r_in
    %rs:i64 = field.ptr @CGRect.size %r_in
    %d10:f64 = const.f64 10.0
    %d20:f64 = const.f64 20.0
    %d30:f64 = const.f64 30.0
    %d40:f64 = const.f64 40.0
    %d2:f64 = const.f64 2.0
    field.store @CGPoint.x %ro %d10
    field.store @CGPoint.y %ro %d20
    field.store @CGSize.w %rs %d30
    field.store @CGSize.h %rs %d40
    %fp_rect:i64 = fn.ptr @scale_rect
    call.ptr.sret @RectTransform @CGRect %r_out %fp_rect(%r_in, %d2)
    # Caller's r_in.origin.x must still be 10.0!
    %orig_x:f64 = field.load @CGPoint.x %ro
    %out_s:i64 = field.ptr @CGRect.size %r_out
    %out_w:f64 = field.load @CGSize.w %out_s
    %out_h:f64 = field.load @CGSize.h %out_s
    %rect_sum_f:f64 = add.f64 %orig_x %out_w
    %rect_sum_f2:f64 = add.f64 %rect_sum_f %out_h
    %rect_sum:i64 = f64.to_i64 %rect_sum_f2

    # 2. Float4 4x f32 HFA
    %f1:f32 = const.f32 1.0
    %f2:f32 = const.f32 2.0
    %f3:f32 = const.f32 3.0
    %f4:f32 = const.f32 4.0
    field.store @Float4.x %f4_a %f1
    field.store @Float4.y %f4_a %f2
    field.store @Float4.z %f4_a %f3
    field.store @Float4.w %f4_a %f4
    field.store @Float4.x %f4_b %f4
    field.store @Float4.y %f4_b %f3
    field.store @Float4.z %f4_b %f2
    field.store @Float4.w %f4_b %f1
    call.sret @Float4 %f4_o @add_f4(%f4_a, %f4_b)
    %f4x:f32 = field.load @Float4.x %f4_o
    %f4w:f32 = field.load @Float4.w %f4_o
    %f4s:f32 = add.f32 %f4x %f4w
    %f4i:i64 = f32.to_i64 %f4s

    # 3. HFA no-split overflow
    %d1:f64 = const.f64 1.0
    %d5:f64 = const.f64 5.0
    %hfa_ovf:i64 = call @hfa_overflow(%d1, %d1, %d1, %d1, %d1, %d1, %r_in, %d5)

    # 4. Odd5 (5B) & Odd12 (12B) & Span16 no-split GPR overflow
    %c1000:i64 = const.i64 1000
    %c41:i64 = const.i64 41
    field.store @Odd5.a %o5_in %c1000
    field.store @Odd5.b %o5_in %c41
    call.sret @Odd5 %o5_out @bump_odd5(%o5_in)
    %o5a:i64 = field.load @Odd5.a %o5_out
    %o5b:i64 = field.load @Odd5.b %o5_out
    %o5sum:i64 = add.i64 %o5a %o5b

    %c500:i64 = const.i64 500
    %cneg20:i64 = const.i64 -20
    field.store @Odd12.a %o12_in %c500
    field.store @Odd12.b %o12_in %cneg20
    call.sret @Odd12 %o12_out @bump_odd12(%o12_in)
    %o12a:i64 = field.load @Odd12.a %o12_out
    %o12b:i64 = field.load @Odd12.b %o12_out
    %o12sum:i64 = add.i64 %o12a %o12b

    %c1:i64 = const.i64 1
    %c2:i64 = const.i64 2
    %c3:i64 = const.i64 3
    %c4:i64 = const.i64 4
    %c5:i64 = const.i64 5
    %c6:i64 = const.i64 6
    %c7:i64 = const.i64 7
    %c100:i64 = const.i64 100
    %c200:i64 = const.i64 200
    %c9:i64 = const.i64 9
    field.store @Span16.ptr %sp_in %c100
    field.store @Span16.len %sp_in %c200
    call.sret @Span16 %sp_out @gpr_overflow(%c1, %c2, %c3, %c4, %c5, %c6, %c7, %sp_in, %c9)
    %spp:i64 = field.load @Span16.ptr %sp_out
    %spl:i64 = field.load @Span16.len %sp_out
    %spsum:i64 = add.i64 %spp %spl

    # 5. LargeIndirect 40B (caller isolation + x8 sret across nested call) + typed call.ptr / call.ptr.void
    field.store @Big40.a %b40_in %c10
    field.store @Big40.b %b40_in %c20
    field.store @Big40.c %b40_in %c30
    field.store @Big40.d %b40_in %c40
    field.store @Big40.e %b40_in %c50
    call.sret @Big40 %b40_out @transform_big40(%b40_in)
    %orig_ba:i64 = field.load @Big40.a %b40_in
    %out_ba:i64 = field.load @Big40.a %b40_out
    %out_bb:i64 = field.load @Big40.b %b40_out
    %out_be:i64 = field.load @Big40.e %b40_out
    %b40_sum1:i64 = add.i64 %orig_ba %out_ba
    %b40_sum2:i64 = add.i64 %b40_sum1 %out_bb
    %b40_sum:i64 = add.i64 %b40_sum2 %out_be

    %fp_ncb:i64 = fn.ptr @narrow_cb_impl
    %k251:i64 = const.i64 251
    %k_neg100:i64 = const.i64 -100
    %ncb_res:i64 = call.ptr @NarrowCb %fp_ncb(%k251, %k_neg100)

    %fp_vcb:i64 = fn.ptr @void_large_cb_impl
    call.ptr.void @VoidLargeCb %fp_vcb(%b40_in, %cb_slot)
    %vcb_res:i64 = mem.load.i64 %cb_slot %z

    io.write_i64 %rect_sum
    io.write_str @sep
    io.write_i64 %f4i
    io.write_str @sep
    io.write_i64 %hfa_ovf
    io.write_str @sep
    io.write_i64 %o5sum
    io.write_str @sep
    io.write_i64 %o12sum
    io.write_str @sep
    io.write_i64 %spsum
    io.write_str @sep
    io.write_i64 %b40_sum
    io.write_str @sep
    io.write_i64 %ncb_res
    io.write_str @sep
    io.write_i64 %vcb_res
    io.write_nl
    ret.i64 %z
end
"#;
    // Fix minor missing constants (%c10..%c50) — let's check: wait! We used %c10..%c50 in #5, let's ensure they're defined!
    let src = src.replace(
        "    # 5. LargeIndirect 40B (caller isolation + x8 sret across nested call) + typed call.ptr / call.ptr.void\n",
        "    # 5. LargeIndirect 40B (caller isolation + x8 sret across nested call) + typed call.ptr / call.ptr.void\n    %c10:i64 = const.i64 10\n    %c20:i64 = const.i64 20\n    %c30:i64 = const.i64 30\n    %c40:i64 = const.i64 40\n    %c50:i64 = const.i64 50\n",
    );

    let prog = frontend::parse_program(&src).expect("parse phase24 composite");
    let c1 = frontend::format_canonical(&prog);
    let c2 = frontend::format_canonical(&frontend::parse_program(&c1).expect("reparse composite"));
    assert_eq!(c1, c2, "canon not idempotent for composite ABI");

    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "composite diags: {:?}", rep.diagnostics);

    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm composite");
    assert_eq!(vm_c, 0);
    // rect_sum = 10 + 60 + 80 = 150
    // f4i = 5 + 5 = 10
    // hfa_ovf = 6 + (10+20+30+40) + 5 = 111
    // o5sum = 1001 + 42 = 1043
    // o12sum = 510 + (-30) = 480
    // spsum = (100+28) + (200+9) = 337
    // b40_sum = 10 + 30 + 60 + 50 = 150
    // ncb_res = -5 + (-100) = -105
    // vcb_res = 10 + 50 = 60
    assert_eq!(vm_o, "150|10|111|1043|480|337|150|-105|60\n");

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt composite diags: {:?}", opt_rep.diagnostics);
    let (ovm_c, ovm_o) = vm::run_main(&opt_prog).expect("vm opt composite");
    assert_eq!(ovm_c, vm_c);
    assert_eq!(ovm_o, vm_o);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile composite");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_phase24_comp_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho composite");
        let (nc, no) = run_native_binary(&bin).expect("run composite native");
        let _ = fs::remove_file(&bin);
        assert_eq!(nc, 0, "composite exit != 0 ({})", tag);
        assert_eq!(no, vm_o, "composite stdout mismatch ({})", tag);
    }
}

#[test]
fn test_phase25_debug_checks_traps_backtrace_and_release_clean() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_phase25_dbg_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir phase25 dbg");

    // Helper module with 2 frames (mid -> leaf) and contract/bounds/null trap triggers
    fs::write(
        dir.join("helper.linc"),
        r#"module helper

pub struct @Arr4
  items:i64[4]
end

pub fn @leaf_div(%a:i64, %b:i64) -> i64 eff[io]
  block @entry
    %r:i64 = div.i64 %a %b
    ret.i64 %r
end

pub fn @mid_div(%a:i64, %b:i64) -> i64 eff[io]
  block @entry
    %r:i64 = call @leaf_div(%a, %b)
    ret.i64 %r
end

pub fn @do_null(%p:i64) -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %v:i64 = mem.load.i64 %p %z
    ret.i64 %v
end

pub fn @do_bounds(%idx:i64) -> i64 eff[io]
  block @entry
    %arr:i64 = stack.alloc.struct @Arr4
    %v:i64 = field.elem_load @Arr4.items %arr %idx
    ret.i64 %v
end

pub fn @do_pre(%x:i64) -> i64 eff[io]
  pre ge.i64 %x 10
  block @entry
    ret.i64 %x
end

pub fn @do_post(%x:i64) -> i64 eff[io]
  post gt.i64 %ret %x
  block @entry
    %c1:i64 = const.i64 1
    %r:i64 = sub.i64 %x %c1
    ret.i64 %r
end
"#,
    )
    .expect("write helper");

    let run_case = |mode_id: i64, expected_code: &str, check_3_frames: bool| {
        let entry = dir.join(format!("case_{}.linc", mode_id));
        let main_src = format!(
            r#"module dbg_case
import "helper.linc" as h

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    %c10:i64 = const.i64 10
    %c5:i64 = const.i64 5
    %neg1:i64 = const.i64 -1
    %c4:i64 = const.i64 4
    %m:i64 = const.i64 {}
    %c0:i64 = const.i64 0
    %c1:i64 = const.i64 1
    %c2:i64 = const.i64 2
    %c3:i64 = const.i64 3
    %c_5:i64 = const.i64 5
    %is0:bool = eq.i64 %m %c0
    cbr %is0 @t_div @n1
  block @t_div
    %r0:i64 = call @h::mid_div(%c10, %z)
    ret.i64 %r0
  block @n1
    %is1:bool = eq.i64 %m %c1
    cbr %is1 @t_null @n2
  block @t_null
    %r1:i64 = call @h::do_null(%z)
    ret.i64 %r1
  block @n2
    %is2:bool = eq.i64 %m %c2
    cbr %is2 @t_bneg @n3
  block @t_bneg
    %r2:i64 = call @h::do_bounds(%neg1)
    ret.i64 %r2
  block @n3
    %is3:bool = eq.i64 %m %c3
    cbr %is3 @t_bhi @n4
  block @t_bhi
    %r3:i64 = call @h::do_bounds(%c4)
    ret.i64 %r3
  block @n4
    %is4:bool = eq.i64 %m %c4
    cbr %is4 @t_pre @t_post
  block @t_pre
    %r4:i64 = call @h::do_pre(%c_5)
    ret.i64 %r4
  block @t_post
    %r5:i64 = call @h::do_post(%c5)
    ret.i64 %r5
end
"#,
            mode_id
        );
        fs::write(&entry, &main_src).expect("write case");
        let prog = frontend::load_program_from_file(&entry).expect("load case");
        let rep = sema::check_program_static(&prog);
        assert!(rep.diagnostics.is_empty(), "case {} diags: {:?}", mode_id, rep.diagnostics);

        for (tag, do_opt) in [("opt", true), ("noopt", false)] {
            let bp = if do_opt {
                opt::optimize_program_with_options(&prog, true)
            } else {
                prog.clone()
            };
            let img = arm64::compile_program_with_options(
                &bp,
                arm64::CompileOptions { debug_checks: true, ..Default::default() },
            )
                .expect("compile dbg");
            let mut bin = env::temp_dir();
            bin.push(format!("linc_test_p25_dbg_{}_{}_{}", mode_id, tag, process::id()));
            macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
                .expect("macho dbg");
            let (code, _out, err) = run_native_binary_full(&bin, &[], &[]).expect("run dbg");
            let _ = fs::remove_file(&bin);
            assert_eq!(code, 101, "case {} ({}) expected exit 101, got {}; stderr={}", mode_id, tag, code, err);
            let needle = format!("\"linc_trap\":\"{}\"", expected_code);
            assert!(err.contains(&needle), "case {} ({}) missing {} in stderr: {}", mode_id, tag, needle, err);
            assert!(err.contains("\"file\":") && err.contains("\"line\":") && err.contains("\"backtrace\":["), "malformed JSON stderr: {}", err);
            if check_3_frames {
                assert!(err.contains("helper.linc"), "expected helper.linc in stderr: {}", err);
                assert!(err.contains("leaf_div") && err.contains("mid_div") && err.contains("main"), "expected 3 frames in backtrace: {}", err);
            }
        }
    };

    run_case(0, "E_DIV_ZERO", true);
    run_case(1, "E_NULL_PTR", false);
    run_case(2, "E_BOUNDS", false);
    run_case(3, "E_BOUNDS", false);
    run_case(4, "E_PRE_FAILED", false);
    run_case(5, "E_POST_FAILED", false);

    // Release build (`debug_checks = false`) must have ZERO `__linc_panic_trap` symbol in `nm`!
    let rel_prog = frontend::load_program_from_file(&dir.join("case_0.linc")).expect("load rel");
    let rel_opt = opt::optimize_program_with_options(&rel_prog, false);
    let rel_img = arm64::compile_program_with_options(
        &rel_opt,
        arm64::CompileOptions { debug_checks: false, ..Default::default() },
    )
        .expect("compile rel");
    let mut rel_bin = env::temp_dir();
    rel_bin.push(format!("linc_test_p25_rel_{}", process::id()));
    macho::write_macho_arm64_ex(&rel_bin, &rel_img.bytes, &rel_img.imports, &rel_img.symbols, rel_img.bss_size)
        .expect("macho rel");
    let nm_out = Command::new("/usr/bin/nm").arg(&rel_bin).output().expect("nm rel");
    let _ = fs::remove_file(&rel_bin);
    assert!(nm_out.status.success());
    let nm_txt = String::from_utf8_lossy(&nm_out.stdout);
    assert!(!nm_txt.contains("__linc_panic_trap"), "release binary leaked __linc_panic_trap:\n{}", nm_txt);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase25_project_manifest_paths_and_profiles() {
    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_phase25_proj_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/engine")).expect("mkdir");

    fs::write(
        dir.join("linc.toml"),
        r#"[package]
name = "demo-cli"
version = "0.2.0"
entry = "src/main.linc"
kind = "cli"
min_macos = "14.2"

[paths]
engine = "src/engine"

[profile.dev]
opt = true
debug_checks = true

[profile.release]
opt = true
debug_checks = false
"#,
    )
    .expect("write toml");

    fs::write(
        dir.join("src/engine/math.linc"),
        "module math\npub fn @mul3(%x:i64) -> i64 eff[pure]\n  block @entry\n    %c3:i64 = const.i64 3\n    %r:i64 = mul.i64 %x %c3\n    ret.i64 %r\nend\n",
    )
    .expect("write math");

    fs::write(
        dir.join("src/main.linc"),
        "module main\nimport \"engine/math.linc\" as math\nfn @main() -> i64 eff[io]\n  block @entry\n    %c14:i64 = const.i64 14\n    %r:i64 = call @math::mul3(%c14)\n    io.write_i64 %r\n    io.write_nl\n    %z:i64 = const.i64 0\n    ret.i64 %z\nend\n",
    )
    .expect("write main");

    // Resolve via directory AND via explicit linc.toml
    let spec_dir = project::resolve_project_input(&dir).expect("resolve dir");
    let spec_toml = project::resolve_project_input(&dir.join("linc.toml")).expect("resolve toml");
    assert_eq!(spec_dir.name, "demo-cli");
    assert_eq!(spec_dir.version, "0.2.0");
    assert_eq!(spec_dir.min_macos, (14, 2));
    assert!(spec_dir.dev_profile.debug_checks);
    assert!(!spec_dir.release_profile.debug_checks);
    assert_eq!(spec_dir.entry_path, spec_toml.entry_path);

    let prog = frontend::load_program_with_roots(&spec_dir.entry_path, &spec_dir.module_roots)
        .expect("load with roots");
    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm");
    assert_eq!(vm_c, 0);
    assert_eq!(vm_o, "42\n");

    // Standalone .linc defaults: opt = true, debug_checks = false
    let standalone = project::resolve_project_input(&dir.join("src/engine/math.linc")).expect("standalone");
    assert!(standalone.dev_profile.opt && !standalone.dev_profile.debug_checks);

    // Strict manifest errors: unknown key, missing [bundle] for gui, reserved `std` alias
    assert!(project::parse_manifest_str("[package]\nname = \"x\"\nentry = \"a.linc\"\nbogus = 1\n", &dir).is_err());
    assert!(project::parse_manifest_str("[package]\nname = \"x\"\nentry = \"a.linc\"\nkind = \"gui\"\n", &dir).is_err());
    assert!(project::parse_manifest_str("[package]\nname = \"x\"\nentry = \"a.linc\"\n[paths]\nstd = \"my_std\"\n", &dir).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase28_content_addressed_check_cache() {
    use crate::check_program_with_cache;
    use std::collections::BTreeMap;

    let mut dir = env::temp_dir();
    dir.push(format!("linc_test_phase28_cache_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir phase28 cache");
    let cache_dir = dir.join(".linc-cache");

    let dep_v1 = r#"module dep

fn @priv_offset() -> i64 eff[pure]
  block @entry
    %k:i64 = const.i64 1
    ret.i64 %k
end

pub fn @inc_nonneg(%x:i64) -> i64 eff[pure]
  pre ge.i64 %x 0
  post gt.i64 %ret 0
  block @entry
    %o:i64 = call @priv_offset()
    %r:i64 = add.i64 %x %o
    ret.i64 %r
end

test t_dep_inc call @inc_nonneg(5) == 6
"#;

    let main_src = r#"module main

import "./dep.linc" as dep

pub fn @double_inc(%x:i64) -> i64 eff[pure]
  pre ge.i64 %x 0
  post ge.i64 %ret 2
  block @entry
    %a:i64 = call @dep::inc_nonneg(%x)
    %b:i64 = call @dep::inc_nonneg(%a)
    ret.i64 %b
end

fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    ret.i64 %z
end

test t_main_double call @double_inc(3) == 5
"#;

    let dep_path = dir.join("dep.linc");
    let main_path = dir.join("main.linc");
    fs::write(&dep_path, dep_v1).expect("write dep v1");
    fs::write(&main_path, main_src).expect("write main");

    let roots = BTreeMap::new();
    let cache = frontend::CheckCache::open(&cache_dir);

    // 1. Cold run: 0 hits, 2 misses; tests & contract samples run.
    let (prog1, dig1) =
        frontend::load_program_with_roots_and_digests(&main_path, &roots).expect("load cold");
    let (rep1, hits1, misses1) = check_program_with_cache(&prog1, &dig1, &cache);
    assert!(rep1.diagnostics.is_empty(), "cold diags: {:?}", rep1.diagnostics);
    assert_eq!(hits1, 0);
    assert_eq!(misses1, 2);
    assert!(rep1.tests_passed >= 2);
    assert!(rep1.contract_samples_checked > 0);

    // 2. Warm run: 2 hits, 0 misses; 0 contract samples checked.
    let (prog2, dig2) =
        frontend::load_program_with_roots_and_digests(&main_path, &roots).expect("load warm");
    let (rep2, hits2, misses2) = check_program_with_cache(&prog2, &dig2, &cache);
    assert!(rep2.diagnostics.is_empty(), "warm diags: {:?}", rep2.diagnostics);
    assert_eq!(hits2, 2);
    assert_eq!(misses2, 0);
    assert_eq!(rep2.contract_samples_checked, 0);
    assert_eq!(rep2.tests_passed, 0);

    // 3. Edit dep private body only (semantics preserved): dep misses, main still hits!
    let dep_v2_priv = r#"module dep

fn @priv_offset() -> i64 eff[pure]
  block @entry
    %a:i64 = const.i64 3
    %b:i64 = const.i64 2
    %k:i64 = sub.i64 %a %b
    ret.i64 %k
end

pub fn @inc_nonneg(%x:i64) -> i64 eff[pure]
  pre ge.i64 %x 0
  post gt.i64 %ret 0
  block @entry
    %o:i64 = call @priv_offset()
    %r:i64 = add.i64 %x %o
    ret.i64 %r
end

test t_dep_inc call @inc_nonneg(5) == 6
"#;
    fs::write(&dep_path, dep_v2_priv).expect("write dep v2 priv");
    let (prog3, dig3) =
        frontend::load_program_with_roots_and_digests(&main_path, &roots).expect("load priv edit");
    let (rep3, hits3, misses3) = check_program_with_cache(&prog3, &dig3, &cache);
    assert!(rep3.diagnostics.is_empty(), "priv edit diags: {:?}", rep3.diagnostics);
    assert_eq!(hits3, 1, "main must stay cached when only dep private body changed");
    assert_eq!(misses3, 1, "dep must miss when its body changed");

    // 4. Edit dep `pub fn` contract: both dep and main must miss!
    let dep_v3_pub = dep_v2_priv.replace("post gt.i64 %ret 0", "post ge.i64 %ret 1");
    fs::write(&dep_path, &dep_v3_pub).expect("write dep v3 pub");
    let (prog4, dig4) =
        frontend::load_program_with_roots_and_digests(&main_path, &roots).expect("load pub edit");
    let (rep4, hits4, misses4) = check_program_with_cache(&prog4, &dig4, &cache);
    assert!(rep4.diagnostics.is_empty(), "pub edit diags: {:?}", rep4.diagnostics);
    assert_eq!(hits4, 0, "both dep and main must miss on pub contract change");
    assert_eq!(misses4, 2);

    // 5. Failing module must NOT be cached: second run still emits E_CONTRACT_COUNTEREXAMPLE.
    let bad_dep = r#"module dep

pub fn @inc_nonneg(%x:i64) -> i64 eff[pure]
  pre ge.i64 %x 0
  post gt.i64 %ret 100
  block @entry
    %c1:i64 = const.i64 1
    %r:i64 = add.i64 %x %c1
    ret.i64 %r
end
"#;
    fs::write(&dep_path, bad_dep).expect("write bad dep");
    for attempt in 0..2 {
        let (prog_bad, dig_bad) =
            frontend::load_program_with_roots_and_digests(&main_path, &roots).expect("load bad");
        let (rep_bad, _, _) = check_program_with_cache(&prog_bad, &dig_bad, &cache);
        assert!(
            rep_bad.diagnostics.iter().any(|d| d.code == "E_CONTRACT_COUNTEREXAMPLE"),
            "attempt {} expected E_CONTRACT_COUNTEREXAMPLE, got {:?}",
            attempt,
            rep_bad.diagnostics
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase29_darwin_variadic_snprintf_abi_native() {
    // Zero fixed params before `...` must fail parsing with E_PARSE.
    let bad_src = r#"module bad_var
extern "/usr/lib/libSystem.B.dylib" fn @bad(...) -> i32 as "_printf"
fn @main() -> i64 eff[io]
  block @entry
    %z:i64 = const.i64 0
    ret.i64 %z
end
"#;
    let bad_diags = frontend::parse_program(bad_src).expect_err("expected E_PARSE for (...)");
    assert!(
        bad_diags.iter().any(|d| d.code == "E_PARSE"),
        "expected E_PARSE, got {:?}",
        bad_diags
    );

    let src = r#"module p29_variadic

extern "/usr/lib/libSystem.B.dylib" fn @c_snprintf(%buf:i64, %n:i64, %fmt:i64, ...) -> i32 as "_snprintf"

const @fmt1:str = "%d %lld %.2f %.2f %s %d"
const @fmt2:str = "%d|%d|%d|%d|%.1f|%.1f|%s|%d|%lld"
const @s_linc:str = "linc"
const @s_ok:str = "ok"
const @sep:str = ":"

fn @main() -> i64 eff[io]
  block @entry
    %buf1:i64 = stack.alloc 128 8
    %buf2:i64 = stack.alloc 128 8
    %c128:i64 = const.i64 128
    %z:i64 = const.i64 0

    # 1. Mixed variadic args: i64 (int), i64 (lld), f64, f32 (promoted to f64), cstr, bool
    %f1:i64 = str.ptr @fmt1
    %v_neg42:i64 = const.i64 -42
    %v_big:i64 = const.i64 9876543210
    %v_f64:f64 = const.f64 3.25
    %v_f32:f32 = const.f32 1.75
    %v_str:i64 = str.ptr @s_linc
    %v_true:bool = const.bool true
    %n1:i64 = call @c_snprintf(%buf1, %c128, %f1, %v_neg42, %v_big, %v_f64, %v_f32, %v_str, %v_true)

    io.write_i64 %n1
    io.write_str @sep
    io.write_buf %buf1 %n1
    io.write_nl

    # 2. >8 total args (3 fixed + 9 variadic mixed args)
    %f2:i64 = str.ptr @fmt2
    %c1:i64 = const.i64 1
    %c2:i64 = const.i64 2
    %c3:i64 = const.i64 3
    %c4:i64 = const.i64 4
    %d55:f64 = const.f64 5.5
    %s65:f32 = const.f32 6.5
    %p_ok:i64 = str.ptr @s_ok
    %b_false:bool = const.bool false
    %v_nbig:i64 = const.i64 -9999999999
    %n2:i64 = call @c_snprintf(%buf2, %c128, %f2, %c1, %c2, %c3, %c4, %d55, %s65, %p_ok, %b_false, %v_nbig)

    io.write_i64 %n2
    io.write_str @sep
    io.write_buf %buf2 %n2
    io.write_nl

    ret.i64 %z
end
"#;

    let prog = frontend::parse_program(src).expect("parse variadic");
    let c1 = frontend::format_canonical(&prog);
    assert!(c1.contains(", ...) -> i32"), "canon missing `, ...`: {}", c1);
    let c2 = frontend::format_canonical(&frontend::parse_program(&c1).expect("reparse variadic"));
    assert_eq!(c1, c2, "canon not idempotent for variadic extern fn");

    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "variadic diags: {:?}", rep.diagnostics);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(opt_rep.diagnostics.is_empty(), "opt variadic diags: {:?}", opt_rep.diagnostics);

    let expected = "31:-42 9876543210 3.25 1.75 linc 1\n32:1|2|3|4|5.5|6.5|ok|0|-9999999999\n";
    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile variadic");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_p29_var_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho variadic");
        let (nc, no, ne) = run_native_binary_full(&bin, &[], &[]).expect("run variadic");
        let _ = fs::remove_file(&bin);
        assert_eq!(nc, 0, "variadic exit != 0 ({}) stderr={}", tag, ne);
        assert_eq!(no, expected, "variadic stdout mismatch ({})", tag);
    }
}

#[test]
fn test_phase29_inline_stack_alloc_after_call_and_fminnm_fmaxnm() {
    let src = r#"module p29_inl_fminmax

struct @Pair
  a:i64
  b:i64
end

const @sep:str = "|"

fn @tiny_add(%x:i64, %y:i64) -> i64 eff[pure]
  block @entry
    %r:i64 = add.i64 %x %y
    ret.i64 %r
end

fn @clamp_f64(%a:f64) -> f64 eff[pure]
  block @entry
    %hi:f64 = const.f64 1.0
    %lo:f64 = const.f64 -2.5
    %c1:bool = lt.f64 %a %hi
    %m1:f64 = select.f64 %c1 %a %hi
    %c2:bool = gt.f64 %m1 %lo
    %m2:f64 = select.f64 %c2 %m1 %lo
    ret.f64 %m2
end

fn @clamp_f32(%a:f32) -> f32 eff[pure]
  block @entry
    %hi:f32 = const.f32 1.0
    %lo:f32 = const.f32 -2.5
    %c1:bool = lt.f32 %a %hi
    %m1:f32 = select.f32 %c1 %a %hi
    %c2:bool = gt.f32 %m1 %lo
    %m2:f32 = select.f32 %c2 %m1 %lo
    ret.f32 %m2
end

fn @clamp_zero_f64(%a:f64) -> f64 eff[pure]
  block @entry
    %z0:f64 = const.f64 0.0
    %c1:bool = lt.f64 %a %z0
    %m1:f64 = select.f64 %c1 %a %z0
    ret.f64 %m1
end

fn @main() -> i64 eff[io]
  block @entry
    # Inlineable call BEFORE stack.alloc & stack.alloc.struct in @entry!
    %c10:i64 = const.i64 10
    %c32:i64 = const.i64 32
    %sum:i64 = call @tiny_add(%c10, %c32)

    %buf:i64 = stack.alloc 16 8
    %pair:i64 = stack.alloc.struct @Pair
    %z:i64 = const.i64 0
    mem.store.i64 %buf %z %sum
    %loaded:i64 = mem.load.i64 %buf %z
    field.store @Pair.a %pair %loaded
    field.store @Pair.b %pair %c10
    %pa:i64 = field.load @Pair.a %pair
    %pb:i64 = field.load @Pair.b %pair
    %pab:i64 = add.i64 %pa %pb

    # fminnm / fmaxnm f64 tests (normal, high, low, NaN, -0.0)
    %d_mid:f64 = const.f64 0.25
    %d_hi:f64 = const.f64 5.0
    %d_lo:f64 = const.f64 -9.0
    %nan_d_bits:i64 = const.i64 9221120237041090560
    %d_nan:f64 = f64.from_bits %nan_d_bits
    %nzero_d_bits:i64 = const.i64 -9223372036854775808
    %d_nzero:f64 = f64.from_bits %nzero_d_bits
    %d_pzero:f64 = const.f64 0.0

    %r_d1:f64 = call @clamp_f64(%d_mid)
    %r_d2:f64 = call @clamp_f64(%d_hi)
    %r_d3:f64 = call @clamp_f64(%d_lo)
    %r_d4:f64 = call @clamp_f64(%d_nan)
    %r_d5:f64 = call @clamp_f64(%d_nzero)
    %r_z1:f64 = call @clamp_zero_f64(%d_nzero)
    %r_z2:f64 = call @clamp_zero_f64(%d_pzero)
    %r_z3:f64 = call @clamp_zero_f64(%d_nan)

    # fminnm / fmaxnm f32 tests (normal, high, low, NaN)
    %s_mid:f32 = const.f32 -0.5
    %s_hi:f32 = const.f32 4.0
    %s_lo:f32 = const.f32 -8.0
    %nan_s_bits:i64 = const.i64 2143289344
    %s_nan:f32 = f32.from_bits %nan_s_bits

    %r_s1:f32 = call @clamp_f32(%s_mid)
    %r_s2:f32 = call @clamp_f32(%s_hi)
    %r_s3:f32 = call @clamp_f32(%s_lo)
    %r_s4:f32 = call @clamp_f32(%s_nan)

    %bd1:i64 = f64.to_bits %r_d1
    %bd2:i64 = f64.to_bits %r_d2
    %bd3:i64 = f64.to_bits %r_d3
    %bd4:i64 = f64.to_bits %r_d4
    %bd5:i64 = f64.to_bits %r_d5
    %bz1:i64 = f64.to_bits %r_z1
    %bz2:i64 = f64.to_bits %r_z2
    %bz3:i64 = f64.to_bits %r_z3
    %bs1:i64 = f32.to_bits %r_s1
    %bs2:i64 = f32.to_bits %r_s2
    %bs3:i64 = f32.to_bits %r_s3
    %bs4:i64 = f32.to_bits %r_s4

    io.write_i64 %pab
    io.write_str @sep
    io.write_i64 %bd1
    io.write_str @sep
    io.write_i64 %bd2
    io.write_str @sep
    io.write_i64 %bd3
    io.write_str @sep
    io.write_i64 %bd4
    io.write_str @sep
    io.write_i64 %bd5
    io.write_nl

    io.write_i64 %bz1
    io.write_str @sep
    io.write_i64 %bz2
    io.write_str @sep
    io.write_i64 %bz3
    io.write_str @sep
    io.write_i64 %bs1
    io.write_str @sep
    io.write_i64 %bs2
    io.write_str @sep
    io.write_i64 %bs3
    io.write_str @sep
    io.write_i64 %bs4
    io.write_nl

    ret.i64 %z
end
"#;

    let prog = frontend::parse_program(src).expect("parse p29_inl_fminmax");
    let rep = check_program_full(&prog);
    assert!(rep.diagnostics.is_empty(), "p29 diags: {:?}", rep.diagnostics);

    let (vm_c, vm_o) = vm::run_main(&prog).expect("vm p29");
    assert_eq!(vm_c, 0);

    let opt_prog = opt::optimize_program(&prog);
    let opt_rep = check_program_full(&opt_prog);
    assert!(
        opt_rep.diagnostics.is_empty(),
        "opt p29 diags (must not emit E_STACK_ALLOC_NON_ENTRY): {:?}",
        opt_rep.diagnostics
    );
    let (ovm_c, ovm_o) = vm::run_main(&opt_prog).expect("vm opt p29");
    assert_eq!(ovm_c, 0);
    assert_eq!(ovm_o, vm_o);

    for (tag, p) in [("opt", &opt_prog), ("noopt", &prog)] {
        let img = arm64::compile_program(p).expect("compile p29");
        let mut bin = env::temp_dir();
        bin.push(format!("linc_test_p29_fmm_{}_{}", tag, process::id()));
        macho::write_macho_arm64_ex(&bin, &img.bytes, &img.imports, &img.symbols, img.bss_size)
            .expect("macho p29");

        if tag == "noopt" {
            // Uninlined functions let us verify exact ARM64 fminnm/fmaxnm vs K==0.0 fcsel encodings!
            let dis = Command::new("/usr/bin/otool")
                .args(["-tV", bin.to_str().unwrap()])
                .output()
                .expect("otool p29");
            assert!(dis.status.success());
            let txt = String::from_utf8_lossy(&dis.stdout);
            assert!(txt.contains("fminnm\td"), "missing fminnm d in otool:\n{}", txt);
            assert!(txt.contains("fmaxnm\td"), "missing fmaxnm d in otool:\n{}", txt);
            assert!(txt.contains("fminnm\ts"), "missing fminnm s in otool:\n{}", txt);
            assert!(txt.contains("fmaxnm\ts"), "missing fmaxnm s in otool:\n{}", txt);
            // In _fn_clamp_zero_f64, K == 0.0 must stay fcsel (not fminnm)
            let zero_fn = txt
                .split("_fn_clamp_zero_f64:")
                .nth(1)
                .and_then(|s| s.split("_fn_").next())
                .expect("find _fn_clamp_zero_f64 in otool");
            assert!(
                zero_fn.contains("fcsel\td") && !zero_fn.contains("fminnm"),
                "K==0.0 clamp must stay fcsel, got:\n{}",
                zero_fn
            );
        }

        let (nc, no) = run_native_binary(&bin).expect("run p29 native");
        let _ = fs::remove_file(&bin);
        assert_eq!(nc, 0, "p29 exit != 0 ({})", tag);
        assert_eq!(no, vm_o, "p29 stdout mismatch ({})", tag);
    }
}

#[test]
fn module_check_tests_runs_only_target_module_tests_and_contracts() {
    let dir = env::temp_dir().join(format!("linc_mod_tests_{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let dep_path = dir.join("dep.linc");
    fs::write(
        &dep_path,
        r#"module dep

pub fn @inc(%x:i64) -> i64 eff[pure]
  block @entry
    %c1:i64 = const.i64 1
    %r:i64 = add.i64 %x %c1
    ret.i64 %r
end

test dep_failing_test call @inc(1) == 999
"#,
    )
    .expect("write dep");

    let ok_mod = dir.join("ok_mod.linc");
    fs::write(
        &ok_mod,
        r#"module ok_mod
import "./dep.linc" as dep

pub fn @double_inc(%x:i64) -> i64 eff[pure]
  pre ge.i64 %x 0
  post ge.i64 %ret 2
  block @entry
    %a:i64 = call @dep::inc(%x)
    %b:i64 = call @dep::inc(%a)
    ret.i64 %b
end

test ok_zero call @double_inc(0) == 2
test ok_five call @double_inc(5) == 7
"#,
    )
    .expect("write ok_mod");

    // Full check fails because dep_failing_test runs.
    let full_prog = frontend::load_program_from_file(&ok_mod).expect("load ok_mod");
    let full_rep = check_program_full(&full_prog);
    assert!(
        full_rep.diagnostics.iter().any(|d| d.code == "E_TEST_FAILED"),
        "expected full check to catch dep_failing_test, got {:?}",
        full_rep.diagnostics
    );

    // Module+tests check runs ONLY ok_mod's embedded tests & contracts, skipping dep's failing test!
    let mod_rep = crate::check_program_module_tests(&full_prog);
    assert!(
        mod_rep.diagnostics.is_empty(),
        "module+tests check should pass, got {:?}",
        mod_rep.diagnostics
    );
    assert_eq!(mod_rep.tests_passed, 2);
    assert!(mod_rep.contract_samples_checked > 0);

    // Target module with a broken contract must fail under module+tests.
    let bad_mod = dir.join("bad_mod.linc");
    fs::write(
        &bad_mod,
        r#"module bad_mod
import "./dep.linc" as dep

pub fn @bad_contract(%x:i64) -> i64 eff[pure]
  pre ge.i64 %x 0
  post gt.i64 %ret 100
  block @entry
    %a:i64 = call @dep::inc(%x)
    ret.i64 %a
end
"#,
    )
    .expect("write bad_mod");

    let bad_prog = frontend::load_program_from_file(&bad_mod).expect("load bad_mod");
    let bad_rep = crate::check_program_module_tests(&bad_prog);
    assert!(
        bad_rep
            .diagnostics
            .iter()
            .any(|d| d.code == "E_CONTRACT_COUNTEREXAMPLE"),
        "expected E_CONTRACT_COUNTEREXAMPLE in bad_mod, got {:?}",
        bad_rep.diagnostics
    );

    let _ = fs::remove_dir_all(&dir);
}
