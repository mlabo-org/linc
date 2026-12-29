use std::path::Path;

pub(super) use crate::{check_program_full, run_native_binary_full};

pub(super) mod cli_mem_simd;
pub(super) mod core_and_opt;
pub(super) mod macos_systems_gui;
pub(super) mod mem_safety;
pub(super) mod modules_and_abi;

pub(super) fn run_native_binary(path: &Path) -> Result<(i32, String), String> {
    let (c, out, _err) = run_native_binary_full(path, &[], &[])?;
    Ok((c, out))
}

pub(super) fn run_native_binary_with_args(path: &Path, args: &[String]) -> Result<(i32, String), String> {
    let (c, out, _err) = run_native_binary_full(path, args, &[])?;
    Ok((c, out))
}

pub(super) const FIB_SRC: &str = r#"
module fib_demo

const @hdr:str = "fib(10)="

fn @fib(%n:i64) -> i64 eff[pure]
  pre ge.i64 %n 0
  post ge.i64 %ret 0
  block @entry
    %zero:i64 = const.i64 0
    %one:i64 = const.i64 1
    br @loop(%zero, %one, %n)
  block @loop(%a:i64, %b:i64, %rem:i64)
    %z:i64 = const.i64 0
    %done:bool = le.i64 %rem %z
    cbr %done @exit(%a) @step(%a, %b, %rem)
  block @step(%ca:i64, %cb:i64, %crem:i64)
    %next:i64 = add.i64 %ca %cb
    %one2:i64 = const.i64 1
    %nrem:i64 = sub.i64 %crem %one2
    br @loop(%cb, %next, %nrem)
  block @exit(%ans:i64)
    ret.i64 %ans
end

fn @main() -> i64 eff[io]
  block @entry
    %n:i64 = const.i64 10
    %res:i64 = call @fib(%n)
    io.write_str @hdr
    io.write_i64 %res
    io.write_nl
    ret.i64 %res
end

test fib0 call @fib(0) == 0
test fib1 call @fib(1) == 1
test fib10 call @fib(10) == 55
"#;
