# `linc` Language & Manifest Reference

`linc` is a line-oriented, flat-SSA language designed for deterministic LLM code generation and direct Apple Silicon (`arm64-apple-darwin`) native compilation. Every instruction sits on a single line with explicit types, explicit control-flow block arguments, and explicit `eff[pure]` / `eff[io]` effect annotations.

---

## 1. Module Structure & Top-Level Declarations

Every `.linc` file begins with `module <name>`, followed by zero or more top-level declarations. All declarations are **module-private by default**; prefix with `pub` to export them to importers.

```linc
module example

import "std/str.linc" as s
import "./helper.linc" as h

pub fn.type @Callback = (%ctx:i64, %val:i32) -> void eff[io]

pub struct @Point
  x:f64
  y:f64
  tags:u8[4]
end

static @scratch:bytes[256]
const @greeting:str = "hello from linc"

pub extern "/usr/lib/libSystem.B.dylib" fn @c_puts(%s:i64) -> i32 as "_puts"
pub extern "/usr/lib/libSystem.B.dylib" fn @c_snprintf(%buf:i64, %cap:u64, %fmt:i64, ...) -> i32 as "_snprintf"
pub extern weak "/usr/lib/libOptional.dylib" static @opt_sym:i64 as "_opt_sym"
```

- **Qualified symbols**: Unqualified `@name` resolves in the current module; `@alias::name` resolves a `pub` symbol in the module imported `as alias`. Imports are strictly file-local and non-transitive.
- **Canonical ordering**: `linc canon [--write|-w] <file.linc>` formats a file idempotently (`canon(canon(x)) == canon(x)`), printing to `stdout` by default or updating `<file.linc>` atomically in place with `--write` / `-w`.

---

## 2. Types

### SSA Value Types
| Type | Meaning |
|---|---|
| `i64` | 64-bit integer (also used for memory addresses / pointers) |
| `f32` | IEEE-754 single-precision float |
| `f64` | IEEE-754 double-precision float |
| `bool` | Boolean (`true` / `false`) |
| `v128` | 128-bit Apple Silicon NEON vector |
| `void` | Return type only (no SSA value) |

### Struct Field Types & C-ABI Boundary Types
- **Struct fields**: `i8`, `u8`, `i16`, `u16`, `i32`, `u32`, `i64`, `f32`, `f64`, `bool`, `v128`, nested `@OtherStruct`, and fixed-size arrays `<type>[N]` (`N >= 1`). Struct layout follows Darwin ARM64 C-ABI alignment and padding.
- **Function / `extern fn` / `fn.type` boundary types**: `i8`, `u8`, `i16`, `u16`, `i32`, `u32`, `i64`, `u64`, `f32`, `f64`, `bool`, `v128`, `val(@Struct)` (by-value struct following AAPCS64 HFA / `<=16B` GPR / `>16B` `x8` indirect rules), and `void`. Inside the function body, narrow integers and `val(@Struct)` pointers operate as `i64` SSA values.
- **Variadic `extern fn`**: Trailing `...` passes anonymous arguments on 8-byte-aligned stack slots per Darwin ARM64 ABI (with `f32` promoted to `f64`).

---

## 3. Functions, Effects, Contracts & Embedded Tests

```linc
pub fn @clamp_nonneg(%x:i64) -> i64 eff[pure]
  pre ge.i64 %x -1000
  post ge.i64 %ret 0
  block @entry
    %z:i64 = const.i64 0
    %is_neg:bool = lt.i64 %x %z
    %res:i64 = select.i64 %is_neg %z %x
    ret.i64 %res
end

test clamp_neg call @clamp_nonneg(-5) == 0
test clamp_pos call @clamp_nonneg(42) == 42
```

- **Effects**: `eff[pure]` functions cannot invoke `io.*`, `os.*`, `atomic.*`, `extern fn`, or `eff[io]` functions. Entrypoint `@main` typically returns `i64` with `eff[io]`.
- **Contracts (`pre` / `post`)**: Integer comparison predicates (`eq.i64`, `ne.i64`, `lt.i64`, `le.i64`, `gt.i64`, `ge.i64`) over `i64` parameters, `%ret` (in `post` on `-> i64` functions), and `i64` integer literals (`bool` literals are rejected). Checked by `linc check` via a lightweight boundary-value counterexample sweep in the reference VM (1–2 parameter `eff[pure]` functions excluding `val(@Struct)` signatures, using fixed values `0, 1, -1, 2, -2, 3, 5, 7, 10, -10, 16, 42` for `i64` and `false, true` for `bool`), and optionally enforced as runtime traps under `--debug-checks`. Embedded `test` declarations accept only `i64` and `bool` literals.
- **Blocks & Terminators**: Every block begins with `block @label` (optionally `block @label(%arg1:ty, ...)`) and ends with one terminator:
  - `br @target` / `br @target(%v1, %v2)`
  - `cbr %cond @then_blk(%a) @else_blk(%b)`
  - `ret.i64 %v`, `ret.f32 %v`, `ret.f64 %v`, `ret.bool %v`, `ret.v128 %v`, `ret.struct @Struct %ptr`, `ret.void`

---

## 4. Instruction Reference

Every value-producing instruction has the form `%dst:<type> = <op> ...`.

### Integers, Booleans & Bitwise
- Constants: `const.i64 <int>`, `const.bool true|false`
- Binary `i64`: `add.i64`, `sub.i64`, `mul.i64`, `div.i64`, `rem.i64`, `and.i64`, `or.i64`, `xor.i64`, `shl.i64`, `shr.i64` (arithmetic), `ushr.i64` (logical)
- Unary `i64`: `neg.i64`, `ctz.i64`, `sext.i8`, `sext.i16`, `sext.i32`, `zext.u32`
- Comparisons (`-> bool`): `eq.i64`, `ne.i64`, `lt.i64`, `le.i64`, `gt.i64`, `ge.i64`
- Booleans & select: `not.bool`, `and.bool`, `or.bool`, `select.i64 %cond %then %else`

### Floating Point (`f32` / `f64`)
- Constants: `const.f32 <float>`, `const.f64 <float>`
- Arithmetic: `add/sub/mul/div.{f32,f64}`, `neg/abs/sqrt.{f32,f64}`, `fma.{f32,f64} %a %b %c`
- Comparisons (`-> bool`): `eq/ne/lt/le/gt/ge.{f32,f64}`
- Select & conversions: `select.{f32,f64}`, `f32.from_f64`, `f64.from_f32`, `{f32,f64}.from_i64`, `{f32,f64}.to_i64`, `{f32,f64}.to_bits`, `{f32,f64}.from_bits`

### NEON 128-Bit SIMD (`v128`)
- Construct / load / store: `v128.zero`, `v128.splat.u8 %x`, `v128.splat.i64 %x`, `v128.load %base %off`, `v128.store %base %off %v`
- Lane ops: `v128.add.u8`, `v128.sub.u8`, `v128.cmpeq.u8`, `v128.cmpgt.u8`, `v128.add.i64`, `v128.sub.i64`, `v128.and`, `v128.or`, `v128.xor`, `v128.not`, `v128.ext %lhs %rhs <imm_u8>`
- Reductions / extracts (`-> i64`): `v128.sum.u8`, `v128.umaxv.u8`, `v128.shrn4.i64`, `v128.low.i64`, `v128.high.i64`

### Memory, Stack, Structs & Statics
- Reentrant frame stack (**`block @entry` only**): `stack.alloc <size> <align>`, `stack.alloc.struct @Struct`
- Raw linear memory: `mem.alloc %size`, `mem.free %ptr %size`, `mem.cstr_len %ptr`
- Typed loads/stores: `mem.load.{i8,u8,i16,u16,i32,u32,i64,f32,f64} %base %off`, `mem.store.{u8,u16,u32,i64,f32,f64} %base %off %val`
- Struct & array access: `struct.size @S`, `struct.align @S`, `struct.offset @S.f`, `field.ptr @S.f %base`, `field.load @S.f %base`, `field.store @S.f %base %val`, `field.len @S.arr`, `field.elem_ptr @S.arr %base %idx`, `field.elem_load @S.arr %base %idx`, `field.elem_store @S.arr %base %idx %val`
- Globals & strings: `str.ptr @s`, `str.len @s`, `static.ptr @buf`, `static.len @buf`, `extern.addr @ext_static`

### Calls, Function Pointers & Struct Returns
- Direct calls: `call @fn(%a, ...)`, `call.void @fn(%a, ...)`, `call.sret @Struct %out_ptr @fn(%a, ...)`
- Indirect calls: `fn.ptr @fn`, `call.ptr %fp(%a, ...)` / `call.ptr @Sig %fp(%a, ...)`, `call.ptr.void %fp(%a, ...)` / `call.ptr.void @Sig %fp(%a, ...)`, `call.ptr.sret @Sig @Struct %out_ptr %fp(%a, ...)`

### Hardware Atomics (`eff[io]`, ARMv8.1 LSE SeqCst)
- `atomic.load.i64 %addr`, `atomic.store.i64 %addr %val`, `atomic.add.i64 %addr %delta`, `atomic.xchg.i64 %addr %val`, `atomic.cas.i64 %addr %expected %desired`, `atomic.fence`

### Built-In CLI / OS Primitives (`eff[io]`)
- Stdout / stderr: `io.write_str @s`, `io.write_buf %ptr %len`, `io.write_i64 %v`, `io.write_nl`, `io.err_str @s`, `io.err_buf %ptr %len`
- Process / files: `os.argc`, `os.argv %idx`, `os.env %name_ptr`, `os.open_ro %path_ptr`, `os.open_wo %path_ptr`, `os.read %fd %buf %len`, `os.write %fd %buf %len`, `os.close %fd`, `os.file_size %fd`, `os.mmap_ro %fd %len`

---

## 5. Memory Safety Model (`sema`, `--debug-checks`, and Reference VM)

`linc` keeps `--release` binaries zero-cost (no extra runtime instructions or GOT imports) while catching common raw-pointer errors statically, in the reference VM, and under `--debug-checks`:

- **Static checks (`linc check` / `linc build`)**:
  - `E_STACK_ESCAPE`: rejects returning a local `stack.alloc` / `val(@Struct)` address via `ret.i64` or storing it into non-local memory (in uncalled entry `@main`, publishing `@main`'s process-lifetime stack frame into a `static` global is permitted).
  - `E_STATIC_MEM_OOB`: rejects provably out-of-bounds constant offsets on `stack.alloc`, `stack.alloc.struct`, `static`, and constant `field.elem_*` array indices.
  - `E_STRUCT_PTR_MISMATCH`: rejects accessing a pointer with a known struct origin `@A` as an incompatible struct `@B`.
  - `E_MEM_DOUBLE_FREE` / `E_MEM_USE_AFTER_FREE`: CFG must-freed flow analysis catches guaranteed intra-function double-free and use-after-free on `mem.alloc` / `os.mmap_ro` allocations.
- **Hardened `--debug-checks` runtime checks** (exit code `101` with JSON `x29` `stderr` backtrace; disabled in `--release`):
  - Dynamic bounds checks (`E_BOUNDS`) on known `stack.alloc` / `stack.alloc.struct` / `static` buffers and `field.elem_*` indices, plus null-pointer (`E_NULL_PTR`), div-zero (`E_DIV_ZERO`), and `pre`/`post` traps.
  - Spinlock-protected 512-slot BSS tracker across `mem.alloc`, `os.mmap_ro`, and `mem.free`, catching `E_DOUBLE_FREE`, `E_INVALID_FREE`, and `E_FREE_SIZE_MISMATCH`, and reporting per-site leaks (`{"linc_leak_site":{"file":"...","line":L,"fn":"@...","bytes":B}}`) alongside `{"linc_leak":{"live_allocs":N,"live_bytes":B}}`.
- **Reference VM parity**: Enforces distinct `Static` / `Heap` / `FrameLocal` memory region kinds, trapping on `E_DOUBLE_FREE`, `E_INVALID_FREE`, `E_FREE_SIZE_MISMATCH`, `E_USE_AFTER_FREE`, and `E_DANGLING_STACK_PTR`.
- **Checked slice helpers (`std/mem.linc`)**: `@MemSpan` plus bounds-checked `@span_init`, `@span_in_bounds`, `@span_sub`, `@span_load_{u8,u32,i64}`, `@span_store_{u8,u32,i64}`, `@span_zero`, and overlap-safe `@span_copy`.

---

## 6. `linc.toml` Project & `.app` Bundle Manifest

```toml
[package]
name = "my-app"
version = "1.0.0"
entry = "src/main.linc"
kind = "gui"          # "cli" or "gui"
min_macos = "14.0"
rpaths = []           # optional extra LC_RPATH entries

[paths]
ui = "src/ui"         # enables `import "ui/view.linc" as view`

[profile.dev]
opt = true
debug_checks = true

[profile.release]
opt = true
debug_checks = false

[bundle]
app_name = "MyApp"
bundle_id = "com.example.my-app"
resources = ["assets/index.html"]
frameworks = ["build/libplugin.dylib"]
high_resolution = true
menu_bar_only = false

[meta] # optional build provenance stamped into Mach-O `__TEXT,__linc_meta` & `Info.plist` `LincMetadata`
capability = "my-app"
description = "Short description of the tool"
role = "prod"                        # "prod" | "ab" | "experiment"
replaces = "rust"                    # optional alternate implementation kind
build_cmd = "scripts/build.sh"       # optional canonical rebuild script path inside repo
switch_cmd = "~/.local/bin/my-switch"
switch_modes = ["linc", "rust"]
switch_usage = "my-switch status|linc|rust"
switch_notes = "Optional switcher notes"
```

Run `linc bundle <dir_or_linc.toml> --release -o /path/to/MyApp.app` to compile, stamp `__TEXT,__linc_meta` and `Info.plist` `LincMetadata`, stage `Contents/Resources/` and `Contents/Frameworks/`, add `@executable_path/../Frameworks` to `LC_RPATH`, and ad-hoc sign inside-out (`codesign -s -`). `-o` is the `.app` bundle path itself (for example `dist/MyApp.app`), **not** a parent directory; `linc bundle` validates `-o` before building and refuses paths that do not end in `.app`, overlap project/source/input directories, or point to an existing non-bundle directory. Inspect any emitted binary or `.app` bundle with `linc inspect <target> [--json]`.

### AppKit GUI Layout & Resizing (`std/appkit.linc`)

- **Bottom-left coordinates**: macOS `NSView` defaults to bottom-left origin (`y = 0` is the bottom edge). For a top toolbar of height `bar_h` above a main view inside a window of height `win_h`, place the toolbar at `y = win_h - bar_h` and the lower main view at `y = 0, h = win_h - bar_h`.
- **Resizable subviews**: Whenever adding child views to a container `NSView` (`@app_view_container_create` + `@app_view_add_subview`), call `@app_view_set_autoresizing` (or handle `windowDidResize:`) using the exported `std/appkit` helpers (discoverable via `linc std-index appkit`):
  - Bit flags: `@app_autoresize_min_x_margin` (`1`), `@app_autoresize_width_sizable` (`2`), `@app_autoresize_max_x_margin` (`4`), `@app_autoresize_min_y_margin` (`8`), `@app_autoresize_height_sizable` (`16`), `@app_autoresize_max_y_margin` (`32`).
  - Common presets: `@app_autoresize_fill` (`18`, full width/height stretch), `@app_autoresize_top_width` (`10`, top-pinned + stretch width), `@app_autoresize_top_left` (`8`, top-left pinned), `@app_autoresize_top_right` (`9`, top-right pinned).
- See `examples/apps/linc_webview_demo/main.linc` for a minimal composite top-toolbar + `WKWebView` layout with autoresizing.
