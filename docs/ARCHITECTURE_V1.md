# `linc` v1 Architecture Specification — Large-Scale macOS CLI & Native GUI

- **Status**: Locked v1.0 (Owner-Approved 2026-12-17; governing architecture SSOT for Phases 21–26)
- **Baseline**: pre-release internal baseline (Phases 0–20 complete; 19,870 LOC in `src/`, 6 `std/` modules, 24/24 tests passing)
- **Target Platform**: Apple Silicon macOS 14.0+ (`arm64-apple-darwin`, 64-bit `MH_EXECUTE` Mach-O & `.app` bundles)
- **Boundary Validation**: Responsibility boundaries validated for strict three-layer separation, producer independence, and acyclic dependency flow

---

## 1. Goal, Grounded Diagnosis & Non-Negotiable Invariants

### 1.1 Goal
Scale `linc` from single-file / small-demo programs to **50–200+ module general-purpose macOS CLI tools and native AppKit/Metal GUI applications**, while keeping every LLM-first core principle intact:
1. **Zero Nesting / Flat SSA**: One operation per line, locally self-describing, zero operator precedence or hidden control flow.
2. **Zero Bidirectional Type Inference**: Every SSA value, parameter, return type, and ABI boundary carries explicit types.
3. **Zero External Crate / Compiler Dependencies**: Pure Rust (`std` only), direct two-pass ARM64 machine-code encoding, direct 64-bit Mach-O emission, and local `/usr/bin/codesign -s -` signing (no `clang`, `gcc`, LLVM, `ld`, or `dsymutil`).
4. **Zero `lldb` Dependency**: All binary inspection and runtime crash/contract diagnostics operate via `otool -tV`, `dyld_info -fixups`, `nm`, and built-in stderr symbolication without triggering macOS debugging TCC prompts.
5. **Deterministic `canon` & `verify` Parity**: `canon(canon(x)) == canon(x)` across all modules, and bit-exact Reference VM == Optimized ARM64 Native execution across all non-framework programs and ABI unit suites.

### 1.2 Concrete Scaling Bottlenecks Verified in Phases 1–20 Source
Direct inspection of `src/` and `std/` identifies six structural bottlenecks that must be resolved before expanding `std/` or splitting `src/`:

| # | Observed Bottleneck | Verified Source Evidence | Failure Mode at Scale |
|---|---|---|---|
| 1 | **Flat global AST merge** | `src/loader.rs:55-86` merges all `structs`, `statics`, `strings`, `externs`, and `functions` into one flat `Program` vector | Any two modules declaring `@sep`, `@scratch`, `@parse_u64`, or the same `extern fn @objc_getClass` (`std/objc.linc:9` vs `macos_ui.linc:46`) fail with `E_DUP_SYMBOL`. Every private ObjC selector (`@mtl_sel_*`, `@sec_sel_*`) leaks globally. |
| 2 | **File-blind diagnostics** | `src/ast.rs:753-761` stores `line: usize` only; `src/loader.rs:133` prepends `[fname]` only on parse errors, not type/contract errors | In a 40-module build, `checker.rs` reports `line 42` without identifying which `.linc` file owns the offending declaration or instruction. |
| 3 | **No reentrant stack allocation (`stack.alloc`)** | `examples/apps/linc_kv_httpd/main.linc:23-35` allocates 13 mutable `static @g_*` buffers; `db.linc:25` embeds `tmp_stmt:i64` scratch inside `@DbState`; `linc_metal_gpu/main.linc:17-19` uses `static @g_err_slot` | Functions needing C out-pointers (`sqlite3_stmt**`, `NSError**`, `socklen_t*`) or temporary structs (`sockaddr_in`, `MTLSize`, `CGRect`) are non-reentrant and unsafe across concurrent worker threads unless heap-allocated. |
| 4 | **Incomplete Darwin ARM64 C/ObjC ABI** | `std/security.linc:16-22` hardcodes private `"class"`/`"genp"` strings because `extern static` (`_kSecClass`) is missing; `std/security.linc:78-80` & `linc_kv_httpd/main.linc:106-109` manually emit `shl 32` + `shr 32` on C `int32_t` returns; `macos_ui.linc:58-61` manually flattens `NSRect` args and cannot receive `NSRect`/`NSSize` return values | Cannot read framework data symbols (`kSecClass`, `NSApp`, `_dispatch_main_q`), cannot return structs (`[view bounds] -> NSRect`, `[window frame]`), cannot write `drawRect:` callbacks taking `NSRect` cleanly, and forgets 32-bit sign extension on `-1` C errors. |
| 5 | **Cross-file ABI & IR helper duplication** | Register counting is duplicated 4× (`checker.rs:71-113`, `checker.rs:125-160`, `arm64.rs:1700-1730`, `arm64.rs:5302-5402`); `inst_def`/`inst_dst` is duplicated 3× (`checker.rs:1467`, `opt.rs:3698`, `arm64.rs:5847`); `checker.rs:4,320-348` calls `vm` directly; `arm64.rs:5` imports `opt::visit_*` | Adding new ABI classes (`HFA`, `x8` `sret`, `f32`, narrow ints) across 4 duplicated counters risks silent VM/checker/codegen ABI drift and circular module dependencies. |
| 6 | **No project manifest or `.app` packager** | `src/main.rs:187-237` outputs bare Mach-O binaries only | Native macOS GUI apps lack `Info.plist` (`NSHighResolutionCapable` Retina rendering, bundle ID, icon, `LSUIElement` menu-bar mode, bundled `.metal`/asset resources) and multi-root package path aliases. |

---

## 2. Three-Layer & Compiler Responsibility Boundaries

### 2.1 Macro Three-Layer Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ Layer 3: Project & macOS Packaging (`src/project.rs`, `src/bundle.rs`)      │
│   Owns: `linc.toml`, module search roots, `.app/Contents/Info.plist`,       │
│         resource staging, inside-out bundle `codesign -s -`.                │
│   Never owns: SSA grammar, C/ObjC ABI math, ARM64 encoding, Mach-O headers. │
├─────────────────────────────────────────────────────────────────────────────┤
│ Layer 2: Platform Standard Library (`std/*.linc`)                           │
│   Owns: Pure user-space `.linc` modules (`result`, `mem`, `str`, `sys`,     │
│         `sync`, `objc`, `cf`, `cg`, `appkit`, `metal`, `sqlite`, `security`)│
│         built strictly from public language & ABI primitives (`pub`,        │
│         `extern fn`, `extern static`, `struct`, `stack.alloc`).             │
│   Never owns: Hardcoded compiler exemptions or magic intrinsics.            │
├─────────────────────────────────────────────────────────────────────────────┤
│ Layer 1: Core Compiler (`src/ir`, `frontend`, `sema`, `opt`, `vm`,          │
│                         `arm64`, `macho`)                                   │
│   Owns: Flat-SSA syntax/canon, aliased namespaces & mangling, static        │
│         types/effects, SSOT Darwin ARM64 ABI classification, SSA optimizer, │
│         deterministic VM + contract fuzzer, ARM64 codegen, Mach-O emitter.  │
│   Never owns: AppKit/Metal/SQLite framework knowledge or `Info.plist` XML.  │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Human-Role Model & Producer Independence

| Role ID | Producer ID | Implementation Unit | Owned Responsibility | Why Independent |
|---|---|---|---|---|
| `cli-pipeline-coordinator` | *(Coordinator)* | `src/main.rs` | Parse CLI subcommands/flags, route declared artifacts across producers, compare VM vs Native output in `verify`, emit CLI JSON/text. | CLI flags and output formatting change without altering compilation, ABI, or Mach-O semantics. |
| `project-manifest-resolver` | `project-manifest-loader` | `src/project.rs` | Parse `linc.toml` (or synthesize standalone single-file defaults) into an immutable `ProjectSpec`. | Manifest schema and directory layout evolve independently of SSA IR and codegen. |
| `platform-stdlib-author` | `platform-stdlib` | `std/*.linc` | Author reusable macOS POSIX/ObjC/AppKit/Metal/SQLite/Keychain `.linc` modules using only public primitives. | New framework bindings ship as `.linc` files with zero compiler recompilation. |
| `module-graph-and-namespace-resolver` | `module-frontend` | `src/frontend/*` | Parse per-file ASTs, format `canon`, load module DAG, enforce `pub` visibility on `@alias::sym`, mangle symbols bijectively, attach `(file_id, line)` spans. | Syntax, visibility, and mangling can be checked/cached per module without touching optimizer or ARM64 backend. |
| `static-semantics-and-abi-classifier` | `sema-and-abi-verifier` | `src/sema/*` | Verify SSA dominance, types, effects, `stack.alloc`, `StructLayout`, and compute SSOT Darwin ARM64 `AbiProgramInfo`. | Centralizing C/ObjC ABI classification in one static producer eliminates 4-way duplicated register math across checker, VM, and ARM64. |
| `ssa-ir-optimizer` | `ssa-optimizer` | `src/opt/*` | Run target-independent SSA passes preserving `CheckedProgram` and `AbiProgramInfo` invariants (`--no-opt` identity-compatible). | Passes are testable and toggleable purely on IR via `linc verify` equivalence. |
| `reference-interpreter` | `reference-vm` | `src/vm/*` | Execute `CheckedProgram` deterministically (including frame-scoped `stack.alloc`, contracts, unit `test`s, and boundary counterexample sweeps). | Decoupling VM execution from `sema` removes the `checker -> vm` cycle and keeps static verification microsecond-fast. |
| `arm64-machine-code-producer` | `arm64-codegen` | `src/arm64/*` | Lower `OptimizedProgram` + `AbiProgramInfo` into ARM64 machine code, register allocation, stack frames, GOT stubs/loads, literal pools, trap tables, and disassembly. | Machine lowering produces an in-memory `CodegenArtifact` with zero file I/O or bundle logic. |
| `macho-binary-emitter` | `macho-emitter` | `src/macho/*` | Serialize `CodegenArtifact` into a 64-bit `MH_EXECUTE` Mach-O with `LC_DYLD_CHAINED_FIXUPS`, `LC_SYMTAB`, optional DWARF line section, atomic rename, and `codesign -s -`. | Binary container layout and vnode-safe codesigning are isolated from instruction selection. |
| `app-bundle-packager` | `app-bundle-packager` | `src/bundle.rs` | Assemble `<App>.app/Contents/{Info.plist,MacOS/<bin>,Resources/*}` from `ProjectSpec` + `SignedBinaryArtifact` and sign the bundle inside-out. | GUI `.app` packaging never leaks into CLI builds or `macho.rs`. |

### 2.3 Explicit Handoff Contracts & Coordinator Boundaries

| Handoff ID | From -> To | Contract Type & Payload | What Receiver May Rely On Without Reconstructing Upstream History |
|---|---|---|---|
| `manifest-to-coordinator` | `project-manifest-loader` -> `cli-pipeline-coordinator` | `ProjectSpec { name, version, entry_path, module_roots, profile, bundle: Option<BundleSpec> }` | All paths are canonicalized relative to `linc.toml` (or CLI cwd) and manifest fields are schema-validated. |
| `stdlib-to-frontend` | `platform-stdlib` -> `module-frontend` | `std/<name>.linc` files | Standard modules obey the exact same grammar, `pub` rules, and ABI declarations as user code. |
| `frontend-to-sema` | `module-frontend` -> `sema-and-abi-verifier` | `ResolvedProgram { files: FileTable, structs, statics, strings, extern_fns, extern_statics, fn_types, functions, tests }` | Import cycles and private cross-module symbol accesses are already rejected; every `@alias::sym` is resolved to a unique `SymbolId` with exact `Span { file_id, line }`. |
| `sema-to-coordinator` | `sema-and-abi-verifier` -> `cli-pipeline-coordinator` | `CheckedProgram { program: ResolvedProgram, layouts: StructLayouts, abi: AbiProgramInfo }` | Every SSA def/use, block arg, effect, struct offset, `stack.alloc` bound, and Darwin ARM64 call/return/callback register/stack plan is statically valid. |
| `opt-to-codegen` | `ssa-optimizer` -> `arm64-codegen` | `OptimizedProgram(CheckedProgram)` | All `CheckedProgram` types, SSA dominance, effects, `StructLayouts`, and `AbiProgramInfo` remain valid post-optimization. |
| `vm-to-coordinator` | `reference-vm` -> `cli-pipeline-coordinator` | `VmRunOutcome { tests_passed, fuzz_checked, stdout, stderr, exit_code, diagnostics }` | Pure/CLI execution, contract assertions, and frame-scoped `stack.alloc` lifetimes were evaluated with bit-exact semantics. |
| `codegen-to-macho` | `arm64-codegen` -> `macho-emitter` | `CodegenArtifact { code_and_rodata, imports, symbols, trap_line_table, bss_size, disasm }` | All PC-relative `ADRP`/`ADD`/`LDR` relocations match `macho::layout::compute_macho_layout` and symbols are partitioned into local vs external. |
| `macho-to-coordinator` | `macho-emitter` -> `cli-pipeline-coordinator` | `SignedBinaryArtifact { path, byte_size, uuid }` | Binary was written to `.linc.tmp`, ad-hoc signed via `/usr/bin/codesign -s - --force`, and atomically renamed to `path`. |
| `bundle-to-coordinator` | `app-bundle-packager` -> `cli-pipeline-coordinator` | `SignedAppBundleArtifact { app_path, executable_path, plist_path }` | `<App>.app` contains valid `Info.plist`, copied resources, signed inner Mach-O, and signed outer bundle root. |

**Coordinator Limits (`src/main.rs`)**:
- **Allowed**: Parse CLI args; invoke `project -> frontend -> sema -> vm / opt -> arm64 -> macho -> bundle`; compare VM vs native execution in `linc verify`; print structured JSON/human summaries.
- **Forbidden**: Parsing `.linc` lines, resolving aliases, computing struct offsets or ARM64 register assignments, generating `Info.plist` XML inline, or silently mutating/filtering leaf `Diagnostic` payloads.

---

## 3. Area 1: Module Namespaces, `pub` Visibility, Spans & Bijective Mangling

### 3.1 Module Header & Aliased Import Syntax
Every `.linc` file begins with `module <ident>` followed by zero or more file-scoped aliased imports:

```linc
module app_window

import "std/objc.linc" as objc
import "std/cg.linc" as cg
import "ui/theme.linc" as theme
```

1. **File-Local Alias Scope**: `as <alias>` binds `<alias>` strictly inside the importing `.linc` file. Imports are **never** transitively leaked to upstream importers, preserving local self-description (an LLM reading one `.linc` file sees every namespace prefix declared at the top of that file).
2. **Resolution Order**:
   - Relative paths starting with `./` or `../` resolve strictly relative to the importing file's directory.
   - `"std/<path>.linc"` resolves against the compiler's `std/` root (or explicit `--std-root` / workspace `std/`).
   - `"<root_alias>/<path>.linc"` resolves against `[paths]` entries in `linc.toml` when building a project, falling back to relative-to-importing-file for standalone single-command builds.
3. **Diamond Deduplication & Cycle Rejection**:
   - Canonical filesystem path identifies each `ModuleId` uniquely. If `A` imports `std/objc.linc as objc` and `B` imports `std/objc.linc as rt`, `std/objc.linc` is parsed, checked, and emitted **once**.
   - Any active DFS back-edge emits `E_IMPORT_CYCLE` with the full cycle chain `a.linc -> b.linc -> a.linc`.

### 3.2 `pub` Visibility Rules (Private by Default)
All top-level declarations in a module are **module-private by default** and become cross-module accessible only when prefixed with `pub`:

```linc
pub struct @CGRect
  origin:@CGPoint
  size:@CGSize
end

pub fn.type @DrawHandler = (%view:i64, %rect:val(@CGRect)) -> void eff[io]

pub extern "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit" static @NSApp:i64 as "_NSApp"
pub extern "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit" fn @NSApplicationLoad() -> bool

const @sel_bounds:str = "bounds"          # private to this module — cannot collide with any other module!
static @g_local_cache:bytes[64]           # private to this module

pub fn @view_bounds(%out:i64, %view:i64) -> void eff[io]
  ...
end
```

- **Declarable with `pub`**: `pub struct`, `pub fn`, `pub extern "..." fn`, `pub extern "..." static`, `pub const @name:str`, `pub static @name:bytes[N]`, `pub fn.type`.
- **Struct Field Rule**: `linc` structs represent transparent C-ABI memory layouts (`compute_struct_layouts`). Marking `pub struct @Name` exports the struct type and its field layout (`struct.size`, `field.ptr`, `field.load`, `field.store`). Truly opaque handles across modules expose `i64` pointers while keeping `struct @InternalImpl` non-`pub` inside the owning module.
- **`test` Declarations**: Always module-private; executed when checking the owning module (or workspace `linc check`).
- **Diagnostics**: Referencing a non-`pub` symbol `@alias::foo` emits `E_PRIVATE_SYMBOL` (pointing to the caller's file/line and naming the target file/line in `fix_hint`).

### 3.3 Qualified Symbol Syntax (`@alias::name`)
- Unqualified `@name` resolves **only** within the current `.linc` file.
- Qualified `@alias::name` resolves `name` in the module bound to `alias` in the current `.linc` file.
- Supported uniformly across all symbol positions:
  - Direct calls & function pointers: `call @objc::objc_nsstring(%p)`, `call.void @objc::objc_release(%o)`, `fn.ptr @theme::on_draw`
  - Indirect call types: `call.ptr @cg::MetricFn %fp(%x)`
  - Struct types & field paths: `rect:@cg::CGRect`, `struct.size @cg::CGRect`, `field.load @cg::CGRect.origin %p` (`::` binds module alias to struct name; `.` separates struct name from field name — unambiguous LL(1) token split)
  - Strings, statics & extern statics: `str.ptr @theme::title`, `static.ptr @theme::lut`, `extern.addr @appkit::NSApp`
- **`linc canon` Formatting**: Preserves `pub`, orders top-level sections deterministically (`module` -> `import ... as ...` sorted or declaration-ordered -> `fn.type` -> `struct` -> `static` -> `const` -> `extern static` -> `extern fn` -> `fn` -> `test`), and formats `@alias::name` canonically.

### 3.4 Bijective Symbol Mangling & Multi-File Source Spans
1. **Collision-Free Bijective Mangling**:
   - Every module has a normalized logical path segment list `[s_1, ..., s_k]` (e.g., `std/objc.linc` -> `["std", "objc"]`; project root `src/ui/panel.linc` -> `["ui", "panel"]`).
   - Mangled symbol grammar (using strictly `[A-Za-z0-9_]` so Apple `nm`, `otool -tV`, `sample`, `atos`, and internal `Emitter` labels need zero quoting):
     ```
     Entry `@main` in root module : fn_main          (Mach-O nlist_64: _fn_main, N_SECT | N_EXT)
     All other functions          : L<k>_<len(s_1)><s_1>..._<len(s_k)><s_k>__<sym>
                                    (e.g. L2_3std_4objc__objc_nsstring -> Mach-O _L2_3std_4objc__objc_nsstring, local N_SECT)
     Rodata string labels         : __str_L<k>_...__<sym>
     BSS static slots             : tracked by SymbolId in static_layout
     Block labels in Emitter      : __blk_<fn_mangled>_<block_label>
     ```
   - **Bijectivity Proof**: Reading `<k>` decimal digits before `_`, then `<k>` length-prefixed path segments, then `__`, recovers `([s_1..s_k], sym)` uniquely with zero possibility of collision between `a_b::c` (`L1_3a_b__c`) and `a::b_c` (`L1_1a__b_c`).
   - **Dynamic Linker Deduplication**: Two modules declaring `extern "/usr/lib/libobjc.A.dylib" fn @objc_getClass(...)` get distinct internal `SymbolId`s (`mod_a::objc_getClass`, `mod_b::objc_getClass`) so they never collide statically, while `arm64-codegen` deduplicates their Mach-O import by `(dylib, symbol)` into **one** `__DATA_CONST,__got` slot and stub.
2. **Multi-File `Span` & JSON Diagnostics**:
   - Replace bare `line: usize` with `Span { file_id: u16, line: u32 }` backed by `FileTable`.
   - Extend JSON diagnostics (`Diagnostic::to_json`) backward-compatibly with `"file"`:
     ```json
     {
       "code": "E_PRIVATE_SYMBOL",
       "file": "src/ui/window.linc",
       "line": 28,
       "message": "symbol `@objc::sel_cache` is private to `std/objc.linc`",
       "fix_hint": "Mark `@sel_cache` as `pub` in `std/objc.linc` or call a `pub` helper."
     }
     ```

---

## 4. Area 2: Complete Darwin ARM64 C/ObjC ABI & Reentrant `stack.alloc`

### 4.1 Thread-Safe / Reentrant Frame Allocation (`stack.alloc` & `stack.alloc.struct`)
To eliminate mutable global `static` scratch buffers for C out-pointers and temporary structs without introducing unbounded dynamic `alloca` stack growth:

```linc
%err_out:i64 = stack.alloc 8 8
%addr:i64 = stack.alloc.struct @SockAddrIn
%rect:i64 = stack.alloc.struct @cg::CGRect
```

1. **Entry-Block Static Frame Invariant**:
   - `stack.alloc <size_lit> <align_lit>` (`size: 1..=65536`, `align` power of two `1..=16`) and `stack.alloc.struct @Type` are **valid only in `block @entry`** (emitting `E_STACK_ALLOC_NON_ENTRY` if placed in a non-entry/loop block so LLMs never accidentally expect per-iteration dynamic heap semantics).
   - Pure/Effect rule: Allowed in both `eff[pure]` and `eff[io]` functions because the memory is strictly local to the activation frame; however, passing a `stack.alloc` pointer to an `eff[io]` function requires `eff[io]` as usual.
2. **Unified ARM64 Frame Layout (`src/arm64/frame_abi.rs`)**:
   ```
   High Address (Caller's SP before call)
   ┌───────────────────────────────────────────────┐
   │ Incoming 9th+ stack arguments (Darwin-packed) │ <- [sp + total_frame_bytes + arg_off]
   ├───────────────────────────────────────────────┤
   │ Saved x29 (FP), x30 (LR)  (16 B if non-leaf)  │ <- x29 points here (valid Darwin unwind chain!)
   │ Saved callee GPRs x19..x28 (16 B pairs)       │
   │ Saved callee NEON q8..q15  (16/32 B aligned)  │
   ├───────────────────────────────────────────────┤
   │ Fixed `stack.alloc` + ABI scratch slots       │ <- 16-byte aligned region; `%p = add xD, sp, #off` (1 inst!)
   │ Spill slots (`Slot` 8B/4B + `VSlot` 16B)      │
   ├───────────────────────────────────────────────┤
   │ Temporary outgoing call stack args (0 at rest)│ <- SP during 9+ arg call (`slot_bias` applied)
   └───────────────────────────────────────────────┘
   Low Address (Current SP, always 16-byte aligned)
   ```
3. **Optimizer & VM Parity**:
   - `src/opt/mem.rs` models each `stack.alloc` site as `MemBase::StackSlot(u32)` — proven disjoint from `MemBase::Static`, distinct `StackSlot`s, and non-aliasing until its address escapes to a call/store.
   - `src/vm/` allocates a frame-owned `MemRegion { kind: FrameLocal(frame_id) }` on function entry and marks it freed on `ret.*`, immediately trapping with `E_DANGLING_STACK_PTR` if a test returns and dereferences a `stack.alloc` pointer!

### 4.2 First-Class `f32` & Narrow C-ABI Scalar Types (`i8`/`u8`/`i16`/`u16`/`i32`/`u32`)

#### 4.2.1 First-Class `f32` (`Type::F32`)
Required for Metal shader uniforms (`simd_float2`/`3`/`4`), CoreAudio `Float32` PCM buffers, `vDSP`, and 32-bit C/ObjC struct HFAs:
- **SSA Type**: `f32` (allocated in the unified FP/NEON register bank `s0..s31`, lower 32 bits of `v0..v31`; AAPCS64 callee-saved `d8..d15` covers `s8..s15`).
- **Instructions**:
  - `const.f32 <lit>`, `add.f32`, `sub.f32`, `mul.f32`, `div.f32`, `neg.f32`, `abs.f32`, `sqrt.f32`, `fma.f32`
  - `eq.f32`, `ne.f32`, `lt.f32`, `le.f32`, `gt.f32`, `ge.f32` (using NaN-safe `fcmp sN, sM` / `fcmp sN, #0.0` + `COND_MI`/`COND_LS`), `select.f32` (`fcsel sD, sN, sM, cond`)
  - Conversions: `f32.from_f64` (`fcvt sD, dN`), `f64.from_f32` (`fcvt dD, sN`), `f32.from_i64` (`scvtf sD, xN`), `f32.to_i64` (`fcvtzs xD, sN`), `f32.to_bits` (`fmov wD, sN`), `f32.from_bits` (`fmov sD, wN`)
  - Memory & Terminators: `mem.load.f32` (`ldr s`), `mem.store.f32` (`str s`), `field.load`/`field.store` on `f32` fields, `ret.f32`
  - Codegen optimizations: 1-instruction `fmov sD, #imm8` (`VFPExpandImm32`), `fcmp sN, #0.0`, 4-byte-aligned deduplicated `f32` literal pool (`ldr sD, label`), and `Loc::F32Const(u32)` spill-free rematerialization.

#### 4.2.2 Narrow C-ABI Integer Types & Exact Apple Darwin Extension / Stack Packing
*(Locked Decision #2: SSA integer registers remain canonical `i64` to prevent multiplying every arithmetic/comparison opcode across 6 integer widths, while making C/ObjC signatures and signed memory loads 100% native.)*

- **Canonical SSA Integer Register Type**: `i64` (plus `bool`).
- **Signed Sub-Word Memory & Width Ops in SSA**:
  - `mem.load.i8` (`ldrsb xD, [...]`), `mem.load.i16` (`ldrsh xD, [...]`), `mem.load.i32` (`ldrsw xD, [...]`) alongside existing zero-extending `mem.load.{u8,u16,u32}`.
  - `StructField` adds `i8`, `i16`, `i32`, `f32`; `field.load` / `field.elem_load` on `i8`/`i16`/`i32` automatically emits `ldrsb`/`ldrsh`/`ldrsw` into `i64`.
  - Explicit 1-instruction width helpers: `%y:i64 = sext.i32 %x` (`sxtw xD, wN`), `%y:i64 = zext.u32 %x` (`mov wD, wN`), `%y:i64 = sext.i16 %x` (`sxth`), `%y:i64 = sext.i8 %x` (`sxtb`).
- **C/ObjC Signature ABI Types (`AbiParamType` / `AbiRetType` in `extern fn` and `fn.type`)**:
  `i8`, `u8`, `i16`, `u16`, `i32`, `u32`, `i64`, `u64`, `f32`, `f64`, `bool`, `v128`, `val(@Struct)`.
  - **Example (`std/sys.linc` / `std/security.linc` simplified)**:
    ```linc
    pub extern "/usr/lib/libSystem.B.dylib" fn @c_socket(%dom:i32, %kind:i32, %proto:i32) -> i32 as "_socket"
    pub extern "/System/Library/Frameworks/Security.framework/Versions/A/Security" fn @SecItemCopyMatching(%q:i64, %out:i64) -> i32
    ```
    Calling `%fd:i64 = call @sys::c_socket(%af, %st, %z)` automatically emits `sxtw xD, w0` on return — `%fd` is `-1` (`-1_i64`) on failure with **zero manual `shl 32`/`shr 32` boilerplate**!
  - **Apple Darwin ARM64 Rule 1 (Sub-32-bit Register Extension)**:
    - Caller sign-extends `i8`/`i16` (`sxtb wK, wSrc` / `sxth wK, wSrc`) and zero-extends `u8`/`bool`/`u16` (`uxtb` / `uxth`) to 32 bits in `w0..w7`.
    - Callee sign/zero-extends `<32b` return values to 32 bits; `linc` caller normalizes `i8`/`i16`/`i32` returns to 64-bit `i64` via `sxtb`/`sxth`/`sxtw` and `u8`/`bool`/`u16`/`u32` via `uxtb`/`uxth`/`mov w`.
  - **Apple Darwin ARM64 Rule 2 (Natural-Alignment Stack Packing)**:
    - Unlike Linux AAPCS64 (which pads every stack argument to 8 bytes), **Apple Darwin ARM64 packs non-variadic overflow stack parameters to their natural size and alignment** (`bool`/`i8`/`u8` = 1B align 1; `i16`/`u16` = 2B align 2; `i32`/`u32`/`f32` = 4B align 4; `i64`/`u64`/`f64`/ptr = 8B align 8; `v128` = 16B align 16), rounding total outgoing stack allocation up to a multiple of 16 bytes. `src/sema/abi.rs` computes exact byte offsets for every stack parameter as SSOT.

### 4.3 Struct Value Arguments, Struct Return Values & Callbacks (`NSPoint`/`NSSize`/`NSRect`, `MTLSize`, `drawRect:`)

#### 4.3.1 Darwin ARM64 Composite Classification (`src/sema/abi.rs`)
Every `@Struct` is classified once from its recursively flattened scalar leaf fields (`StructLayout`):

| ABI Class | Predicate (after flattening nested structs & fixed arrays) | Argument Passing (`x0..x7` / `v0..v7` / Stack) | Return Value Passing | macOS Examples |
|---|---|---|---|---|
| `Hfa { base: F32\|F64\|V128, count: 1..=4 }` | 1 to 4 leaf fields all of identical FP/vector type `base` | `count` consecutive FP/SIMD regs `v_idx .. v_idx+count` if `v_idx + count <= 8`; else `v_idx = 8` (no reg/stack split!) and packed on stack at `align` | Returned in `s0..s_{count-1}` / `d0..d_{count-1}` / `q0..q_{count-1}` | `CGPoint`/`NSPoint` (`2×f64` -> `d0,d1`), `CGRect`/`NSRect` (**32B `4×f64` -> `d0..d3`, NOT `x8`!**), `simd_float4` (`4×f32` -> `s0..s3`) |
| `SmallGpr { regs: 1..=2, size: 1..=16, align }` | Not HFA, and `1 <= size <= 16` | `regs = ceil(size/8)` consecutive GPRs `g_idx .. g_idx+regs` if `g_idx + regs <= 8`; else `g_idx = 8` (no reg/stack split!) and placed on stack at `max(align, 8)` / Darwin rules (tail bytes loaded safely without reading past `size`) | Returned in `x0` (`1..=8B`) or `x0, x1` (`9..=16B`) | `@Slice` (`16B` -> `x0,x1`), `@SockAddrIn` (`16B` -> `x0,x1`), `NSRange` (`16B` -> `x0,x1`) |
| `LargeIndirect { size: >16, align }` | Not HFA, and `size > 16` | Caller copies `size` bytes into a caller-frame `align`-aligned scratch slot and passes that 64-bit pointer in next GPR `x_k` (or 8B pointer slot on stack if `g_idx == 8`) | Caller passes destination buffer pointer in **`x8`** (does not consume `x0..x7`); callee writes `size` bytes into `[x8]` | `@MTLSize` (`24B`), `@ByteBuf` (`24B`), `CATransform3D` (`128B`) |

#### 4.3.2 Flat-SSA Representation (Pointer-Backed Value ABI — Zero Multi-Register SSA Bloat)
Instead of forcing multi-register 32B/128B struct values through SSA phi/block-argument registers, structs remain pointer-addressed in SSA locals (`stack.alloc.struct`) while `val(@Struct)`, `call.sret`, and `ret.struct` perform exact register/memory marshaling at ABI boundaries:

```linc
# 1. Calling an ObjC method returning 32-byte NSRect in d0..d3:
pub extern "/usr/lib/libobjc.A.dylib" fn @msg_get_rect(%obj:i64, %sel:i64) -> val(@cg::CGRect) as "_objc_msgSend"

%bounds:i64 = stack.alloc.struct @cg::CGRect
call.sret @cg::CGRect %bounds @objc::msg_get_rect(%view, %sel_bounds)

# 2. Passing 24-byte MTLSize by value (compiler auto-copies to caller scratch slot & passes pointer in x2/x3):
pub extern "/usr/lib/libobjc.A.dylib" fn @msg_dispatch(%enc:i64, %sel:i64, %grid:val(@MTLSize), %tg:val(@MTLSize)) -> void as "_objc_msgSend"

call.void @metal::msg_dispatch(%enc, %sel_disp, %grid_ptr, %tg_ptr)

# 3. Implementing an AppKit `NSView` `drawRect:` callback (`IMP` registered via `class_addMethod`):
fn @my_view_draw_rect(%self:i64, %cmd:i64, %dirty:val(@cg::CGRect)) -> void eff[io]
  block @entry
    # Prologue automatically spills incoming d0..d3 into frame slot and binds `%dirty:i64` to its address!
    %sz_ptr:i64 = field.ptr @cg::CGRect.size %dirty
    %w:f64 = field.load @cg::CGSize.width %sz_ptr
    ...
    ret.void
end

# 4. Returning a struct by value from a `linc` function or ObjC delegate (`windowWillResize:toSize:`):
fn @clamp_window_size(%self:i64, %cmd:i64, %win:i64, %proposed:val(@cg::CGSize)) -> val(@cg::CGSize) eff[io]
  block @entry
    %out:i64 = stack.alloc.struct @cg::CGSize
    ...
    ret.struct @cg::CGSize %out   # Loads d0, d1 from [%out] (or copies to saved x8 if LargeIndirect) and returns
end
```

- **Reference VM Parity**: In `src/vm/`, `val(@Struct)` copies `layout.size` bytes from caller `%ptr` into a fresh callee frame `MemRegion`, and `call.sret` / `ret.struct` copies `layout.size` bytes into `%dst_ptr`. Every composite ABI path (HFA, 2-GPR, `>16B` `x8`) is testable via `linc verify`!

### 4.4 `extern static` (GOT Data Symbols) & `fn.type` Indirect Signatures
1. **`extern static` Dynamic Data Symbols**:
   ```linc
   pub extern "/System/Library/Frameworks/Security.framework/Versions/A/Security" static @kSecClass:i64 as "_kSecClass"
   pub extern "/usr/lib/libSystem.B.dylib" static @dispatch_main_q:i64 as "__dispatch_main_q"
   ```
   - Emits a standard 8-byte GOT bind entry in `__DATA_CONST,__got` via `LC_DYLD_CHAINED_FIXUPS` (reusing the exact `DYLD_CHAINED_PTR_64_OFFSET` table in `macho/fixups.rs`, with **no** 3-instruction branch stub).
   - `%addr:i64 = extern.addr @sec::kSecClass` emits 2 instructions:
     ```arm64
     adrp xD, __got_slot@PAGE
     ldr  xD, [xD, __got_slot@PAGEOFF]   ; xD = runtime address of symbol in dylib
     ```
   - Supports both pointer-valued globals (`%cfstr:i64 = mem.load.i64 %addr %zero` for `kSecClass`, `NSApp`, `kCFBooleanTrue`) and address-identity globals (`%main_q:i64 = extern.addr @sys::dispatch_main_q` for `dispatch_get_main_queue()`).
2. **`fn.type` Typed Function-Pointer Signatures**:
   ```linc
   pub fn.type @SqliteExecCb = (%ctx:i64, %ncols:i32, %vals:i64, %names:i64) -> i32 eff[io]
   ```
   - `call.ptr @SqliteExecCb %cb(%ctx, %n, %v, %nm)`, `call.ptr.void @Sig %fp(...)`, and `call.ptr.sret @Sig @RetStruct %dst %fp(...)` use `AbiFnSig` from `Sig`, enabling narrow-int extension and struct args/returns on indirect calls.
   - Legacy scalar-only `call.ptr %fp(...)` remains valid for simple `i64`/`f64`/`bool`/`v128` callbacks.

---

## 5. Area 3: Project Manifest (`linc.toml`), `.app` Packaging, Caching & Zero-`lldb` Diagnostics

### 5.1 `linc.toml` Manifest Format (`src/project.rs`)
Single-file commands (`linc check foo.linc`, `linc build foo.linc -o foo`, `linc verify foo.linc`) remain **100% zero-config**. Multi-module CLI and GUI projects place a declarative `linc.toml` at the project root (parsed by a ~200-line zero-dependency strict TOML parser supporting sections, strings, booleans, integers, and string arrays):

```toml
[package]
name = "linc-studio"
version = "0.1.0"
entry = "src/main.linc"
kind = "gui"                  # "cli" | "gui"
min_macos = "14.0"

[paths]
ui = "src/ui"                 # enables `import "ui/toolbar.linc" as toolbar`
engine = "src/engine"

[profile.dev]
opt = true
debug_checks = true

[profile.release]
opt = true
debug_checks = false

[bundle]                      # required only when `kind = "gui"` or `linc bundle`
app_name = "LincStudio"
bundle_id = "org.mlabo.linc-studio"
icon = "assets/AppIcon.icns"  # optional
resources = ["assets/kernels.metal"]
high_resolution = true        # emits NSHighResolutionCapable = true (Retina 2x backing)
menu_bar_only = false         # emits LSUIElement = true when true
```

**CLI Commands**:
- Existing (unchanged): `check`, `canon`, `run`, `build`, `verify`, `disasm` (accept either `<file.linc>` or a directory containing `linc.toml`).
- New packaging subcommand: `linc bundle [dir_or_linc.toml] [-o <OutDir>/<App>.app] [--release|--debug-checks]`.

### 5.2 macOS `.app` Bundle Assembly & Inside-Out Signing (`src/bundle.rs`)
1. Stages into `<target>.app.linc.tmp/Contents/`:
   - `Info.plist`: Deterministic UTF-8 XML (`CFBundleDevelopmentRegion`, `CFBundleExecutable`, `CFBundleIdentifier`, `CFBundleInfoDictionaryVersion = 6.0`, `CFBundleName`, `CFBundlePackageType = APPL`, `CFBundleShortVersionString`, `CFBundleVersion`, `LSMinimumSystemVersion` matching `LC_BUILD_VERSION`, `NSHighResolutionCapable`, `NSPrincipalClass = NSApplication`, optional `LSUIElement` & `CFBundleIconFile`).
   - `MacOS/<name>`: Compiled and ad-hoc signed ARM64 Mach-O executable (with `__linc_bundle_resource_dir` helper available in `std/appkit.linc` via `[[NSBundle mainBundle] resourcePath]`).
   - `Resources/`: Copied declared assets (`icon`, `.metal` shaders, static assets).
2. **Inside-Out Signing (Apple TN2206 compliant, no `--deep`)**:
   - Step 1: `macho-emitter` signs `Contents/MacOS/<name>` with `/usr/bin/codesign -s - --force`.
   - Step 2: `app-bundle-packager` signs `<target>.app.linc.tmp` outer bundle with `/usr/bin/codesign -s - --force`, sealing `Info.plist` and `_CodeSignature/CodeResources`.
   - Step 3: Atomically replaces `<target>.app` (removing old bundle stage cleanly) so macOS LaunchServices / kernel vnode caches never observe a partially written bundle.

### 5.3 Module-Level Check (`ModuleInterface`) & Build Cache Boundary
1. **`ModuleInterface` Summary**:
   - Extracted deterministically from a module's `pub` declarations (`pub struct` layouts, `pub fn` signatures + `pre`/`post` contracts + small pure/leaf inlineable AST bodies `<= 24` instructions, `pub extern fn`, `pub extern static`, `pub const`, `pub fn.type`) plus a 128-bit FNV/SHA content digest.
   - Powers `linc check --module <file.linc>`: statically verifies one module against its direct imports' `ModuleInterface`s in `< 5 ms` without fuzzing or checking transitive dependency bodies (ideal for fast LLM per-file repair loops in 100-module repos).
2. **Opt-In Content-Addressed Check Cache (`.linc-cache/`, gitignored)**:
   - Keyed by `(compiler_build_uuid, module_hash, imported_interface_hashes)`.
   - Caches verified static check + VM boundary-fuzz pass receipts so unchanged `std/` and library modules are not re-fuzzed 500 times on every `linc check` / `linc build`, while whole-program release `opt` still retains full cross-module inlining.

### 5.4 `--debug-checks` & Zero-`lldb` Symbolication Strategy
Because `lldb` is forbidden by tooling policy (triggers macOS GUI authorization dialogs):
1. **Compile-Time `--debug-checks` Flag**:
   - Injects branch-predicted cold trap checks for:
     - Runtime `pre` / `post` contracts on **both** `eff[pure]` and `eff[io]` functions
     - Integer division/remainder by zero (`div.i64`, `rem.i64` — ARM64 hardware `sdiv` silently returns `0` on `/ 0` unless checked!)
     - Null / zero-page (`addr < 0x1000`) pointer checks before `mem.*` and `field.*` loads/stores
     - Fixed-array index bounds checks (`0 <= idx < N`) on `field.elem_*`
   - Default release builds omit these checks for zero runtime overhead.
2. **Built-In Symbolized Panic & Backtrace Reporter (Zero `lldb`, Zero `dsymutil`)**:
   - Under `--debug-checks`, `arm64-codegen` preserves frame records (`x29, x30`) on all functions and embeds a compact sorted read-only PC-range -> `(file_path, line, demangled_fn)` table in `__TEXT`.
   - On any contract/bounds/div0/null trap, `__linc_panic_trap` flushes buffered stdout, walks up to 32 `x29` frame pointers (bounded within thread stack), and writes a structured JSON + `file:line` stack trace directly to `stderr` (`fd = 2`) before exiting `101`:
     ```json
     {"linc_trap":"E_DIV_ZERO","file":"src/engine/layout.linc","line":84,"fn":"@layout::column_width","backtrace":["src/engine/layout.linc:84 @layout::column_width","src/ui/panel.linc:129 @panel::relayout","src/main.linc:44 @main"]}
     ```
   - `LC_SYMTAB` remains enabled in **all** builds (debug and release) so `otool -tV`, `nm`, `sample`, and macOS `.ips` CrashReporter logs always show mangled module+function names.

### 5.5 Tiered `std/` Expansion Roadmap
All `std/` modules migrate to `pub` exports + private internal selectors/constants:
- **Tier 0 (Pure / Core — VM + Native `linc verify` 100% compatible)**:
  - `std/result.linc` (`@Result`, `@Slice`, `@ByteBuf`), `std/mem.linc` (arena/bump allocator, endian helpers), `std/str.linc` (UTF-8, int/float format & parse, path helpers).
- **Tier 1 (Darwin POSIX & Concurrency — `libSystem.B.dylib`)**:
  - `std/sys.linc` (clocks, `errno`, fs/dir/stat, process spawn/pipe, sockets, `kqueue`/`kevent`), `std/sync.linc` (`pthread` threads, mutex, condvar, atomic queues).
- **Tier 2 (macOS Native GUI, GPU & Services)**:
  - `std/objc.linc` (runtime, class pair registration, autorelease pool), `std/cf.linc` (`CoreFoundation`), `std/cg.linc` (`CGPoint`/`CGSize`/`CGRect` HFA structs, `CGContext`, `CGImage`), `std/appkit.linc` (`NSApplication`, `NSWindow`, custom `NSView` `drawRect:`/mouse/key events, `NSMenu` standard menu bar + `Cmd+Q`, controls, `NSPasteboard`, open/save panels), `std/metal.linc` (`MTLDevice`, compute + render pipelines, `CAMetalLayer` direct 60/120fps GPU swapchain), `std/sqlite.linc`, `std/security.linc` (migrated to real `extern static @kSecClass`).

---

## 6. Area 4: Compiler Internal Refactor (`src/`) & Acyclic Module Graph

### 6.1 Target `src/` Directory Layout
Splitting the current 9 flat files (19,870 lines) into focused ~250–900 line modules inside `src/` (preserving single-crate zero-dependency `Cargo.toml` and keeping tests under `src/tests/` so `cargo test` links **one** fast binary before `cargo clean`):

```text
src/
├── main.rs                 # Thin CLI coordinator (~350 LOC: subcommands, JSON output, verify runner)
├── project.rs              # `linc.toml` zero-dep parser & `ProjectSpec` (~280 LOC)
├── bundle.rs               # `.app` bundle, `Info.plist`, resource staging & bundle `codesign` (~320 LOC)
├── ir/
│   ├── mod.rs              # Core AST/SSA types (`Type`, `AbiScalar`, `InstKind`, `ModuleAst`, `ResolvedProgram`)
│   ├── span.rs             # `FileId`, `Span`, `FileTable`, JSON `Diagnostic` formatter
│   └── visit.rs            # Shared SSOT `inst_def`, `visit_inst_uses`, `visit_term_uses`, capture-safe renamer
├── frontend/
│   ├── mod.rs              # `load_and_resolve` entry
│   ├── parser.rs           # Line-oriented `.linc` parser (`pub`, `as alias`, `@alias::sym`, `f32`, `stack.alloc`)
│   ├── canon.rs            # Deterministic canonical formatter (`linc canon`)
│   ├── loader.rs           # Multi-root DAG file loader & `.linci` `ModuleInterface` cache
│   └── resolve.rs          # Namespace alias resolution, `pub` enforcement & bijective symbol mangling
├── sema/
│   ├── mod.rs              # `CheckedProgram` & pure static `verify_static` entry (zero `vm` import!)
│   ├── layout.rs           # SSOT C-ABI struct & fixed-array layout engine (`compute_struct_layouts`)
│   ├── abi.rs              # SSOT Darwin ARM64 classifier (`AbiFnSig`: HFA, 2-GPR, `x8` sret, narrow ints, packed stack)
│   └── checker.rs          # SSA dominance, type/effect checker, contract syntax & `stack.alloc` entry-block check
├── opt/
│   ├── mod.rs              # Fixed-point optimization pipeline driver
│   ├── inline.rs           # Self-TCO, call-graph analysis & capture-avoiding cross-module inlining
│   ├── fold.rs             # Integer + IEEE-754 `f32`/`f64` + struct-layout constant folding & local CSE
│   ├── mem.rs              # Alias analysis (`Static`, `StackSlot`, `Ptr`), store-to-load forwarding, load CSE, DSE
│   ├── loop_cfg.rs         # Diamond if-conversion, loop rotation, pressure-aware LICM, CFG simplify & DCE
│   └── sched.rs            # Coalescing scheduler & NEON `ldp`/`stp q` pair hoisting
├── vm/
│   ├── mod.rs              # `VmVal` (`I64`, `F32`, `F64`, `Bool`, `V128`), `MemRegion` (incl. `FrameLocal`)
│   ├── interp.rs           # Deterministic SSA + struct-ABI reference interpreter
│   └── fuzz.rs             # Embedded `test` runner & pure-function boundary counterexample sweep
├── arm64/
│   ├── mod.rs              # `compile_program` driver, GOT deduplication & `CodegenArtifact`
│   ├── encode.rs           # Pure 32-bit ARM64 scalar/FP/NEON/LSE instruction encoders, `FixupKind`, `Emitter`
│   ├── disasm.rs           # Assembly listing formatter (`linc disasm`)
│   ├── regalloc.rs         # CFG liveness, fused-cmp/madd/select pre-analysis, dual-bank GPR + FP/NEON linear scan
│   ├── frame_abi.rs        # Frame layout (`stack.alloc` + spills), parallel-move resolver, `AbiFnSig` call/sret/callback lowering
│   ├── isel.rs             # Instruction/terminator lowering, `f32`/`f64` literal pools & `--debug-checks` trap emission
│   └── runtime.rs          # Darwin syscall helpers, buffered stdio & `__linc_panic_trap` backtrace walker
├── macho/
│   ├── mod.rs              # `write_macho_arm64` atomic file writer & `/usr/bin/codesign -s -`
│   ├── layout.rs           # Pure `compute_macho_layout` segment geometry SSOT (shared with `arm64`, zero cycle!)
│   ├── fixups.rs           # `__DATA_CONST,__got` & `LC_DYLD_CHAINED_FIXUPS` (function stubs + `extern static` binds)
│   ├── symtab.rs           # `LC_SYMTAB` + `LC_DYSYMTAB` `nlist_64` builder
│   └── dwarf.rs            # Optional `__DWARF,__debug_line` emitter
└── tests/
    ├── mod.rs              # Shared test harness (`run_native_binary_full`, `otool`/`dyld_info` assertions)
    ├── core_and_opt.rs     # Parser, `canon`, contracts, SSA optimizer passes, `f32`/`f64` folding & remat
    ├── cli_mem_simd.rs     # Linear memory, OS args/env/mmap, NEON `v128`, `ldp`/`stp q`
    ├── modules_and_abi.rs  # Aliased namespaces, `pub`, `stack.alloc`, HFA/`x8`/narrow-int ABI, `extern static`
    └── macos_systems_gui.rs# LSE atomics/pthreads, SQLite+HTTP, AppKit GUI, Metal GPU, Keychain, `.app` bundle
```

### 6.2 Strict Acyclic Dependency DAG
Every arrow below points strictly downward (`A -> B` means `A` imports `B`; reverse imports are structurally forbidden):

```
                       main.rs (CLI Coordinator)
         ┌────────┬───────┼────────┬─────────┬──────────┐
         ▼        ▼       ▼        ▼         ▼          ▼
    project.rs  frontend sema     opt       vm      bundle.rs
                  │       │     ┌──┴──┐      │          │
                  │       │     │     ▼      │          ▼
                  │       ▼     │   arm64    │       macho/*
                  └────► ir/* ◄─┴─────┼──────┴──────────┘
                                      ▼
                                macho/layout.rs
```

Couplings eliminated during Phase 21 split:
1. `checker -> vm` removed (`vm::fuzz` runs *after* `sema::verify_static` via `main.rs`).
2. `arm64 -> opt` removed (`visit_inst_uses` / `visit_term_uses` / `inst_def` moved to `ir::visit`).
3. `arm64 -> macho` narrowed strictly to pure data module `macho::layout` (`MachoLayout`, `MachoImport`, `PAGE_SIZE`, `BASE_VMADDR`).

---

## 7. Phased Implementation Plan (Phases 21–26)

Every phase must independently pass `cargo test`, `./bin/linc verify examples/*.linc`, `./bin/linc check examples/bad_contract.linc --json` (`E_CONTRACT_COUNTEREXAMPLE`), `canon` idempotence across all `.linc` files, atomic `./bin/linc` replacement, `cargo clean`, and a clean phase commit:

- **Phase 21 — Behavior-Preserving `src/` Modular Split**:
  Split the 9 flat files into `ir/`, `frontend/`, `sema/`, `opt/`, `vm/`, `arm64/`, `macho/`, `tests/` with zero syntax or binary output changes (byte-identical generated Mach-O verification on existing examples). Update `AGENTS.md` canonical source list (with owner approval) to include `std/*.linc` and `docs/ARCHITECTURE_V1.md`.
- **Phase 22 — Module Namespaces, `pub` Visibility, `FileTable` Spans & Bijective Mangling**:
  Implement `import "..." as alias`, `pub`, `@alias::name`, `(file_id, line)` JSON diagnostics, `L<k>_...` mangling, `linc check --module`, and migrate `std/*.linc` + multi-file examples (`struct_module_demo`, `linc_live_studio`, `linc_kv_httpd`, `linc_metal_gpu`, `linc_metal_window`).
- **Phase 23 — Reentrant `stack.alloc` & Frame Alias Optimization**:
  Implement `stack.alloc` / `stack.alloc.struct`, ARM64 static frame local region, `opt::mem` `MemBase::StackSlot` non-aliasing, VM `FrameLocal` lifetime checks, and refactor `linc_kv_httpd` / `linc_metal_gpu` to eliminate mutable global scratch `static`s.
- **Phase 24 — Complete Darwin ARM64 C/ObjC ABI**:
  Implement `f32`, narrow C-ABI integer boundary types (`i8..u32` + signed loads + Darwin natural-alignment stack packing), `extern static` (`extern.addr`), `fn.type`, and composite `val(@Struct)` / `call.sret` / `ret.struct` (HFA `d0..d3`/`s0..s3`, `<=16B` GPR `x0..x1`, `>16B` `x8` indirect, and AppKit `drawRect:` struct callback verification). Upgrade `std/security.linc` to use real `extern static @kSecClass`.
- **Phase 25 — `--debug-checks` Zero-`lldb` Backtraces, `linc.toml` & `.app` Bundler**:
  Implement `--debug-checks` runtime contract/div0/null/bounds checks + `__TEXT` symbolized `x29` backtrace printer, `src/project.rs` (`linc.toml`), and `src/bundle.rs` (`linc bundle` inside-out signed `.app` output).
- **Phase 26 — Scaled `std/` GUI/Systems Modules & Multi-Module `.app` Reference App**:
  Add `std/{mem,str,sync,cf,cg,appkit}.linc` (custom `NSView`, Retina `CAMetalLayer`, `NSMenu` bar, `kqueue`) and verify a multi-module packaged `.app` end-to-end.

---

## 8. Locked Architectural Decisions (Approved 2026-12-17)

1. **Module Import & Visibility Cutover (Section 3.1)**:
   - **Locked**: Require explicit `import "..." as <alias>` and `pub` visibility across all multi-file `.linc` modules in Phase 22, migrating the existing 6 `std/` files and all multi-file `examples/` in the same phase so `linc` maintains a single unambiguous module grammar for LLMs (no deprecated bare flat-import syntax).
2. **`f32` & Narrow Integer (`i8`..`u32`) Representation (Section 4.2)**:
   - **Locked**: Add `f32` as a first-class SSA scalar type (`Type::F32` in `s0..s31`), while keeping SSA integer registers canonical `i64` paired with explicit C-ABI boundary types (`i8`/`u8`/`i16`/`u16`/`i32`/`u32`), signed memory/field loads (`mem.load.i8/i16/i32`), and 1-instruction `sext.i32`/`zext.u32` ops.
3. **Zero-`lldb` Debug & Crash Symbolication Scope (Section 5.4)**:
   - **Locked**: Ship always-on `LC_SYMTAB` plus `--debug-checks` inline contract/div0/null/bounds traps backed by an embedded `__TEXT` PC->`file:line` table and `x29` frame-pointer `stderr` backtrace walker as the v1 standard; Mach-O `__DWARF,__debug_line` remains an optional future extension if `atos` source-line lookup on stripped release builds is later requested.
