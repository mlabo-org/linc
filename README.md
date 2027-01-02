# linc

[日本語](README.ja.md)

**Zero-dependency, LLM-native flat-SSA compiler targeting Apple Silicon macOS (`arm64-apple-darwin`) Mach-O binaries, `.dylib` shared libraries, and `.app` bundles directly.**

> [!WARNING]
> **Experimental / Unaudited Compiler**: `linc` is an engineering experiment. It uses a **manual memory-management model** similar to C or Zig (no borrow checker or GC; backed by zero-cost static memory-safety checks and optional `--debug-checks` runtime guards) and has not been formally verified or security-audited. Do not use it to process untrusted inputs or as a security boundary in production systems.

<p align="center">
  <img src="docs/linc-cockpit-demo.gif" alt="LincCockpit live pure-linc .dylib plugin hot-swap demo" width="860" />
  <br />
  <sub><em>LincCockpit</em> — pure <code>linc</code> macOS app (<code>WKWebView</code> + SQLite + live <code>dlclose → dlopen</code> hot-swapping of 3 pure-<code>linc</code> <code>.dylib</code> plugins inside <code>Contents/Frameworks/</code>). <strong>Animated GIF — click to play if paused.</strong></sub>
</p>

---

## Why `linc`?

Most programming languages and compiler stacks were designed around human ergonomics (expression nesting, implicit type inference, human code review) and heavy general-purpose backends (LLVM). When LLMs write most of the code, the bottlenecks flip: ambiguous syntax and slow edit-compile-check loops hurt generation reliability, while human line-by-line review stops scaling.

`linc` explores one deliberately extreme point in that design space:

1. **Flat SSA as the source language** — One operation per line, zero expression nesting, zero bidirectional type inference, explicit block arguments instead of mutable locals, and explicit `eff[pure]` / `eff[io]` effect annotations. It is intentionally closer to a clean, text-format SSA IR than a human-friendly high-level language.
2. **Sub-100ms builds, ~16 KiB binaries, direct ARM64 Mach-O emission** — Pure Rust (`std` only, zero Cargo crates) with its own SSA optimizer, register allocator, two-pass ARM64 instruction encoder, Mach-O `MH_EXECUTE` / `MH_DYLIB` writer (`LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_EXPORTS_TRIE`, `LC_RPATH`, `LC_LOAD_WEAK_DYLIB`, `LC_SYMTAB`), and `.app` packager. No `clang`, `gcc`, `ld`, LLVM, or `lldb` is required. Recorded cold end-to-end builds (parse → check → optimize → emit Mach-O → `codesign -s -`) finish in **~19–27 ms** for single-file CLI tools (**5.9x–11.6x faster** than `rustc -O3`) and **~61–63 ms** for a multi-module AppKit/pthread GUI app (**4.2x faster**), emitting **~16.3 KiB** (16.7 KB) standalone CLI binaries (**~28x–29.6x smaller** than equivalent `rustc -O3` binaries) and **~34–52 KiB** native GUI/Metal/WKWebView executables.
3. **Fast machine-actionable feedback** — `linc check --json` runs static SSA/type/effect/memory-safety checks, embedded `test` assertions, and lightweight boundary-value counterexample search on `pre`/`post` contracts, returning structured JSON diagnostics (`code`, `file`, `line`, `fix_hint`, `counterexample`). `linc verify` compares the reference VM output against the emitted ARM64 native binary on the given input.
4. **Native macOS interop without rebuilding the ecosystem** — Rather than re-implementing an entire OS ecosystem, `linc` speaks the Darwin ARM64 C/ObjC ABI (`f32`/`f64`/NEON `v128`, narrow C ints, variadic `...`, HFA / GPR / `x8` struct passing & return, `extern static`, `extern weak`) so pure `.linc` modules call AppKit, Metal, WebKit, SQLite3, Security/Keychain, GCD, and POSIX directly.

### Explicit Non-Goals

- **Not a formal verification system**: `pre`/`post` contracts use lightweight boundary-value counterexample fuzzing in the reference VM plus optional `--debug-checks` runtime traps—not an SMT solver or soundness proof. `linc verify` checks exact output parity for the tested execution, not universal equivalence over all inputs.
- **Not a replacement for ownership/GC-based languages (such as Rust)**: `linc` chooses a manual memory-management model (`mem.alloc` / `i64` pointers, no borrow checker or GC) to keep C/ObjC interop and LLM code generation straightforward. Instead, it pairs zero-overhead static memory-safety checks (stack escape, constant OOB, struct-pointer mismatch, double-free/UAF) with hardened `--debug-checks` runtime bounds/alloc/leak-site tracking, strict reference-VM region checks, and bounds-checked `@MemSpan` helpers.
- **Not yet backed by large-scale LLM accuracy benchmarks**: The compiler, stdlib, and native macOS apps work end-to-end today, but controlled quantitative benchmarks measuring LLM bug rates in `linc` vs. Rust/C remain future work.

---

## A Quick Taste of `.linc`

```linc
module bad_contract_demo

# Deliberately missing `pre gt.i64 %den 0` (allows div-by-zero and negative results violating `post ge.i64 %ret 0`)
fn @safe_ratio(%num:i64, %den:i64) -> i64 eff[pure]
  pre ge.i64 %num 0
  post ge.i64 %ret 0
  block @entry
    %q:i64 = div.i64 %num %den
    ret.i64 %q
end
```

Running `./bin/linc check examples/bad_contract.linc --json` immediately exits non-zero with a minimal counterexample (`E_CONTRACT_COUNTEREXAMPLE` on `@safe_ratio(0, 0)`). See [`docs/LANGUAGE.md`](docs/LANGUAGE.md) for the full flat-SSA syntax and `linc.toml` manifest reference, and [`examples/fibonacci_recursion.linc`](examples/fibonacci_recursion.linc) for a full module with loops, recursion, contracts, and embedded `test` cases.

---

## What Works Today

- **Compiler (`src/`, ~40k LOC pure Rust, 0 external crates)**:
  `ir/` (flat SSA IR & JSON diagnostics), `frontend/` (parser, idempotent `canon` / `canon --write`, aliased `import ... as ...`, `pub` visibility, bijective symbol mangling, opt-in `.linc-cache/`), `sema/` (SSA dominance/type/effect checker, zero-cost static memory safety analysis, C-ABI struct layout, Darwin ARM64 ABI planner), `opt/` (inlining, folding, DSE, store-to-load forwarding, LICM, loop rotation, if-conversion, NEON pair hoisting), `vm/` (deterministic reference interpreter with strict `Static`/`Heap`/`FrameLocal` memory checks + contract fuzzer), `arm64/` (linear-scan GPR + unified FP/NEON register allocator, ISel, LSE atomics, `--debug-checks` dynamic bounds, 512-slot spinlock alloc/free/leak-site tracker & `__TEXT` backtrace walker), `macho/` (`MH_EXECUTE` & `MH_DYLIB` emitter), `project.rs` (`linc.toml`), and `bundle.rs` (`.app` packager + TN2206 inside-out `codesign -s -`).
- **22 Tiered Standard Library Modules (`std/*.linc`)** (inspect all public exports anytime via `linc std-index [module] [--json]`):
  - **Tier 0 (Pure / VM-verifiable)**: `result`, `mem` (bump `@Arena`, endian/range ops, bounds-checked `@MemSpan`), `str`
  - **Tier 1 (Darwin POSIX, Math, Concurrency & Runtime)**: `sys` (including `c_realloc`/`open`/`flock`/`ftruncate`/`clock_gettime`/`mmap`/`madvise`/`pread`/`posix_memalign`/`phys_footprint`), `math` (`libm`, pure IEEE-754 `f16`/`bf16` <-> `f32`, `Xoshiro256**` PRNG), `bufio`, `json_dom`, `sync`, `dl`, `gcd`, `block`, `compression`
  - **Tier 2 (macOS Frameworks & Services)**: `objc`, `cf`, `cg` (including ImageIO, `CGBitmapContext`, drawing & rounded-rect `CGPath`), `appkit` (including `NSWindow` & `minSize`, `NSView` & `autoresizingMask`, `NSControl` target/action, `NSColor`, `NSFont`, `NSMenu`, `NSStatusBar`, `NSTimer`, `NSScreen`, `NSEvent`, `NSGraphicsContext`, `NSRunningApplication`), `metal` (compute, `NoCopy` buffers, threadgroups/shared memory, barriers, blit, `MTLSharedEvent`, `MTLIOCommandQueue`), `sqlite`, `security`, `json`, `http`, `webkit` (`WKWebView`, navigation/history & `WKBackForwardList`, `WKNavigationDelegate`, `WKScriptMessageHandler`, port-free static directory `WKURLSchemeHandler` for ES Modules/`fetch`/WASM/media, media autoplay)
- **Showcase Applications (`examples/apps/`)**:
  - `linc_v1_showcase` — Multi-module packaged macOS `.app` with AppKit `NSWindow`, `NSMenu`, and resizable Retina `CAMetalLayer`.
  - `linc_cockpit` — Hybrid `WKWebView` (JA/EN + Light/Dark UI) + live hot-swapped pure-`linc` `.dylib` plugins staged inside `Contents/Frameworks/` via `@rpath`.
  - `linc_metal_gpu` / `linc_metal_window` — Apple Silicon Metal compute shaders and 60fps zero-copy `MTLBuffer` -> `CGImageCreate` window presentation.
  - `linc_live_studio` — 4-core lock-free `pthread` + ARMv8.1 LSE atomic 3D raytracer with AppKit UI controls.
  - `linc_kv_httpd` — Multi-threaded loopback HTTP/1.1 server backed by `/usr/lib/libsqlite3.dylib`.
  - `linc_webview_demo` — Native `WKWebView` + `WKScriptMessageHandler` bridge in a resizable AppKit container (`NSView` bottom-left top toolbar + `app_view_set_autoresizing`).

---

## Showcase Gallery

All windows below are native Apple Silicon macOS binaries emitted directly by `linc` with zero `clang`, `ld`, or LLVM dependencies. Animated GIFs play automatically — **click to play** if paused by browser or reduced-motion settings.

| `LincCockpit` (EN UI — `WKWebView` + `.dylib` hot-swap + SQLite · GIF, click to play) | `LincMetalWindow` (60fps Metal GPU raymarcher · GIF, click to play) |
|---|---|
| ![LincCockpit EN live demo](docs/linc-cockpit-demo.gif) | ![LincMetalWindow live GPU raymarcher](docs/linc-metal-window.gif) |

| `LincLiveStudio` (4-core `pthread` + LSE atomic raytracer · GIF, click to play) | `LincWebViewDemo` (Native `WKWebView` + `WKScriptMessageHandler`) |
|---|---|
| ![LincLiveStudio live 4-core raytracer](docs/linc-live-studio.gif) | ![LincWebViewDemo](docs/linc-webview-demo.png) |

### Out-of-Tree Prototypes & Tools Built with `linc`

| `LincBrowser` (`std/appkit` + `std/webkit` browser prototype) | Floating Desktop Companion (`~90 KiB` pure-`linc` app + `~52 KiB` hook) |
|---|---|
| ![LincBrowser out-of-tree prototype](docs/linc-browser.png) | ![Pure-linc floating desktop companion with thinking badge and speech bubble](docs/linc-desktop-pet.jpg) |

> *Notes*: The applications below were built with `linc` in the author's environment and live in separate out-of-tree repositories (their source code is not included under `examples/apps/`):
> - **`LincBrowser`** (left): Native macOS browser prototype built with `std/appkit` + `std/webkit`.
> - **Floating Desktop Companion & Agent Lifecycle Hook** (right): Zero-dependency macOS menu-bar transparent floating desktop pet (`~90 KiB` native binary using `std/appkit` `NSStatusBar`/`NSTimer`/`NSScreen`/`NSEvent` + `std/cg` ImageIO RGBA spritesheet rendering, floating `?` thinking badge & multi-line speech bubbles) paired with a `~52 KiB` pure-`linc` JSON lifecycle hook CLI (`std/json_dom` + `std/bufio` + `std/sys` atomic state handoff).
> - **macOS Computer Use CLI** (14 `.linc` modules): Native macOS desktop GUI automation tool calling Accessibility (`AXUIElement`), `CGEvent`, and window/screen capture APIs directly.
> - **Browser Use MCP Server** (7 `.linc` modules): Native stdio JSON-RPC MCP server for background browser tab automation, DOM/table inspection, input, and screenshots.

---

## Recorded Benchmarks & Experiments (Compile Speed, Binary Size & Runtime)

All head-to-head comparisons below were recorded on an **Apple M1 Max** against algorithm-matched `rustc -C opt-level=3 -C target-cpu=native` binaries (`n=10` alternating runs, SHA-256 identical stdout/pixel hashes; full logs in [`docs/SPEC_PROGRESS.md`](docs/SPEC_PROGRESS.md)). `linc` compile times measure cold, end-to-end builds including static checks, SSA optimization, Mach-O emission, and `/usr/bin/codesign -s -`.

### Head-to-Head vs. `rustc -C opt-level=3 -C target-cpu=native`

| Workload | Compile Time (`linc` vs `rustc -O3`) | Binary Size (`linc` vs `rustc -O3`) | Runtime (`linc` vs `rustc -O3`) | Notes |
|---|---|---|---|---|
| `bench_startup` (minimal CLI cold start) | **4.9–6.5x faster** | **16,704 B** (**28x smaller**) | **2.477 ms** vs 2.746 ms (**1.11x faster**) | Also `bench_mandel` 61.70 vs 60.11 ms (0.974x), `bench_num` 30.55 vs 29.90 ms (0.979x) |
| `logscan` (32 MiB SWAR log scan) | **25.1 ms** vs 201.3 ms (**8.0x faster**) | **16,704 B** vs 492,752 B (**29.5x smaller**) | **10.38 ms** (3.01 GiB/s) vs 11.69 ms `unsafe mmap`+SWAR (**1.13x**) / 33.62 ms idiomatic (**3.24x**) | Zero-alloc `mmap` + SWAR |
| `logscan_simd` (128 MiB NEON log scan) | **20.7 ms** vs 181.7 ms (**8.8x faster**) | **16,704 B** vs 491,936 B (**29.4x smaller**) | **19.20 ms** (6.51 GiB/s) vs 20.08 ms (6.22 GiB/s, **1.05x**) | 64B unrolled NEON loop with `ldp q` (61 vs 62 inner-loop insts); 32 MiB: **7.03 ms** vs 7.60 ms (**1.08x**) |
| `json_guard` (PreToolUse hook: 4 KiB cold / 32 MiB audit) | **19.5 ms** vs 226.4 ms (**11.6x faster**) | **16,704 B** vs 495,232 B (**29.6x smaller**) | **2.874 ms** vs 3.078 ms (4 KiB cold, **1.07x**); **9.14 ms** vs 9.91 ms (32 MiB, **1.08x**) | 3-pattern NEON scanner |
| `raymarch_rgba` (640x480 `f64`+`fma`+`fn.ptr`) | **26.8 ms** vs 157.5 ms (**5.9x faster**) | **16,704 B** vs 490,048 B (**29.3x smaller**) | **15.03 ms** vs 14.96 ms (0.995x parity) | Bit-exact 64-bit FNV-1a RGBA hash |
| `linc_live_studio` (3-module 4-core 3D raytracer GUI, 12 frames) | **61.3 ms** vs 257.5 ms (**4.2x faster**) | **34,800 B** vs 519,696 B (**14.9x smaller**) | Phase 20 alternating: 12.64 ms (4c) / 42.25 ms (1c) vs **10.20 ms** / **33.35 ms** (**slower**) | After later FP/loop-latch opts (`fccmp`, FP const hoisting): live single-run measured **10.94 ms** (4c) / **36.03 ms** (1c) at `34,928 B` (within ~7% of Phase 20 `rustc -O3`, bit-identical hash; 3.3x–3.43x 4-core scaling) |

### Additional macOS Systems, GPU & Native App Footprint Experiments

| Experiment | Native Mach-O Size | Measured Result (Apple M1 Max) |
|---|---|---|
| `linc_metal_gpu` (Metal GPU compute, 1,048,576 `u32` threads) | **33,952 B** (3,416 B code) | **~2.15 ms** (`~2,145 us`) GPU dispatch, **0 mismatches** vs CPU across 1M elements |
| `linc_metal_window` (60fps Metal GPU + AppKit `NSWindow`) | **34,880 B** (12,980 B code) | 60-frame GPU throughput **338 us/frame (~2,955 FPS)** via zero-copy `MTLBuffer` -> `CGImageCreate` |
| `linc_kv_httpd` (SQLite3 + multi-threaded TCP HTTP/1.1) | **34,736 B** (5,472 B code) | Live `/usr/lib/libsqlite3.dylib` prepared `INSERT`/`SELECT` + `127.0.0.1` loopback JSON round-trip |
| `pthread_atomics` (4-core ARMv8.1 LSE atomic contention) | **33,232 B** | 4 OS threads × 50,000 contested `atomic.add`/`cas` ops, exact deterministic totals |
| `LincCockpit` (Hybrid `WKWebView` + 3 hot-swapped `.dylib` plugins) | **53,232 B** app + **16,848 B** per `.dylib` (284–440 B code) | Zero-Electron native macOS UI (~30fps bridge), live `dlclose` -> `dlopen`, SQLite + `libcompression` (LZFSE/LZ4/ZLIB) |

Live re-checks of `./bin/linc build --release` on the current compiler (5-run median, Apple M1 Max): `logscan_simd.linc` **19.4 ms** (17,024 B), `json_guard.linc` **20.5 ms** (17,136 B), `fibonacci_recursion.linc` **40.5 ms** (16,896 B, includes embedded `test` & contract sweep), and 3-module `linc_live_studio` **62.8 ms** (34,912 B).

These are point-in-time development measurements on one machine, not universal performance guarantees.

---

## Requirements

- **Platform**: Apple Silicon Mac (`arm64-apple-darwin`, macOS 14.0+ recommended; verified on macOS 27.2.1 / arm64).
- **Rust toolchain**: `rustc` and `cargo` — **Rust 1.85+** (`edition = "2024"`, verified with `rustc 1.99.1` / `cargo 1.99.1`).
- **macOS signing tool**: `/usr/bin/codesign` (preinstalled on macOS; used for local ad-hoc signing `codesign -s -`).
- **Not required**: Xcode, `clang`, `gcc`, `ld`, LLVM, `lldb`, or external Cargo crates.

Verify your environment:

```bash
uname -m          # expected: arm64
rustc --version
cargo --version
which codesign    # expected: /usr/bin/codesign
```

---

## Quick Start

```bash
# 1. Run the compiler and live native macOS test suite
cargo test

# 2. Build the release compiler and place it at ./bin/linc
cargo build --release
mkdir -p bin && cp target/release/linc bin/linc.tmp && mv bin/linc.tmp bin/linc

# 3. Verify reference VM == direct ARM64 Mach-O native output
./bin/linc verify examples/mandelbrot.linc -o examples/mandelbrot
./examples/mandelbrot

./bin/linc verify examples/fibonacci_recursion.linc
./bin/linc verify examples/primes_and_collatz.linc

# 4. Inspect structured JSON contract counterexample diagnostics (exits non-zero)
./bin/linc check examples/bad_contract.linc --json

# 5. Inspect directly emitted ARM64 instructions
./bin/linc disasm examples/fibonacci_recursion.linc | head -n 40

# 6. Build and smoke-test a packaged macOS GUI .app bundle (AppKit + Retina Metal)
./bin/linc bundle examples/apps/linc_v1_showcase --release -o /tmp/LincV1Showcase.app
/tmp/LincV1Showcase.app/Contents/MacOS/linc-v1-showcase --smoke
# Optional: launch the GUI window
open /tmp/LincV1Showcase.app

# 7. Build LincCockpit (WKWebView + 3 pure-linc hot-swappable .dylib plugins)
./examples/apps/linc_cockpit/build_cockpit.sh /tmp/LincCockpit.app
open /tmp/LincCockpit.app
```

---

## CLI Subcommands

`<target>` may be a `.linc` file, a `linc.toml` manifest, or a directory containing `linc.toml`.

| Command | Description |
|---|---|
| `linc check [--module] [--tests] <target> [--cache] [--cache-dir <dir>] [--json]` | Run static SSA/type/effect/`pub`/`stack.alloc`/memory-safety checks (stack escape, constant OOB, struct mismatch, double-free/UAF), embedded `test` cases, and contract boundary counterexample search. `--module` checks a single module interface (`--module --tests` also runs that module's embedded `test` cases and `pre`/`post` sweeps); `--cache` enables opt-in `.linc-cache/` caching. |
| `linc canon [--write\|-w] <file.linc>` | Idempotent canonical formatter. Prints formatted source to `stdout` by default (stripping `#` comments), or atomically rewrites `<file.linc>` in place via a temporary file + `rename` when `--write` / `-w` is passed. |
| `linc run <target> [--stdin <path>] [-- <args...>]` | Execute `@main` in the deterministic reference VM. |
| `linc build <target> [-o <out>] [--dylib [--install-name <name>]] [--rpath <path>]... [--sign-identity <id>] [--sign-identifier <bundle_id>] [--release] [--debug-checks] [--no-opt] [--json]` | Emit an Apple Silicon ARM64 Mach-O executable or shared library (`MH_DYLIB`) with an embedded read-only `__TEXT,__linc_meta` provenance stamp (`LINC_META_V1\0` + JSON), signed with `/usr/bin/codesign` (ad-hoc `-s -` by default, or custom identity/identifier via `--sign-identity` / `--sign-identifier` or `linc.toml` `[sign]`). `-o` is optional; emits JSON on success. Default `debug_checks` is `false` for standalone `.linc` files and `true` (`[profile.dev]`) for `linc.toml` targets unless `--release` is passed. |
| `linc verify <target> [-o <out>] [--rpath <path>]... [--stdin <path>] [--release] [--debug-checks] [--no-opt] [-- <args...>]` | Check exact `stdout`, `stderr`, and exit-code parity between the reference VM and the directly emitted ARM64 native binary. |
| `linc disasm <target> [--release] [--debug-checks] [--no-opt]` | Dump emitted ARM64 instruction words and mnemonics. |
| `linc bundle [dir_or_linc.toml] [-o <OutDir>/<App>.app] [--rpath <path>]... [--release] [--debug-checks] [--no-opt] [--json]` | Build and inside-out sign a macOS `.app` bundle with `Info.plist` (including `LincMetadata`), `__TEXT,__linc_meta` binary stamp, `Contents/Resources/`, `Contents/Frameworks/`, and automatic `@executable_path/../Frameworks` `LC_RPATH`. `-o` is the `.app` bundle path itself (e.g. `dist/MyApp.app`), not a parent directory; `linc bundle` refuses non-`.app` paths, source-overlapping paths, and non-bundle existing directories before writing. |
| `linc inspect <binary_or_app> [--json]` | Zero-dependency Mach-O & `.app` bundle inspector: reads embedded `__TEXT,__linc_meta` provenance JSON (compiler version/rev, source root, Git rev/dirty state, `[meta]` capability/A-B switcher/build fields) or classifies unstamped binaries, other Mach-O executables, and scripts. |
| `linc std-index [module] [--json]` | List public exports (`pub fn`, `pub struct`, `extern`) across all 22 `std/*.linc` modules (optionally filtered to one module, in human-readable text or structured `--json`). |

---

## Known Limitations, Platform & Privacy Notes

- **Direct Darwin syscalls in built-in runtime**: Built-in `io.*`, `mem.alloc`/`mem.free`, `os.*`, and panic-exit helpers in [`src/arm64/runtime.rs`](src/arm64/runtime.rs) emit direct ARM64 `svc #0x80` syscalls (`exit`, `read`, `write`, `open`, `close`, `lseek`, `mmap`, `munmap`). Apple only guarantees ABI stability through `libSystem.B.dylib`, so direct syscalls are a known portability risk across future macOS major releases (user `extern fn` calls already go through `libSystem` / system frameworks via `LC_DYLD_CHAINED_FIXUPS`).
- **Apple Silicon macOS only**: Targets `arm64-apple-darwin` exclusively. There is no x86-64, Linux, or Windows backend.
- **Default ad-hoc signing & no notarization**: Emitted binaries and `.app` bundles default to local ad-hoc signing (`/usr/bin/codesign -s -`). `linc build` supports custom signing identities/identifiers via `--sign-identity` / `--sign-identifier` (or `linc.toml` `[sign]`), while `linc bundle` currently applies ad-hoc inside-out signing only; Apple notarization is outside scope.
- **No DWARF / LLDB debug info**: `--debug-checks` embeds a PIE-safe PC-to-`file:line` table in `__TEXT` and prints JSON `x29` frame backtraces to `stderr` instead of generating DWARF/dSYM bundles.
- **UI locales in showcase apps**: `linc_cockpit` includes an English/Japanese and Light/Dark UI toggle; simpler AppKit demos (`linc_v1_showcase`, `linc_live_studio`, `linc_metal_window`, `linc_webview_demo`) use minimal English labels.
- **Data, cache & network behavior**: The `linc` compiler itself performs zero network requests and writes only to requested output paths (plus `.linc-cache/` only when `--cache` is passed). Standard library modules such as `std/http` and `std/security` only invoke macOS networking or Keychain APIs when explicitly called by a user program.

---

## Documentation

- [`docs/LANGUAGE.md`](docs/LANGUAGE.md) — Concise flat-SSA language, instruction set, ABI, and `linc.toml` reference.
- [`docs/ARCHITECTURE_V1.md`](docs/ARCHITECTURE_V1.md) — Multi-module architecture, ownership boundaries, and Darwin ARM64 ABI specification.
- [`docs/SPEC_PROGRESS.md`](docs/SPEC_PROGRESS.md) — Phase-by-phase engineering log and recorded benchmark details.
- [`AGENTS.md`](AGENTS.md) — Repository guidelines and verification commands for AI coding agents.

---

## License

MIT License — see [`LICENSE`](LICENSE).
