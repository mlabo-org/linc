# linc Repository Guidelines (`AGENTS.md`)

This file is the repository-local operational contract for AI coding agents (Codex, Claude Code, Antigravity, etc.) working inside `linc`.
If it conflicts with a user's explicit instruction or a host's global contract, follow the active host's precedence rules without weakening higher-level safety or permission boundaries.

## Scope And Source Boundaries

- This repository is the canonical source of `linc`, a zero-dependency Rust compiler for an LLM-native flat-SSA language that emits Apple Silicon macOS (`arm64-apple-darwin`) Mach-O binaries, shared libraries (`.dylib`), and `.app` bundles directly.
- Canonical sources: `Cargo.toml`, `LICENSE`, `README.md`, `README.ja.md`, `src/`, `std/*.linc`, `examples/` (`*.linc`, `linc.toml`, showcase assets/scripts), `docs/LANGUAGE.md`, `docs/ARCHITECTURE_V1.md`, and `docs/SPEC_PROGRESS.md`.
- Build outputs (`target/`, `bin/`, generated native binaries/dylibs/bundles under `examples/`, `.linc-cache/`, and `*.linc.tmp`) are not tracked in Git.
- **Zero-dependency invariant**: Ask for explicit maintainer/user approval before adding any external Cargo crate dependency or external codegen compiler/linker dependency (`clang`, `gcc`, LLVM, `ld`). Ad-hoc signing of emitted macOS binaries via `/usr/bin/codesign -s -` is standard behavior.

## Writing `.linc` Code

- Read `docs/LANGUAGE.md` for the flat-SSA grammar, types, Darwin ARM64 C/ObjC ABI declarations, and `linc.toml` manifest schema.
- Run `./bin/linc check <target> --json` and `./bin/linc canon <file.linc>` to validate syntax, SSA dominance, effects, contracts, and canonical formatting.

## Build And Verification

- Minimum verification bundle after compiler or stdlib changes:
  1. `cargo test`
  2. Release build and atomic placement of `./bin/linc` (copy `target/release/linc` to `bin/linc.tmp`, then `mv bin/linc.tmp bin/linc`)
  3. `./bin/linc verify <file>` across all standalone `examples/*.linc` except `examples/bad_contract.linc`
  4. `./bin/linc check examples/bad_contract.linc --json` exits non-zero and emits `E_CONTRACT_COUNTEREXAMPLE`
- After build and verification complete, run `cargo clean` to remove `target/` unless the user explicitly asked to keep build artifacts.
