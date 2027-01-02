mod arm64;
mod bundle;
mod frontend;
mod inspect;
mod ir;
mod macho;
mod opt;
mod project;
mod sema;
mod stamp;
mod vm;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

use crate::ir::{diagnostics_to_json, json_str, Diagnostic, Program};

pub(crate) struct CheckReport {
    pub diagnostics: Vec<Diagnostic>,
    pub tests_passed: usize,
    pub contract_samples_checked: usize,
}

pub(crate) fn check_program_full(prog: &Program) -> CheckReport {
    let static_rep = sema::check_program_static(prog);
    if !static_rep.diagnostics.is_empty() {
        return CheckReport {
            diagnostics: static_rep.diagnostics,
            tests_passed: 0,
            contract_samples_checked: 0,
        };
    }
    let fuzz_rep = vm::fuzz::run_tests_and_fuzz(prog);
    CheckReport {
        diagnostics: fuzz_rep.diagnostics,
        tests_passed: fuzz_rep.tests_passed,
        contract_samples_checked: fuzz_rep.contract_samples_checked,
    }
}

pub(crate) fn check_program_module_tests(prog: &Program) -> CheckReport {
    let static_rep = sema::check_program_static(prog);
    if !static_rep.diagnostics.is_empty() {
        return CheckReport {
            diagnostics: static_rep.diagnostics,
            tests_passed: 0,
            contract_samples_checked: 0,
        };
    }
    let skip_file_ids: HashSet<u16> = (1..prog.file_table.len() as u16).collect();
    let fuzz_rep = vm::fuzz::run_tests_and_fuzz_filtered(prog, &skip_file_ids);
    CheckReport {
        diagnostics: fuzz_rep.diagnostics,
        tests_passed: fuzz_rep.tests_passed,
        contract_samples_checked: fuzz_rep.contract_samples_checked,
    }
}

pub(crate) fn check_program_with_cache(
    prog: &Program,
    digests: &frontend::ModuleCheckDigests,
    cache: &frontend::CheckCache,
) -> (CheckReport, usize, usize) {
    let static_rep = sema::check_program_static(prog);
    if !static_rep.diagnostics.is_empty() {
        return (
            CheckReport {
                diagnostics: static_rep.diagnostics,
                tests_passed: 0,
                contract_samples_checked: 0,
            },
            0,
            digests.by_file_id.len(),
        );
    }

    let mut skip_file_ids = HashSet::new();
    let mut cache_hits = 0usize;
    let mut cache_misses = 0usize;
    for (&file_id, digest) in &digests.by_file_id {
        if cache.is_cached(digest) {
            skip_file_ids.insert(file_id);
            cache_hits += 1;
        } else {
            cache_misses += 1;
        }
    }

    let fuzz_rep = vm::fuzz::run_tests_and_fuzz_filtered(prog, &skip_file_ids);
    let any_unattributed_diag = fuzz_rep.diagnostics.iter().any(|d| d.file.is_none());
    if !any_unattributed_diag {
        let failed_files: HashSet<&str> = fuzz_rep
            .diagnostics
            .iter()
            .filter_map(|d| d.file.as_deref())
            .collect();
        for (&file_id, digest) in &digests.by_file_id {
            if skip_file_ids.contains(&file_id) {
                continue;
            }
            let is_clean = prog
                .file_table
                .get(file_id)
                .map(|p| !failed_files.contains(p))
                .unwrap_or(false);
            if is_clean {
                let _ = cache.record_pass(digest);
            }
        }
    }

    (
        CheckReport {
            diagnostics: fuzz_rep.diagnostics,
            tests_passed: fuzz_rep.tests_passed,
            contract_samples_checked: fuzz_rep.contract_samples_checked,
        },
        cache_hits,
        cache_misses,
    )
}

pub(crate) fn check_report_to_json(
    ok: bool,
    diags: &[Diagnostic],
    tests_passed: usize,
    fuzz_checked: usize,
    cache_stats: Option<(usize, usize)>,
) -> String {
    let Some((hits, misses)) = cache_stats else {
        return diagnostics_to_json(ok, diags, tests_passed, fuzz_checked);
    };
    let fully_cached = hits > 0 && misses == 0;
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"ok\": {},\n", ok));
    out.push_str(&format!("  \"tests_passed\": {},\n", tests_passed));
    out.push_str(&format!(
        "  \"contract_samples_checked\": {},\n",
        fuzz_checked
    ));
    out.push_str(&format!("  \"cache_hits\": {},\n", hits));
    out.push_str(&format!("  \"cache_misses\": {},\n", misses));
    out.push_str(&format!("  \"cached\": {},\n", fully_cached));
    out.push_str("  \"diagnostics\": [");
    if !diags.is_empty() {
        out.push('\n');
        for (i, d) in diags.iter().enumerate() {
            out.push_str("    ");
            out.push_str(&d.to_json());
            if i + 1 < diags.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}");
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(2);
    }

    let code = match args[1].as_str() {
        "check" => cmd_check(&args[2..]),
        "canon" => cmd_canon(&args[2..]),
        "run" => cmd_run(&args[2..]),
        "build" => cmd_build(&args[2..]),
        "verify" => cmd_verify(&args[2..]),
        "disasm" => cmd_disasm(&args[2..]),
        "bundle" => cmd_bundle(&args[2..]),
        "inspect" => cmd_inspect(&args[2..]),
        "std-index" => cmd_std_index(&args[2..]),
        "-h" | "--help" | "help" => {
            print_usage();
            0
        }
        other => {
            eprintln!("unknown subcommand `{}`", other);
            print_usage();
            2
        }
    };
    process::exit(code);
}

fn print_usage() {
    eprintln!(
        "linc — Zero-dependency LLM-native flat-SSA compiler (Apple Silicon ARM64 Mach-O)\n\
         \n\
         USAGE:\n\
           linc check [--module] [--tests] <target> [--cache] [--cache-dir <dir>] [--json]\n\
           linc canon [--write|-w] <file.linc>\n\
           linc run <target> [--stdin <path>] [-- <args...>]\n\
           linc build <target> -o <out_binary> [--dylib [--install-name <name>]] [--rpath <path>]... [--sign-identity <id>] [--sign-identifier <bundle_id>] [--release] [--debug-checks] [--no-opt] [--json]\n\
           linc verify <target> [-o <out_binary>] [--rpath <path>]... [--stdin <path>] [--release] [--debug-checks] [--no-opt] [-- <args...>]\n\
           linc disasm <target> [--release] [--debug-checks] [--no-opt]\n\
           linc bundle [dir_or_linc.toml] [-o <OutDir>/<App>.app] [--rpath <path>]... [--release] [--debug-checks] [--no-opt] [--json]\n\
           linc inspect <binary_or_app> [--json]\n\
           linc std-index [module] [--json]\n\
         \n\
         <target> may be a `.linc` file, a `linc.toml` file, or a directory containing `linc.toml`.\n\
         For `linc bundle`, `-o` is the `.app` bundle path itself (e.g. `dist/MyApp.app`), not a parent directory."
    );
}

fn format_diag_loc(d: &Diagnostic) -> String {
    match &d.file {
        Some(f) => format!("{}:{}", f, d.line),
        None => format!("line {}", d.line),
    }
}

fn read_source(path: &str) -> Result<String, i32> {
    fs::read_to_string(path).map_err(|e| {
        eprintln!("failed to read `{}`: {}", path, e);
        2
    })
}

fn resolve_target(target: &str, json_mode: bool) -> Result<project::ProjectSpec, i32> {
    project::resolve_project_input(Path::new(target)).map_err(|e| {
        if json_mode {
            println!("{{\"ok\":false,\"error\":{}}}", json_str(&e));
        } else {
            eprintln!("project error: {}", e);
        }
        1
    })
}

fn resolve_build_flags(spec: &project::ProjectSpec, flags: &[String]) -> (bool, bool) {
    let release_flag = flags.iter().any(|a| a == "--release");
    let profile = if release_flag { &spec.release_profile } else { &spec.dev_profile };
    let mut do_opt = profile.opt;
    let mut debug_checks = profile.debug_checks;
    if flags.iter().any(|a| a == "--no-opt") {
        do_opt = false;
    }
    if flags.iter().any(|a| a == "--debug-checks") {
        debug_checks = true;
    }
    (do_opt, debug_checks)
}

fn cmd_check(args: &[String]) -> i32 {
    let mut json_mode = false;
    let mut module_mode = false;
    let mut module_tests = false;
    let mut cache_mode = false;
    let mut cache_dir_opt: Option<PathBuf> = None;
    let mut path_opt: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--module" => module_mode = true,
            "--tests" => module_tests = true,
            "--cache" => cache_mode = true,
            "--cache-dir" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing directory after `--cache-dir`");
                    eprintln!("usage: linc check [--module] [--tests] <target> [--cache] [--cache-dir <dir>] [--json]");
                    return 2;
                }
                cache_mode = true;
                cache_dir_opt = Some(PathBuf::from(&args[i]));
            }
            a if !a.starts_with('-') && path_opt.is_none() => path_opt = Some(a),
            other => {
                eprintln!("unknown flag or extra argument `{}`", other);
                eprintln!("usage: linc check [--module] [--tests] <target> [--cache] [--cache-dir <dir>] [--json]");
                return 2;
            }
        }
        i += 1;
    }
    let target = match path_opt {
        Some(p) => p,
        None => {
            eprintln!("usage: linc check [--module] [--tests] <target> [--cache] [--cache-dir <dir>] [--json]");
            return 2;
        }
    };

    let spec = match resolve_target(target, json_mode) {
        Ok(s) => s,
        Err(c) => return c,
    };

    let (report, cache_stats) = if module_mode && module_tests {
        let prog = match frontend::load_program_with_roots(&spec.entry_path, &spec.module_roots) {
            Ok(p) => p,
            Err(diags) => {
                if json_mode {
                    println!("{}", diagnostics_to_json(false, &diags, 0, 0));
                } else {
                    for d in &diags {
                        eprintln!(
                            "[{}] {}: {} (fix: {})",
                            d.code,
                            format_diag_loc(d),
                            d.message,
                            d.fix_hint
                        );
                    }
                }
                return 1;
            }
        };
        (check_program_module_tests(&prog), None)
    } else if module_mode {
        let prog = match frontend::load_module_for_interface_check_with_roots(
            &spec.entry_path,
            &spec.module_roots,
        ) {
            Ok(p) => p,
            Err(diags) => {
                if json_mode {
                    println!("{}", diagnostics_to_json(false, &diags, 0, 0));
                } else {
                    for d in &diags {
                        eprintln!(
                            "[{}] {}: {} (fix: {})",
                            d.code,
                            format_diag_loc(d),
                            d.message,
                            d.fix_hint
                        );
                    }
                }
                return 1;
            }
        };
        let static_rep = sema::check_program_static(&prog);
        (
            CheckReport {
                diagnostics: static_rep.diagnostics,
                tests_passed: 0,
                contract_samples_checked: 0,
            },
            None,
        )
    } else if cache_mode {
        let (prog, digests) = match frontend::load_program_with_roots_and_digests(
            &spec.entry_path,
            &spec.module_roots,
        ) {
            Ok(pair) => pair,
            Err(diags) => {
                if json_mode {
                    println!("{}", check_report_to_json(false, &diags, 0, 0, Some((0, 0))));
                } else {
                    for d in &diags {
                        eprintln!(
                            "[{}] {}: {} (fix: {})",
                            d.code,
                            format_diag_loc(d),
                            d.message,
                            d.fix_hint
                        );
                    }
                }
                return 1;
            }
        };
        let cache_dir = cache_dir_opt.unwrap_or_else(|| spec.root_dir.join(".linc-cache"));
        let cache = frontend::CheckCache::open(&cache_dir);
        let (rep, hits, misses) = check_program_with_cache(&prog, &digests, &cache);
        (rep, Some((hits, misses)))
    } else {
        let prog = match frontend::load_program_with_roots(&spec.entry_path, &spec.module_roots) {
            Ok(p) => p,
            Err(diags) => {
                if json_mode {
                    println!("{}", diagnostics_to_json(false, &diags, 0, 0));
                } else {
                    for d in &diags {
                        eprintln!(
                            "[{}] {}: {} (fix: {})",
                            d.code,
                            format_diag_loc(d),
                            d.message,
                            d.fix_hint
                        );
                    }
                }
                return 1;
            }
        };
        (check_program_full(&prog), None)
    };

    let ok = report.diagnostics.is_empty();
    if json_mode {
        println!(
            "{}",
            check_report_to_json(
                ok,
                &report.diagnostics,
                report.tests_passed,
                report.contract_samples_checked,
                cache_stats,
            )
        );
    } else if ok {
        if module_mode && module_tests {
            println!(
                "OK (module+tests): {} (tests_passed={}, contract_samples_checked={})",
                target, report.tests_passed, report.contract_samples_checked
            );
        } else if module_mode {
            println!("OK (module): {}", target);
        } else if let Some((hits, misses)) = cache_stats {
            if hits > 0 && misses == 0 {
                println!(
                    "OK: {} (cached: all {} modules skipped; tests_passed={}, contract_samples_checked={}, cache_hits={}, cache_misses={})",
                    target, hits, report.tests_passed, report.contract_samples_checked, hits, misses
                );
            } else {
                println!(
                    "OK: {} (tests_passed={}, contract_samples_checked={}, cache_hits={}, cache_misses={})",
                    target, report.tests_passed, report.contract_samples_checked, hits, misses
                );
            }
        } else {
            println!(
                "OK: {} (tests_passed={}, contract_samples_checked={})",
                target, report.tests_passed, report.contract_samples_checked
            );
        }
    } else {
        for d in &report.diagnostics {
            eprintln!("[{}] {}: {}", d.code, format_diag_loc(d), d.message);
            if let Some(ref ce) = d.counterexample {
                eprintln!("  counterexample: {}", ce);
            }
            eprintln!("  fix_hint: {}", d.fix_hint);
        }
    }

    if ok { 0 } else { 1 }
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let dest = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let orig_perms = fs::metadata(&dest).ok().map(|m| m.permissions());
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| "invalid target file path".to_string())?;
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!("{}.{}.linc.tmp", fname, process::id()));

    let write_res = (|| -> Result<(), String> {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.flush().map_err(|e| e.to_string())?;
        if let Some(perms) = orig_perms {
            fs::set_permissions(&tmp_path, perms).map_err(|e| e.to_string())?;
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, &dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    Ok(())
}

pub(crate) fn cmd_canon(args: &[String]) -> i32 {
    let mut write_in_place = false;
    let mut path_opt: Option<&str> = None;
    for a in args {
        match a.as_str() {
            "--write" | "-w" => write_in_place = true,
            s if !s.starts_with('-') && path_opt.is_none() => path_opt = Some(s),
            other => {
                eprintln!("unknown flag or extra argument `{}`", other);
                eprintln!("usage: linc canon [--write|-w] <file.linc>");
                return 2;
            }
        }
    }
    let Some(target) = path_opt else {
        eprintln!("usage: linc canon [--write|-w] <file.linc>");
        return 2;
    };
    let src = match read_source(target) {
        Ok(s) => s,
        Err(c) => return c,
    };
    match frontend::parse_program(&src) {
        Ok(prog) => {
            let formatted = frontend::format_canonical(&prog);
            if write_in_place {
                if let Err(e) = write_file_atomic(Path::new(target), formatted.as_bytes()) {
                    eprintln!("failed to write `{}`: {}", target, e);
                    return 2;
                }
            } else {
                print!("{}", formatted);
            }
            0
        }
        Err(diags) => {
            eprintln!("{}", diagnostics_to_json(false, &diags, 0, 0));
            1
        }
    }
}

fn split_prog_args(args: &[String]) -> (&[String], &[String]) {
    if let Some(pos) = args.iter().position(|a| a == "--") {
        (&args[..pos], &args[pos + 1..])
    } else {
        (args, &[])
    }
}

fn cmd_run(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: linc run <target> [--stdin <path>] [-- <args...>]");
        return 2;
    }
    let (linc_args, prog_args) = split_prog_args(&args[1..]);
    let stdin_bytes = match read_stdin_flag(linc_args) {
        Ok(b) => b,
        Err(c) => return c,
    };
    let spec = match resolve_target(&args[0], false) {
        Ok(s) => s,
        Err(c) => return c,
    };
    let prog = match frontend::load_program_with_roots(&spec.entry_path, &spec.module_roots) {
        Ok(p) => p,
        Err(diags) => {
            eprintln!("{}", diagnostics_to_json(false, &diags, 0, 0));
            return 1;
        }
    };
    let report = check_program_full(&prog);
    if !report.diagnostics.is_empty() {
        eprintln!(
            "{}",
            diagnostics_to_json(false, &report.diagnostics, report.tests_passed, report.contract_samples_checked)
        );
        return 1;
    }
    let mut vm_argv = Vec::with_capacity(1 + prog_args.len());
    vm_argv.push(args[0].clone());
    vm_argv.extend_from_slice(prog_args);
    match vm::run_main_full(&prog, &vm_argv, &stdin_bytes) {
        Ok((exit_code, stdout, stderr)) => {
            print!("{}", stdout);
            eprint!("{}", stderr);
            (exit_code & 0xFF) as i32
        }
        Err(e) => {
            eprintln!("VM trap: {}", e);
            1
        }
    }
}

fn cmd_build(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: linc build <target> -o <out_binary> [--dylib [--install-name <name>]] [--rpath <path>]... [--release] [--debug-checks] [--no-opt] [--json]");
        return 2;
    }
    let target = &args[0];
    let flags = &args[1..];
    let json_mode = flags.iter().any(|a| a == "--json");
    let dylib_mode = flags.iter().any(|a| a == "--dylib");
    let install_name_opt = match parse_install_name_flag(flags) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if install_name_opt.is_some() && !dylib_mode {
        eprintln!("`--install-name` requires `--dylib`");
        return 2;
    }
    let cli_rpaths = match parse_rpath_flags(flags) {
        Ok(r) => r,
        Err(c) => return c,
    };
    let cli_sign_identity = match parse_single_flag(flags, "--sign-identity") {
        Ok(v) => v,
        Err(c) => return c,
    };
    let cli_sign_identifier = match parse_single_flag(flags, "--sign-identifier") {
        Ok(v) => v,
        Err(c) => return c,
    };
    let spec = match resolve_target(target, json_mode) {
        Ok(s) => s,
        Err(c) => return c,
    };
    let sign_identity = cli_sign_identity.unwrap_or_else(|| spec.sign.identity.clone());
    let sign_identifier = cli_sign_identifier.or_else(|| spec.sign.identifier.clone());
    let sign_opts = macho::SignOptions {
        identity: &sign_identity,
        identifier: sign_identifier.as_deref(),
    };
    let out_path = parse_out_flag(flags).unwrap_or_else(|| {
        if dylib_mode {
            PathBuf::from(format!("lib{}.dylib", spec.name.replace('-', "_")))
        } else {
            PathBuf::from(&spec.name)
        }
    });
    let dylib_install_name = if dylib_mode {
        let name = install_name_opt.unwrap_or_else(|| {
            let fname = out_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("liblinc.dylib");
            format!("@rpath/{}", fname)
        });
        Some(name)
    } else {
        None
    };
    let (do_opt, debug_checks) = resolve_build_flags(&spec, flags);
    let rpaths = merge_rpaths(&spec.rpaths, &cli_rpaths, false);
    let prog = match frontend::load_program_with_roots(&spec.entry_path, &spec.module_roots) {
        Ok(p) => p,
        Err(diags) => {
            let out = diagnostics_to_json(false, &diags, 0, 0);
            if json_mode {
                println!("{}", out);
            } else {
                eprintln!("{}", out);
            }
            return 1;
        }
    };
    let report = check_program_full(&prog);
    if !report.diagnostics.is_empty() {
        let out = diagnostics_to_json(
            false,
            &report.diagnostics,
            report.tests_passed,
            report.contract_samples_checked,
        );
        if json_mode {
            println!("{}", out);
        } else {
            eprintln!("{}", out);
        }
        return 1;
    }

    let build_prog = if do_opt {
        opt::optimize_program_with_options(&prog, debug_checks)
    } else {
        prog
    };
    let stamp_kind = if dylib_mode {
        "dylib"
    } else if spec.kind == project::ProjectKind::Gui {
        "gui"
    } else {
        "cli"
    };
    let profile_str = if flags.iter().any(|a| a == "--release") {
        "release"
    } else {
        "dev"
    };
    let build_stamp = stamp::BuildStamp::from_build(
        &spec,
        stamp_kind,
        profile_str,
        do_opt,
        debug_checks,
        &sign_identity,
        sign_identifier.as_deref(),
    );
    let meta_bytes = build_stamp.to_section_bytes();
    let img = match arm64::compile_program_with_options(
        &build_prog,
        arm64::CompileOptions {
            debug_checks,
            rpaths: rpaths.clone(),
            dylib_install_name: dylib_install_name.clone(),
            meta_len: meta_bytes.len(),
        },
    ) {
        Ok(i) => i,
        Err(e) => {
            if json_mode {
                println!("{{\"ok\":false,\"error\":{}}}", json_str(&e));
            } else {
                eprintln!("codegen error: {}", e);
            }
            return 1;
        }
    };

    let emit_res = if let Some(ref iname) = dylib_install_name {
        macho::write_macho_dylib_arm64_stamped(
            &out_path,
            &img.bytes,
            Some(&meta_bytes),
            &img.imports,
            &img.symbols,
            img.bss_size,
            spec.min_macos,
            &rpaths,
            iname,
            sign_opts,
        )
    } else {
        macho::write_macho_arm64_stamped(
            &out_path,
            &img.bytes,
            Some(&meta_bytes),
            &img.imports,
            &img.symbols,
            img.bss_size,
            spec.min_macos,
            &rpaths,
            sign_opts,
        )
    };

    match emit_res {
        Ok(bytes_written) => {
            if let Some(ref iname) = dylib_install_name {
                println!(
                    "{{\"ok\":true,\"kind\":\"dylib\",\"install_name\":{},\"output\":{},\"arch\":\"arm64-apple-darwin\",\"machine_code_bytes\":{},\"binary_bytes\":{},\"tests_passed\":{},\"contract_samples_checked\":{}}}",
                    json_str(iname),
                    json_str(&out_path.display().to_string()),
                    img.bytes.len(),
                    bytes_written,
                    report.tests_passed,
                    report.contract_samples_checked
                );
            } else {
                println!(
                    "{{\"ok\":true,\"output\":{},\"arch\":\"arm64-apple-darwin\",\"machine_code_bytes\":{},\"binary_bytes\":{},\"tests_passed\":{},\"contract_samples_checked\":{}}}",
                    json_str(&out_path.display().to_string()),
                    img.bytes.len(),
                    bytes_written,
                    report.tests_passed,
                    report.contract_samples_checked
                );
            }
            0
        }
        Err(e) => {
            if json_mode {
                println!("{{\"ok\":false,\"error\":{}}}", json_str(&e));
            } else {
                eprintln!("mach-o emit error: {}", e);
            }
            1
        }
    }
}

fn cmd_bundle(args: &[String]) -> i32 {
    let mut json_mode = false;
    let mut target_opt: Option<&str> = None;
    let mut out_opt: Option<PathBuf> = None;
    let mut cli_rpaths: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "usage: linc bundle [dir_or_linc.toml] [-o <OutDir>/<App>.app] [--rpath <path>]... [--release] [--debug-checks] [--no-opt] [--json]\n\
                     \n\
                     NOTE: `-o` is the `.app` bundle path itself (e.g. `dist/MyApp.app`), NOT a parent directory.\n\
                     Existing paths are only replaced if they are a recognized macOS `.app` bundle (or an empty `.app` directory)."
                );
                return 0;
            }
            "--json" => json_mode = true,
            "--release" | "--debug-checks" | "--no-opt" => {}
            "-o" => {
                if i + 1 >= args.len() {
                    eprintln!("missing path after `-o`");
                    eprintln!("usage: linc bundle [dir_or_linc.toml] [-o <OutDir>/<App>.app] [--rpath <path>]... [--release] [--debug-checks] [--no-opt] [--json]");
                    return 2;
                }
                out_opt = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--rpath" => {
                if i + 1 >= args.len() {
                    eprintln!("missing path after `--rpath`");
                    eprintln!("usage: linc bundle [dir_or_linc.toml] [-o <OutDir>/<App>.app] [--rpath <path>]... [--release] [--debug-checks] [--no-opt] [--json]");
                    return 2;
                }
                let rp = &args[i + 1];
                if rp.is_empty() || rp.bytes().any(|b| b == 0) {
                    eprintln!("invalid `--rpath` value");
                    return 2;
                }
                cli_rpaths.push(rp.clone());
                i += 1;
            }
            a if !a.starts_with('-') && target_opt.is_none() => target_opt = Some(a),
            other => {
                eprintln!("unknown flag or extra argument `{}`", other);
                eprintln!("usage: linc bundle [dir_or_linc.toml] [-o <OutDir>/<App>.app] [--rpath <path>]... [--release] [--debug-checks] [--no-opt] [--json]");
                return 2;
            }
        }
        i += 1;
    }
    let target = target_opt.unwrap_or(".");
    let spec = match resolve_target(target, json_mode) {
        Ok(s) => s,
        Err(c) => return c,
    };
    let bundle_spec = match &spec.bundle {
        Some(b) => b,
        None => {
            let msg = format!("manifest `{}` is missing required `[bundle]` section", target);
            if json_mode {
                println!("{{\"ok\":false,\"error\":{}}}", json_str(&msg));
            } else {
                eprintln!("bundle error: {}", msg);
            }
            return 1;
        }
    };
    let out_app_path =
        out_opt.unwrap_or_else(|| spec.root_dir.join(format!("{}.app", bundle_spec.app_name)));
    let out_app_path = match bundle::validate_bundle_output_path(&spec, &out_app_path) {
        Ok(p) => p,
        Err(msg) => {
            if json_mode {
                println!("{{\"ok\":false,\"error\":{}}}", json_str(&msg));
            } else {
                eprintln!("bundle error: {}", msg);
            }
            return 1;
        }
    };
    let (do_opt, debug_checks) = resolve_build_flags(&spec, args);
    let rpaths = merge_rpaths(&spec.rpaths, &cli_rpaths, true);

    let prog = match frontend::load_program_with_roots(&spec.entry_path, &spec.module_roots) {
        Ok(p) => p,
        Err(diags) => {
            if json_mode {
                println!("{}", diagnostics_to_json(false, &diags, 0, 0));
            } else {
                eprintln!("{}", diagnostics_to_json(false, &diags, 0, 0));
            }
            return 1;
        }
    };
    let report = check_program_full(&prog);
    if !report.diagnostics.is_empty() {
        let out = diagnostics_to_json(false, &report.diagnostics, report.tests_passed, report.contract_samples_checked);
        if json_mode {
            println!("{}", out);
        } else {
            eprintln!("{}", out);
        }
        return 1;
    }

    let build_prog = if do_opt {
        opt::optimize_program_with_options(&prog, debug_checks)
    } else {
        prog
    };
    let profile_str = if args.iter().any(|a| a == "--release") {
        "release"
    } else {
        "dev"
    };
    let build_stamp = stamp::BuildStamp::from_build(
        &spec,
        "gui",
        profile_str,
        do_opt,
        debug_checks,
        &spec.sign.identity,
        spec.sign
            .identifier
            .as_deref()
            .or(Some(bundle_spec.bundle_id.as_str())),
    );
    let meta_bytes = build_stamp.to_section_bytes();
    let img = match arm64::compile_program_with_options(
        &build_prog,
        arm64::CompileOptions {
            debug_checks,
            rpaths: rpaths.clone(),
            dylib_install_name: None,
            meta_len: meta_bytes.len(),
        },
    ) {
        Ok(i) => i,
        Err(e) => {
            if json_mode {
                println!("{{\"ok\":false,\"error\":{}}}", json_str(&e));
            } else {
                eprintln!("codegen error: {}", e);
            }
            return 1;
        }
    };

    let tmp_bin = env::temp_dir().join(format!("linc_bundle_bin_{}", process::id()));
    let bin_bytes = match macho::write_macho_arm64_stamped(
        &tmp_bin,
        &img.bytes,
        Some(&meta_bytes),
        &img.imports,
        &img.symbols,
        img.bss_size,
        spec.min_macos,
        &rpaths,
        macho::SignOptions::default(),
    ) {
        Ok(n) => n,
        Err(e) => {
            let _ = fs::remove_file(&tmp_bin);
            if json_mode {
                println!("{{\"ok\":false,\"error\":{}}}", json_str(&e));
            } else {
                eprintln!("mach-o emit error: {}", e);
            }
            return 1;
        }
    };

    let pkg_res = bundle::package_app_bundle_with_stamp(
        &spec,
        &tmp_bin,
        &out_app_path,
        Some(&build_stamp),
    );
    let _ = fs::remove_file(&tmp_bin);
    match pkg_res {
        Ok(art) => {
            if json_mode {
                println!(
                    "{{\"ok\":true,\"app\":{},\"executable\":{},\"plist\":{},\"binary_bytes\":{}}}",
                    json_str(&art.app_path.display().to_string()),
                    json_str(&art.executable_path.display().to_string()),
                    json_str(&art.plist_path.display().to_string()),
                    bin_bytes
                );
            } else {
                println!(
                    "OK: packaged {} (executable={}, plist={}, binary_bytes={})",
                    art.app_path.display(),
                    art.executable_path.display(),
                    art.plist_path.display(),
                    bin_bytes
                );
            }
            0
        }
        Err(e) => {
            if json_mode {
                println!("{{\"ok\":false,\"error\":{}}}", json_str(&e));
            } else {
                eprintln!("bundle error: {}", e);
            }
            1
        }
    }
}

fn cmd_verify(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: linc verify <target> [-o <out_binary>] [--rpath <path>]... [--stdin <path>] [--release] [--debug-checks] [--no-opt] [-- <args...>]");
        return 2;
    }
    let path = &args[0];
    let (flags, prog_args) = split_prog_args(&args[1..]);
    let keep_out = parse_out_flag(flags);
    let cli_rpaths = match parse_rpath_flags(flags) {
        Ok(r) => r,
        Err(c) => return c,
    };
    let stdin_bytes = match read_stdin_flag(flags) {
        Ok(b) => b,
        Err(c) => return c,
    };
    let spec = match resolve_target(path, true) {
        Ok(s) => s,
        Err(c) => return c,
    };
    let (do_opt, debug_checks) = resolve_build_flags(&spec, flags);
    let rpaths = merge_rpaths(&spec.rpaths, &cli_rpaths, false);
    let out_path = keep_out.clone().unwrap_or_else(|| {
        let mut p = env::temp_dir();
        p.push(format!("linc_verify_{}", process::id()));
        p
    });

    let prog = match frontend::load_program_with_roots(&spec.entry_path, &spec.module_roots) {
        Ok(p) => p,
        Err(diags) => {
            println!("{}", diagnostics_to_json(false, &diags, 0, 0));
            return 1;
        }
    };
    let report = check_program_full(&prog);
    if !report.diagnostics.is_empty() {
        println!(
            "{}",
            diagnostics_to_json(false, &report.diagnostics, report.tests_passed, report.contract_samples_checked)
        );
        return 1;
    }

    let mut vm_argv = Vec::with_capacity(1 + prog_args.len());
    vm_argv.push(out_path.display().to_string());
    vm_argv.extend_from_slice(prog_args);
    let (vm_exit, vm_stdout, vm_stderr) = match vm::run_main_full(&prog, &vm_argv, &stdin_bytes) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("VM error: {}", e);
            return 1;
        }
    };

    let build_prog = if do_opt {
        opt::optimize_program_with_options(&prog, debug_checks)
    } else {
        prog
    };
    let img = match arm64::compile_program_with_options(
        &build_prog,
        arm64::CompileOptions {
            debug_checks,
            rpaths: rpaths.clone(),
            dylib_install_name: None,
            meta_len: 0,
        },
    ) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("codegen error: {}", e);
            return 1;
        }
    };

    let bin_bytes = match macho::write_macho_arm64_with_options(
        &out_path,
        &img.bytes,
        &img.imports,
        &img.symbols,
        img.bss_size,
        spec.min_macos,
        &rpaths,
    ) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("mach-o emit error: {}", e);
            return 1;
        }
    };

    let run_res = run_native_binary_full(&out_path, prog_args, &stdin_bytes);
    if keep_out.is_none() {
        let _ = fs::remove_file(&out_path);
    }

    let (nat_exit, nat_stdout, nat_stderr) = match run_res {
        Ok(v) => v,
        Err(e) => {
            eprintln!("native execution failed: {}", e);
            return 1;
        }
    };

    let vm_exit_u8 = (vm_exit & 0xFF) as i32;
    let exact_match = vm_exit_u8 == nat_exit && vm_stdout == nat_stdout && vm_stderr == nat_stderr;

    if nat_stderr.is_empty() && vm_stderr.is_empty() {
        println!(
            "{{\n  \"ok\": {},\n  \"source\": {},\n  \"exact_match\": {},\n  \"tests_passed\": {},\n  \"contract_samples_checked\": {},\n  \"machine_code_bytes\": {},\n  \"binary_bytes\": {},\n  \"vm_exit\": {},\n  \"native_exit\": {},\n  \"stdout\": {}\n}}",
            exact_match,
            json_str(path),
            exact_match,
            report.tests_passed,
            report.contract_samples_checked,
            img.bytes.len(),
            bin_bytes,
            vm_exit_u8,
            nat_exit,
            json_str(&nat_stdout)
        );
    } else {
        println!(
            "{{\n  \"ok\": {},\n  \"source\": {},\n  \"exact_match\": {},\n  \"tests_passed\": {},\n  \"contract_samples_checked\": {},\n  \"machine_code_bytes\": {},\n  \"binary_bytes\": {},\n  \"vm_exit\": {},\n  \"native_exit\": {},\n  \"stdout\": {},\n  \"stderr\": {}\n}}",
            exact_match,
            json_str(path),
            exact_match,
            report.tests_passed,
            report.contract_samples_checked,
            img.bytes.len(),
            bin_bytes,
            vm_exit_u8,
            nat_exit,
            json_str(&nat_stdout),
            json_str(&nat_stderr)
        );
    }

    if exact_match { 0 } else { 1 }
}

fn cmd_disasm(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: linc disasm <target> [--release] [--debug-checks] [--no-opt]");
        return 2;
    }
    let spec = match resolve_target(&args[0], false) {
        Ok(s) => s,
        Err(c) => return c,
    };
    let (do_opt, debug_checks) = resolve_build_flags(&spec, &args[1..]);
    let prog = match frontend::load_program_with_roots(&spec.entry_path, &spec.module_roots) {
        Ok(p) => p,
        Err(diags) => {
            eprintln!("{}", diagnostics_to_json(false, &diags, 0, 0));
            return 1;
        }
    };
    let report = check_program_full(&prog);
    if !report.diagnostics.is_empty() {
        eprintln!(
            "{}",
            diagnostics_to_json(false, &report.diagnostics, report.tests_passed, report.contract_samples_checked)
        );
        return 1;
    }
    let build_prog = if do_opt {
        opt::optimize_program_with_options(&prog, debug_checks)
    } else {
        prog
    };
    let img = match arm64::compile_program_with_options(
        &build_prog,
        arm64::CompileOptions {
            debug_checks,
            rpaths: spec.rpaths.clone(),
            dylib_install_name: None,
            meta_len: 0,
        },
    ) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("codegen error: {}", e);
            return 1;
        }
    };

    print!("{}", arm64::format_disasm(&img));
    0
}

fn parse_install_name_flag(args: &[String]) -> Result<Option<String>, i32> {
    parse_single_flag(args, "--install-name")
}

fn parse_single_flag(args: &[String], flag: &str) -> Result<Option<String>, i32> {
    let mut out = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            if i + 1 >= args.len() {
                eprintln!("missing value after `{}`", flag);
                return Err(2);
            }
            let val = &args[i + 1];
            if val.is_empty() || val.bytes().any(|b| b == 0) {
                eprintln!("invalid `{}` value", flag);
                return Err(2);
            }
            out = Some(val.clone());
            i += 2;
            continue;
        }
        i += 1;
    }
    Ok(out)
}

fn parse_rpath_flags(args: &[String]) -> Result<Vec<String>, i32> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--rpath" {
            if i + 1 >= args.len() {
                eprintln!("missing path after `--rpath`");
                return Err(2);
            }
            let rp = &args[i + 1];
            if rp.is_empty() || rp.bytes().any(|b| b == 0) {
                eprintln!("invalid `--rpath` value");
                return Err(2);
            }
            out.push(rp.clone());
            i += 2;
            continue;
        }
        i += 1;
    }
    Ok(out)
}

fn merge_rpaths(base: &[String], extra: &[String], include_bundle_frameworks: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for rp in base.iter().chain(extra.iter()) {
        if seen.insert(rp.as_str()) {
            out.push(rp.clone());
        }
    }
    if include_bundle_frameworks {
        const BUNDLE_RPATH: &str = "@executable_path/../Frameworks";
        if seen.insert(BUNDLE_RPATH) {
            out.push(BUNDLE_RPATH.to_string());
        }
    }
    out
}

fn parse_out_flag(args: &[String]) -> Option<PathBuf> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-o" && i + 1 < args.len() {
            return Some(PathBuf::from(&args[i + 1]));
        }
        i += 1;
    }
    None
}

fn read_stdin_flag(args: &[String]) -> Result<Vec<u8>, i32> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--stdin" && i + 1 < args.len() {
            return fs::read(&args[i + 1]).map_err(|e| {
                eprintln!("failed to read stdin file `{}`: {}", args[i + 1], e);
                2
            });
        }
        i += 1;
    }
    Ok(Vec::new())
}

pub(crate) fn run_native_binary_full(
    path: &Path,
    args: &[String],
    stdin_data: &[u8],
) -> Result<(i32, String, String), String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(path)
        .args(args)
        .stdin(if stdin_data.is_empty() { Stdio::null() } else { Stdio::piped() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {}", path.display(), e))?;
    if !stdin_data.is_empty() {
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(stdin_data)
                .map_err(|e| format!("failed to write stdin to {}: {}", path.display(), e))?;
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on {}: {}", path.display(), e))?;
    let code = output
        .status
        .code()
        .ok_or_else(|| format!("binary terminated by signal: {:?}", output.status))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok((code, stdout, stderr))
}

fn format_param_sig(params: &[crate::ir::Param], is_variadic: bool) -> String {
    let mut parts: Vec<String> = params
        .iter()
        .map(|p| format!("%{}:{}", p.name, p.abi_ty.as_str()))
        .collect();
    if is_variadic {
        parts.push("...".to_string());
    }
    parts.join(", ")
}

fn cmd_inspect(args: &[String]) -> i32 {
    let mut json_mode = false;
    let mut target_opt: Option<&str> = None;
    for a in args {
        match a.as_str() {
            "--json" => json_mode = true,
            "-h" | "--help" => {
                eprintln!("usage: linc inspect <binary_or_app> [--json]");
                return 0;
            }
            s if !s.starts_with('-') && target_opt.is_none() => target_opt = Some(s),
            other => {
                eprintln!("unknown flag or extra argument `{}`", other);
                eprintln!("usage: linc inspect <binary_or_app> [--json]");
                return 2;
            }
        }
    }
    let Some(target) = target_opt else {
        eprintln!("usage: linc inspect <binary_or_app> [--json]");
        return 2;
    };
    let res = inspect::inspect_path(Path::new(target));
    if json_mode {
        println!("{}", res.to_json());
    } else {
        println!("path: {}", res.input_path);
        if let Some(ref r) = res.resolved_path {
            if r != &res.input_path {
                println!("resolved: {}", r);
            }
        }
        println!("status: {} (stamped={})", res.status, res.stamped);
        if let Some(ref b) = res.binary_path {
            println!("binary: {} ({} bytes)", b, res.binary_bytes);
        }
        if let Some(ref st) = res.stamp_json {
            println!("stamp: {}", st);
        }
    }
    if res.exists { 0 } else { 1 }
}

fn cmd_std_index(args: &[String]) -> i32 {
    let mut json_mode = false;
    let mut filter_opt: Option<String> = None;
    for a in args {
        match a.as_str() {
            "--json" => json_mode = true,
            s if s.starts_with('-') => {
                eprintln!("unknown flag `{}` for `linc std-index`", s);
                return 2;
            }
            s => {
                let norm = s
                    .strip_prefix("std/")
                    .unwrap_or(s)
                    .strip_suffix(".linc")
                    .unwrap_or(s)
                    .to_string();
                filter_opt = Some(norm);
            }
        }
    }

    let Some(std_dir) = frontend::locate_std_dir() else {
        let msg = "failed to locate `std/` directory";
        if json_mode {
            println!("{{\"ok\":false,\"error\":{}}}", json_str(msg));
        } else {
            eprintln!("error: {}", msg);
        }
        return 1;
    };

    let Ok(entries) = fs::read_dir(&std_dir) else {
        let msg = format!("failed to read `{}`", std_dir.display());
        if json_mode {
            println!("{{\"ok\":false,\"error\":{}}}", json_str(&msg));
        } else {
            eprintln!("error: {}", msg);
        }
        return 1;
    };

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for ent in entries.flatten() {
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) == Some("linc") {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                if let Some(ref flt) = filter_opt {
                    if stem != flt {
                        continue;
                    }
                }
                files.push((stem.to_string(), p));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    if files.is_empty() {
        let msg = match filter_opt {
            Some(ref m) => format!("no std module matching `{}` in `{}`", m, std_dir.display()),
            None => format!("no `.linc` modules found in `{}`", std_dir.display()),
        };
        if json_mode {
            println!("{{\"ok\":false,\"error\":{}}}", json_str(&msg));
        } else {
            eprintln!("error: {}", msg);
        }
        return 1;
    }

    struct ModExport {
        import_path: String,
        module_name: String,
        exports: Vec<String>,
    }

    let mut mods: Vec<ModExport> = Vec::new();
    for (stem, path) in files {
        let Ok(src) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(prog) = frontend::parse_program(&src) else {
            continue;
        };
        let mut ex = Vec::new();
        for s in &prog.structs {
            if !s.is_pub {
                continue;
            }
            let flds: Vec<String> = s
                .fields
                .iter()
                .map(|f| format!("{}:{}", f.name, f.ty.as_str()))
                .collect();
            ex.push(format!("struct @{} {{ {} }}", s.name, flds.join(", ")));
        }
        for ft in &prog.fn_types {
            if !ft.is_pub {
                continue;
            }
            ex.push(format!(
                "fn.type @{} = ({}) -> {} eff[{}]",
                ft.name,
                format_param_sig(&ft.params, false),
                ft.ret_abi.as_str(),
                ft.effect.as_str()
            ));
        }
        for st in &prog.statics {
            if st.is_pub {
                ex.push(format!("static @{}:bytes[{}]", st.name, st.size));
            }
        }
        for c in &prog.strings {
            if c.is_pub {
                ex.push(format!("const @{}:str", c.name));
            }
        }
        for es in &prog.extern_statics {
            if es.is_pub {
                ex.push(format!("extern static @{}:{}", es.name, es.ty.as_str()));
            }
        }
        for ef in &prog.externs {
            if ef.is_pub {
                ex.push(format!(
                    "extern fn @{}({}) -> {}",
                    ef.name,
                    format_param_sig(&ef.params, ef.is_variadic),
                    ef.ret_abi.as_str()
                ));
            }
        }
        for f in &prog.functions {
            if f.is_pub {
                ex.push(format!(
                    "fn @{}({}) -> {} eff[{}]",
                    f.name,
                    format_param_sig(&f.params, false),
                    f.ret_abi.as_str(),
                    f.effect.as_str()
                ));
            }
        }
        mods.push(ModExport {
            import_path: format!("std/{}.linc", stem),
            module_name: prog.module_name,
            exports: ex,
        });
    }

    if json_mode {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"ok\": true,\n");
        out.push_str(&format!(
            "  \"std_dir\": {},\n",
            json_str(&std_dir.display().to_string())
        ));
        out.push_str(&format!("  \"module_count\": {},\n", mods.len()));
        out.push_str("  \"modules\": [\n");
        for (mi, m) in mods.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"import\": {},\n", json_str(&m.import_path)));
            out.push_str(&format!("      \"module\": {},\n", json_str(&m.module_name)));
            out.push_str("      \"exports\": [");
            if !m.exports.is_empty() {
                out.push('\n');
                for (ei, e) in m.exports.iter().enumerate() {
                    out.push_str("        ");
                    out.push_str(&json_str(e));
                    if ei + 1 < m.exports.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("      ");
            }
            out.push_str("]\n");
            out.push_str("    }");
            if mi + 1 < mods.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n}");
        println!("{}", out);
    } else {
        for m in &mods {
            println!("=== {} (module {}) ===", m.import_path, m.module_name);
            for e in &m.exports {
                println!("  {}", e);
            }
        }
    }
    0
}
