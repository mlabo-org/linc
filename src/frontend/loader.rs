use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::frontend::cache::{self, ModuleCheckDigests};
use crate::frontend::parser;
use crate::frontend::resolve::{resolve_loaded_modules, LoadedModule};
use crate::ir::{Diagnostic, FileTable, Program};

/// Loads a `.linc` entry file using default (empty) project `[paths]` roots.
#[cfg(test)]
pub fn load_program_from_file(entry_path: &Path) -> Result<Program, Vec<Diagnostic>> {
    let empty = BTreeMap::new();
    load_program_with_roots(entry_path, &empty)
}

/// Loads a `.linc` entry file with optional `linc.toml` `[paths]` module roots,
/// recursively resolving all `import "<path>" as <alias>` declarations, enforcing
/// `pub` visibility and file-local non-transitive namespaces, bijectively mangling
/// symbols, and returning a merged `Program` with populated `FileTable`.
pub fn load_program_with_roots(
    entry_path: &Path,
    module_roots: &BTreeMap<String, PathBuf>,
) -> Result<Program, Vec<Diagnostic>> {
    load_impl(entry_path, module_roots, false, false).map(|(p, _)| p)
}

/// Loads a `.linc` entry file with optional `linc.toml` `[paths]` module roots and computes
/// content-addressed check digests for every loaded module (compiler fingerprint, canonical
/// source bytes, and sorted direct-dependency `pub` interface digests).
pub fn load_program_with_roots_and_digests(
    entry_path: &Path,
    module_roots: &BTreeMap<String, PathBuf>,
) -> Result<(Program, ModuleCheckDigests), Vec<Diagnostic>> {
    let (prog, digests) = load_impl(entry_path, module_roots, false, true)?;
    Ok((prog, digests.expect("digests requested")))
}

/// Loads a single target `.linc` module and ONLY the `pub` `ModuleInterface`s of its direct
/// imports for `linc check --module` using default (empty) project `[paths]` roots.
#[cfg(test)]
pub fn load_module_for_interface_check(entry_path: &Path) -> Result<Program, Vec<Diagnostic>> {
    let empty = BTreeMap::new();
    load_module_for_interface_check_with_roots(entry_path, &empty)
}

/// Loads a single target `.linc` module and ONLY the `pub` `ModuleInterface`s of its direct
/// imports (plus transitive struct layouts needed by those interfaces) with optional
/// `linc.toml` `[paths]` module roots for `linc check --module`.
pub fn load_module_for_interface_check_with_roots(
    entry_path: &Path,
    module_roots: &BTreeMap<String, PathBuf>,
) -> Result<Program, Vec<Diagnostic>> {
    load_impl(entry_path, module_roots, true, false).map(|(p, _)| p)
}

fn load_impl(
    entry_path: &Path,
    module_roots: &BTreeMap<String, PathBuf>,
    interface_only_for_deps: bool,
    compute_digests: bool,
) -> Result<(Program, Option<ModuleCheckDigests>), Vec<Diagnostic>> {
    let canonical_entry = fs::canonicalize(entry_path).map_err(|e| {
        vec![Diagnostic::new(
            "E_IMPORT_NOT_FOUND",
            1,
            format!("failed to open `{}`: {}", entry_path.display(), e),
            "Check that the input `.linc` file path exists and is readable.",
        )
        .with_file(entry_path.display().to_string())]
    })?;

    let canon_cwd = std::env::current_dir()
        .ok()
        .and_then(|d| fs::canonicalize(d).ok());

    let mut file_table = FileTable::new();
    let mut visiting_set: HashSet<PathBuf> = HashSet::new();
    let mut visiting_stack: Vec<(PathBuf, String)> = Vec::new();
    let mut loaded: HashSet<PathBuf> = HashSet::new();
    let mut ordered_modules: Vec<LoadedModule> = Vec::new();
    let mut diags: Vec<Diagnostic> = Vec::new();

    load_recursive(
        &canonical_entry,
        false,
        true,
        None,
        None,
        canon_cwd.as_deref(),
        module_roots,
        &mut file_table,
        &mut visiting_set,
        &mut visiting_stack,
        &mut loaded,
        &mut ordered_modules,
        &mut diags,
    );

    if !diags.is_empty() {
        return Err(diags);
    }

    let digests = if compute_digests {
        Some(cache::compute_module_check_digests(&ordered_modules))
    } else {
        None
    };

    let prog = resolve_loaded_modules(ordered_modules, file_table, interface_only_for_deps)?;
    Ok((prog, digests))
}

fn format_display_path(canon_path: &Path, canon_cwd: Option<&Path>) -> String {
    if let Some(cwd) = canon_cwd {
        if let Ok(rel) = canon_path.strip_prefix(cwd) {
            return rel.display().to_string();
        }
    }
    canon_path.display().to_string()
}

#[allow(clippy::too_many_arguments)]
fn load_recursive(
    file_path: &Path,
    is_std: bool,
    is_root: bool,
    importer_display: Option<&str>,
    import_line: Option<usize>,
    canon_cwd: Option<&Path>,
    module_roots: &BTreeMap<String, PathBuf>,
    file_table: &mut FileTable,
    visiting_set: &mut HashSet<PathBuf>,
    visiting_stack: &mut Vec<(PathBuf, String)>,
    loaded: &mut HashSet<PathBuf>,
    ordered_modules: &mut Vec<LoadedModule>,
    diags: &mut Vec<Diagnostic>,
) {
    if loaded.contains(file_path) {
        return;
    }
    let display_path = format_display_path(file_path, canon_cwd);
    if !visiting_set.insert(file_path.to_path_buf()) {
        let start = visiting_stack
            .iter()
            .position(|(p, _)| p == file_path)
            .unwrap_or(0);
        let mut chain_parts: Vec<&str> = visiting_stack[start..]
            .iter()
            .map(|(_, disp)| disp.as_str())
            .collect();
        chain_parts.push(display_path.as_str());
        let chain = chain_parts.join(" -> ");
        diags.push(
            Diagnostic::new(
                "E_IMPORT_CYCLE",
                import_line.unwrap_or(1),
                format!("cyclic import: {}", chain),
                "Break the import cycle between modules.",
            )
            .with_opt_file(importer_display.or(Some(display_path.as_str()))),
        );
        return;
    }
    visiting_stack.push((file_path.to_path_buf(), display_path.clone()));

    let src = match fs::read_to_string(file_path) {
        Ok(s) => s,
        Err(e) => {
            diags.push(
                Diagnostic::new(
                    "E_IMPORT_NOT_FOUND",
                    import_line.unwrap_or(1),
                    format!("failed to read `{}`: {}", display_path, e),
                    "Check that the imported `.linc` file exists and is readable.",
                )
                .with_opt_file(importer_display.or(Some(display_path.as_str()))),
            );
            visiting_stack.pop();
            visiting_set.remove(file_path);
            return;
        }
    };

    let prog = match parser::parse_program(&src) {
        Ok(p) => p,
        Err(mut parse_diags) => {
            for d in &mut parse_diags {
                if d.file.is_none() {
                    d.file = Some(display_path.clone());
                }
            }
            diags.append(&mut parse_diags);
            visiting_stack.pop();
            visiting_set.remove(file_path);
            return;
        }
    };

    let file_id = file_table.add(display_path.clone()).0;
    let base_dir = file_path.parent().unwrap_or_else(|| Path::new("."));
    let mut seen_aliases: HashMap<String, usize> = HashMap::new();
    let mut alias_paths: HashMap<String, PathBuf> = HashMap::new();

    for imp in &prog.imports {
        if let Some(&prev_line) = seen_aliases.get(imp.alias.as_str()) {
            diags.push(
                Diagnostic::new(
                    "E_DUP_ALIAS",
                    imp.line,
                    format!(
                        "duplicate import alias `{}` in `{}` (previously bound at line {})",
                        imp.alias, display_path, prev_line
                    ),
                    "Give each `import ... as <alias>` in the same file a distinct alias.",
                )
                .with_file(&display_path),
            );
            continue;
        }
        seen_aliases.insert(imp.alias.clone(), imp.line);

        match resolve_import_path(base_dir, &imp.path, module_roots) {
            Ok((canon_sub, sub_is_std)) => {
                alias_paths.insert(imp.alias.clone(), canon_sub.clone());
                load_recursive(
                    &canon_sub,
                    sub_is_std,
                    false,
                    Some(&display_path),
                    Some(imp.line),
                    canon_cwd,
                    module_roots,
                    file_table,
                    visiting_set,
                    visiting_stack,
                    loaded,
                    ordered_modules,
                    diags,
                );
            }
            Err(e) => {
                diags.push(
                    Diagnostic::new(
                        "E_IMPORT_NOT_FOUND",
                        imp.line,
                        format!("cannot resolve import `{}` ({})", imp.path, e),
                        "Use a valid relative path from the importing `.linc` file, a `[paths]` root alias in `linc.toml`, or `std/<module>.linc`.",
                    )
                    .with_file(&display_path),
                );
            }
        }
    }

    visiting_stack.pop();
    visiting_set.remove(file_path);
    loaded.insert(file_path.to_path_buf());
    ordered_modules.push(LoadedModule {
        file_id,
        canonical_path: file_path.to_path_buf(),
        display_path,
        is_std,
        is_root,
        program: prog,
        alias_paths,
    });
}

fn resolve_import_path(
    base_dir: &Path,
    import_rel: &str,
    module_roots: &BTreeMap<String, PathBuf>,
) -> std::io::Result<(PathBuf, bool)> {
    // 1. Explicit relative imports (`./` or `../`) resolve strictly relative to the importing file.
    if import_rel.starts_with("./") || import_rel.starts_with("../") {
        return fs::canonicalize(base_dir.join(import_rel)).map(|c| (c, false));
    }

    // 2. Standard library imports (`std/...`) resolve against compiler/workspace `std/`.
    if import_rel.starts_with("std/") {
        let direct = base_dir.join(import_rel);
        if let Ok(c) = fs::canonicalize(&direct) {
            return Ok((c, true));
        }
        for anc in base_dir.ancestors() {
            let cand = anc.join(import_rel);
            if let Ok(c) = fs::canonicalize(&cand) {
                return Ok((c, true));
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            let cand = cwd.join(import_rel);
            if let Ok(c) = fs::canonicalize(&cand) {
                return Ok((c, true));
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(c) = resolve_std_from_exe(&exe, import_rel) {
                return Ok((c, true));
            }
        }
        return fs::canonicalize(&direct).map(|c| (c, true));
    }

    // 3. Project `[paths]` root aliases (`<root_alias>/<rest>`) when declared in `linc.toml`.
    if let Some((root_alias, rest)) = import_rel.split_once('/') {
        if let Some(root_dir) = module_roots.get(root_alias) {
            return fs::canonicalize(root_dir.join(rest)).map(|c| (c, false));
        }
    }

    // 4. Fallback for standalone single-command builds: relative to importing file's directory.
    fs::canonicalize(base_dir.join(import_rel)).map(|c| (c, false))
}

/// Resolves a `std/...` import relative to the canonical (symlink-resolved) compiler executable,
/// so invoking `linc` via a symlink (e.g. `~/.local/bin/linc`) finds the `std/` tree shipped next
/// to the real binary instead of searching ancestors of the symlink location.
fn resolve_std_from_exe(exe: &Path, import_rel: &str) -> Option<PathBuf> {
    let resolved = fs::canonicalize(exe).ok()?;
    let exe_dir = resolved.parent()?;
    for anc in exe_dir.ancestors().take(4) {
        if let Ok(c) = fs::canonicalize(anc.join(import_rel)) {
            return Some(c);
        }
    }
    None
}

/// Locates the `std/` directory associated with the current workspace or canonical compiler binary.
pub fn locate_std_dir() -> Option<PathBuf> {
    if let Ok(cwd) = std::env::current_dir() {
        let cand = cwd.join("std");
        if cand.is_dir() {
            if let Ok(c) = fs::canonicalize(&cand) {
                return Some(c);
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Ok(resolved) = fs::canonicalize(exe) {
            if let Some(exe_dir) = resolved.parent() {
                for anc in exe_dir.ancestors().take(4) {
                    let cand = anc.join("std");
                    if cand.is_dir() {
                        if let Ok(c) = fs::canonicalize(&cand) {
                            return Some(c);
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::resolve_std_from_exe;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "linc_loader_test_{}_{}_{}",
            label,
            process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn resolves_std_through_single_and_chained_exe_symlinks() {
        let root = make_temp_dir("symlink");
        let real_bin_dir = root.join("real/bin");
        let real_std_dir = root.join("real/std");
        let link_bin_dir = root.join("linked/bin");
        let decoy_std_dir = root.join("linked/std");
        fs::create_dir_all(&real_bin_dir).unwrap();
        fs::create_dir_all(&real_std_dir).unwrap();
        fs::create_dir_all(&link_bin_dir).unwrap();
        fs::create_dir_all(&decoy_std_dir).unwrap();

        let real_exe = real_bin_dir.join("linc");
        let real_std = real_std_dir.join("demo.linc");
        let decoy_std = decoy_std_dir.join("demo.linc");
        fs::write(&real_exe, b"bin").unwrap();
        fs::write(&real_std, b"module demo\n").unwrap();
        fs::write(&decoy_std, b"module decoy\n").unwrap();

        let link1 = link_bin_dir.join("linc");
        let link2 = root.join("linked/linc_chained");
        let broken = link_bin_dir.join("linc_broken");
        symlink(&real_exe, &link1).unwrap();
        symlink(&link1, &link2).unwrap();
        symlink(real_bin_dir.join("missing"), &broken).unwrap();

        let expected = fs::canonicalize(&real_std).unwrap();
        assert_eq!(resolve_std_from_exe(&real_exe, "std/demo.linc"), Some(expected.clone()));
        assert_eq!(resolve_std_from_exe(&link1, "std/demo.linc"), Some(expected.clone()));
        assert_eq!(resolve_std_from_exe(&link2, "std/demo.linc"), Some(expected));
        assert_eq!(resolve_std_from_exe(&link1, "std/missing.linc"), None);
        assert_eq!(resolve_std_from_exe(&broken, "std/demo.linc"), None);

        let _ = fs::remove_dir_all(&root);
    }
}
