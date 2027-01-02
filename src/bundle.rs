use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{self, Command};

use crate::project::{BundleSpec, ProjectSpec};
use crate::stamp::BuildStamp;

/// Final paths of a signed macOS `.app` bundle created by `package_app_bundle`.
#[derive(Debug, Clone)]
pub struct SignedAppBundleArtifact {
    pub app_path: PathBuf,
    pub executable_path: PathBuf,
    pub plist_path: PathBuf,
}

/// Validates and normalizes `out_app_path` before compilation, staging, or replacement so
/// `linc bundle -o` can never delete a source directory, parent directory, or non-bundle folder.
pub fn validate_bundle_output_path(
    spec: &ProjectSpec,
    out_app_path: &Path,
) -> Result<PathBuf, String> {
    if out_app_path.as_os_str().is_empty() {
        return Err("bundle output path `-o` must not be empty".to_string());
    }

    let suggested_app_name = spec
        .bundle
        .as_ref()
        .map(|b| b.app_name.trim())
        .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\'))
        .unwrap_or_else(|| {
            let n = spec.name.trim();
            if !n.is_empty() && !n.contains('/') && !n.contains('\\') {
                n
            } else {
                "App"
            }
        });
    let default_dist_hint = format!("dist/{}.app", suggested_app_name);

    // Strip trailing separators and redundant `.` components so sibling temp paths are safe.
    let normalized: PathBuf = out_app_path.components().collect();
    if normalized.as_os_str().is_empty() {
        return Err(format!(
            "invalid bundle output path `{}` (try `-o {}`)",
            out_app_path.display(),
            default_dist_hint
        ));
    }

    let valid_app_name = normalized
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|fname| fname.strip_suffix(".app"))
        .map(|stem| !stem.is_empty() && stem != "." && stem != "..")
        .unwrap_or(false);

    if !valid_app_name {
        let is_existing_dir = fs::metadata(&normalized).map(|m| m.is_dir()).unwrap_or(false);
        if is_existing_dir {
            let resolved_out = resolve_abs_lexical(&normalized).ok();
            let resolved_root = resolve_abs_lexical(&spec.root_dir).ok();
            let resolved_cwd = env::current_dir().ok().and_then(|d| resolve_abs_lexical(&d).ok());
            let same_as_source_or_cwd = resolved_out.as_ref().is_some()
                && (resolved_out == resolved_root || resolved_out == resolved_cwd);
            let hint = if same_as_source_or_cwd || normalized == Path::new(".") {
                default_dist_hint.clone()
            } else {
                normalized
                    .join(format!("{}.app", suggested_app_name))
                    .display()
                    .to_string()
            };
            return Err(format!(
                "refusing bundle output path `{}`: `-o` expects the `.app` bundle path itself, not a directory (try `-o {}`)",
                out_app_path.display(),
                hint
            ));
        }
        let hint = match normalized.file_name().and_then(|s| s.to_str()) {
            Some(fname) if !fname.is_empty() && fname != ".app" => {
                format!("{}.app", normalized.display())
            }
            _ => default_dist_hint.clone(),
        };
        return Err(format!(
            "refusing bundle output path `{}`: `-o` must be a `.app` bundle path (try `-o {}`)",
            out_app_path.display(),
            hint
        ));
    }

    let resolved_out = resolve_abs_lexical(&normalized)?;
    if resolved_out.parent().is_none() {
        return Err(format!(
            "refusing bundle output path `{}`: cannot output to filesystem root (try `-o {}`)",
            out_app_path.display(),
            default_dist_hint
        ));
    }

    // Protect project root, entry, manifest, module roots, bundle inputs, and cwd from deletion.
    let mut protected: Vec<(String, PathBuf)> = vec![
        ("project root".to_string(), spec.root_dir.clone()),
        ("entry source file".to_string(), spec.entry_path.clone()),
    ];
    if let Some(ref m) = spec.manifest_path {
        protected.push(("`linc.toml` manifest".to_string(), m.clone()));
    }
    for (alias, root) in &spec.module_roots {
        protected.push((format!("module root `{}`", alias), root.clone()));
    }
    if let Some(ref bundle) = spec.bundle {
        if let Some(ref icon) = bundle.icon {
            protected.push(("bundle icon".to_string(), icon.clone()));
        }
        for res in &bundle.resources {
            protected.push(("bundle resource".to_string(), res.clone()));
        }
        for fw in &bundle.frameworks {
            protected.push(("bundle framework".to_string(), fw.clone()));
        }
    }
    if let Ok(cwd) = env::current_dir() {
        protected.push(("current working directory".to_string(), cwd));
    }

    for (label, raw_path) in &protected {
        let resolved_protected = resolve_abs_lexical(raw_path)?;
        if resolved_protected == resolved_out || resolved_protected.starts_with(&resolved_out) {
            return Err(format!(
                "refusing bundle output path `{}`: it overlaps or contains {} `{}` (write to a separate `.app` path such as `-o {}`)",
                out_app_path.display(),
                label,
                raw_path.display(),
                default_dist_hint
            ));
        }
    }

    // Prevent placing the output bundle inside a directory resource/framework (recursive copy).
    if let Some(ref bundle) = spec.bundle {
        for input_path in bundle.resources.iter().chain(bundle.frameworks.iter()) {
            if input_path.is_dir() {
                let resolved_in = resolve_abs_lexical(input_path)?;
                if resolved_out.starts_with(&resolved_in) {
                    return Err(format!(
                        "refusing bundle output path `{}`: output cannot be placed inside declared bundle input directory `{}` (try `-o {}`)",
                        out_app_path.display(),
                        input_path.display(),
                        default_dist_hint
                    ));
                }
            }
        }
    }

    // Inspect any existing filesystem entry before ever allowing atomic replacement.
    match fs::symlink_metadata(&normalized) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "failed to inspect bundle output path `{}`: {}",
                out_app_path.display(),
                e
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to replace symlink `{}`: `-o` must point to a real `.app` bundle directory, not a symlink",
                    out_app_path.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "refusing to overwrite non-directory file `{}`: `-o` expects a `.app` bundle directory path",
                    out_app_path.display()
                ));
            }
            verify_replaceable_app_dir(&normalized, out_app_path, &default_dist_hint)?;
        }
    }

    Ok(normalized)
}

fn verify_replaceable_app_dir(
    normalized: &Path,
    display_path: &Path,
    dist_hint: &str,
) -> Result<(), String> {
    let mut entry_names: Vec<String> = Vec::new();
    for entry in fs::read_dir(normalized).map_err(|e| {
        format!(
            "failed to read existing bundle directory `{}`: {}",
            display_path.display(),
            e
        )
    })? {
        let entry = entry.map_err(|e| {
            format!(
                "failed to read entry in `{}`: {}",
                display_path.display(),
                e
            )
        })?;
        entry_names.push(entry.file_name().to_string_lossy().into_owned());
    }

    // Replacing a completely empty `.app` directory cannot lose any files.
    if entry_names.is_empty() {
        return Ok(());
    }

    for name in &entry_names {
        if !matches!(name.as_str(), "Contents" | ".DS_Store" | "Icon\r") {
            return Err(format!(
                "refusing to replace existing directory `{}`: unexpected top-level entry `{}` (only existing macOS `.app` bundles can be replaced; write to a dedicated path such as `-o {}`)",
                display_path.display(),
                name,
                dist_hint
            ));
        }
    }

    let info_plist = normalized.join("Contents").join("Info.plist");
    let macos_dir = normalized.join("Contents").join("MacOS");
    let has_plist = fs::symlink_metadata(&info_plist)
        .map(|m| m.is_file())
        .unwrap_or(false);
    let has_macos_dir = fs::symlink_metadata(&macos_dir)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    if !has_plist || !has_macos_dir {
        return Err(format!(
            "refusing to replace existing directory `{}`: missing `Contents/Info.plist` or `Contents/MacOS` (not a recognized macOS `.app` bundle; refusing to delete non-bundle files)",
            display_path.display()
        ));
    }

    Ok(())
}

fn resolve_abs_lexical(path: &Path) -> Result<PathBuf, String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|e| format!("failed to resolve current working directory: {}", e))?
            .join(path)
    };
    if let Ok(canon) = fs::canonicalize(&abs) {
        return Ok(canon);
    }

    let lex = lexical_normalize(&abs);
    let mut cur = lex.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return Ok(out);
        }
        let Some(fname) = cur.file_name() else {
            return Ok(lex);
        };
        tail.push(fname.to_os_string());
        let Some(parent) = cur.parent() else {
            return Ok(lex);
        };
        cur = parent;
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Assembles a deterministic macOS `.app` bundle, copies declared resources and frameworks,
/// applies Apple TN2206 inside-out ad-hoc signing (embedded frameworks/dylibs first, inner
/// binary second, outer `.app` bundle third, never `--deep`), and atomically replaces
/// `out_app_path`.
#[allow(dead_code)]
pub fn package_app_bundle(
    spec: &ProjectSpec,
    signed_bin_path: &Path,
    out_app_path: &Path,
) -> Result<SignedAppBundleArtifact, String> {
    package_app_bundle_with_stamp(spec, signed_bin_path, out_app_path, None)
}

pub fn package_app_bundle_with_stamp(
    spec: &ProjectSpec,
    signed_bin_path: &Path,
    out_app_path: &Path,
    stamp: Option<&BuildStamp>,
) -> Result<SignedAppBundleArtifact, String> {
    let bundle = spec.bundle.as_ref().ok_or_else(|| {
        "missing `[bundle]` section in `linc.toml` (required for `linc bundle`)".to_string()
    })?;
    if !signed_bin_path.is_file() {
        return Err(format!(
            "compiled executable not found at `{}`",
            signed_bin_path.display()
        ));
    }
    let exec_name = spec.name.trim();
    if exec_name.is_empty() || exec_name.contains('/') || exec_name.contains('\\') {
        return Err(format!("invalid bundle executable name `{}`", spec.name));
    }
    if bundle.app_name.trim().is_empty() || bundle.bundle_id.trim().is_empty() {
        return Err("`[bundle]` requires non-empty `app_name` and `bundle_id`".to_string());
    }

    let normalized_out = validate_bundle_output_path(spec, out_app_path)?;

    // Validate all declared icon/resource paths before staging.
    let mut icon_filename: Option<String> = None;
    if let Some(ref icon_path) = bundle.icon {
        if !icon_path.is_file() {
            return Err(format!(
                "declared bundle icon not found: `{}`",
                icon_path.display()
            ));
        }
        let fname = icon_path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("invalid bundle icon filename: `{}`", icon_path.display()))?;
        icon_filename = Some(fname.to_string());
    }
    for res_path in &bundle.resources {
        if !res_path.exists() {
            return Err(format!(
                "declared bundle resource not found: `{}`",
                res_path.display()
            ));
        }
    }
    let mut seen_frameworks: HashSet<std::ffi::OsString> = HashSet::new();
    for fw_path in &bundle.frameworks {
        if !fw_path.exists() {
            return Err(format!(
                "declared bundle framework not found: `{}`",
                fw_path.display()
            ));
        }
        let fname = fw_path
            .file_name()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("invalid bundle framework filename: `{}`", fw_path.display()))?;
        if !seen_frameworks.insert(fname.to_os_string()) {
            return Err(format!(
                "duplicate bundle framework filename `{}`: `{}`",
                fname.to_string_lossy(),
                fw_path.display()
            ));
        }
    }

    if let Some(parent) = normalized_out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create output directory `{}`: {}",
                    parent.display(),
                    e
                )
            })?;
        }
    }

    let parent_dir = normalized_out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let out_fname = normalized_out
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid bundle output path `{}`", normalized_out.display()))?;
    let pid = process::id();
    let stage_path = parent_dir.join(format!("{}.{}.linc.tmp", out_fname, pid));
    if stage_path.exists() {
        fs::remove_dir_all(&stage_path).map_err(|e| {
            format!(
                "failed to clean stale staging directory `{}`: {}",
                stage_path.display(),
                e
            )
        })?;
    }

    let result = stage_and_sign(
        spec,
        bundle,
        exec_name,
        icon_filename.as_deref(),
        signed_bin_path,
        &stage_path,
        stamp,
    );
    if let Err(err) = result {
        let _ = fs::remove_dir_all(&stage_path);
        return Err(err);
    }

    // Re-validate immediately before atomic swap to guard against races during compilation/signing.
    if let Err(err) = validate_bundle_output_path(spec, &normalized_out) {
        let _ = fs::remove_dir_all(&stage_path);
        return Err(err);
    }

    // Atomically replace any existing verified `.app` bundle using a temporary swap-out directory.
    if fs::symlink_metadata(&normalized_out).is_ok() {
        let backup_path = parent_dir.join(format!("{}.{}.linc.old", out_fname, pid));
        if backup_path.exists() {
            fs::remove_dir_all(&backup_path).map_err(|e| {
                let _ = fs::remove_dir_all(&stage_path);
                format!(
                    "failed to remove stale backup bundle `{}`: {}",
                    backup_path.display(),
                    e
                )
            })?;
        }
        if let Err(e) = fs::rename(&normalized_out, &backup_path) {
            let _ = fs::remove_dir_all(&stage_path);
            return Err(format!(
                "failed to stage existing bundle `{}` out of the way: {}",
                normalized_out.display(),
                e
            ));
        }
        if let Err(e) = fs::rename(&stage_path, &normalized_out) {
            let _ = fs::rename(&backup_path, &normalized_out);
            let _ = fs::remove_dir_all(&stage_path);
            return Err(format!(
                "failed to move signed bundle into `{}`: {}",
                normalized_out.display(),
                e
            ));
        }
        let _ = fs::remove_dir_all(&backup_path);
    } else if let Err(e) = fs::rename(&stage_path, &normalized_out) {
        let _ = fs::remove_dir_all(&stage_path);
        return Err(format!(
            "failed to move signed bundle into `{}`: {}",
            normalized_out.display(),
            e
        ));
    }

    let canonical_app =
        fs::canonicalize(&normalized_out).unwrap_or_else(|_| normalized_out.clone());
    Ok(SignedAppBundleArtifact {
        executable_path: canonical_app.join("Contents").join("MacOS").join(exec_name),
        plist_path: canonical_app.join("Contents").join("Info.plist"),
        app_path: canonical_app,
    })
}

fn stage_and_sign(
    spec: &ProjectSpec,
    bundle: &BundleSpec,
    exec_name: &str,
    icon_filename: Option<&str>,
    signed_bin_path: &Path,
    stage_path: &Path,
    stamp: Option<&BuildStamp>,
) -> Result<(), String> {
    let contents_dir = stage_path.join("Contents");
    let macos_dir = contents_dir.join("MacOS");
    let resources_dir = contents_dir.join("Resources");
    fs::create_dir_all(&macos_dir)
        .map_err(|e| format!("failed to create `{}`: {}", macos_dir.display(), e))?;
    fs::create_dir_all(&resources_dir)
        .map_err(|e| format!("failed to create `{}`: {}", resources_dir.display(), e))?;

    // Copy compiled ARM64 executable and ensure 0o755 permissions.
    let stage_exec = macos_dir.join(exec_name);
    fs::copy(signed_bin_path, &stage_exec).map_err(|e| {
        format!(
            "failed to copy executable `{}` to `{}`: {}",
            signed_bin_path.display(),
            stage_exec.display(),
            e
        )
    })?;
    fs::set_permissions(&stage_exec, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("failed to chmod `{}`: {}", stage_exec.display(), e))?;

    // Copy optional icon into Contents/Resources/.
    if let (Some(icon_path), Some(fname)) = (bundle.icon.as_ref(), icon_filename) {
        let dst = resources_dir.join(fname);
        fs::copy(icon_path, &dst).map_err(|e| {
            format!(
                "failed to copy icon `{}` to `{}`: {}",
                icon_path.display(),
                dst.display(),
                e
            )
        })?;
    }

    // Copy declared resources into Contents/Resources/.
    for res_path in &bundle.resources {
        let fname = res_path
            .file_name()
            .ok_or_else(|| format!("invalid resource filename: `{}`", res_path.display()))?;
        let dst = resources_dir.join(fname);
        copy_path_recursive(res_path, &dst)?;
    }

    // Copy declared frameworks / dylibs into Contents/Frameworks/ (only when non-empty).
    let mut staged_frameworks: Vec<PathBuf> = Vec::with_capacity(bundle.frameworks.len());
    if !bundle.frameworks.is_empty() {
        let frameworks_dir = contents_dir.join("Frameworks");
        fs::create_dir_all(&frameworks_dir)
            .map_err(|e| format!("failed to create `{}`: {}", frameworks_dir.display(), e))?;
        for fw_path in &bundle.frameworks {
            let fname = fw_path
                .file_name()
                .ok_or_else(|| format!("invalid framework filename: `{}`", fw_path.display()))?;
            let dst = frameworks_dir.join(fname);
            copy_framework_entry(fw_path, &dst)?;
            staged_frameworks.push(dst);
        }
    }

    // Write deterministic UTF-8 XML Info.plist (including optional LincMetadata dict).
    let plist_xml = render_info_plist(spec, bundle, exec_name, icon_filename, stamp);
    let stage_plist = contents_dir.join("Info.plist");
    fs::write(&stage_plist, plist_xml.as_bytes())
        .map_err(|e| format!("failed to write `{}`: {}", stage_plist.display(), e))?;

    // Inside-out ad-hoc signing (Apple TN2206, strictly no `--deep`):
    // 1. Sign each embedded framework / dylib inside Contents/Frameworks/.
    for fw_dst in &staged_frameworks {
        run_codesign(fw_dst)?;
    }
    // 2. Sign inner executable.
    run_codesign(&stage_exec)?;
    // 3. Sign outer .app bundle (seals Info.plist + _CodeSignature/CodeResources).
    run_codesign(stage_path)?;
    Ok(())
}

fn copy_framework_entry(src: &Path, dst: &Path) -> Result<(), String> {
    if src.is_dir() {
        fs::create_dir_all(dst)
            .map_err(|e| format!("failed to create dir `{}`: {}", dst.display(), e))?;
        for entry in fs::read_dir(src)
            .map_err(|e| format!("failed to read framework dir `{}`: {}", src.display(), e))?
        {
            let entry = entry.map_err(|e| format!("failed to read framework dir entry: {}", e))?;
            copy_tree_preserving_symlinks(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        fs::copy(src, dst).map_err(|e| {
            format!(
                "failed to copy framework `{}` to `{}`: {}",
                src.display(),
                dst.display(),
                e
            )
        })?;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed to chmod `{}`: {}", dst.display(), e))?;
    }
    Ok(())
}

fn copy_tree_preserving_symlinks(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| format!("failed to stat framework entry `{}`: {}", src.display(), e))?;
    let ftype = meta.file_type();
    if ftype.is_symlink() {
        let target = fs::read_link(src)
            .map_err(|e| format!("failed to read symlink `{}`: {}", src.display(), e))?;
        symlink(&target, dst).map_err(|e| {
            format!(
                "failed to create symlink `{}` -> `{}`: {}",
                dst.display(),
                target.display(),
                e
            )
        })?;
    } else if ftype.is_dir() {
        fs::create_dir_all(dst)
            .map_err(|e| format!("failed to create dir `{}`: {}", dst.display(), e))?;
        for entry in fs::read_dir(src)
            .map_err(|e| format!("failed to read framework dir `{}`: {}", src.display(), e))?
        {
            let entry = entry.map_err(|e| format!("failed to read framework dir entry: {}", e))?;
            copy_tree_preserving_symlinks(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        fs::copy(src, dst).map_err(|e| {
            format!(
                "failed to copy framework file `{}` to `{}`: {}",
                src.display(),
                dst.display(),
                e
            )
        })?;
    }
    Ok(())
}

fn copy_path_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    if src.is_dir() {
        fs::create_dir_all(dst)
            .map_err(|e| format!("failed to create dir `{}`: {}", dst.display(), e))?;
        for entry in fs::read_dir(src)
            .map_err(|e| format!("failed to read dir `{}`: {}", src.display(), e))?
        {
            let entry = entry.map_err(|e| format!("failed to read dir entry: {}", e))?;
            copy_path_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        fs::copy(src, dst).map_err(|e| {
            format!(
                "failed to copy resource `{}` to `{}`: {}",
                src.display(),
                dst.display(),
                e
            )
        })?;
    }
    Ok(())
}

fn run_codesign(target: &Path) -> Result<(), String> {
    let output = Command::new("/usr/bin/codesign")
        .args(["-s", "-", "--force"])
        .arg(target)
        .output()
        .map_err(|e| format!("failed to invoke /usr/bin/codesign: {}", e))?;
    if !output.status.success() {
        return Err(format!(
            "codesign failed for `{}`: {}",
            target.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn render_info_plist(
    spec: &ProjectSpec,
    bundle: &BundleSpec,
    exec_name: &str,
    icon_filename: Option<&str>,
    stamp: Option<&BuildStamp>,
) -> String {
    let min_ver = format!("{}.{}", spec.min_macos.0, spec.min_macos.1);
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    xml.push_str("<plist version=\"1.0\">\n");
    xml.push_str("<dict>\n");
    push_plist_str(&mut xml, "CFBundleDevelopmentRegion", "en");
    push_plist_str(&mut xml, "CFBundleExecutable", exec_name);
    if let Some(icon) = icon_filename {
        push_plist_str(&mut xml, "CFBundleIconFile", icon);
    }
    push_plist_str(&mut xml, "CFBundleIdentifier", &bundle.bundle_id);
    push_plist_str(&mut xml, "CFBundleInfoDictionaryVersion", "6.0");
    push_plist_str(&mut xml, "CFBundleName", &bundle.app_name);
    push_plist_str(&mut xml, "CFBundlePackageType", "APPL");
    push_plist_str(&mut xml, "CFBundleShortVersionString", &spec.version);
    push_plist_str(&mut xml, "CFBundleVersion", &spec.version);
    push_plist_str(&mut xml, "LSMinimumSystemVersion", &min_ver);
    if bundle.menu_bar_only {
        push_plist_bool(&mut xml, "LSUIElement", true);
    }
    push_plist_bool(&mut xml, "NSHighResolutionCapable", bundle.high_resolution);
    push_plist_str(&mut xml, "NSPrincipalClass", "NSApplication");
    if let Some(st) = stamp {
        xml.push_str("\t<key>LincMetadata</key>\n\t<dict>\n");
        push_plist_str_indent(&mut xml, "\t\t", "Compiler", &st.compiler);
        push_plist_str_indent(&mut xml, "\t\t", "CompilerVersion", &st.compiler_version);
        push_plist_str_indent(&mut xml, "\t\t", "CompilerGitRev", &st.compiler_git_rev);
        push_plist_str_indent(&mut xml, "\t\t", "PackageName", &st.package_name);
        push_plist_str_indent(&mut xml, "\t\t", "PackageVersion", &st.package_version);
        push_plist_str_indent(&mut xml, "\t\t", "Capability", &st.capability);
        if let Some(ref d) = st.description {
            push_plist_str_indent(&mut xml, "\t\t", "Description", d);
        }
        if let Some(ref r) = st.role {
            push_plist_str_indent(&mut xml, "\t\t", "Role", r);
        }
        if let Some(ref rep) = st.replaces {
            push_plist_str_indent(&mut xml, "\t\t", "Replaces", rep);
        }
        if let Some(ref sc) = st.switch_cmd {
            push_plist_str_indent(&mut xml, "\t\t", "SwitchCmd", sc);
        }
        if let Some(ref su) = st.switch_usage {
            push_plist_str_indent(&mut xml, "\t\t", "SwitchUsage", su);
        }
        if let Some(ref bc) = st.build_cmd {
            push_plist_str_indent(&mut xml, "\t\t", "BuildCmd", bc);
        }
        push_plist_str_indent(&mut xml, "\t\t", "Entry", &st.entry);
        push_plist_str_indent(&mut xml, "\t\t", "SourceRoot", &st.source_root);
        if let Some(ref rev) = st.source_git_rev {
            push_plist_str_indent(&mut xml, "\t\t", "SourceGitRev", rev);
        }
        push_plist_str_indent(&mut xml, "\t\t", "Profile", &st.profile);
        push_plist_str_indent(&mut xml, "\t\t", "BuiltAtUtc", &st.built_at_utc);
        xml.push_str("\t</dict>\n");
    }
    xml.push_str("</dict>\n");
    xml.push_str("</plist>\n");
    xml
}

fn push_plist_str(xml: &mut String, key: &str, val: &str) {
    push_plist_str_indent(xml, "\t", key, val);
}

fn push_plist_str_indent(xml: &mut String, indent: &str, key: &str, val: &str) {
    xml.push_str(indent);
    xml.push_str("<key>");
    xml.push_str(key);
    xml.push_str("</key>\n");
    xml.push_str(indent);
    xml.push_str("<string>");
    xml.push_str(&xml_escape(val));
    xml.push_str("</string>\n");
}

fn push_plist_bool(xml: &mut String, key: &str, val: bool) {
    xml.push_str("\t<key>");
    xml.push_str(key);
    xml.push_str(if val {
        "</key>\n\t<true/>\n"
    } else {
        "</key>\n\t<false/>\n"
    });
}
