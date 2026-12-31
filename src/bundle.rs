use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::project::{BundleSpec, ProjectSpec};
use crate::stamp::BuildStamp;

/// Final paths of a signed macOS `.app` bundle created by `package_app_bundle`.
#[derive(Debug, Clone)]
pub struct SignedAppBundleArtifact {
    pub app_path: PathBuf,
    pub executable_path: PathBuf,
    pub plist_path: PathBuf,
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

    if let Some(parent) = out_app_path.parent() {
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

    let stage_path = PathBuf::from(format!("{}.linc.tmp", out_app_path.display()));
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

    // Atomically replace any existing `.app` bundle using a temporary swap-out directory.
    if out_app_path.exists() {
        let backup_path = PathBuf::from(format!("{}.linc.old", out_app_path.display()));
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
        if let Err(e) = fs::rename(out_app_path, &backup_path) {
            let _ = fs::remove_dir_all(&stage_path);
            return Err(format!(
                "failed to stage existing bundle `{}` out of the way: {}",
                out_app_path.display(),
                e
            ));
        }
        if let Err(e) = fs::rename(&stage_path, out_app_path) {
            let _ = fs::rename(&backup_path, out_app_path);
            let _ = fs::remove_dir_all(&stage_path);
            return Err(format!(
                "failed to move signed bundle into `{}`: {}",
                out_app_path.display(),
                e
            ));
        }
        let _ = fs::remove_dir_all(&backup_path);
    } else if let Err(e) = fs::rename(&stage_path, out_app_path) {
        let _ = fs::remove_dir_all(&stage_path);
        return Err(format!(
            "failed to move signed bundle into `{}`: {}",
            out_app_path.display(),
            e
        ));
    }

    let canonical_app = fs::canonicalize(out_app_path).unwrap_or_else(|_| out_app_path.to_path_buf());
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
