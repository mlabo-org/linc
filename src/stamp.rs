use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ir::json_str;
use crate::project::ProjectSpec;

/// Fixed 13-byte magic header prepended to the UTF-8 JSON payload inside `__TEXT,__linc_meta`.
pub const LINC_META_MAGIC: &[u8] = b"LINC_META_V1\0";
pub const LINC_META_SCHEMA_VERSION: u32 = 1;
pub const LINC_COMPILER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const LINC_COMPILER_GIT_REV: &str = env!("LINC_GIT_REV");

#[derive(Debug, Clone)]
pub struct BuildStamp {
    pub schema_version: u32,
    pub compiler: String,
    pub compiler_version: String,
    pub compiler_git_rev: String,
    pub package_name: String,
    pub package_version: String,
    pub capability: String,
    pub description: Option<String>,
    pub role: Option<String>,
    pub replaces: Option<String>,
    pub switch_cmd: Option<String>,
    pub switch_modes: Vec<String>,
    pub switch_usage: Option<String>,
    pub switch_notes: Option<String>,
    pub build_cmd: Option<String>,
    pub kind: String,
    pub profile: String,
    pub opt: bool,
    pub debug_checks: bool,
    pub entry: String,
    pub manifest_path: Option<String>,
    pub source_root: String,
    pub source_git_rev: Option<String>,
    pub source_git_branch: Option<String>,
    pub source_git_dirty: Option<bool>,
    pub bundle_id: Option<String>,
    pub sign_identity: String,
    pub sign_identifier: Option<String>,
    pub built_at_utc: String,
}

impl BuildStamp {
    #[allow(clippy::too_many_arguments)]
    pub fn from_build(
        spec: &ProjectSpec,
        kind: &str,
        profile: &str,
        opt: bool,
        debug_checks: bool,
        sign_identity: &str,
        sign_identifier: Option<&str>,
    ) -> Self {
        let canon_entry = fs::canonicalize(&spec.entry_path)
            .unwrap_or_else(|_| spec.entry_path.clone());
        let canon_root_base = fs::canonicalize(&spec.root_dir)
            .unwrap_or_else(|_| spec.root_dir.clone());
        let git_probe_dir = if canon_root_base.is_dir() {
            canon_root_base.clone()
        } else {
            canon_entry
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        };
        let git = detect_git_info(&git_probe_dir);

        // For standalone `.linc` builds (no `linc.toml`), bind `source_root` to the enclosing
        // Git repository root when available so hooks/helper binaries still trace to their repo.
        let source_root_path = if spec.manifest_path.is_some() {
            canon_root_base
        } else {
            git.toplevel.clone().unwrap_or(canon_root_base)
        };

        let entry_display = canon_entry
            .strip_prefix(&source_root_path)
            .map(|rel| rel.display().to_string())
            .unwrap_or_else(|_| canon_entry.display().to_string());

        let capability = spec
            .meta
            .capability
            .clone()
            .unwrap_or_else(|| spec.name.clone());

        let bundle_id = spec
            .bundle
            .as_ref()
            .map(|b| b.bundle_id.clone());

        Self {
            schema_version: LINC_META_SCHEMA_VERSION,
            compiler: "linc".to_string(),
            compiler_version: LINC_COMPILER_VERSION.to_string(),
            compiler_git_rev: LINC_COMPILER_GIT_REV.to_string(),
            package_name: spec.name.clone(),
            package_version: spec.version.clone(),
            capability,
            description: spec.meta.description.clone(),
            role: spec.meta.role.clone(),
            replaces: spec.meta.replaces.clone(),
            switch_cmd: spec.meta.switch_cmd.clone(),
            switch_modes: spec.meta.switch_modes.clone(),
            switch_usage: spec.meta.switch_usage.clone(),
            switch_notes: spec.meta.switch_notes.clone(),
            build_cmd: spec.meta.build_cmd.clone(),
            kind: kind.to_string(),
            profile: profile.to_string(),
            opt,
            debug_checks,
            entry: entry_display,
            manifest_path: spec
                .manifest_path
                .as_ref()
                .map(|p| p.display().to_string()),
            source_root: source_root_path.display().to_string(),
            source_git_rev: git.rev,
            source_git_branch: git.branch,
            source_git_dirty: git.dirty,
            bundle_id,
            sign_identity: sign_identity.to_string(),
            sign_identifier: sign_identifier.map(str::to_string),
            built_at_utc: now_utc_iso8601(),
        }
    }

    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push('{');
        out.push_str(&format!("\"schema_version\":{}", self.schema_version));
        out.push_str(&format!(",\"compiler\":{}", json_str(&self.compiler)));
        out.push_str(&format!(
            ",\"compiler_version\":{}",
            json_str(&self.compiler_version)
        ));
        out.push_str(&format!(
            ",\"compiler_git_rev\":{}",
            json_str(&self.compiler_git_rev)
        ));
        out.push_str(&format!(
            ",\"package_name\":{}",
            json_str(&self.package_name)
        ));
        out.push_str(&format!(
            ",\"package_version\":{}",
            json_str(&self.package_version)
        ));
        out.push_str(&format!(",\"capability\":{}", json_str(&self.capability)));
        push_opt_str(&mut out, "description", self.description.as_deref());
        push_opt_str(&mut out, "role", self.role.as_deref());
        push_opt_str(&mut out, "replaces", self.replaces.as_deref());
        push_opt_str(&mut out, "switch_cmd", self.switch_cmd.as_deref());
        out.push_str(",\"switch_modes\":[");
        for (i, m) in self.switch_modes.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json_str(m));
        }
        out.push(']');
        push_opt_str(&mut out, "switch_usage", self.switch_usage.as_deref());
        push_opt_str(&mut out, "switch_notes", self.switch_notes.as_deref());
        push_opt_str(&mut out, "build_cmd", self.build_cmd.as_deref());
        out.push_str(&format!(",\"kind\":{}", json_str(&self.kind)));
        out.push_str(&format!(",\"profile\":{}", json_str(&self.profile)));
        out.push_str(&format!(",\"opt\":{}", self.opt));
        out.push_str(&format!(",\"debug_checks\":{}", self.debug_checks));
        out.push_str(&format!(",\"entry\":{}", json_str(&self.entry)));
        push_opt_str(&mut out, "manifest_path", self.manifest_path.as_deref());
        out.push_str(&format!(",\"source_root\":{}", json_str(&self.source_root)));
        push_opt_str(&mut out, "source_git_rev", self.source_git_rev.as_deref());
        push_opt_str(
            &mut out,
            "source_git_branch",
            self.source_git_branch.as_deref(),
        );
        match self.source_git_dirty {
            Some(b) => out.push_str(&format!(",\"source_git_dirty\":{}", b)),
            None => out.push_str(",\"source_git_dirty\":null"),
        }
        push_opt_str(&mut out, "bundle_id", self.bundle_id.as_deref());
        out.push_str(&format!(
            ",\"sign_identity\":{}",
            json_str(&self.sign_identity)
        ));
        push_opt_str(&mut out, "sign_identifier", self.sign_identifier.as_deref());
        out.push_str(&format!(
            ",\"built_at_utc\":{}",
            json_str(&self.built_at_utc)
        ));
        out.push('}');
        out
    }

    pub fn to_section_bytes(&self) -> Vec<u8> {
        let json = self.to_json();
        let mut bytes = Vec::with_capacity(LINC_META_MAGIC.len() + json.len());
        bytes.extend_from_slice(LINC_META_MAGIC);
        bytes.extend_from_slice(json.as_bytes());
        bytes
    }
}

fn push_opt_str(out: &mut String, key: &str, val: Option<&str>) {
    out.push_str(&format!(",\"{}\":", key));
    match val {
        Some(s) => out.push_str(&json_str(s)),
        None => out.push_str("null"),
    }
}

struct GitInfo {
    toplevel: Option<PathBuf>,
    rev: Option<String>,
    branch: Option<String>,
    dirty: Option<bool>,
}

fn detect_git_info(dir: &Path) -> GitInfo {
    let run_git = |args: &[&str]| -> Option<String> {
        let out = Command::new("/usr/bin/git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8(out.stdout).ok()
    };

    let toplevel = run_git(&["rev-parse", "--show-toplevel"])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .map(|p| fs::canonicalize(&p).unwrap_or(p));

    if toplevel.is_none() {
        return GitInfo {
            toplevel: None,
            rev: None,
            branch: None,
            dirty: None,
        };
    }

    let rev = run_git(&["rev-parse", "--short=10", "HEAD"])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let branch = run_git(&["rev-parse", "--abbrev-ref", "HEAD"])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let dirty = run_git(&["status", "--porcelain"]).map(|s| !s.trim().is_empty());

    GitInfo {
        toplevel,
        rev,
        branch,
        dirty,
    }
}

/// Zero-dependency UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) using Howard Hinnant's
/// civil-from-days algorithm.
pub fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_utc(secs)
}

pub fn format_unix_secs_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, min, sec
    )
}
