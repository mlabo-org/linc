use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectKind {
    Cli,
    Gui,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildProfile {
    pub opt: bool,
    pub debug_checks: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleSpec {
    pub app_name: String,
    pub bundle_id: String,
    pub icon: Option<PathBuf>,
    pub resources: Vec<PathBuf>,
    pub frameworks: Vec<PathBuf>,
    pub high_resolution: bool,
    pub menu_bar_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignSpec {
    pub identity: String,
    pub identifier: Option<String>,
}

impl Default for SignSpec {
    fn default() -> Self {
        Self {
            identity: "-".to_string(),
            identifier: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetaSpec {
    pub capability: Option<String>,
    pub description: Option<String>,
    pub role: Option<String>,
    pub replaces: Option<String>,
    pub switch_cmd: Option<String>,
    pub switch_modes: Vec<String>,
    pub switch_usage: Option<String>,
    pub switch_notes: Option<String>,
    pub build_cmd: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSpec {
    pub root_dir: PathBuf,
    pub manifest_path: Option<PathBuf>,
    pub name: String,
    pub version: String,
    pub entry_path: PathBuf,
    pub kind: ProjectKind,
    pub min_macos: (u16, u16),
    pub rpaths: Vec<String>,
    pub module_roots: BTreeMap<String, PathBuf>,
    pub dev_profile: BuildProfile,
    pub release_profile: BuildProfile,
    pub bundle: Option<BundleSpec>,
    pub sign: SignSpec,
    pub meta: MetaSpec,
}

/// Resolves a CLI target path — either a standalone `.linc` file, an explicit `linc.toml`,
/// or a project directory containing `linc.toml` — into a validated `ProjectSpec`.
pub fn resolve_project_input(target: &Path) -> Result<ProjectSpec, String> {
    if target.is_dir() {
        let manifest_path = target.join("linc.toml");
        if !manifest_path.is_file() {
            return Err(format!(
                "directory `{}` does not contain a `linc.toml` manifest",
                target.display()
            ));
        }
        return load_manifest_file(&manifest_path);
    }

    let is_toml = target
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s == "linc.toml" || s.ends_with(".toml"))
        .unwrap_or(false);
    if is_toml {
        return load_manifest_file(target);
    }

    // Standalone single-file `.linc` invocation: zero-config defaults (do not require file to
    // exist here so `linc check missing.linc --json` still emits `E_IMPORT_NOT_FOUND`).
    let root_dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let name = target
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("app")
        .to_string();

    Ok(ProjectSpec {
        root_dir,
        manifest_path: None,
        name,
        version: "0.1.0".to_string(),
        entry_path: target.to_path_buf(),
        kind: ProjectKind::Cli,
        min_macos: (14, 0),
        rpaths: Vec::new(),
        module_roots: BTreeMap::new(),
        dev_profile: BuildProfile {
            opt: true,
            debug_checks: false,
        },
        release_profile: BuildProfile {
            opt: true,
            debug_checks: false,
        },
        bundle: None,
        sign: SignSpec::default(),
        meta: MetaSpec::default(),
    })
}

fn load_manifest_file(manifest_path: &Path) -> Result<ProjectSpec, String> {
    let canon_manifest = fs::canonicalize(manifest_path).map_err(|e| {
        format!(
            "failed to open manifest `{}`: {}",
            manifest_path.display(),
            e
        )
    })?;
    let root_dir = canon_manifest
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let src = fs::read_to_string(&canon_manifest).map_err(|e| {
        format!(
            "failed to read manifest `{}`: {}",
            canon_manifest.display(),
            e
        )
    })?;
    let mut spec = parse_manifest_str(&src, &root_dir)?;
    spec.manifest_path = Some(canon_manifest);
    Ok(spec)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TomlVal {
    Str(String),
    Bool(bool),
    Int,
    StrArray(Vec<String>),
}

impl TomlVal {
    fn kind_name(&self) -> &'static str {
        match self {
            TomlVal::Str(_) => "string",
            TomlVal::Bool(_) => "boolean",
            TomlVal::Int => "integer",
            TomlVal::StrArray(_) => "array",
        }
    }
}

/// Zero-dependency strict TOML parser for `linc.toml` (supports `[package]`, `[paths]`,
/// `[profile.dev]`, `[profile.release]`, and `[bundle]`).
pub fn parse_manifest_str(src: &str, root_dir: &Path) -> Result<ProjectSpec, String> {
    let lines: Vec<&str> = src.lines().collect();
    let mut section: Option<String> = None;
    let mut seen_sections: HashSet<String> = HashSet::new();
    let mut seen_keys: HashSet<(String, String)> = HashSet::new();

    // Parsed section fields
    let mut pkg_name: Option<String> = None;
    let mut pkg_version: String = "0.1.0".to_string();
    let mut pkg_entry: Option<String> = None;
    let mut pkg_kind = ProjectKind::Cli;
    let mut pkg_min_macos: (u16, u16) = (14, 0);
    let mut pkg_rpaths: Vec<String> = Vec::new();

    let mut module_roots: BTreeMap<String, PathBuf> = BTreeMap::new();

    let mut dev_profile = BuildProfile {
        opt: true,
        debug_checks: true,
    };
    let mut release_profile = BuildProfile {
        opt: true,
        debug_checks: false,
    };

    let mut has_bundle = false;
    let mut b_app_name: Option<String> = None;
    let mut b_bundle_id: Option<String> = None;
    let mut b_icon: Option<PathBuf> = None;
    let mut b_resources: Vec<PathBuf> = Vec::new();
    let mut b_frameworks: Vec<PathBuf> = Vec::new();
    let mut b_high_resolution = true;
    let mut b_menu_bar_only = false;
    let mut sign_spec = SignSpec::default();
    let mut meta_spec = MetaSpec::default();

    let mut i = 0usize;
    while i < lines.len() {
        let line_no = i + 1;
        let stripped = strip_toml_comment(lines[i]).trim();
        if stripped.is_empty() {
            i += 1;
            continue;
        }

        if stripped.starts_with('[') {
            if !stripped.ends_with(']') || stripped.starts_with("[[") {
                return Err(format!(
                    "linc.toml:{}: malformed section header `{}`",
                    line_no, stripped
                ));
            }
            let sec_name = stripped[1..stripped.len() - 1].trim().to_string();
            match sec_name.as_str() {
                "package" | "paths" | "profile.dev" | "profile.release" | "bundle" | "sign"
                | "meta" => {}
                _ => {
                    return Err(format!(
                        "linc.toml:{}: unknown manifest section `[{}]`",
                        line_no, sec_name
                    ));
                }
            }
            if !seen_sections.insert(sec_name.clone()) {
                return Err(format!(
                    "linc.toml:{}: duplicate section `[{}]`",
                    line_no, sec_name
                ));
            }
            if sec_name == "bundle" {
                has_bundle = true;
            }
            section = Some(sec_name);
            i += 1;
            continue;
        }

        let Some(ref cur_sec) = section else {
            return Err(format!(
                "linc.toml:{}: key-value entry `{}` appears before any `[section]` header",
                line_no, stripped
            ));
        };

        let Some((key_raw, val_first)) = stripped.split_once('=') else {
            return Err(format!(
                "linc.toml:{}: expected `key = value`, got `{}`",
                line_no, stripped
            ));
        };
        let key = key_raw.trim();
        if !is_toml_ident(key) {
            return Err(format!(
                "linc.toml:{}: invalid key `{}`",
                line_no, key
            ));
        }
        if !seen_keys.insert((cur_sec.clone(), key.to_string())) {
            return Err(format!(
                "linc.toml:{}: duplicate key `{}` in `[{}]`",
                line_no, key, cur_sec
            ));
        }

        // Accumulate multi-line array values cleanly when `[` is not closed on the same line.
        let mut val_buf = val_first.trim().to_string();
        if val_buf.starts_with('[') && !has_closing_bracket(&val_buf) {
            let mut closed = false;
            while i + 1 < lines.len() {
                i += 1;
                let cont = strip_toml_comment(lines[i]).trim();
                if !cont.is_empty() {
                    val_buf.push(' ');
                    val_buf.push_str(cont);
                }
                if has_closing_bracket(&val_buf) {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err(format!(
                    "linc.toml:{}: unterminated array for key `{}`",
                    line_no, key
                ));
            }
        }

        let val = parse_toml_value(&val_buf, line_no)?;

        match cur_sec.as_str() {
            "package" => match key {
                "name" => {
                    let s = expect_nonempty_str(val, "name", line_no)?;
                    pkg_name = Some(s);
                }
                "version" => {
                    pkg_version = expect_nonempty_str(val, "version", line_no)?;
                }
                "entry" => {
                    let s = expect_nonempty_str(val, "entry", line_no)?;
                    pkg_entry = Some(s);
                }
                "kind" => {
                    let s = expect_str(val, "kind", line_no)?;
                    pkg_kind = match s.as_str() {
                        "cli" => ProjectKind::Cli,
                        "gui" => ProjectKind::Gui,
                        _ => {
                            return Err(format!(
                                "linc.toml:{}: invalid package.kind `{}` (expected \"cli\" or \"gui\")",
                                line_no, s
                            ));
                        }
                    };
                }
                "min_macos" => {
                    let s = expect_str(val, "min_macos", line_no)?;
                    pkg_min_macos = parse_min_macos(&s, line_no)?;
                }
                "rpaths" => {
                    let arr = expect_str_array(val, "rpaths", line_no)?;
                    for r in &arr {
                        if r.trim().is_empty() {
                            return Err(format!(
                                "linc.toml:{}: key `rpaths` must not contain empty strings",
                                line_no
                            ));
                        }
                        if r.contains('\0') {
                            return Err(format!(
                                "linc.toml:{}: key `rpaths` must not contain NUL bytes",
                                line_no
                            ));
                        }
                    }
                    pkg_rpaths = arr;
                }
                _ => {
                    return Err(format!(
                        "linc.toml:{}: unknown key `{}` in `[package]`",
                        line_no, key
                    ));
                }
            },
            "paths" => {
                if key == "std" {
                    return Err(format!(
                        "linc.toml:{}: `[paths]` alias `std` is reserved for the standard library",
                        line_no
                    ));
                }
                let rel = expect_nonempty_str(val, key, line_no)?;
                let resolved = resolve_rel_path(root_dir, &rel);
                module_roots.insert(key.to_string(), resolved);
            }
            "profile.dev" => match key {
                "opt" => dev_profile.opt = expect_bool(val, "opt", line_no)?,
                "debug_checks" => {
                    dev_profile.debug_checks = expect_bool(val, "debug_checks", line_no)?
                }
                _ => {
                    return Err(format!(
                        "linc.toml:{}: unknown key `{}` in `[profile.dev]`",
                        line_no, key
                    ));
                }
            },
            "profile.release" => match key {
                "opt" => release_profile.opt = expect_bool(val, "opt", line_no)?,
                "debug_checks" => {
                    release_profile.debug_checks = expect_bool(val, "debug_checks", line_no)?
                }
                _ => {
                    return Err(format!(
                        "linc.toml:{}: unknown key `{}` in `[profile.release]`",
                        line_no, key
                    ));
                }
            },
            "bundle" => match key {
                "app_name" => b_app_name = Some(expect_nonempty_str(val, "app_name", line_no)?),
                "bundle_id" => b_bundle_id = Some(expect_nonempty_str(val, "bundle_id", line_no)?),
                "icon" => {
                    let s = expect_nonempty_str(val, "icon", line_no)?;
                    b_icon = Some(resolve_rel_path(root_dir, &s));
                }
                "resources" => {
                    let arr = expect_str_array(val, "resources", line_no)?;
                    b_resources = arr
                        .into_iter()
                        .map(|r| resolve_rel_path(root_dir, &r))
                        .collect();
                }
                "frameworks" => {
                    let arr = expect_str_array(val, "frameworks", line_no)?;
                    let mut resolved = Vec::with_capacity(arr.len());
                    for f in arr {
                        if f.trim().is_empty() {
                            return Err(format!(
                                "linc.toml:{}: key `frameworks` must not contain empty paths",
                                line_no
                            ));
                        }
                        resolved.push(resolve_rel_path(root_dir, &f));
                    }
                    b_frameworks = resolved;
                }
                "high_resolution" => {
                    b_high_resolution = expect_bool(val, "high_resolution", line_no)?;
                }
                "menu_bar_only" => {
                    b_menu_bar_only = expect_bool(val, "menu_bar_only", line_no)?;
                }
                _ => {
                    return Err(format!(
                        "linc.toml:{}: unknown key `{}` in `[bundle]`",
                        line_no, key
                    ));
                }
            },
            "sign" => match key {
                "identity" => {
                    let s = expect_nonempty_str(val, "identity", line_no)?;
                    if s.contains('\0') {
                        return Err(format!(
                            "linc.toml:{}: key `identity` must not contain NUL bytes",
                            line_no
                        ));
                    }
                    sign_spec.identity = s;
                }
                "identifier" => {
                    let s = expect_nonempty_str(val, "identifier", line_no)?;
                    if s.contains('\0') {
                        return Err(format!(
                            "linc.toml:{}: key `identifier` must not contain NUL bytes",
                            line_no
                        ));
                    }
                    sign_spec.identifier = Some(s);
                }
                _ => {
                    return Err(format!(
                        "linc.toml:{}: unknown key `{}` in `[sign]`",
                        line_no, key
                    ));
                }
            },
            "meta" => match key {
                "capability" => {
                    let s = expect_nonempty_str(val, "capability", line_no)?;
                    if s.contains('\0') {
                        return Err(format!(
                            "linc.toml:{}: key `capability` must not contain NUL bytes",
                            line_no
                        ));
                    }
                    meta_spec.capability = Some(s);
                }
                "description" => {
                    let s = expect_nonempty_str(val, "description", line_no)?;
                    if s.contains('\0') {
                        return Err(format!(
                            "linc.toml:{}: key `description` must not contain NUL bytes",
                            line_no
                        ));
                    }
                    meta_spec.description = Some(s);
                }
                "role" => {
                    let s = expect_nonempty_str(val, "role", line_no)?;
                    match s.as_str() {
                        "prod" | "ab" | "experiment" => meta_spec.role = Some(s),
                        _ => {
                            return Err(format!(
                                "linc.toml:{}: invalid `role` `{}` (expected \"prod\", \"ab\", or \"experiment\")",
                                line_no, s
                            ));
                        }
                    }
                }
                "replaces" => {
                    let s = expect_nonempty_str(val, "replaces", line_no)?;
                    if s.contains('\0') {
                        return Err(format!(
                            "linc.toml:{}: key `replaces` must not contain NUL bytes",
                            line_no
                        ));
                    }
                    meta_spec.replaces = Some(s);
                }
                "switch_cmd" => {
                    let s = expect_nonempty_str(val, "switch_cmd", line_no)?;
                    if s.contains('\0') {
                        return Err(format!(
                            "linc.toml:{}: key `switch_cmd` must not contain NUL bytes",
                            line_no
                        ));
                    }
                    meta_spec.switch_cmd = Some(s);
                }
                "switch_modes" => {
                    let arr = expect_str_array(val, "switch_modes", line_no)?;
                    for m in &arr {
                        if m.is_empty()
                            || !m
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                        {
                            return Err(format!(
                                "linc.toml:{}: invalid mode `{}` in `switch_modes`",
                                line_no, m
                            ));
                        }
                    }
                    meta_spec.switch_modes = arr;
                }
                "switch_usage" => {
                    let s = expect_nonempty_str(val, "switch_usage", line_no)?;
                    if s.contains('\0') {
                        return Err(format!(
                            "linc.toml:{}: key `switch_usage` must not contain NUL bytes",
                            line_no
                        ));
                    }
                    meta_spec.switch_usage = Some(s);
                }
                "switch_notes" => {
                    let s = expect_nonempty_str(val, "switch_notes", line_no)?;
                    if s.contains('\0') {
                        return Err(format!(
                            "linc.toml:{}: key `switch_notes` must not contain NUL bytes",
                            line_no
                        ));
                    }
                    meta_spec.switch_notes = Some(s);
                }
                "build_cmd" => {
                    let s = expect_nonempty_str(val, "build_cmd", line_no)?;
                    if s.contains('\0') {
                        return Err(format!(
                            "linc.toml:{}: key `build_cmd` must not contain NUL bytes",
                            line_no
                        ));
                    }
                    meta_spec.build_cmd = Some(s);
                }
                _ => {
                    return Err(format!(
                        "linc.toml:{}: unknown key `{}` in `[meta]`",
                        line_no, key
                    ));
                }
            },
            _ => unreachable!(),
        }

        i += 1;
    }

    if !seen_sections.contains("package") {
        return Err("linc.toml: missing required `[package]` section".to_string());
    }
    let name = pkg_name
        .ok_or_else(|| "linc.toml: missing required `name` in `[package]`".to_string())?;
    let entry_rel = pkg_entry
        .ok_or_else(|| "linc.toml: missing required `entry` in `[package]`".to_string())?;
    let entry_path = resolve_rel_path(root_dir, &entry_rel);

    let bundle = if has_bundle {
        let app_name = b_app_name.ok_or_else(|| {
            "linc.toml: missing required `app_name` in `[bundle]`".to_string()
        })?;
        let bundle_id = b_bundle_id.ok_or_else(|| {
            "linc.toml: missing required `bundle_id` in `[bundle]`".to_string()
        })?;
        Some(BundleSpec {
            app_name,
            bundle_id,
            icon: b_icon,
            resources: b_resources,
            frameworks: b_frameworks,
            high_resolution: b_high_resolution,
            menu_bar_only: b_menu_bar_only,
        })
    } else if pkg_kind == ProjectKind::Gui {
        return Err(
            "linc.toml: `kind = \"gui\"` requires a `[bundle]` section with `app_name` and `bundle_id`"
                .to_string(),
        );
    } else {
        None
    };

    Ok(ProjectSpec {
        root_dir: root_dir.to_path_buf(),
        manifest_path: None,
        name,
        version: pkg_version,
        entry_path,
        kind: pkg_kind,
        min_macos: pkg_min_macos,
        rpaths: pkg_rpaths,
        module_roots,
        dev_profile,
        release_profile,
        bundle,
        sign: sign_spec,
        meta: meta_spec,
    })
}

fn resolve_rel_path(root_dir: &Path, rel: &str) -> PathBuf {
    let p = Path::new(rel);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        root_dir.join(p)
    }
}

fn parse_min_macos(s: &str, line_no: usize) -> Result<(u16, u16), String> {
    let parts: Vec<&str> = s.split('.').collect();
    if !(parts.len() == 2 || parts.len() == 3) {
        return Err(format!(
            "linc.toml:{}: invalid `min_macos` version `{}` (expected e.g. \"14.0\")",
            line_no, s
        ));
    }
    let major = parts[0].parse::<u16>().map_err(|_| {
        format!(
            "linc.toml:{}: invalid major version in `min_macos = \"{}\"`",
            line_no, s
        )
    })?;
    let minor = parts[1].parse::<u16>().map_err(|_| {
        format!(
            "linc.toml:{}: invalid minor version in `min_macos = \"{}\"`",
            line_no, s
        )
    })?;
    if parts.len() == 3 && parts[2].parse::<u16>().is_err() {
        return Err(format!(
            "linc.toml:{}: invalid patch version in `min_macos = \"{}\"`",
            line_no, s
        ));
    }
    if major < 11 {
        return Err(format!(
            "linc.toml:{}: `min_macos` major version {} is too old for Apple Silicon ARM64 (must be >= 11.0)",
            line_no, major
        ));
    }
    Ok((major, minor))
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut esc = false;
    for (idx, ch) in line.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn has_closing_bracket(s: &str) -> bool {
    let mut in_str = false;
    let mut esc = false;
    let mut depth = 0i32;
    for ch in s.chars() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '[' {
            depth += 1;
        } else if ch == ']' {
            depth -= 1;
            if depth == 0 {
                return true;
            }
        }
    }
    false
}

fn parse_toml_value(raw: &str, line_no: usize) -> Result<TomlVal, String> {
    let s = raw.trim();
    if s == "true" {
        return Ok(TomlVal::Bool(true));
    }
    if s == "false" {
        return Ok(TomlVal::Bool(false));
    }
    if s.starts_with('"') {
        let (parsed, rest) = parse_toml_string_prefix(s, line_no)?;
        if !rest.trim().is_empty() {
            return Err(format!(
                "linc.toml:{}: unexpected trailing tokens `{}` after string",
                line_no,
                rest.trim()
            ));
        }
        return Ok(TomlVal::Str(parsed));
    }
    if s.starts_with('[') {
        if !s.ends_with(']') {
            return Err(format!("linc.toml:{}: unterminated array `{}`", line_no, s));
        }
        let mut inner = s[1..s.len() - 1].trim();
        let mut out = Vec::new();
        while !inner.is_empty() {
            if !inner.starts_with('"') {
                return Err(format!(
                    "linc.toml:{}: expected quoted string inside array near `{}`",
                    line_no, inner
                ));
            }
            let (elem, rest) = parse_toml_string_prefix(inner, line_no)?;
            out.push(elem);
            let rest = rest.trim();
            if rest.is_empty() {
                break;
            }
            if let Some(after_comma) = rest.strip_prefix(',') {
                inner = after_comma.trim();
            } else {
                return Err(format!(
                    "linc.toml:{}: expected `,` or `]` inside array near `{}`",
                    line_no, rest
                ));
            }
        }
        return Ok(TomlVal::StrArray(out));
    }
    if s.parse::<i64>().is_ok() {
        return Ok(TomlVal::Int);
    }
    Err(format!(
        "linc.toml:{}: invalid TOML value `{}`",
        line_no, s
    ))
}

fn parse_toml_string_prefix(s: &str, line_no: usize) -> Result<(String, &str), String> {
    let Some(after_open) = s.strip_prefix('"') else {
        return Err(format!("linc.toml:{}: expected `\"`", line_no));
    };
    let mut out = String::new();
    let mut chars = after_open.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, other)) => {
                    return Err(format!(
                        "linc.toml:{}: unsupported string escape `\\{}`",
                        line_no, other
                    ));
                }
                None => {
                    return Err(format!(
                        "linc.toml:{}: unterminated string escape",
                        line_no
                    ));
                }
            }
        } else if ch == '"' {
            return Ok((out, &after_open[idx + 1..]));
        } else {
            out.push(ch);
        }
    }
    Err(format!(
        "linc.toml:{}: unterminated string literal",
        line_no
    ))
}

fn expect_str(val: TomlVal, key: &str, line_no: usize) -> Result<String, String> {
    match val {
        TomlVal::Str(s) => Ok(s),
        other => Err(format!(
            "linc.toml:{}: key `{}` expects a string, got {}",
            line_no,
            key,
            other.kind_name()
        )),
    }
}

fn expect_nonempty_str(val: TomlVal, key: &str, line_no: usize) -> Result<String, String> {
    let s = expect_str(val, key, line_no)?;
    if s.trim().is_empty() {
        return Err(format!(
            "linc.toml:{}: key `{}` must not be empty",
            line_no, key
        ));
    }
    Ok(s)
}

fn expect_bool(val: TomlVal, key: &str, line_no: usize) -> Result<bool, String> {
    match val {
        TomlVal::Bool(b) => Ok(b),
        other => Err(format!(
            "linc.toml:{}: key `{}` expects a boolean (`true` or `false`), got {}",
            line_no,
            key,
            other.kind_name()
        )),
    }
}

fn expect_str_array(val: TomlVal, key: &str, line_no: usize) -> Result<Vec<String>, String> {
    match val {
        TomlVal::StrArray(v) => Ok(v),
        other => Err(format!(
            "linc.toml:{}: key `{}` expects an array of strings, got {}",
            line_no,
            key,
            other.kind_name()
        )),
    }
}

fn is_toml_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}
