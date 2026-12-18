use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::frontend::canon;
use crate::frontend::resolve::LoadedModule;
use crate::ir::{AbiType, Contract, FieldType, Param, StructDecl};

const FNV_OFFSET_1: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME_1: u64 = 0x0000_0100_0000_01b3;

// Independent second 64-bit FNV-1a lane (distinct odd seed, distinct odd prime, XOR-salted byte).
const FNV_OFFSET_2: u64 = 0x9e37_79b9_7f4a_7c15;
const FNV_PRIME_2: u64 = 0x517c_c1b7_2722_0a95;
const FNV_SALT_2: u8 = 0x5a;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fnv1a128 {
    h1: u64,
    h2: u64,
}

impl Fnv1a128 {
    fn new() -> Self {
        Self {
            h1: FNV_OFFSET_1,
            h2: FNV_OFFSET_2,
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        let mut h1 = self.h1;
        let mut h2 = self.h2;
        for &b in bytes {
            h1 ^= b as u64;
            h1 = h1.wrapping_mul(FNV_PRIME_1);
            h2 ^= (b ^ FNV_SALT_2) as u64;
            h2 = h2.wrapping_mul(FNV_PRIME_2);
        }
        self.h1 = h1;
        self.h2 = h2;
    }

    fn update_tag(&mut self, tag: u8) {
        self.update(&[tag]);
    }

    fn update_u64(&mut self, v: u64) {
        self.update(&v.to_le_bytes());
    }

    fn update_str(&mut self, s: &str) {
        self.update_u64(s.len() as u64);
        self.update(s.as_bytes());
    }

    fn finish(self) -> String {
        format!("{:016x}{:016x}", self.h1, self.h2)
    }
}

/// Content-addressed check digests for every module in a loaded program DAG.
#[derive(Debug, Clone)]
pub struct ModuleCheckDigests {
    #[allow(dead_code)]
    pub compiler_hash: String,
    pub by_file_id: HashMap<u16, String>,
}

/// Returns a deterministic 32-char lowercase hex fingerprint of the running `linc` compiler
/// binary (`current_exe()` bytes + `CARGO_PKG_VERSION`). Falls back to a per-process nonce
/// if `current_exe()` cannot be read so stale receipts are never reused across unknown builds.
pub fn compiler_fingerprint() -> String {
    static FINGERPRINT: OnceLock<String> = OnceLock::new();
    FINGERPRINT
        .get_or_init(|| {
            let mut h = Fnv1a128::new();
            h.update_str("linc-compiler-fp-v1");
            h.update_str(env!("CARGO_PKG_VERSION"));
            match std::env::current_exe().and_then(fs::read) {
                Ok(bytes) => {
                    h.update_tag(1);
                    h.update_u64(bytes.len() as u64);
                    h.update(&bytes);
                }
                Err(_) => {
                    h.update_tag(0);
                    h.update_u64(std::process::id() as u64);
                    let nanos = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    h.update_u64(nanos as u64);
                    h.update_u64((nanos >> 64) as u64);
                    h.update_u64(TMP_COUNTER.fetch_add(1, Ordering::Relaxed));
                }
            }
            h.finish()
        })
        .clone()
}

/// Opt-in content-addressed check cache storing atomic `<digest>.ok` pass receipts.
pub struct CheckCache {
    dir: PathBuf,
}

impl CheckCache {
    /// Creates a handle for the given cache directory without creating it on disk yet.
    pub fn open(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    /// Returns `true` if a verified `.ok` receipt exists for `digest`.
    pub fn is_cached(&self, digest: &str) -> bool {
        if !is_valid_digest(digest) {
            return false;
        }
        self.dir.join(format!("{}.ok", digest)).is_file()
    }

    /// Atomically records a verified `.ok` receipt for `digest`, creating the cache directory
    /// lazily if it does not yet exist.
    pub fn record_pass(&self, digest: &str) -> Result<(), String> {
        if !is_valid_digest(digest) {
            return Err(format!("invalid cache digest `{}`", digest));
        }
        fs::create_dir_all(&self.dir).map_err(|e| {
            format!(
                "failed to create cache directory `{}`: {}",
                self.dir.display(),
                e
            )
        })?;
        let final_path = self.dir.join(format!("{}.ok", digest));
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .dir
            .join(format!("{}.{}.{}.tmp", digest, std::process::id(), seq));
        if let Err(e) = fs::write(&tmp_path, b"ok\n") {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to write cache receipt `{}`: {}",
                tmp_path.display(),
                e
            ));
        }
        if let Err(e) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to commit cache receipt `{}`: {}",
                final_path.display(),
                e
            ));
        }
        Ok(())
    }
}

fn is_valid_digest(digest: &str) -> bool {
    digest.len() == 32
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Computes content-addressed check digests for `modules` (expected in DFS post-order so every
/// directly imported module appears before its importer).
pub(crate) fn compute_module_check_digests(modules: &[LoadedModule]) -> ModuleCheckDigests {
    let compiler_hash = compiler_fingerprint();
    let mut pub_digests: HashMap<PathBuf, String> = HashMap::with_capacity(modules.len());
    let mut by_file_id: HashMap<u16, String> = HashMap::with_capacity(modules.len());

    for m in modules {
        let pub_digest = compute_pub_interface_digest(m, &pub_digests);
        pub_digests.insert(m.canonical_path.clone(), pub_digest);

        let canonical_src = canon::format_canonical(&m.program);
        let mut h = Fnv1a128::new();
        h.update_str("linc-mod-check-v1");
        h.update_str(&compiler_hash);
        h.update_str(&canonical_src);

        let mut deps: Vec<(&str, &str)> = m
            .alias_paths
            .iter()
            .map(|(alias, path)| {
                let d = pub_digests
                    .get(path)
                    .map(String::as_str)
                    .unwrap_or("missing");
                (alias.as_str(), d)
            })
            .collect();
        deps.sort_by(|a, b| a.0.cmp(b.0));
        h.update_u64(deps.len() as u64);
        for (alias, dep_pub_digest) in deps {
            h.update_str(alias);
            h.update_str(dep_pub_digest);
        }

        by_file_id.insert(m.file_id, h.finish());
    }

    ModuleCheckDigests {
        compiler_hash,
        by_file_id,
    }
}

/// Hashes ONLY a module's `pub` surface (plus any local private structs transitively embedded
/// in that `pub` surface and any imported aliases whose types appear in `pub` signatures/fields),
/// excluding all function bodies, private functions, private constants/statics, and tests.
fn compute_pub_interface_digest(
    m: &LoadedModule,
    pub_digests: &HashMap<PathBuf, String>,
) -> String {
    let prog = &m.program;
    let struct_map: HashMap<&str, &StructDecl> = prog
        .structs
        .iter()
        .map(|s| (s.name.as_str(), s))
        .collect();

    let mut worklist: Vec<&str> = Vec::new();
    let mut included_structs: BTreeSet<&str> = BTreeSet::new();
    let mut dep_aliases: BTreeSet<&str> = BTreeSet::new();

    for ft in prog.fn_types.iter().filter(|d| d.is_pub) {
        record_sig_refs(&ft.params, &ft.ret_abi, &mut worklist, &mut dep_aliases);
    }
    for sd in prog.structs.iter().filter(|d| d.is_pub) {
        included_structs.insert(sd.name.as_str());
        for f in &sd.fields {
            record_field_refs(&f.ty, &mut worklist, &mut dep_aliases);
        }
    }
    for es in prog.extern_statics.iter().filter(|d| d.is_pub) {
        record_abi_refs(&es.ty, &mut worklist, &mut dep_aliases);
    }
    for ef in prog.externs.iter().filter(|d| d.is_pub) {
        record_sig_refs(&ef.params, &ef.ret_abi, &mut worklist, &mut dep_aliases);
    }
    for func in prog.functions.iter().filter(|d| d.is_pub) {
        record_sig_refs(&func.params, &func.ret_abi, &mut worklist, &mut dep_aliases);
    }
    while let Some(sname) = worklist.pop() {
        if !included_structs.insert(sname) {
            continue;
        }
        if let Some(sd) = struct_map.get(sname) {
            for f in &sd.fields {
                record_field_refs(&f.ty, &mut worklist, &mut dep_aliases);
            }
        }
    }

    let mut h = Fnv1a128::new();
    h.update_str("linc-pub-iface-v1");

    // 1. pub fn.type
    let mut fn_types: Vec<_> = prog.fn_types.iter().filter(|d| d.is_pub).collect();
    fn_types.sort_by(|a, b| a.name.cmp(&b.name));
    h.update_tag(0x01);
    h.update_u64(fn_types.len() as u64);
    for ft in fn_types {
        h.update_str(&ft.name);
        hash_params(&mut h, &ft.params);
        h.update_str(&ft.ret_abi.as_str());
        h.update_str(ft.effect.as_str());
    }

    // 2. pub structs (and transitively embedded local layout structs)
    h.update_tag(0x02);
    h.update_u64(included_structs.len() as u64);
    for sname in included_structs {
        h.update_str(sname);
        if let Some(sd) = struct_map.get(sname) {
            h.update_tag(u8::from(sd.is_pub));
            h.update_u64(sd.fields.len() as u64);
            for f in &sd.fields {
                h.update_str(&f.name);
                h.update_str(&f.ty.as_str());
            }
        } else {
            h.update_tag(0xff);
        }
    }

    // 3. pub statics
    let mut statics: Vec<_> = prog.statics.iter().filter(|d| d.is_pub).collect();
    statics.sort_by(|a, b| a.name.cmp(&b.name));
    h.update_tag(0x03);
    h.update_u64(statics.len() as u64);
    for st in statics {
        h.update_str(&st.name);
        h.update_u64(st.size as u64);
    }

    // 4. pub string constants
    let mut strings: Vec<_> = prog.strings.iter().filter(|d| d.is_pub).collect();
    strings.sort_by(|a, b| a.name.cmp(&b.name));
    h.update_tag(0x04);
    h.update_u64(strings.len() as u64);
    for sc in strings {
        h.update_str(&sc.name);
        h.update_str(&sc.value);
    }

    // 5. pub extern statics
    let mut extern_statics: Vec<_> = prog.extern_statics.iter().filter(|d| d.is_pub).collect();
    extern_statics.sort_by(|a, b| a.name.cmp(&b.name));
    h.update_tag(0x05);
    h.update_u64(extern_statics.len() as u64);
    for es in extern_statics {
        h.update_str(&es.name);
        h.update_tag(u8::from(es.is_weak));
        h.update_str(&es.dylib);
        h.update_str(&es.symbol);
        h.update_str(&es.ty.as_str());
    }

    // 6. pub extern fns
    let mut externs: Vec<_> = prog.externs.iter().filter(|d| d.is_pub).collect();
    externs.sort_by(|a, b| a.name.cmp(&b.name));
    h.update_tag(0x06);
    h.update_u64(externs.len() as u64);
    for ef in externs {
        h.update_str(&ef.name);
        h.update_tag(u8::from(ef.is_weak));
        h.update_str(&ef.dylib);
        h.update_str(&ef.symbol);
        hash_params(&mut h, &ef.params);
        h.update_tag(u8::from(ef.is_variadic));
        h.update_str(&ef.ret_abi.as_str());
    }

    // 7. pub fn signatures + pre/post contracts ONLY (bodies intentionally excluded)
    let mut fns: Vec<_> = prog.functions.iter().filter(|d| d.is_pub).collect();
    fns.sort_by(|a, b| a.name.cmp(&b.name));
    h.update_tag(0x07);
    h.update_u64(fns.len() as u64);
    for func in fns {
        h.update_str(&func.name);
        hash_params(&mut h, &func.params);
        h.update_str(&func.ret_abi.as_str());
        h.update_str(func.effect.as_str());
        hash_contracts(&mut h, &func.pre);
        hash_contracts(&mut h, &func.post);
    }

    // 8. Transitive dep interface digests for aliases exposed in pub signatures/structs
    h.update_tag(0x08);
    h.update_u64(dep_aliases.len() as u64);
    for alias in dep_aliases {
        h.update_str(alias);
        let dep_digest = m
            .alias_paths
            .get(alias)
            .and_then(|p| pub_digests.get(p))
            .map(String::as_str)
            .unwrap_or("missing");
        h.update_str(dep_digest);
    }

    h.finish()
}

fn hash_params(h: &mut Fnv1a128, params: &[Param]) {
    h.update_u64(params.len() as u64);
    for p in params {
        h.update_str(&p.name);
        h.update_str(&p.abi_ty.as_str());
    }
}

fn hash_contracts(h: &mut Fnv1a128, contracts: &[Contract]) {
    h.update_u64(contracts.len() as u64);
    for c in contracts {
        h.update_str(c.op.as_str());
        h.update_str(&c.lhs.to_string());
        h.update_str(&c.rhs.to_string());
    }
}

fn record_struct_ref<'a>(
    raw: &'a str,
    worklist: &mut Vec<&'a str>,
    dep_aliases: &mut BTreeSet<&'a str>,
) {
    if let Some((alias, _)) = raw.split_once("::") {
        dep_aliases.insert(alias);
    } else {
        worklist.push(raw);
    }
}

fn record_abi_refs<'a>(
    ty: &'a AbiType,
    worklist: &mut Vec<&'a str>,
    dep_aliases: &mut BTreeSet<&'a str>,
) {
    if let AbiType::ValStruct(sname) = ty {
        record_struct_ref(sname.as_str(), worklist, dep_aliases);
    }
}

fn record_sig_refs<'a>(
    params: &'a [Param],
    ret_abi: &'a AbiType,
    worklist: &mut Vec<&'a str>,
    dep_aliases: &mut BTreeSet<&'a str>,
) {
    for p in params {
        record_abi_refs(&p.abi_ty, worklist, dep_aliases);
    }
    record_abi_refs(ret_abi, worklist, dep_aliases);
}

fn record_field_refs<'a>(
    ty: &'a FieldType,
    worklist: &mut Vec<&'a str>,
    dep_aliases: &mut BTreeSet<&'a str>,
) {
    match ty {
        FieldType::Struct(sname) => record_struct_ref(sname.as_str(), worklist, dep_aliases),
        FieldType::Array(inner, _) => record_field_refs(inner.as_ref(), worklist, dep_aliases),
        _ => {}
    }
}
