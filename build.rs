use std::path::Path;
use std::process::Command;

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());
    let git_head = Path::new(&manifest_dir).join(".git/HEAD");
    if git_head.exists() {
        println!("cargo:rerun-if-changed={}", git_head.display());
        if let Ok(head_contents) = std::fs::read_to_string(&git_head) {
            if let Some(ref_path) = head_contents.trim().strip_prefix("ref: ") {
                let full_ref = Path::new(&manifest_dir).join(".git").join(ref_path.trim());
                if full_ref.exists() {
                    println!("cargo:rerun-if-changed={}", full_ref.display());
                }
            }
        }
    }

    let rev = Command::new("/usr/bin/git")
        .args(["-C", &manifest_dir, "rev-parse", "--short=10", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=LINC_GIT_REV={}", rev);
}
