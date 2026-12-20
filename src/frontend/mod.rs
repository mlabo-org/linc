pub mod cache;
pub mod canon;
pub mod loader;
pub mod parser;
pub mod resolve;

pub use cache::{CheckCache, ModuleCheckDigests};
pub use canon::format_canonical;
#[cfg(test)]
pub use loader::{load_module_for_interface_check, load_program_from_file};
pub use loader::{
    load_module_for_interface_check_with_roots, load_program_with_roots,
    load_program_with_roots_and_digests, locate_std_dir,
};
pub use parser::parse_program;
