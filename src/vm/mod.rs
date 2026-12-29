pub mod fuzz;
mod interp;

use std::fmt;

pub use interp::{check_preconditions, eval_function, run_main_full};
#[cfg(test)]
pub use interp::{run_main, run_main_with_args};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmVal {
    I64(i64),
    F32(u32),
    F64(u64),
    Bool(bool),
    V128([u8; 16]),
    Void,
}

impl fmt::Display for VmVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VmVal::I64(n) => write!(f, "{}", n),
            VmVal::F32(bits) => write!(f, "{}", f32::from_bits(*bits)),
            VmVal::F64(bits) => write!(f, "{}", f64::from_bits(*bits)),
            VmVal::Bool(b) => write!(f, "{}", b),
            VmVal::V128(bytes) => write!(f, "v128({:02x?})", bytes),
            VmVal::Void => write!(f, "void"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MemRegionKind {
    Static,
    Heap,
    FrameLocal(u64),
}

pub(super) struct MemRegion {
    pub(super) base: u64,
    pub(super) orig_len: usize,
    pub(super) data: Vec<u8>,
    pub(super) writable: bool,
    pub(super) freed: bool,
    pub(super) kind: MemRegionKind,
}
