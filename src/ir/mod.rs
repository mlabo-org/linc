pub mod span;
pub mod visit;

pub use span::{diagnostics_to_json, json_str, Diagnostic, FileId, FileTable, Span};

/// Parses a bijective Phase 22 mangled symbol (`L<k>_<len><seg>...__<sym>`) and returns
/// its trailing `<sym>` slice, or `None` if `name` is not mangled.
fn split_mangled_leaf(name: &str) -> Option<&str> {
    let rest = name.strip_prefix('L')?;
    let (k_str, mut tail) = rest.split_once('_')?;
    let k: usize = k_str.parse().ok()?;
    if k == 0 {
        return None;
    }
    for i in 0..k {
        let digit_end = tail.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digit_end == 0 {
            return None;
        }
        let seg_len: usize = tail[..digit_end].parse().ok()?;
        tail = &tail[digit_end..];
        if tail.len() < seg_len {
            return None;
        }
        tail = &tail[seg_len..];
        if i + 1 < k {
            tail = tail.strip_prefix('_')?;
        }
    }
    let leaf = tail.strip_prefix("__")?;
    if leaf.is_empty() {
        None
    } else {
        Some(leaf)
    }
}

/// Returns `true` if `name` is a bijective mangled module symbol (`L<k>_<len><seg>...__<sym>`).
pub fn is_mangled_symbol(name: &str) -> bool {
    split_mangled_leaf(name).is_some()
}

/// Returns the unmangled leaf symbol name for diagnostics (or `name` unchanged if unmangled).
pub fn demangle_leaf(name: &str) -> &str {
    split_mangled_leaf(name).unwrap_or(name)
}

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    I64,
    F32,
    F64,
    Bool,
    V128,
    Void,
}

impl Type {
    pub fn as_str(&self) -> &'static str {
        match self {
            Type::I64 => "i64",
            Type::F32 => "f32",
            Type::F64 => "f64",
            Type::Bool => "bool",
            Type::V128 => "v128",
            Type::Void => "void",
        }
    }
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Pure,
    Io,
}

impl Effect {
    pub fn as_str(&self) -> &'static str {
        match self {
            Effect::Pure => "pure",
            Effect::Io => "io",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOpI64 {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    UShr,
}

impl BinOpI64 {
    pub fn as_str(&self) -> &'static str {
        match self {
            BinOpI64::Add => "add.i64",
            BinOpI64::Sub => "sub.i64",
            BinOpI64::Mul => "mul.i64",
            BinOpI64::Div => "div.i64",
            BinOpI64::Rem => "rem.i64",
            BinOpI64::And => "and.i64",
            BinOpI64::Or => "or.i64",
            BinOpI64::Xor => "xor.i64",
            BinOpI64::Shl => "shl.i64",
            BinOpI64::Shr => "shr.i64",
            BinOpI64::UShr => "ushr.i64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOpI64 {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOpI64 {
    pub fn as_str(&self) -> &'static str {
        match self {
            CmpOpI64::Eq => "eq.i64",
            CmpOpI64::Ne => "ne.i64",
            CmpOpI64::Lt => "lt.i64",
            CmpOpI64::Le => "le.i64",
            CmpOpI64::Gt => "gt.i64",
            CmpOpI64::Ge => "ge.i64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoolBinOp {
    And,
    Or,
}

impl BoolBinOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            BoolBinOp::And => "and.bool",
            BoolBinOp::Or => "or.bool",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V128BinOp {
    AddU8,
    SubU8,
    CmpEqU8,
    CmpGtU8,
    AddI64,
    SubI64,
    And,
    Or,
    Xor,
}

impl V128BinOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            V128BinOp::AddU8 => "v128.add.u8",
            V128BinOp::SubU8 => "v128.sub.u8",
            V128BinOp::CmpEqU8 => "v128.cmpeq.u8",
            V128BinOp::CmpGtU8 => "v128.cmpgt.u8",
            V128BinOp::AddI64 => "v128.add.i64",
            V128BinOp::SubI64 => "v128.sub.i64",
            V128BinOp::And => "v128.and",
            V128BinOp::Or => "v128.or",
            V128BinOp::Xor => "v128.xor",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V128ToI64Op {
    SumU8,
    UmaxvU8,
    Shrn4,
    LowI64,
    HighI64,
}

impl V128ToI64Op {
    pub fn as_str(&self) -> &'static str {
        match self {
            V128ToI64Op::SumU8 => "v128.sum.u8",
            V128ToI64Op::UmaxvU8 => "v128.umaxv.u8",
            V128ToI64Op::Shrn4 => "v128.shrn4.i64",
            V128ToI64Op::LowI64 => "v128.low.i64",
            V128ToI64Op::HighI64 => "v128.high.i64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOpF64 {
    Add,
    Sub,
    Mul,
    Div,
}

impl BinOpF64 {
    pub fn as_str(&self) -> &'static str {
        match self {
            BinOpF64::Add => "add.f64",
            BinOpF64::Sub => "sub.f64",
            BinOpF64::Mul => "mul.f64",
            BinOpF64::Div => "div.f64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOpF64 {
    Neg,
    Abs,
    Sqrt,
}

impl UnaryOpF64 {
    pub fn as_str(&self) -> &'static str {
        match self {
            UnaryOpF64::Neg => "neg.f64",
            UnaryOpF64::Abs => "abs.f64",
            UnaryOpF64::Sqrt => "sqrt.f64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOpF64 {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOpF64 {
    pub fn as_str(&self) -> &'static str {
        match self {
            CmpOpF64::Eq => "eq.f64",
            CmpOpF64::Ne => "ne.f64",
            CmpOpF64::Lt => "lt.f64",
            CmpOpF64::Le => "le.f64",
            CmpOpF64::Gt => "gt.f64",
            CmpOpF64::Ge => "ge.f64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOpF32 {
    Add,
    Sub,
    Mul,
    Div,
}

impl BinOpF32 {
    pub fn as_str(&self) -> &'static str {
        match self {
            BinOpF32::Add => "add.f32",
            BinOpF32::Sub => "sub.f32",
            BinOpF32::Mul => "mul.f32",
            BinOpF32::Div => "div.f32",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOpF32 {
    Neg,
    Abs,
    Sqrt,
}

impl UnaryOpF32 {
    pub fn as_str(&self) -> &'static str {
        match self {
            UnaryOpF32::Neg => "neg.f32",
            UnaryOpF32::Abs => "abs.f32",
            UnaryOpF32::Sqrt => "sqrt.f32",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOpF32 {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOpF32 {
    pub fn as_str(&self) -> &'static str {
        match self {
            CmpOpF32::Eq => "eq.f32",
            CmpOpF32::Ne => "ne.f32",
            CmpOpF32::Lt => "lt.f32",
            CmpOpF32::Le => "le.f32",
            CmpOpF32::Gt => "gt.f32",
            CmpOpF32::Ge => "ge.f32",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    Bool,
    V128,
    ValStruct(String),
    Void,
}

impl AbiType {
    pub fn ssa_type(&self) -> Type {
        match self {
            AbiType::I8
            | AbiType::U8
            | AbiType::I16
            | AbiType::U16
            | AbiType::I32
            | AbiType::U32
            | AbiType::I64
            | AbiType::U64
            | AbiType::ValStruct(_) => Type::I64,
            AbiType::F32 => Type::F32,
            AbiType::F64 => Type::F64,
            AbiType::Bool => Type::Bool,
            AbiType::V128 => Type::V128,
            AbiType::Void => Type::Void,
        }
    }

    pub fn from_ssa_type(ty: Type) -> Self {
        match ty {
            Type::I64 => AbiType::I64,
            Type::F32 => AbiType::F32,
            Type::F64 => AbiType::F64,
            Type::Bool => AbiType::Bool,
            Type::V128 => AbiType::V128,
            Type::Void => AbiType::Void,
        }
    }

    pub fn as_str(&self) -> String {
        match self {
            AbiType::I8 => "i8".to_string(),
            AbiType::U8 => "u8".to_string(),
            AbiType::I16 => "i16".to_string(),
            AbiType::U16 => "u16".to_string(),
            AbiType::I32 => "i32".to_string(),
            AbiType::U32 => "u32".to_string(),
            AbiType::I64 => "i64".to_string(),
            AbiType::U64 => "u64".to_string(),
            AbiType::F32 => "f32".to_string(),
            AbiType::F64 => "f64".to_string(),
            AbiType::Bool => "bool".to_string(),
            AbiType::V128 => "v128".to_string(),
            AbiType::ValStruct(s) => format!("val(@{})", s),
            AbiType::Void => "void".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueLit {
    I64(i64),
    Bool(bool),
}

impl ValueLit {
    pub fn ty(&self) -> Type {
        match self {
            ValueLit::I64(_) => Type::I64,
            ValueLit::Bool(_) => Type::Bool,
        }
    }
}

impl fmt::Display for ValueLit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValueLit::I64(v) => write!(f, "{}", v),
            ValueLit::Bool(b) => write!(f, "{}", b),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractAtom {
    Var(String),
    Int(i64),
    Bool(bool),
}

impl fmt::Display for ContractAtom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContractAtom::Var(v) => write!(f, "%{}", v),
            ContractAtom::Int(n) => write!(f, "{}", n),
            ContractAtom::Bool(b) => write!(f, "{}", b),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contract {
    pub line: usize,
    pub op: CmpOpI64,
    pub lhs: ContractAtom,
    pub rhs: ContractAtom,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub ty: Type,
    pub abi_ty: AbiType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportDecl {
    pub line: usize,
    pub path: String,
    pub alias: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    F32,
    F64,
    Bool,
    V128,
    Struct(String),
    Array(Box<FieldType>, usize),
}

impl FieldType {
    pub fn as_str(&self) -> String {
        match self {
            FieldType::I8 => "i8".to_string(),
            FieldType::U8 => "u8".to_string(),
            FieldType::I16 => "i16".to_string(),
            FieldType::U16 => "u16".to_string(),
            FieldType::I32 => "i32".to_string(),
            FieldType::U32 => "u32".to_string(),
            FieldType::I64 => "i64".to_string(),
            FieldType::F32 => "f32".to_string(),
            FieldType::F64 => "f64".to_string(),
            FieldType::Bool => "bool".to_string(),
            FieldType::V128 => "v128".to_string(),
            FieldType::Struct(s) => format!("@{}", s),
            FieldType::Array(elem, len) => format!("{}[{}]", elem.as_str(), len),
        }
    }

    pub fn value_type(&self) -> Option<Type> {
        match self {
            FieldType::I8
            | FieldType::U8
            | FieldType::I16
            | FieldType::U16
            | FieldType::I32
            | FieldType::U32
            | FieldType::I64 => Some(Type::I64),
            FieldType::F32 => Some(Type::F32),
            FieldType::F64 => Some(Type::F64),
            FieldType::Bool => Some(Type::Bool),
            FieldType::V128 => Some(Type::V128),
            FieldType::Struct(_) | FieldType::Array(_, _) => None,
        }
    }

    pub fn array_elem(&self) -> Option<(&FieldType, usize)> {
        match self {
            FieldType::Array(elem, len) => Some((elem.as_ref(), *len)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructField {
    pub line: usize,
    pub name: String,
    pub ty: FieldType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructDecl {
    pub file_id: u16,
    pub line: usize,
    pub is_pub: bool,
    pub name: String,
    pub fields: Vec<StructField>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticDecl {
    pub file_id: u16,
    pub line: usize,
    pub is_pub: bool,
    pub name: String,
    pub size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrConst {
    pub file_id: u16,
    pub line: usize,
    pub is_pub: bool,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstKind {
    ConstI64 { dst: String, val: i64 },
    ConstBool { dst: String, val: bool },
    BinI64 { dst: String, op: BinOpI64, lhs: String, rhs: String },
    NegI64 { dst: String, src: String },
    CtzI64 { dst: String, src: String },
    CmpI64 { dst: String, op: CmpOpI64, lhs: String, rhs: String },
    NotBool { dst: String, src: String },
    BinBool { dst: String, op: BoolBinOp, lhs: String, rhs: String },
    SelectI64 { dst: String, cond: String, then_val: String, else_val: String },
    Call { dst: String, dst_ty: Type, callee: String, args: Vec<String> },
    CallVoid { callee: String, args: Vec<String> },
    StrPtr { dst: String, label: String },
    StrLen { dst: String, label: String },
    MemAlloc { dst: String, size: String },
    MemFree { ptr: String, size: String },
    MemLoadU8 { dst: String, base: String, off: String },
    MemStoreU8 { base: String, off: String, val: String },
    MemLoadI64 { dst: String, base: String, off: String },
    MemStoreI64 { base: String, off: String, val: String },
    MemCstrLen { dst: String, ptr: String },
    OsArgc { dst: String },
    OsArgv { dst: String, idx: String },
    OsEnv { dst: String, name_ptr: String },
    OsOpenRo { dst: String, path_ptr: String },
    OsOpenWo { dst: String, path_ptr: String },
    OsRead { dst: String, fd: String, buf: String, len: String },
    OsWrite { dst: String, fd: String, buf: String, len: String },
    OsClose { fd: String },
    OsFileSize { dst: String, fd: String },
    OsMmapRo { dst: String, fd: String, len: String },
    IoWriteStr { label: String },
    IoWriteBuf { ptr: String, len: String },
    IoWriteI64 { src: String },
    IoWriteNl,
    IoErrStr { label: String },
    IoErrBuf { ptr: String, len: String },
    V128Zero { dst: String },
    V128SplatU8 { dst: String, src: String },
    V128SplatI64 { dst: String, src: String },
    V128Load { dst: String, base: String, off: String },
    V128Store { base: String, off: String, val: String },
    V128Bin { dst: String, op: V128BinOp, lhs: String, rhs: String },
    V128Ext { dst: String, lhs: String, rhs: String, idx: u8 },
    V128Not { dst: String, src: String },
    V128ToI64 { dst: String, op: V128ToI64Op, src: String },
    ConstF64 { dst: String, bits: u64 },
    BinF64 { dst: String, op: BinOpF64, lhs: String, rhs: String },
    UnaryF64 { dst: String, op: UnaryOpF64, src: String },
    FmaF64 { dst: String, a: String, b: String, c: String },
    CmpF64 { dst: String, op: CmpOpF64, lhs: String, rhs: String },
    SelectF64 { dst: String, cond: String, then_val: String, else_val: String },
    F64FromI64 { dst: String, src: String },
    F64ToI64 { dst: String, src: String },
    F64ToBits { dst: String, src: String },
    F64FromBits { dst: String, src: String },
    MemLoadU16 { dst: String, base: String, off: String },
    MemStoreU16 { base: String, off: String, val: String },
    MemLoadU32 { dst: String, base: String, off: String },
    MemStoreU32 { base: String, off: String, val: String },
    MemLoadF64 { dst: String, base: String, off: String },
    MemStoreF64 { base: String, off: String, val: String },
    FnPtr { dst: String, callee: String },
    CallPtr { dst: String, dst_ty: Type, sig: Option<String>, callee_ptr: String, args: Vec<String> },
    CallPtrVoid { sig: Option<String>, callee_ptr: String, args: Vec<String> },
    CallSret { struct_name: String, dst_ptr: String, callee: String, args: Vec<String> },
    CallPtrSret { sig: String, struct_name: String, dst_ptr: String, callee_ptr: String, args: Vec<String> },
    ExternAddr { dst: String, name: String },
    ConstF32 { dst: String, bits: u32 },
    BinF32 { dst: String, op: BinOpF32, lhs: String, rhs: String },
    UnaryF32 { dst: String, op: UnaryOpF32, src: String },
    FmaF32 { dst: String, a: String, b: String, c: String },
    CmpF32 { dst: String, op: CmpOpF32, lhs: String, rhs: String },
    SelectF32 { dst: String, cond: String, then_val: String, else_val: String },
    F32FromF64 { dst: String, src: String },
    F64FromF32 { dst: String, src: String },
    F32FromI64 { dst: String, src: String },
    F32ToI64 { dst: String, src: String },
    F32ToBits { dst: String, src: String },
    F32FromBits { dst: String, src: String },
    MemLoadF32 { dst: String, base: String, off: String },
    MemStoreF32 { base: String, off: String, val: String },
    MemLoadI8 { dst: String, base: String, off: String },
    MemLoadI16 { dst: String, base: String, off: String },
    MemLoadI32 { dst: String, base: String, off: String },
    SextI8 { dst: String, src: String },
    SextI16 { dst: String, src: String },
    SextI32 { dst: String, src: String },
    ZextU32 { dst: String, src: String },
    StructSize { dst: String, struct_name: String },
    StructAlign { dst: String, struct_name: String },
    StructOffset { dst: String, struct_name: String, field: String },
    FieldPtr { dst: String, struct_name: String, field: String, base: String },
    FieldLoad { dst: String, dst_ty: Type, struct_name: String, field: String, base: String },
    FieldStore { struct_name: String, field: String, base: String, val: String },
    FieldLen { dst: String, struct_name: String, field: String },
    FieldElemPtr { dst: String, struct_name: String, field: String, base: String, idx: String },
    FieldElemLoad { dst: String, dst_ty: Type, struct_name: String, field: String, base: String, idx: String },
    FieldElemStore { struct_name: String, field: String, base: String, idx: String, val: String },
    StaticPtr { dst: String, name: String },
    StaticLen { dst: String, name: String },
    StackAlloc { dst: String, size: u32, align: u32 },
    StackAllocStruct { dst: String, struct_name: String },
    AtomicLoadI64 { dst: String, addr: String },
    AtomicStoreI64 { addr: String, val: String },
    AtomicAddI64 { dst: String, addr: String, delta: String },
    AtomicXchgI64 { dst: String, addr: String, val: String },
    AtomicCasI64 { dst: String, addr: String, expected: String, desired: String },
    AtomicFence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inst {
    pub line: usize,
    pub kind: InstKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchTarget {
    pub label: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminatorKind {
    RetI64(String),
    RetF32(String),
    RetF64(String),
    RetBool(String),
    RetV128(String),
    RetStruct { struct_name: String, ptr: String },
    RetVoid,
    Br(BranchTarget),
    Cbr {
        cond: String,
        then_target: BranchTarget,
        else_target: BranchTarget,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terminator {
    pub line: usize,
    pub kind: TerminatorKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub line: usize,
    pub label: String,
    pub params: Vec<Param>,
    pub insts: Vec<Inst>,
    pub term: Option<Terminator>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub file_id: u16,
    pub line: usize,
    pub is_pub: bool,
    pub name: String,
    pub display_name: Option<String>,
    pub is_interface_stub: bool,
    pub params: Vec<Param>,
    pub ret_ty: Type,
    pub ret_abi: AbiType,
    pub effect: Effect,
    pub pre: Vec<Contract>,
    pub post: Vec<Contract>,
    pub blocks: Vec<Block>,
}

impl Function {
    pub fn display_name(&self) -> &str {
        self.display_name.as_deref().unwrap_or(self.name.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestCase {
    pub file_id: u16,
    pub line: usize,
    pub name: String,
    pub callee: String,
    pub args: Vec<ValueLit>,
    pub expected: ValueLit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternFn {
    pub file_id: u16,
    pub line: usize,
    pub is_pub: bool,
    pub is_weak: bool,
    pub dylib: String,
    pub name: String,
    pub symbol: String,
    pub params: Vec<Param>,
    pub is_variadic: bool,
    pub ret_ty: Type,
    pub ret_abi: AbiType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternStatic {
    pub file_id: u16,
    pub line: usize,
    pub is_pub: bool,
    pub is_weak: bool,
    pub dylib: String,
    pub name: String,
    pub symbol: String,
    pub ty: AbiType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnTypeDecl {
    pub file_id: u16,
    pub line: usize,
    pub is_pub: bool,
    pub name: String,
    pub params: Vec<Param>,
    pub ret_ty: Type,
    pub ret_abi: AbiType,
    pub effect: Effect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub module_name: String,
    pub file_table: FileTable,
    pub imports: Vec<ImportDecl>,
    pub fn_types: Vec<FnTypeDecl>,
    pub structs: Vec<StructDecl>,
    pub statics: Vec<StaticDecl>,
    pub strings: Vec<StrConst>,
    pub extern_statics: Vec<ExternStatic>,
    pub externs: Vec<ExternFn>,
    pub functions: Vec<Function>,
    pub tests: Vec<TestCase>,
}
