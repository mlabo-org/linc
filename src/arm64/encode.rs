use std::collections::HashMap;

use crate::macho::layout::{compute_macho_layout_with_meta, MachoImport, MachoKind};

use super::CompiledImage;

pub(super) const SP: u32 = 31;
pub(super) const XZR: u32 = 31;
pub(super) const X29: u32 = 29;
pub(super) const X30: u32 = 30;

// Reserved scratch registers (never allocated to SSA values):
// x9, x14, x15 are always free for spill reload/store, cycle-breaking, and multi-instruction ops.
// x16, x17 are Darwin syscall/linker scratch; x18 is reserved on Apple Darwin ARM64.
pub(super) const R0: u32 = 0;
pub(super) const R1: u32 = 1;
pub(super) const R2: u32 = 2;
pub(super) const R3: u32 = 3;
pub(super) const R4: u32 = 4;
pub(super) const R5: u32 = 5;
pub(super) const R8: u32 = 8;
pub(super) const R9: u32 = 9;
pub(super) const R10: u32 = 10;
pub(super) const R11: u32 = 11;
pub(super) const R12: u32 = 12;
pub(super) const R13: u32 = 13;
pub(super) const R14: u32 = 14;
pub(super) const R15: u32 = 15;
pub(super) const R16: u32 = 16;
pub(super) const R17: u32 = 17;
pub(super) const R19: u32 = 19;
pub(super) const R20: u32 = 20;
pub(super) const R21: u32 = 21;
pub(super) const R22: u32 = 22;
pub(super) const R23: u32 = 23;
pub(super) const R24: u32 = 24;
pub(super) const R25: u32 = 25;
pub(super) const R26: u32 = 26;
pub(super) const R27: u32 = 27;
pub(super) const R28: u32 = 28;

// Allocatable caller-saved registers (prefer x10..x13 first to reduce arg-register conflicts).
pub(super) const CALLER_SAVED_POOL: &[u32] = &[10, 11, 12, 13, 7, 6, 5, 4, 3, 2, 1, 0];
// Allocatable callee-saved registers (saved/restored only if actually used).
pub(super) const CALLEE_SAVED_POOL: &[u32] = &[19, 20, 21, 22, 23, 24, 25, 26, 27, 28];

// NEON 128-bit vector registers:
// v29, v30, v31 are reserved scratch registers (spill reload/store, reduction temps, cycle breaking).
// v16..v28, v0..v7 are allocatable caller-saved 128-bit registers (prefer v16..v28 to avoid v0..v7 arg conflicts).
/// Encodes a 64-bit single contiguous (or wrapped) run of 1-bits as ARM64 `(immr, imms)` with N=1.
pub(super) fn encode_bitmask_imm64(val: u64) -> Option<(u32, u32)> {
    if val == 0 || val == u64::MAX {
        return None;
    }
    let ones = val.count_ones();
    let tz = val.trailing_zeros();
    let shifted = val.rotate_right(tz);
    if shifted == (1u64 << ones) - 1 {
        let immr = (64 - tz) & 63;
        return Some((immr, ones - 1));
    }
    let inv = !val;
    let inv_ones = inv.count_ones();
    let inv_tz = inv.trailing_zeros();
    let inv_shifted = inv.rotate_right(inv_tz);
    if inv_shifted == (1u64 << inv_ones) - 1 {
        let start = (inv_tz + inv_ones) & 63;
        let immr = (64 - start) & 63;
        return Some((immr, ones - 1));
    }
    None
}

pub(super) const V0: u32 = 0;
pub(super) const V29: u32 = 29;
pub(super) const V30: u32 = 30;
pub(super) const V31: u32 = 31;
pub(super) const VREG_CALLER_POOL: &[u32] = &[
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 7, 6, 5, 4, 3, 2, 1, 0,
];
// Extra NEON bank (v8..v15): lower 64 bits are AAPCS64 callee-saved; saved/restored as full
// 128-bit q-registers in prologue/epilogue only if actually allocated in a function.
pub(super) const VREG_CALLEE_POOL: &[u32] = &[8, 9, 10, 11, 12, 13, 14, 15];

pub(super) const OUT_BUF_CAP: u32 = 8192; // 8 KiB BSS stdout buffer (page is 16 KiB)
pub(super) const BSS_OUT_BUF_OFF: u32 = 48; // [0]=out_len, [8]=argc, [16]=argv, [24]=envp, [32]=dbg_live_allocs, [40]=dbg_live_bytes, [48..]=out_buf
// `--debug-checks` spinlock-protected 512-slot BSS allocation tracker (0 bytes in `--release`).
// Layout at DBG_ALLOC_BSS_OFF (8240 = 0x2030, 16-byte aligned):
//   +0:  dbg_alloc_lock (u64 spinlock: 0=free, 1=held)
//   +8:  dbg_table_overflow (u64 count of live allocs beyond 512 slots)
//   +16: 512 * 32B slots: [+0]=ptr, [+8]=size, [+16]=state (0=EMPTY,1=LIVE,2=FREED), [+24]=site_idx
pub(super) const DBG_ALLOC_SLOTS: u32 = 512;
pub(super) const DBG_ALLOC_BSS_OFF: usize = 8240;
pub(super) const DBG_ALLOC_BSS_LEN: usize = 16 + (DBG_ALLOC_SLOTS as usize) * 32;

// ARM64 condition codes
pub(super) const COND_EQ: u32 = 0x0;
pub(super) const COND_NE: u32 = 0x1;
pub(super) const COND_HS: u32 = 0x2; // unsigned >=
pub(super) const COND_LO: u32 = 0x3; // unsigned <
pub(super) const COND_MI: u32 = 0x4; // N == 1 (IEEE-754 fcmp <, false on NaN)
pub(super) const COND_PL: u32 = 0x5; // N == 0 (IEEE-754 !(a < b))
pub(super) const COND_HI: u32 = 0x8; // unsigned > (IEEE-754 !(a <= b))
pub(super) const COND_LS: u32 = 0x9; // unsigned <= (IEEE-754 fcmp <=, false on NaN)
pub(super) const COND_GE: u32 = 0xA;
pub(super) const COND_LT: u32 = 0xB;
pub(super) const COND_GT: u32 = 0xC;
pub(super) const COND_LE: u32 = 0xD;

// Shift types for ARM64 shifted-register arithmetic
pub(super) const SHIFT_LSL: u32 = 0;
pub(super) const SHIFT_LSR: u32 = 1;
pub(super) const SHIFT_ASR: u32 = 2;

pub(super) fn invert_cond(c: u32) -> u32 {
    c ^ 1
}

/// Strength-reduced small-constant multiplier `x * C` -> `add xd, xn, xn, lsl #k` for C = 3, 5, 9.
pub(super) fn small_mul_add_shift(c: i64) -> Option<u32> {
    match c {
        3 => Some(1), // x + (x << 1)
        5 => Some(2), // x + (x << 2)
        9 => Some(3), // x + (x << 3)
        _ => None,
    }
}

/// Returns `Some(bit)` if `v == (1i64 << bit)` for `bit in 0..63`.
pub(super) fn single_bit_index(v: i64) -> Option<u32> {
    let u = v as u64;
    if u.is_power_of_two() {
        Some(u.trailing_zeros())
    } else {
        None
    }
}

/// Returns ARM64 `FMOV Dd, #imm8` encoding if IEEE-754 `f64` `bits` is representable
/// by `VFPExpandImm` (sign `a`, exponent `1020..=1027`, 4-bit mantissa, lower 48 bits zero).
pub(super) fn encode_fmov_d_imm8(bits: u64) -> Option<u8> {
    if (bits & 0x0000_FFFF_FFFF_FFFF) != 0 {
        return None;
    }
    let exp = ((bits >> 52) & 0x7FF) as u32;
    if !(1020..=1027).contains(&exp) {
        return None;
    }
    let a = ((bits >> 63) & 1) as u8;
    let b = (((exp >> 10) & 1) ^ 1) as u8;
    let cd = (exp & 0x3) as u8;
    let efgh = ((bits >> 48) & 0xF) as u8;
    Some((a << 7) | (b << 6) | (cd << 4) | efgh)
}

/// Returns ARM64 `FMOV Sd, #imm8` encoding if IEEE-754 `f32` `bits` is representable
/// by `VFPExpandImm32` (sign `a`, exponent `124..=131`, 4-bit mantissa, lower 19 bits zero).
pub(super) fn encode_fmov_s_imm8(bits: u32) -> Option<u8> {
    if (bits & 0x0007_FFFF) != 0 {
        return None;
    }
    let exp = (bits >> 23) & 0xFF;
    if !(124..=131).contains(&exp) {
        return None;
    }
    let a = ((bits >> 31) & 1) as u8;
    let b = (((exp >> 7) & 1) ^ 1) as u8;
    let cd = (exp & 0x3) as u8;
    let efgh = ((bits >> 19) & 0xF) as u8;
    Some((a << 7) | (b << 6) | (cd << 4) | efgh)
}

pub(super) fn cond_name(c: u32) -> &'static str {
    match c {
        COND_EQ => "eq",
        COND_NE => "ne",
        COND_HS => "hs",
        COND_LO => "lo",
        COND_MI => "mi",
        COND_PL => "pl",
        COND_HI => "hi",
        COND_LS => "ls",
        COND_GE => "ge",
        COND_LT => "lt",
        COND_GT => "gt",
        COND_LE => "le",
        _ => "??",
    }
}

pub(super) fn encode_uimm12(v: i64) -> Option<(u32, bool)> {
    if (0..=4095).contains(&v) {
        Some((v as u32, false))
    } else if v > 0 && (v & 0xFFF) == 0 && (v >> 12) <= 4095 {
        Some(((v >> 12) as u32, true))
    } else {
        None
    }
}

pub(super) fn encode_signed_imm12(v: i64) -> Option<(u32, bool, bool)> {
    if let Some((imm, sh)) = encode_uimm12(v) {
        Some((imm, sh, false))
    } else if let Some(neg) = v.checked_neg() {
        encode_uimm12(neg).map(|(imm, sh)| (imm, sh, true))
    } else {
        None
    }
}

pub(super) enum FixupKind {
    Branch26,               // b / bl
    Cbnz19(u32),            // cbnz xt, target
    Cbz19(u32),             // cbz xt, target
    Tbz14(u32, u32),        // tbz xt, #bit, target
    Tbnz14(u32, u32),       // tbnz xt, #bit, target
    BCond19(u32),           // b.cond target
    Adr21(u32),             // adr xd, target (byte offset in image)
    LdrD19(u32),            // ldr dt, label (±1 MiB PC-relative 64-bit FP literal load)
    LdrS19(u32),            // ldr st, label (±1 MiB PC-relative 32-bit FP literal load)
    AdrpLabel(u32),         // adrp xd, label@PAGE (±4 GiB PC-relative text/rodata address)
    AddLo12Label(u32),      // add xd, xd, label@PAGEOFF
    AdrpBssOff(u32, usize), // adrp xd, __linc_bss + off (page-relative to __DATA,__bss + off)
    AdrpGotOff(u32, usize), // adrp xd, __got + off (page-relative to __DATA_CONST,__got + off)
}

pub(super) struct Fixup {
    inst_idx: usize,
    target_label: String,
    kind: FixupKind,
}

pub(super) struct Emitter {
    words: Vec<u32>,
    asm: Vec<String>,
    labels: HashMap<String, usize>, // label -> byte offset
    fixups: Vec<Fixup>,
    symbols: Vec<(String, usize)>,
    f64_lits: Vec<u64>,
    f64_lit_map: HashMap<u64, String>,
    f32_lits: Vec<u32>,
    f32_lit_map: HashMap<u32, String>,
    tmp_lbl_counter: usize,
}

impl Emitter {
    pub(super) fn new() -> Self {
        Self {
            words: Vec::new(),
            asm: Vec::new(),
            labels: HashMap::new(),
            fixups: Vec::new(),
            symbols: Vec::new(),
            f64_lits: Vec::new(),
            f64_lit_map: HashMap::new(),
            f32_lits: Vec::new(),
            f32_lit_map: HashMap::new(),
            tmp_lbl_counter: 0,
        }
    }

    pub(super) fn fresh_label(&mut self, prefix: &str) -> String {
        let id = self.tmp_lbl_counter;
        self.tmp_lbl_counter += 1;
        format!("__{}_{}", prefix, id)
    }

    pub(super) fn byte_pos(&self) -> usize {
        self.words.len() * 4
    }

    fn emit(&mut self, word: u32, text: impl Into<String>) {
        self.words.push(word);
        self.asm.push(text.into());
    }

    pub(super) fn bind_label(&mut self, name: impl Into<String>) {
        let name = name.into();
        let pos = self.byte_pos();
        self.labels.insert(name, pos);
    }

    pub(super) fn bind_symbol(&mut self, name: impl Into<String>) {
        let name = name.into();
        let pos = self.byte_pos();
        self.labels.insert(name.clone(), pos);
        self.symbols.push((name, pos));
    }

    // ---- ARM64 instruction encoders ----

    pub(super) fn movz(&mut self, rd: u32, imm16: u16, hw: u32) {
        let w = 0xD280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 31);
        if hw == 0 {
            self.emit(w, format!("mov x{}, #{}", rd, imm16));
        } else {
            self.emit(w, format!("movz x{}, #{}, lsl #{}", rd, imm16, hw * 16));
        }
    }

    pub(super) fn movn(&mut self, rd: u32, imm16: u16, hw: u32) {
        let w = 0x9280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 31);
        self.emit(w, format!("movn x{}, #{}, lsl #{}", rd, imm16, hw * 16));
    }

    pub(super) fn movk(&mut self, rd: u32, imm16: u16, hw: u32) {
        let w = 0xF280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 31);
        self.emit(w, format!("movk x{}, #{}, lsl #{}", rd, imm16, hw * 16));
    }

    pub(super) fn mov_imm64(&mut self, rd: u32, val: i64) {
        let u = val as u64;
        let chunks = [
            (u & 0xFFFF) as u16,
            ((u >> 16) & 0xFFFF) as u16,
            ((u >> 32) & 0xFFFF) as u16,
            ((u >> 48) & 0xFFFF) as u16,
        ];
        let zero_cnt = chunks.iter().filter(|&&c| c == 0).count();
        let ffff_cnt = chunks.iter().filter(|&&c| c == 0xFFFF).count();

        if ffff_cnt > zero_cnt {
            let mut started = false;
            for (hw, &c) in chunks.iter().enumerate() {
                if c != 0xFFFF {
                    if !started {
                        self.movn(rd, !c, hw as u32);
                        started = true;
                    } else {
                        self.movk(rd, c, hw as u32);
                    }
                }
            }
            if !started {
                self.movn(rd, 0, 0);
            }
        } else {
            let mut started = false;
            for (hw, &c) in chunks.iter().enumerate() {
                if c != 0 {
                    if !started {
                        self.movz(rd, c, hw as u32);
                        started = true;
                    } else {
                        self.movk(rd, c, hw as u32);
                    }
                }
            }
            if !started {
                self.movz(rd, 0, 0);
            }
        }
    }

    pub(super) fn mov_reg(&mut self, rd: u32, rn: u32) {
        if rd == rn {
            return;
        }
        let w = 0xAA00_03E0 | ((rn & 31) << 16) | (rd & 31);
        self.emit(w, format!("mov x{}, x{}", rd, rn));
    }

    pub(super) fn mov_from_sp(&mut self, rd: u32) {
        let w = 0x9100_0000 | (SP << 5) | (rd & 31);
        self.emit(w, format!("mov x{}, sp", rd));
    }

    pub(super) fn mov_to_sp(&mut self, rn: u32) {
        let w = 0x9100_0000 | ((rn & 31) << 5) | SP;
        self.emit(w, format!("mov sp, x{}", rn));
    }

    pub(super) fn add_imm_sh(&mut self, rd: u32, rn: u32, imm12: u32, sh12: bool) {
        let w = 0x9100_0000
            | (u32::from(sh12) << 22)
            | ((imm12 & 0xFFF) << 10)
            | ((rn & 31) << 5)
            | (rd & 31);
        let dname = if rd == SP { "sp".to_string() } else { format!("x{}", rd) };
        let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
        if sh12 {
            self.emit(w, format!("add {}, {}, #{}, lsl #12", dname, nname, imm12));
        } else {
            self.emit(w, format!("add {}, {}, #{}", dname, nname, imm12));
        }
    }

    pub(super) fn add_imm(&mut self, rd: u32, rn: u32, imm12: u32) {
        self.add_imm_sh(rd, rn, imm12, false);
    }

    pub(super) fn sub_imm_sh(&mut self, rd: u32, rn: u32, imm12: u32, sh12: bool) {
        let w = 0xD100_0000
            | (u32::from(sh12) << 22)
            | ((imm12 & 0xFFF) << 10)
            | ((rn & 31) << 5)
            | (rd & 31);
        let dname = if rd == SP { "sp".to_string() } else { format!("x{}", rd) };
        let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
        if sh12 {
            self.emit(w, format!("sub {}, {}, #{}, lsl #12", dname, nname, imm12));
        } else {
            self.emit(w, format!("sub {}, {}, #{}", dname, nname, imm12));
        }
    }

    pub(super) fn sub_imm(&mut self, rd: u32, rn: u32, imm12: u32) {
        self.sub_imm_sh(rd, rn, imm12, false);
    }

    pub(super) fn sub_sp_reg(&mut self, rm: u32) {
        let w = 0xCB20_63FF | ((rm & 31) << 16);
        self.emit(w, format!("sub sp, sp, x{}", rm));
    }

    pub(super) fn add_sp_to_reg(&mut self, rd: u32, rm: u32) {
        let w = 0x8B20_63E0 | ((rm & 31) << 16) | (rd & 31);
        let dname = if rd == SP { "sp".to_string() } else { format!("x{}", rd) };
        self.emit(w, format!("add {}, sp, x{}", dname, rm));
    }

    pub(super) fn add_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        let w = 0x8B00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("add x{}, x{}, x{}", rd, rn, rm));
    }

    pub(super) fn add_shifted_reg(&mut self, rd: u32, rn: u32, rm: u32, shift_type: u32, amount: u32) {
        let s = amount & 63;
        let w = 0x8B00_0000
            | ((shift_type & 3) << 22)
            | ((rm & 31) << 16)
            | (s << 10)
            | ((rn & 31) << 5)
            | (rd & 31);
        let sname = match shift_type {
            SHIFT_LSR => "lsr",
            SHIFT_ASR => "asr",
            _ => "lsl",
        };
        self.emit(w, format!("add x{}, x{}, x{}, {} #{}", rd, rn, rm, sname, s));
    }

    pub(super) fn sub_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        let w = 0xCB00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("sub x{}, x{}, x{}", rd, rn, rm));
    }

    pub(super) fn sub_shifted_reg(&mut self, rd: u32, rn: u32, rm: u32, shift_type: u32, amount: u32) {
        let s = amount & 63;
        let w = 0xCB00_0000
            | ((shift_type & 3) << 22)
            | ((rm & 31) << 16)
            | (s << 10)
            | ((rn & 31) << 5)
            | (rd & 31);
        let sname = match shift_type {
            SHIFT_LSR => "lsr",
            SHIFT_ASR => "asr",
            _ => "lsl",
        };
        self.emit(w, format!("sub x{}, x{}, x{}, {} #{}", rd, rn, rm, sname, s));
    }

    pub(super) fn mul_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        let w = 0x9B00_7C00 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("mul x{}, x{}, x{}", rd, rn, rm));
    }

    pub(super) fn madd_reg(&mut self, rd: u32, rn: u32, rm: u32, ra: u32) {
        let w = 0x9B00_0000
            | ((rm & 31) << 16)
            | ((ra & 31) << 10)
            | ((rn & 31) << 5)
            | (rd & 31);
        self.emit(w, format!("madd x{}, x{}, x{}, x{}", rd, rn, rm, ra));
    }

    pub(super) fn msub_reg(&mut self, rd: u32, rn: u32, rm: u32, ra: u32) {
        let w = 0x9B00_8000
            | ((rm & 31) << 16)
            | ((ra & 31) << 10)
            | ((rn & 31) << 5)
            | (rd & 31);
        self.emit(w, format!("msub x{}, x{}, x{}, x{}", rd, rn, rm, ra));
    }

    pub(super) fn sdiv_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        let w = 0x9AC0_0C00 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("sdiv x{}, x{}, x{}", rd, rn, rm));
    }

    pub(super) fn udiv_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        let w = 0x9AC0_0800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("udiv x{}, x{}, x{}", rd, rn, rm));
    }

    pub(super) fn neg_reg(&mut self, rd: u32, rm: u32) {
        let w = 0xCB00_03E0 | ((rm & 31) << 16) | (rd & 31);
        self.emit(w, format!("neg x{}, x{}", rd, rm));
    }

    pub(super) fn rbit_reg(&mut self, rd: u32, rn: u32) {
        let w = 0xDAC0_0000 | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("rbit x{}, x{}", rd, rn));
    }

    pub(super) fn clz_reg(&mut self, rd: u32, rn: u32) {
        let w = 0xDAC0_1000 | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("clz x{}, x{}", rd, rn));
    }

    pub(super) fn and_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        let w = 0x8A00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("and x{}, x{}, x{}", rd, rn, rm));
    }

    pub(super) fn orr_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        let w = 0xAA00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("orr x{}, x{}, x{}", rd, rn, rm));
    }

    pub(super) fn orr_imm64(&mut self, rd: u32, rn: u32, immr: u32, imms: u32, val: u64) {
        // ORR Xd, Xn, #imm (64-bit logical immediate, N=1)
        let w = 0xB240_0000
            | ((immr & 63) << 16)
            | ((imms & 63) << 10)
            | ((rn & 31) << 5)
            | (rd & 31);
        self.emit(w, format!("orr x{}, x{}, #0x{:x}", rd, rn, val));
    }

    pub(super) fn orr_shifted_reg(
        &mut self,
        rd: u32,
        rn: u32,
        rm: u32,
        shift_type: u32,
        amount: u32,
    ) {
        let w = 0xAA00_0000
            | ((shift_type & 3) << 22)
            | ((rm & 31) << 16)
            | ((amount & 63) << 10)
            | ((rn & 31) << 5)
            | (rd & 31);
        let sname = match shift_type & 3 {
            SHIFT_LSR => "lsr",
            SHIFT_ASR => "asr",
            _ => "lsl",
        };
        self.emit(w, format!("orr x{}, x{}, x{}, {} #{}", rd, rn, rm, sname, amount & 63));
    }

    pub(super) fn eor_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        let w = 0xCA00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("eor x{}, x{}, x{}", rd, rn, rm));
    }

    pub(super) fn tst_bit(&mut self, rn: u32, bit: u32) {
        // ANDS XZR, Xn, #(1 << bit)  (N=1, imms=0, immr=(64-bit)&63)
        let immr = (64 - (bit & 63)) & 63;
        let w = 0xF240_001F | (immr << 16) | ((rn & 31) << 5);
        self.emit(w, format!("tst x{}, #0x{:x}", rn, 1u64 << (bit & 63)));
    }

    pub(super) fn lslv_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        let w = 0x9AC0_2000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("lsl x{}, x{}, x{}", rd, rn, rm));
    }

    pub(super) fn lsrv_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        let w = 0x9AC0_2400 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("lsr x{}, x{}, x{}", rd, rn, rm));
    }

    pub(super) fn asrv_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        let w = 0x9AC0_2800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("asr x{}, x{}, x{}", rd, rn, rm));
    }

    pub(super) fn lsl_imm(&mut self, rd: u32, rn: u32, shift: u32) {
        let s = shift & 63;
        if s == 0 {
            self.mov_reg(rd, rn);
            return;
        }
        let immr = (64 - s) & 63;
        let imms = 63 - s;
        let w = 0xD340_0000 | (immr << 16) | (imms << 10) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("lsl x{}, x{}, #{}", rd, rn, s));
    }

    pub(super) fn lsr_imm(&mut self, rd: u32, rn: u32, shift: u32) {
        let s = shift & 63;
        if s == 0 {
            self.mov_reg(rd, rn);
            return;
        }
        let w = 0xD340_FC00 | (s << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("lsr x{}, x{}, #{}", rd, rn, s));
    }

    pub(super) fn asr_imm(&mut self, rd: u32, rn: u32, shift: u32) {
        let s = shift & 63;
        if s == 0 {
            self.mov_reg(rd, rn);
            return;
        }
        let w = 0x9340_FC00 | (s << 16) | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("asr x{}, x{}, #{}", rd, rn, s));
    }

    pub(super) fn cmp_reg(&mut self, rn: u32, rm: u32) {
        let w = 0xEB00_001F | ((rm & 31) << 16) | ((rn & 31) << 5);
        self.emit(w, format!("cmp x{}, x{}", rn, rm));
    }

    pub(super) fn cmp_imm_sh(&mut self, rn: u32, imm12: u32, sh12: bool) {
        let w = 0xF100_001F
            | (u32::from(sh12) << 22)
            | ((imm12 & 0xFFF) << 10)
            | ((rn & 31) << 5);
        if sh12 {
            self.emit(w, format!("cmp x{}, #{}, lsl #12", rn, imm12));
        } else {
            self.emit(w, format!("cmp x{}, #{}", rn, imm12));
        }
    }

    pub(super) fn cmp_imm(&mut self, rn: u32, imm12: u32) {
        self.cmp_imm_sh(rn, imm12, false);
    }

    pub(super) fn cmn_imm_sh(&mut self, rn: u32, imm12: u32, sh12: bool) {
        let w = 0xB100_001F
            | (u32::from(sh12) << 22)
            | ((imm12 & 0xFFF) << 10)
            | ((rn & 31) << 5);
        if sh12 {
            self.emit(w, format!("cmn x{}, #{}, lsl #12", rn, imm12));
        } else {
            self.emit(w, format!("cmn x{}, #{}", rn, imm12));
        }
    }

    pub(super) fn cset(&mut self, rd: u32, cond: u32) {
        let w = 0x9A9F_07E0 | (((cond ^ 1) & 0xF) << 12) | (rd & 31);
        self.emit(w, format!("cset x{}, {}", rd, cond_name(cond)));
    }

    pub(super) fn csel(&mut self, rd: u32, rn: u32, rm: u32, cond: u32) {
        let w = 0x9A80_0000
            | ((rm & 31) << 16)
            | ((cond & 0xF) << 12)
            | ((rn & 31) << 5)
            | (rd & 31);
        self.emit(w, format!("csel x{}, x{}, x{}, {}", rd, rn, rm, cond_name(cond)));
    }

    pub(super) fn csinc(&mut self, rd: u32, rn: u32, rm: u32, cond: u32) {
        // Rd = cond ? Rn : (Rm + 1)
        let w = 0x9A80_0400
            | ((rm & 31) << 16)
            | ((cond & 0xF) << 12)
            | ((rn & 31) << 5)
            | (rd & 31);
        self.emit(w, format!("csinc x{}, x{}, x{}, {}", rd, rn, rm, cond_name(cond)));
    }

    pub(super) fn stp_fp_lr_pre(&mut self) {
        self.emit(0xA9BF_7BFD, "stp x29, x30, [sp, #-16]!");
    }

    pub(super) fn ldp_fp_lr_post(&mut self) {
        self.emit(0xA8C1_7BFD, "ldp x29, x30, [sp], #16");
    }

    pub(super) fn stp_pair_pre(&mut self, rt1: u32, rt2: u32) {
        let imm7 = ((-2i32) as u32) & 0x7F;
        let w = 0xA980_0000 | (imm7 << 15) | ((rt2 & 31) << 10) | (SP << 5) | (rt1 & 31);
        self.emit(w, format!("stp x{}, x{}, [sp, #-16]!", rt1, rt2));
    }

    pub(super) fn ldp_pair_post(&mut self, rt1: u32, rt2: u32) {
        let imm7 = 2u32 & 0x7F;
        let w = 0xA8C0_0000 | (imm7 << 15) | ((rt2 & 31) << 10) | (SP << 5) | (rt1 & 31);
        self.emit(w, format!("ldp x{}, x{}, [sp], #16", rt1, rt2));
    }

    pub(super) fn str_pre16(&mut self, rt: u32) {
        let w = 0xF81F_0FE0 | (rt & 31);
        self.emit(w, format!("str x{}, [sp, #-16]!", rt));
    }

    pub(super) fn ldr_post16(&mut self, rt: u32) {
        let w = 0xF841_07E0 | (rt & 31);
        self.emit(w, format!("ldr x{}, [sp], #16", rt));
    }

    pub(super) fn ldr_uoff(&mut self, rt: u32, rn: u32, slot_idx: usize) {
        if slot_idx < 4096 {
            let w = 0xF940_0000 | (((slot_idx as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31);
            let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
            self.emit(w, format!("ldr x{}, [{}, #{}]", rt, nname, slot_idx * 8));
        } else {
            self.mov_imm64(R15, (slot_idx * 8) as i64);
            if rn == SP {
                self.add_sp_to_reg(R15, R15);
            } else {
                self.add_reg(R15, rn, R15);
            }
            let w = 0xF940_0000 | (R15 << 5) | (rt & 31);
            self.emit(w, format!("ldr x{}, [x15]", rt));
        }
    }

    pub(super) fn str_uoff(&mut self, rt: u32, rn: u32, slot_idx: usize) {
        if slot_idx < 4096 {
            let w = 0xF900_0000 | (((slot_idx as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31);
            let tname = if rt == XZR { "xzr".to_string() } else { format!("x{}", rt) };
            let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
            self.emit(w, format!("str {}, [{}, #{}]", tname, nname, slot_idx * 8));
        } else {
            self.mov_imm64(R15, (slot_idx * 8) as i64);
            if rn == SP {
                self.add_sp_to_reg(R15, R15);
            } else {
                self.add_reg(R15, rn, R15);
            }
            let w = 0xF900_0000 | (R15 << 5) | (rt & 31);
            self.emit(w, format!("str x{}, [x15]", rt));
        }
    }

    pub(super) fn strb_zero(&mut self, rt: u32, rn: u32) {
        let w = 0x3900_0000 | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("strb w{}, [x{}]", rt, rn));
    }

    pub(super) fn ldrb_imm(&mut self, rt: u32, rn: u32, imm12: u32) {
        let w = 0x3940_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31);
        let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
        self.emit(w, format!("ldrb w{}, [{}, #{}]", rt, nname, imm12));
    }

    pub(super) fn strb_imm(&mut self, rt: u32, rn: u32, imm12: u32) {
        let w = 0x3900_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31);
        let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
        self.emit(w, format!("strb w{}, [{}, #{}]", rt, nname, imm12));
    }

    pub(super) fn ldrsb_imm(&mut self, rt: u32, rn: u32, imm12: u32) {
        let w = 0x3980_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31);
        let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
        self.emit(w, format!("ldrsb x{}, [{}, #{}]", rt, nname, imm12));
    }

    pub(super) fn ldrsb_reg_off(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0x38A0_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("ldrsb x{}, [x{}, x{}]", rt, rn, rm));
    }

    pub(super) fn ldrb_reg_off(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0x3860_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("ldrb w{}, [x{}, x{}]", rt, rn, rm));
    }

    pub(super) fn strb_reg_off(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0x3820_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("strb w{}, [x{}, x{}]", rt, rn, rm));
    }

    pub(super) fn ldr_reg_off(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0xF860_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("ldr x{}, [x{}, x{}]", rt, rn, rm));
    }

    pub(super) fn str_reg_off(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0xF820_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("str x{}, [x{}, x{}]", rt, rn, rm));
    }

    pub(super) fn ldr_reg_lsl3(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0xF860_7800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("ldr x{}, [x{}, x{}, lsl #3]", rt, rn, rm));
    }

    // ---- u16 / u32 / i16 / i32 memory load/store & width extension encoders ----

    pub(super) fn ldrh_imm(&mut self, rt: u32, rn: u32, slot2: u32) {
        let w = 0x7940_0000 | ((slot2 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31);
        let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
        self.emit(w, format!("ldrh w{}, [{}, #{}]", rt, nname, slot2 * 2));
    }

    pub(super) fn strh_imm(&mut self, rt: u32, rn: u32, slot2: u32) {
        let w = 0x7900_0000 | ((slot2 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31);
        let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
        self.emit(w, format!("strh w{}, [{}, #{}]", rt, nname, slot2 * 2));
    }

    pub(super) fn ldrsh_imm(&mut self, rt: u32, rn: u32, slot2: u32) {
        let w = 0x7980_0000 | ((slot2 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31);
        let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
        self.emit(w, format!("ldrsh x{}, [{}, #{}]", rt, nname, slot2 * 2));
    }

    pub(super) fn ldrsh_reg_off(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0x78A0_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("ldrsh x{}, [x{}, x{}]", rt, rn, rm));
    }

    pub(super) fn ldrh_reg_off(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0x7860_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("ldrh w{}, [x{}, x{}]", rt, rn, rm));
    }

    pub(super) fn strh_reg_off(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0x7820_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("strh w{}, [x{}, x{}]", rt, rn, rm));
    }

    pub(super) fn ldrw_imm(&mut self, rt: u32, rn: u32, slot4: u32) {
        let w = 0xB940_0000 | ((slot4 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31);
        let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
        self.emit(w, format!("ldr w{}, [{}, #{}]", rt, nname, slot4 * 4));
    }

    pub(super) fn strw_imm(&mut self, rt: u32, rn: u32, slot4: u32) {
        let w = 0xB900_0000 | ((slot4 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31);
        let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
        self.emit(w, format!("str w{}, [{}, #{}]", rt, nname, slot4 * 4));
    }

    pub(super) fn ldrsw_imm(&mut self, rt: u32, rn: u32, slot4: u32) {
        let w = 0xB980_0000 | ((slot4 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31);
        let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
        self.emit(w, format!("ldrsw x{}, [{}, #{}]", rt, nname, slot4 * 4));
    }

    pub(super) fn ldrsw_reg_off(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0xB8A0_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("ldrsw x{}, [x{}, x{}]", rt, rn, rm));
    }

    pub(super) fn ldrw_reg_off(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0xB860_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("ldr w{}, [x{}, x{}]", rt, rn, rm));
    }

    pub(super) fn strw_reg_off(&mut self, rt: u32, rn: u32, rm: u32) {
        let w = 0xB820_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("str w{}, [x{}, x{}]", rt, rn, rm));
    }

    pub(super) fn sxtb_x(&mut self, rd: u32, rn: u32) {
        let w = 0x9340_1C00 | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("sxtb x{}, w{}", rd, rn));
    }

    pub(super) fn sxth_x(&mut self, rd: u32, rn: u32) {
        let w = 0x9340_3C00 | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("sxth x{}, w{}", rd, rn));
    }

    pub(super) fn sxtw_x(&mut self, rd: u32, rn: u32) {
        let w = 0x9340_7C00 | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("sxtw x{}, w{}", rd, rn));
    }

    pub(super) fn sxtb_w(&mut self, rd: u32, rn: u32) {
        let w = 0x1300_1C00 | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("sxtb w{}, w{}", rd, rn));
    }

    pub(super) fn sxth_w(&mut self, rd: u32, rn: u32) {
        let w = 0x1300_3C00 | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("sxth w{}, w{}", rd, rn));
    }

    pub(super) fn uxtb_w(&mut self, rd: u32, rn: u32) {
        let w = 0x5300_1C00 | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("uxtb w{}, w{}", rd, rn));
    }

    pub(super) fn uxth_w(&mut self, rd: u32, rn: u32) {
        let w = 0x5300_3C00 | ((rn & 31) << 5) | (rd & 31);
        self.emit(w, format!("uxth w{}, w{}", rd, rn));
    }

    pub(super) fn mov_w_reg(&mut self, rd: u32, rm: u32) {
        let w = 0x2A00_03E0 | ((rm & 31) << 16) | (rd & 31);
        self.emit(w, format!("mov w{}, w{}", rd, rm));
    }

    // ---- ARM64 Scalar IEEE-754 f32 encoders ----

    pub(super) fn fmov_s_reg(&mut self, vd: u32, vn: u32) {
        if vd == vn {
            return;
        }
        let w = 0x1E20_4000 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fmov s{}, s{}", vd, vn));
    }

    pub(super) fn fmov_s_w(&mut self, vd: u32, rn: u32) {
        let w = 0x1E27_0000 | ((rn & 31) << 5) | (vd & 31);
        let nname = if rn == XZR { "wzr".to_string() } else { format!("w{}", rn) };
        self.emit(w, format!("fmov s{}, {}", vd, nname));
    }

    pub(super) fn fmov_w_s(&mut self, rd: u32, vn: u32) {
        let w = 0x1E26_0000 | ((vn & 31) << 5) | (rd & 31);
        self.emit(w, format!("fmov w{}, s{}", rd, vn));
    }

    pub(super) fn fadd_s(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E20_2800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fadd s{}, s{}, s{}", vd, vn, vm));
    }

    pub(super) fn fsub_s(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E20_3800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fsub s{}, s{}, s{}", vd, vn, vm));
    }

    pub(super) fn fmul_s(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E20_0800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fmul s{}, s{}, s{}", vd, vn, vm));
    }

    pub(super) fn fdiv_s(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E20_1800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fdiv s{}, s{}, s{}", vd, vn, vm));
    }

    pub(super) fn fmaxnm_s(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E20_6800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fmaxnm s{}, s{}, s{}", vd, vn, vm));
    }

    pub(super) fn fminnm_s(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E20_7800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fminnm s{}, s{}, s{}", vd, vn, vm));
    }

    pub(super) fn fneg_s(&mut self, vd: u32, vn: u32) {
        let w = 0x1E21_4000 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fneg s{}, s{}", vd, vn));
    }

    pub(super) fn fabs_s(&mut self, vd: u32, vn: u32) {
        let w = 0x1E20_C000 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fabs s{}, s{}", vd, vn));
    }

    pub(super) fn fsqrt_s(&mut self, vd: u32, vn: u32) {
        let w = 0x1E21_C000 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fsqrt s{}, s{}", vd, vn));
    }

    pub(super) fn fmadd_s(&mut self, vd: u32, vn: u32, vm: u32, va: u32) {
        let w = 0x1F00_0000 | ((vm & 31) << 16) | ((va & 31) << 10) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fmadd s{}, s{}, s{}, s{}", vd, vn, vm, va));
    }

    pub(super) fn fcmp_s(&mut self, vn: u32, vm: u32) {
        let w = 0x1E20_2000 | ((vm & 31) << 16) | ((vn & 31) << 5);
        self.emit(w, format!("fcmp s{}, s{}", vn, vm));
    }

    pub(super) fn fcmp_s_zero(&mut self, vn: u32) {
        let w = 0x1E20_2008 | ((vn & 31) << 5);
        self.emit(w, format!("fcmp s{}, #0.0", vn));
    }

    pub(super) fn fmov_s_imm8(&mut self, vd: u32, imm8: u8) {
        let w = 0x1E20_1000 | ((imm8 as u32) << 13) | (vd & 31);
        self.emit(w, format!("fmov s{}, #0x{:02x}", vd, imm8));
    }

    pub(super) fn ldr_s_literal(&mut self, vt: u32, target_label: String) {
        let idx = self.words.len();
        self.emit(0x1C00_0000 | (vt & 31), format!("ldr s{}, {}", vt, target_label));
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label,
            kind: FixupKind::LdrS19(vt),
        });
    }

    pub(super) fn emit_f32_const(&mut self, vd: u32, bits: u32) {
        if bits == 0 {
            self.fmov_s_w(vd, XZR);
        } else if let Some(imm8) = encode_fmov_s_imm8(bits) {
            self.fmov_s_imm8(vd, imm8);
        } else if self.words.len() < 200_000 {
            let lbl = if let Some(existing) = self.f32_lit_map.get(&bits) {
                existing.clone()
            } else {
                let id = self.f32_lits.len();
                let name = format!("__f32_lit_{}", id);
                self.f32_lits.push(bits);
                self.f32_lit_map.insert(bits, name.clone());
                name
            };
            self.ldr_s_literal(vd, lbl);
        } else {
            self.mov_imm64(R9, bits as i64);
            self.fmov_s_w(vd, R9);
        }
    }

    pub(super) fn fcsel_s(&mut self, vd: u32, vn: u32, vm: u32, cond: u32) {
        let w = 0x1E20_0C00
            | ((vm & 31) << 16)
            | ((cond & 0xF) << 12)
            | ((vn & 31) << 5)
            | (vd & 31);
        self.emit(w, format!("fcsel s{}, s{}, s{}, {}", vd, vn, vm, cond_name(cond)));
    }

    pub(super) fn fcvt_s_d(&mut self, vd: u32, vn: u32) {
        let w = 0x1E62_4000 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fcvt s{}, d{}", vd, vn));
    }

    pub(super) fn fcvt_d_s(&mut self, vd: u32, vn: u32) {
        let w = 0x1E22_C000 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fcvt d{}, s{}", vd, vn));
    }

    pub(super) fn scvtf_s_x(&mut self, vd: u32, rn: u32) {
        let w = 0x9E22_0000 | ((rn & 31) << 5) | (vd & 31);
        self.emit(w, format!("scvtf s{}, x{}", vd, rn));
    }

    pub(super) fn fcvtzs_x_s(&mut self, rd: u32, vn: u32) {
        let w = 0x9E38_0000 | ((vn & 31) << 5) | (rd & 31);
        self.emit(w, format!("fcvtzs x{}, s{}", rd, vn));
    }

    pub(super) fn ldr_s_uoff(&mut self, vt: u32, rn: u32, slot4: usize) {
        if slot4 < 4096 {
            let w = 0xBD40_0000 | (((slot4 as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (vt & 31);
            let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
            self.emit(w, format!("ldr s{}, [{}, #{}]", vt, nname, slot4 * 4));
        } else {
            self.mov_imm64(R15, (slot4 * 4) as i64);
            if rn == SP {
                self.add_sp_to_reg(R15, R15);
            } else {
                self.add_reg(R15, rn, R15);
            }
            let w = 0xBD40_0000 | (R15 << 5) | (vt & 31);
            self.emit(w, format!("ldr s{}, [x15]", vt));
        }
    }

    pub(super) fn str_s_uoff(&mut self, vt: u32, rn: u32, slot4: usize) {
        if slot4 < 4096 {
            let w = 0xBD00_0000 | (((slot4 as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (vt & 31);
            let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
            self.emit(w, format!("str s{}, [{}, #{}]", vt, nname, slot4 * 4));
        } else {
            self.mov_imm64(R15, (slot4 * 4) as i64);
            if rn == SP {
                self.add_sp_to_reg(R15, R15);
            } else {
                self.add_reg(R15, rn, R15);
            }
            let w = 0xBD00_0000 | (R15 << 5) | (vt & 31);
            self.emit(w, format!("str s{}, [x15]", vt));
        }
    }

    pub(super) fn ldr_s_reg_off(&mut self, vt: u32, rn: u32, rm: u32) {
        let w = 0xBC60_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (vt & 31);
        self.emit(w, format!("ldr s{}, [x{}, x{}]", vt, rn, rm));
    }

    pub(super) fn str_s_reg_off(&mut self, vt: u32, rn: u32, rm: u32) {
        let w = 0xBC20_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (vt & 31);
        self.emit(w, format!("str s{}, [x{}, x{}]", vt, rn, rm));
    }

    // ---- ARM64 Scalar IEEE-754 f64 encoders ----

    pub(super) fn fmov_d_reg(&mut self, vd: u32, vn: u32) {
        if vd == vn {
            return;
        }
        let w = 0x1E60_4000 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fmov d{}, d{}", vd, vn));
    }

    pub(super) fn fmov_d_x(&mut self, vd: u32, rn: u32) {
        let w = 0x9E67_0000 | ((rn & 31) << 5) | (vd & 31);
        let nname = if rn == XZR { "xzr".to_string() } else { format!("x{}", rn) };
        self.emit(w, format!("fmov d{}, {}", vd, nname));
    }

    pub(super) fn fadd_d(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E60_2800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fadd d{}, d{}, d{}", vd, vn, vm));
    }

    pub(super) fn fsub_d(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E60_3800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fsub d{}, d{}, d{}", vd, vn, vm));
    }

    pub(super) fn fmul_d(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E60_0800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fmul d{}, d{}, d{}", vd, vn, vm));
    }

    pub(super) fn fdiv_d(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E60_1800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fdiv d{}, d{}, d{}", vd, vn, vm));
    }

    pub(super) fn fmaxnm_d(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E60_6800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fmaxnm d{}, d{}, d{}", vd, vn, vm));
    }

    pub(super) fn fminnm_d(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x1E60_7800 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fminnm d{}, d{}, d{}", vd, vn, vm));
    }

    pub(super) fn fneg_d(&mut self, vd: u32, vn: u32) {
        let w = 0x1E61_4000 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fneg d{}, d{}", vd, vn));
    }

    pub(super) fn fabs_d(&mut self, vd: u32, vn: u32) {
        let w = 0x1E60_C000 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fabs d{}, d{}", vd, vn));
    }

    pub(super) fn fsqrt_d(&mut self, vd: u32, vn: u32) {
        let w = 0x1E61_C000 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fsqrt d{}, d{}", vd, vn));
    }

    pub(super) fn fmadd_d(&mut self, vd: u32, vn: u32, vm: u32, va: u32) {
        let w = 0x1F40_0000 | ((vm & 31) << 16) | ((va & 31) << 10) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("fmadd d{}, d{}, d{}, d{}", vd, vn, vm, va));
    }

    pub(super) fn fcmp_d(&mut self, vn: u32, vm: u32) {
        let w = 0x1E60_2000 | ((vm & 31) << 16) | ((vn & 31) << 5);
        self.emit(w, format!("fcmp d{}, d{}", vn, vm));
    }

    pub(super) fn fcmp_d_zero(&mut self, vn: u32) {
        let w = 0x1E60_2008 | ((vn & 31) << 5);
        self.emit(w, format!("fcmp d{}, #0.0", vn));
    }

    pub(super) fn fccmp_d(&mut self, vn: u32, vm: u32, nzcv: u32, cond: u32) {
        let w = 0x1E60_0400
            | ((vm & 31) << 16)
            | ((cond & 15) << 12)
            | ((vn & 31) << 5)
            | (nzcv & 15);
        self.emit(w, format!("fccmp d{}, d{}, #{}, {}", vn, vm, nzcv & 15, cond_name(cond)));
    }

    pub(super) fn fmov_d_imm8(&mut self, vd: u32, imm8: u8) {
        let w = 0x1E60_1000 | ((imm8 as u32) << 13) | (vd & 31);
        self.emit(w, format!("fmov d{}, #0x{:02x}", vd, imm8));
    }

    pub(super) fn ldr_d_literal(&mut self, vt: u32, target_label: String) {
        let idx = self.words.len();
        self.emit(0x5C00_0000 | (vt & 31), format!("ldr d{}, {}", vt, target_label));
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label,
            kind: FixupKind::LdrD19(vt),
        });
    }

    pub(super) fn emit_f64_const(&mut self, vd: u32, bits: u64) {
        if bits == 0 {
            self.fmov_d_x(vd, XZR);
        } else if let Some(imm8) = encode_fmov_d_imm8(bits) {
            self.fmov_d_imm8(vd, imm8);
        } else if self.words.len() < 200_000 {
            let lbl = if let Some(existing) = self.f64_lit_map.get(&bits) {
                existing.clone()
            } else {
                let id = self.f64_lits.len();
                let name = format!("__f64_lit_{}", id);
                self.f64_lits.push(bits);
                self.f64_lit_map.insert(bits, name.clone());
                name
            };
            self.ldr_d_literal(vd, lbl);
        } else {
            self.mov_imm64(R9, bits as i64);
            self.fmov_d_x(vd, R9);
        }
    }

    pub(super) fn fcsel_d(&mut self, vd: u32, vn: u32, vm: u32, cond: u32) {
        let w = 0x1E60_0C00
            | ((vm & 31) << 16)
            | ((cond & 0xF) << 12)
            | ((vn & 31) << 5)
            | (vd & 31);
        self.emit(w, format!("fcsel d{}, d{}, d{}, {}", vd, vn, vm, cond_name(cond)));
    }

    pub(super) fn scvtf_d_x(&mut self, vd: u32, rn: u32) {
        let w = 0x9E62_0000 | ((rn & 31) << 5) | (vd & 31);
        self.emit(w, format!("scvtf d{}, x{}", vd, rn));
    }

    pub(super) fn fcvtzs_x_d(&mut self, rd: u32, vn: u32) {
        let w = 0x9E78_0000 | ((vn & 31) << 5) | (rd & 31);
        self.emit(w, format!("fcvtzs x{}, d{}", rd, vn));
    }

    pub(super) fn ldr_d_uoff(&mut self, vt: u32, rn: u32, slot8: usize) {
        if slot8 < 4096 {
            let w = 0xFD40_0000 | (((slot8 as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (vt & 31);
            let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
            self.emit(w, format!("ldr d{}, [{}, #{}]", vt, nname, slot8 * 8));
        } else {
            self.mov_imm64(R15, (slot8 * 8) as i64);
            if rn == SP {
                self.add_sp_to_reg(R15, R15);
            } else {
                self.add_reg(R15, rn, R15);
            }
            let w = 0xFD40_0000 | (R15 << 5) | (vt & 31);
            self.emit(w, format!("ldr d{}, [x15]", vt));
        }
    }

    pub(super) fn str_d_uoff(&mut self, vt: u32, rn: u32, slot8: usize) {
        if slot8 < 4096 {
            let w = 0xFD00_0000 | (((slot8 as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (vt & 31);
            let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
            self.emit(w, format!("str d{}, [{}, #{}]", vt, nname, slot8 * 8));
        } else {
            self.mov_imm64(R15, (slot8 * 8) as i64);
            if rn == SP {
                self.add_sp_to_reg(R15, R15);
            } else {
                self.add_reg(R15, rn, R15);
            }
            let w = 0xFD00_0000 | (R15 << 5) | (vt & 31);
            self.emit(w, format!("str d{}, [x15]", vt));
        }
    }

    pub(super) fn ldr_d_reg_off(&mut self, vt: u32, rn: u32, rm: u32) {
        let w = 0xFC60_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (vt & 31);
        self.emit(w, format!("ldr d{}, [x{}, x{}]", vt, rn, rm));
    }

    pub(super) fn str_d_reg_off(&mut self, vt: u32, rn: u32, rm: u32) {
        let w = 0xFC20_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (vt & 31);
        self.emit(w, format!("str d{}, [x{}, x{}]", vt, rn, rm));
    }

    pub(super) fn blr(&mut self, rn: u32) {
        let w = 0xD63F_0000 | ((rn & 31) << 5);
        self.emit(w, format!("blr x{}", rn));
    }

    pub(super) fn br(&mut self, rn: u32) {
        let w = 0xD61F_0000 | ((rn & 31) << 5);
        self.emit(w, format!("br x{}", rn));
    }

    // ---- ARM64 Hardware Atomic (LDAR / STLR / LSE LDADDAL / SWPAL / CASAL / DMB ISH) ----

    pub(super) fn ldar_x(&mut self, rt: u32, rn: u32) {
        let w = 0xC8DF_FC00 | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("ldar x{}, [x{}]", rt, rn));
    }

    pub(super) fn stlr_x(&mut self, rt: u32, rn: u32) {
        let w = 0xC89F_FC00 | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("stlr x{}, [x{}]", rt, rn));
    }

    pub(super) fn ldaddal_x(&mut self, rs: u32, rt: u32, rn: u32) {
        let w = 0xF8E0_0000 | ((rs & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("ldaddal x{}, x{}, [x{}]", rs, rt, rn));
    }

    pub(super) fn swpal_x(&mut self, rs: u32, rt: u32, rn: u32) {
        let w = 0xF8E0_8000 | ((rs & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("swpal x{}, x{}, [x{}]", rs, rt, rn));
    }

    pub(super) fn casal_x(&mut self, rs: u32, rt: u32, rn: u32) {
        let w = 0xC8E0_FC00 | ((rs & 31) << 16) | ((rn & 31) << 5) | (rt & 31);
        self.emit(w, format!("casal x{}, x{}, [x{}]", rs, rt, rn));
    }

    pub(super) fn dmb_ish(&mut self) {
        self.emit(0xD503_3BBF, "dmb ish");
    }

    pub(super) fn nop(&mut self) {
        self.emit(0xD503_201F, "nop");
    }

    pub(super) fn align_16(&mut self) {
        while self.byte_pos() % 16 != 0 {
            self.nop();
        }
    }

    // ---- ARM64 NEON 128-bit SIMD encoders ----

    pub(super) fn ldr_q_uoff(&mut self, vt: u32, rn: u32, slot16: usize) {
        if slot16 < 4096 {
            let w = 0x3DC0_0000 | (((slot16 as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (vt & 31);
            let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
            self.emit(w, format!("ldr q{}, [{}, #{}]", vt, nname, slot16 * 16));
        } else {
            self.mov_imm64(R15, (slot16 * 16) as i64);
            if rn == SP {
                self.add_sp_to_reg(R15, R15);
            } else {
                self.add_reg(R15, rn, R15);
            }
            let w = 0x3DC0_0000 | (R15 << 5) | (vt & 31);
            self.emit(w, format!("ldr q{}, [x15]", vt));
        }
    }

    pub(super) fn str_q_uoff(&mut self, vt: u32, rn: u32, slot16: usize) {
        if slot16 < 4096 {
            let w = 0x3D80_0000 | (((slot16 as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (vt & 31);
            let nname = if rn == SP { "sp".to_string() } else { format!("x{}", rn) };
            self.emit(w, format!("str q{}, [{}, #{}]", vt, nname, slot16 * 16));
        } else {
            self.mov_imm64(R15, (slot16 * 16) as i64);
            if rn == SP {
                self.add_sp_to_reg(R15, R15);
            } else {
                self.add_reg(R15, rn, R15);
            }
            let w = 0x3D80_0000 | (R15 << 5) | (vt & 31);
            self.emit(w, format!("str q{}, [x15]", vt));
        }
    }

    pub(super) fn ldr_q_reg_off(&mut self, vt: u32, rn: u32, rm: u32) {
        let w = 0x3CE0_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (vt & 31);
        self.emit(w, format!("ldr q{}, [x{}, x{}]", vt, rn, rm));
    }

    pub(super) fn str_q_reg_off(&mut self, vt: u32, rn: u32, rm: u32) {
        let w = 0x3CA0_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (vt & 31);
        self.emit(w, format!("str q{}, [x{}, x{}]", vt, rn, rm));
    }

    pub(super) fn ldp_q_off(&mut self, vt1: u32, vt2: u32, rn: u32, slot16: i32) {
        let imm7 = (slot16 as u32) & 0x7F;
        let w = 0xAD40_0000 | (imm7 << 15) | ((vt2 & 31) << 10) | ((rn & 31) << 5) | (vt1 & 31);
        self.emit(w, format!("ldp q{}, q{}, [x{}, #{}]", vt1, vt2, rn, slot16 * 16));
    }

    pub(super) fn stp_q_off(&mut self, vt1: u32, vt2: u32, rn: u32, slot16: i32) {
        let imm7 = (slot16 as u32) & 0x7F;
        let w = 0xAD00_0000 | (imm7 << 15) | ((vt2 & 31) << 10) | ((rn & 31) << 5) | (vt1 & 31);
        self.emit(w, format!("stp q{}, q{}, [x{}, #{}]", vt1, vt2, rn, slot16 * 16));
    }

    pub(super) fn stp_q_pair_pre(&mut self, vt1: u32, vt2: u32) {
        let imm7 = ((-2i32) as u32) & 0x7F;
        let w = 0xAD80_0000 | (imm7 << 15) | ((vt2 & 31) << 10) | (SP << 5) | (vt1 & 31);
        self.emit(w, format!("stp q{}, q{}, [sp, #-32]!", vt1, vt2));
    }

    pub(super) fn ldp_q_pair_post(&mut self, vt1: u32, vt2: u32) {
        let imm7 = 2u32 & 0x7F;
        let w = 0xACC0_0000 | (imm7 << 15) | ((vt2 & 31) << 10) | (SP << 5) | (vt1 & 31);
        self.emit(w, format!("ldp q{}, q{}, [sp], #32", vt1, vt2));
    }

    pub(super) fn str_q_pre16(&mut self, vt: u32) {
        let imm9 = ((-16i32) as u32) & 0x1FF;
        let w = 0x3C80_0C00 | (imm9 << 12) | (SP << 5) | (vt & 31);
        self.emit(w, format!("str q{}, [sp, #-16]!", vt));
    }

    pub(super) fn ldr_q_post16(&mut self, vt: u32) {
        let imm9 = 16u32 & 0x1FF;
        let w = 0x3CC0_0400 | (imm9 << 12) | (SP << 5) | (vt & 31);
        self.emit(w, format!("ldr q{}, [sp], #16", vt));
    }

    pub(super) fn vmov_reg(&mut self, vd: u32, vn: u32) {
        if vd == vn {
            return;
        }
        let w = 0x4EA0_1C00 | ((vn & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("mov v{}.16b, v{}.16b", vd, vn));
    }

    pub(super) fn vmovi_zero(&mut self, vd: u32) {
        let w = 0x4F00_E400 | (vd & 31);
        self.emit(w, format!("movi v{}.16b, #0", vd));
    }

    pub(super) fn vdup_16b(&mut self, vd: u32, rn: u32) {
        let w = 0x4E01_0C00 | ((rn & 31) << 5) | (vd & 31);
        self.emit(w, format!("dup v{}.16b, w{}", vd, rn));
    }

    pub(super) fn vdup_2d(&mut self, vd: u32, rn: u32) {
        let w = 0x4E08_0C00 | ((rn & 31) << 5) | (vd & 31);
        self.emit(w, format!("dup v{}.2d, x{}", vd, rn));
    }

    pub(super) fn vadd_16b(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x4E20_8400 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("add v{}.16b, v{}.16b, v{}.16b", vd, vn, vm));
    }

    pub(super) fn vsub_16b(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x6E20_8400 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("sub v{}.16b, v{}.16b, v{}.16b", vd, vn, vm));
    }

    pub(super) fn vcmeq_16b(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x6E20_8C00 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("cmeq v{}.16b, v{}.16b, v{}.16b", vd, vn, vm));
    }

    pub(super) fn vcmhi_16b(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x6E20_3400 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("cmhi v{}.16b, v{}.16b, v{}.16b", vd, vn, vm));
    }

    pub(super) fn vadd_2d(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x4EE0_8400 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("add v{}.2d, v{}.2d, v{}.2d", vd, vn, vm));
    }

    pub(super) fn vsub_2d(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x6EE0_8400 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("sub v{}.2d, v{}.2d, v{}.2d", vd, vn, vm));
    }

    pub(super) fn vand_16b(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x4E20_1C00 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("and v{}.16b, v{}.16b, v{}.16b", vd, vn, vm));
    }

    pub(super) fn vorr_16b(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x4EA0_1C00 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("orr v{}.16b, v{}.16b, v{}.16b", vd, vn, vm));
    }

    pub(super) fn veor_16b(&mut self, vd: u32, vn: u32, vm: u32) {
        let w = 0x6E20_1C00 | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("eor v{}.16b, v{}.16b, v{}.16b", vd, vn, vm));
    }

    pub(super) fn vmvn_16b(&mut self, vd: u32, vn: u32) {
        let w = 0x6E20_5800 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("mvn v{}.16b, v{}.16b", vd, vn));
    }

    pub(super) fn vext_16b(&mut self, vd: u32, vn: u32, vm: u32, idx: u8) {
        let w = 0x6E00_0000 | ((vm & 31) << 16) | (((idx & 15) as u32) << 11) | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("ext v{}.16b, v{}.16b, v{}.16b, #{}", vd, vn, vm, idx & 15));
    }

    pub(super) fn vuaddlv_16b(&mut self, vd: u32, vn: u32) {
        let w = 0x6E30_3800 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("uaddlv h{}, v{}.16b", vd, vn));
    }

    pub(super) fn vumaxv_16b(&mut self, vd: u32, vn: u32) {
        let w = 0x6E30_A800 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("umaxv b{}, v{}.16b", vd, vn));
    }

    pub(super) fn vshrn_8b_4(&mut self, vd: u32, vn: u32) {
        let w = 0x0F0C_8400 | ((vn & 31) << 5) | (vd & 31);
        self.emit(w, format!("shrn v{}.8b, v{}.8h, #4", vd, vn));
    }

    pub(super) fn vfmov_x_d(&mut self, rd: u32, vn: u32) {
        let w = 0x9E66_0000 | ((vn & 31) << 5) | (rd & 31);
        self.emit(w, format!("fmov x{}, d{}", rd, vn));
    }

    pub(super) fn vumov_d1(&mut self, rd: u32, vn: u32) {
        let w = 0x4E18_3C00 | ((vn & 31) << 5) | (rd & 31);
        self.emit(w, format!("umov x{}, v{}.d[1]", rd, vn));
    }

    pub(super) fn vumov_h0(&mut self, rd: u32, vn: u32) {
        let w = 0x0E02_3C00 | ((vn & 31) << 5) | (rd & 31);
        self.emit(w, format!("umov w{}, v{}.h[0]", rd, vn));
    }

    pub(super) fn vumov_b0(&mut self, rd: u32, vn: u32) {
        let w = 0x0E01_3C00 | ((vn & 31) << 5) | (rd & 31);
        self.emit(w, format!("umov w{}, v{}.b[0]", rd, vn));
    }

    pub(super) fn b(&mut self, label: impl Into<String>) {
        let label = label.into();
        let idx = self.words.len();
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label: label.clone(),
            kind: FixupKind::Branch26,
        });
        self.emit(0x1400_0000, format!("b {}", label));
    }

    pub(super) fn bl(&mut self, label: impl Into<String>) {
        let label = label.into();
        let idx = self.words.len();
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label: label.clone(),
            kind: FixupKind::Branch26,
        });
        self.emit(0x9400_0000, format!("bl {}", label));
    }

    pub(super) fn cbnz(&mut self, rt: u32, label: impl Into<String>) {
        let label = label.into();
        let idx = self.words.len();
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label: label.clone(),
            kind: FixupKind::Cbnz19(rt),
        });
        self.emit(0xB500_0000 | (rt & 31), format!("cbnz x{}, {}", rt, label));
    }

    pub(super) fn cbz(&mut self, rt: u32, label: impl Into<String>) {
        let label = label.into();
        let idx = self.words.len();
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label: label.clone(),
            kind: FixupKind::Cbz19(rt),
        });
        self.emit(0xB400_0000 | (rt & 31), format!("cbz x{}, {}", rt, label));
    }

    pub(super) fn tbz(&mut self, rt: u32, bit: u32, label: impl Into<String>) {
        let label = label.into();
        let idx = self.words.len();
        let bit = bit & 63;
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label: label.clone(),
            kind: FixupKind::Tbz14(rt, bit),
        });
        self.emit(0x3600_0000, format!("tbz x{}, #{}, {}", rt, bit, label));
    }

    pub(super) fn tbnz(&mut self, rt: u32, bit: u32, label: impl Into<String>) {
        let label = label.into();
        let idx = self.words.len();
        let bit = bit & 63;
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label: label.clone(),
            kind: FixupKind::Tbnz14(rt, bit),
        });
        self.emit(0x3700_0000, format!("tbnz x{}, #{}, {}", rt, bit, label));
    }

    pub(super) fn b_cond(&mut self, cond: u32, label: impl Into<String>) {
        let label = label.into();
        let idx = self.words.len();
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label: label.clone(),
            kind: FixupKind::BCond19(cond),
        });
        self.emit(0x5400_0000 | (cond & 0xF), format!("b.{} {}", cond_name(cond), label));
    }

    #[allow(dead_code)]
    pub(super) fn adr(&mut self, rd: u32, label: impl Into<String>) {
        let label = label.into();
        let idx = self.words.len();
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label: label.clone(),
            kind: FixupKind::Adr21(rd),
        });
        self.emit(0x1000_0000 | (rd & 31), format!("adr x{}, {}", rd, label));
    }

    /// Emits a ±4 GiB PC-relative address pair (`adrp` + `add #lo12`), lifting the ±1 MiB `adr` ceiling.
    pub(super) fn adr_long(&mut self, rd: u32, label: impl Into<String>) {
        let label = label.into();
        let idx1 = self.words.len();
        self.fixups.push(Fixup {
            inst_idx: idx1,
            target_label: label.clone(),
            kind: FixupKind::AdrpLabel(rd),
        });
        self.emit(0x9000_0000 | (rd & 31), format!("adrp x{}, {}@PAGE", rd, label));
        let idx2 = self.words.len();
        self.fixups.push(Fixup {
            inst_idx: idx2,
            target_label: label.clone(),
            kind: FixupKind::AddLo12Label(rd),
        });
        self.emit(
            0x9100_0000 | ((rd & 31) << 5) | (rd & 31),
            format!("add x{}, x{}, {}@PAGEOFF", rd, rd, label),
        );
    }

    pub(super) fn adrp_bss(&mut self, rd: u32) {
        self.adrp_bss_off(rd, 0);
    }

    pub(super) fn adrp_bss_off(&mut self, rd: u32, bss_off: usize) {
        let idx = self.words.len();
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label: "__linc_bss".to_string(),
            kind: FixupKind::AdrpBssOff(rd, bss_off),
        });
        if bss_off == 0 {
            self.emit(0x9000_0000 | (rd & 31), format!("adrp x{}, __linc_bss", rd));
        } else {
            self.emit(0x9000_0000 | (rd & 31), format!("adrp x{}, __linc_bss+{}", rd, bss_off));
        }
    }

    pub(super) fn adrp_got_off(&mut self, rd: u32, got_off: usize) {
        let idx = self.words.len();
        self.fixups.push(Fixup {
            inst_idx: idx,
            target_label: "__linc_got".to_string(),
            kind: FixupKind::AdrpGotOff(rd, got_off),
        });
        self.emit(0x9000_0000 | (rd & 31), format!("adrp x{}, __got+{}", rd, got_off));
    }

    pub(super) fn ret(&mut self) {
        self.emit(0xD65F_03C0, "ret");
    }

    pub(super) fn svc_darwin(&mut self) {
        self.emit(0xD400_1001, "svc #0x80");
    }

    pub(super) fn patch_and_finish(
        mut self,
        rodata: &[u8],
        rodata_labels: &[(String, usize)],
        imports: Vec<MachoImport>,
        bss_size: usize,
        rpaths: &[String],
        kind: &MachoKind,
        meta_len: usize,
    ) -> Result<CompiledImage, String> {
        if !self.f64_lits.is_empty() && (self.words.len() & 1) != 0 {
            self.nop();
        }
        let code_len = self.words.len() * 4;
        let f64_pool_bytes = self.f64_lits.len() * 8;
        let f32_pool_bytes = self.f32_lits.len() * 4;
        for (idx, _) in self.f64_lits.iter().enumerate() {
            self.labels.insert(format!("__f64_lit_{}", idx), code_len + idx * 8);
        }
        for (idx, _) in self.f32_lits.iter().enumerate() {
            self.labels.insert(
                format!("__f32_lit_{}", idx),
                code_len + f64_pool_bytes + idx * 4,
            );
        }
        for (name, rel_off) in rodata_labels {
            self.labels
                .insert(name.clone(), code_len + f64_pool_bytes + f32_pool_bytes + rel_off);
        }

        let unpadded_len = code_len + f64_pool_bytes + f32_pool_bytes + rodata.len();
        let padded_len = (unpadded_len + 3) & !3;
        let layout =
            compute_macho_layout_with_meta(padded_len, meta_len, &imports, bss_size, rpaths, kind);

        for fix in &self.fixups {
            let pc_byte = fix.inst_idx * 4;
            match fix.kind {
                FixupKind::AdrpBssOff(rd, bss_off) => {
                    let pc_vmaddr = layout.base_vmaddr + (layout.text_offset + pc_byte) as u64;
                    let pc_page = pc_vmaddr & !0xFFF;
                    let target_vmaddr = layout.bss_vmaddr + (bss_off as u64);
                    let target_page = target_vmaddr & !0xFFF;
                    let page_delta = ((target_page as i64) - (pc_page as i64)) >> 12;
                    if !(-(1i64 << 20)..(1i64 << 20)).contains(&page_delta) {
                        return Err("adrp bss target out of ±4GB range".to_string());
                    }
                    let u = page_delta as u32;
                    let immlo = u & 0x3;
                    let immhi = (u >> 2) & 0x7FFFF;
                    self.words[fix.inst_idx] =
                        0x9000_0000 | (immlo << 29) | (immhi << 5) | (rd & 31);
                }
                FixupKind::AdrpGotOff(rd, got_off) => {
                    let pc_vmaddr = layout.base_vmaddr + (layout.text_offset + pc_byte) as u64;
                    let pc_page = pc_vmaddr & !0xFFF;
                    let target_vmaddr = layout.got_vmaddr + (got_off as u64);
                    let target_page = target_vmaddr & !0xFFF;
                    let page_delta = ((target_page as i64) - (pc_page as i64)) >> 12;
                    if !(-(1i64 << 20)..(1i64 << 20)).contains(&page_delta) {
                        return Err("adrp got target out of ±4GB range".to_string());
                    }
                    let u = page_delta as u32;
                    let immlo = u & 0x3;
                    let immhi = (u >> 2) & 0x7FFFF;
                    self.words[fix.inst_idx] =
                        0x9000_0000 | (immlo << 29) | (immhi << 5) | (rd & 31);
                }
                _ => {
                    let target_byte = *self
                        .labels
                        .get(&fix.target_label)
                        .ok_or_else(|| format!("unresolved ARM64 label `{}`", fix.target_label))?;
                    let byte_delta = (target_byte as isize) - (pc_byte as isize);

                    match fix.kind {
                        FixupKind::Branch26 => {
                            if byte_delta % 4 != 0 {
                                return Err("unaligned branch target".to_string());
                            }
                            let imm26 = byte_delta / 4;
                            if !(-(1 << 25)..(1 << 25)).contains(&imm26) {
                                return Err("branch target out of 26-bit range".to_string());
                            }
                            let opcode = self.words[fix.inst_idx] & 0xFC00_0000;
                            self.words[fix.inst_idx] = opcode | ((imm26 as u32) & 0x03FF_FFFF);
                        }
                        FixupKind::Cbnz19(rt) => {
                            let imm19 = byte_delta / 4;
                            if !(-(1 << 18)..(1 << 18)).contains(&imm19) {
                                return Err("cbnz target out of 19-bit range".to_string());
                            }
                            self.words[fix.inst_idx] =
                                0xB500_0000 | (((imm19 as u32) & 0x7FFFF) << 5) | (rt & 31);
                        }
                        FixupKind::Cbz19(rt) => {
                            let imm19 = byte_delta / 4;
                            if !(-(1 << 18)..(1 << 18)).contains(&imm19) {
                                return Err("cbz target out of 19-bit range".to_string());
                            }
                            self.words[fix.inst_idx] =
                                0xB400_0000 | (((imm19 as u32) & 0x7FFFF) << 5) | (rt & 31);
                        }
                        FixupKind::Tbz14(rt, bit) => {
                            let imm14 = byte_delta / 4;
                            if !(-(1 << 13)..(1 << 13)).contains(&imm14) {
                                return Err("tbz target out of 14-bit range".to_string());
                            }
                            let b5 = (bit >> 5) & 1;
                            let b40 = bit & 31;
                            self.words[fix.inst_idx] = 0x3600_0000
                                | (b5 << 31)
                                | (b40 << 19)
                                | (((imm14 as u32) & 0x3FFF) << 5)
                                | (rt & 31);
                        }
                        FixupKind::Tbnz14(rt, bit) => {
                            let imm14 = byte_delta / 4;
                            if !(-(1 << 13)..(1 << 13)).contains(&imm14) {
                                return Err("tbnz target out of 14-bit range".to_string());
                            }
                            let b5 = (bit >> 5) & 1;
                            let b40 = bit & 31;
                            self.words[fix.inst_idx] = 0x3700_0000
                                | (b5 << 31)
                                | (b40 << 19)
                                | (((imm14 as u32) & 0x3FFF) << 5)
                                | (rt & 31);
                        }
                        FixupKind::BCond19(cond) => {
                            let imm19 = byte_delta / 4;
                            if !(-(1 << 18)..(1 << 18)).contains(&imm19) {
                                return Err("b.cond target out of 19-bit range".to_string());
                            }
                            self.words[fix.inst_idx] =
                                0x5400_0000 | (((imm19 as u32) & 0x7FFFF) << 5) | (cond & 0xF);
                        }
                        FixupKind::Adr21(rd) => {
                            if !(-(1 << 20)..(1 << 20)).contains(&byte_delta) {
                                return Err(format!(
                                    "adr target `{}` out of ±1MB range (delta {} B)",
                                    fix.target_label, byte_delta
                                ));
                            }
                            let u = byte_delta as u32;
                            let immlo = u & 0x3;
                            let immhi = (u >> 2) & 0x7FFFF;
                            self.words[fix.inst_idx] =
                                0x1000_0000 | (immlo << 29) | (immhi << 5) | (rd & 31);
                        }
                        FixupKind::LdrD19(vt) => {
                            if byte_delta % 4 != 0 {
                                return Err("unaligned ldr d literal target".to_string());
                            }
                            let imm19 = byte_delta / 4;
                            if !(-(1 << 18)..(1 << 18)).contains(&imm19) {
                                return Err(format!(
                                    "ldr d literal `{}` out of ±1MB range",
                                    fix.target_label
                                ));
                            }
                            self.words[fix.inst_idx] =
                                0x5C00_0000 | (((imm19 as u32) & 0x7FFFF) << 5) | (vt & 31);
                        }
                        FixupKind::LdrS19(vt) => {
                            if byte_delta % 4 != 0 {
                                return Err("unaligned ldr s literal target".to_string());
                            }
                            let imm19 = byte_delta / 4;
                            if !(-(1 << 18)..(1 << 18)).contains(&imm19) {
                                return Err(format!(
                                    "ldr s literal `{}` out of ±1MB range",
                                    fix.target_label
                                ));
                            }
                            self.words[fix.inst_idx] =
                                0x1C00_0000 | (((imm19 as u32) & 0x7FFFF) << 5) | (vt & 31);
                        }
                        FixupKind::AdrpLabel(rd) => {
                            let pc_vmaddr =
                                layout.base_vmaddr + (layout.text_offset + pc_byte) as u64;
                            let target_vmaddr =
                                layout.base_vmaddr + (layout.text_offset + target_byte) as u64;
                            let pc_page = pc_vmaddr & !0xFFF;
                            let target_page = target_vmaddr & !0xFFF;
                            let page_delta = ((target_page as i64) - (pc_page as i64)) >> 12;
                            if !(-(1i64 << 20)..(1i64 << 20)).contains(&page_delta) {
                                return Err(format!(
                                    "adrp target `{}` out of ±4GB range",
                                    fix.target_label
                                ));
                            }
                            let u = page_delta as u32;
                            let immlo = u & 0x3;
                            let immhi = (u >> 2) & 0x7FFFF;
                            self.words[fix.inst_idx] =
                                0x9000_0000 | (immlo << 29) | (immhi << 5) | (rd & 31);
                        }
                        FixupKind::AddLo12Label(rd) => {
                            let target_vmaddr =
                                layout.base_vmaddr + (layout.text_offset + target_byte) as u64;
                            let lo12 = (target_vmaddr & 0xFFF) as u32;
                            self.words[fix.inst_idx] =
                                0x9100_0000 | (lo12 << 10) | ((rd & 31) << 5) | (rd & 31);
                        }
                        FixupKind::AdrpBssOff(_, _) | FixupKind::AdrpGotOff(_, _) => unreachable!(),
                    }
                }
            }
        }

        let mut bytes = Vec::with_capacity(padded_len);
        let mut listing = Vec::with_capacity(self.words.len());
        for (idx, (&w, asm_str)) in self.words.iter().zip(self.asm.iter()).enumerate() {
            bytes.extend_from_slice(&w.to_le_bytes());
            listing.push((idx * 4, w, asm_str.clone()));
        }
        for &bits in &self.f64_lits {
            bytes.extend_from_slice(&bits.to_le_bytes());
        }
        for &bits in &self.f32_lits {
            bytes.extend_from_slice(&bits.to_le_bytes());
        }
        bytes.extend_from_slice(rodata);
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }

        Ok(CompiledImage {
            bytes,
            listing,
            symbols: self.symbols,
            bss_size,
            imports,
        })
    }
}
