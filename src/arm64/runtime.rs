use crate::ir::{InstKind, Program};

use super::{TRAP_DOUBLE_FREE, TRAP_FREE_SIZE_MISMATCH, TRAP_INVALID_FREE};
use super::encode::{
    Emitter, BSS_OUT_BUF_OFF, COND_EQ, COND_GE, COND_HI, COND_HS, COND_LE, COND_LO, COND_LS,
    COND_NE, DBG_ALLOC_BSS_OFF, DBG_ALLOC_SLOTS, OUT_BUF_CAP, R0, R1, R10, R11, R12, R13, R14, R15,
    R16, R19, R2, R20, R21, R22, R23, R24, R25, R26, R27, R28, R3, R4, R5, R9, SP, X29, X30, XZR,
};

pub(super) struct RuntimeNeeds {
    pub(super) io_buf: bool,
    pub(super) err_buf: bool,
    pub(super) write_i64: bool,
    pub(super) os_args: bool,
    pub(super) os_env: bool,
    pub(super) alloc: bool,
    pub(super) free: bool,
    pub(super) cstr_len: bool,
    pub(super) open_ro: bool,
    pub(super) open_wo: bool,
    pub(super) read: bool,
    pub(super) write: bool,
    pub(super) close: bool,
    pub(super) file_size: bool,
    pub(super) mmap_ro: bool,
    pub(super) debug_checks: bool,
}

pub(super) fn scan_runtime_needs(prog: &Program) -> RuntimeNeeds {
    let mut n = RuntimeNeeds {
        io_buf: false,
        err_buf: false,
        write_i64: false,
        os_args: false,
        os_env: false,
        alloc: false,
        free: false,
        cstr_len: false,
        open_ro: false,
        open_wo: false,
        read: false,
        write: false,
        close: false,
        file_size: false,
        mmap_ro: false,
        debug_checks: false,
    };
    for f in &prog.functions {
        for b in &f.blocks {
            for inst in &b.insts {
                match &inst.kind {
                    InstKind::IoWriteStr { .. }
                    | InstKind::IoWriteBuf { .. }
                    | InstKind::IoWriteNl => {
                        n.io_buf = true;
                    }
                    InstKind::IoErrStr { .. } | InstKind::IoErrBuf { .. } => {
                        n.err_buf = true;
                    }
                    InstKind::IoWriteI64 { .. } => {
                        n.io_buf = true;
                        n.write_i64 = true;
                    }
                    InstKind::OsArgc { .. } | InstKind::OsArgv { .. } => n.os_args = true,
                    InstKind::OsEnv { .. } => n.os_env = true,
                    InstKind::MemAlloc { .. } => n.alloc = true,
                    InstKind::MemFree { .. } => n.free = true,
                    InstKind::MemCstrLen { .. } => n.cstr_len = true,
                    InstKind::OsOpenRo { .. } => n.open_ro = true,
                    InstKind::OsOpenWo { .. } => n.open_wo = true,
                    InstKind::OsRead { .. } => n.read = true,
                    InstKind::OsWrite { .. } => n.write = true,
                    InstKind::OsClose { .. } => n.close = true,
                    InstKind::OsFileSize { .. } => n.file_size = true,
                    InstKind::OsMmapRo { .. } => n.mmap_ro = true,
                    _ => {}
                }
            }
        }
    }
    n
}

pub(super) fn emit_runtime_helpers(em: &mut Emitter, needs: &RuntimeNeeds) {
    if needs.io_buf {
        emit_flush_helper(em);
        emit_write_bytes_helper(em);
        if needs.write_i64 {
            emit_write_i64_helper(em);
        }
    }
    if needs.err_buf {
        emit_err_bytes_helper(em);
    }
    if needs.os_args {
        emit_argv_helper(em);
    }
    if needs.os_env {
        emit_env_helper(em);
    }
    let track_leaks = needs.debug_checks && (needs.alloc || needs.free || needs.mmap_ro);
    if track_leaks && (needs.alloc || needs.mmap_ro) {
        emit_dbg_track_alloc_helper(em);
    }
    if needs.alloc {
        emit_alloc_helper(em, track_leaks);
    }
    if needs.free {
        emit_free_helper(em, track_leaks);
    }
    if needs.cstr_len {
        emit_cstr_len_helper(em);
    }
    if needs.open_ro {
        emit_open_ro_helper(em);
    }
    if needs.open_wo {
        emit_open_wo_helper(em);
    }
    if needs.read {
        emit_read_helper(em);
    }
    if needs.write {
        emit_write_helper(em);
    }
    if needs.close {
        emit_close_helper(em);
    }
    if needs.file_size {
        emit_file_size_helper(em);
    }
    if needs.mmap_ro {
        emit_mmap_ro_helper(em, track_leaks);
    }
    if needs.debug_checks {
        emit_panic_trap_helper(em, needs.io_buf);
        if track_leaks {
            emit_leak_report_helper(em);
        }
    }
}

// ============================================================================
// Buffered Darwin ARM64 Stdout Runtime (8 KiB BSS buffer)
// ============================================================================

fn emit_flush_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_flush");
    em.adrp_bss(R9);
    em.ldr_uoff(R2, R9, 0);
    em.cbz(R2, "__flush_done");
    em.movz(R0, 1, 0);
    em.add_imm(R1, R9, BSS_OUT_BUF_OFF);
    em.movz(R16, 4, 0);
    em.svc_darwin();
    em.adrp_bss(R9);
    em.str_uoff(XZR, R9, 0);
    em.bind_label("__flush_done");
    em.ret();
}

fn emit_write_bytes_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_write_bytes");
    em.cbz(R1, "__wb_done");

    em.adrp_bss(R9);
    em.ldr_uoff(R10, R9, 0);
    em.add_reg(R11, R10, R1);
    em.cmp_imm_sh(R11, OUT_BUF_CAP >> 12, true);
    em.b_cond(COND_HI, "__wb_slow");

    em.add_imm(R12, R9, BSS_OUT_BUF_OFF);
    em.add_reg(R12, R12, R10);
    em.movz(R13, 0, 0);
    em.bind_label("__wb_copy_loop");
    em.ldrb_reg_off(R14, R0, R13);
    em.strb_reg_off(R14, R12, R13);
    em.add_imm(R13, R13, 1);
    em.cmp_reg(R13, R1);
    em.b_cond(COND_LO, "__wb_copy_loop");
    em.str_uoff(R11, R9, 0);
    em.bind_label("__wb_done");
    em.ret();

    em.bind_label("__wb_slow");
    em.stp_fp_lr_pre();
    em.mov_from_sp(X29);
    em.stp_pair_pre(R0, R1);
    em.bl("__linc_flush");
    em.ldp_pair_post(R0, R1);
    em.cmp_imm_sh(R1, OUT_BUF_CAP >> 12, true);
    em.b_cond(COND_HS, "__wb_direct");

    em.adrp_bss(R9);
    em.add_imm(R12, R9, BSS_OUT_BUF_OFF);
    em.movz(R13, 0, 0);
    em.bind_label("__wb_slow_copy");
    em.ldrb_reg_off(R14, R0, R13);
    em.strb_reg_off(R14, R12, R13);
    em.add_imm(R13, R13, 1);
    em.cmp_reg(R13, R1);
    em.b_cond(COND_LO, "__wb_slow_copy");
    em.str_uoff(R1, R9, 0);
    em.mov_to_sp(X29);
    em.ldp_fp_lr_post();
    em.ret();

    em.bind_label("__wb_direct");
    em.mov_reg(R2, R1);
    em.mov_reg(R1, R0);
    em.movz(R0, 1, 0);
    em.movz(R16, 4, 0);
    em.svc_darwin();
    em.mov_to_sp(X29);
    em.ldp_fp_lr_post();
    em.ret();
}

// ============================================================================
// Darwin ARM64 OS & Linear Memory Syscall Helpers
// ============================================================================

fn emit_argv_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_argv");
    em.adrp_bss(R9);
    em.ldr_uoff(R10, R9, 1); // argc
    em.cmp_reg(R0, R10);
    em.b_cond(COND_HS, "__argv_oob"); // unsigned >= also rejects negative idx!
    em.ldr_uoff(R11, R9, 2); // argv
    em.ldr_reg_lsl3(R0, R11, R0);
    em.ret();
    em.bind_label("__argv_oob");
    em.movz(R0, 0, 0);
    em.ret();
}

/// `--debug-checks` spinlock-protected 512-slot BSS allocation tracker insert helper.
/// Inputs: x0 = ptr, x1 = size, x2 = site_idx. Clobbers only x9..x15; preserves x0..x2, x19..x30.
fn emit_dbg_track_alloc_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_dbg_track_alloc");
    em.adrp_bss_off(R9, DBG_ALLOC_BSS_OFF);
    let page_off = (DBG_ALLOC_BSS_OFF & 0xFFF) as u32;
    if page_off != 0 {
        em.add_imm(R9, R9, page_off);
    }

    // Acquire spinlock at [R9]
    em.bind_label("__dbg_ta_lock");
    em.movz(R10, 0, 0);
    em.movz(R11, 1, 0);
    em.casal_x(R10, R11, R9);
    em.cbnz(R10, "__dbg_ta_lock");

    // Update bss[4] = dbg_live_allocs, bss[5] = dbg_live_bytes under lock
    em.adrp_bss(R10);
    em.ldr_uoff(R11, R10, 4);
    em.add_imm(R11, R11, 1);
    em.str_uoff(R11, R10, 4);
    em.ldr_uoff(R11, R10, 5);
    em.add_reg(R11, R11, R1);
    em.str_uoff(R11, R10, 5);

    // Scan 512 slots at R9 + 16; reuse matching FREED tombstone for OS address reuse safety.
    em.add_imm(R10, R9, 16);
    em.movz(R11, DBG_ALLOC_SLOTS as u16, 0);
    em.movz(R12, 0, 0); // first_empty
    em.movz(R13, 0, 0); // first_freed

    em.bind_label("__dbg_ta_loop");
    em.cbz(R11, "__dbg_ta_pick");
    em.ldr_uoff(R14, R10, 2); // state
    em.cbnz(R14, "__dbg_ta_not_empty");
    em.cbnz(R12, "__dbg_ta_next");
    em.mov_reg(R12, R10);
    em.b("__dbg_ta_next");

    em.bind_label("__dbg_ta_not_empty");
    em.cmp_imm(R14, 2);
    em.b_cond(COND_NE, "__dbg_ta_next");
    em.ldr_uoff(R15, R10, 0); // slot.ptr
    em.cmp_reg(R15, R0);
    em.b_cond(COND_EQ, "__dbg_ta_store"); // exact same-address tombstone reuse
    em.cbnz(R13, "__dbg_ta_next");
    em.mov_reg(R13, R10);

    em.bind_label("__dbg_ta_next");
    em.add_imm(R10, R10, 32);
    em.sub_imm(R11, R11, 1);
    em.b("__dbg_ta_loop");

    em.bind_label("__dbg_ta_pick");
    em.cbz(R12, "__dbg_ta_try_freed");
    em.mov_reg(R10, R12);
    em.b("__dbg_ta_store");

    em.bind_label("__dbg_ta_try_freed");
    em.cbz(R13, "__dbg_ta_overflow");
    em.mov_reg(R10, R13);

    em.bind_label("__dbg_ta_store");
    em.str_uoff(R0, R10, 0); // ptr
    em.str_uoff(R1, R10, 1); // size
    em.movz(R14, 1, 0);
    em.str_uoff(R14, R10, 2); // state = LIVE
    em.str_uoff(R2, R10, 3);  // site_idx
    em.b("__dbg_ta_unlock");

    em.bind_label("__dbg_ta_overflow");
    em.ldr_uoff(R14, R9, 1); // dbg_table_overflow
    em.add_imm(R14, R14, 1);
    em.str_uoff(R14, R9, 1);

    em.bind_label("__dbg_ta_unlock");
    em.stlr_x(XZR, R9);
    em.ret();
}

fn emit_alloc_helper(em: &mut Emitter, track_leaks: bool) {
    // mmap(NULL, size, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANON=0x1002, -1, 0)
    // When track_leaks: x0 = size, x1 = site_idx.
    em.bind_symbol("__linc_alloc");
    em.cmp_imm(R0, 0);
    em.b_cond(COND_LE, "__alloc_fail");
    if track_leaks {
        em.stp_pair_pre(R19, R20);
        em.stp_pair_pre(R21, X30);
        em.mov_reg(R19, R0); // preserve requested size
        em.mov_reg(R20, R1); // preserve site_idx
    }
    em.mov_reg(R1, R0);     // len
    em.movz(R0, 0, 0);      // addr = NULL
    em.movz(R2, 3, 0);      // PROT_READ | PROT_WRITE
    em.movz(R3, 0x1002, 0); // MAP_PRIVATE | MAP_ANON (Darwin)
    em.movn(R4, 0, 0);      // fd = -1
    em.movz(R5, 0, 0);      // offset = 0
    em.movz(R16, 197, 0);   // SYS_mmap
    em.svc_darwin();
    em.b_cond(COND_LO, "__alloc_ok");
    if track_leaks {
        em.ldp_pair_post(R21, X30);
        em.ldp_pair_post(R19, R20);
    }
    em.bind_label("__alloc_fail");
    em.movz(R0, 0, 0);
    em.ret();
    em.bind_label("__alloc_ok");
    if track_leaks {
        em.mov_reg(R21, R0); // save returned ptr
        em.mov_reg(R1, R19);
        em.mov_reg(R2, R20);
        em.bl("__linc_dbg_track_alloc");
        em.mov_reg(R0, R21);
        em.ldp_pair_post(R21, X30);
        em.ldp_pair_post(R19, R20);
    }
    em.ret();
}

fn emit_free_helper(em: &mut Emitter, track_leaks: bool) {
    em.bind_symbol("__linc_free");
    em.cbz(R0, "__free_done");
    if !track_leaks {
        em.movz(R16, 73, 0); // SYS_munmap
        em.svc_darwin();
        em.bind_label("__free_done");
        em.ret();
        return;
    }

    // `--debug-checks` leaf validator: x0=ptr, x1=size, x2=site_idx, x29=caller FP (preserved!).
    em.adrp_bss_off(R9, DBG_ALLOC_BSS_OFF);
    let page_off = (DBG_ALLOC_BSS_OFF & 0xFFF) as u32;
    if page_off != 0 {
        em.add_imm(R9, R9, page_off);
    }

    // Acquire spinlock at [R9]
    em.bind_label("__dbg_fr_lock");
    em.movz(R10, 0, 0);
    em.movz(R11, 1, 0);
    em.casal_x(R10, R11, R9);
    em.cbnz(R10, "__dbg_fr_lock");

    // Scan 512 slots at R9 + 16
    em.add_imm(R10, R9, 16);
    em.movz(R11, DBG_ALLOC_SLOTS as u16, 0);
    em.movz(R12, 0, 0); // found_freed

    em.bind_label("__dbg_fr_loop");
    em.cbz(R11, "__dbg_fr_not_found");
    em.ldr_uoff(R13, R10, 2); // state
    em.cbz(R13, "__dbg_fr_next");
    em.ldr_uoff(R14, R10, 0); // slot.ptr
    em.cmp_reg(R14, R0);
    em.b_cond(COND_NE, "__dbg_fr_next");
    em.cmp_imm(R13, 1);
    em.b_cond(COND_EQ, "__dbg_fr_live");
    em.movz(R12, 1, 0); // found_freed = 1

    em.bind_label("__dbg_fr_next");
    em.add_imm(R10, R10, 32);
    em.sub_imm(R11, R11, 1);
    em.b("__dbg_fr_loop");

    em.bind_label("__dbg_fr_live");
    em.ldr_uoff(R14, R10, 1); // slot.size
    em.cmp_reg(R14, R1);
    em.b_cond(COND_NE, "__dbg_fr_size_mismatch");
    em.movz(R14, 2, 0);
    em.str_uoff(R14, R10, 2); // mark FREED
    em.adrp_bss(R13);
    em.ldr_uoff(R14, R13, 4);
    em.sub_imm(R14, R14, 1);
    em.str_uoff(R14, R13, 4);
    em.ldr_uoff(R14, R13, 5);
    em.sub_reg(R14, R14, R1);
    em.str_uoff(R14, R13, 5);
    em.stlr_x(XZR, R9);
    em.movz(R16, 73, 0); // SYS_munmap(x0=ptr, x1=size)
    em.svc_darwin();
    em.b("__free_done");

    em.bind_label("__dbg_fr_not_found");
    em.cbnz(R12, "__dbg_fr_double");
    em.ldr_uoff(R14, R9, 1); // dbg_table_overflow
    em.cbz(R14, "__dbg_fr_invalid");
    em.sub_imm(R14, R14, 1);
    em.str_uoff(R14, R9, 1);
    em.adrp_bss(R13);
    em.ldr_uoff(R14, R13, 4);
    em.sub_imm(R14, R14, 1);
    em.str_uoff(R14, R13, 4);
    em.ldr_uoff(R14, R13, 5);
    em.sub_reg(R14, R14, R1);
    em.str_uoff(R14, R13, 5);
    em.stlr_x(XZR, R9);
    em.movz(R16, 73, 0);
    em.svc_darwin();
    em.b("__free_done");

    em.bind_label("__dbg_fr_size_mismatch");
    em.stlr_x(XZR, R9);
    em.mov_reg(R1, R2);
    em.movz(R0, TRAP_FREE_SIZE_MISMATCH as u16, 0);
    em.b("__linc_panic_trap");

    em.bind_label("__dbg_fr_double");
    em.stlr_x(XZR, R9);
    em.mov_reg(R1, R2);
    em.movz(R0, TRAP_DOUBLE_FREE as u16, 0);
    em.b("__linc_panic_trap");

    em.bind_label("__dbg_fr_invalid");
    em.stlr_x(XZR, R9);
    em.mov_reg(R1, R2);
    em.movz(R0, TRAP_INVALID_FREE as u16, 0);
    em.b("__linc_panic_trap");

    em.bind_label("__free_done");
    em.ret();
}

fn emit_cstr_len_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_cstr_len");
    em.cbz(R0, "__cstr_zero");
    em.movz(R1, 0, 0);
    em.bind_label("__cstr_loop");
    em.ldrb_reg_off(R2, R0, R1);
    em.cbz(R2, "__cstr_done");
    em.add_imm(R1, R1, 1);
    em.b("__cstr_loop");
    em.bind_label("__cstr_done");
    em.mov_reg(R0, R1);
    em.ret();
    em.bind_label("__cstr_zero");
    em.movz(R0, 0, 0);
    em.ret();
}

fn emit_open_ro_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_open_ro");
    em.movz(R1, 0, 0);  // O_RDONLY
    em.movz(R2, 0, 0);  // mode = 0
    em.movz(R16, 5, 0); // SYS_open
    em.svc_darwin();
    em.b_cond(COND_LO, "__open_ro_ok");
    em.neg_reg(R0, R0);
    em.bind_label("__open_ro_ok");
    em.ret();
}

fn emit_open_wo_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_open_wo");
    em.movz(R1, 0x0601, 0); // O_WRONLY | O_CREAT | O_TRUNC (Darwin)
    em.movz(R2, 0x01A4, 0); // 0o644
    em.movz(R16, 5, 0);     // SYS_open
    em.svc_darwin();
    em.b_cond(COND_LO, "__open_wo_ok");
    em.neg_reg(R0, R0);
    em.bind_label("__open_wo_ok");
    em.ret();
}

fn emit_read_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_read");
    em.movz(R16, 3, 0); // SYS_read
    em.svc_darwin();
    em.b_cond(COND_LO, "__read_ok");
    em.neg_reg(R0, R0);
    em.bind_label("__read_ok");
    em.ret();
}

fn emit_write_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_write");
    em.movz(R16, 4, 0); // SYS_write
    em.svc_darwin();
    em.b_cond(COND_LO, "__write_ok");
    em.neg_reg(R0, R0);
    em.bind_label("__write_ok");
    em.ret();
}

fn emit_close_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_close");
    em.movz(R16, 6, 0); // SYS_close
    em.svc_darwin();
    em.ret();
}

fn emit_file_size_helper(em: &mut Emitter) {
    // lseek(fd, 0, SEEK_END=2) -> save size -> lseek(fd, 0, SEEK_SET=0) -> return size
    em.bind_symbol("__linc_file_size");
    em.stp_pair_pre(R19, R20);
    em.mov_reg(R19, R0);
    em.movz(R1, 0, 0);
    em.movz(R2, 2, 0);    // SEEK_END
    em.movz(R16, 199, 0); // SYS_lseek
    em.svc_darwin();
    em.b_cond(COND_LO, "__fsize_ok");
    em.neg_reg(R0, R0);
    em.b("__fsize_end");
    em.bind_label("__fsize_ok");
    em.mov_reg(R20, R0);
    em.mov_reg(R0, R19);
    em.movz(R1, 0, 0);
    em.movz(R2, 0, 0);    // SEEK_SET
    em.movz(R16, 199, 0); // SYS_lseek
    em.svc_darwin();
    em.mov_reg(R0, R20);
    em.bind_label("__fsize_end");
    em.ldp_pair_post(R19, R20);
    em.ret();
}

fn emit_mmap_ro_helper(em: &mut Emitter, track_leaks: bool) {
    // x0=fd, x1=len (, x2=site_idx when track_leaks) -> mmap(NULL, len, PROT_READ=1, MAP_PRIVATE=2, fd, 0)
    em.bind_symbol("__linc_mmap_ro");
    em.cmp_imm(R1, 0);
    em.b_cond(COND_LE, "__mmap_ro_einval");
    if track_leaks {
        em.stp_pair_pre(R19, R20);
        em.stp_pair_pre(R21, X30);
        em.mov_reg(R19, R1); // len
        em.mov_reg(R20, R2); // site_idx
    }
    em.mov_reg(R4, R0);   // fd
    em.movz(R0, 0, 0);    // addr = NULL
    em.movz(R2, 1, 0);    // PROT_READ
    em.movz(R3, 2, 0);    // MAP_PRIVATE
    em.movz(R5, 0, 0);    // offset = 0
    em.movz(R16, 197, 0); // SYS_mmap
    em.svc_darwin();
    em.b_cond(COND_LO, "__mmap_ro_ok");
    em.neg_reg(R0, R0);
    if track_leaks {
        em.ldp_pair_post(R21, X30);
        em.ldp_pair_post(R19, R20);
    }
    em.ret();
    em.bind_label("__mmap_ro_einval");
    em.movn(R0, 21, 0); // -22 (-EINVAL), matching reference VM
    em.ret();
    em.bind_label("__mmap_ro_ok");
    if track_leaks {
        em.cbz(R0, "__mmap_ro_done"); // defense-in-depth: never track NULL
        em.mov_reg(R21, R0);
        em.mov_reg(R1, R19);
        em.mov_reg(R2, R20);
        em.bl("__linc_dbg_track_alloc");
        em.mov_reg(R0, R21);
        em.bind_label("__mmap_ro_done");
        em.ldp_pair_post(R21, X30);
        em.ldp_pair_post(R19, R20);
    }
    em.ret();
}

fn emit_write_i64_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_write_i64");
    em.stp_fp_lr_pre();
    em.mov_from_sp(X29);
    em.sub_imm(SP, SP, 32);

    em.mov_reg(R9, R0);
    em.movz(R13, 0, 0);
    em.cmp_imm(R9, 0);
    em.b_cond(COND_GE, "__w64_non_neg");
    em.movz(R13, 1, 0);
    em.neg_reg(R9, R9);

    em.bind_label("__w64_non_neg");
    em.add_imm(R11, SP, 32);
    em.movz(R12, 10, 0);

    em.bind_label("__w64_loop");
    em.udiv_reg(R14, R9, R12);
    em.msub_reg(R15, R14, R12, R9);
    em.add_imm(R15, R15, 48);
    em.sub_imm(R11, R11, 1);
    em.strb_zero(R15, R11);
    em.mov_reg(R9, R14);
    em.cbnz(R9, "__w64_loop");

    em.cbz(R13, "__w64_emit");
    em.movz(R15, 45, 0);
    em.sub_imm(R11, R11, 1);
    em.strb_zero(R15, R11);

    em.bind_label("__w64_emit");
    em.add_imm(R1, SP, 32);
    em.sub_reg(R1, R1, R11);
    em.mov_reg(R0, R11);
    em.bl("__linc_write_bytes");

    em.mov_to_sp(X29);
    em.ldp_fp_lr_post();
    em.ret();
}

/// Unbuffered direct stderr writer (`SYS_write` to fd=2).
/// Input: x0 = ptr, x1 = len.
fn emit_err_bytes_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_err_bytes");
    em.cbz(R1, "__err_done");
    em.mov_reg(R2, R1);
    em.mov_reg(R1, R0);
    em.movz(R0, 2, 0);
    em.movz(R16, 4, 0);
    em.svc_darwin();
    em.bind_label("__err_done");
    em.ret();
}

/// Direct Darwin `envp` lookup (no libc dependency).
/// Input: x0 = NUL-terminated key pointer. Output: x0 = NUL-terminated value pointer, or 0.
fn emit_env_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_env");
    em.cbz(R0, "__env_not_found");
    em.adrp_bss(R9);
    em.ldr_uoff(R10, R9, 3); // envp (char**)
    em.cbz(R10, "__env_not_found");

    em.bind_label("__env_outer");
    em.ldr_uoff(R11, R10, 0); // entry = *envp
    em.cbz(R11, "__env_not_found");
    em.movz(R12, 0, 0); // k = 0

    em.bind_label("__env_cmp");
    em.ldrb_reg_off(R13, R0, R12);
    em.ldrb_reg_off(R14, R11, R12);
    em.cbz(R13, "__env_key_end");
    em.cmp_reg(R13, R14);
    em.b_cond(COND_NE, "__env_next");
    em.add_imm(R12, R12, 1);
    em.b("__env_cmp");

    em.bind_label("__env_key_end");
    em.cmp_imm(R14, 61); // '='
    em.b_cond(COND_NE, "__env_next");
    em.add_imm(R12, R12, 1);
    em.add_reg(R0, R11, R12);
    em.ret();

    em.bind_label("__env_next");
    em.add_imm(R10, R10, 8);
    em.b("__env_outer");

    em.bind_label("__env_not_found");
    em.movz(R0, 0, 0);
    em.ret();
}

// ============================================================================
// Zero-lldb `--debug-checks` Panic Trap & PIE-Safe x29 Backtrace Walker
// ============================================================================

/// Runtime trap reporter invoked only when `--debug-checks` is enabled.
/// Input: x0 = trap_code_id (0..=4), x1 = site_idx in `__linc_dbg_sites`, x29 = trapping frame pointer.
/// Flushes buffered stdout (if enabled), walks up to 32 frames via `x29`, writes single-line JSON
/// to stderr (`fd = 2`), and exits with status `101` via Darwin `SYS_exit`.
fn emit_panic_trap_helper(em: &mut Emitter, has_io_buf: bool) {
    // Sub-helper: append byte in w0 to stack buffer [x24, x25]; flush to stderr when full (4096 B).
    em.bind_label("__panic_putc");
    em.strb_reg_off(R0, R24, R25);
    em.add_imm(R25, R25, 1);
    em.cmp_imm_sh(R25, 1, true); // 4096
    em.b_cond(COND_LO, "__panic_putc_ok");
    em.movz(R0, 2, 0);
    em.mov_reg(R1, R24);
    em.mov_reg(R2, R25);
    em.movz(R16, 4, 0); // SYS_write
    em.svc_darwin();
    em.movz(R25, 0, 0);
    em.bind_label("__panic_putc_ok");
    em.ret();

    // Sub-helper: append NUL-terminated string at x9 (preserves x19..x28).
    em.bind_label("__panic_puts");
    em.mov_reg(R11, X30);
    em.bind_label("__panic_puts_loop");
    em.ldrb_imm(R0, R9, 0);
    em.cbz(R0, "__panic_puts_done");
    em.bl("__panic_putc");
    em.add_imm(R9, R9, 1);
    em.b("__panic_puts_loop");
    em.bind_label("__panic_puts_done");
    em.br(R11);

    // Sub-helper: append unsigned decimal integer in x9 using [x24 + 4096 .. x24 + 4120] scratch.
    em.bind_label("__panic_put_u32");
    em.mov_reg(R11, X30);
    em.add_imm_sh(R12, R24, 1, true); // scratch_base = buf_base + 4096
    em.add_imm(R13, R12, 24);         // cursor = scratch_base + 24
    em.movz(R14, 10, 0);
    em.bind_label("__panic_u32_loop");
    em.udiv_reg(R15, R9, R14);
    em.msub_reg(R10, R15, R14, R9);
    em.add_imm(R10, R10, 48);
    em.sub_imm(R13, R13, 1);
    em.strb_zero(R10, R13);
    em.mov_reg(R9, R15);
    em.cbnz(R9, "__panic_u32_loop");
    em.add_imm(R12, R12, 24);
    em.bind_label("__panic_u32_emit");
    em.cmp_reg(R13, R12);
    em.b_cond(COND_HS, "__panic_u32_done");
    em.ldrb_imm(R0, R13, 0);
    em.bl("__panic_putc");
    em.add_imm(R13, R13, 1);
    em.b("__panic_u32_emit");
    em.bind_label("__panic_u32_done");
    em.br(R11);

    // Main entry: __linc_panic_trap (never returns).
    em.bind_symbol("__linc_panic_trap");
    em.mov_reg(R19, R0);  // trap_code_id
    em.mov_reg(R20, R1);  // site_idx
    em.mov_reg(R21, X29); // cur_fp (trapping function frame record)

    // Reserve 4128 bytes (4096 B output buffer + 32 B decimal scratch; 16-byte aligned).
    em.sub_imm_sh(SP, SP, 1, true);
    em.sub_imm(SP, SP, 32);
    em.mov_from_sp(R24);
    em.movz(R25, 0, 0);

    if has_io_buf {
        em.bl("__linc_flush");
    }

    // Load PIE-safe PC-relative pointers to debug tables and user text bounds.
    em.adr_long(R22, "__linc_dbg_table");
    em.adr_long(R23, "__linc_dbg_strings");
    em.adr_long(R26, "__linc_user_code_start");
    em.adr_long(R27, "__linc_user_code_end");

    // Emit `{"linc_trap":"<CODE>`
    em.adr_long(R9, "__dbg_j_prefix");
    em.bl("__panic_puts");

    em.cmp_imm(R19, 0);
    em.b_cond(COND_NE, "__panic_c1");
    em.adr_long(R9, "__dbg_code_0");
    em.b("__panic_c_emit");
    em.bind_label("__panic_c1");
    em.cmp_imm(R19, 1);
    em.b_cond(COND_NE, "__panic_c2");
    em.adr_long(R9, "__dbg_code_1");
    em.b("__panic_c_emit");
    em.bind_label("__panic_c2");
    em.cmp_imm(R19, 2);
    em.b_cond(COND_NE, "__panic_c3");
    em.adr_long(R9, "__dbg_code_2");
    em.b("__panic_c_emit");
    em.bind_label("__panic_c3");
    em.cmp_imm(R19, 3);
    em.b_cond(COND_NE, "__panic_c4");
    em.adr_long(R9, "__dbg_code_3");
    em.b("__panic_c_emit");
    em.bind_label("__panic_c4");
    em.cmp_imm(R19, 4);
    em.b_cond(COND_NE, "__panic_c5");
    em.adr_long(R9, "__dbg_code_4");
    em.b("__panic_c_emit");
    em.bind_label("__panic_c5");
    em.cmp_imm(R19, 5);
    em.b_cond(COND_NE, "__panic_c6");
    em.adr_long(R9, "__dbg_code_5");
    em.b("__panic_c_emit");
    em.bind_label("__panic_c6");
    em.cmp_imm(R19, 6);
    em.b_cond(COND_NE, "__panic_c7");
    em.adr_long(R9, "__dbg_code_6");
    em.b("__panic_c_emit");
    em.bind_label("__panic_c7");
    em.adr_long(R9, "__dbg_code_7");
    em.bind_label("__panic_c_emit");
    em.bl("__panic_puts");

    // Resolve trap site entry: x28 = &__linc_dbg_sites[site_idx * 12].
    em.adr_long(R28, "__linc_dbg_sites");
    em.movz(R9, 12, 0);
    em.mul_reg(R9, R20, R9);
    em.add_reg(R28, R28, R9);

    // Emit `","file":"<file>","line":<line>,"fn":"@<fn>","backtrace":["<file>:<line> @<fn>"`
    em.adr_long(R9, "__dbg_j_file");
    em.bl("__panic_puts");
    em.ldrw_imm(R9, R28, 0);
    em.add_reg(R9, R23, R9);
    em.bl("__panic_puts");

    em.adr_long(R9, "__dbg_j_line");
    em.bl("__panic_puts");
    em.ldrw_imm(R9, R28, 1);
    em.bl("__panic_put_u32");

    em.adr_long(R9, "__dbg_j_fn");
    em.bl("__panic_puts");
    em.ldrw_imm(R9, R28, 2);
    em.add_reg(R9, R23, R9);
    em.bl("__panic_puts");

    em.adr_long(R9, "__dbg_j_bt_start");
    em.bl("__panic_puts");
    // Frame 0: trapping site itself.
    em.ldrw_imm(R9, R28, 0);
    em.add_reg(R9, R23, R9);
    em.bl("__panic_puts");
    em.movz(R0, 58, 0); // ':'
    em.bl("__panic_putc");
    em.ldrw_imm(R9, R28, 1);
    em.bl("__panic_put_u32");
    em.adr_long(R9, "__dbg_j_at");
    em.bl("__panic_puts");
    em.ldrw_imm(R9, R28, 2);
    em.add_reg(R9, R23, R9);
    em.bl("__panic_puts");
    em.movz(R0, 34, 0); // '"'
    em.bl("__panic_putc");

    // Walk up to 31 caller frames via x29 frame chain (32 total including frame 0).
    em.movz(R19, 0, 0); // caller depth
    em.bind_label("__bt_loop");
    em.cbz(R21, "__bt_done");
    em.movz(R9, 7, 0);
    em.and_reg(R9, R21, R9);
    em.cbnz(R9, "__bt_done");

    em.ldr_uoff(R20, R21, 0); // next_fp = [cur_fp + 0]
    em.ldr_uoff(R28, R21, 1); // saved_lr = [cur_fp + 8]

    // Require call_pc = saved_lr - 4 inside [user_code_start, user_code_end).
    em.cmp_reg(R28, R26);
    em.b_cond(COND_LS, "__bt_done");
    em.sub_imm(R28, R28, 4);
    em.cmp_reg(R28, R27);
    em.b_cond(COND_HS, "__bt_done");
    em.sub_reg(R28, R28, R26); // rel_pc = call_pc - user_code_start

    // Linear scan `__linc_dbg_table` (call sites first, then function ranges).
    em.ldrw_imm(R9, R22, 0);  // entry count
    em.add_imm(R10, R22, 4);  // entry ptr (20 B stride)
    em.bind_label("__bt_scan_loop");
    em.cbz(R9, "__bt_next");
    em.ldrw_imm(R11, R10, 0); // pc_start_off
    em.cmp_reg(R28, R11);
    em.b_cond(COND_LO, "__bt_scan_step");
    em.ldrw_imm(R12, R10, 1); // pc_end_off
    em.cmp_reg(R28, R12);
    em.b_cond(COND_LO, "__bt_scan_hit");
    em.bind_label("__bt_scan_step");
    em.add_imm(R10, R10, 20);
    em.sub_imm(R9, R9, 1);
    em.b("__bt_scan_loop");

    em.bind_label("__bt_scan_hit");
    em.mov_reg(R28, R10);
    em.adr_long(R9, "__dbg_j_comma_q");
    em.bl("__panic_puts");
    em.ldrw_imm(R9, R28, 2); // file_str_off
    em.add_reg(R9, R23, R9);
    em.bl("__panic_puts");
    em.movz(R0, 58, 0); // ':'
    em.bl("__panic_putc");
    em.ldrw_imm(R9, R28, 3); // line
    em.bl("__panic_put_u32");
    em.adr_long(R9, "__dbg_j_at");
    em.bl("__panic_puts");
    em.ldrw_imm(R9, R28, 4); // fn_str_off
    em.add_reg(R9, R23, R9);
    em.bl("__panic_puts");
    em.movz(R0, 34, 0); // '"'
    em.bl("__panic_putc");

    em.bind_label("__bt_next");
    em.add_imm(R19, R19, 1);
    em.cmp_imm(R19, 31);
    em.b_cond(COND_HS, "__bt_done");
    em.cbz(R20, "__bt_done");
    em.movz(R9, 7, 0);
    em.and_reg(R9, R20, R9);
    em.cbnz(R9, "__bt_done");
    em.cmp_reg(R20, R21);
    em.b_cond(COND_LS, "__bt_done"); // next_fp must be strictly greater than cur_fp
    em.sub_reg(R9, R20, R21);
    em.movz(R10, 0x0010, 1);         // 0x10_0000 (1 MiB max frame delta)
    em.cmp_reg(R9, R10);
    em.b_cond(COND_HI, "__bt_done");
    em.mov_reg(R21, R20);
    em.b("__bt_loop");

    em.bind_label("__bt_done");
    em.adr_long(R9, "__dbg_j_end");
    em.bl("__panic_puts");

    // Flush remaining stderr buffer and exit with code 101.
    em.cbz(R25, "__panic_exit");
    em.movz(R0, 2, 0);
    em.mov_reg(R1, R24);
    em.mov_reg(R2, R25);
    em.movz(R16, 4, 0); // SYS_write
    em.svc_darwin();

    em.bind_label("__panic_exit");
    em.movz(R0, 101, 0);
    em.movz(R16, 1, 0); // SYS_exit (Darwin)
    em.svc_darwin();
}

/// `--debug-checks` exit-time heap leak reporter.
/// Silent when live_allocs <= 0 && live_bytes <= 0; otherwise writes
/// `{"linc_leak":{"live_allocs":N,"live_bytes":B}}\n` followed by per-site
/// `{"linc_leak_site":{"file":"...","line":L,"fn":"@...","bytes":B}}\n` lines to stderr (`fd = 2`).
fn emit_leak_report_helper(em: &mut Emitter) {
    em.bind_symbol("__linc_leak_report");
    em.adrp_bss(R9);
    em.ldr_uoff(R10, R9, 4); // dbg_live_allocs
    em.ldr_uoff(R11, R9, 5); // dbg_live_bytes
    em.cmp_imm(R10, 0);
    em.b_cond(COND_LE, "__leak_chk_bytes");
    em.b("__leak_emit");
    em.bind_label("__leak_chk_bytes");
    em.cmp_imm(R11, 0);
    em.b_cond(COND_LE, "__leak_ret");

    em.bind_label("__leak_emit");
    em.stp_fp_lr_pre();
    em.mov_from_sp(X29);
    em.stp_pair_pre(R19, R20);
    em.stp_pair_pre(R21, R22);
    em.stp_pair_pre(R23, R24);
    em.stp_pair_pre(R25, R26);
    em.stp_pair_pre(R27, R28);

    // Clamp negative counters to 0 before unsigned formatting.
    em.cmp_imm(R10, 0);
    em.b_cond(COND_GE, "__leak_a_ok");
    em.movz(R10, 0, 0);
    em.bind_label("__leak_a_ok");
    em.mov_reg(R19, R10);

    em.cmp_imm(R11, 0);
    em.b_cond(COND_GE, "__leak_b_ok");
    em.movz(R11, 0, 0);
    em.bind_label("__leak_b_ok");
    em.mov_reg(R20, R11);

    // Reserve 4128 bytes (4096 B output buffer + 32 B decimal scratch; 16-byte aligned).
    em.sub_imm_sh(SP, SP, 1, true);
    em.sub_imm(SP, SP, 32);
    em.mov_from_sp(R24);
    em.movz(R25, 0, 0);

    // 1. Backward-compatible summary line: {"linc_leak":{"live_allocs":N,"live_bytes":B}}\n
    em.adr_long(R9, "__dbg_leak_prefix");
    em.bl("__panic_puts");
    em.mov_reg(R9, R19);
    em.bl("__panic_put_u32");
    em.adr_long(R9, "__dbg_leak_bytes");
    em.bl("__panic_puts");
    em.mov_reg(R9, R20);
    em.bl("__panic_put_u32");
    em.adr_long(R9, "__dbg_leak_end");
    em.bl("__panic_puts");

    // 2. Per-site lines from 512-slot BSS table: {"linc_leak_site":{"file":"...","line":L,"fn":"@...","bytes":B}}\n
    em.adrp_bss_off(R21, DBG_ALLOC_BSS_OFF);
    let page_off = (DBG_ALLOC_BSS_OFF & 0xFFF) as u32;
    if page_off != 0 {
        em.add_imm(R21, R21, page_off);
    }
    em.add_imm(R21, R21, 16); // table_base
    em.movz(R22, DBG_ALLOC_SLOTS as u16, 0);
    em.adr_long(R23, "__linc_dbg_strings");
    em.adr_long(R26, "__linc_dbg_sites");

    em.bind_label("__leak_site_loop");
    em.cbz(R22, "__leak_flush");
    em.ldr_uoff(R9, R21, 2); // state
    em.cmp_imm(R9, 1);       // LIVE?
    em.b_cond(COND_NE, "__leak_site_next");

    em.ldr_uoff(R28, R21, 1); // bytes
    em.ldr_uoff(R9, R21, 3);  // site_idx
    em.movz(R10, 12, 0);
    em.mul_reg(R9, R9, R10);
    em.add_reg(R27, R26, R9); // &__linc_dbg_sites[site_idx]

    em.adr_long(R9, "__dbg_lsite_prefix");
    em.bl("__panic_puts");
    em.ldrw_imm(R9, R27, 0); // file_off
    em.add_reg(R9, R23, R9);
    em.bl("__panic_puts");
    em.adr_long(R9, "__dbg_j_line");
    em.bl("__panic_puts");
    em.ldrw_imm(R9, R27, 1); // line
    em.bl("__panic_put_u32");
    em.adr_long(R9, "__dbg_j_fn");
    em.bl("__panic_puts");
    em.ldrw_imm(R9, R27, 2); // fn_off
    em.add_reg(R9, R23, R9);
    em.bl("__panic_puts");
    em.adr_long(R9, "__dbg_lsite_bytes");
    em.bl("__panic_puts");
    em.mov_reg(R9, R28); // bytes
    em.bl("__panic_put_u32");
    em.adr_long(R9, "__dbg_leak_end");
    em.bl("__panic_puts");

    em.bind_label("__leak_site_next");
    em.add_imm(R21, R21, 32);
    em.sub_imm(R22, R22, 1);
    em.b("__leak_site_loop");

    em.bind_label("__leak_flush");
    em.cbz(R25, "__leak_cleanup");
    em.movz(R0, 2, 0);
    em.mov_reg(R1, R24);
    em.mov_reg(R2, R25);
    em.movz(R16, 4, 0); // SYS_write
    em.svc_darwin();

    em.bind_label("__leak_cleanup");
    em.add_imm_sh(SP, SP, 1, true);
    em.add_imm(SP, SP, 32);
    em.ldp_pair_post(R27, R28);
    em.ldp_pair_post(R25, R26);
    em.ldp_pair_post(R23, R24);
    em.ldp_pair_post(R21, R22);
    em.ldp_pair_post(R19, R20);
    em.ldp_fp_lr_post();
    em.bind_label("__leak_ret");
    em.ret();
}
