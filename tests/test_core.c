#include "../core/core_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <signal.h>
#include <libproc.h>
#include <mach/mach.h>
#include <mach-o/loader.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

#if defined(__SANITIZE_ADDRESS__)
#define CNWOW_HAS_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define CNWOW_HAS_ASAN 1
#endif
#endif

static void write_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void write_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static uint32_t read_u32(const uint8_t *p) { uint32_t v = 0; memcpy(&v, p, 4); return v; }

/* Simulated __DATA g_LocaleDB singleton for live cnwow_patch_retail_locale_direct_ex test */
static _Alignas(16) uint8_t g_fake_locale_db[1024] = {1};

static __attribute__((noinline)) void fill_empty_buckets(uint8_t *p, int cap) {
    for (int s = 0; s < cap; s++) {
        write_u32(p + s * 8 + 0, 0xFFFFFFFEu);
        write_u32(p + s * 8 + 4, 0u);
    }
}

static __attribute__((noinline)) void setup_b1_table(uint8_t *p, int slot, uint32_t val) {
    fill_empty_buckets(p, 8);
    write_u32(p + slot * 8 + 0, 6);
    write_u32(p + slot * 8 + 4, val);
}

static __attribute__((noinline)) void setup_b2_table(uint8_t *p, bool valid) {
    fill_empty_buckets(p, 8);
    write_u32(p + 32, 16); write_u32(p + 36, 1);
    write_u32(p + 40, valid ? 9u : 99u); write_u32(p + 44, 1);
}

static __attribute__((noinline)) void setup_b3_table(uint8_t *p) {
    fill_empty_buckets(p, 8);
    write_u32(p + 0,  8); write_u32(p + 4,  4);
    write_u32(p + 8,  2); write_u32(p + 12, 1);
    write_u32(p + 16, 3); write_u32(p + 20, 2);
    write_u32(p + 24, 6); write_u32(p + 28, 5);
    write_u32(p + 32, 4); write_u32(p + 36, 3);
    write_u32(p + 40, 5); write_u32(p + 44, 4);
}

/* ---- Synthetic ARM64 calibration fixture helpers (for controlled end-to-end tests) ---- */
static uint32_t enc_adrp(int rd, uint64_t pc_rva, uint64_t target_rva) {
    int64_t delta_pages = ((int64_t)(target_rva & ~0xFFFULL) - (int64_t)(pc_rva & ~0xFFFULL)) >> 12;
    uint32_t imm = (uint32_t)delta_pages & 0x1fffffu;
    uint32_t immlo = imm & 0x3u;
    uint32_t immhi = (imm >> 2) & 0x7ffffu;
    return 0x90000000u | (immlo << 29) | (immhi << 5) | ((uint32_t)rd & 0x1fu);
}

static uint32_t enc_add_imm(int rd, int rn, uint32_t imm12) {
    return 0x91000000u | ((imm12 & 0xfffu) << 10) | (((uint32_t)rn & 0x1fu) << 5) | ((uint32_t)rd & 0x1fu);
}

static uint32_t enc_bl(uint64_t pc_rva, uint64_t target_rva) {
    int64_t rel_insns = ((int64_t)target_rva - (int64_t)pc_rva) >> 2;
    return 0x94000000u | ((uint32_t)rel_insns & 0x03ffffffu);
}

static uint32_t enc_b(uint64_t pc_rva, uint64_t target_rva) {
    int64_t rel_insns = ((int64_t)target_rva - (int64_t)pc_rva) >> 2;
    return 0x14000000u | ((uint32_t)rel_insns & 0x03ffffffu);
}

typedef struct {
    uint64_t base;
    cnwow_binary_info_t bin;
    uint8_t *text_mem;
    uint8_t *data_mem;
    uint8_t *dconst_mem;
    bool require_aligned_fallback;
    bool alignment_violated;
    uint32_t aligned_page_reads;
    uint64_t fail_addr_lo;
    uint64_t fail_addr_hi;
    size_t fail_min_len;
    size_t fail_max_len;
    bool fail_exact_read;
    size_t fail_exact_len;
    int fault_hits;
    uint64_t ok_watch_addr;
    size_t ok_watch_len;
    int ok_watch_hits;
} mock_cal_vm_t;

static void mock_cal_put_insn(mock_cal_vm_t *vm, uint64_t rva, uint32_t insn) {
    if (rva < vm->bin.text_sect_rva || rva + 4 > vm->bin.text_sect_rva + vm->bin.text_sect_size) return;
    write_u32(vm->text_mem + (rva - vm->bin.text_sect_rva), insn);
}

static void mock_cal_emit_site(
    mock_cal_vm_t *vm,
    uint64_t site_rva,
    uint64_t guard_rva,
    uint32_t obj_delta,
    uint64_t ctor_rva
) {
    /* [0..1]: ADRP X8, guard_page; ADD X8, X8, #guard_poff
     * [2]:    ADD X0, X8, #obj_delta (optional if obj_delta > 0)
     * [3..4]: ADRP X1, override_str_page; ADD X1, X1, #override_str_poff (ref_rva = site_rva + 12)
     * [5]:    BL ctor_rva */
    mock_cal_put_insn(vm, site_rva + 0,  enc_adrp(8, site_rva + 0, guard_rva));
    mock_cal_put_insn(vm, site_rva + 4,  enc_add_imm(8, 8, (uint32_t)(guard_rva & 0xFFFULL)));
    if (obj_delta > 0) {
        mock_cal_put_insn(vm, site_rva + 8, enc_add_imm(0, 8, obj_delta));
    } else {
        mock_cal_put_insn(vm, site_rva + 8, 0xd503201fu); /* NOP */
    }
    mock_cal_put_insn(vm, site_rva + 12, enc_adrp(1, site_rva + 12, vm->bin.override_str_rva));
    mock_cal_put_insn(vm, site_rva + 16, enc_add_imm(1, 1, (uint32_t)(vm->bin.override_str_rva & 0xFFFULL)));
    mock_cal_put_insn(vm, site_rva + 20, enc_bl(site_rva + 20, ctor_rva));
}

static void mock_cal_emit_simple_ctor(mock_cal_vm_t *vm, uint64_t ctor_rva) {
    mock_cal_put_insn(vm, ctor_rva + 0, 0x39032002u); /* STRB W2, [X0, #0xC8] */
    mock_cal_put_insn(vm, ctor_rva + 4, 0xd65f03c0u); /* RET */
}

static void mock_cal_emit_base_ctor_chain(
    mock_cal_vm_t *vm,
    uint64_t ctor_rva,
    uint64_t callee_rva,
    uint64_t cold_rva
) {
    /* ctor: MOV X19, X2; MOV X20, X0; BL callee; STRB W19, [X0, #0xC8]; RET */
    mock_cal_put_insn(vm, ctor_rva + 0,  0xaa0203f3u);
    mock_cal_put_insn(vm, ctor_rva + 4,  0xaa0003f4u);
    mock_cal_put_insn(vm, ctor_rva + 8,  enc_bl(ctor_rva + 8, callee_rva));
    mock_cal_put_insn(vm, ctor_rva + 12, 0x39032013u);
    mock_cal_put_insn(vm, ctor_rva + 16, 0xd65f03c0u);

    /* callee: real Apple Clang -fstack-protector epilogue guard -> B.NE -> BL cold_rva */
    const uint64_t GUARD_GOT = 0x98010ULL; /* page=0x98000, got_off=0x10 (imm12=2) */
    mock_cal_put_insn(vm, callee_rva + 0,  0xd10083ffu); /* SUB SP, SP, #32 */
    mock_cal_put_insn(vm, callee_rva + 4,  0xaa0003f4u); /* MOV X20, X0 */
    mock_cal_put_insn(vm, callee_rva + 8,  enc_adrp(8, callee_rva + 8, GUARD_GOT));
    mock_cal_put_insn(vm, callee_rva + 12, 0xf9400908u); /* LDR X8, [X8, #0x10] */
    mock_cal_put_insn(vm, callee_rva + 16, 0xf9400108u); /* LDR X8, [X8, #0] */
    mock_cal_put_insn(vm, callee_rva + 20, 0xf90007e8u); /* STR X8, [SP, #8] */
    mock_cal_put_insn(vm, callee_rva + 24, 0xd2800000u); /* MOV X0, #0 (forces Case B) */
    mock_cal_put_insn(vm, callee_rva + 28, enc_adrp(9, callee_rva + 28, GUARD_GOT));
    mock_cal_put_insn(vm, callee_rva + 32, 0xf9400929u); /* LDR X9, [X9, #0x10] */
    mock_cal_put_insn(vm, callee_rva + 36, 0xf9400129u); /* LDR X9, [X9, #0] */
    mock_cal_put_insn(vm, callee_rva + 40, 0xf94007e8u); /* LDR X8, [SP, #8] */
    mock_cal_put_insn(vm, callee_rva + 44, 0xeb08013fu); /* CMP X9, X8 */
    mock_cal_put_insn(vm, callee_rva + 48, 0x54000081u); /* B.NE +4 (idx 12 -> idx 16 = ret_idx + 1) */
    mock_cal_put_insn(vm, callee_rva + 52, 0xaa1403e0u); /* MOV X0, X20 */
    mock_cal_put_insn(vm, callee_rva + 56, 0x910083ffu); /* ADD SP, SP, #32 */
    mock_cal_put_insn(vm, callee_rva + 60, 0xd65f03c0u); /* RET (ret_idx = 15) */
    mock_cal_put_insn(vm, callee_rva + 64, enc_bl(callee_rva + 64, cold_rva)); /* BL cold */

    /* cold noreturn trap */
    mock_cal_put_insn(vm, cold_rva + 0, 0xd4200020u); /* BRK #1 */
}

static bool mock_cal_vm_read(void *ctx, uint64_t addr, void *buf, size_t len) {
    mock_cal_vm_t *vm = (mock_cal_vm_t *)ctx;
    if (!vm || !buf || len == 0 || UINT64_MAX - addr < len) return false;
    uint64_t end = addr + len;

    if (vm->fail_exact_read) {
        if (addr == vm->fail_addr_lo && len == vm->fail_exact_len) {
            vm->fault_hits++;
            return false;
        }
    } else {
        if (vm->fail_min_len > 0 && len >= vm->fail_min_len &&
            (vm->fail_addr_hi == 0 || (addr < vm->fail_addr_hi && end > vm->fail_addr_lo))) {
            vm->fault_hits++;
            return false;
        }
        if (vm->fail_addr_hi > vm->fail_addr_lo &&
            addr < vm->fail_addr_hi && end > vm->fail_addr_lo) {
            bool len_match = (vm->fail_min_len == 0 || len >= vm->fail_min_len) &&
                             (vm->fail_max_len == 0 || len <= vm->fail_max_len);
            if (len_match) {
                vm->fault_hits++;
                return false;
            }
        }
    }

    if (vm->require_aligned_fallback && len <= 0x4000 && len > 0x400) {
        if ((addr & ~0x3FFFULL) != ((end - 1) & ~0x3FFFULL)) {
            vm->alignment_violated = true;
            return false;
        }
        vm->aligned_page_reads++;
    }

    uint64_t text_lo = vm->base + vm->bin.text_sect_rva;
    uint64_t text_hi = text_lo + vm->bin.text_sect_size;
    if (addr >= text_lo && end <= text_hi) {
        memcpy(buf, vm->text_mem + (addr - text_lo), len);
        if (vm->ok_watch_len > 0 && addr == vm->ok_watch_addr && len == vm->ok_watch_len) {
            vm->ok_watch_hits++;
        }
        return true;
    }
    uint64_t data_lo = vm->base + vm->bin.data_rva_start;
    uint64_t data_hi = vm->base + vm->bin.data_rva_end;
    if (addr >= data_lo && end <= data_hi) {
        memcpy(buf, vm->data_mem + (addr - data_lo), len);
        if (vm->ok_watch_len > 0 && addr == vm->ok_watch_addr && len == vm->ok_watch_len) {
            vm->ok_watch_hits++;
        }
        return true;
    }
    if (vm->dconst_mem && vm->bin.data_const_sect_size > 0) {
        uint64_t dc_lo = vm->base + vm->bin.data_const_sect_rva;
        uint64_t dc_hi = dc_lo + vm->bin.data_const_sect_size;
        if (addr >= dc_lo && end <= dc_hi) {
            memcpy(buf, vm->dconst_mem + (addr - dc_lo), len);
            return true;
        }
    }
    return false;
}

static __attribute__((noinline)) void setup_desc_array(
    uint8_t *d, uint64_t p0, uint64_t p1, uint64_t p2, uint32_t pad0
) {
    write_u32(d + 0x00, 0x3f400000u); write_u32(d + 0x04, pad0);
    write_u64(d + 0x08, 8); write_u64(d + 0x10, p0); write_u64(d + 0x18, 1); write_u64(d + 0x20, 0);
    write_u32(d + 0x28, 0x3f400000u); write_u32(d + 0x2C, 0);
    write_u64(d + 0x30, 8); write_u64(d + 0x38, p1); write_u64(d + 0x40, 2); write_u64(d + 0x48, 0);
    write_u32(d + 0x50, 0x3f400000u); write_u32(d + 0x54, 0);
    write_u64(d + 0x58, 8); write_u64(d + 0x60, p2); write_u64(d + 0x68, 6);
}

typedef struct {
    uint64_t base_va;
    uint8_t *mem;
    size_t size;
} bfs_arena_t;

static bool bfs_arena_read(void *ctx, uint64_t addr, void *buf, size_t len) {
    const bfs_arena_t *a = (const bfs_arena_t *)ctx;
    if (!a || !a->mem || !buf || len == 0 || UINT64_MAX - addr < len) return false;
    if (addr < a->base_va || addr - a->base_va > a->size || len > a->size - (addr - a->base_va)) return false;
    memcpy(buf, a->mem + (addr - a->base_va), len);
    return true;
}

static cnwow_vm_boundary_t bfs_arena_boundary(void *ctx, uint64_t next_page_addr) {
    const bfs_arena_t *a = (const bfs_arena_t *)ctx;
    if (!a || !a->mem) return CNWOW_VM_BOUNDARY_UNKNOWN;
    if (next_page_addr < a->base_va || next_page_addr >= a->base_va + a->size) {
        return CNWOW_VM_BOUNDARY_UNMAPPED;
    }
    return CNWOW_VM_BOUNDARY_READABLE;
}

typedef struct {
    bfs_arena_t arena;
    uint64_t fail_cross_va;              /* fail reads whose [addr, addr+len) touches >= fail_cross_va */
    bool inject_transient_fail;
    bool override_boundary;
    cnwow_vm_boundary_t forced_boundary;
} r57_mock_vm_t;

static bool r57_mock_read(void *ctx, uint64_t addr, void *buf, size_t len) {
    const r57_mock_vm_t *m = (const r57_mock_vm_t *)ctx;
    if (!m) return false;
    if (m->inject_transient_fail && m->fail_cross_va != 0ULL &&
        UINT64_MAX - addr >= len && addr + len > m->fail_cross_va && addr < m->fail_cross_va + 0x10000ULL) {
        return false;
    }
    return bfs_arena_read((void *)&m->arena, addr, buf, len);
}

static cnwow_vm_boundary_t r57_mock_boundary(void *ctx, uint64_t next_page_addr) {
    const r57_mock_vm_t *m = (const r57_mock_vm_t *)ctx;
    if (!m) return CNWOW_VM_BOUNDARY_UNKNOWN;
    if (m->override_boundary) return m->forced_boundary;
    return bfs_arena_boundary((void *)&m->arena, next_page_addr);
}

typedef struct {
    mach_port_t task;
    uint64_t fail_cross_va;
    bool inject_transient_fail;
} r57_live_vm_t;

static bool r57_live_read(void *ctx, uint64_t addr, void *buf, size_t len) {
    const r57_live_vm_t *m = (const r57_live_vm_t *)ctx;
    if (!m) return false;
    if (m->inject_transient_fail && m->fail_cross_va != 0ULL &&
        UINT64_MAX - addr >= len && addr + len > m->fail_cross_va && addr < m->fail_cross_va + 0x4000ULL) {
        return false;
    }
    return cnwow_vm_read(m->task, addr, buf, len);
}

static cnwow_vm_boundary_t r57_live_boundary(void *ctx, uint64_t next_page_addr) {
    const r57_live_vm_t *m = (const r57_live_vm_t *)ctx;
    if (!m) return CNWOW_VM_BOUNDARY_UNKNOWN;
    return cnwow_vm_query_page_boundary(m->task, next_page_addr);
}

/* Simulated WoW __DATA globals for Phase 1 + Phase 2 live mach_vm_remap pin & CVar guard tests */
typedef struct {
    uint8_t pad0[0x10];
    _Atomic uint32_t fval; /* +0x10: float value (0.0f or 1.0f = 0x3F800000) */
    _Atomic uint32_t val;  /* +0x14: int32 value (0 or 1) */
    uint8_t pad1[0x08];    /* +0x18..+0x1F */
    uint64_t name_ptr;     /* +0x20: optional out-of-line const char * */
    uint8_t pad2[0x60];    /* +0x28..+0x87 */
    char name[32];         /* +0x88: optional inline ASCII CVar name */
} fake_cvar_t;

static fake_cvar_t g_fake_cvar;
static _Atomic uint64_t g_fake_cvar_slot = 0;
static _Atomic uint8_t  g_fake_default_byte = 0;
static _Alignas(16384) uint8_t g_cross_page_data[32768] = {1};

typedef struct {
    bool called;
    double called_ms;
    double start_ms;
    bool ok;
    int32_t cvar_val;
    uint64_t saw_nonzero;
} phase1_test_ctx_t;

static void test_on_phase1(const cnwow_pin_report_t *rep, void *vctx) {
    phase1_test_ctx_t *ctx = (phase1_test_ctx_t *)vctx;
    ctx->called = true;
    ctx->called_ms = now_ms() - ctx->start_ms;
    ctx->ok = rep->ok;
    ctx->cvar_val = rep->cvar_val_after;
    ctx->saw_nonzero = rep->saw_nonzero_cnt;
}

static uint64_t test5j_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

typedef struct {
    volatile sig_atomic_t *flag;
    uint32_t delay_ms;
    _Atomic uint64_t *cancel_ts_ns;
    _Atomic uint64_t *wait_ready_ns; /* optional: wait until != 0 before sleeping delay_ms */
    _Atomic uint8_t *wait_byte_zero; /* optional: wait until == 0 before sleeping delay_ms */
} test5j_cancel_args_t;

static void on_test5j_phase1_done(const cnwow_pin_report_t *rep, void *ctx) {
    (void)rep;
    _Atomic uint64_t *ready_ns = (_Atomic uint64_t *)ctx;
    uint64_t now_ns = test5j_mono_ns();
    atomic_store_explicit(ready_ns, now_ns ? now_ns : 1ULL, memory_order_release);
}

static void *cancel_flag_after_ms_thread(void *arg) {
    test5j_cancel_args_t *ca = (test5j_cancel_args_t *)arg;
    if (ca->wait_byte_zero) {
        for (int i = 0; i < 4000 && atomic_load_explicit(ca->wait_byte_zero, memory_order_acquire) != 0; i++) {
            usleep(1000);
        }
    }
    if (ca->wait_ready_ns) {
        for (int i = 0; i < 4000 && atomic_load_explicit(ca->wait_ready_ns, memory_order_acquire) == 0; i++) {
            usleep(1000);
        }
    }
    usleep(ca->delay_ms * 1000u);
    uint64_t now_ns = test5j_mono_ns();
    atomic_store_explicit(ca->cancel_ts_ns, now_ns, memory_order_release);
    __atomic_store_n(ca->flag, 0, __ATOMIC_RELEASE);
    return NULL;
}

static void *wow_sim_thread(void *arg) {
    (void)arg;
    /* Simulate startup write at t=80ms */
    usleep(80000);
    atomic_store_explicit(&g_fake_cvar.fval, 0x3F800000u, memory_order_release);
    atomic_store_explicit(&g_fake_cvar.val, 1, memory_order_release);
    atomic_store_explicit(&g_fake_default_byte, 1, memory_order_release);
    atomic_store_explicit(&g_fake_cvar_slot, (uint64_t)(uintptr_t)&g_fake_cvar, memory_order_release);

    /* Simulate login re-registration at t=800ms (after Phase 1 already completed!) */
    usleep(720000);
    atomic_store_explicit(&g_fake_cvar.fval, 0x3F800000u, memory_order_release);
    atomic_store_explicit(&g_fake_cvar.val, 1, memory_order_release);
    atomic_store_explicit(&g_fake_default_byte, 1, memory_order_release);
    return NULL;
}

typedef struct {
    _Atomic uint64_t *wait_p1_ns;
} test5k_sim_args_t;

static void *test5k_direct_cvar_sim_thread(void *arg) {
    test5k_sim_args_t *sa = (test5k_sim_args_t *)arg;
    /* Startup init at t=40ms */
    usleep(40000);
    atomic_store_explicit(&g_fake_cvar.fval, 0x3F800000u, memory_order_release);
    atomic_store_explicit(&g_fake_cvar.val, 1, memory_order_release);
    atomic_store_explicit(&g_fake_default_byte, 1, memory_order_release);
    atomic_store_explicit(&g_fake_cvar_slot, (uint64_t)(uintptr_t)&g_fake_cvar, memory_order_release);

    /* Wait strictly until Phase 1 finishes and Phase 2 E-core guard is active */
    for (int i = 0; i < 4000 && atomic_load_explicit(sa->wait_p1_ns, memory_order_acquire) == 0; i++) {
        usleep(1000);
    }
    usleep(80000);
    /* Mutate ONLY [CVar* + 0x14] = 1 WITHOUT flipping default_byte (keeps default_byte == 0) */
    atomic_store_explicit(&g_fake_cvar.val, 1, memory_order_release);
    return NULL;
}

typedef struct {
    uint64_t cptr;
    uint32_t fval_init;
    uint32_t val_init;
    volatile sig_atomic_t *running_flag;
    uint32_t stop_after_ms;
} cvar_guard_sim_t;

static void *cvar_guard_sim_thread(void *arg) {
    cvar_guard_sim_t *cfg = (cvar_guard_sim_t *)arg;
    usleep(40000);
    fake_cvar_t *obj = (fake_cvar_t *)(uintptr_t)cfg->cptr;
    atomic_store_explicit(&obj->fval, cfg->fval_init, memory_order_release);
    atomic_store_explicit(&obj->val, cfg->val_init, memory_order_release);
    atomic_store_explicit(&g_fake_default_byte, 1, memory_order_release);
    atomic_store_explicit(&g_fake_cvar_slot, cfg->cptr, memory_order_release);
    if (cfg->stop_after_ms > 0 && cfg->running_flag) {
        usleep(cfg->stop_after_ms * 1000u);
        __atomic_store_n(cfg->running_flag, 0, __ATOMIC_RELAXED);
    }
    return NULL;
}

typedef struct {
    const char *data;
    size_t len;
    size_t off;
    int err_after_eof;
} mock_io_stream_t;

static int mock_io_read(void *cookie, char *buf, int n) {
    mock_io_stream_t *m = (mock_io_stream_t *)cookie;
    if (m->off < m->len) {
        size_t rem = m->len - m->off;
        size_t take = ((size_t)n < rem) ? (size_t)n : rem;
        memcpy(buf, m->data + m->off, take);
        m->off += take;
        return (int)take;
    }
    if (m->err_after_eof != 0) {
        errno = m->err_after_eof;
        return -1;
    }
    return 0;
}

/* ---- R48: Exact 1:1 VM-read counter mock for cnwow_cvar_verify_override_with_reader ---- */
typedef struct {
    uint64_t obj_va;
    uint8_t  obj_bytes[0x400];
    size_t   obj_mapped_len; /* < 0x400 triggers page-boundary short-read retry */
    uint64_t str_va;
    char     str_bytes[32];
    bool     str_mapped;
    uint64_t actual_reads;
} r48_cvar_mock_t;

static bool r48_mock_read(void *ctx, uint64_t addr, void *buf, size_t len) {
    r48_cvar_mock_t *m = (r48_cvar_mock_t *)ctx;
    m->actual_reads++;
    if (addr >= m->obj_va && addr < m->obj_va + m->obj_mapped_len) {
        size_t off = (size_t)(addr - m->obj_va);
        if (off + len <= m->obj_mapped_len && off + len <= sizeof(m->obj_bytes)) {
            memcpy(buf, m->obj_bytes + off, len);
            return true;
        }
        return false;
    }
    if (m->str_mapped && addr >= m->str_va && addr < m->str_va + sizeof(m->str_bytes)) {
        size_t off = (size_t)(addr - m->str_va);
        if (off + len <= sizeof(m->str_bytes)) {
            memcpy(buf, m->str_bytes + off, len);
            return true;
        }
        return false;
    }
    return false;
}

/* ---- R49: Controlled thread-spawner mock for partial/non-contiguous/zero worker counts ---- */
typedef struct {
    bool allow[4];
    pthread_t th[4];
} r49_spawn_ctx_t;

static bool r49_spawn_fn(int slot, void *(*fn)(void *), void *arg, void *ctx) {
    r49_spawn_ctx_t *sc = (r49_spawn_ctx_t *)ctx;
    if (!sc || slot < 0 || slot >= 4 || !sc->allow[slot]) return false;
    return pthread_create(&sc->th[slot], NULL, fn, arg) == 0;
}

static void r49_join_fn(int slot, void *ctx) {
    r49_spawn_ctx_t *sc = (r49_spawn_ctx_t *)ctx;
    if (sc && slot >= 0 && slot < 4 && sc->allow[slot]) {
        pthread_join(sc->th[slot], NULL);
    }
}

/* ---- Dim 1: Real mach_vm_read adapter for exhaustive kernel PROT_NONE guard-page sweep ---- */
static bool dim1_real_vm_read(void *ctx, uint64_t addr, void *buf, size_t len) {
    (void)ctx;
    return cnwow_vm_read(mach_task_self(), addr, buf, len);
}

/* ---- Dim 2: Adversarial randomized microsecond writer injecting consistent & split-brain CVar mutations ---- */
typedef struct {
    _Atomic uint64_t *p1_done_ns;
    _Atomic uint32_t *waves_done;
    volatile sig_atomic_t *running;
    /* Only the writer records these values. The test reads them after join. */
    uint64_t last_input_ns;
    uint64_t consumed_ns;
} dim2_adv_args_t;

static void *dim2_adversarial_cvar_thread(void *arg) {
    dim2_adv_args_t *a = (dim2_adv_args_t *)arg;
    /* Wait briefly for Phase 1 remap setup, then launch startup default_byte + split-brain CVar waves */
    usleep(35000);
    atomic_store_explicit(&g_fake_default_byte, 1, memory_order_release);
    usleep(20000);
    /* Wave 1: publish CVar* with split-brain (float=1.0f, int=0) during Phase 1 */
    atomic_store_explicit(&g_fake_cvar.fval, 0x3F800000u, memory_order_release);
    atomic_store_explicit(&g_fake_cvar.val, 0u, memory_order_release);
    atomic_store_explicit(&g_fake_cvar_slot, (uint64_t)(uintptr_t)&g_fake_cvar, memory_order_release);
    atomic_fetch_add_explicit(a->waves_done, 1u, memory_order_acq_rel);

    /* Wait until Phase 1 completes and enters Phase 2 */
    for (int i = 0; i < 3000 && atomic_load_explicit(a->p1_done_ns, memory_order_acquire) == 0; i++) {
        usleep(1000);
    }

    if (atomic_load_explicit(a->p1_done_ns, memory_order_acquire) == 0) {
        fprintf(stderr, "Test 7i: setup did not complete before the writer deadline\n");
        return NULL; /* Fewer than seven waves must fail the test. */
    }

    /* Keep three pairs of racing writes with the original seeded jitter. */
    uint32_t rng = 0xC0FFEE17u;
    static const struct { uint32_t fbits; uint32_t ival; uint8_t defb; } kWaves[6] = {
        { 0x3F800000u, 1u, 1u }, /* consistent 1 + default_byte=1 */
        { 0x3F800000u, 0u, 0u }, /* split-brain float=1.0f / int=0 */
        { 0x00000000u, 1u, 0u }, /* split-brain float=0.0f / int=1 */
        { 0x3F800000u, 1u, 1u }, /* consistent 1 + default_byte=1 */
        { 0x3F800000u, 0u, 0u }, /* split-brain float=1.0f / int=0 */
        { 0x3F800000u, 1u, 0u }, /* final consistent 1: both fields must be cleared */
    };
    for (int w = 0; w < 6; w++) {
        rng = rng * 1664525u + 1013904223u;
        useconds_t jitter_us = 100u + (rng % 500u);
        usleep(45000u + jitter_us);
        /* The assertion requires four independent observations: startup and
         * three pairs. Don't overwrite an unconsumed pair with the next one.
         * No handshake inside each pair. A timeout fails via waves_done. */
        if ((w % 2) == 0) {
            double deadline = now_ms() + 200.0;
            while (atomic_load_explicit(&g_fake_cvar.fval, memory_order_acquire) ||
                   atomic_load_explicit(&g_fake_cvar.val, memory_order_acquire)) {
                if (now_ms() >= deadline) {
                    fprintf(stderr, "Test 7i: previous input still pending before pair %d\n", w / 2 + 1);
                    return NULL;
                }
                usleep(1000);
            }
        }
        if (kWaves[w].defb) {
            atomic_store_explicit(&g_fake_default_byte, 1, memory_order_release);
        }
        atomic_store_explicit(&g_fake_cvar.fval, kWaves[w].fbits, memory_order_release);
        atomic_store_explicit(&g_fake_cvar.val, kWaves[w].ival, memory_order_release);
        atomic_fetch_add_explicit(a->waves_done, 1u, memory_order_acq_rel);
    }

    /* All seven inputs have been issued, but the final pair can still be
     * pending. Observe the same mock fields without writing them. Bound
     * the wait from the last input, independently of setup and scheduling. */
    a->last_input_ns = test5j_mono_ns();
    const uint64_t final_wait_ns = 500ULL * 1000000ULL;
    for (;;) {
        bool cleared =
            atomic_load_explicit(&g_fake_cvar.fval, memory_order_acquire) == 0 &&
            atomic_load_explicit(&g_fake_cvar.val, memory_order_acquire) == 0 &&
            atomic_load_explicit(&g_fake_default_byte, memory_order_acquire) == 0;
        /* Sample time after reading so a preempted observer cannot pass late. */
        uint64_t observed_ns = test5j_mono_ns();
        if (observed_ns - a->last_input_ns >= final_wait_ns) break;
        if (cleared) {
            a->consumed_ns = observed_ns;
            break;
        }
        usleep(1000);
    }
    /* On timeout consumed_ns stays zero and the test must fail, even if
     * the values change between the timeout and the final assertions. */
    __atomic_store_n(a->running, 0, __ATOMIC_RELEASE);
    return NULL;
}

/* The same 22 full nodes + 2 bucket reads round to 22.1 KiB for two
 * different causes. Exercise the real walker without any game process. */
static bool test_retail_slots(void) {
    uint8_t memory[32 * 1024] = {0};
    bfs_arena_t a = { 0x7C40000000ULL, memory, sizeof(memory) };
    uint8_t *desc = memory + 1024 + 0x98;
    uint8_t *table[] = {memory + 2048, memory + 2112, memory + 2176};
    write_u64(memory + 0x58, a.base_va + 1024);
    for (unsigned j = 0; j < 20; j++)
        write_u64(memory + 0x100 + 8*j, a.base_va + 4096 + 1024*j);
    setup_desc_array(desc, a.base_va + 2048, a.base_va + 2112, a.base_va + 2176, 0);
    setup_b1_table(table[0], 3, 6);
    setup_b2_table(table[1], true);
    setup_b3_table(table[2]);
    cnwow_retail_bfs_result_t r;
    const uint32_t tails[] = {0xDEADBEEFu, 0x12345678u, 1u};
    unsigned accepted = 0, tested = 0;
    bool ok = true;
    for (unsigned i = 0; i < 3; i++) {
        for (unsigned j = 0; j < 8; j++) {
            uint8_t *slot = table[i] + j*8;
            if (read_u32(slot) != 0xfffffffeu) continue;
            tested++;
            write_u32(slot + 4, tails[i]);
            cnwow_retail_bfs_walk_with_boundary(bfs_arena_read, bfs_arena_boundary, &a,
                                               a.base_va, 1, 64, 1024, &r);
            if (r.count == 1 && r.items[0].val_addr == a.base_va + 2048 + 28 &&
                r.items[0].cur_val == 6 && r.vm_read_calls == 25 &&
                r.checks.nonzero_tail_matches == 1 && r.checks.candidates == 1 &&
                r.nodes_visited == 22 && r.bytes_read == 22*1024 + 192) accepted++;
            write_u32(slot + 4, 0);
        }
    }
    /* Simultaneous nonzero padding in all three maps. */
    for (unsigned i = 0; i < 3; i++) write_u32(table[i] + 60, tails[i]);
    cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &a, a.base_va, 1, 64, 1024, &r);
    bool combined = (r.count == 1 && r.vm_read_calls == 25 && r.checks.nonzero_tail_matches == 1);
    for (unsigned i = 0; i < 3; i++) write_u32(table[i] + 60, 0);
    /* Empty count correct, required sibling missing. */
    setup_b2_table(table[1], false);
    cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &a, a.base_va, 1, 64, 1024, &r);
    bool sibling = r.count == 0 && r.bytes_read == 22*1024 + 128;
    setup_b2_table(table[1], true);
    /* Check duplicates including one out-of-range value, keeping count consistent. */
    write_u64(desc + 0x18, 2);
    write_u32(table[0], 6);
    for (unsigned v = 11; v <= 12; ++v) {
        write_u32(table[0] + 4, v);
        cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &a, a.base_va, 1, 64, 1024, &r);
        ok &= r.count == 0;
    }
    write_u64(desc + 0x18, 1);
    setup_b1_table(table[0], 3, 6);
    /* Replacing an occupied, non-required record must not hide a reserved marker. */
    write_u32(table[2] + 8, UINT32_MAX);
    cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &a, a.base_va, 1, 64, 1024, &r);
    bool reserved = r.count == 0;
    /* All four rejection classes stop at the first failed column, even if
     * a preceding column had nonzero unused bytes. Reuse r to check reset. */
    setup_b3_table(table[2]);
    bool counters = true;
    const unsigned required[] = {3, 4, 0};
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned t = 0; t < 4; ++t) {
            uint8_t *key = table[i] + 8 * required[i];
            uint32_t saved = read_u32(key);
            size_t full_size = a.size;
            if (i) write_u32(table[i-1] + 60, 1);
            if (t == 0) a.size = (size_t)(table[i] - memory);
            if (t == 1) write_u32(table[i] + 56, 42);
            if (t == 2) write_u32(key, UINT32_MAX);
            if (t == 3) write_u32(key, 99);
            cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &a, a.base_va, 1, 64, 1024, &r);
            counters &= r.count == 0 && r.checks.candidates == 1 &&
                        r.checks.nonzero_tail_matches == 0 && r.dependent_read_failures == (t == 0);
            for (unsigned k = 0; k < 3; k++) {
                counters &= r.checks.read_errors[k] == (k == i && t == 0) &&
                            r.checks.bad_counts[k] == (k == i && t == 1) &&
                            r.checks.reserved[k] == (k == i && t == 2) &&
                            r.checks.bad_records[k] == (k == i && t == 3);
            }
            if (i) write_u32(table[i-1] + 60, 0);
            a.size = full_size;
            write_u32(table[i] + 56, 0xfffffffeu);
            write_u32(key, saved);
        }
    }
    /* Also remove the second mandatory record from each sibling. */
    for (unsigned i = 1; i < 3; i++) {
        uint8_t *key = table[i] + (i == 1 ? 40 : 24);
        uint32_t saved = read_u32(key);
        write_u32(key, 99);
        cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &a, a.base_va, 1, 64, 1024, &r);
        counters &= r.count == 0 && r.checks.bad_records[i] == 1;
        write_u32(key, saved);
    }
    write_u32(table[0] + 28, 12);
    cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &a, a.base_va, 1, 64, 1024, &r);
    counters &= r.count == 0 && r.checks.bad_records[0] == 1;
    write_u32(table[0] + 28, 11);
    cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &a, a.base_va, 1, 64, 1024, &r);
    counters &= r.count == 1 && r.checks.nonzero_tail_matches == 0 && !r.checks.bad_records[0];
    write_u64(desc + 0x08, 7); /* Ineligible header never counts as a candidate. */
    cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &a, a.base_va, 1, 64, 1024, &r);
    counters &= r.count == 0 && r.checks.candidates == 0;
    printf("[Test 4c Checks] columns=3 causes=4 counters=%d\n", counters);
    printf("[Test 4c Retail slots] single=%u/%u combined=%d missing-rejected=%d duplicate-rejected=%d reserved-rejected=%d\n",
           accepted, tested, combined, sibling, ok, reserved);
    return tested == 15 && accepted == tested && combined && sibling && ok && reserved && counters;
}

int main(int argc, char **argv) {
    (void)argc;
    setvbuf(stdout, NULL, _IOLBF, 0);
    int fails = 0;

    /* ---- Test 1: cnwow_inspect_binary_ex fast + malformed Mach-O rejection + local WoW binaries ---- */
    {
        cnwow_binary_info_t self_fast;
        char err[256] = {0};
        if (!cnwow_inspect_binary_ex(argv[0], false, &self_fast, err, sizeof(err)) || !self_fast.valid) {
            printf("  FAIL Test 1 self Mach-O inspect: %s\n", err);
            fails++;
        } else {
            printf("[Test 1.self] UUID=%s __DATA=[0x%llX..0x%llX)\n",
                   self_fast.uuid_str,
                   (unsigned long long)self_fast.data_rva_start,
                   (unsigned long long)self_fast.data_rva_end);
            /* Invalid task/base must fail cleanly */
            cnwow_binary_info_t bad_mem;
            if (cnwow_inspect_binary_from_task(mach_task_self(), 0, NULL, false, &bad_mem, err, sizeof(err))) {
                printf("  FAIL Test 1.mem base=0 unexpectedly succeeded\n");
                fails++;
            }

            /* Truncated / missing-UUID Mach-O MUST fail closed (#16) */
            {
                char bad_macho[160];
                snprintf(bad_macho, sizeof(bad_macho), "/tmp/cnwow-bad-macho-%d", (int)getpid());
                FILE *bf = fopen(bad_macho, "wb");
                if (bf) {
                    struct {
                        struct mach_header_64 mh;
                        struct segment_command_64 text_seg;
                        struct section_64 text_sect;
                        struct segment_command_64 data_seg;
                        struct load_command bad_lc;
                    } fake;
                    memset(&fake, 0, sizeof(fake));
                    fake.mh.magic = MH_MAGIC_64;
                    fake.mh.cputype = CPU_TYPE_ARM64;
                    fake.mh.ncmds = 3;
                    fake.mh.sizeofcmds = sizeof(fake.text_seg) + sizeof(fake.text_sect) +
                                         sizeof(fake.data_seg) + sizeof(fake.bad_lc);
                    fake.text_seg.cmd = LC_SEGMENT_64;
                    fake.text_seg.cmdsize = sizeof(fake.text_seg) + sizeof(fake.text_sect);
                    strcpy(fake.text_seg.segname, "__TEXT");
                    fake.text_seg.vmaddr = 0x100000000ULL;
                    fake.text_seg.vmsize = 0x4000ULL;
                    fake.text_seg.nsects = 1;
                    strcpy(fake.text_sect.sectname, "__text");
                    fake.text_sect.addr = 0x100000400ULL;
                    fake.text_sect.size = 0x100ULL;
                    fake.data_seg.cmd = LC_SEGMENT_64;
                    fake.data_seg.cmdsize = sizeof(fake.data_seg);
                    strcpy(fake.data_seg.segname, "__DATA");
                    fake.data_seg.vmaddr = 0x100004000ULL;
                    fake.data_seg.vmsize = 0x4000ULL;
                    fake.bad_lc.cmd = 0x99;
                    fake.bad_lc.cmdsize = 0x1000; /* overflows sizeofcmds */
                    fwrite(&fake, 1, sizeof(fake), bf);
                    fclose(bf);
                    cnwow_binary_info_t bad_info;
                    if (cnwow_inspect_binary_ex(bad_macho, false, &bad_info, err, sizeof(err))) {
                        printf("  FAIL Test 1.bad truncated load command unexpectedly succeeded\n");
                        fails++;
                    }
                    /* Valid cmdsizes but missing LC_UUID must also fail */
                    fake.mh.ncmds = 2;
                    fake.mh.sizeofcmds = sizeof(fake.text_seg) + sizeof(fake.text_sect) + sizeof(fake.data_seg);
                    bf = fopen(bad_macho, "wb");
                    if (bf) {
                        fwrite(&fake, 1, sizeof(fake.mh) + fake.mh.sizeofcmds, bf);
                        fclose(bf);
                        if (cnwow_inspect_binary_ex(bad_macho, false, &bad_info, err, sizeof(err))) {
                            printf("  FAIL Test 1.bad missing LC_UUID unexpectedly succeeded\n");
                            fails++;
                        }
                    }
                    /* Unaligned 64-bit load command (cmdsize=12 before LC_SEGMENT_64) MUST fail cleanly without UBSan misalignment */
                    {
                        uint8_t ubuf[256];
                        memset(ubuf, 0, sizeof(ubuf));
                        struct mach_header_64 umh;
                        memset(&umh, 0, sizeof(umh));
                        umh.magic = MH_MAGIC_64;
                        umh.cputype = CPU_TYPE_ARM64;
                        umh.ncmds = 2;
                        struct load_command ulc = { .cmd = 0x99, .cmdsize = 12 };
                        struct segment_command_64 useg;
                        memset(&useg, 0, sizeof(useg));
                        useg.cmd = LC_SEGMENT_64;
                        useg.cmdsize = sizeof(useg);
                        strcpy(useg.segname, "__TEXT");
                        useg.vmaddr = 0x100000000ULL;
                        useg.vmsize = 0x4000ULL;
                        umh.sizeofcmds = ulc.cmdsize + useg.cmdsize;
                        memcpy(ubuf, &umh, sizeof(umh));
                        memcpy(ubuf + sizeof(umh), &ulc, sizeof(ulc));
                        memcpy(ubuf + sizeof(umh) + 12, &useg, sizeof(useg));
                        bf = fopen(bad_macho, "wb");
                        if (bf) {
                            fwrite(ubuf, 1, sizeof(umh) + umh.sizeofcmds, bf);
                            fclose(bf);
                            if (cnwow_inspect_binary_ex(bad_macho, false, &bad_info, err, sizeof(err))) {
                                printf("  FAIL Test 1.bad unaligned cmdsize=12 unexpectedly succeeded\n");
                                fails++;
                            }
                        }
                    }
                    unlink(bad_macho);
                }
            }
        }

        const char *bins[2] = {
            "/Applications/World of Warcraft/_forever_/World of Warcraft.app/Contents/MacOS/World of Warcraft",
            "/Applications/World of Warcraft/_retail_/World of Warcraft.app/Contents/MacOS/World of Warcraft"
        };
        for (int i = 0; i < 2; i++) {
            if (access(bins[i], R_OK) != 0) {
                printf("[Test 1.%d] skipped (local WoW binary not installed)\n", i);
                continue;
            }
            cnwow_binary_info_t fast_info, full_info;
            double t0 = now_ms();
            bool ok_fast = cnwow_inspect_binary_ex(bins[i], false, &fast_info, err, sizeof(err));
            double t1 = now_ms();
            bool ok_full = cnwow_inspect_binary_ex(bins[i], true, &full_info, err, sizeof(err));
            double t2 = now_ms();
            printf("[Test 1.%d] fast=%.2fms (ok=%d, has_str=%d) | full=%.2fms (ok=%d, has_str=%d, str_rva=0x%llX) | UUID=%s\n",
                   i, t1 - t0, ok_fast, fast_info.has_override_str,
                   t2 - t1, ok_full, full_info.has_override_str,
                   (unsigned long long)full_info.override_str_rva, fast_info.uuid_str);
            if (!ok_fast || !ok_full || fast_info.has_override_str || !full_info.has_override_str ||
                fast_info.data_rva_start != full_info.data_rva_start ||
                fast_info.data_rva_end != full_info.data_rva_end) {
                printf("  FAIL Test 1.%d\n", i);
                fails++;
            }
        }
    }

    /* ---- Test 2: cnwow_read_wtf_value (BOM, mixed case, duplicate keys, unquoted, missing) ---- */
    {
        char tmpdir[128], wtfdir[160], wtffile[192], fake_exec[256];
        snprintf(tmpdir, sizeof(tmpdir), "/tmp/cnwow-wtf-test-%d", (int)getpid());
        snprintf(wtfdir, sizeof(wtfdir), "%s/WTF", tmpdir);
        snprintf(wtffile, sizeof(wtffile), "%s/Config.wtf", wtfdir);
        snprintf(fake_exec, sizeof(fake_exec), "%s/World of Warcraft.app/Contents/MacOS/World of Warcraft", tmpdir);

        mkdir(tmpdir, 0755);
        mkdir(wtfdir, 0755);
        FILE *fp = fopen(wtffile, "wb");
        const char *sample = "\xEF\xBB\xBFSET portal \"CN\"\r\n  set   PORTAL   \"US\" \r\nSET textLocale enUS\n";
        if (!fp) {
            fails++;
        } else {
            fwrite(sample, 1, strlen(sample), fp);
            fclose(fp);
            char portal[64] = {0}, loc[64] = {0}, missing[32] = {0};
            bool ps = cnwow_read_wtf_value(fake_exec, "portal", portal, sizeof(portal));
            bool ls = cnwow_read_wtf_value(fake_exec, "textLocale", loc, sizeof(loc));
            bool ms = cnwow_read_wtf_value(fake_exec, "nonExistentKey", missing, sizeof(missing));
            printf("[Test 2 Config.wtf] portal=%s(%d) textLocale=%s(%d) missing=%d\n", portal, ps, loc, ls, ms);
            if (!ps || strcmp(portal, "US") != 0 || !ls || strcmp(loc, "enUS") != 0 || ms) fails++;

            /* Invalid last occurrence (empty string or missing closing quote) MUST invalidate earlier CN */
            fp = fopen(wtffile, "wb");
            const char *empty_last = "SET portal \"CN\"\nSET portal \"\"\n";
            fwrite(empty_last, 1, strlen(empty_last), fp);
            fclose(fp);
            if (cnwow_read_wtf_value(fake_exec, "portal", portal, sizeof(portal)) || portal[0] != '\0') {
                printf("  FAIL Test 2 empty last portal did not clear earlier CN\n");
                fails++;
            }

            fp = fopen(wtffile, "wb");
            const char *unclosed = "SET portal \"CN\"\nSET portal \"US\n";
            fwrite(unclosed, 1, strlen(unclosed), fp);
            fclose(fp);
            if (cnwow_read_wtf_value_ex(fake_exec, "portal", portal, sizeof(portal)) != CNWOW_WTF_NOT_FOUND ||
                portal[0] != '\0') {
                printf("  FAIL Test 2 unterminated quoted portal did not fail closed\n");
                fails++;
            }

            /* Overlong >511-byte unrelated line MUST drain to '\n' so its tail cannot spoof SET portal */
            fp = fopen(wtffile, "wb");
            if (fp) {
                fprintf(fp, "SET portal \"CN\"\nSET longNote \"");
                for (int k = 0; k < 1024; k++) fputc('x', fp);
                fprintf(fp, "SET portal \"US\"\"\n# ");
                for (int k = 0; k < 600; k++) fputc('y', fp);
                fprintf(fp, "SET portal \"EU\"\nSET textLocale \"zhCN\"\n");
                fclose(fp);
                char lp[32] = {0}, ll[32] = {0};
                if (cnwow_read_wtf_value_ex(fake_exec, "portal", lp, sizeof(lp)) != CNWOW_WTF_OK ||
                    strcmp(lp, "CN") != 0 ||
                    cnwow_read_wtf_value_ex(fake_exec, "textLocale", ll, sizeof(ll)) != CNWOW_WTF_OK ||
                    strcmp(ll, "zhCN") != 0) {
                    printf("  FAIL Test 2 overlong unrelated line corrupted portal='%s' locale='%s'\n", lp, ll);
                    fails++;
                }
            }

            /* Valid long SET portal lines (>600 leading spaces & >600 inter-token spaces) MUST override earlier value */
            fp = fopen(wtffile, "wb");
            if (fp) {
                fprintf(fp, "SET portal \"CN\"\n");
                for (int k = 0; k < 600; k++) fputc(' ', fp);
                fprintf(fp, "SET");
                for (int k = 0; k < 600; k++) fputc('\t', fp);
                fprintf(fp, "portal");
                for (int k = 0; k < 600; k++) fputc(' ', fp);
                fprintf(fp, "\"US\"\n");
                fclose(fp);
                char lp[32] = {0};
                if (cnwow_read_wtf_value_ex(fake_exec, "portal", lp, sizeof(lp)) != CNWOW_WTF_OK ||
                    strcmp(lp, "US") != 0) {
                    printf("  FAIL Test 2 valid long SET portal line returned '%s' (expected 'US')\n", lp);
                    fails++;
                }
            }

            /* Valid long SET portal "CN" line (>600 leading spaces) MUST still parse cleanly */
            fp = fopen(wtffile, "wb");
            if (fp) {
                for (int k = 0; k < 600; k++) fputc(' ', fp);
                fprintf(fp, "SET portal \"CN\"");
                fclose(fp);
                char lp[32] = {0};
                if (cnwow_read_wtf_value_ex(fake_exec, "portal", lp, sizeof(lp)) != CNWOW_WTF_OK ||
                    strcmp(lp, "CN") != 0) {
                    printf("  FAIL Test 2 valid long CN line without trailing NL returned '%s'\n", lp);
                    fails++;
                }
            }

            /* Last SET portal declaration unparseable/overlong/unterminated/trailing-tokens MUST invalidate earlier CN (fail-closed) */
            for (int mode = 0; mode < 8; mode++) {
                fp = fopen(wtffile, "wb");
                if (fp) {
                    fprintf(fp, "SET portal \"CN\"\n");
                    if (mode == 0) {
                        for (int k = 0; k < 600; k++) fputc(' ', fp);
                        fprintf(fp, "SET portal \"UNTERMINATED\n");
                    } else if (mode == 1) {
                        fprintf(fp, "SET portal \"");
                        for (int k = 0; k < 200; k++) fputc('A', fp);
                        fprintf(fp, "\"\n");
                    } else if (mode == 2) {
                        fprintf(fp, "SET portal ");
                        for (int k = 0; k < 200; k++) fputc('B', fp);
                        fprintf(fp, "\n");
                    } else if (mode == 3) {
                        for (int k = 0; k < 600; k++) fputc(' ', fp);
                        fprintf(fp, "SET portal\n");
                    } else if (mode == 4) {
                        /* R7 P3 #15: extra quoted value on same SET line */
                        fprintf(fp, "SET portal \"CN\" \"US\"\n");
                    } else if (mode == 5) {
                        /* R7 P3 #15: extra unquoted value after quoted value */
                        fprintf(fp, "SET portal \"CN\" US\n");
                    } else if (mode == 6) {
                        /* R7 P3 #15: extra unquoted value after unquoted value */
                        fprintf(fp, "SET portal CN US\n");
                    } else {
                        /* R7 P3 #15: trailing non-whitespace immediately after closing quote */
                        fprintf(fp, "SET portal \"CN\"junk\n");
                    }
                    fclose(fp);
                    char lp[32] = {0};
                    cnwow_wtf_status_t bst = cnwow_read_wtf_value_ex(fake_exec, "portal", lp, sizeof(lp));
                    if (bst != CNWOW_WTF_NOT_FOUND || lp[0] != '\0') {
                        printf("  FAIL Test 2 unparseable last portal mode=%d leaked st=%d val='%s'\n",
                               mode, (int)bst, lp);
                        fails++;
                    }
                }
            }

            /* Valid trailing horizontal whitespace / CRLF MUST still succeed (R7 P3 #15) */
            {
                const char *valid_trails[] = {
                    "SET portal \"CN\"   \t \r\n",
                    "SET portal CN   \t\n",
                };
                for (int k = 0; k < 2; k++) {
                    fp = fopen(wtffile, "wb");
                    if (fp) {
                        fwrite(valid_trails[k], 1, strlen(valid_trails[k]), fp);
                        fclose(fp);
                        char lp[32] = {0};
                        if (cnwow_read_wtf_value_ex(fake_exec, "portal", lp, sizeof(lp)) != CNWOW_WTF_OK ||
                            strcmp(lp, "CN") != 0) {
                            printf("  FAIL Test 2 valid trailing whitespace case %d failed ('%s')\n", k, lp);
                            fails++;
                        }
                    }
                }
            }

            /* Caller output buffer too small for value MUST fail closed instead of truncating "CN_FAKE" -> "CN" */
            fp = fopen(wtffile, "wb");
            if (fp) {
                fprintf(fp, "SET portal \"CN_FAKE\"\n");
                fclose(fp);
                char tiny[3] = {0};
                if (cnwow_read_wtf_value_ex(fake_exec, "portal", tiny, sizeof(tiny)) != CNWOW_WTF_NOT_FOUND ||
                    tiny[0] != '\0') {
                    printf("  FAIL Test 2 small buffer truncated value to '%s'\n", tiny);
                    fails++;
                }
            }

            /* Mid-read stream I/O error (EIO / EPERM) after valid earlier entry MUST fail closed
             * (use an unrelated trailing line so syntax alone would NOT clear the earlier value!) */
            {
                const char *neutral_prefix = "SET sampleKey \"GOOD\"\nSET unrelatedKey \"partial";
                mock_io_stream_t m_eio = { neutral_prefix, strlen(neutral_prefix), 0, EIO };
                FILE *efp = funopen(&m_eio, mock_io_read, NULL, NULL, NULL);
                char val[32] = "SENTINEL";
                cnwow_wtf_status_t est = efp ? cnwow_read_wtf_value_fp(efp, "sampleKey", val, sizeof(val)) : CNWOW_WTF_OK;
                if (efp) fclose(efp);
                if (est != CNWOW_WTF_NOT_FOUND || val[0] != '\0') {
                    printf("  FAIL Test 2 mid-read EIO (neutral key) leaked st=%d val='%s'\n", (int)est, val);
                    fails++;
                }

                const char *portal_prefix = "SET portal \"CN\"\nSET unrelatedKey \"partial";
                mock_io_stream_t m_portal_eio = { portal_prefix, strlen(portal_prefix), 0, EIO };
                efp = funopen(&m_portal_eio, mock_io_read, NULL, NULL, NULL);
                strcpy(val, "SENTINEL");
                est = efp ? cnwow_read_wtf_value_fp(efp, "portal", val, sizeof(val)) : CNWOW_WTF_OK;
                if (efp) fclose(efp);
                if (est != CNWOW_WTF_NOT_FOUND || val[0] != '\0') {
                    printf("  FAIL Test 2 mid-read EIO (portal) leaked st=%d val='%s'\n", (int)est, val);
                    fails++;
                }

                /* Also test EIO right after newline (at byte 0 of line 2) */
                const char *after_nl = "SET portal \"CN\"\n";
                mock_io_stream_t m_after_nl = { after_nl, strlen(after_nl), 0, EIO };
                efp = funopen(&m_after_nl, mock_io_read, NULL, NULL, NULL);
                strcpy(val, "SENTINEL");
                est = efp ? cnwow_read_wtf_value_fp(efp, "portal", val, sizeof(val)) : CNWOW_WTF_OK;
                if (efp) fclose(efp);
                if (est != CNWOW_WTF_NOT_FOUND || val[0] != '\0') {
                    printf("  FAIL Test 2 EIO at line-2 start leaked st=%d val='%s'\n", (int)est, val);
                    fails++;
                }

                mock_io_stream_t m_portal_eperm = { portal_prefix, strlen(portal_prefix), 0, EPERM };
                efp = funopen(&m_portal_eperm, mock_io_read, NULL, NULL, NULL);
                strcpy(val, "SENTINEL");
                est = efp ? cnwow_read_wtf_value_fp(efp, "portal", val, sizeof(val)) : CNWOW_WTF_OK;
                if (efp) fclose(efp);
                if (est != CNWOW_WTF_PERM_DENIED || val[0] != '\0') {
                    printf("  FAIL Test 2 mid-read EPERM expected PERM_DENIED(2) & empty, got st=%d val='%s'\n", (int)est, val);
                    fails++;
                }

                const char *clean_ok = "SET sampleKey \"GOOD\"\nSET unrelatedKey \"ok\"\n";
                mock_io_stream_t m_ok = { clean_ok, strlen(clean_ok), 0, 0 };
                efp = funopen(&m_ok, mock_io_read, NULL, NULL, NULL);
                val[0] = '\0';
                est = efp ? cnwow_read_wtf_value_fp(efp, "sampleKey", val, sizeof(val)) : CNWOW_WTF_NOT_FOUND;
                if (efp) fclose(efp);
                if (est != CNWOW_WTF_OK || strcmp(val, "GOOD") != 0) {
                    printf("  FAIL Test 2 clean stream EOF failed st=%d val='%s'\n", (int)est, val);
                    fails++;
                }
            }

            /* Permission denied (EACCES/EPERM) MUST return CNWOW_WTF_PERM_DENIED instead of NOT_FOUND */
            if (geteuid() != 0) {
                chmod(wtffile, 0000);
                cnwow_wtf_status_t pst = cnwow_read_wtf_value_ex(fake_exec, "portal", portal, sizeof(portal));
                chmod(wtffile, 0644);
                if (pst != CNWOW_WTF_PERM_DENIED) {
                    printf("  FAIL Test 2 chmod 0000 expected PERM_DENIED(2), got %d\n", (int)pst);
                    fails++;
                }
            }
        }
        unlink(wtffile);
        /* Missing file MUST return CNWOW_WTF_NOT_FOUND */
        {
            char dummy[16] = {0};
            if (cnwow_read_wtf_value_ex(fake_exec, "portal", dummy, sizeof(dummy)) != CNWOW_WTF_NOT_FOUND) {
                printf("  FAIL Test 2 missing Config.wtf expected NOT_FOUND\n");
                fails++;
            }
        }
        rmdir(wtfdir);
        rmdir(tmpdir);

        /* Ancestor directory literally named "World of Warcraft.app" MUST use the LAST marker for both flavor & Config.wtf (#20) */
        {
            char rootd[160], decoy_app[200], retail_d[240], rwtf_d[260], rwtf_f[280], nested_exec[360];
            snprintf(rootd, sizeof(rootd), "/tmp/cnwow-nest-%d", (int)getpid());
            snprintf(decoy_app, sizeof(decoy_app), "%s/World of Warcraft.app", rootd);
            snprintf(retail_d, sizeof(retail_d), "%s/_retail_", decoy_app);
            snprintf(rwtf_d, sizeof(rwtf_d), "%s/WTF", retail_d);
            snprintf(rwtf_f, sizeof(rwtf_f), "%s/Config.wtf", rwtf_d);
            snprintf(nested_exec, sizeof(nested_exec), "%s/World of Warcraft.app/Contents/MacOS/World of Warcraft", retail_d);
            mkdir(rootd, 0755);
            mkdir(decoy_app, 0755);
            mkdir(retail_d, 0755);
            mkdir(rwtf_d, 0755);
            FILE *nf = fopen(rwtf_f, "wb");
            if (nf) {
                const char *cn = "SET portal \"CN\"\n";
                fwrite(cn, 1, strlen(cn), nf);
                fclose(nf);
            }
            char np[32] = {0};
            if (cnwow_flavor_from_path(nested_exec) != CNWOW_FLAVOR_RETAIL ||
                cnwow_read_wtf_value_ex(nested_exec, "portal", np, sizeof(np)) != CNWOW_WTF_OK ||
                strcmp(np, "CN") != 0) {
                printf("  FAIL Test 2 nested World of Warcraft.app path mismatch (portal=%s)\n", np);
                fails++;
            }
            unlink(rwtf_f);
            rmdir(rwtf_d);
            rmdir(retail_d);
            rmdir(decoy_app);
            rmdir(rootd);
        }

        /* Direct parent flavor classification (ancestor _retail_ must NOT spoof _classic_; APFS case-insensitive) */
        if (cnwow_flavor_from_path("/Volumes/_retail_/WoW/_classic_/World of Warcraft.app/Contents/MacOS/World of Warcraft") != CNWOW_FLAVOR_CLASSIC ||
            cnwow_flavor_from_path("/Volumes/_classic_/WoW/_forever_/World of Warcraft.app/Contents/MacOS/World of Warcraft") != CNWOW_FLAVOR_FOREVER ||
            cnwow_flavor_from_path("/Applications/World of Warcraft/_retail_/World of Warcraft.app/Contents/MacOS/World of Warcraft") != CNWOW_FLAVOR_RETAIL ||
            cnwow_flavor_from_path("/Volumes/SSD/WoW/_RETAIL_/World of Warcraft.app/Contents/MacOS/World of Warcraft") != CNWOW_FLAVOR_RETAIL ||
            cnwow_flavor_from_path("/Volumes/SSD/WoW/_Forever_/World of Warcraft.app/Contents/MacOS/World of Warcraft") != CNWOW_FLAVOR_FOREVER ||
            cnwow_flavor_from_path("/Volumes/SSD/WoW/_CLASSIC_/World of Warcraft.app/Contents/MacOS/World of Warcraft") != CNWOW_FLAVOR_CLASSIC) {
            printf("  FAIL Test 2 direct-parent / case-insensitive flavor check failed\n");
            fails++;
        }
    }

    /* ---- Test 3: cnwow_scan_processes reused buffer + non-negative return ---- */
    {
        cnwow_proc_t procs[16];
        bool bnet = false;
        int n0 = cnwow_scan_processes(procs, 16, &bnet);
        if (n0 < 0) {
            printf("  FAIL Test 3 initial scan returned %d\n", n0);
            fails++;
        }
        bool bnet_me = false, bnet_other = true;
        int n_me = cnwow_scan_processes_for_uid(procs, 16, &bnet_me, true, geteuid());
        if (n_me < 0) {
            printf("  FAIL Test 3 uid-filtered scan (self) returned %d\n", n_me);
            fails++;
        } else {
            for (int i = 0; i < n_me; i++) {
                if (procs[i].uid != geteuid()) {
                    printf("  FAIL Test 3 uid mismatch: got %u expected %u\n", (unsigned)procs[i].uid, (unsigned)geteuid());
                    fails++;
                }
            }
        }
        int n_other = cnwow_scan_processes_for_uid(procs, 16, &bnet_other, true, (uid_t)65534);
        if (n_other != 0 || bnet_other) {
            printf("  FAIL Test 3 uid-filtered scan (65534) returned n=%d bnet=%d\n", n_other, bnet_other);
            fails++;
        }
        struct rusage r0, r1;
        getrusage(RUSAGE_SELF, &r0);
        const int N = 100;
        for (int i = 0; i < N; i++) {
            if (cnwow_scan_processes(procs, 16, &bnet) < 0) fails++;
        }
        getrusage(RUSAGE_SELF, &r1);
        double cpu_ms = ((r1.ru_utime.tv_sec - r0.ru_utime.tv_sec) + (r1.ru_stime.tv_sec - r0.ru_stime.tv_sec)) * 1000.0
                      + ((r1.ru_utime.tv_usec - r0.ru_utime.tv_usec) + (r1.ru_stime.tv_usec - r0.ru_stime.tv_usec)) / 1000.0;
        printf("[Test 3 Scan] %d scans = %.1fms CPU (%.3fms/call) | bnet=%d\n", N, cpu_ms, cpu_ms / N, bnet);
    }

    /* ---- Test 4a & 4b: Pure macOS-Native Retail g_LocaleDB Direct Engine (zero NEON, zero heap scan) ---- */
    {
        /* 4a: Strictly read-only bounded BFS walker (R13 overflow/truncation/conflict/gap) */
        const size_t ARENA_SZ = 256 * 1024;
        uint8_t *arena_mem = (uint8_t *)calloc(1, ARENA_SZ);
        if (!arena_mem) {
            printf("  FAIL Test 4a OOM\n");
            fails++;
        } else {
            bfs_arena_t arena = { 0x7C40000000ULL, arena_mem, ARENA_SZ };
            uint64_t root_va = arena.base_va + 0x1000ULL;
            uint64_t holder_va = arena.base_va + 0x2000ULL;
            uint64_t b1_va = arena.base_va + 0x4000ULL;
            uint64_t b2_va = arena.base_va + 0x4100ULL;
            uint64_t b3_va = arena.base_va + 0x4200ULL;

            setup_b1_table(arena_mem + 0x4000, 3, 6);
            setup_b2_table(arena_mem + 0x4100, true);
            setup_b3_table(arena_mem + 0x4200);
            write_u64(arena_mem + 0x1000 + 0x58, holder_va);
            setup_desc_array(arena_mem + 0x2000 + 0x98, b1_va, b2_va, b3_va, 0);

            cnwow_retail_bfs_result_t r1;
            cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &arena, root_va, 1, 64, 1024, &r1);
            bool ok_1 = (r1.count == 1 &&
                         r1.items[0].val_addr == b1_va + 3ULL * 8ULL + 4ULL &&
                         r1.items[0].desc_addr == holder_va + 0x98ULL &&
                         r1.items[0].cur_val == 6u &&
                         r1.items[0].depth == 1 &&
                         r1.items[0].hop_offs[0] == 0x58u &&
                         r1.items[0].hop_offs[1] == 0x98u &&
                         !r1.capacity_overflow && !r1.node_budget_truncated &&
                         !r1.capture_gap && !r1.same_addr_conflict &&
                         read_u32(arena_mem + 0x4000 + 28) == 6u);

            cnwow_retail_bfs_result_t r_trunc;
            cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &arena, root_va, 1, 1, 1024, &r_trunc);
            bool ok_trunc = (r_trunc.count == 0 && r_trunc.node_budget_truncated && !r_trunc.capture_gap);

            cnwow_retail_bfs_result_t r_gap;
            cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &arena, arena.base_va + ARENA_SZ + 0x1000ULL, 1, 64, 1024, &r_gap);
            bool ok_gap = (r_gap.count == 0 && r_gap.capture_gap);

            setup_desc_array(arena_mem + 0x2000 + 0x120, b1_va, b2_va, b3_va, 0);
            cnwow_retail_bfs_result_t r_conf;
            cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &arena, root_va, 1, 64, 1024, &r_conf);
            bool ok_conf = (r_conf.count == 1 && r_conf.same_addr_conflict);

            memset(arena_mem, 0, ARENA_SZ);
            setup_b2_table(arena_mem + 0x4100, true);
            setup_b3_table(arena_mem + 0x4200);
            for (int k = 0; k < 65; k++) {
                uint64_t node_va = arena.base_va + 0x10000ULL + (uint64_t)k * 0x200ULL;
                uint64_t kb1_va  = arena.base_va + 0x30000ULL + (uint64_t)k * 0x80ULL;
                setup_b1_table(arena_mem + 0x30000 + (size_t)k * 0x80u, 2, 6);
                setup_desc_array(arena_mem + 0x10000 + (size_t)k * 0x200u, kb1_va, b2_va, b3_va, 0);
                write_u64(arena_mem + 0x1000 + (size_t)k * 8u, node_va);
            }
            cnwow_retail_bfs_result_t r_ovf;
            cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &arena, root_va, 1, 128, 1024, &r_ovf);
            bool ok_ovf = (r_ovf.count == CNWOW_RETAIL_BFS_MAX_HITS && r_ovf.capacity_overflow &&
                           !r_ovf.node_budget_truncated && !r_ovf.capture_gap);

            printf("[Test 4a RetailBFS]    hit=%d trunc=%d gap=%d conf=%d ovf65=%d(cnt=%d)\n",
                   ok_1 ? 1 : 0, ok_trunc ? 1 : 0, ok_gap ? 1 : 0, ok_conf ? 1 : 0,
                   ok_ovf ? 1 : 0, r_ovf.count);
            if (!ok_1 || !ok_trunc || !ok_gap || !ok_conf || !ok_ovf) {
                printf("  FAIL Test 4a Retail bounded BFS!\n");
                fails++;
            }
            free(arena_mem);
        }

        /* 4b: Live cnwow_patch_retail_locale_direct_ex on self __DATA g_fake_locale_db -> holder -> B1/B2/B3 */
        cnwow_binary_info_t rbin;
        char rerr[128] = {0};
        uint64_t rbase = 0;
        char rmeth[32] = {0};
        if (!cnwow_inspect_binary_ex(argv[0], false, &rbin, rerr, sizeof(rerr)) ||
            !cnwow_get_main_base(mach_task_self(), &rbase, rmeth, sizeof(rmeth))) {
            printf("  FAIL Test 4b self inspect/base: %s\n", rerr);
            fails++;
        } else {
            uint64_t ldb_rva = (uint64_t)(uintptr_t)g_fake_locale_db - rbase;
            uint8_t *holder = (uint8_t *)calloc(1, 2048);
            uint8_t *sb1 = (uint8_t *)calloc(1, 64);
            uint8_t *sb1_bad = (uint8_t *)calloc(1, 64);
            uint8_t *sb2 = (uint8_t *)calloc(1, 64);
            uint8_t *sb2_bad = (uint8_t *)calloc(1, 64);
            uint8_t *sb3 = (uint8_t *)calloc(1, 64);
            if (!holder || !sb1 || !sb1_bad || !sb2 || !sb2_bad || !sb3) {
                printf("  FAIL Test 4b OOM\n");
                fails++;
            } else {
                setup_b1_table(sb1, 7, 6);
                setup_b1_table(sb1_bad, 3, 6);
                setup_b2_table(sb2, true);
                setup_b2_table(sb2_bad, false);
                setup_b3_table(sb3);
                memset(g_fake_locale_db, 0, sizeof(g_fake_locale_db));
                write_u64(g_fake_locale_db + 0x58, (uint64_t)(uintptr_t)holder);
                setup_desc_array(holder + 0x98,  (uint64_t)(uintptr_t)sb1,     (uint64_t)(uintptr_t)sb2,     (uint64_t)(uintptr_t)sb3, 0xCAFEBABEu);
                setup_desc_array(holder + 0x180, (uint64_t)(uintptr_t)sb1_bad, (uint64_t)(uintptr_t)sb2_bad, (uint64_t)(uintptr_t)sb3, 0);

                cnwow_retail_direct_t d1, d2, d_bad_uuid, d_bad_rva;
                int p1 = cnwow_patch_retail_locale_direct_ex(getpid(), 0, &rbin, ldb_rva, 11, &d1);
                int p2 = cnwow_patch_retail_locale_direct_ex(getpid(), 0, &rbin, ldb_rva, 11, &d2);

                /* Only our own fixture. The bad sibling stays untouched, and
                 * padding in all three maps survives both patch and recheck. */
                write_u32(sb1 + 60, 6);
                write_u32(sb1 + 4, 0xdeadbeefu);
                write_u32(sb2 + 4, 0x12345678u);
                write_u32(sb3 + 60, 1);
                cnwow_retail_direct_t dirty, recheck;
                int n = cnwow_patch_retail_locale_direct_ex(getpid(), 0, &rbin, ldb_rva, 11, &dirty);
                int n2 = cnwow_patch_retail_locale_direct_ex(getpid(), 0, &rbin, ldb_rva, 11, &recheck);
                if (n != 1 || dirty.matched != 1 || dirty.checks.nonzero_tail_matches != 1 ||
                    dirty.checks.bad_records[1] != 1 || dirty.checks.candidates != 2 ||
                    n2 != 0 || recheck.already_target != 1 || recheck.checks.nonzero_tail_matches != 1 ||
                    read_u32(sb1 + 60) != 11 || read_u32(sb1_bad + 28) != 6 ||
                    read_u32(sb1 + 4) != 0xdeadbeefu || read_u32(sb2 + 4) != 0x12345678u ||
                    read_u32(sb3 + 60) != 1) {
                    printf("  FAIL Test 4b unused slot values or adjacent candidate changed\n");
                    fails++;
                }

                /* Negative: mismatched UUID & out-of-__DATA RVA must fail closed with capture_gap=1 & 0 writes */
                write_u32(sb1 + 60, 6);
                cnwow_binary_info_t bad_uuid_bin = rbin;
                snprintf(bad_uuid_bin.uuid_str, sizeof(bad_uuid_bin.uuid_str), "00112233-4455-6677-8899-AABBCCDDEEFF");
                int p_uuid = cnwow_patch_retail_locale_direct_ex(getpid(), 0, &bad_uuid_bin, ldb_rva, 11, &d_bad_uuid);
                int p_rva  = cnwow_patch_retail_locale_direct_ex(getpid(), 0, &rbin, rbin.text_sect_rva, 11, &d_bad_rva);

                printf("[Test 4b RetailDirect] p1=%d(m=%d at=%d %lluus %lluB) p2=%d(at=%d) bad_u=%d bad_r=%d sb1_bad=%u\n",
                       p1, d1.matched, d1.already_target, (unsigned long long)d1.elapsed_us, (unsigned long long)d1.bytes_read,
                       p2, d2.already_target, d_bad_uuid.capture_gap ? 1 : 0, d_bad_rva.capture_gap ? 1 : 0,
                       read_u32(sb1_bad + 28));
                if (p1 != 1 || d1.matched != 1 || d1.patched != 1 || d1.already_target != 0 || d1.capture_gap || d1.conflict ||
                    p2 != 0 || d2.matched != 1 || d2.patched != 0 || d2.already_target != 1 || d2.capture_gap ||
                    p_uuid != 0 || !d_bad_uuid.capture_gap ||
                    p_rva != 0 || !d_bad_rva.capture_gap ||
                    read_u32(sb1 + 60) != 6u || read_u32(sb1_bad + 28) != 6u) {
                    printf("  FAIL Test 4b live direct g_LocaleDB patch!\n");
                    fails++;
                }
            }
            free(holder); free(sb1); free(sb1_bad); free(sb2); free(sb2_bad); free(sb3);
        }
    }

    if (!test_retail_slots()) fails++;

    /* ---- Test 5: Live Phase 1 (startup) + Phase 2 (login re-registration guard) via mach_vm_remap ---- */
    {
        cnwow_binary_info_t self_bin;
        char err[256] = {0};
        if (!cnwow_inspect_binary_ex(argv[0], false, &self_bin, err, sizeof(err))) {
            printf("  FAIL Test 5 inspect self (%s): %s\n", argv[0], err);
            fails++;
        } else {
            uint64_t self_base = 0;
            char m[32] = {0};
            if (!cnwow_get_main_base(mach_task_self(), &self_base, m, sizeof(m))) {
                printf("  FAIL Test 5 get_main_base\n");
                fails++;
            } else {
                uint64_t def_rva = (uint64_t)(uintptr_t)&g_fake_default_byte - self_base;
                uint64_t slot_rva = (uint64_t)(uintptr_t)&g_fake_cvar_slot - self_base;

                /* 5a: Valid inline "overrideArchive" CVar with (1.0f, 1) -> Phase 1 + Phase 2 both zero +0x14 */
                memset(&g_fake_cvar, 0, sizeof(g_fake_cvar));
                memcpy(g_fake_cvar.name, "overrideArchive", 16);
                atomic_store(&g_fake_default_byte, 0);
                atomic_store(&g_fake_cvar_slot, 0);
                atomic_store(&g_fake_cvar.fval, 0);
                atomic_store(&g_fake_cvar.val, 0);

                pthread_t sim;
                pthread_create(&sim, NULL, wow_sim_thread, NULL);

                volatile sig_atomic_t running = 1;
                phase1_test_ctx_t pctx;
                memset(&pctx, 0, sizeof(pctx));
                pctx.start_ms = now_ms();

                cnwow_pin_report_t rep;
                bool ok = cnwow_pin_uncensor_ex(
                    getpid(), &self_bin, def_rva, slot_rva,
                    3000, 1400, &running, test_on_phase1, &pctx, &rep
                );
                pthread_join(sim, NULL);

                uint8_t final_def = atomic_load(&g_fake_default_byte);
                uint32_t final_cvar = atomic_load(&g_fake_cvar.val);
                printf("[Test 5a Phase1+2]     ok=%d remap=%d | P1=%.0fms (saw=%llu, cvar=%d) | P2 late=%llu | def=%u cvar=%u\n",
                       ok, rep.used_remap, pctx.called_ms,
                       (unsigned long long)pctx.saw_nonzero, pctx.cvar_val,
                       (unsigned long long)rep.late_intercepts, final_def, final_cvar);
                if (!ok || !rep.used_remap || !pctx.called || pctx.called_ms > 1200.0 ||
                    pctx.saw_nonzero < 1 || pctx.cvar_val != 0 ||
                    rep.late_intercepts < 1 || final_def != 0 || final_cvar != 0) {
                    printf("  FAIL Test 5a!\n");
                    fails++;
                }

                /* 5b: Pointer-based name ("overrideArchive" via const char *) + (0.0f, 1) -> verified & zeroed */
                {
                    const char *kOvName = "overrideArchive";
                    memset(&g_fake_cvar, 0, sizeof(g_fake_cvar));
                    g_fake_cvar.name_ptr = (uint64_t)(uintptr_t)kOvName;
                    atomic_store(&g_fake_default_byte, 0);
                    atomic_store(&g_fake_cvar_slot, 0);
                    running = 1;
                    cvar_guard_sim_t cfg = {
                        .cptr = (uint64_t)(uintptr_t)&g_fake_cvar,
                        .fval_init = 0x00000000u,
                        .val_init = 1u,
                        .running_flag = NULL,
                        .stop_after_ms = 0
                    };
                    pthread_create(&sim, NULL, cvar_guard_sim_thread, &cfg);
                    bool ok_b = cnwow_pin_uncensor_ex(
                        getpid(), &self_bin, def_rva, slot_rva,
                        3000, 0, &running, NULL, NULL, &rep
                    );
                    pthread_join(sim, NULL);
                    uint32_t v_b = atomic_load(&g_fake_cvar.val);
                    printf("[Test 5b PtrName]      ok=%d cvar_after=%d final_val=%u\n", ok_b, rep.cvar_val_after, v_b);
                    if (!ok_b || rep.cvar_val_after != 0 || v_b != 0u) {
                        printf("  FAIL Test 5b!\n");
                        fails++;
                    }
                }

                /* 5c: Negative — wrong object ("otherCVar") MUST NOT overwrite +0x14 */
                {
                    memset(&g_fake_cvar, 0, sizeof(g_fake_cvar));
                    memcpy(g_fake_cvar.name, "otherCVar", 10);
                    atomic_store(&g_fake_default_byte, 0);
                    atomic_store(&g_fake_cvar_slot, 0);
                    running = 1;
                    cvar_guard_sim_t cfg = {
                        .cptr = (uint64_t)(uintptr_t)&g_fake_cvar,
                        .fval_init = 0x3F800000u,
                        .val_init = 1u,
                        .running_flag = &running,
                        .stop_after_ms = 200
                    };
                    pthread_create(&sim, NULL, cvar_guard_sim_thread, &cfg);
                    bool ok_c = cnwow_pin_uncensor_ex(
                        getpid(), &self_bin, def_rva, slot_rva,
                        3000, 0, &running, NULL, NULL, &rep
                    );
                    pthread_join(sim, NULL);
                    uint32_t v_c = atomic_load(&g_fake_cvar.val);
                    uint8_t d_c = atomic_load(&g_fake_default_byte);
                    printf("[Test 5c WrongObj]     ok=%d cvar_after=%d val=%u (exp 1) def=%u\n",
                           ok_c, rep.cvar_val_after, v_c, d_c);
                    if (!ok_c || rep.cvar_val_after != -1 || v_c != 1u || d_c != 0u) {
                        printf("  FAIL Test 5c!\n");
                        fails++;
                    }
                }

                /* 5d: Negative — Mach-O 64-bit pointer 0x00000001_07fe9250 at +0x10..+0x17 MUST NOT be corrupted */
                {
                    memset(&g_fake_cvar, 0, sizeof(g_fake_cvar));
                    memcpy(g_fake_cvar.name, "overrideArchive", 16);
                    atomic_store(&g_fake_default_byte, 0);
                    atomic_store(&g_fake_cvar_slot, 0);
                    running = 1;
                    cvar_guard_sim_t cfg = {
                        .cptr = (uint64_t)(uintptr_t)&g_fake_cvar,
                        .fval_init = 0x07FE9250u,
                        .val_init = 0x00000001u,
                        .running_flag = NULL,
                        .stop_after_ms = 0
                    };
                    pthread_create(&sim, NULL, cvar_guard_sim_thread, &cfg);
                    bool ok_d = cnwow_pin_uncensor_ex(
                        getpid(), &self_bin, def_rva, slot_rva,
                        3000, 0, &running, NULL, NULL, &rep
                    );
                    pthread_join(sim, NULL);
                    uint32_t lo_d = atomic_load(&g_fake_cvar.fval);
                    uint32_t hi_d = atomic_load(&g_fake_cvar.val);
                    printf("[Test 5d PtrAt+0x10]   ok=%d cvar_after=%d lo=0x%X hi=0x%X (exp untouched)\n",
                           ok_d, rep.cvar_val_after, lo_d, hi_d);
                    if (!ok_d || rep.cvar_val_after != -1 || lo_d != 0x07FE9250u || hi_d != 1u) {
                        printf("  FAIL Test 5d!\n");
                        fails++;
                    }
                }

                /* 5e: Negative — non-boolean int 0x12345678 at +0x14 MUST NOT be overwritten */
                {
                    memset(&g_fake_cvar, 0, sizeof(g_fake_cvar));
                    memcpy(g_fake_cvar.name, "overrideArchive", 16);
                    atomic_store(&g_fake_default_byte, 0);
                    atomic_store(&g_fake_cvar_slot, 0);
                    running = 1;
                    cvar_guard_sim_t cfg = {
                        .cptr = (uint64_t)(uintptr_t)&g_fake_cvar,
                        .fval_init = 0x00000000u,
                        .val_init = 0x12345678u,
                        .running_flag = NULL,
                        .stop_after_ms = 0
                    };
                    pthread_create(&sim, NULL, cvar_guard_sim_thread, &cfg);
                    bool ok_e = cnwow_pin_uncensor_ex(
                        getpid(), &self_bin, def_rva, slot_rva,
                        3000, 0, &running, NULL, NULL, &rep
                    );
                    pthread_join(sim, NULL);
                    uint32_t v_e = atomic_load(&g_fake_cvar.val);
                    printf("[Test 5e NonBoolVal]   ok=%d cvar_after=%d val=0x%X (exp 0x12345678)\n",
                           ok_e, rep.cvar_val_after, v_e);
                    if (!ok_e || rep.cvar_val_after != -1 || v_e != 0x12345678u) {
                        printf("  FAIL Test 5e!\n");
                        fails++;
                    }
                }

                /* 5f: Page-boundary guard page — CVar placed 256B before PROT_NONE page MUST still verify & zero */
                {
                    size_t psz = (size_t)getpagesize();
                    uint8_t *pages = (uint8_t *)mmap(NULL, psz * 2, PROT_READ | PROT_WRITE,
                                                     MAP_PRIVATE | MAP_ANON, -1, 0);
                    if (pages == MAP_FAILED) {
                        perror("mmap 5f");
                        fails++;
                    } else {
                        mprotect(pages + psz, psz, PROT_NONE);
                        fake_cvar_t *edge_cvar = (fake_cvar_t *)(pages + psz - 256);
                        memset(edge_cvar, 0, sizeof(*edge_cvar));
                        memcpy(edge_cvar->name, "overrideArchive", 16);
                        atomic_store(&g_fake_default_byte, 0);
                        atomic_store(&g_fake_cvar_slot, 0);
                        running = 1;
                        cvar_guard_sim_t cfg = {
                            .cptr = (uint64_t)(uintptr_t)edge_cvar,
                            .fval_init = 0x3F800000u,
                            .val_init = 1u,
                            .running_flag = NULL,
                            .stop_after_ms = 0
                        };
                        pthread_create(&sim, NULL, cvar_guard_sim_thread, &cfg);
                        bool ok_f = cnwow_pin_uncensor_ex(
                            getpid(), &self_bin, def_rva, slot_rva,
                            3000, 0, &running, NULL, NULL, &rep
                        );
                        pthread_join(sim, NULL);
                        uint32_t v_f = atomic_load(&edge_cvar->val);
                        printf("[Test 5f PageEdge]     ok=%d cvar_after=%d val=%u (exp 0)\n",
                               ok_f, rep.cvar_val_after, v_f);
                        if (!ok_f || rep.cvar_val_after != 0 || v_f != 0u) {
                            printf("  FAIL Test 5f!\n");
                            fails++;
                        }
                        munmap(pages, psz * 2);
                    }

                    /* 5g (R6 P1 #2 & P2 #5): Running Mach-O UUID mismatch & stale start_time_us MUST abort BEFORE any write! */
                    {
                        cnwow_binary_info_t wrong_uuid_bin = self_bin;
                        snprintf(wrong_uuid_bin.uuid_str, sizeof(wrong_uuid_bin.uuid_str),
                                 "00112233-4455-6677-8899-AABBCCDDEEFF");
                        atomic_store(&g_fake_default_byte, 1);
                        atomic_store(&g_fake_cvar_slot, 0);
                        running = 1;
                        bool ok_mismatch = cnwow_pin_uncensor_ex(
                            getpid(), &wrong_uuid_bin, def_rva, slot_rva,
                            400, 0, &running, NULL, NULL, &rep
                        );
                        if (ok_mismatch || rep.writes_ok != 0 || atomic_load(&g_fake_default_byte) != 1 ||
                            rep.identity_fail != CNWOW_ID_FAIL_MISMATCH) {
                            printf("  FAIL Test 5g UUID mismatch must not write (ok=%d writes=%llu byte=%u id_fail=%d)!\n",
                                   ok_mismatch, (unsigned long long)rep.writes_ok,
                                   (unsigned)atomic_load(&g_fake_default_byte), (int)rep.identity_fail);
                            fails++;
                        }

                        cnwow_binary_info_t wrong_full = self_bin;
                        wrong_full.has_override_str = true;
                        wrong_full.override_str_rva = wrong_full.text_sect_rva;
                        snprintf(wrong_full.uuid_str, sizeof(wrong_full.uuid_str),
                                 "00112233-4455-6677-8899-AABBCCDDEEFF");
                        cnwow_calibration_t cal_mm;
                        if (cnwow_auto_calibrate(mach_task_self(), self_base, &wrong_full, &cal_mm) ||
                            cal_mm.found || !cal_mm.terminal_error ||
                            cal_mm.identity_fail != CNWOW_ID_FAIL_MISMATCH) {
                            printf("  FAIL Test 5g auto_calibrate must reject mismatched running UUID!\n");
                            fails++;
                        }

                        /* Stale start_time_us on valid UUID MUST also abort before writing */
                        bool ok_stale = cnwow_pin_uncensor_inst_ex(
                            getpid(), 1ULL, &self_bin, def_rva, slot_rva,
                            400, 0, &running, NULL, NULL, &rep
                        );
                        if (ok_stale || rep.writes_ok != 0 || atomic_load(&g_fake_default_byte) != 1 ||
                            rep.identity_fail != CNWOW_ID_FAIL_MISMATCH) {
                            printf("  FAIL Test 5g stale start_time_us must not write!\n");
                            fails++;
                        }

                        /* Finding 02b: task_for_pid failure on a LIVE same-instance non-attachable process
                         * (forked Apple-signed /bin/sleep child as non-root) MUST classify as
                         * CNWOW_ID_FAIL_UNREADABLE (matching uncached path), whereas wrong start_time_us
                         * classifies as CNWOW_ID_FAIL_MISMATCH. Explicitly logs ran/skipped. */
                        const char *live_02b_status = "skipped";
                        if (geteuid() != 0) {
                            pid_t spid = fork();
                            if (spid == 0) {
                                execl("/bin/sleep", "sleep", "5", (char *)NULL);
                                _exit(127);
                            }
                            if (spid > 0) {
                                uint64_t sstart = 0;
                                char spath[PROC_PIDPATHINFO_MAXSIZE] = {0};
                                for (int wi = 0; wi < 100; wi++) {
                                    struct proc_bsdinfo binfo;
                                    if (proc_pidpath(spid, spath, sizeof(spath)) > 0 &&
                                        strstr(spath, "/sleep") != NULL &&
                                        proc_pidinfo(spid, PROC_PIDTBSDINFO, 0, &binfo, (int)sizeof(binfo)) == (int)sizeof(binfo)) {
                                        sstart = (uint64_t)binfo.pbi_start_tvsec * 1000000ULL + (uint64_t)binfo.pbi_start_tvusec;
                                        break;
                                    }
                                    usleep(10000);
                                }
                                if (sstart != 0 && cnwow_verify_proc_start_us(spid, sstart)) {
                                    cnwow_pin_report_t rep_s;
                                    bool ok_s = cnwow_pin_uncensor_inst_ex(
                                        spid, sstart, &self_bin, def_rva, slot_rva,
                                        400, 0, &running, NULL, NULL, &rep_s
                                    );
                                    live_02b_status = "ran";
                                    if (ok_s || rep_s.last_kr == KERN_SUCCESS ||
                                        rep_s.identity_fail != CNWOW_ID_FAIL_UNREADABLE) {
                                        printf("  FAIL Test 5g 02b live task_for_pid fail must report UNREADABLE (ok=%d kr=%d id_fail=%d)!\n",
                                               ok_s, (int)rep_s.last_kr, (int)rep_s.identity_fail);
                                        fails++;
                                    }
                                }
                                kill(spid, SIGKILL);
                                (void)waitpid(spid, NULL, 0);
                            }
                        }

                        cnwow_retail_direct_t rstats_stale;
                        uint64_t ldb_rva_stale = (uint64_t)(uintptr_t)g_fake_locale_db - self_base;
                        int rp_stale = cnwow_patch_retail_locale_direct_ex(getpid(), 1ULL, &self_bin, ldb_rva_stale, 11, &rstats_stale);
                        if (rp_stale != 0 || rstats_stale.patched != 0 || !rstats_stale.capture_gap) {
                            printf("  FAIL Test 5g stale start_time_us retail direct patch must fail closed!\n");
                            fails++;
                        }
                        printf("[Test 5g Identity+Start] uuid_mismatch_writes=%llu stale_writes=%llu (exp 0) 02b_live_attach=%s\n",
                               (unsigned long long)rep.writes_ok, (unsigned long long)rstats_stale.patched, live_02b_status);
                    }

                    /* 5h (R7 P2 #7): Pointer-slot width, alignment & overflow validation shared across atomic & VM readback */
                    {
                        cnwow_binary_info_t bchk;
                        memset(&bchk, 0, sizeof(bchk));
                        bchk.valid = true;
                        bchk.data_rva_start = 0x10000ULL;
                        bchk.data_rva_end   = 0x20000ULL;

                        if (cnwow_resolve_cvar_slot_addr(0x100000000ULL, &bchk, 0ULL) != 0ULL ||
                            cnwow_resolve_cvar_slot_addr(0x100000000ULL, &bchk, 0x10004ULL) != 0ULL ||
                            cnwow_resolve_cvar_slot_addr(0x100000004ULL, &bchk, 0x10008ULL) != 0ULL ||
                            cnwow_resolve_cvar_slot_addr(0x100000000ULL, &bchk, 0x1FFFCULL) != 0ULL ||
                            cnwow_resolve_cvar_slot_addr(0x100000000ULL, &bchk, UINT64_MAX - 4ULL) != 0ULL ||
                            cnwow_resolve_cvar_slot_addr(UINT64_MAX - 0x1000ULL, &bchk, 0x10000ULL) != 0ULL ||
                            cnwow_resolve_cvar_slot_addr(0x100000000ULL, &bchk, 0x10008ULL) != 0x100010008ULL ||
                            cnwow_resolve_cvar_slot_addr(0x100000000ULL, &bchk, 0x1FFF8ULL) != 0x10001FFF8ULL) {
                            printf("  FAIL Test 5h cnwow_resolve_cvar_slot_addr bounds/alignment/overflow!\n");
                            fails++;
                        }

                        /* Live pin with misaligned cvar_ptr_rva MUST ignore slot for BOTH atomic loop & final readback */
                        atomic_store(&g_fake_default_byte, 1);
                        atomic_store(&g_fake_cvar_slot, 0);
                        running = 1;
                        bool ok_mis = cnwow_pin_uncensor_ex(
                            getpid(), &self_bin, def_rva, slot_rva + 4ULL,
                            150, 0, &running, NULL, NULL, &rep
                        );
                        if (!ok_mis || rep.cvar_val_after != -1 || atomic_load(&g_fake_default_byte) != 0) {
                            printf("  FAIL Test 5h misaligned cvar_ptr_rva live guard (ok=%d cvar_after=%d)!\n",
                                   ok_mis, rep.cvar_val_after);
                            fails++;
                        }
                        printf("[Test 5h SlotAlign]    ok=%d cvar_after=%d (exp -1)\n", ok_mis, rep.cvar_val_after);
                    }

                    /* 5i (R7): Cross-page cvar_slot_addr MUST NEVER be written to (zero TOCTOU lost-update),
                     * while cross-page read-only slot monitoring still detects & zeroes [CVar* + 0x14] cleanly. */
                    {
                        uint64_t cp_def_addr  = (uint64_t)(uintptr_t)&g_cross_page_data[0];
                        uint64_t cp_slot_addr = (uint64_t)(uintptr_t)&g_cross_page_data[16384];
                        uint64_t cp_def_rva   = cp_def_addr - self_base;
                        uint64_t cp_slot_rva  = cp_slot_addr - self_base;
                        _Atomic uint8_t  *cp_def_p  = (_Atomic uint8_t *)&g_cross_page_data[0];
                        _Atomic uint64_t *cp_slot_p = (_Atomic uint64_t *)&g_cross_page_data[16384];

                        if ((cp_def_addr & ~16383ULL) == (cp_slot_addr & ~16383ULL)) {
                            printf("  FAIL Test 5i cross-page fixture unexpectedly landed on same 16KB page!\n");
                            fails++;
                        }

                        /* Subcase 1: Pre-existing non-zero pointer sentinel must remain untouched byte-for-byte */
                        memset(&g_fake_cvar, 0, sizeof(g_fake_cvar));
                        strcpy(g_fake_cvar.name, "overrideArchive");
                        atomic_store(&g_fake_cvar.fval, 0x3F800000u);
                        atomic_store(&g_fake_cvar.val, 1);
                        atomic_store(cp_def_p, 1);
                        uint64_t exp_ptr = (uint64_t)(uintptr_t)&g_fake_cvar;
                        atomic_store(cp_slot_p, exp_ptr);
                        running = 1;
                        bool ok_cp = cnwow_pin_uncensor_ex(
                            getpid(), &self_bin, cp_def_rva, cp_slot_rva,
                            600, 0, &running, NULL, NULL, &rep
                        );
                        if (!ok_cp || !rep.used_remap ||
                            atomic_load(cp_def_p) != 0 ||
                            atomic_load(cp_slot_p) != exp_ptr ||
                            atomic_load(&g_fake_cvar.val) != 0 ||
                            rep.cvar_val_after != 0) {
                            printf("  FAIL Test 5i cross-page valid CVar* (ok=%d remap=%d def=%u slot=0x%llX exp=0x%llX val=%u after=%d)!\n",
                                   ok_cp, rep.used_remap, (unsigned)atomic_load(cp_def_p),
                                   (unsigned long long)atomic_load(cp_slot_p),
                                   (unsigned long long)exp_ptr,
                                   (unsigned)atomic_load(&g_fake_cvar.val), rep.cvar_val_after);
                            fails++;
                        }

                        /* Subcase 2: Non-pointer sentinel on cross-page slot must never be written/clobbered */
                        uint64_t sentinel = 0x1122334455667788ULL;
                        atomic_store(cp_def_p, 1);
                        atomic_store(cp_slot_p, sentinel);
                        running = 1;
                        bool ok_cp2 = cnwow_pin_uncensor_ex(
                            getpid(), &self_bin, cp_def_rva, cp_slot_rva,
                            120, 0, &running, NULL, NULL, &rep
                        );
                        if (!ok_cp2 || atomic_load(cp_slot_p) != sentinel || atomic_load(cp_def_p) != 0) {
                            printf("  FAIL Test 5i cross-page sentinel clobbered (slot=0x%llX exp=0x%llX)!\n",
                                   (unsigned long long)atomic_load(cp_slot_p), (unsigned long long)sentinel);
                            fails++;
                        }
                        printf("[Test 5i CrossPageR7]  ok=%d remap=%d cvar_after=0 sentinel_intact=1\n",
                               ok_cp && ok_cp2, rep.used_remap);
                    }

                    /* 5j (R8/R23): Time-driven Phase 1 & Phase 2 cancellation latency with nanosecond strict in-flight proof */
                    {
                        _Atomic uint64_t cancel_ns = 0;
                        _Atomic uint64_t p2_ready_ns = 0;

                        /* Subcase 1: Cancel during Phase 1 AFTER Phase 1 actively remapped & zeroed default byte */
                        atomic_store(&g_fake_default_byte, 1);
                        atomic_store(&g_fake_cvar_slot, 0);
                        running = 1;
                        test5j_cancel_args_t ca1 = { &running, 40u, &cancel_ns, NULL, &g_fake_default_byte };
                        pthread_t cth1;
                        pthread_create(&cth1, NULL, cancel_flag_after_ms_thread, &ca1);
                        bool ok_c1 = cnwow_pin_uncensor_ex(
                            getpid(), &self_bin, def_rva, slot_rva,
                            8000, 0, &running, NULL, NULL, &rep
                        );
                        uint64_t done1_ns = test5j_mono_ns();
                        pthread_join(cth1, NULL);
                        uint64_t c1_ns = atomic_load_explicit(&cancel_ns, memory_order_acquire);
                        bool p1_in_flight = (c1_ns != 0 && done1_ns > c1_ns);
                        uint64_t lag1_us = p1_in_flight ? ((done1_ns - c1_ns) / 1000ULL) : 999999999ULL;
                        uint64_t lag1_ms = lag1_us / 1000ULL;
                        if (!ok_c1 || !p1_in_flight || rep.elapsed_ms >= 500ULL || lag1_ms > 200ULL) {
                            printf("  FAIL Test 5j Phase 1 cancel latency (ok=%d in_flight=%d elapsed=%llums lag=%lluus)!\n",
                                   ok_c1, p1_in_flight ? 1 : 0, (unsigned long long)rep.elapsed_ms, (unsigned long long)lag1_us);
                            fails++;
                        }

                        /* Subcase 2: Cancel during Phase 2 strictly AFTER phase1_cb confirms Phase 2 entry */
                        memset(&g_fake_cvar, 0, sizeof(g_fake_cvar));
                        strcpy(g_fake_cvar.name, "overrideArchive");
                        atomic_store(&g_fake_cvar.fval, 0x3F800000u);
                        atomic_store(&g_fake_cvar.val, 1);
                        atomic_store(&g_fake_default_byte, 1);
                        atomic_store(&g_fake_cvar_slot, (uint64_t)(uintptr_t)&g_fake_cvar);
                        atomic_store(&cancel_ns, 0);
                        atomic_store(&p2_ready_ns, 0);
                        running = 1;
                        test5j_cancel_args_t ca2 = { &running, 60u, &cancel_ns, &p2_ready_ns, NULL };
                        pthread_t cth2;
                        pthread_create(&cth2, NULL, cancel_flag_after_ms_thread, &ca2);
                        bool ok_c2 = cnwow_pin_uncensor_ex(
                            getpid(), &self_bin, def_rva, slot_rva,
                            3500, 5000, &running, on_test5j_phase1_done, &p2_ready_ns, &rep
                        );
                        uint64_t done2_ns = test5j_mono_ns();
                        pthread_join(cth2, NULL);
                        uint64_t p2_ns = atomic_load_explicit(&p2_ready_ns, memory_order_acquire);
                        uint64_t c2_ns = atomic_load_explicit(&cancel_ns, memory_order_acquire);
                        bool p2_in_flight = (p2_ns != 0 && c2_ns > p2_ns && done2_ns > c2_ns);
                        uint64_t lag2_us = p2_in_flight ? ((done2_ns - c2_ns) / 1000ULL) : 999999999ULL;
                        uint64_t lag2_ms = lag2_us / 1000ULL;
                        if (!ok_c2 || !p2_in_flight || lag2_ms > 250ULL || rep.cvar_val_after != 0) {
                            printf("  FAIL Test 5j Phase 2 cancel latency (ok=%d in_flight=%d lag=%lluus cvar=%d)!\n",
                                   ok_c2, p2_in_flight ? 1 : 0, (unsigned long long)lag2_us, rep.cvar_val_after);
                            fails++;
                        }
                        printf("[Test 5j TimeCancelR8] P1_lag=%lluus(in_flight=%d) P2_lag=%llums(in_flight=%d)\n",
                               (unsigned long long)lag1_us, p1_in_flight ? 1 : 0,
                               (unsigned long long)lag2_ms, p2_in_flight ? 1 : 0);
                    }

                    /* 5k (2B): Throttled CVar* polling, zero periodic dirty writes & Phase 2 direct CVar* guard */
                    {
                        memset(&g_fake_cvar, 0, sizeof(g_fake_cvar));
                        memcpy(g_fake_cvar.name, "overrideArchive", 16);
                        atomic_store(&g_fake_default_byte, 0);
                        atomic_store(&g_fake_cvar_slot, 0);
                        atomic_store(&g_fake_cvar.fval, 0);
                        atomic_store(&g_fake_cvar.val, 0);
                        _Atomic uint64_t p1_done_ns = 0;
                        test5k_sim_args_t sa = { &p1_done_ns };
                        pthread_t sim5k;
                        pthread_create(&sim5k, NULL, test5k_direct_cvar_sim_thread, &sa);
                        running = 1;
                        cnwow_pin_report_t rep5k;
                        bool ok_5k = cnwow_pin_uncensor_ex(
                            getpid(), &self_bin, def_rva, slot_rva,
                            3000, 900, &running, on_test5j_phase1_done, &p1_done_ns, &rep5k
                        );
                        pthread_join(sim5k, NULL);

                        uint32_t final_cvar_5k = atomic_load(&g_fake_cvar.val);
                        uint32_t final_fval_5k = atomic_load(&g_fake_cvar.fval);
                        uint8_t final_def_5k = atomic_load(&g_fake_default_byte);
                        /* Exact 1:1 physical write accounting: 1 remote fault-in + 1 local PTE pre-fault
                         * + saw_nonzero_cnt + cvar_zero_writes (ZERO periodic dirty writes!) */
                        uint64_t exp_writes_5k = 2ULL + rep5k.saw_nonzero_cnt + rep5k.cvar_zero_writes;
                        printf("[Test 5k 2BThrottle]   ok=%d vm_reads=%llu writes=%llu(exp=%llu) cvar_zero=%llu late=%llu p1_cpu=%lluus p1_iters=%llu final=%u/%u/%u\n",
                               ok_5k, (unsigned long long)rep5k.cvar_vm_reads,
                               (unsigned long long)rep5k.writes_ok, (unsigned long long)exp_writes_5k,
                               (unsigned long long)rep5k.cvar_zero_writes, (unsigned long long)rep5k.late_intercepts,
                               (unsigned long long)rep5k.phase1_cpu_us, (unsigned long long)rep5k.phase1_iters,
                               final_def_5k, final_cvar_5k, final_fval_5k);
                        if (!ok_5k || !rep5k.used_remap ||
                            rep5k.cvar_vm_reads == 0 || rep5k.cvar_vm_reads >= 600ULL ||
                            rep5k.writes_ok != exp_writes_5k ||
                            rep5k.writes_ok != (rep5k.default_zero_writes + rep5k.cvar_zero_writes) ||
                            rep5k.cvar_zero_writes < 2ULL || rep5k.late_intercepts < 1ULL ||
                            rep5k.phase1_iters == 0 || rep5k.phase1_cpu_us == 0 ||
                            final_def_5k != 0 || final_cvar_5k != 0 || final_fval_5k != 0) {
                            printf("  FAIL Test 5k 2B throttle / zero dirty writes / Phase 2 direct CVar guard!\n");
                            fails++;
                        }
                    }
                }
            }
        }
    }

    /* ---- Test 6: ARM64 CVarBool ctor + interprocedural Base::Base object-identity proof ---- */
    {
        uint32_t t6a[] = { 0x39032002u, 0xd65f03c0u };
        uint32_t r6a = cnwow_ctor_find_default_field(t6a, 2);

        uint32_t t6b[] = { 0xaa0003f4u, 0x2a0203f3u, 0x94000010u, 0x3901029fu, 0x39032293u, 0xd65f03c0u };
        uint32_t r6b = cnwow_ctor_find_default_field(t6b, 6);

        uint32_t t6c[] = { 0x3900c01fu, 0x39032004u, 0xd65f03c0u };
        uint32_t r6c = cnwow_ctor_find_default_field(t6c, 3);

        uint32_t t6d[] = { 0xd503201fu, 0xd65f03c0u, 0x39032002u };
        uint32_t r6d = cnwow_ctor_find_default_field(t6d, 3);

        uint32_t t6e[] = { 0xaa0003f4u, 0x2a0203f3u, 0xb9400033u, 0x39020293u, 0xd65f03c0u };
        uint32_t r6e = cnwow_ctor_find_default_field(t6e, 5);

        /* Clobbered base register X0 or clobbered arg register (incl. LDADD/CAS/unknown) MUST return 0 */
        uint32_t t6f_movx0[]     = { 0xaa0803e0u, 0x39032002u, 0xd65f03c0u }; /* MOV X0, X8; STRB W2, [X0, #0xC8] */
        uint32_t t6f_addx0[]     = { 0x91004000u, 0x39032002u, 0xd65f03c0u }; /* ADD X0, X0, #0x10; STRB W2, [X0, #0xC8] */
        uint32_t t6f_ldrx0[]     = { 0xf9400020u, 0x39032002u, 0xd65f03c0u }; /* LDR X0, [X1]; STRB W2, [X0, #0xC8] */
        uint32_t t6f_ldpx0[]     = { 0xa9400500u, 0x39032002u, 0xd65f03c0u }; /* LDP X0, X1, [X8]; STRB W2, [X0, #0xC8] */
        uint32_t t6f_bl[]        = { 0x94000010u, 0x39032002u, 0xd65f03c0u }; /* BL +0x40; STRB W2, [X0, #0xC8] */
        uint32_t t6f_movzw4[]    = { 0x52800024u, 0x39032004u, 0xd65f03c0u }; /* MOVZ W4, #1; STRB W4, [X0, #0xC8] */
        uint32_t t6f_movzw2[]    = { 0x52800022u, 0x39032002u, 0xd65f03c0u }; /* MOVZ W2, #1; STRB W2, [X0, #0xC8] */
        uint32_t t6f_bl_clobx0[] = { 0xaa0203f3u, 0xaa0803e0u, 0x94000010u, 0x39032013u, 0xd65f03c0u };
        uint32_t t6f_bl2[]       = { 0xaa0203f3u, 0x94000010u, 0x94000020u, 0x39032013u, 0xd65f03c0u };
        uint32_t t6f_blr[]       = { 0xaa0203f3u, 0xd63f0100u, 0x39032013u, 0xd65f03c0u };
        uint32_t t6f_ldadd_x0[]  = { 0xf8280120u, 0x39032002u, 0xd65f03c0u }; /* LDADD X8, X0, [X9]; STRB W2, [X0, #0xC8] */
        uint32_t t6f_udf_x0[]    = { 0x00000000u, 0x39032002u, 0xd65f03c0u }; /* UDF #0 (unknown -> fail closed) */
        uint32_t r6f_bad =
            cnwow_ctor_find_default_field(t6f_movx0, 3) |
            cnwow_ctor_find_default_field(t6f_addx0, 3) |
            cnwow_ctor_find_default_field(t6f_ldrx0, 3) |
            cnwow_ctor_find_default_field(t6f_ldpx0, 3) |
            cnwow_ctor_find_default_field(t6f_bl, 3) |
            cnwow_ctor_find_default_field(t6f_movzw4, 3) |
            cnwow_ctor_find_default_field(t6f_movzw2, 3) |
            cnwow_ctor_find_default_field(t6f_bl_clobx0, 5) |
            cnwow_ctor_find_default_field(t6f_bl2, 5) |
            cnwow_ctor_find_default_field(t6f_blr, 4) |
            cnwow_ctor_find_default_field(t6f_ldadd_x0, 3) |
            cnwow_ctor_find_default_field(t6f_udf_x0, 3);

        /* Valid bool normalization (AND W8, W2, #1 and UXTB W8, W2) preserves provenance */
        uint32_t t6g_and[]  = { 0x12000048u, 0x39032008u, 0xd65f03c0u };
        uint32_t t6g_uxtb[] = { 0x53001c48u, 0x39032008u, 0xd65f03c0u };
        uint32_t r6g_and  = cnwow_ctor_find_default_field(t6g_and, 3);
        uint32_t r6g_uxtb = cnwow_ctor_find_default_field(t6g_uxtb, 3);

        /* Live Retail 12.1.7.71319 (UUID 511EEEFB) CVarBool::CVarBool @0xBBFA8 + Base::Base @0xB6874 */
        static const uint32_t k_retail_ctor[] = {
            0xd100c3ffu, 0xa9014ff4u, 0xa9027bfdu, 0x910083fdu,
            0xaa0603e8u, 0xaa0303e6u, 0xaa0203f3u, 0xaa0003f4u,
            0xf90003e7u, 0xd2800003u, 0xaa0803e7u, 0x97ffea28u,
            0x39032013u, 0xd001c388u, 0x910f0108u, 0xf9000008u,
            0x97ffff4bu, 0xaa0003e1u, 0xaa1403e0u, 0x97ffe9e9u,
            0xaa1403e0u, 0xa9427bfdu, 0xa9414ff4u, 0x9100c3ffu,
            0xd65f03c0u
        };
        static const uint32_t k_retail_base[] = {
            0xd10203ffu, 0xa90367fau, 0xa9045ff8u, 0xa90557f6u, 0xa9064ff4u, 0xa9077bfdu, 0x9101c3fdu, 0xaa0703f6u,
            0xaa0603f8u, 0xaa0503f7u, 0xaa0303f4u, 0xaa0203f5u, 0xaa0003f3u, 0xd001c2c8u, 0xf941f508u, 0xf9400108u,
            0xf90017e8u, 0xa900fc1fu, 0xd001c3a8u, 0x91360108u, 0x3203009au, 0xf9000008u, 0xb40002a1u, 0xd28464a8u,
            0xf2b08448u, 0xf2d39c88u, 0xf2f97e48u, 0x3940002bu, 0x3400024bu, 0x52800029u, 0xd280366au, 0xf2c0200au,
            0x13001d6bu, 0x5101056cu, 0x1100816du, 0x7100699fu, 0x1a8b31abu, 0xca0b0108u, 0x9b0a7d08u, 0x3869682bu,
            0x91000529u, 0x35fffeebu, 0x14000004u, 0xd2800008u, 0x90019181u, 0x911d6021u, 0xa9018668u, 0xaa0103e0u,
            0x94c88f85u, 0xaa1303e8u, 0x38058d1fu, 0xaa1303f9u, 0xf8040f28u, 0xa93ee320u, 0x293f5f3au, 0xb001a628u,
            0x3dc2e900u, 0x3c808320u, 0xb4000236u, 0xf9400bb7u, 0xd0fffe08u, 0x9139a108u, 0xd0fffe09u, 0x9139d129u,
            0xa9072668u, 0x52800300u, 0x52800101u, 0x52800122u, 0xd2800003u, 0x128000a4u, 0x52800005u, 0x94b2b7e4u,
            0xa9005c16u, 0xf9004260u, 0x14000004u, 0xb0fffca8u, 0x912ff108u, 0xa907227fu, 0x7901227fu, 0x2a1503e8u,
            0xf90003e8u, 0x900191a1u, 0x913d8021u, 0xaa1903e0u, 0x97fde5eeu, 0xaa1303e8u, 0x380b8d1fu, 0xa93e211fu,
            0x9001a609u, 0x3dc1ed20u, 0x3c9f0100u, 0xb40004d4u, 0xb9400688u, 0x29472a69u, 0x2a080128u, 0x32020108u,
            0xb9003a68u, 0x7100155fu, 0x54000061u, 0xb9400a88u, 0xb9003e68u, 0x91004289u, 0xf9400a8au, 0xf900066au,
            0xaa0a03e8u, 0xc8a8fd33u, 0xeb0a011fu, 0x54000100u, 0xaa0803e9u, 0xf9000668u, 0x9100428au, 0xc8a9fd53u,
            0xeb08013fu, 0xaa0903e8u, 0x54ffff61u, 0x39400288u, 0x340001a8u, 0xb0fffca8u, 0x912ff108u, 0xa900a3ffu,
            0x910023f4u, 0x910023e1u, 0xaa1303e0u, 0x97fffe6du, 0xf9400be8u, 0x91004280u, 0xd2800001u, 0x52800002u,
            0xd63f0100u, 0xf94017e8u, 0xd001c2c9u, 0xf941f529u, 0xf9400129u, 0xeb08013fu, 0x54000121u, 0xaa1303e0u,
            0xa9477bfdu, 0xa9464ff4u, 0xa94557f6u, 0xa9445ff8u, 0xa94367fau, 0x910203ffu, 0xd65f03c0u,
            0x94c88000u /* cold BL ___stack_chk_fail at ret_idx + 1 */
        };

        /* Live Forever 1.60.1.71346 (UUID 5289A0CD) CVarBool::CVarBool @0xBB208 + Base::Base @0xB5AE4 */
        static const uint32_t k_forever_ctor[] = {
            0xd100c3ffu, 0xa9014ff4u, 0xa9027bfdu, 0x910083fdu,
            0xaa0603e8u, 0xaa0303e6u, 0xaa0203f3u, 0xaa0003f4u,
            0xf90003e7u, 0xd2800003u, 0xaa0803e7u, 0x97ffea2cu,
            0x39032013u, 0xd001c1c8u, 0x91094108u, 0xf9000008u,
            0x97ffff4bu, 0xaa0003e1u, 0xaa1403e0u, 0x97ffe9edu,
            0xaa1403e0u, 0xa9427bfdu, 0xa9414ff4u, 0x9100c3ffu,
            0xd65f03c0u
        };
        static const uint32_t k_forever_base[] = {
            0xd10203ffu, 0xa90367fau, 0xa9045ff8u, 0xa90557f6u, 0xa9064ff4u, 0xa9077bfdu, 0x9101c3fdu, 0xaa0703f6u,
            0xaa0603f8u, 0xaa0503f7u, 0xaa0303f4u, 0xaa0203f5u, 0xaa0003f3u, 0xf001c108u, 0xf941f508u, 0xf9400108u,
            0xf90017e8u, 0xa900fc1fu, 0xf001c1e8u, 0x9130c108u, 0x3203009au, 0xf9000008u, 0xb40002a1u, 0xd28464a8u,
            0xf2b08448u, 0xf2d39c88u, 0xf2f97e48u, 0x3940002bu, 0x3400024bu, 0x52800029u, 0xd280366au, 0xf2c0200au,
            0x13001d6bu, 0x5101056cu, 0x1100816du, 0x7100699fu, 0x1a8b31abu, 0xca0b0108u, 0x9b0a7d08u, 0x3869682bu,
            0x91000529u, 0x35fffeebu, 0x14000004u, 0xd2800008u, 0xb0018fa1u, 0x91235421u, 0xa9018668u, 0xaa0103e0u,
            0x94c7a31fu, 0xaa1303e8u, 0x38058d1fu, 0xaa1303f9u, 0xf8040f28u, 0xa93ee320u, 0x293f5f3au, 0xf001a468u,
            0x3dc11100u, 0x3c808320u, 0xb4000236u, 0xf9400bb7u, 0xf0fffe08u, 0x911b0108u, 0xf0fffe09u, 0x911b3129u,
            0xa9072668u, 0x52800300u, 0x52800101u, 0x52800122u, 0xd2800003u, 0x128000a4u, 0x52800005u, 0x94b0ab8eu,
            0xa9005c16u, 0xf9004260u, 0x14000004u, 0xf0fffca8u, 0x91215108u, 0xa907227fu, 0x7901227fu, 0x2a1503e8u,
            0xf90003e8u, 0xb0018fc1u, 0x913ae821u, 0xaa1903e0u, 0x97fdea75u, 0xaa1303e8u, 0x380b8d1fu, 0xa93e211fu,
            0xd001a449u, 0x3dc01520u, 0x3c9f0100u, 0xb40004d4u, 0xb9400688u, 0x29472a69u, 0x2a080128u, 0x32020108u,
            0xb9003a68u, 0x7100155fu, 0x54000061u, 0xb9400a88u, 0xb9003e68u, 0x91004289u, 0xf9400a8au, 0xf900066au,
            0xaa0a03e8u, 0xc8a8fd33u, 0xeb0a011fu, 0x54000100u, 0xaa0803e9u, 0xf9000668u, 0x9100428au, 0xc8a9fd53u,
            0xeb08013fu, 0xaa0903e8u, 0x54ffff61u, 0x39400288u, 0x340001a8u, 0xf0fffca8u, 0x91215108u, 0xa900a3ffu,
            0x910023f4u, 0x910023e1u, 0xaa1303e0u, 0x97fffe6du, 0xf9400be8u, 0x91004280u, 0xd2800001u, 0x52800002u,
            0xd63f0100u, 0xf94017e8u, 0xf001c109u, 0xf941f529u, 0xf9400129u, 0xeb08013fu, 0x54000121u, 0xaa1303e0u,
            0xa9477bfdu, 0xa9464ff4u, 0xa94557f6u, 0xa9445ff8u, 0xa94367fau, 0x910203ffu, 0xd65f03c0u,
            0x94c7a000u /* cold BL ___stack_chk_fail at ret_idx + 1 */
        };

        /* Real WoW Retail custom ___stack_chk_fail @0x4000..0x4024: straight-line setup + BL + BRK #1 */
        static const uint32_t k_wow_noreturn_trap[] = {
            0xa9bf7bfdu, 0x910003fdu, 0xd0019703u, 0x911cfc63u,
            0x528010c0u, 0x72b0a200u, 0xd2800001u, 0x52800002u,
            0x94b5672cu, 0xd4200020u /* BRK #1 */
        };
        int n_trap      = (int)(sizeof(k_wow_noreturn_trap) / sizeof(k_wow_noreturn_trap[0]));
        int n_ret_ctor  = (int)(sizeof(k_retail_ctor) / sizeof(k_retail_ctor[0]));
        int n_ret_base  = (int)(sizeof(k_retail_base) / sizeof(k_retail_base[0]));
        int n_for_ctor  = (int)(sizeof(k_forever_ctor) / sizeof(k_forever_ctor[0]));
        int n_for_base  = (int)(sizeof(k_forever_base) / sizeof(k_forever_base[0]));

        /* Without callee proof OR without noreturn proof for cold BL target, post-BL X0 MUST fail closed (0/false)! */
        uint32_t r6h_no_callee = cnwow_ctor_find_default_field(k_retail_ctor, n_ret_ctor);
        uint64_t cold_rva_ret = 0, cold_rva_for = 0;
        bool r6h_ret_no_cold   = cnwow_callee_returns_arg0_ex(k_retail_base, n_ret_base, 0xB6874ULL, NULL, 0, &cold_rva_ret);
        bool r6h_for_no_cold   = cnwow_callee_returns_arg0_ex(k_forever_base, n_for_base, 0xB5AE4ULL, NULL, 0, &cold_rva_for);
        bool r6h_ret_callee    = cnwow_callee_returns_arg0_ex(k_retail_base, n_ret_base, 0xB6874ULL,
                                                              k_wow_noreturn_trap, n_trap, NULL);
        bool r6h_for_callee    = cnwow_callee_returns_arg0_ex(k_forever_base, n_for_base, 0xB5AE4ULL,
                                                              k_wow_noreturn_trap, n_trap, NULL);
        uint32_t r6h_retail    = cnwow_ctor_find_default_field_with_callee_ex(
            k_retail_ctor, n_ret_ctor, k_retail_base, n_ret_base, 0xB6874ULL, k_wow_noreturn_trap, n_trap);
        uint32_t r6h_forever   = cnwow_ctor_find_default_field_with_callee_ex(
            k_forever_ctor, n_for_ctor, k_forever_base, n_for_base, 0xB5AE4ULL, k_wow_noreturn_trap, n_trap);

        /* Adversarial counterexample A (prior round): ordinary helper returns ANOTHER object in X0, and caller writes
         * BOTH a static table pointer (`ADRP+ADD -> STR [X0,#0]`) AND bool field (`STRB W19, [X0,#0x40]`). */
        uint32_t t6i_helper_other_obj[] = {
            0xf9401000u, /* LDR X0, [X0, #0x20] — returns a different object! */
            0xd65f03c0u  /* RET */
        };
        uint32_t t6i_helper_alloc[] = {
            0xaa0003f3u, /* MOV X19, X0 */
            0x94000040u, /* BL malloc (returns new object in X0) */
            0xd65f03c0u  /* RET (returns X0 from malloc, NOT X19!) */
        };
        uint32_t t6i_caller_vtable_other[] = {
            0xaa0203f3u, /* MOV X19, X2 */
            0xaa0003f4u, /* MOV X20, X0 */
            0x94000010u, /* BL SomeHelper (returns another object) */
            0xd001c388u, /* ADRP X8, static_table */
            0x910f0108u, /* ADD X8, X8, #0x3C0 */
            0xf9000008u, /* STR X8, [X0, #0] (writes static table ptr to OTHER object!) */
            0x39010013u, /* STRB W19, [X0, #0x40] (writes bool to OTHER object!) */
            0xd65f03c0u  /* RET */
        };
        uint32_t t6i_caller_other_and_this[] = {
            0xaa0203f3u, /* MOV X19, X2 */
            0xaa0003f4u, /* MOV X20, X0 */
            0x94000010u, /* BL SomeHelper */
            0xd001c388u, 0x910f0108u, 0xf9000008u, /* static table ptr to [X0, #0] */
            0x39010013u, /* STRB W19, [X0, #0x40] */
            0x39032293u, /* STRB W19, [X20, #0xC8] (real `this`) */
            0xd65f03c0u  /* RET */
        };
        /* Adversarial counterexample B (caller branch): conditional branch skips restoring X0 = X20,
         * passing another object X8 on one path into a true return-arg0 callee! MUST return 0. */
        uint32_t t6i_caller_branch_skip[] = {
            0xaa0203f3u, /* MOV X19, X2 */
            0xaa0003f4u, /* MOV X20, X0 */
            0xaa0803e0u, /* MOV X0, X8 (another object on branch-taken path!) */
            0x34000041u, /* CBZ W1, +2 (skips MOV X0, X20 -> BL receives X8!) */
            0xaa1403e0u, /* MOV X0, X20 */
            0x94000010u, /* BL identity (returns arg0) */
            0x39010013u, /* STRB W19, [X0, #0x40] */
            0xd65f03c0u  /* RET */
        };
        uint32_t t6i_caller_bcond[]   = { 0x54000040u, 0x39032002u, 0xd65f03c0u }; /* B.EQ +2; STRB; RET */
        uint32_t t6i_caller_tbz[]     = { 0x36000041u, 0x39032002u, 0xd65f03c0u }; /* TBZ W1,#0,+2; STRB; RET */
        uint32_t t6i_caller_noterm[]  = { 0x39032002u, 0xd503201fu };              /* missing RET/B terminator */
        uint32_t cal_leaf_ok[]        = { 0xf9000401u, 0xd65f03c0u };              /* STR X1,[X0,#8]; RET */

        uint32_t r6i_vtable_other_rej =
            cnwow_ctor_find_default_field(t6i_caller_vtable_other, 8) |
            cnwow_ctor_find_default_field_with_callee(t6i_caller_vtable_other, 8, t6i_helper_other_obj, 2, 0x10000ULL) |
            cnwow_ctor_find_default_field_with_callee(t6i_caller_vtable_other, 8, t6i_helper_alloc, 3, 0x10000ULL) |
            cnwow_ctor_find_default_field_with_callee(t6i_caller_branch_skip, 8, cal_leaf_ok, 2, 0x10000ULL) |
            cnwow_ctor_find_default_field(t6i_caller_bcond, 3) |
            cnwow_ctor_find_default_field(t6i_caller_tbz, 3) |
            cnwow_ctor_find_default_field(t6i_caller_noterm, 2);
        /* When callee returns another object, caller's certain `this` (X20 -> 0xC8) still succeeds cleanly */
        uint32_t r6i_other_then_this = cnwow_ctor_find_default_field_with_callee(
            t6i_caller_other_and_this, 9, t6i_helper_other_obj, 2, 0x10000ULL);
        /* When callee DOES return `this`, two distinct stores (+0x40 on X0 and +0xC8 on X20) are ambiguous -> 0! */
        uint32_t r6i_ambig_with_base = cnwow_ctor_find_default_field_with_callee_ex(
            t6i_caller_other_and_this, 9, k_retail_base, n_ret_base, 0xB6874ULL, k_wow_noreturn_trap, n_trap);

        /* Adversarial counterexample C (cold BL returns to 2nd RET): real Base::Base layout with a RETURNING
         * cold BL target (and a 2nd RET right after the cold BL) MUST be rejected! */
        uint32_t cal_cold_ret_helper[] = { 0xf9401000u, 0xd65f03c0u }; /* returns another object! */
        uint32_t cal_cold_branch_trap[] = { 0x34000040u, 0xd4200020u, 0xd65f03c0u }; /* CBZ skips BRK -> RET */
        uint32_t cal_cold_no_trap[] = { 0xd503201fu, 0xd503201fu }; /* no BRK/UDF reached */
        uint32_t cal_cold_blr_trap[] = { 0xd63f0100u, 0xd4200020u }; /* indirect BLR before trap */
        uint32_t cal_base_with_ret2[sizeof(k_retail_base) / sizeof(k_retail_base[0]) + 1];
        memcpy(cal_base_with_ret2, k_retail_base, sizeof(k_retail_base));
        cal_base_with_ret2[n_ret_base] = 0xd65f03c0u; /* 2nd RET immediately after cold BL */
        uint32_t r6i_cold_ret_rej =
            cnwow_ctor_find_default_field_with_callee_ex(
                k_retail_ctor, n_ret_ctor, cal_base_with_ret2, n_ret_base + 1, 0xB6874ULL,
                cal_cold_ret_helper, 2) |
            cnwow_ctor_find_default_field_with_callee(
                k_retail_ctor, n_ret_ctor, cal_base_with_ret2, n_ret_base + 1, 0xB6874ULL);

        /* Exhaustive cnwow_callee_returns_arg0 + cnwow_insn_block_is_noreturn_trap proofs */
        uint32_t cal_cas_ro_ok[]    = { 0xaa0003f3u, 0xc8a8fd33u, 0xaa1303e0u, 0xd65f03c0u }; /* MOV X19,X0; CASAL X8,X19,[X9]; MOV X0,X19; RET */
        uint32_t cal_cas_clob[]     = { 0xaa0003f3u, 0xc8b3fd28u, 0xaa1303e0u, 0xd65f03c0u }; /* CASAL X19,X8,[X9] clobbers X19! */
        uint32_t cal_ldadd_clob[]   = { 0xaa0003f3u, 0xf8280133u, 0xaa1303e0u, 0xd65f03c0u }; /* LDADD X8,X19,[X9] clobbers X19! */
        uint32_t cal_mov32_trunc[]  = { 0x2a0003f3u, 0xaa1303e0u, 0xd65f03c0u }; /* 32-bit MOV W19,W0 truncates ptr! */
        uint32_t cal_loop_save[]    = { 0xaa0003f3u, 0x94000010u, 0x35ffffc1u, 0xaa1303e0u, 0xd65f03c0u }; /* CBNZ W1 -> idx 0 (save_idx)! */
        uint32_t cal_skip_restore[] = { 0xaa0003f3u, 0x94000010u, 0x34000061u, 0xaa1303e0u, 0xd503201fu, 0xd65f03c0u }; /* CBZ -> idx 5 (RET, skips MOV X0,X19)! */
        uint32_t cal_fake_bne_epi[] = {
            0xaa0003f3u, 0x94000010u, 0xeb08013fu, 0x54000061u, /* B.NE -> idx 6 (past RET!) */
            0xaa1303e0u, 0xd65f03c0u,
            0xaa0103e0u, 0xd65f03c0u  /* fake 2nd epilogue returning X1! */
        };
        uint32_t cal_br_indirect[]  = { 0xaa0003f3u, 0xd61f0100u, 0xaa1303e0u, 0xd65f03c0u }; /* BR X8 */
        uint32_t cal_clob_post[]    = { 0xaa0003f3u, 0xaa1303e0u, 0xaa0103e0u, 0xd65f03c0u }; /* MOV X0,X19; MOV X0,X1; RET */
        uint32_t cal_unknown_op[]   = { 0xaa0003f3u, 0x00000000u, 0xaa1303e0u, 0xd65f03c0u }; /* UDF in body -> fail closed */
        /* Real Retail Base::Base with cold stub replaced by direct BRK #1 passes without cold_target_insns,
         * while replacing with `MOV X0, X1` MUST fail! */
        uint32_t cal_direct_brk[sizeof(k_retail_base) / sizeof(k_retail_base[0])];
        memcpy(cal_direct_brk, k_retail_base, sizeof(cal_direct_brk));
        cal_direct_brk[n_ret_base - 1] = 0xd4200020u; /* direct BRK #1 */
        uint32_t cal_bad_cold[sizeof(k_retail_base) / sizeof(k_retail_base[0])];
        memcpy(cal_bad_cold, k_retail_base, sizeof(cal_bad_cold));
        cal_bad_cold[n_ret_base - 1] = 0xaa0103e0u; /* MOV X0, X1 instead of trap */

        /* v2.3.2: Schedule-resilient stack-canary prologue/epilogue verification (interleaved Clang -O2 instructions,
         * register-forwarding MOV, SP and X29 STUR/LDUR slots, short branchless leaf callee, post-B.NE LDP restore)
         * + adversarial rejections (mid-epilogue branch target, clobbered slot register, SP modified via SUB/AND/LD1/LDRAA,
         * overwritten prologue canary slot, leaf entry-loop back to idx 0, BL between B.NE and MOV X0, X19). */
        uint32_t cal_sched_sp[] = {
            0xd10103ffu, 0xaa0003f3u, 0x90000088u, 0xaa0103f4u, 0xf941f50au, 0x91000455u,
            0xf9400149u, 0xaa0303f6u, 0xf90017e9u, 0x94000010u, 0xf94017e8u, 0x9000008au,
            0x91000aabu, 0xf941f54au, 0xaa0803ecu, 0xf9400149u, 0xeb0c013fu, 0x54000081u,
            0xaa1303e0u, 0x910103ffu, 0xd65f03c0u, 0xd4200020u
        };
        uint32_t cal_sched_fp[] = {
            0xd10103ffu, 0x9100c3fdu, 0xaa0003f3u, 0x90000088u, 0xaa0103f4u, 0xf941f508u,
            0xf9400108u, 0xaa0203f5u, 0xf81e83a8u, 0x94000010u, 0x90000089u, 0xf85e83a8u,
            0xf941f529u, 0xaa0303f6u, 0xf9400129u, 0xeb09011fu, 0x54000081u, 0xaa1303e0u,
            0x910103ffu, 0xd65f03c0u, 0xd4200020u
        };
        uint32_t cal_sched_leaf[] = {
            0xd100c3ffu, 0x90000008u, 0xf941f508u, 0xf9400108u, 0xf90017e8u,
            0xb9001001u, 0xf94017e9u, 0x9000000au, 0xf941f54au, 0xf940014au,
            0xeb09015fu, 0x54000061u, 0x9100c3ffu, 0xd65f03c0u, 0xd4200020u
        };
        uint32_t cal_sched_post_bne_ldp[] = {
            0xd10103ffu, 0xaa0003f3u, 0x90000088u, 0xaa0103f4u, 0xf941f50au, 0x91000455u,
            0xf9400149u, 0xaa0303f6u, 0xf90017e9u, 0x94000010u, 0xf94017e8u, 0x9000008au,
            0x91000aabu, 0xf941f54au, 0xaa0803ecu, 0xf9400149u, 0xeb0c013fu, 0x540000a1u,
            0xa9417bfdu, /* LDP X29, X30, [SP, #0x10] scheduled between B.NE and MOV X0, X19 */
            0xaa1303e0u, 0x910103ffu, 0xd65f03c0u, 0xd4200020u
        };
        int n_sched_sp = (int)(sizeof(cal_sched_sp) / sizeof(cal_sched_sp[0]));
        int n_sched_fp = (int)(sizeof(cal_sched_fp) / sizeof(cal_sched_fp[0]));
        int n_sched_leaf = (int)(sizeof(cal_sched_leaf) / sizeof(cal_sched_leaf[0]));
        int n_sched_ldp = (int)(sizeof(cal_sched_post_bne_ldp) / sizeof(cal_sched_post_bne_ldp[0]));

        uint32_t cal_sched_mid_br[sizeof(cal_sched_sp) / sizeof(cal_sched_sp[0])];
        memcpy(cal_sched_mid_br, cal_sched_sp, sizeof(cal_sched_sp));
        cal_sched_mid_br[9] = 0xb4000041u; /* CBZ X1 -> idx 11 (skips LDR X8, [SP, #0x28] at idx 10!) */

        uint32_t cal_sched_clob_slot[sizeof(cal_sched_sp) / sizeof(cal_sched_sp[0])];
        memcpy(cal_sched_clob_slot, cal_sched_sp, sizeof(cal_sched_sp));
        cal_sched_clob_slot[14] = 0xaa0103ecu; /* MOV X12, X1 instead of MOV X12, X8 */

        uint32_t cal_sched_mod_sp[sizeof(cal_sched_sp) / sizeof(cal_sched_sp[0])];
        memcpy(cal_sched_mod_sp, cal_sched_sp, sizeof(cal_sched_sp));
        cal_sched_mod_sp[9] = 0xd10043ffu; /* SUB SP, SP, #0x10 between store and check! */

        uint32_t cal_sched_and_sp[sizeof(cal_sched_sp) / sizeof(cal_sched_sp[0])];
        memcpy(cal_sched_and_sp, cal_sched_sp, sizeof(cal_sched_sp));
        cal_sched_and_sp[9] = 0x927ced1fu; /* AND SP, X8, #-16 between store and check! */

        uint32_t cal_sched_ld1_sp[sizeof(cal_sched_sp) / sizeof(cal_sched_sp[0])];
        memcpy(cal_sched_ld1_sp, cal_sched_sp, sizeof(cal_sched_sp));
        cal_sched_ld1_sp[9] = 0x4cdf73e0u; /* LD1 {V0.16B}, [SP], #16 post-index SP update! */

        uint32_t cal_sched_ldraa_sp[sizeof(cal_sched_sp) / sizeof(cal_sched_sp[0])];
        memcpy(cal_sched_ldraa_sp, cal_sched_sp, sizeof(cal_sched_sp));
        cal_sched_ldraa_sp[9] = 0xf8201fe8u; /* LDRAA X8, [SP, #8]! PAC writeback SP update! */

        uint32_t cal_sched_overwrite[sizeof(cal_sched_sp) / sizeof(cal_sched_sp[0])];
        memcpy(cal_sched_overwrite, cal_sched_sp, sizeof(cal_sched_sp));
        cal_sched_overwrite[7] = 0xf90017e9u; /* STR X9, [SP, #0x28] (canary) */
        cal_sched_overwrite[8] = 0xf90017e1u; /* STR X1, [SP, #0x28] (overwrites canary with non-canary!) */

        uint32_t cal_sched_leaf_loop0[sizeof(cal_sched_leaf) / sizeof(cal_sched_leaf[0])];
        memcpy(cal_sched_leaf_loop0, cal_sched_leaf, sizeof(cal_sched_leaf));
        cal_sched_leaf_loop0[5] = 0xb4ffff61u; /* CBZ X1 -> idx 0 (re-enters SUB SP prologue!) */

        uint32_t cal_sched_post_bne_bl[sizeof(cal_sched_post_bne_ldp) / sizeof(cal_sched_post_bne_ldp[0])];
        memcpy(cal_sched_post_bne_bl, cal_sched_post_bne_ldp, sizeof(cal_sched_post_bne_ldp));
        cal_sched_post_bne_bl[18] = 0x94000010u; /* BL between B.NE and MOV X0, X19! */

        bool r6j_pos = cnwow_callee_returns_arg0(cal_leaf_ok, 2, 0x2000ULL) &&
                       cnwow_callee_returns_arg0(cal_cas_ro_ok, 4, 0x2000ULL) &&
                       cnwow_callee_returns_arg0(cal_direct_brk, n_ret_base, 0xB6874ULL) &&
                       cnwow_callee_returns_arg0(cal_sched_sp, n_sched_sp, 0x10000ULL) &&
                       cnwow_callee_returns_arg0(cal_sched_fp, n_sched_fp, 0x10000ULL) &&
                       cnwow_callee_returns_arg0(cal_sched_leaf, n_sched_leaf, 0x10000ULL) &&
                       cnwow_callee_returns_arg0(cal_sched_post_bne_ldp, n_sched_ldp, 0x10000ULL) &&
                       cnwow_ctor_find_default_field_with_callee(k_retail_ctor, n_ret_ctor, cal_sched_sp, n_sched_sp, 0x10000ULL) == 0xC8 &&
                       cnwow_insn_block_is_noreturn_trap(k_wow_noreturn_trap, n_trap);
        bool r6j_neg =
            r6h_ret_no_cold || r6h_for_no_cold ||
            cnwow_callee_returns_arg0(t6i_helper_other_obj, 2, 0x2000ULL) ||
            cnwow_callee_returns_arg0(t6i_helper_alloc, 3, 0x2000ULL) ||
            cnwow_callee_returns_arg0(cal_cas_clob, 4, 0x2000ULL) ||
            cnwow_callee_returns_arg0(cal_ldadd_clob, 4, 0x2000ULL) ||
            cnwow_callee_returns_arg0(cal_mov32_trunc, 3, 0x2000ULL) ||
            cnwow_callee_returns_arg0(cal_loop_save, 5, 0x2000ULL) ||
            cnwow_callee_returns_arg0(cal_skip_restore, 6, 0x2000ULL) ||
            cnwow_callee_returns_arg0(cal_fake_bne_epi, 8, 0x2000ULL) ||
            cnwow_callee_returns_arg0(cal_br_indirect, 4, 0x2000ULL) ||
            cnwow_callee_returns_arg0(cal_clob_post, 4, 0x2000ULL) ||
            cnwow_callee_returns_arg0(cal_unknown_op, 4, 0x2000ULL) ||
            cnwow_callee_returns_arg0(cal_bad_cold, n_ret_base, 0xB6874ULL) ||
            cnwow_callee_returns_arg0(cal_sched_mid_br, n_sched_sp, 0x10000ULL) ||
            cnwow_callee_returns_arg0(cal_sched_clob_slot, n_sched_sp, 0x10000ULL) ||
            cnwow_callee_returns_arg0(cal_sched_mod_sp, n_sched_sp, 0x10000ULL) ||
            cnwow_callee_returns_arg0(cal_sched_and_sp, n_sched_sp, 0x10000ULL) ||
            cnwow_callee_returns_arg0(cal_sched_ld1_sp, n_sched_sp, 0x10000ULL) ||
            cnwow_callee_returns_arg0(cal_sched_ldraa_sp, n_sched_sp, 0x10000ULL) ||
            cnwow_callee_returns_arg0(cal_sched_overwrite, n_sched_sp, 0x10000ULL) ||
            cnwow_callee_returns_arg0(cal_sched_leaf_loop0, n_sched_leaf, 0x10000ULL) ||
            cnwow_callee_returns_arg0(cal_sched_post_bne_bl, n_sched_ldp, 0x10000ULL) ||
            cnwow_callee_returns_arg0_ex(cal_base_with_ret2, n_ret_base + 1, 0xB6874ULL, cal_cold_ret_helper, 2, NULL) ||
            cnwow_insn_block_is_noreturn_trap(cal_cold_ret_helper, 2) ||
            cnwow_insn_block_is_noreturn_trap(cal_cold_branch_trap, 3) ||
            cnwow_insn_block_is_noreturn_trap(cal_cold_no_trap, 2) ||
            cnwow_insn_block_is_noreturn_trap(cal_cold_blr_trap, 2);

        uint32_t t6k_ambig_certain[] = { 0x39010002u, 0x39032002u, 0xd65f03c0u };
        uint32_t t6k_bl2_after_base[] = {
            0xaa0203f3u, 0xaa0003f4u, 0x94000010u, 0x94000020u,
            0x39032013u, 0xd001c388u, 0x910f0108u, 0xf9000008u, 0xd65f03c0u
        };
        uint32_t r6k_reject =
            cnwow_ctor_find_default_field(t6k_ambig_certain, 3) |
            cnwow_ctor_find_default_field_with_callee_ex(
                t6k_bl2_after_base, 9, k_retail_base, n_ret_base, 0xB6874ULL, k_wow_noreturn_trap, n_trap);

        /* 6l: Direct SP/X29 byte-range overlap rejections vs disjoint/indirect controls (Item 02 first half) */
        const uint32_t sp_overlap_ops[] = {
            0x3900a7e1u, /* STRB W1, [SP, #0x29]   -> [0x29, 0x2A) overlaps [0x28, 0x30) */
            0xb9002fe1u, /* STR  W1, [SP, #0x2C]   -> [0x2C, 0x30) overlaps [0x28, 0x30) */
            0xa9020be1u, /* STP  X1, X2, [SP, #0x20] -> [0x20, 0x30) overlaps [0x28, 0x30) */
            0x3d800be0u, /* STR  Q0, [SP, #0x20]   -> [0x20, 0x30) overlaps [0x28, 0x30) */
            0xf8226be1u, /* STR  X1, [SP, X2]      -> dynamic SP register-offset store */
            0x190293e1u, /* STLURB W1, [SP, #0x29] -> [0x29, 0x2A) overlaps [0x28, 0x30) */
            0xd90283e1u, /* STLUR  X1, [SP, #0x28] -> [0x28, 0x30) overlaps [0x28, 0x30) */
        };
        const uint32_t sp_disjoint_ops[] = {
            0xb90027e1u, /* STR  W1, [SP, #0x24]   -> [0x24, 0x28) adjacent below */
            0x3900c3e1u, /* STRB W1, [SP, #0x30]   -> [0x30, 0x31) adjacent above */
            0xa9018be1u, /* STP  X1, X2, [SP, #0x18] -> [0x18, 0x28) adjacent below */
            0x3d8007e0u, /* STR  Q0, [SP, #0x10]   -> [0x10, 0x20) disjoint */
            0xf9001422u, /* STR  X2, [X1, #0x28]   -> indirect non-stack store (intentionally allowed) */
            0xd94283e1u, /* LDAPUR X1, [SP, #0x28] -> pure load-acquire (must not reject) */
        };
        bool r6l_ok = true;
        for (size_t oi = 0; oi < sizeof(sp_overlap_ops) / sizeof(sp_overlap_ops[0]); oi++) {
            uint32_t mut[sizeof(cal_sched_sp) / sizeof(cal_sched_sp[0])];
            memcpy(mut, cal_sched_sp, sizeof(cal_sched_sp));
            mut[9] = sp_overlap_ops[oi];
            if (cnwow_callee_returns_arg0(mut, n_sched_sp, 0x10000ULL)) r6l_ok = false;
        }
        for (size_t di = 0; di < sizeof(sp_disjoint_ops) / sizeof(sp_disjoint_ops[0]); di++) {
            uint32_t mut[sizeof(cal_sched_sp) / sizeof(cal_sched_sp[0])];
            memcpy(mut, cal_sched_sp, sizeof(cal_sched_sp));
            mut[9] = sp_disjoint_ops[di];
            if (!cnwow_callee_returns_arg0(mut, n_sched_sp, 0x10000ULL)) r6l_ok = false;
        }
        {
            uint32_t fp_ov[sizeof(cal_sched_fp) / sizeof(cal_sched_fp[0])];
            memcpy(fp_ov, cal_sched_fp, sizeof(cal_sched_fp));
            fp_ov[9] = 0xb81ec3a1u; /* STUR W1, [X29, #-0x14] overlaps [-0x18, -0x10) */
            if (cnwow_callee_returns_arg0(fp_ov, n_sched_fp, 0x10000ULL)) r6l_ok = false;

            uint32_t fp_ok[sizeof(cal_sched_fp) / sizeof(cal_sched_fp[0])];
            memcpy(fp_ok, cal_sched_fp, sizeof(cal_sched_fp));
            fp_ok[9] = 0xb81e43a1u; /* STUR W1, [X29, #-0x1C] adjacent [-0x1C, -0x18) */
            if (!cnwow_callee_returns_arg0(fp_ok, n_sched_fp, 0x10000ULL)) r6l_ok = false;

            /* Cross-base SP <-> X29 stack-slot overlap (cal_sched_fp has X29 = SP + 48, slot [X29, #-24] == [SP, #24]) */
            uint32_t fp_xsp_ov[sizeof(cal_sched_fp) / sizeof(cal_sched_fp[0])];
            memcpy(fp_xsp_ov, cal_sched_fp, sizeof(cal_sched_fp));
            fp_xsp_ov[9] = 0xf9000feau; /* STR X10, [SP, #24] == [X29, #-24] -> MUST reject */
            if (cnwow_callee_returns_arg0(fp_xsp_ov, n_sched_fp, 0x10000ULL)) r6l_ok = false;
            fp_xsp_ov[9] = 0x390073eau; /* STRB W10, [SP, #28] overlaps [SP+24, SP+32) -> MUST reject */
            if (cnwow_callee_returns_arg0(fp_xsp_ov, n_sched_fp, 0x10000ULL)) r6l_ok = false;
            fp_xsp_ov[9] = 0xf9000beau; /* STR X10, [SP, #16] writes [SP+16, SP+24) disjoint -> MUST accept */
            if (!cnwow_callee_returns_arg0(fp_xsp_ov, n_sched_fp, 0x10000ULL)) r6l_ok = false;

            /* Reverse cross-base: canary at [SP, #0x28] (= SP + 40) with X29 = SP + 48 -> [X29, #-8] == [SP, #0x28] */
            uint32_t sp_xfp[sizeof(cal_sched_sp) / sizeof(cal_sched_sp[0]) + 1];
            sp_xfp[0] = cal_sched_sp[0]; /* SUB SP, SP, #64 */
            sp_xfp[1] = 0x9100c3fdu;     /* ADD X29, SP, #48 */
            for (int k = 1; k < n_sched_sp; k++) sp_xfp[k + 1] = cal_sched_sp[k];
            sp_xfp[10] = 0xf81f83aau; /* STUR X10, [X29, #-8] == [SP, #0x28] -> MUST reject */
            if (cnwow_callee_returns_arg0(sp_xfp, n_sched_sp + 1, 0x10000ULL)) r6l_ok = false;
            sp_xfp[10] = 0xf81f03aau; /* STUR X10, [X29, #-16] writes [SP+32, SP+40) disjoint -> MUST accept */
            if (!cnwow_callee_returns_arg0(sp_xfp, n_sched_sp + 1, 0x10000ULL)) r6l_ok = false;

            /* Finding 03: Fixed-point FCVTZS/FCVTZU (op0=x111, bit21=0) + unscaled + non-X0 + reserved x111 */
            uint32_t fp_fcvtzs_fix_x0[] = { 0x9e58fc00u, 0xd65f03c0u }; /* fcvtzs x0, d0, #1; ret -> REJECT */
            uint32_t fp_fcvtzu_fix_w0[] = { 0x1e19e000u, 0xd65f03c0u }; /* fcvtzu w0, s0, #8; ret -> REJECT */
            uint32_t fp_fcvtzs_int_x0[] = { 0x9e780000u, 0xd65f03c0u }; /* fcvtzs x0, d0;     ret -> REJECT */
            uint32_t fp_fcvtzs_fix_x9[] = { 0x9e58fc09u, 0xd65f03c0u }; /* fcvtzs x9, d0, #1; ret -> ACCEPT */
            uint32_t fp_x111_reserved[] = { 0x3e000000u, 0xd65f03c0u }; /* reserved op0=x111; ret -> REJECT */
            if (cnwow_callee_returns_arg0(fp_fcvtzs_fix_x0, 2, 0x2000ULL)) r6l_ok = false;
            if (cnwow_callee_returns_arg0(fp_fcvtzu_fix_w0, 2, 0x2000ULL)) r6l_ok = false;
            if (cnwow_callee_returns_arg0(fp_fcvtzs_int_x0, 2, 0x2000ULL)) r6l_ok = false;
            if (!cnwow_callee_returns_arg0(fp_fcvtzs_fix_x9, 2, 0x2000ULL)) r6l_ok = false;
            if (cnwow_callee_returns_arg0(fp_x111_reserved, 2, 0x2000ULL)) r6l_ok = false;
            /* Verify fixed-point FCVTZS X0 callee is also rejected through ctor->callee pipeline */
            uint32_t ctor_bl_fp[] = { 0xaa0203f3u, 0x94000010u, 0x39032013u, 0xd65f03c0u };
            if (cnwow_ctor_find_default_field_with_callee(ctor_bl_fp, 4, fp_fcvtzs_fix_x0, 2, 0x2000ULL) != 0) r6l_ok = false;
            if (cnwow_ctor_find_default_field_with_callee(ctor_bl_fp, 4, fp_fcvtzs_fix_x9, 2, 0x2000ULL) != 0xC8) r6l_ok = false;
        }

        /* 6m: Centralized window boundaries (at limit passes, limit + 1 fails) */
        bool r6m_ok = true;
        {
            /* ctor window = 64 */
            uint32_t ctor_lim[CNWOW_CAL_MAX_CTOR_INSNS + 1];
            ctor_lim[0] = 0x39032002u; /* STRB W2, [X0, #0xC8] */
            for (int k = 1; k < CNWOW_CAL_MAX_CTOR_INSNS; k++) ctor_lim[k] = 0xd503201fu;
            ctor_lim[CNWOW_CAL_MAX_CTOR_INSNS - 1] = 0xd65f03c0u; /* RET at idx 63 */
            if (cnwow_ctor_find_default_field(ctor_lim, CNWOW_CAL_MAX_CTOR_INSNS) != 0xC8) r6m_ok = false;
            ctor_lim[CNWOW_CAL_MAX_CTOR_INSNS - 1] = 0xd503201fu;
            ctor_lim[CNWOW_CAL_MAX_CTOR_INSNS] = 0xd65f03c0u; /* RET pushed to idx 64 */
            if (cnwow_ctor_find_default_field(ctor_lim, CNWOW_CAL_MAX_CTOR_INSNS) != 0) r6m_ok = false;

            /* callee window = 512 */
            uint32_t callee_lim[CNWOW_CAL_MAX_CALLEE_INSNS + 1];
            for (int k = 0; k < CNWOW_CAL_MAX_CALLEE_INSNS; k++) callee_lim[k] = 0xd503201fu;
            callee_lim[CNWOW_CAL_MAX_CALLEE_INSNS - 1] = 0xd65f03c0u; /* RET at idx 511 */
            if (!cnwow_callee_returns_arg0(callee_lim, CNWOW_CAL_MAX_CALLEE_INSNS, 0x10000ULL)) r6m_ok = false;
            callee_lim[CNWOW_CAL_MAX_CALLEE_INSNS - 1] = 0xd503201fu;
            callee_lim[CNWOW_CAL_MAX_CALLEE_INSNS] = 0xd65f03c0u; /* RET pushed to idx 512 */
            if (cnwow_callee_returns_arg0(callee_lim, CNWOW_CAL_MAX_CALLEE_INSNS, 0x10000ULL)) r6m_ok = false;

            /* cold trap window = 32 */
            uint32_t cold_lim[CNWOW_CAL_MAX_COLD_INSNS + 1];
            for (int k = 0; k < CNWOW_CAL_MAX_COLD_INSNS; k++) cold_lim[k] = 0xd503201fu;
            cold_lim[CNWOW_CAL_MAX_COLD_INSNS - 1] = 0xd4200020u; /* BRK #1 at idx 31 */
            if (!cnwow_insn_block_is_noreturn_trap(cold_lim, CNWOW_CAL_MAX_COLD_INSNS)) r6m_ok = false;
            cold_lim[CNWOW_CAL_MAX_COLD_INSNS - 1] = 0xd503201fu;
            cold_lim[CNWOW_CAL_MAX_COLD_INSNS] = 0xd4200020u; /* BRK pushed to idx 32 */
            if (cnwow_insn_block_is_noreturn_trap(cold_lim, CNWOW_CAL_MAX_COLD_INSNS)) r6m_ok = false;

            /* epilogue backtrack window = 24 (slot load at idx 10, CMP at idx 10+24=34 vs 10+25=35) */
            for (int over = 0; over <= 1; over++) {
                int pad = (CNWOW_CAL_MAX_EPI_BACK_INSNS - 6) + over; /* 18 (dist=24) vs 19 (dist=25) */
                uint32_t epi_buf[64];
                int w = 0;
                for (int k = 0; k < 16; k++) epi_buf[w++] = cal_sched_sp[k];
                for (int k = 0; k < pad; k++) epi_buf[w++] = 0xd503201fu;
                for (int k = 16; k < n_sched_sp; k++) epi_buf[w++] = cal_sched_sp[k];
                bool ok_epi = cnwow_callee_returns_arg0(epi_buf, w, 0x10000ULL);
                if (over == 0 && !ok_epi) r6m_ok = false;
                if (over == 1 && ok_epi)  r6m_ok = false;
            }

            /* B.NE -> MOV distance = 8 (pad 7 -> dist 8 passes; pad 8 -> dist 9 fails) */
            for (int over = 0; over <= 1; over++) {
                int pad = (CNWOW_CAL_MAX_BNE_TO_MOV - 1) + over; /* 7 vs 8 */
                uint32_t bne_buf[48];
                int w = 0;
                for (int k = 0; k < 17; k++) bne_buf[w++] = cal_sched_sp[k];
                bne_buf[w++] = 0x54000001u | (((uint32_t)(4 + pad)) << 5); /* B.NE -> ret_idx + 1 */
                for (int k = 0; k < pad; k++) bne_buf[w++] = 0xd503201fu;
                for (int k = 18; k < n_sched_sp; k++) bne_buf[w++] = cal_sched_sp[k];
                bool ok_bne = cnwow_callee_returns_arg0(bne_buf, w, 0x10000ULL);
                if (over == 0 && !ok_bne) r6m_ok = false;
                if (over == 1 && ok_bne)  r6m_ok = false;
            }
        }

        /* 6n: Multi-candidate selection (unique, equivalent merge in both orders, conflict in both orders, truncated) */
        bool r6n_ok = true;
        {
            cnwow_cal_candidate_t cA = { 0x1000ULL, 0x63715D0ULL, 0x63715F0ULL, 0xBBAB0ULL, 0xC8u, 0x63716B8ULL, 0x6371600ULL };
            cnwow_cal_candidate_t cA_dup = { 0x2000ULL, 0x63715D0ULL, 0x63715F0ULL, 0xBBAB0ULL, 0xC8u, 0x63716B8ULL, 0x6371600ULL };
            cnwow_cal_candidate_t cB_diff_rva = { 0x3000ULL, 0x63725D0ULL, 0x63725F0ULL, 0xBBAB0ULL, 0xC8u, 0x63726B8ULL, 0x6372600ULL };
            cnwow_cal_candidate_t cB_diff_obj = { 0x4000ULL, 0x63715E0ULL, 0x6371600ULL, 0xBBAB0ULL, 0xB8u, 0x63716B8ULL, 0x6371610ULL };
            int idx = -1;
            char cerr[256] = {0};

            /* Empty & non-truncated */
            if (cnwow_cal_select_unique_candidate(NULL, 0, false, &idx, cerr, sizeof(cerr)) != 0 || idx != -1) r6n_ok = false;
            /* Single unique */
            if (cnwow_cal_select_unique_candidate(&cA, 1, false, &idx, cerr, sizeof(cerr)) != 1 || idx != 0) r6n_ok = false;
            /* Equivalent merge: both [cA, cA_dup] and [cA_dup, cA] select canonical lowest str_ref_rva */
            cnwow_cal_candidate_t eq_ab[2] = { cA, cA_dup };
            cnwow_cal_candidate_t eq_ba[2] = { cA_dup, cA };
            if (cnwow_cal_select_unique_candidate(eq_ab, 2, false, &idx, cerr, sizeof(cerr)) != 1 || idx != 0) r6n_ok = false;
            if (cnwow_cal_select_unique_candidate(eq_ba, 2, false, &idx, cerr, sizeof(cerr)) != 1 || idx != 1) r6n_ok = false;
            /* Conflict (different uncensor_rva): MUST reject in BOTH orders */
            cnwow_cal_candidate_t cf_ab[2] = { cA, cB_diff_rva };
            cnwow_cal_candidate_t cf_ba[2] = { cB_diff_rva, cA };
            if (cnwow_cal_select_unique_candidate(cf_ab, 2, false, &idx, cerr, sizeof(cerr)) != -1 || !cerr[0]) r6n_ok = false;
            if (cnwow_cal_select_unique_candidate(cf_ba, 2, false, &idx, cerr, sizeof(cerr)) != -1 || !cerr[0]) r6n_ok = false;
            /* Conflict (same uncensor_rva but different obj_rva): MUST reject in BOTH orders */
            cnwow_cal_candidate_t co_ab[2] = { cA, cB_diff_obj };
            cnwow_cal_candidate_t co_ba[2] = { cB_diff_obj, cA };
            if (cnwow_cal_select_unique_candidate(co_ab, 2, false, &idx, cerr, sizeof(cerr)) != -1) r6n_ok = false;
            if (cnwow_cal_select_unique_candidate(co_ba, 2, false, &idx, cerr, sizeof(cerr)) != -1) r6n_ok = false;
            /* Conflict (identical obj & uncensor_rva, differing ONLY in cvar_ptr_rva): MUST reject + print cvar= + terminal=true */
            cnwow_cal_candidate_t cB_diff_cvar = cA;
            cB_diff_cvar.str_ref_rva = 0x5000ULL;
            cB_diff_cvar.cvar_ptr_rva = 0x6371999ULL;
            cnwow_cal_candidate_t cc_ab[2] = { cA, cB_diff_cvar };
            bool is_term = false;
            if (cnwow_cal_select_unique_candidate_ex(cc_ab, 2, false, false, &idx, &is_term, cerr, sizeof(cerr)) != -1 ||
                !is_term || !strstr(cerr, "obj=") || !strstr(cerr, "rva=") || !strstr(cerr, "cvar=")) r6n_ok = false;
            /* Truncated overflow: MUST fail closed & terminal=true even with 1 valid candidate */
            is_term = false;
            if (cnwow_cal_select_unique_candidate_ex(&cA, 1, true, false, &idx, &is_term, cerr, sizeof(cerr)) != -1 ||
                !is_term || !cerr[0]) r6n_ok = false;
            /* Incomplete read with 1 valid candidate: MUST fail closed & terminal=false (retryable!) */
            is_term = true;
            if (cnwow_cal_select_unique_candidate_ex(&cA, 1, false, true, &idx, &is_term, cerr, sizeof(cerr)) != -1 ||
                is_term || !cerr[0]) r6n_ok = false;
            /* Precedence: conflict + incomplete -> terminal=true (conflict wins); truncated + incomplete -> terminal=true */
            is_term = false;
            if (cnwow_cal_select_unique_candidate_ex(cf_ab, 2, false, true, &idx, &is_term, cerr, sizeof(cerr)) != -1 ||
                !is_term) r6n_ok = false;
            is_term = false;
            if (cnwow_cal_select_unique_candidate_ex(&cA, 1, true, true, &idx, &is_term, cerr, sizeof(cerr)) != -1 ||
                !is_term) r6n_ok = false;
        }

        /* 6o: Controlled end-to-end calibration scan via cnwow_calibrate_scan_with_reader()
         *     Covers: unique (ctor->callee->cold), equivalent merge, conflict (both orders),
         *     unreadable ref window/ctor/callee/cold, 4MB->16KB page-aligned fallback (0 failed vs >=1 failed),
         *     exact 256 vs 257 refs boundary, independent cur_default_val read failure, and section-tail short ctor. */
        bool r6o_ok = true;
        uint32_t r6o_fail = 0;
        bool r6p_ok = true;
        uint32_t r6p_fail = 0;
        {
            const uint64_t TEXT_RVA  = 0x3540ULL; /* intentionally non-16KB aligned like real Mach-O __text */
            const uint64_t TEXT_SIZE = 0x10000ULL;
            const uint64_t DATA_LO   = 0x90000ULL;
            const uint64_t DATA_SIZE = 0x10000ULL;
            uint8_t *tmem = (uint8_t *)calloc(1, TEXT_SIZE);
            uint8_t *dmem = (uint8_t *)calloc(1, DATA_SIZE);
            if (!tmem || !dmem) {
                r6o_fail |= 1u << 0;
            } else {
                mock_cal_vm_t vm;
                memset(&vm, 0, sizeof(vm));
                vm.base = 0x100000000ULL;
                vm.bin.valid = true;
                vm.bin.has_override_str = true;
                snprintf(vm.bin.uuid_str, sizeof(vm.bin.uuid_str), "11111111-2222-4333-8444-555555555555");
                vm.bin.text_sect_rva = TEXT_RVA;
                vm.bin.text_sect_size = TEXT_SIZE;
                vm.bin.override_str_rva = 0x80123ULL;
                vm.bin.data_rva_start = DATA_LO;
                vm.bin.data_rva_end = DATA_LO + DATA_SIZE;
                vm.text_mem = tmem;
                vm.data_mem = dmem;

                const uint64_t SITE0 = 0x4100ULL;
                const uint64_t SITE1 = 0x5100ULL;
                const uint64_t CTOR0 = 0x4800ULL;
                const uint64_t CTOR1 = 0x5800ULL;
                const uint64_t CALLEE1 = 0x5A00ULL; /* reads [0x5A00 .. 0x6200) (512 insns) */
                const uint64_t COLD1 = 0x7000ULL;   /* strictly disjoint from CALLEE1 read window */
                const uint64_t GUARD_A = 0x90100ULL; /* obj_A = 0x90120, uncensor_A = 0x901E8, cvar_A = 0x90130 */
                const uint64_t GUARD_B = 0x90400ULL; /* obj_B = 0x90420, uncensor_B = 0x904E8, cvar_B = 0x90430 */
                cnwow_calibration_t cal;

                /* 6o-1: Unique site with full ctor -> callee -> cold chain */
                memset(tmem, 0, TEXT_SIZE);
                memset(dmem, 0, DATA_SIZE);
                dmem[(GUARD_A + 0x20ULL + 0xC8ULL) - DATA_LO] = 1;
                mock_cal_emit_site(&vm, SITE0, GUARD_A, 0x20u, CTOR1);
                mock_cal_emit_base_ctor_chain(&vm, CTOR1, CALLEE1, COLD1);
                if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                    !cal.found || cal.obj_rva != GUARD_A + 0x20ULL ||
                    cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.cvar_ptr_rva != GUARD_A + 0x30ULL ||
                    !cal.cur_default_readable || cal.cur_default_val != 1 ||
                    cal.unread_text_pages != 0 || cal.terminal_error) {
                    r6o_fail |= 1u << 1;
                }

                /* 6o-2: Equivalent merge (2 sites targeting identical obj/uncensor/cvar) picks lowest str_ref_rva */
                mock_cal_emit_site(&vm, SITE1, GUARD_A, 0x20u, CTOR0);
                mock_cal_emit_simple_ctor(&vm, CTOR0);
                if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                    !cal.found || cal.str_ref_rva != SITE0 + 12ULL ||
                    cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.terminal_error) {
                    r6o_fail |= 1u << 2;
                }

                /* 6o-3: Conflict in BOTH orders [A, B] and [B, A] -> fail closed, terminal=true, prints obj/rva/cvar */
                for (int swap = 0; swap <= 1; swap++) {
                    memset(tmem, 0, TEXT_SIZE);
                    mock_cal_emit_simple_ctor(&vm, CTOR0);
                    mock_cal_emit_site(&vm, SITE0, swap ? GUARD_B : GUARD_A, 0x20u, CTOR0);
                    mock_cal_emit_site(&vm, SITE1, swap ? GUARD_A : GUARD_B, 0x20u, CTOR0);
                    if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                        cal.found || !cal.terminal_error ||
                        !strstr(cal.error, "obj=") || !strstr(cal.error, "rva=") || !strstr(cal.error, "cvar=")) {
                        r6o_fail |= 1u << 3;
                    }
                }

                /* 6o-4: Unreadable second candidate (a) ref window, (b) ctor, (c) callee, (d) cold ->
                 *       ALL MUST prove the immediately preceding stage read succeeded (ok_watch_hits == 1),
                 *       the exact targeted stage read faulted once (fault_hits == 1), and calibration
                 *       failed closed with terminal_error == false (retryable)! */
                memset(tmem, 0, TEXT_SIZE);
                mock_cal_emit_simple_ctor(&vm, CTOR0);
                mock_cal_emit_base_ctor_chain(&vm, CTOR1, CALLEE1, COLD1);
                mock_cal_emit_site(&vm, SITE0, GUARD_A, 0x20u, CTOR0);
                mock_cal_emit_site(&vm, SITE1, GUARD_A, 0x20u, CTOR1);
                const uint64_t site1_win_rva = (SITE1 + 12ULL) - (uint64_t)CNWOW_CAL_REF_BEFORE_INSNS * 4ULL;
                const size_t   site1_win_len = (size_t)(CNWOW_CAL_REF_BEFORE_INSNS + CNWOW_CAL_REF_AFTER_INSNS) * sizeof(uint32_t);
                const size_t   ctor_read_len = (size_t)CNWOW_CAL_MAX_CTOR_INSNS * sizeof(uint32_t);
                const size_t   callee_read_len = (size_t)CNWOW_CAL_MAX_CALLEE_INSNS * sizeof(uint32_t);
                const size_t   cold_read_len = (size_t)CNWOW_CAL_MAX_COLD_INSNS * sizeof(uint32_t);
                const uint64_t stage_rvas[4]  = { site1_win_rva, CTOR1, CALLEE1, COLD1 };
                const size_t   stage_lens[4]  = { site1_win_len, ctor_read_len, callee_read_len, cold_read_len };
                const uint64_t prev_rvas[4]   = { CTOR0, site1_win_rva, CTOR1, CALLEE1 };
                const size_t   prev_lens[4]   = { ctor_read_len, site1_win_len, ctor_read_len, callee_read_len };
                for (int fi = 0; fi < 4; fi++) {
                    vm.fail_exact_read = true;
                    vm.fail_addr_lo = vm.base + stage_rvas[fi];
                    vm.fail_addr_hi = 0;
                    vm.fail_exact_len = stage_lens[fi];
                    vm.fault_hits = 0;
                    vm.ok_watch_addr = vm.base + prev_rvas[fi];
                    vm.ok_watch_len = prev_lens[fi];
                    vm.ok_watch_hits = 0;
                    if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                        cal.found || cal.terminal_error ||
                        vm.ok_watch_hits != 1 || vm.fault_hits != 1 ||
                        !strstr(cal.error, "不完整") ||
                        !strstr(cal.error, "未读候选=1") ||
                        !strstr(cal.error, "已命中=1")) {
                        r6o_fail |= 1u << (4 + fi);
                    }
                }
                vm.fail_exact_read = false;
                vm.fail_exact_len = 0;
                vm.fail_addr_lo = vm.fail_addr_hi = 0;
                vm.fail_min_len = vm.fail_max_len = 0;
                vm.ok_watch_addr = 0;
                vm.ok_watch_len = 0;

                /* 6o-5: 4MB chunk read fails -> 16KB page-aligned fallback on unaligned __text (0x3540):
                 *       (a) all 16KB pages succeed -> passes with unread_text_pages == 0 & zero boundary straddles
                 *       (b) one unrelated 16KB page [0xC000..0x10000) fails -> fail closed, unread_text_pages >= 1, retryable */
                memset(tmem, 0, TEXT_SIZE);
                mock_cal_emit_simple_ctor(&vm, CTOR0);
                mock_cal_emit_site(&vm, SITE0, GUARD_A, 0x20u, CTOR0);
                vm.fail_min_len = 0x4001u; /* force 4MB chunk read to fail, allowing <=16KB fallback reads */
                vm.require_aligned_fallback = true;
                vm.alignment_violated = false;
                if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                    !cal.found || cal.unread_text_pages != 0 || vm.alignment_violated || cal.terminal_error) {
                    r6o_fail |= 1u << 8;
                }
                vm.fail_min_len = 0;
                vm.require_aligned_fallback = false;
                vm.fail_addr_lo = vm.base + 0xC000ULL;
                vm.fail_addr_hi = vm.base + 0x10000ULL;
                if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                    cal.found || cal.unread_text_pages == 0 || cal.terminal_error) {
                    r6o_fail |= 1u << 9;
                }
                vm.fail_addr_lo = vm.fail_addr_hi = 0;

                /* 6o-6: Exact 256 vs 257 refs capacity boundary:
                 *       1 valid site + 255 dummy ADRP+ADD (= 256) -> succeeds;
                 *       +1 more dummy ADRP+ADD (= 257) -> fails closed with terminal_error == true */
                memset(tmem, 0, TEXT_SIZE);
                mock_cal_emit_simple_ctor(&vm, CTOR0);
                mock_cal_emit_site(&vm, SITE0, GUARD_A, 0x20u, CTOR0);
                for (int d = 0; d < 255; d++) {
                    uint64_t drva = 0x6000ULL + (uint64_t)d * 12ULL;
                    mock_cal_put_insn(&vm, drva + 0, enc_adrp(1, drva + 0, vm.bin.override_str_rva));
                    mock_cal_put_insn(&vm, drva + 4, enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                }
                if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                    !cal.found || cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.terminal_error) {
                    r6o_fail |= 1u << 10;
                }
                /* Add 256th dummy ref -> total 257 refs -> MUST reject with terminal_error == true */
                {
                    uint64_t drva = 0x6000ULL + 255ULL * 12ULL;
                    mock_cal_put_insn(&vm, drva + 0, enc_adrp(1, drva + 0, vm.bin.override_str_rva));
                    mock_cal_put_insn(&vm, drva + 4, enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                }
                if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                    cal.found || !cal.terminal_error) {
                    r6o_fail |= 1u << 11;
                }

                /* 6o-7: Independent diagnostic cur_default_val unreadable MUST NOT fail address calibration */
                memset(tmem, 0, TEXT_SIZE);
                mock_cal_emit_simple_ctor(&vm, CTOR0);
                mock_cal_emit_site(&vm, SITE0, GUARD_A, 0x20u, CTOR0);
                vm.fail_addr_lo = vm.base + GUARD_A + 0xE8ULL;
                vm.fail_addr_hi = vm.base + GUARD_A + 0xE9ULL;
                vm.fail_max_len = 1u;
                if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                    !cal.found || cal.uncensor_rva != GUARD_A + 0xE8ULL ||
                    cal.cur_default_readable || cal.terminal_error) {
                    r6o_fail |= 1u << 12;
                }
                vm.fail_addr_lo = vm.fail_addr_hi = 0;
                vm.fail_max_len = 0;

                /* 6o-8: Section-tail short ctor (only 6 insns before text_end, no RET) reports exact "6/64" */
                memset(tmem, 0, TEXT_SIZE);
                uint64_t tail_ctor = TEXT_RVA + TEXT_SIZE - 24ULL; /* exactly 6 instructions left in __text */
                for (int k = 0; k < 6; k++) mock_cal_put_insn(&vm, tail_ctor + (uint64_t)k * 4ULL, 0xd503201fu);
                mock_cal_emit_site(&vm, SITE0, GUARD_A, 0x20u, tail_ctor);
                if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                    cal.found || cal.terminal_error ||
                    !strstr(cal.error, "段尾仅剩 6/64")) {
                    r6o_fail |= 1u << 13;
                }
                /* Full 64-insn non-terminating ctor reports "超出 64/64" (not "段尾仅剩") */
                memset(tmem, 0, TEXT_SIZE);
                for (int k = 0; k < CNWOW_CAL_MAX_CTOR_INSNS; k++) {
                    mock_cal_put_insn(&vm, CTOR0 + (uint64_t)k * 4ULL, 0xd503201fu);
                }
                mock_cal_emit_site(&vm, SITE0, GUARD_A, 0x20u, CTOR0);
                if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                    cal.found || cal.terminal_error ||
                    !strstr(cal.error, "超出 64/64")) {
                    r6o_fail |= 1u << 14;
                }

                /* 6o-9: Real Blizzard WoW ARM64 call site layout (X19 guard across 2 intervening BLs,
                 *       ADD X21, X19, #0x20, ADRP/ADD X1 str, MOV X0, X21, BL CVarBool::CVarBool) */
                memset(tmem, 0, TEXT_SIZE);
                mock_cal_emit_base_ctor_chain(&vm, CTOR1, CALLEE1, COLD1);
                {
                    uint64_t s = 0x5200ULL;
                    uint64_t helper_fn = 0x4800ULL;
                    mock_cal_put_insn(&vm, helper_fn, 0xd65f03c0u); /* RET */
                    mock_cal_put_insn(&vm, s + 0,  enc_adrp(19, s + 0, GUARD_A));
                    mock_cal_put_insn(&vm, s + 4,  enc_add_imm(19, 19, (uint32_t)(GUARD_A & 0xFFFULL)));
                    mock_cal_put_insn(&vm, s + 8,  0xc8dffe68u); /* LDAR X8, [X19] */
                    mock_cal_put_insn(&vm, s + 12, 0xf240011fu); /* TST X8, #1 */
                    mock_cal_put_insn(&vm, s + 16, 0x540001c1u); /* B.NE +56 (past BL ctor) */
                    mock_cal_put_insn(&vm, s + 20, 0xaa1303e0u); /* MOV X0, X19 */
                    mock_cal_put_insn(&vm, s + 24, enc_bl(s + 24, helper_fn)); /* BL ___cxa_guard_acquire */
                    mock_cal_put_insn(&vm, s + 28, 0x34000140u); /* CBZ W0, +40 (past BL ctor) */
                    mock_cal_put_insn(&vm, s + 32, enc_bl(s + 32, helper_fn)); /* BL GetRegion */
                    mock_cal_put_insn(&vm, s + 36, 0x7100141fu); /* CMP W0, #5 */
                    mock_cal_put_insn(&vm, s + 40, 0x1a9f17e2u); /* CSET W2, EQ */
                    mock_cal_put_insn(&vm, s + 44, enc_add_imm(21, 19, 0x20u)); /* ADD X21, X19, #0x20 */
                    mock_cal_put_insn(&vm, s + 48, enc_adrp(1, s + 48, vm.bin.override_str_rva));
                    mock_cal_put_insn(&vm, s + 52, enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                    mock_cal_put_insn(&vm, s + 56, 0xaa1503e0u); /* MOV X0, X21 */
                    mock_cal_put_insn(&vm, s + 60, 0x52800004u); /* MOV W4, #0 */
                    mock_cal_put_insn(&vm, s + 64, enc_bl(s + 64, CTOR1));
                    if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                        !cal.found || cal.guard_rva != GUARD_A || cal.obj_rva != GUARD_A + 0x20ULL ||
                        cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.cvar_ptr_rva != GUARD_A + 0x30ULL ||
                        cal.terminal_error) {
                        r6o_fail |= 1u << 15;
                    }
                }

                /* 6o-10 (Finding 01): Unrelated ADD X9, X8, #0x10 before ADD X0, X8, #0x40 MUST NOT
                 *       hijack X0! Only A -> exact A (+0x40); A & B (both orders) -> conflict rejected! */
                memset(tmem, 0, TEXT_SIZE);
                mock_cal_emit_simple_ctor(&vm, CTOR0);
                {
                    uint64_t s = SITE0;
                    mock_cal_put_insn(&vm, s + 0,  enc_adrp(8, s + 0, GUARD_A));
                    mock_cal_put_insn(&vm, s + 4,  enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                    mock_cal_put_insn(&vm, s + 8,  enc_add_imm(9, 8, 0x20u));  /* unrelated X9 = GUARD_A+0x20 */
                    mock_cal_put_insn(&vm, s + 12, enc_add_imm(0, 8, 0x40u));  /* real X0      = GUARD_A+0x40 */
                    mock_cal_put_insn(&vm, s + 16, enc_adrp(1, s + 16, vm.bin.override_str_rva));
                    mock_cal_put_insn(&vm, s + 20, enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                    mock_cal_put_insn(&vm, s + 24, enc_bl(s + 24, CTOR0));
                    if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                        !cal.found || cal.obj_rva != GUARD_A + 0x40ULL ||
                        cal.uncensor_rva != GUARD_A + 0x108ULL || cal.terminal_error) {
                        r6o_fail |= 1u << 16;
                    }
                }
                for (int swap = 0; swap <= 1; swap++) {
                    memset(tmem, 0, TEXT_SIZE);
                    mock_cal_emit_simple_ctor(&vm, CTOR0);
                    uint64_t sa = swap ? SITE1 : SITE0;
                    uint64_t sb = swap ? SITE0 : SITE1;
                    /* Site A has unrelated ADD X9 = GUARD_A + 0x20 (matching B!) while real X0 = GUARD_A + 0x40 */
                    mock_cal_put_insn(&vm, sa + 0,  enc_adrp(8, sa + 0, GUARD_A));
                    mock_cal_put_insn(&vm, sa + 4,  enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                    mock_cal_put_insn(&vm, sa + 8,  enc_add_imm(9, 8, 0x20u));
                    mock_cal_put_insn(&vm, sa + 12, enc_add_imm(0, 8, 0x40u));
                    mock_cal_put_insn(&vm, sa + 16, enc_adrp(1, sa + 16, vm.bin.override_str_rva));
                    mock_cal_put_insn(&vm, sa + 20, enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                    mock_cal_put_insn(&vm, sa + 24, enc_bl(sa + 24, CTOR0));
                    /* Site B passes GUARD_A + 0x20 in X0 */
                    mock_cal_emit_site(&vm, sb, GUARD_A, 0x20u, CTOR0);
                    if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                        cal.found || !cal.terminal_error) {
                        r6o_fail |= 1u << 17;
                    }
                }

                /* 6o-11 (Finding 01): Unproven callsite variants (X0 clobbered, ADD X0 after BL,
                 *       CBZ bypassing ADD X0, X1 clobbered) MUST reject ENTIRE calibration (terminal_error)
                 *       both alone AND paired with a valid Site B in BOTH orders! */
                for (int variant = 0; variant < 4; variant++) {
                    for (int mode = 0; mode < 3; mode++) {
                        /* mode 0: bad only; mode 1: bad@SITE0 + good@SITE1; mode 2: good@SITE0 + bad@SITE1 */
                        memset(tmem, 0, TEXT_SIZE);
                        mock_cal_emit_simple_ctor(&vm, CTOR0);
                        uint64_t bad_s  = (mode == 2) ? SITE1 : SITE0;
                        uint64_t good_s = (mode == 2) ? SITE0 : SITE1;
                        if (mode != 0) mock_cal_emit_site(&vm, good_s, GUARD_B, 0x20u, CTOR0);

                        if (variant == 0) {
                            /* X0 overwritten by LDR X0, [X9] right before BL */
                            mock_cal_put_insn(&vm, bad_s + 0,  enc_adrp(8, bad_s + 0, GUARD_A));
                            mock_cal_put_insn(&vm, bad_s + 4,  enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, bad_s + 8,  enc_add_imm(0, 8, 0x20u));
                            mock_cal_put_insn(&vm, bad_s + 12, enc_adrp(1, bad_s + 12, vm.bin.override_str_rva));
                            mock_cal_put_insn(&vm, bad_s + 16, enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                            mock_cal_put_insn(&vm, bad_s + 20, 0xf9400120u); /* LDR X0, [X9] */
                            mock_cal_put_insn(&vm, bad_s + 24, enc_bl(bad_s + 24, CTOR0));
                        } else if (variant == 1) {
                            /* ADD X0, X8, #0x20 appears only AFTER BL ctor */
                            mock_cal_put_insn(&vm, bad_s + 0,  enc_adrp(8, bad_s + 0, GUARD_A));
                            mock_cal_put_insn(&vm, bad_s + 4,  enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, bad_s + 8,  enc_adrp(1, bad_s + 8, vm.bin.override_str_rva));
                            mock_cal_put_insn(&vm, bad_s + 12, enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                            mock_cal_put_insn(&vm, bad_s + 16, enc_bl(bad_s + 16, CTOR0));
                            mock_cal_put_insn(&vm, bad_s + 20, enc_add_imm(0, 8, 0x20u)); /* AFTER BL! */
                        } else if (variant == 2) {
                            /* Conditional CBZ W5 skips ADD X0, X8, #0x20 straight to ADRP X1 */
                            mock_cal_put_insn(&vm, bad_s + 0,  enc_adrp(8, bad_s + 0, GUARD_A));
                            mock_cal_put_insn(&vm, bad_s + 4,  enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, bad_s + 8,  0x34000045u); /* CBZ W5, +8 (skips +12!) */
                            mock_cal_put_insn(&vm, bad_s + 12, enc_add_imm(0, 8, 0x20u));
                            mock_cal_put_insn(&vm, bad_s + 16, enc_adrp(1, bad_s + 16, vm.bin.override_str_rva));
                            mock_cal_put_insn(&vm, bad_s + 20, enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                            mock_cal_put_insn(&vm, bad_s + 24, enc_bl(bad_s + 24, CTOR0));
                        } else {
                            /* X1 overwritten by MOV X1, #0 right before BL ctor */
                            mock_cal_put_insn(&vm, bad_s + 0,  enc_adrp(8, bad_s + 0, GUARD_A));
                            mock_cal_put_insn(&vm, bad_s + 4,  enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, bad_s + 8,  enc_add_imm(0, 8, 0x20u));
                            mock_cal_put_insn(&vm, bad_s + 12, enc_adrp(1, bad_s + 12, vm.bin.override_str_rva));
                            mock_cal_put_insn(&vm, bad_s + 16, enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                            mock_cal_put_insn(&vm, bad_s + 20, 0xd2800001u); /* MOV X1, #0 */
                            mock_cal_put_insn(&vm, bad_s + 24, enc_bl(bad_s + 24, CTOR0));
                        }

                        if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                            cal.found || !cal.terminal_error) {
                            r6o_fail |= 1u << (18 + variant);
                        }
                    }
                }

                /* 6o-12 (Finding 01): Truly equivalent duplicate references via different register paths
                 *       (direct ADD X0 vs X19->X21->MOV X0) in BOTH orders MUST succeed! */
                for (int swap = 0; swap <= 1; swap++) {
                    memset(tmem, 0, TEXT_SIZE);
                    mock_cal_emit_simple_ctor(&vm, CTOR0);
                    uint64_t s1 = swap ? SITE1 : SITE0;
                    uint64_t s2 = swap ? SITE0 : SITE1;
                    mock_cal_emit_site(&vm, s1, GUARD_A, 0x20u, CTOR0);
                    mock_cal_put_insn(&vm, s2 + 0,  enc_adrp(19, s2 + 0, GUARD_A));
                    mock_cal_put_insn(&vm, s2 + 4,  enc_add_imm(19, 19, (uint32_t)(GUARD_A & 0xFFFULL)));
                    mock_cal_put_insn(&vm, s2 + 8,  enc_add_imm(21, 19, 0x20u));
                    mock_cal_put_insn(&vm, s2 + 12, enc_adrp(1, s2 + 12, vm.bin.override_str_rva));
                    mock_cal_put_insn(&vm, s2 + 16, enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                    mock_cal_put_insn(&vm, s2 + 20, 0xaa1503e0u); /* MOV X0, X21 */
                    mock_cal_put_insn(&vm, s2 + 24, enc_bl(s2 + 24, CTOR0));
                    if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                        !cal.found || cal.obj_rva != GUARD_A + 0x20ULL ||
                        cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.terminal_error) {
                        r6o_fail |= 1u << 22;
                    }
                }

                /* 6o-13 (Finding C): >4 MiB non-page-aligned __text cross-chunk overlap & 16KB page dedup */
                {
                    const uint64_t BIG_TEXT_RVA  = 0x3FE0ULL;    /* intentionally non-16KB-aligned */
                    const uint64_t BIG_TEXT_SIZE = 0x410000ULL;  /* >4 MiB: chunk 0 overlap straddles 0x400000 & 0x404000 */
                    uint8_t *big_tmem = (uint8_t *)calloc(1, (size_t)BIG_TEXT_SIZE);
                    if (!big_tmem) {
                        r6o_fail |= 1u << 23;
                    } else {
                        mock_cal_vm_t bvm;
                        memset(&bvm, 0, sizeof(bvm));
                        bvm.base = 0x104000000ULL;
                        bvm.text_mem = big_tmem;
                        bvm.data_mem = dmem;
                        bvm.bin.valid = true;
                        snprintf(bvm.bin.uuid_str, sizeof(bvm.bin.uuid_str), "11111111-2222-4333-8444-555555555555");
                        bvm.bin.text_vmaddr = 0x100000000ULL;
                        bvm.bin.text_vmsize = 0x500000ULL;
                        bvm.bin.text_sect_rva = BIG_TEXT_RVA;
                        bvm.bin.text_sect_size = BIG_TEXT_SIZE;
                        bvm.bin.data_rva_start = 0x600000ULL;
                        bvm.bin.data_rva_end   = 0x610000ULL;
                        bvm.bin.override_str_rva = 0x450120ULL;
                        bvm.bin.has_override_str = true;

                        const uint64_t BIG_GUARD = 0x601000ULL;
                        const uint64_t BIG_CTOR  = 0x405000ULL;
                        /* Place ADRP X1 at 0x403FD8 (chunk 0) and ADD X1 at 0x403FE4 (chunk 1 overlap)! */
                        const uint64_t CROSS_SITE = 0x403FCCULL;
                        mock_cal_emit_simple_ctor(&bvm, BIG_CTOR);
                        mock_cal_put_insn(&bvm, CROSS_SITE + 0,  enc_adrp(8, CROSS_SITE + 0, BIG_GUARD));
                        mock_cal_put_insn(&bvm, CROSS_SITE + 4,  enc_add_imm(8, 8, (uint32_t)(BIG_GUARD & 0xFFFULL)));
                        mock_cal_put_insn(&bvm, CROSS_SITE + 8,  enc_add_imm(0, 8, 0x20u));
                        mock_cal_put_insn(&bvm, CROSS_SITE + 12, enc_adrp(1, CROSS_SITE + 12, bvm.bin.override_str_rva));
                        mock_cal_put_insn(&bvm, CROSS_SITE + 16, 0xd503201fu); /* NOP at 0x403FDC */
                        mock_cal_put_insn(&bvm, CROSS_SITE + 20, 0xd503201fu); /* NOP at 0x403FE0 (chunk 1 start) */
                        mock_cal_put_insn(&bvm, CROSS_SITE + 24, enc_add_imm(1, 1, (uint32_t)(bvm.bin.override_str_rva & 0xFFFULL)));
                        mock_cal_put_insn(&bvm, CROSS_SITE + 28, enc_bl(CROSS_SITE + 28, BIG_CTOR));

                        /* Normal read across 4 MiB chunk boundary */
                        if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &bvm, bvm.base, &bvm.bin, &cal) ||
                            !cal.found || cal.uncensor_rva != BIG_GUARD + 0xE8ULL ||
                            cal.unread_text_pages != 0 || cal.terminal_error) {
                            r6o_fail |= 1u << 23;
                        }
                        /* 16KB page-aligned fallback across non-aligned >4 MiB chunks (Finding C1: force chunk fail!) */
                        bvm.fail_min_len = 0x4001u;
                        bvm.fault_hits = 0;
                        bvm.aligned_page_reads = 0;
                        bvm.require_aligned_fallback = true;
                        bvm.alignment_violated = false;
                        if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &bvm, bvm.base, &bvm.bin, &cal) ||
                            !cal.found || cal.uncensor_rva != BIG_GUARD + 0xE8ULL ||
                            cal.unread_text_pages != 0 || bvm.alignment_violated || cal.terminal_error ||
                            bvm.fault_hits != 2 || bvm.aligned_page_reads < 256u) {
                            r6o_fail |= 1u << 24;
                        }
                        bvm.fail_min_len = 0;
                        bvm.require_aligned_fallback = false;
                        /* Mask ONLY ONE chunk-overlap boundary page [0x400000, 0x404000):
                         * MUST fail closed with retryable terminal_error==false AND unread_text_pages==1 (NOT 2!) */
                        bvm.fail_addr_lo = bvm.base + 0x400000ULL;
                        bvm.fail_addr_hi = bvm.base + 0x404000ULL;
                        if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &bvm, bvm.base, &bvm.bin, &cal) ||
                            cal.found || cal.terminal_error || cal.unread_text_pages != 1u) {
                            r6o_fail |= 1u << 25;
                        }
                        /* Mask TWO adjacent boundary pages [0x400000, 0x408000): MUST report unread_text_pages==2 */
                        bvm.fail_addr_lo = bvm.base + 0x400000ULL;
                        bvm.fail_addr_hi = bvm.base + 0x408000ULL;
                        if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &bvm, bvm.base, &bvm.bin, &cal) ||
                            cal.found || cal.terminal_error || cal.unread_text_pages != 2u) {
                            r6o_fail |= 1u << 26;
                        }
                        free(big_tmem);
                    }
                }

                /* 6o-14 (Finding 01a): Single hoisted string address (X19) shared across 2 calls:
                 *   (a) single A -> succeeds; (b) A, A -> succeeds;
                 *   (c) A, B -> conflict rejected; (d) B, A -> conflict rejected;
                 *   (e) A + unproven 2nd call -> rejected; (f) tail-call B for 2nd call (A,B / B,A / A,A);
                 *   (g) early-return RET diamond (A on arm1, B on arm2) -> rejected;
                 *   (h) escape controls (window end, stack spill, indirect BLR) -> rejected;
                 *   (i) candidate capacity overflow (>256 candidates from <=256 refs) -> rejected! */
                {
                    /* (a) Single hoisted X19 -> 1 call A -> clean restore + RET -> MUST succeed */
                    memset(tmem, 0, TEXT_SIZE);
                    mock_cal_emit_simple_ctor(&vm, CTOR0);
                    uint64_t s = 0x5200ULL;
                    mock_cal_put_insn(&vm, s + 0,  enc_adrp(19, s + 0, vm.bin.override_str_rva));
                    mock_cal_put_insn(&vm, s + 4,  enc_add_imm(19, 19, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                    mock_cal_put_insn(&vm, s + 8,  enc_adrp(8, s + 8, GUARD_A));
                    mock_cal_put_insn(&vm, s + 12, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                    mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 8, 0x20u));
                    mock_cal_put_insn(&vm, s + 20, 0xaa1303e1u); /* MOV X1, X19 */
                    mock_cal_put_insn(&vm, s + 24, enc_bl(s + 24, CTOR0));
                    mock_cal_put_insn(&vm, s + 28, 0xa8c24ff4u); /* LDP X20, X19, [SP], #32 */
                    mock_cal_put_insn(&vm, s + 32, 0xd65f03c0u); /* RET */
                    if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                        !cal.found || cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.terminal_error) {
                        r6o_fail |= 1u << 27;
                    }

                    /* (b/c/d/e) Single hoisted X19 shared across 2 BL calls: A+A (pass), A+B (fail), B+A (fail), A+unproven (fail) */
                    for (int mode = 0; mode < 4; mode++) {
                        memset(tmem, 0, TEXT_SIZE);
                        mock_cal_emit_simple_ctor(&vm, CTOR0);
                        uint64_t g1 = (mode == 2) ? GUARD_B : GUARD_A;
                        uint64_t g2 = (mode == 0) ? GUARD_A : ((mode == 1) ? GUARD_B : GUARD_A);
                        mock_cal_put_insn(&vm, s + 0,  enc_adrp(19, s + 0, vm.bin.override_str_rva));
                        mock_cal_put_insn(&vm, s + 4,  enc_add_imm(19, 19, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 8,  enc_adrp(8, s + 8, g1));
                        mock_cal_put_insn(&vm, s + 12, enc_add_imm(8, 8, (uint32_t)(g1 & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 8, 0x20u));
                        mock_cal_put_insn(&vm, s + 20, 0xaa1303e1u); /* MOV X1, X19 */
                        mock_cal_put_insn(&vm, s + 24, enc_bl(s + 24, CTOR0));
                        if (mode == 3) {
                            mock_cal_put_insn(&vm, s + 28, 0xf9400120u); /* LDR X0, [X9] -> unproven X0 */
                            mock_cal_put_insn(&vm, s + 32, 0xd503201fu);
                            mock_cal_put_insn(&vm, s + 36, 0xd503201fu);
                        } else {
                            mock_cal_put_insn(&vm, s + 28, enc_adrp(8, s + 28, g2));
                            mock_cal_put_insn(&vm, s + 32, enc_add_imm(8, 8, (uint32_t)(g2 & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 36, enc_add_imm(0, 8, 0x20u));
                        }
                        mock_cal_put_insn(&vm, s + 40, 0xaa1303e1u); /* MOV X1, X19 */
                        mock_cal_put_insn(&vm, s + 44, enc_bl(s + 44, CTOR0));
                        mock_cal_put_insn(&vm, s + 48, 0xa8c24ff4u); /* LDP X20, X19, [SP], #32 */
                        mock_cal_put_insn(&vm, s + 52, 0xd65f03c0u); /* RET */

                        bool ok_m = cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal);
                        if (mode == 0) {
                            if (!ok_m || !cal.found || cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.terminal_error) {
                                r6o_fail |= 1u << 28;
                            }
                        } else {
                            if (ok_m || cal.found || !cal.terminal_error) {
                                r6o_fail |= 1u << 28;
                            }
                        }
                    }

                    /* (f) Clang -O2/-Os sibling tail-call B CTOR0 as 2nd call: A+A passes, A+B & B+A reject! */
                    for (int mode = 0; mode < 3; mode++) {
                        memset(tmem, 0, TEXT_SIZE);
                        mock_cal_emit_simple_ctor(&vm, CTOR0);
                        uint64_t g1 = (mode == 2) ? GUARD_B : GUARD_A;
                        uint64_t g2 = (mode == 1) ? GUARD_B : GUARD_A;
                        mock_cal_put_insn(&vm, s + 0,  enc_adrp(19, s + 0, vm.bin.override_str_rva));
                        mock_cal_put_insn(&vm, s + 4,  enc_add_imm(19, 19, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 8,  enc_adrp(8, s + 8, g1));
                        mock_cal_put_insn(&vm, s + 12, enc_add_imm(8, 8, (uint32_t)(g1 & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 8, 0x20u));
                        mock_cal_put_insn(&vm, s + 20, 0xaa1303e1u); /* MOV X1, X19 */
                        mock_cal_put_insn(&vm, s + 24, enc_bl(s + 24, CTOR0));
                        mock_cal_put_insn(&vm, s + 28, enc_adrp(8, s + 28, g2));
                        mock_cal_put_insn(&vm, s + 32, enc_add_imm(8, 8, (uint32_t)(g2 & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 36, enc_add_imm(0, 8, 0x20u));
                        mock_cal_put_insn(&vm, s + 40, 0xaa1303e1u); /* MOV X1, X19 */
                        mock_cal_put_insn(&vm, s + 44, 0xa8c24ff4u); /* LDP X20, X19, [SP], #32 (clears X19, X1 stays STR_PTR) */
                        mock_cal_put_insn(&vm, s + 48, enc_b(s + 48, CTOR0)); /* sibling tail-call B CTOR0! */
                        bool ok_t = cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal);
                        if (mode == 0) {
                            if (!ok_t || !cal.found || cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.terminal_error) {
                                r6o_fail |= 1u << 29;
                            }
                        } else {
                            if (ok_t || cal.found || !cal.terminal_error) {
                                r6o_fail |= 1u << 29;
                            }
                        }
                    }

                    /* (g) Early-return RET diamond + (h) escape controls (window end, stack spill, BLR) -> MUST reject! */
                    for (int esc = 0; esc < 4; esc++) {
                        memset(tmem, 0, TEXT_SIZE);
                        mock_cal_emit_simple_ctor(&vm, CTOR0);
                        mock_cal_put_insn(&vm, s + 0,  enc_adrp(19, s + 0, vm.bin.override_str_rva));
                        mock_cal_put_insn(&vm, s + 4,  enc_add_imm(19, 19, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                        if (esc == 0) {
                            /* Early-return RET diamond: CBZ W5 -> s+32 (arm2 with GUARD_B) */
                            mock_cal_put_insn(&vm, s + 8,  0x340000c5u); /* CBZ W5, +24 -> s+32 */
                            mock_cal_put_insn(&vm, s + 12, enc_adrp(8, s + 12, GUARD_A));
                            mock_cal_put_insn(&vm, s + 16, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 20, enc_add_imm(0, 8, 0x20u));
                            mock_cal_put_insn(&vm, s + 24, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 28, enc_bl(s + 28, CTOR0));
                            /* Wait: put RET at s+32 and arm2 at s+36 -> adjust CBZ to +28 (0x340000e5) */
                            mock_cal_put_insn(&vm, s + 8,  0x340000e5u); /* CBZ W5, +28 -> s+36 */
                            mock_cal_put_insn(&vm, s + 32, 0xd65f03c0u); /* RET on arm1 */
                            mock_cal_put_insn(&vm, s + 36, enc_adrp(8, s + 36, GUARD_B));
                            mock_cal_put_insn(&vm, s + 40, enc_add_imm(8, 8, (uint32_t)(GUARD_B & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 44, enc_add_imm(0, 8, 0x20u));
                            mock_cal_put_insn(&vm, s + 48, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 52, enc_bl(s + 52, CTOR0));
                            mock_cal_put_insn(&vm, s + 56, 0xd65f03c0u); /* RET on arm2 */
                        } else if (esc == 1) {
                            /* Window-end escape: X19 stays alive through 64 NOPs past end of AFTER window */
                            mock_cal_put_insn(&vm, s + 8,  enc_adrp(8, s + 8, GUARD_A));
                            mock_cal_put_insn(&vm, s + 12, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 8, 0x20u));
                            mock_cal_put_insn(&vm, s + 20, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 24, enc_bl(s + 24, CTOR0));
                            for (int k = 0; k < CNWOW_CAL_REF_AFTER_INSNS; k++) {
                                mock_cal_put_insn(&vm, s + 28 + (uint64_t)k * 4ULL, 0xd503201fu); /* NOPs */
                            }
                        } else if (esc == 2) {
                            /* Stack spill escape: STR X19, [SP, #8] before RET */
                            mock_cal_put_insn(&vm, s + 8,  0xf90007f3u); /* STR X19, [SP, #8] */
                            mock_cal_put_insn(&vm, s + 12, enc_adrp(8, s + 12, GUARD_A));
                            mock_cal_put_insn(&vm, s + 16, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 20, enc_add_imm(0, 8, 0x20u));
                            mock_cal_put_insn(&vm, s + 24, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 28, enc_bl(s + 28, CTOR0));
                            mock_cal_put_insn(&vm, s + 32, 0xa8c24ff4u);
                            mock_cal_put_insn(&vm, s + 36, 0xd65f03c0u);
                        } else {
                            /* Indirect call BLR X8 while X19 holds overrideArchive */
                            mock_cal_put_insn(&vm, s + 8,  enc_adrp(8, s + 8, GUARD_A));
                            mock_cal_put_insn(&vm, s + 12, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 8, 0x20u));
                            mock_cal_put_insn(&vm, s + 20, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 24, enc_bl(s + 24, CTOR0));
                            mock_cal_put_insn(&vm, s + 28, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 32, 0xd63f0100u); /* BLR X8 */
                            mock_cal_put_insn(&vm, s + 36, 0xa8c24ff4u);
                            mock_cal_put_insn(&vm, s + 40, 0xd65f03c0u);
                        }
                        if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                            cal.found || !cal.terminal_error) {
                            r6o_fail |= 1u << 30;
                        }
                    }

                    /* (i) Candidate capacity overflow: 129 refs × 2 equivalent calls each = 258 candidates (>256)
                     *     while nrefs = 129 (<=256) -> MUST reject with terminal_error == true! */
                    memset(tmem, 0, TEXT_SIZE);
                    mock_cal_emit_simple_ctor(&vm, CTOR0);
                    for (int idx_r = 0; idx_r < 129; idx_r++) {
                        uint64_t rs = 0x5000ULL + (uint64_t)idx_r * 64ULL;
                        mock_cal_put_insn(&vm, rs + 0,  enc_adrp(19, rs + 0, vm.bin.override_str_rva));
                        mock_cal_put_insn(&vm, rs + 4,  enc_add_imm(19, 19, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                        mock_cal_put_insn(&vm, rs + 8,  enc_adrp(8, rs + 8, GUARD_A));
                        mock_cal_put_insn(&vm, rs + 12, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                        mock_cal_put_insn(&vm, rs + 16, enc_add_imm(0, 8, 0x20u));
                        mock_cal_put_insn(&vm, rs + 20, 0xaa1303e1u); /* MOV X1, X19 */
                        mock_cal_put_insn(&vm, rs + 24, enc_bl(rs + 24, CTOR0));
                        mock_cal_put_insn(&vm, rs + 28, enc_adrp(8, rs + 28, GUARD_A));
                        mock_cal_put_insn(&vm, rs + 32, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                        mock_cal_put_insn(&vm, rs + 36, enc_add_imm(0, 8, 0x20u));
                        mock_cal_put_insn(&vm, rs + 40, 0xaa1303e1u); /* MOV X1, X19 */
                        mock_cal_put_insn(&vm, rs + 44, enc_bl(rs + 44, CTOR0));
                        mock_cal_put_insn(&vm, rs + 48, 0xa8c24ff4u); /* LDP X20, X19, [SP], #32 */
                        mock_cal_put_insn(&vm, rs + 52, 0xd65f03c0u); /* RET */
                    }
                    if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                        cal.found || !cal.terminal_error) {
                        r6o_fail |= 1u << 31;
                    }
                }

                /* Test 6p (Findings 01b & 01c):
                 *   01b: In-window adjacent tail-call B (forward-adjacent in +64 window, backward-adjacent in -24
                 *        window, exact win_n boundary, and unreadable in-window B target) -> completely
                 *        link-order-invariant (single A & A+A succeed even when ctor stores X1 into [X0,#8];
                 *        A+B & B+A reject with terminal_error; unreadable target fails closed as incomplete).
                 *   01c: Conditional key selection (CSEL X1, X19, X8, NE; branched CBZ diamond; ADD X1, X19, X8;
                 *        combined 01b+01c; plus positive controls: fixed distinct key while X19 live, and
                 *        CSEL X1, X19, X19, NE). */
                {
                    /* Helper: emit a ctor that ALSO stores X1 into [X0, #8] (STR X1, [X0, #8] = 0xf9000401)
                     * so we prove eval_callsite_window NEVER penetrates across in-window tail-call B! */
                    uint64_t s = 0x5200ULL;
                    uint64_t other_str_rva = vm.bin.override_str_rva + 0x20ULL; /* distinct key "different" */

                    /* (01b-1) Forward-adjacent ctor right after caller (inside +64 window) AND
                     *         Backward-adjacent ctor right before caller (inside -24 window):
                     *         modes: 0=single A tail-B, 1=A+A (BL+B), 2=A+B (BL+B), 3=B+A (BL+B) */
                    for (int dir = 0; dir < 2; dir++) {
                        uint64_t adj_ctor = (dir == 0) ? (s + 56ULL) : (s - 32ULL);
                        for (int mode = 0; mode < 4; mode++) {
                            memset(tmem, 0, TEXT_SIZE);
                            mock_cal_put_insn(&vm, adj_ctor + 0,  0xf9000401u); /* STR X1, [X0, #8] */
                            mock_cal_put_insn(&vm, adj_ctor + 4,  0x39032002u); /* STRB W2, [X0, #0xC8] */
                            mock_cal_put_insn(&vm, adj_ctor + 8,  0xd65f03c0u); /* RET */

                            if (mode == 0) {
                                /* Single A, tail-call B only */
                                mock_cal_put_insn(&vm, s + 0,  enc_adrp(1, s + 0, vm.bin.override_str_rva));
                                mock_cal_put_insn(&vm, s + 4,  enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                                mock_cal_put_insn(&vm, s + 8,  enc_adrp(8, s + 8, GUARD_A));
                                mock_cal_put_insn(&vm, s + 12, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                                mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 8, 0x20u));
                                mock_cal_put_insn(&vm, s + 20, enc_b(s + 20, adj_ctor));
                            } else {
                                uint64_t g1 = (mode == 3) ? GUARD_B : GUARD_A;
                                uint64_t g2 = (mode == 2) ? GUARD_B : GUARD_A;
                                mock_cal_put_insn(&vm, s + 0,  enc_adrp(19, s + 0, vm.bin.override_str_rva));
                                mock_cal_put_insn(&vm, s + 4,  enc_add_imm(19, 19, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                                mock_cal_put_insn(&vm, s + 8,  enc_adrp(8, s + 8, g1));
                                mock_cal_put_insn(&vm, s + 12, enc_add_imm(8, 8, (uint32_t)(g1 & 0xFFFULL)));
                                mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 8, 0x20u));
                                mock_cal_put_insn(&vm, s + 20, 0xaa1303e1u); /* MOV X1, X19 */
                                mock_cal_put_insn(&vm, s + 24, enc_bl(s + 24, adj_ctor));
                                mock_cal_put_insn(&vm, s + 28, enc_adrp(8, s + 28, g2));
                                mock_cal_put_insn(&vm, s + 32, enc_add_imm(8, 8, (uint32_t)(g2 & 0xFFFULL)));
                                mock_cal_put_insn(&vm, s + 36, enc_add_imm(0, 8, 0x20u));
                                mock_cal_put_insn(&vm, s + 40, 0xaa1303e1u); /* MOV X1, X19 */
                                mock_cal_put_insn(&vm, s + 44, 0xa8c24ff4u); /* LDP X20, X19, [SP], #32 */
                                mock_cal_put_insn(&vm, s + 48, enc_b(s + 48, adj_ctor));
                            }

                            bool ok_b = cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal);
                            if (mode <= 1) {
                                if (!ok_b || !cal.found || cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.terminal_error) {
                                    r6p_fail |= 1u << (dir * 4 + mode);
                                }
                            } else {
                                if (ok_b || cal.found || !cal.terminal_error) {
                                    r6p_fail |= 1u << (dir * 4 + mode);
                                }
                            }
                        }
                    }

                    /* (01b-2) Exact win_n boundary: ctor placed at s + AFTER*4 (tgt == win_n) -> Single A MUST succeed! */
                    {
                        uint64_t edge_ctor = s + (uint64_t)CNWOW_CAL_REF_AFTER_INSNS * 4ULL;
                        memset(tmem, 0, TEXT_SIZE);
                        mock_cal_put_insn(&vm, edge_ctor + 0, 0xf9000401u); /* STR X1, [X0, #8] */
                        mock_cal_put_insn(&vm, edge_ctor + 4, 0x39032002u); /* STRB W2, [X0, #0xC8] */
                        mock_cal_put_insn(&vm, edge_ctor + 8, 0xd65f03c0u); /* RET */
                        mock_cal_put_insn(&vm, s + 0,  enc_adrp(1, s + 0, vm.bin.override_str_rva));
                        mock_cal_put_insn(&vm, s + 4,  enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 8,  enc_adrp(8, s + 8, GUARD_A));
                        mock_cal_put_insn(&vm, s + 12, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 8, 0x20u));
                        mock_cal_put_insn(&vm, s + 20, enc_b(s + 20, edge_ctor));
                        if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                            !cal.found || cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.terminal_error) {
                            r6p_fail |= 1u << 8;
                        }
                    }

                    /* (01b-3) Unreadable in-window B target -> MUST fail closed as incomplete (non-terminal)! */
                    {
                        uint64_t adj_ctor = s + 40ULL;
                        memset(tmem, 0, TEXT_SIZE);
                        mock_cal_emit_simple_ctor(&vm, adj_ctor);
                        mock_cal_put_insn(&vm, s + 0,  enc_adrp(1, s + 0, vm.bin.override_str_rva));
                        mock_cal_put_insn(&vm, s + 4,  enc_add_imm(1, 1, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 8,  enc_adrp(8, s + 8, GUARD_A));
                        mock_cal_put_insn(&vm, s + 12, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 8, 0x20u));
                        mock_cal_put_insn(&vm, s + 20, enc_b(s + 20, adj_ctor));
                        vm.fail_addr_lo = vm.base + adj_ctor;
                        vm.fail_addr_hi = vm.base + adj_ctor + 4ULL;
                        vm.fail_exact_read = true;
                        vm.fail_exact_len = (size_t)CNWOW_CAL_MAX_CTOR_INSNS * 4u;
                        vm.fault_hits = 0;
                        bool ok_ur = cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal);
                        vm.fail_addr_lo = vm.fail_addr_hi = 0;
                        vm.fail_exact_read = false;
                        vm.fail_exact_len = 0;
                        if (ok_ur || cal.found || cal.terminal_error || vm.fault_hits != 1) {
                            r6p_fail |= 1u << 9;
                        }
                    }

                    /* (01c-1) Positive control: A("overrideArchive") + B("different") + A("overrideArchive")
                     *         while X19 stays hoisted -> MUST succeed and save A! */
                    {
                        memset(tmem, 0, TEXT_SIZE);
                        mock_cal_emit_simple_ctor(&vm, CTOR0);
                        mock_cal_put_insn(&vm, s + 0,  enc_adrp(19, s + 0, vm.bin.override_str_rva));
                        mock_cal_put_insn(&vm, s + 4,  enc_add_imm(19, 19, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 8,  enc_adrp(8, s + 8, GUARD_A));
                        mock_cal_put_insn(&vm, s + 12, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 8, 0x20u));
                        mock_cal_put_insn(&vm, s + 20, 0xaa1303e1u); /* MOV X1, X19 */
                        mock_cal_put_insn(&vm, s + 24, enc_bl(s + 24, CTOR0));
                        /* Call #2: B with provably distinct key other_str_rva while X19 still live! */
                        mock_cal_put_insn(&vm, s + 28, enc_adrp(8, s + 28, GUARD_B));
                        mock_cal_put_insn(&vm, s + 32, enc_add_imm(8, 8, (uint32_t)(GUARD_B & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 36, enc_add_imm(0, 8, 0x20u));
                        mock_cal_put_insn(&vm, s + 40, enc_adrp(1, s + 40, other_str_rva));
                        mock_cal_put_insn(&vm, s + 44, enc_add_imm(1, 1, (uint32_t)(other_str_rva & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 48, enc_bl(s + 48, CTOR0));
                        /* Call #3: A with X19 again */
                        mock_cal_put_insn(&vm, s + 52, enc_adrp(8, s + 52, GUARD_A));
                        mock_cal_put_insn(&vm, s + 56, enc_add_imm(8, 8, (uint32_t)(GUARD_A & 0xFFFULL)));
                        mock_cal_put_insn(&vm, s + 60, enc_add_imm(0, 8, 0x20u));
                        mock_cal_put_insn(&vm, s + 64, 0xaa1303e1u); /* MOV X1, X19 */
                        mock_cal_put_insn(&vm, s + 68, 0xa8c24ff4u); /* LDP X20, X19, [SP], #32 */
                        mock_cal_put_insn(&vm, s + 72, enc_b(s + 72, CTOR0));
                        if (!cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                            !cal.found || cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.terminal_error) {
                            r6p_fail |= 1u << 10;
                        }
                    }

                    /* (01c-2) Conditional CSEL key: A(fixed)+B(CSEL), B(CSEL)+A(fixed),
                     *         combined 01b+01c (in-window B + CSEL), ADD X1, X19, X8 -> ALL MUST REJECT!
                     *         Plus identical-arm CSEL X1, X19, X19, NE (A+A) -> MUST SUCCEED! */
                    for (int cmode = 0; cmode < 5; cmode++) {
                        /* cmode 0: A(fixed) then B(CSEL X1, X19, X8, NE) -> out-of-window B CTOR0 (reject)
                         * cmode 1: B(CSEL X1, X19, X8, NE) then A(fixed) -> out-of-window B CTOR0 (reject)
                         * cmode 2: A(fixed) then B(CSEL X1, X19, X8, NE) -> IN-WINDOW adj_ctor (reject)
                         * cmode 3: A(fixed) then B(ADD X1, X19, X8) -> out-of-window B CTOR0 (reject)
                         * cmode 4: A(fixed) then A(CSEL X1, X19, X19, NE) -> out-of-window B CTOR0 (PASS) */
                        uint64_t tgt_ctor = (cmode == 2) ? (s + 72ULL) : CTOR0;
                        memset(tmem, 0, TEXT_SIZE);
                        mock_cal_put_insn(&vm, tgt_ctor + 0, 0xf9000401u); /* STR X1, [X0, #8] */
                        mock_cal_put_insn(&vm, tgt_ctor + 4, 0x39032002u); /* STRB W2, [X0, #0xC8] */
                        mock_cal_put_insn(&vm, tgt_ctor + 8, 0xd65f03c0u); /* RET */

                        mock_cal_put_insn(&vm, s + 0,  enc_adrp(19, s + 0, vm.bin.override_str_rva));
                        mock_cal_put_insn(&vm, s + 4,  enc_add_imm(19, 19, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                        if (cmode == 1) {
                            /* Call #1: B with CSEL X1, X19, X8, NE */
                            mock_cal_put_insn(&vm, s + 8,  enc_adrp(8, s + 8, other_str_rva));
                            mock_cal_put_insn(&vm, s + 12, enc_add_imm(8, 8, (uint32_t)(other_str_rva & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 16, 0x9a881261u); /* CSEL X1, X19, X8, NE */
                            mock_cal_put_insn(&vm, s + 20, enc_adrp(9, s + 20, GUARD_B));
                            mock_cal_put_insn(&vm, s + 24, enc_add_imm(9, 9, (uint32_t)(GUARD_B & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 28, enc_add_imm(0, 9, 0x20u));
                            mock_cal_put_insn(&vm, s + 32, enc_bl(s + 32, tgt_ctor));
                            /* Call #2: A with fixed X19 */
                            mock_cal_put_insn(&vm, s + 36, enc_adrp(9, s + 36, GUARD_A));
                            mock_cal_put_insn(&vm, s + 40, enc_add_imm(9, 9, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 44, enc_add_imm(0, 9, 0x20u));
                            mock_cal_put_insn(&vm, s + 48, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 52, 0xa8c24ff4u); /* LDP X20, X19, [SP], #32 */
                            mock_cal_put_insn(&vm, s + 56, enc_b(s + 56, tgt_ctor));
                        } else {
                            /* Call #1: A with fixed X19 */
                            mock_cal_put_insn(&vm, s + 8,  enc_adrp(9, s + 8, GUARD_A));
                            mock_cal_put_insn(&vm, s + 12, enc_add_imm(9, 9, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 9, 0x20u));
                            mock_cal_put_insn(&vm, s + 20, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 24, enc_bl(s + 24, tgt_ctor));
                            /* Call #2: B (or A for cmode 4) with CSEL / ADD reg */
                            uint64_t g2 = (cmode == 4) ? GUARD_A : GUARD_B;
                            mock_cal_put_insn(&vm, s + 28, enc_adrp(8, s + 28, other_str_rva));
                            mock_cal_put_insn(&vm, s + 32, enc_add_imm(8, 8, (uint32_t)(other_str_rva & 0xFFFULL)));
                            if (cmode == 3) {
                                mock_cal_put_insn(&vm, s + 36, 0x8b080261u); /* ADD X1, X19, X8 */
                            } else if (cmode == 4) {
                                mock_cal_put_insn(&vm, s + 36, 0x9a931261u); /* CSEL X1, X19, X19, NE */
                            } else {
                                mock_cal_put_insn(&vm, s + 36, 0x9a881261u); /* CSEL X1, X19, X8, NE */
                            }
                            mock_cal_put_insn(&vm, s + 40, enc_adrp(9, s + 40, g2));
                            mock_cal_put_insn(&vm, s + 44, enc_add_imm(9, 9, (uint32_t)(g2 & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 48, enc_add_imm(0, 9, 0x20u));
                            mock_cal_put_insn(&vm, s + 52, 0xa8c24ff4u); /* LDP X20, X19, [SP], #32 */
                            mock_cal_put_insn(&vm, s + 56, enc_b(s + 56, tgt_ctor));
                        }
                        bool ok_c = cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal);
                        if (cmode == 4) {
                            if (!ok_c || !cal.found || cal.uncensor_rva != GUARD_A + 0xE8ULL || cal.terminal_error) {
                                r6p_fail |= 1u << (11 + cmode);
                            }
                        } else {
                            if (ok_c || cal.found || !cal.terminal_error) {
                                r6p_fail |= 1u << (11 + cmode);
                            }
                        }
                    }

                    /* (01c-3) Branched CBZ diamond conditional key (A fixed + B diamond, and swapped B diamond + A fixed)
                     *         -> BOTH MUST REJECT with terminal_error == true! */
                    for (int swap = 0; swap < 2; swap++) {
                        memset(tmem, 0, TEXT_SIZE);
                        mock_cal_emit_simple_ctor(&vm, CTOR0);
                        mock_cal_put_insn(&vm, s + 0,  enc_adrp(19, s + 0, vm.bin.override_str_rva));
                        mock_cal_put_insn(&vm, s + 4,  enc_add_imm(19, 19, (uint32_t)(vm.bin.override_str_rva & 0xFFFULL)));
                        if (swap == 0) {
                            /* Call #1: A fixed */
                            mock_cal_put_insn(&vm, s + 8,  enc_adrp(9, s + 8, GUARD_A));
                            mock_cal_put_insn(&vm, s + 12, enc_add_imm(9, 9, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 16, enc_add_imm(0, 9, 0x20u));
                            mock_cal_put_insn(&vm, s + 20, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 24, enc_bl(s + 24, CTOR0));
                            /* Call #2: CBZ W5 -> diff (+12 -> s+40), else MOV X1, X19; B merge (+12 -> s+48) */
                            mock_cal_put_insn(&vm, s + 28, 0x34000065u); /* CBZ W5, +12 -> s+40 */
                            mock_cal_put_insn(&vm, s + 32, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 36, enc_b(s + 36, s + 48));
                            mock_cal_put_insn(&vm, s + 40, enc_adrp(1, s + 40, other_str_rva));
                            mock_cal_put_insn(&vm, s + 44, enc_add_imm(1, 1, (uint32_t)(other_str_rva & 0xFFFULL)));
                            /* merge at s+48 */
                            mock_cal_put_insn(&vm, s + 48, enc_adrp(9, s + 48, GUARD_B));
                            mock_cal_put_insn(&vm, s + 52, enc_add_imm(9, 9, (uint32_t)(GUARD_B & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 56, enc_add_imm(0, 9, 0x20u));
                            mock_cal_put_insn(&vm, s + 60, 0xa8c24ff4u); /* LDP X20, X19, [SP], #32 */
                            mock_cal_put_insn(&vm, s + 64, enc_b(s + 64, CTOR0));
                        } else {
                            /* Call #1: B diamond */
                            mock_cal_put_insn(&vm, s + 8,  0x34000065u); /* CBZ W5, +12 -> s+20 */
                            mock_cal_put_insn(&vm, s + 12, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 16, enc_b(s + 16, s + 28));
                            mock_cal_put_insn(&vm, s + 20, enc_adrp(1, s + 20, other_str_rva));
                            mock_cal_put_insn(&vm, s + 24, enc_add_imm(1, 1, (uint32_t)(other_str_rva & 0xFFFULL)));
                            /* merge at s+28 */
                            mock_cal_put_insn(&vm, s + 28, enc_adrp(9, s + 28, GUARD_B));
                            mock_cal_put_insn(&vm, s + 32, enc_add_imm(9, 9, (uint32_t)(GUARD_B & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 36, enc_add_imm(0, 9, 0x20u));
                            mock_cal_put_insn(&vm, s + 40, enc_bl(s + 40, CTOR0));
                            /* Call #2: A fixed */
                            mock_cal_put_insn(&vm, s + 44, enc_adrp(9, s + 44, GUARD_A));
                            mock_cal_put_insn(&vm, s + 48, enc_add_imm(9, 9, (uint32_t)(GUARD_A & 0xFFFULL)));
                            mock_cal_put_insn(&vm, s + 52, enc_add_imm(0, 9, 0x20u));
                            mock_cal_put_insn(&vm, s + 56, 0xaa1303e1u); /* MOV X1, X19 */
                            mock_cal_put_insn(&vm, s + 60, 0xa8c24ff4u); /* LDP X20, X19, [SP], #32 */
                            mock_cal_put_insn(&vm, s + 64, enc_b(s + 64, CTOR0));
                        }
                        if (cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal) ||
                            cal.found || !cal.terminal_error) {
                            r6p_fail |= 1u << (16 + swap);
                        }
                    }
                }
            }
            free(tmem);
            free(dmem);
            r6o_ok = (r6o_fail == 0);
            r6p_ok = (r6p_fail == 0);
        }

        printf("[Test 6 Ctor ARM64] 6a=0x%X 6b=0x%X 6c=0x%X 6d=0x%X 6e=0x%X 6f=0x%X 6g=0x%X/0x%X | 6h(no=%u ret=0x%X/%d for=0x%X/%d) | 6i(rej=0x%X cold=0x%X this=0x%X amb=0x%X) | 6j(pos=%d neg=%d) 6k=0x%X 6l=%d 6m=%d 6n=%d 6o=%d(fail=0x%X) 6p=%d(fail=0x%X)\n",
               r6a, r6b, r6c, r6d, r6e, r6f_bad, r6g_and, r6g_uxtb,
               r6h_no_callee, r6h_retail, r6h_ret_callee, r6h_forever, r6h_for_callee,
               r6i_vtable_other_rej, r6i_cold_ret_rej, r6i_other_then_this, r6i_ambig_with_base,
               r6j_pos, r6j_neg, r6k_reject, r6l_ok, r6m_ok, r6n_ok, r6o_ok, r6o_fail, r6p_ok, r6p_fail);
        if (r6a != 0xC8 || r6b != 0xC8 || r6c != 0xC8 || r6d != 0 || r6e != 0 ||
            r6f_bad != 0 || r6g_and != 0xC8 || r6g_uxtb != 0xC8 ||
            r6h_no_callee != 0 || cold_rva_ret == 0 || cold_rva_for == 0 ||
            !r6h_ret_callee || !r6h_for_callee ||
            r6h_retail != 0xC8 || r6h_forever != 0xC8 ||
            r6i_vtable_other_rej != 0 || r6i_cold_ret_rej != 0 ||
            r6i_other_then_this != 0xC8 || r6i_ambig_with_base != 0 ||
            !r6j_pos || r6j_neg || r6k_reject != 0 ||
            !r6l_ok || !r6m_ok || !r6n_ok || !r6o_ok || !r6p_ok) {
            printf("  FAIL Test 6!\n");
            fails++;
        }
    }

    /* ---- Test 7: Full self Mach-O disk vs in-memory parity + ADRP UBSan scan (run AFTER Test 4
     *      so reading argv[0]'s __TEXT,__const via stdio cannot leave RAW_CDE bytes in freed heap!) ---- */
    {
        uint64_t sb = 0;
        char m[32] = {0}, err[128] = {0};
        cnwow_binary_info_t self_full, self_mem;
        if (!cnwow_inspect_binary_ex(argv[0], true, &self_full, err, sizeof(err)) || !self_full.valid ||
            !cnwow_get_main_base(mach_task_self(), &sb, m, sizeof(m)) ||
            !cnwow_inspect_binary_from_task(mach_task_self(), sb, argv[0], true, &self_mem, err, sizeof(err)) ||
            !self_mem.valid) {
            printf("  FAIL Test 7 disk/mem self Mach-O inspect: %s\n", err);
            fails++;
        } else {
            if (strcmp(self_full.uuid_str, self_mem.uuid_str) != 0 ||
                self_full.text_vmaddr != self_mem.text_vmaddr ||
                self_full.text_vmsize != self_mem.text_vmsize ||
                self_full.text_sect_rva != self_mem.text_sect_rva ||
                self_full.text_sect_size != self_mem.text_sect_size ||
                self_full.data_rva_start != self_mem.data_rva_start ||
                self_full.data_rva_end != self_mem.data_rva_end ||
                self_full.data_const_start != self_mem.data_const_start ||
                self_full.data_const_end != self_mem.data_const_end ||
                self_full.has_override_str != self_mem.has_override_str ||
                self_full.override_str_rva != self_mem.override_str_rva) {
                printf("  FAIL Test 7 disk vs in-memory Mach-O mismatch!\n");
                fails++;
            }
#if !defined(__SANITIZE_ADDRESS__)
#if defined(__has_feature)
#if !__has_feature(address_sanitizer)
            if (!self_mem.has_override_str || self_mem.override_str_rva == 0) {
                printf("  FAIL Test 7 expected non-zero override_str_rva\n");
                fails++;
            }
#endif
#endif
#endif
            cnwow_str_ref_t refs[4];
            uint32_t rets = 0;
            cnwow_binary_info_t scan_bi = self_mem;
            if (!scan_bi.has_override_str) {
                scan_bi.has_override_str = true;
                scan_bi.override_str_rva = scan_bi.text_sect_rva;
            }
            int nr = cnwow_find_override_archive_refs(mach_task_self(), sb, &scan_bi, refs, 4, &rets);
            printf("[Test 7 Mem+ADRP] mem_str_rva=0x%llX rets=%u refs=%d\n",
                   (unsigned long long)self_mem.override_str_rva, rets, nr);
            if (rets == 0) {
                printf("  FAIL Test 7 expected non-zero RET instructions in self __TEXT\n");
                fails++;
            }
        }
    }

    /* ---- Test 7b & 7c: 4-Thread Parallel Single-Pass Calibration (overrideArchive + DB2Meta_Locale -> g_LocaleDB)
     *                    & 4-Page __text Decryption Sentinel ---- */
    {
        const size_t BIG_TEXT = 2 * 1024 * 1024; /* 2 MB -> engages 4-thread parallel scanner */
        const size_t DATA_SZ  = 0x20000;
        const size_t DC_SZ    = 0x10000;
        uint8_t *tmem = (uint8_t *)calloc(1, BIG_TEXT);
        uint8_t *dmem = (uint8_t *)calloc(1, DATA_SZ);
        uint8_t *dcmem = (uint8_t *)calloc(1, DC_SZ);
        if (!tmem || !dmem || !dcmem) {
            printf("  FAIL Test 7b OOM\n");
            fails++;
        } else {
            mock_cal_vm_t vm;
            memset(&vm, 0, sizeof(vm));
            vm.base = 0x1024C8000ULL;
            vm.text_mem = tmem;
            vm.data_mem = dmem;
            vm.dconst_mem = dcmem;
            vm.bin.valid = true;
            snprintf(vm.bin.uuid_str, sizeof(vm.bin.uuid_str), "AABBCCDD-1122-3344-5566-778899001122");
            vm.bin.text_vmaddr = 0x100000000ULL;
            vm.bin.text_vmsize = 0x300000ULL;
            vm.bin.text_sect_rva = 0x4000ULL;
            vm.bin.text_sect_size = BIG_TEXT;
            vm.bin.data_const_start = 0x400000ULL;
            vm.bin.data_const_end = 0x400000ULL + DC_SZ;
            vm.bin.data_const_sect_rva = 0x401000ULL;
            vm.bin.data_const_sect_size = DC_SZ - 0x1000ULL;
            vm.bin.data_rva_start = 0x500000ULL;
            vm.bin.data_rva_end = 0x500000ULL + DATA_SZ;
            vm.bin.has_override_str = true;
            vm.bin.override_str_rva = 0x280617ULL;
            vm.bin.has_locale_str = true;
            vm.bin.locale_str_rva = 0x2812B7ULL;

            /* 7c: Decryption sentinel — 0 RETs -> false; 20 RETs across 4 sample pages -> true */
            uint32_t s_rets0 = 999u, s_rets1 = 0u;
            bool sent0 = cnwow_is_text_decrypted_sentinel_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &s_rets0);
            static const uint32_t kPcts[4] = { 10u, 35u, 60u, 85u };
            for (int p = 0; p < 4; p++) {
                uint64_t off = ((vm.bin.text_sect_size / 100ULL) * (uint64_t)kPcts[p]) & ~3ULL;
                for (int r = 0; r < 5; r++) {
                    mock_cal_put_insn(&vm, vm.bin.text_sect_rva + off + (uint64_t)r * 4ULL, 0xd65f03c0u);
                }
            }
            bool sent1 = cnwow_is_text_decrypted_sentinel_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &s_rets1);
            cnwow_binary_info_t tiny_bin = vm.bin;
            tiny_bin.text_sect_size = 0x4000ULL;
            bool sent_tiny = cnwow_is_text_decrypted_sentinel_with_reader(mock_cal_vm_read, &vm, vm.base, &tiny_bin, NULL);
            printf("[Test 7c Sentinel]     enc=%d(rets=%u) dec=%d(rets=%u) tiny=%d\n",
                   sent0 ? 1 : 0, s_rets0, sent1 ? 1 : 0, s_rets1, sent_tiny ? 1 : 0);
            if (sent0 || s_rets0 != 0u || !sent1 || s_rets1 < 16u || !sent_tiny) {
                printf("  FAIL Test 7c decryption sentinel!\n");
                fails++;
            }

            /* 7b-1: Valid 4-thread single-pass calibration resolving BOTH overrideArchive & g_LocaleDB */
            const uint64_t DB2_META_OFF = 0x520ULL; /* inside dconst_sect */
            const uint64_t DB2_META_RVA = vm.bin.data_const_sect_rva + DB2_META_OFF;
            const uint64_t LOCALE_DB_RVA = 0x508668ULL;
            const uint64_t GUARD_RVA = 0x5115D0ULL;
            const uint64_t CTOR_RVA = 0x10000ULL;
            const uint64_t DB2_CTOR_RVA = 0x12000ULL;
            const uint64_t OV_SITE_RVA = 0x180400ULL;  /* in chunk 2 (cross-thread) */
            const uint64_t LOC_SITE_RVA = 0x050544ULL; /* in chunk 1 (different thread) */

            write_u64(dcmem + DB2_META_OFF + 0x00u, vm.base + vm.bin.locale_str_rva);
            write_u64(dcmem + DB2_META_OFF + 0x08u, 0x00000007000C3BAAULL); /* fdid=801706, field_cnt=7 */
            write_u64(dcmem + DB2_META_OFF + 0x58u, 0x3F85ABB700000000ULL); /* table_hash=0x3F85ABB7 */

            mock_cal_emit_simple_ctor(&vm, CTOR_RVA);
            mock_cal_emit_site(&vm, OV_SITE_RVA, GUARD_RVA, 0x20u, CTOR_RVA);

            /* Emit exact Retail ARM64 DB2Storage::DB2Storage(&g_LocaleDB, &DB2Meta_Locale) global ctor */
            mock_cal_put_insn(&vm, LOC_SITE_RVA - 4, 0xd65f03c0u); /* preceding function RET */
            mock_cal_put_insn(&vm, LOC_SITE_RVA + 0,  enc_adrp(19, LOC_SITE_RVA + 0, LOCALE_DB_RVA));
            mock_cal_put_insn(&vm, LOC_SITE_RVA + 4,  enc_add_imm(19, 19, (uint32_t)(LOCALE_DB_RVA & 0xFFFULL)));
            mock_cal_put_insn(&vm, LOC_SITE_RVA + 8,  enc_adrp(1, LOC_SITE_RVA + 8, DB2_META_RVA));
            mock_cal_put_insn(&vm, LOC_SITE_RVA + 12, enc_add_imm(1, 1, (uint32_t)(DB2_META_RVA & 0xFFFULL)));
            mock_cal_put_insn(&vm, LOC_SITE_RVA + 16, 0xaa1303e0u); /* MOV X0, X19 */
            mock_cal_put_insn(&vm, LOC_SITE_RVA + 20, enc_bl(LOC_SITE_RVA + 20, DB2_CTOR_RVA));

            cnwow_calibration_t cal;
            bool ok7b = cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal);
            printf("[Test 7b ParallelCal]  ok=%d threads=%u uncensor=0x%llX locale_db=0x%llX(found=%d) read=%lluus scan=%lluus\n",
                   ok7b ? 1 : 0, cal.scan_threads,
                   (unsigned long long)cal.uncensor_rva,
                   (unsigned long long)cal.locale_db_rva, cal.locale_db_found ? 1 : 0,
                   (unsigned long long)cal.read_text_us, (unsigned long long)cal.scan_text_us);
            if (!ok7b || cal.scan_threads != 4u ||
                cal.uncensor_rva != GUARD_RVA + 0x20ULL + 0xC8ULL ||
                !cal.locale_db_found || cal.locale_db_rva != LOCALE_DB_RVA) {
                printf("  FAIL Test 7b-1 parallel single-pass calibration!\n");
                fails++;
            }

            /* 7d: On-demand g_LocaleDB resolver (sidecar self-heal without overrideArchive) */
            {
                cnwow_binary_info_t loc_only_bin = vm.bin;
                loc_only_bin.has_override_str = false;
                uint64_t got_ldb = 0ULL, got_us = 0ULL;
                bool ok7d = cnwow_resolve_locale_db_rva_with_reader(mock_cal_vm_read, &vm, vm.base, &loc_only_bin, &got_ldb, &got_us);
                printf("[Test 7d ResolveLDB]   ok=%d rva=0x%llX (%lluus)\n",
                       ok7d ? 1 : 0, (unsigned long long)got_ldb, (unsigned long long)got_us);
                if (!ok7d || got_ldb != LOCALE_DB_RVA) {
                    printf("  FAIL Test 7d on-demand g_LocaleDB resolver!\n");
                    fails++;
                }
            }

            /* 7b-2: Duplicate DB2Meta_Locale -> locale_db fails closed (=0) WITHOUT breaking overrideArchive! */
            write_u64(dcmem + DB2_META_OFF + 0x200u + 0x00u, vm.base + vm.bin.locale_str_rva);
            write_u64(dcmem + DB2_META_OFF + 0x200u + 0x08u, 0x00000007000C3BAAULL);
            write_u64(dcmem + DB2_META_OFF + 0x200u + 0x58u, 0x3F85ABB700000000ULL);
            cnwow_calibration_t cal_dup;
            bool ok7b_dup = cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal_dup);
            if (!ok7b_dup || cal_dup.locale_db_found || cal_dup.locale_db_rva != 0ULL ||
                cal_dup.uncensor_rva != GUARD_RVA + 0x20ULL + 0xC8ULL) {
                printf("  FAIL Test 7b-2 duplicate DB2Meta_Locale must fail-closed on locale_db while keeping overrideArchive!\n");
                fails++;
            }

            /* 7b-3: Single DB2Meta_Locale but two conflicting g_LocaleDB ctor sites -> locale_db fails closed (=0)! */
            memset(dcmem + DB2_META_OFF + 0x200u, 0, 0x70u);
            const uint64_t LOC_SITE2_RVA = 0x1A0544ULL;
            const uint64_t LOCALE_DB2_RVA = 0x509778ULL;
            mock_cal_put_insn(&vm, LOC_SITE2_RVA - 4, 0xd65f03c0u);
            mock_cal_put_insn(&vm, LOC_SITE2_RVA + 0,  enc_adrp(19, LOC_SITE2_RVA + 0, LOCALE_DB2_RVA));
            mock_cal_put_insn(&vm, LOC_SITE2_RVA + 4,  enc_add_imm(19, 19, (uint32_t)(LOCALE_DB2_RVA & 0xFFFULL)));
            mock_cal_put_insn(&vm, LOC_SITE2_RVA + 8,  enc_adrp(1, LOC_SITE2_RVA + 8, DB2_META_RVA));
            mock_cal_put_insn(&vm, LOC_SITE2_RVA + 12, enc_add_imm(1, 1, (uint32_t)(DB2_META_RVA & 0xFFFULL)));
            mock_cal_put_insn(&vm, LOC_SITE2_RVA + 16, 0xaa1303e0u);
            mock_cal_put_insn(&vm, LOC_SITE2_RVA + 20, enc_bl(LOC_SITE2_RVA + 20, DB2_CTOR_RVA));
            cnwow_calibration_t cal_amb;
            bool ok7b_amb = cnwow_calibrate_scan_with_reader(mock_cal_vm_read, &vm, vm.base, &vm.bin, &cal_amb);
            if (!ok7b_amb || cal_amb.locale_db_found || cal_amb.locale_db_rva != 0ULL ||
                cal_amb.uncensor_rva != GUARD_RVA + 0x20ULL + 0xC8ULL) {
                printf("  FAIL Test 7b-3 conflicting g_LocaleDB candidates must fail-closed on locale_db!\n");
                fails++;
            }

            /* 7e (R49): Parallel text scan partial / non-contiguous / zero worker spawn accounting */
            {
                static const struct {
                    bool allow[4];
                    uint32_t expected_threads;
                    const char *label;
                } r49_cases[] = {
                    { { true,  true,  true,  true  }, 4u, "4/4_full" },
                    { { true,  true,  true,  false }, 3u, "3/4_contig" },
                    { { true,  true,  false, false }, 2u, "2/4_contig" },
                    { { true,  false, false, false }, 1u, "1/4_slot0" },
                    { { false, true,  false, true  }, 2u, "2/4_noncontig_1_3" },
                    { { false, false, false, true  }, 1u, "1/4_noncontig_slot3" },
                    { { false, false, false, false }, 1u, "0/4_caller_fallback" },
                };
                int r49_ok = 1;
                for (size_t ci = 0; ci < sizeof(r49_cases) / sizeof(r49_cases[0]); ci++) {
                    r49_spawn_ctx_t sc;
                    memset(&sc, 0, sizeof(sc));
                    memcpy(sc.allow, r49_cases[ci].allow, sizeof(sc.allow));
                    cnwow_str_ref_t refs[16];
                    uint32_t ret_cnt = 0, failed_pg = 0, scan_th = 0;
                    bool trunc = false;
                    int nref = cnwow_calibrate_find_refs_with_spawner(
                        mock_cal_vm_read, &vm, vm.base, &vm.bin,
                        refs, 16, &ret_cnt, &trunc, &failed_pg, &scan_th,
                        r49_spawn_fn, r49_join_fn, &sc
                    );
                    if (nref != 1 || refs[0].ref_rva != OV_SITE_RVA + 12ULL ||
                        scan_th != r49_cases[ci].expected_threads || failed_pg != 0 || trunc) {
                        printf("  FAIL Test 7e (R49 %s): nref=%d scan_th=%u (exp=%u)\n",
                               r49_cases[ci].label, nref, scan_th, r49_cases[ci].expected_threads);
                        r49_ok = 0;
                        fails++;
                    }
                }
                printf("[Test 7e R49 Threads]  all_7_patterns_ok=%d\n", r49_ok);
            }
        }
        free(tmem);
        free(dmem);
        free(dcmem);
    }

    /* ---- Test 7f (R48): Exact 1:1 VM-read accounting for inline, out-of-line, short-read retry & fail ---- */
    {
        int r48_ok = 1;
        /* Case 1: Inline name -> exact 1 VM read */
        {
            r48_cvar_mock_t m;
            memset(&m, 0, sizeof(m));
            m.obj_va = 0x100004000ULL;
            m.obj_mapped_len = 0x400;
            memcpy(m.obj_bytes + 0x88, "overrideArchive", 16);
            uint64_t reported = 0;
            bool ok = cnwow_cvar_verify_override_with_reader(r48_mock_read, &m, m.obj_va, &reported);
            if (!ok || m.actual_reads != 1ULL || reported != m.actual_reads) {
                printf("  FAIL Test 7f-1 (R48 inline): ok=%d actual=%llu reported=%llu\n",
                       ok ? 1 : 0, (unsigned long long)m.actual_reads, (unsigned long long)reported);
                r48_ok = 0; fails++;
            }
        }
        /* Case 2: Out-of-line name pointer -> 1 prefix read + 1 ptr deref = 2 VM reads */
        {
            r48_cvar_mock_t m;
            memset(&m, 0, sizeof(m));
            m.obj_va = 0x100004000ULL;
            m.obj_mapped_len = 0x400;
            m.str_va = 0x100020000ULL;
            m.str_mapped = true;
            memcpy(m.str_bytes, "overrideArchive", 16);
            write_u64(m.obj_bytes + 0x20, m.str_va);
            uint64_t reported = 0;
            bool ok = cnwow_cvar_verify_override_with_reader(r48_mock_read, &m, m.obj_va, &reported);
            if (!ok || m.actual_reads != 2ULL || reported != m.actual_reads) {
                printf("  FAIL Test 7f-2 (R48 out-of-line): ok=%d actual=%llu reported=%llu\n",
                       ok ? 1 : 0, (unsigned long long)m.actual_reads, (unsigned long long)reported);
                r48_ok = 0; fails++;
            }
        }
        /* Case 3: Page-boundary short-read retry (inline name in remaining 0x200 bytes) -> 2 VM reads */
        {
            r48_cvar_mock_t m;
            memset(&m, 0, sizeof(m));
            uint64_t psz = (uint64_t)vm_page_size;
            if (psz == 0) psz = 16384ULL;
            m.obj_va = 0x100004000ULL + (psz - 0x200ULL);
            m.obj_mapped_len = 0x200;
            memcpy(m.obj_bytes + 0x88, "overrideArchive", 16);
            uint64_t reported = 0;
            bool ok = cnwow_cvar_verify_override_with_reader(r48_mock_read, &m, m.obj_va, &reported);
            if (!ok || m.actual_reads != 2ULL || reported != m.actual_reads) {
                printf("  FAIL Test 7f-3 (R48 short-read retry): ok=%d actual=%llu reported=%llu\n",
                       ok ? 1 : 0, (unsigned long long)m.actual_reads, (unsigned long long)reported);
                r48_ok = 0; fails++;
            }
        }
        /* Case 4: Unmapped/failed object -> returns false AND actual_reads == reported */
        {
            r48_cvar_mock_t m;
            memset(&m, 0, sizeof(m));
            m.obj_va = 0x100004000ULL;
            m.obj_mapped_len = 0;
            uint64_t reported = 0;
            bool ok = cnwow_cvar_verify_override_with_reader(r48_mock_read, &m, m.obj_va, &reported);
            if (ok || m.actual_reads != 1ULL || reported != m.actual_reads) {
                printf("  FAIL Test 7f-4 (R48 unmapped fail): ok=%d actual=%llu reported=%llu\n",
                       ok ? 1 : 0, (unsigned long long)m.actual_reads, (unsigned long long)reported);
                r48_ok = 0; fails++;
            }
        }
        printf("[Test 7f R48 VMReads]  all_4_cases_ok=%d\n", r48_ok);
    }

    /* ---- Test 7g (R44-core): Dependent bucket read failure vs child branch failure vs root short read ---- */
    {
        const size_t SZ = 0x10000u;
        uint8_t *amem = (uint8_t *)calloc(1, SZ);
        if (!amem) {
            fails++;
        } else {
            bfs_arena_t ar = { .base_va = 0x600008000000ULL, .mem = amem, .size = SZ };
            uint64_t root_va = ar.base_va + 0x1000ULL;
            uint64_t c1_va   = ar.base_va + 0x2000ULL;
            uint64_t c2_va   = ar.base_va + 0x3000ULL;
            uint64_t b1_va   = ar.base_va + 0x4000ULL;
            uint64_t b2_va   = ar.base_va + 0x4100ULL;
            uint64_t b3_va   = ar.base_va + 0x4200ULL;
            uint64_t b1_2_va = ar.base_va + 0x4400ULL;
            uint64_t bad_va  = ar.base_va + SZ + 0x1000ULL;

            setup_b1_table(amem + 0x4000, 3, 11);
            setup_b2_table(amem + 0x4100, true);
            setup_b3_table(amem + 0x4200);
            setup_b1_table(amem + 0x4400, 2, 11);
            setup_desc_array(amem + 0x2000 + 0x98, b1_va, b2_va, b3_va, 0);
            setup_desc_array(amem + 0x3000 + 0x98, b1_2_va, b2_va, b3_va, 0);

            /* 7g-1: Both visible */
            write_u64(amem + 0x1000 + 0x58, c1_va);
            write_u64(amem + 0x1000 + 0x60, c2_va);
            cnwow_retail_bfs_result_t r_both;
            cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &ar, root_va, 1, 64, 1024, &r_both);

            /* 7g-2: Child 2 unreadable -> child_read_failures == 1, count == 1 */
            write_u64(amem + 0x1000 + 0x60, bad_va);
            cnwow_retail_bfs_result_t r_child_fail;
            cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &ar, root_va, 1, 64, 1024, &r_child_fail);

            /* 7g-3: Child 2 readable, but its dependent bucket b2 unreadable -> dependent_read_failures == 1 */
            write_u64(amem + 0x1000 + 0x60, c2_va);
            setup_desc_array(amem + 0x3000 + 0x98, b1_2_va, bad_va, b3_va, 0);
            cnwow_retail_bfs_result_t r_dep_fail;
            cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &ar, root_va, 1, 64, 1024, &r_dep_fail);

            /* 7g-4: Root near end of mapped arena (only 0x200 bytes readable) -> root_short_read == true */
            uint64_t short_root_va = ar.base_va + SZ - 0x200ULL;
            write_u64(amem + SZ - 0x200ULL + 0x58, c1_va);
            cnwow_retail_bfs_result_t r_root_short;
            cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &ar, short_root_va, 1, 64, 1024, &r_root_short);

            /* 7g-5a (Page-Edge Clamp + R57 independent VM-boundary oracle): Child placed 0x180 (384B) before
             * unmapped arena end. Descriptor sits at +0x98..+0x108 (264B). Exact vm_page_size clamp + independent
             * UNMAPPED boundary proof records child_page_end_clamps == 1 with child_short_reads == 0. */
            memset(amem + SZ - 0x200ULL, 0, 0x200u);
            uint64_t edge_child_va = ar.base_va + SZ - 0x180ULL;
            setup_desc_array(amem + SZ - 0x180ULL + 0x98u, b1_va, b2_va, b3_va, 0);
            write_u64(amem + 0x1000 + 0x58, edge_child_va);
            write_u64(amem + 0x1000 + 0x60, 0ULL);
            cnwow_retail_bfs_result_t r_page_edge;
            cnwow_retail_bfs_walk_with_boundary(bfs_arena_read, bfs_arena_boundary, &ar, root_va, 1, 64, 1024, &r_page_edge);

            /* 7g-5b (R57 fail-closed without boundary oracle): Legacy boolean-only walk on the exact same
             * edge_child_va MUST NOT assume unmapped page end -> child_short_reads == 1, clamp == 0! */
            cnwow_retail_bfs_result_t r_page_edge_nobnd;
            cnwow_retail_bfs_walk_with_reader(bfs_arena_read, &ar, root_va, 1, 64, 1024, &r_page_edge_nobnd);

            /* 7g-6 (R44-1A genuine short-read counterexample): Child placed mid-page (0x2000, page_rem=8192)
             * where arena only exposes 512B -> MUST count child_short_reads == 1, NOT page_end_clamp! */
            write_u64(amem + 0x1000 + 0x58, c1_va);
            write_u64(amem + 0x1000 + 0x60, 0ULL);
            bfs_arena_t ar_mid = { .base_va = ar.base_va, .mem = amem, .size = 0x2200u };
            cnwow_retail_bfs_result_t r_genuine_short;
            cnwow_retail_bfs_walk_with_boundary(bfs_arena_read, bfs_arena_boundary, &ar_mid, root_va, 1, 64, 1024, &r_genuine_short);

            /* 7g-7 (macOS 4GB __PAGEZERO scalar regression): Real Retail g_LocaleDB contains IEEE-754
             * float 1.0f (0x000000003F800000) at +0x90/+0xb0/+0x108/... which MUST be ignored by the
             * native 64-bit __PAGEZERO floor (< 0x100000000ULL) with 0 child_read_failures! */
            write_u64(amem + 0x1000 + 0x58, c1_va);
            write_u64(amem + 0x1000 + 0x60, 0ULL);
            write_u64(amem + 0x1000 + 0x90, 0x000000003F800000ULL);
            write_u64(amem + 0x1000 + 0xB0, 0x000000003F400000ULL);
            write_u64(amem + 0x1000 + 0x108, 0x00000000FFFFF000ULL);
            cnwow_retail_bfs_result_t r_pagezero;
            cnwow_retail_bfs_walk_with_boundary(bfs_arena_read, bfs_arena_boundary, &ar, root_va, 1, 64, 1024, &r_pagezero);

            /* 7g-R57 (Exact 4-case + UNKNOWN dual-member {A,B} boundary matrix across real page boundary):
             * Child starts 0x240 before page boundary; member A sits in Page 0 (+0x98..+0x108, inside 512B),
             * member B sits in Page 1 (+0x260..+0x2D0, inside 1024B). */
            uint64_t r57_psz = (uint64_t)vm_page_size;
            if (r57_psz == 0) r57_psz = 16384ULL;
            size_t r57_sz = (size_t)(r57_psz * 3ULL);
            uint8_t *r57_mem = (uint8_t *)calloc(1, r57_sz);
            uint64_t r57_base = 0x600010000000ULL;
            uint64_t r57_root = r57_base + 0x1000ULL;
            uint64_t r57_b1a  = r57_base + 0x2000ULL;
            uint64_t r57_b1b  = r57_base + 0x2100ULL;
            uint64_t r57_b2   = r57_base + 0x2200ULL;
            uint64_t r57_b3   = r57_base + 0x2300ULL;
            uint64_t r57_next_page = r57_base + r57_psz * 2ULL;
            uint64_t r57_child = r57_next_page - 0x240ULL;
            int ok_r57 = 0;
            if (r57_mem) {
                setup_b1_table(r57_mem + 0x2000, 3, 11);
                setup_b1_table(r57_mem + 0x2100, 2, 11);
                setup_b2_table(r57_mem + 0x2200, true);
                setup_b3_table(r57_mem + 0x2300);
                write_u64(r57_mem + 0x1000 + 0x58, r57_child);
                setup_desc_array(r57_mem + (r57_child - r57_base) + 0x98ULL, r57_b1a, r57_b2, r57_b3, 0);
                setup_desc_array(r57_mem + (r57_next_page - r57_base) + 0x20ULL, r57_b1b, r57_b2, r57_b3, 0);

                /* Case 0: Legal page boundary (only first 2 pages mapped -> only A exists, next page UNMAPPED) */
                r57_mock_vm_t m0 = { .arena = { r57_base, r57_mem, (size_t)(r57_psz * 2ULL) },
                                     .fail_cross_va = 0, .inject_transient_fail = false,
                                     .override_boundary = false, .forced_boundary = CNWOW_VM_BOUNDARY_UNKNOWN };
                cnwow_retail_bfs_result_t c0;
                cnwow_retail_bfs_walk_with_boundary(r57_mock_read, r57_mock_boundary, &m0, r57_root, 1, 64, 1024, &c0);

                /* Case 1: Explicit short read (readable=0x220 < page_rem=0x240 -> 512B halving sees A, short=1) */
                r57_mock_vm_t m1 = { .arena = { r57_base, r57_mem, (size_t)(r57_psz * 2ULL - 0x20ULL) },
                                     .fail_cross_va = 0, .inject_transient_fail = false,
                                     .override_boundary = true, .forced_boundary = CNWOW_VM_BOUNDARY_READABLE };
                cnwow_retail_bfs_result_t c1;
                cnwow_retail_bfs_walk_with_boundary(r57_mock_read, r57_mock_boundary, &m1, r57_root, 1, 64, 1024, &c1);

                /* Case 2a: Identical {A,B} payload, next page IS mapped & readable, transient read failure blocks 1024B */
                r57_mock_vm_t m2a = { .arena = { r57_base, r57_mem, r57_sz },
                                      .fail_cross_va = r57_next_page, .inject_transient_fail = true,
                                      .override_boundary = false, .forced_boundary = CNWOW_VM_BOUNDARY_UNKNOWN };
                cnwow_retail_bfs_result_t c2a;
                cnwow_retail_bfs_walk_with_boundary(r57_mock_read, r57_mock_boundary, &m2a, r57_root, 1, 64, 1024, &c2a);

                /* Case 2b: Same transient read failure + boundary query itself fails (UNKNOWN) -> still fail-closed! */
                r57_mock_vm_t m2b = m2a;
                m2b.override_boundary = true;
                m2b.forced_boundary = CNWOW_VM_BOUNDARY_UNKNOWN;
                cnwow_retail_bfs_result_t c2b;
                cnwow_retail_bfs_walk_with_boundary(r57_mock_read, r57_mock_boundary, &m2b, r57_root, 1, 64, 1024, &c2b);

                /* Case 3: Identical {A,B} payload, all readable -> sees both A and B, clamp=0, short=0 */
                r57_mock_vm_t m3 = m2a;
                m3.inject_transient_fail = false;
                cnwow_retail_bfs_result_t c3;
                cnwow_retail_bfs_walk_with_boundary(r57_mock_read, r57_mock_boundary, &m3, r57_root, 1, 64, 1024, &c3);

                ok_r57 = (c0.count == 1 && c0.child_page_end_clamps == 1 && c0.child_short_reads == 0 && c0.child_read_failures == 0 &&
                          c1.count == 1 && c1.child_page_end_clamps == 0 && c1.child_short_reads == 1 &&
                          c2a.count == 1 && c2a.child_page_end_clamps == 0 && c2a.child_short_reads == 1 && c2a.child_read_failures == 0 &&
                          c2b.count == 1 && c2b.child_page_end_clamps == 0 && c2b.child_short_reads == 1 && c2b.child_read_failures == 0 &&
                          c3.count == 2 && c3.child_page_end_clamps == 0 && c3.child_short_reads == 0 && c3.child_read_failures == 0);
                free(r57_mem);
            }

            int ok7g = (r_both.count == 2 && r_both.child_read_failures == 0 && r_both.dependent_read_failures == 0 &&
                        r_child_fail.count == 1 && r_child_fail.child_read_failures == 1 && r_child_fail.dependent_read_failures == 0 &&
                        r_dep_fail.count == 1 && r_dep_fail.dependent_read_failures == 1 &&
                        r_root_short.count == 1 && r_root_short.root_short_read &&
                        r_page_edge.count == 1 && r_page_edge.child_page_end_clamps == 1 && r_page_edge.child_short_reads == 0 &&
                        r_page_edge.items[0].desc_addr == edge_child_va + 0x98ULL &&
                        r_page_edge_nobnd.count == 1 && r_page_edge_nobnd.child_page_end_clamps == 0 && r_page_edge_nobnd.child_short_reads == 1 &&
                        r_genuine_short.child_short_reads == 1 && r_genuine_short.child_page_end_clamps == 0 &&
                        r_pagezero.count == 1 && r_pagezero.child_read_failures == 0 &&
                        r_pagezero.child_short_reads == 0 && r_pagezero.nodes_visited == 2ULL &&
                        ok_r57 == 1);
            printf("[Test 7g R44/R57 BFS]  ok=%d both=%d child_fail=%llu dep_fail=%llu root_short=%d edge_0x180=%d(clamp=%llu,short=%llu) nobnd_short=%llu mid_short=%llu pg0_cfail=%llu r57_5cases=%d\n",
                   ok7g, r_both.count,
                   (unsigned long long)r_child_fail.child_read_failures,
                   (unsigned long long)r_dep_fail.dependent_read_failures,
                   r_root_short.root_short_read ? 1 : 0,
                   r_page_edge.count,
                   (unsigned long long)r_page_edge.child_page_end_clamps,
                   (unsigned long long)r_page_edge.child_short_reads,
                   (unsigned long long)r_page_edge_nobnd.child_short_reads,
                   (unsigned long long)r_genuine_short.child_short_reads,
                   (unsigned long long)r_pagezero.child_read_failures,
                   ok_r57);
            if (!ok7g) fails++;
            free(amem);
        }
    }

    /* ---- Test 7h (Dim 1 / R55 / R57): Real Kernel mmap + mprotect(PROT_NONE) + munmap Guard-Page & VM-Boundary Sweep ---- */
    {
        cnwow_binary_info_t self_bin7h;
        uint64_t self_base7h = 0;
        char err7h[128] = {0}, m7h[32] = {0};
        size_t psz = (size_t)getpagesize();
        uint8_t *pages = (uint8_t *)mmap(NULL, psz * 2, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANON, -1, 0);
        bool page1_mapped = (pages != MAP_FAILED);
        uint8_t *b1 = (uint8_t *)calloc(1, 256);
        uint8_t *b1_b = (uint8_t *)calloc(1, 256);
        uint8_t *b2 = (uint8_t *)calloc(1, 256);
        uint8_t *b3 = (uint8_t *)calloc(1, 256);
        mach_port_t self_task_chk = MACH_PORT_NULL;
        kern_return_t kr_prereq = cnwow_attach_task(getpid(), &self_task_chk);
        if (kr_prereq == KERN_SUCCESS && self_task_chk != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), self_task_chk);
        }
        if (pages == MAP_FAILED || !b1 || !b1_b || !b2 || !b3 ||
            mprotect(pages + psz, psz, PROT_NONE) != 0 ||
            !cnwow_inspect_binary_ex(argv[0], false, &self_bin7h, err7h, sizeof(err7h)) ||
            !cnwow_get_main_base(mach_task_self(), &self_base7h, m7h, sizeof(m7h))) {
            printf("  FAIL Test 7h setup (mmap/mprotect/binary/base)!\n");
            fails++;
        } else if (kr_prereq != KERN_SUCCESS) {
            printf("  FAIL Test 7h prereq task_for_pid(self) unavailable (kr=%d): retail_planned=128 cvar_planned=109 total_planned=237 attempted=0 visited=0 passed=0 failed=0 skipped=237\n",
                   (int)kr_prereq);
            fails++;
        } else {
            setup_b2_table(b2, true);
            setup_b3_table(b3);
            uint64_t ldb_rva7h = (uint64_t)(uintptr_t)g_fake_locale_db - self_base7h;
            int pos_attempted = 0, pos_visited = 0, pos_passed = 0, pos_failed = 0;
            int neg_attempted = 0, neg_visited = 0, neg_passed = 0, neg_failed = 0;
            int cvar_attempted = 0, cvar_passed = 0, cvar_failed = 0;
            int fail_logs = 0;

            /* R55 reverse-control check: an early capture_gap with nodes_visited==0 MUST NEVER satisfy the negative predicate! */
            cnwow_retail_direct_t bad_rstats;
            int bad_p = cnwow_patch_retail_locale_direct_ex(getpid(), 0, &self_bin7h, 0ULL, 11, &bad_rstats);
            bool neg_ctrl_rejected = !(bad_p == 0 && bad_rstats.matched == 0 && !bad_rstats.capture_gap &&
                                       bad_rstats.nodes_visited == 2ULL && bad_rstats.child_read_failures == 0ULL &&
                                       bad_rstats.child_short_reads == 0ULL && bad_rstats.child_page_end_clamps == 1ULL);
            if (!neg_ctrl_rejected || !bad_rstats.capture_gap || bad_rstats.nodes_visited != 0ULL) {
                printf("  FAIL Test 7h R55 reverse control: bad_p=%d gap=%d visits=%llu\n",
                       bad_p, bad_rstats.capture_gap ? 1 : 0, (unsigned long long)bad_rstats.nodes_visited);
                fails++;
            }

            /* 1. Sweep all 128 8-byte aligned distances (8B..1024B) before real PROT_NONE page via real mach_vm_read/write */
            for (size_t rem = 8; rem <= 1024; rem += 8) {
                uint8_t *child = pages + psz - rem;
                memset(child, 0, rem);
                memset(g_fake_locale_db, 0, sizeof(g_fake_locale_db));
                write_u64(g_fake_locale_db + 0x58, (uint64_t)(uintptr_t)child);
                setup_b1_table(b1, 3, 3); /* unpatched value 3 -> target 11 */
                if (rem >= 264) { /* 0x98 + 3*0x28 = 0x108 (264B) fits before PROT_NONE */
                    setup_desc_array(child + 0x98,
                                     (uint64_t)(uintptr_t)b1,
                                     (uint64_t)(uintptr_t)b2,
                                     (uint64_t)(uintptr_t)b3, 0);
                } else if (rem >= 0x9Cu) {
                    /* Seed partial load-factor magic 0.75f to verify parser inspects partial bytes & cleanly rejects */
                    uint32_t lf = 0x3f400000u;
                    memcpy(child + 0x98, &lf, sizeof(lf));
                }
                cnwow_retail_direct_t rstats;
                int p = cnwow_patch_retail_locale_direct_ex(getpid(), 0, &self_bin7h, ldb_rva7h, 11, &rstats);
                uint64_t expect_clamp = (rem < 1024u) ? 1ULL : 0ULL;
                if (rem >= 264) {
                    pos_attempted++;
                    if (rstats.nodes_visited >= 2ULL) pos_visited++;
                    if (!rstats.capture_gap && rstats.nodes_visited == 2ULL &&
                        rstats.child_read_failures == 0ULL && rstats.child_short_reads == 0ULL &&
                        rstats.child_page_end_clamps == expect_clamp &&
                        p == 1 && rstats.matched == 1 && read_u32(b1 + 3 * 8 + 4) == 11u) {
                        pos_passed++;
                    } else {
                        pos_failed++;
                        if (fail_logs++ < 5) {
                            printf("  FAIL Test 7h retail pos rem=%zu: p=%d m=%d vis=%llu gap=%d cf=%llu cs=%llu cl=%llu val=%u\n",
                                   rem, p, rstats.matched, (unsigned long long)rstats.nodes_visited,
                                   rstats.capture_gap ? 1 : 0, (unsigned long long)rstats.child_read_failures,
                                   (unsigned long long)rstats.child_short_reads,
                                   (unsigned long long)rstats.child_page_end_clamps, read_u32(b1 + 3 * 8 + 4));
                        }
                    }
                } else {
                    neg_attempted++;
                    if (rstats.nodes_visited >= 2ULL) neg_visited++;
                    if (!rstats.capture_gap && rstats.nodes_visited == 2ULL &&
                        rstats.child_read_failures == 0ULL && rstats.child_short_reads == 0ULL &&
                        rstats.child_page_end_clamps == 1ULL &&
                        p == 0 && rstats.matched == 0 && read_u32(b1 + 3 * 8 + 4) == 3u) {
                        neg_passed++;
                    } else {
                        neg_failed++;
                        if (fail_logs++ < 5) {
                            printf("  FAIL Test 7h retail neg rem=%zu: p=%d m=%d vis=%llu gap=%d cf=%llu cs=%llu cl=%llu val=%u\n",
                                   rem, p, rstats.matched, (unsigned long long)rstats.nodes_visited,
                                   rstats.capture_gap ? 1 : 0, (unsigned long long)rstats.child_read_failures,
                                   (unsigned long long)rstats.child_short_reads,
                                   (unsigned long long)rstats.child_page_end_clamps, read_u32(b1 + 3 * 8 + 4));
                        }
                    }
                }
            }

            /* 2. Sweep all 109 8-byte aligned distances (160B..1024B) for CVar inline name before real PROT_NONE page */
            for (size_t rem = 160; rem <= 1024; rem += 8) {
                cvar_attempted++;
                uint8_t *cobj = pages + psz - rem;
                memset(cobj, 0, rem);
                memcpy(cobj + 0x88, "overrideArchive", 16);
                uint64_t vm_reads = 0;
                bool ok_cv = cnwow_cvar_verify_override_with_reader(
                    dim1_real_vm_read, NULL, (uint64_t)(uintptr_t)cobj, &vm_reads
                );
                if (ok_cv && vm_reads >= 1ULL && vm_reads <= 2ULL) {
                    cvar_passed++;
                } else {
                    cvar_failed++;
                    if (fail_logs++ < 5) {
                        printf("  FAIL Test 7h CVar guard-page sweep at rem=%zu: ok=%d reads=%llu\n",
                               rem, ok_cv ? 1 : 0, (unsigned long long)vm_reads);
                    }
                }
            }

            /* 3. R57 real-kernel live VM-map proof:
             *    (a) Make page 1 PROT_READ|PROT_WRITE holding member B, inject transient read failure across
             *        page 1 while querying real mach_vm_region_recurse -> MUST report READABLE & child_short_reads==1
             *        (never misclassified as page-end clamp); once transient fault clears, sees both {A, B}.
             *    (b) munmap(page 1) -> real unmapped hole returns UNMAPPED -> child_page_end_clamps==1, short==0. */
            int ok_r57_live = 0;
            mach_port_t live_t7h = MACH_PORT_NULL;
            if (cnwow_attach_task(getpid(), &live_t7h) == KERN_SUCCESS && live_t7h != MACH_PORT_NULL) {
                uint64_t page1_va = (uint64_t)(uintptr_t)(pages + psz);
                cnwow_vm_boundary_t bnd_prot_none = cnwow_vm_query_page_boundary(live_t7h, page1_va);
                if (mprotect(pages + psz, psz, PROT_READ | PROT_WRITE) == 0) {
                    cnwow_vm_boundary_t bnd_rw = cnwow_vm_query_page_boundary(live_t7h, page1_va);
                    uint8_t *child_ab = pages + psz - 0x180u;
                    memset(child_ab, 0, 0x400u);
                    memset(g_fake_locale_db, 0, sizeof(g_fake_locale_db));
                    write_u64(g_fake_locale_db + 0x58, (uint64_t)(uintptr_t)child_ab);
                    setup_b1_table(b1, 3, 11);
                    setup_b1_table(b1_b, 2, 11);
                    setup_desc_array(child_ab + 0x98u,
                                     (uint64_t)(uintptr_t)b1, (uint64_t)(uintptr_t)b2, (uint64_t)(uintptr_t)b3, 0);
                    setup_desc_array(pages + psz + 0x20u,
                                     (uint64_t)(uintptr_t)b1_b, (uint64_t)(uintptr_t)b2, (uint64_t)(uintptr_t)b3, 0);

                    r57_live_vm_t lvm = { .task = live_t7h, .fail_cross_va = page1_va, .inject_transient_fail = true };
                    cnwow_retail_bfs_result_t lr_fault, lr_clean;
                    cnwow_retail_bfs_walk_with_boundary(r57_live_read, r57_live_boundary, &lvm,
                                                        (uint64_t)(uintptr_t)g_fake_locale_db, 1, 64, 1024, &lr_fault);
                    lvm.inject_transient_fail = false;
                    cnwow_retail_bfs_walk_with_boundary(r57_live_read, r57_live_boundary, &lvm,
                                                        (uint64_t)(uintptr_t)g_fake_locale_db, 1, 64, 1024, &lr_clean);

                    int ok_unmap = 0;
                    if (munmap(pages + psz, psz) == 0) {
                        page1_mapped = false;
                        cnwow_vm_boundary_t bnd_hole = cnwow_vm_query_page_boundary(live_t7h, page1_va);
                        setup_b1_table(b1, 3, 3);
                        cnwow_retail_direct_t hr;
                        int hp = cnwow_patch_retail_locale_direct_ex(getpid(), 0, &self_bin7h, ldb_rva7h, 11, &hr);
                        ok_unmap = (bnd_hole == CNWOW_VM_BOUNDARY_UNMAPPED && hp == 1 && hr.matched == 1 &&
                                    !hr.capture_gap && hr.child_page_end_clamps == 1ULL && hr.child_short_reads == 0ULL &&
                                    read_u32(b1 + 3 * 8 + 4) == 11u);
                    }
                    ok_r57_live = (bnd_prot_none == CNWOW_VM_BOUNDARY_UNMAPPED &&
                                   bnd_rw == CNWOW_VM_BOUNDARY_READABLE &&
                                   lr_fault.count == 1 && lr_fault.child_page_end_clamps == 0ULL && lr_fault.child_short_reads == 1ULL &&
                                   lr_clean.count == 2 && lr_clean.child_page_end_clamps == 0ULL && lr_clean.child_short_reads == 0ULL &&
                                   ok_unmap == 1);
                }
                mach_port_deallocate(mach_task_self(), live_t7h);
            }

            int skipped = (96 - pos_attempted) + (32 - neg_attempted) + (109 - cvar_attempted);
            printf("[Test 7h Dim1 GuardPg] pos=%d/%d(vis=%d,fail=%d) neg=%d/%d(vis=%d,fail=%d) cvar=%d/%d(fail=%d) skip=%d rev_ctrl=%d r57_live=%d\n",
                   pos_passed, pos_attempted, pos_visited, pos_failed,
                   neg_passed, neg_attempted, neg_visited, neg_failed,
                   cvar_passed, cvar_attempted, cvar_failed, skipped, neg_ctrl_rejected ? 1 : 0, ok_r57_live);
            if (pos_passed != 96 || pos_visited != 96 || pos_failed != 0 ||
                neg_passed != 32 || neg_visited != 32 || neg_failed != 0 ||
                cvar_passed != 109 || cvar_failed != 0 || skipped != 0 || !neg_ctrl_rejected || !ok_r57_live) {
                fails++;
            }
        }
        if (pages != MAP_FAILED) munmap(pages, page1_mapped ? (psz * 2) : psz);
        free(b1); free(b1_b); free(b2); free(b3);
    }

    /* ---- Test 7i (Dim 2): Adversarial Split-Brain CVar (1.0f/0 & 0.0f/1) + Randomized Microsecond Stress ---- */
    {
        cnwow_binary_info_t self_bin7i;
        uint64_t self_base7i = 0;
        char err7i[128] = {0}, m7i[32] = {0};
        mach_port_t t7i_chk = MACH_PORT_NULL;
        kern_return_t kr7i = cnwow_attach_task(getpid(), &t7i_chk);
        if (kr7i == KERN_SUCCESS && t7i_chk != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), t7i_chk);
        }
        if (!cnwow_inspect_binary_ex(argv[0], false, &self_bin7i, err7i, sizeof(err7i)) ||
            !cnwow_get_main_base(mach_task_self(), &self_base7i, m7i, sizeof(m7i))) {
            printf("  FAIL Test 7i setup!\n");
            fails++;
        } else if (kr7i != KERN_SUCCESS) {
            printf("  FAIL Test 7i prereq task_for_pid(self) unavailable (kr=%d): planned=7 attempted=0 passed=0 failed=0 skipped=7\n", (int)kr7i);
            fails++;
        } else {
            uint64_t def_rva7i  = (uint64_t)(uintptr_t)&g_fake_default_byte - self_base7i;
            uint64_t slot_rva7i = (uint64_t)(uintptr_t)&g_fake_cvar_slot - self_base7i;
            uint64_t slot_va7i  = (uint64_t)(uintptr_t)&g_fake_cvar_slot;

            /* Subcase A: Split-brain readback MUST report non-zero (1), NEVER 0; non-bool Mach-O ptr MUST return -1 */
            memset(&g_fake_cvar, 0, sizeof(g_fake_cvar));
            memcpy(g_fake_cvar.name, "overrideArchive", 16);
            atomic_store(&g_fake_cvar_slot, (uint64_t)(uintptr_t)&g_fake_cvar);

            atomic_store(&g_fake_cvar.fval, 0x3F800000u); atomic_store(&g_fake_cvar.val, 0u);
            int32_t rb_split_10 = cnwow_int_read_cvar_int_value_at_slot(mach_task_self(), slot_va7i);
            atomic_store(&g_fake_cvar.fval, 0x00000000u); atomic_store(&g_fake_cvar.val, 1u);
            int32_t rb_split_01 = cnwow_int_read_cvar_int_value_at_slot(mach_task_self(), slot_va7i);
            atomic_store(&g_fake_cvar.fval, 0x00000000u); atomic_store(&g_fake_cvar.val, 0u);
            int32_t rb_ok_00    = cnwow_int_read_cvar_int_value_at_slot(mach_task_self(), slot_va7i);
            atomic_store(&g_fake_cvar.fval, 0x3F800000u); atomic_store(&g_fake_cvar.val, 1u);
            int32_t rb_ok_11    = cnwow_int_read_cvar_int_value_at_slot(mach_task_self(), slot_va7i);
            atomic_store(&g_fake_cvar.fval, 0x07FE9250u); atomic_store(&g_fake_cvar.val, 1u);
            int32_t rb_ptr_bad  = cnwow_int_read_cvar_int_value_at_slot(mach_task_self(), slot_va7i);

            /* Subcase B: Live adversarial microsecond thread injecting consistent + split-brain waves */
            atomic_store(&g_fake_default_byte, 0);
            atomic_store(&g_fake_cvar_slot, 0);
            atomic_store(&g_fake_cvar.fval, 0u);
            atomic_store(&g_fake_cvar.val, 0u);
            _Atomic uint64_t p1_done_ns7i = 0;
            _Atomic uint32_t waves_done7i = 0;
            volatile sig_atomic_t running7i = 1;
            dim2_adv_args_t adv = {
                .p1_done_ns = &p1_done_ns7i, .waves_done = &waves_done7i,
                .running = &running7i
            };
            uint64_t start7i = test5j_mono_ns();
            pthread_t adv_th;
            if (pthread_create(&adv_th, NULL, dim2_adversarial_cvar_thread, &adv) != 0) {
                fprintf(stderr, "Test 7i: could not start the simulated writer\n");
                return 1;
            }
            /* This is a watchdog, not a timer for the simulated inputs.
             * Leave room for setup, three pairs and the final observation. */
            cnwow_pin_report_t rep7i;
            bool ok_7i = cnwow_pin_uncensor_ex(
                getpid(), &self_bin7i, def_rva7i, slot_rva7i,
                3000, 5000, &running7i, on_test5j_phase1_done, &p1_done_ns7i, &rep7i
            );
            uint64_t returned7i = test5j_mono_ns();
            pthread_join(adv_th, NULL);

            uint32_t final_f7i = atomic_load(&g_fake_cvar.fval);
            uint32_t final_i7i = atomic_load(&g_fake_cvar.val);
            uint8_t  final_d7i = atomic_load(&g_fake_default_byte);
            uint32_t waves7i   = atomic_load(&waves_done7i);
            int ok_all7i = (rb_split_10 == 1 && rb_split_01 == 1 && rb_ok_00 == 0 && rb_ok_11 == 1 && rb_ptr_bad == -1 &&
                            ok_7i && rep7i.used_remap && adv.consumed_ns != 0 &&
                            final_f7i == 0u && final_i7i == 0u && final_d7i == 0u &&
                            rep7i.cvar_val_after == 0 && waves7i == 7u &&
                            rep7i.cvar_zero_writes >= 4ULL &&
                            rep7i.writes_ok == (rep7i.default_zero_writes + rep7i.cvar_zero_writes));
            printf("[Test 7i Dim2 AdvCVar] ok=%d rb=(%d,%d,%d,%d,%d) waves=%u cvar_zero=%llu writes=%llu(%llu+%llu) final=(%u,%u,%u)\n",
                   ok_all7i, rb_split_10, rb_split_01, rb_ok_00, rb_ok_11, rb_ptr_bad,
                   waves7i,
                   (unsigned long long)rep7i.cvar_zero_writes,
                   (unsigned long long)rep7i.writes_ok,
                   (unsigned long long)rep7i.default_zero_writes,
                   (unsigned long long)rep7i.cvar_zero_writes,
                   final_d7i, final_f7i, final_i7i);
            if (!ok_all7i) {
                fprintf(stderr, "Test 7i timing (ms): phase1=%llu last_input=%.1f "
                        "consumed=%.1f returned=%.1f (-1 means not observed)\n",
                        (unsigned long long)rep7i.elapsed_ms,
                        adv.last_input_ns ? (adv.last_input_ns - start7i) / 1e6 : -1.0,
                        adv.consumed_ns ? (adv.consumed_ns - start7i) / 1e6 : -1.0,
                        (returned7i - start7i) / 1e6);
                fails++;
            }
        }
    }

    printf("\n=== CORE TESTS: %s (fails=%d) ===\n", fails == 0 ? "ALL PASSED" : "FAILED", fails);
    return fails == 0 ? 0 : 1;
}
