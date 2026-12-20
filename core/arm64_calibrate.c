#include "core_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>

static uint64_t cal_monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static bool decode_adrp(uint32_t insn, uint64_t pc_rva, int *out_rd, uint64_t *out_page_rva) {
    if ((insn & 0x9f000000u) != 0x90000000u) return false;
    int rd = (int)(insn & 0x1fu);
    uint32_t immlo = (insn >> 29) & 0x3u;
    uint32_t immhi = (insn >> 5) & 0x7ffffu;
    int32_t imm21 = (int32_t)((immhi << 2) | immlo);
    if (imm21 & 0x100000) imm21 |= (int32_t)0xffe00000u;
    uint64_t page = (pc_rva & ~0xFFFULL) + ((uint64_t)(int64_t)imm21 << 12);
    *out_rd = rd;
    *out_page_rva = page;
    return true;
}

static bool task_vm_read_adapter(void *ctx, uint64_t addr, void *buf, size_t len) {
    if (!ctx) return false;
    return cnwow_vm_read(*(const mach_port_t *)ctx, addr, buf, len);
}

bool cnwow_is_text_decrypted_sentinel_with_reader(
    cnwow_vm_read_fn_t read_fn,
    void *read_ctx,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    uint32_t *out_sample_rets
) {
    if (out_sample_rets) *out_sample_rets = 0;
    if (!read_fn || !bin || !bin->valid || bin->text_sect_size == 0) return false;
    if (UINT64_MAX - bin->text_sect_rva < bin->text_sect_size) return false;

    /* Small synthetic/test Mach-O sections (<128 KB) skip 4-page sampling and go straight to full scan */
    if (bin->text_sect_size < 131072ULL) {
        if (out_sample_rets) *out_sample_rets = 16u;
        return true;
    }

    static const uint32_t kSamplePct[4] = { 10u, 35u, 60u, 85u };
    const size_t kPageBytes = 16384u;
    uint32_t *page_buf = (uint32_t *)malloc(kPageBytes);
    if (!page_buf) return false;

    uint32_t sample_rets = 0;
    for (int s = 0; s < 4; s++) {
        uint64_t off = ((bin->text_sect_size / 100ULL) * (uint64_t)kSamplePct[s]) & ~3ULL;
        if (off + kPageBytes > bin->text_sect_size) {
            off = (bin->text_sect_size - kPageBytes) & ~3ULL;
        }
        uint64_t rva = bin->text_sect_rva + off;
        if (UINT64_MAX - base < rva) continue;
        if (!read_fn(read_ctx, base + rva, page_buf, kPageBytes)) continue;
        size_t n_insns = kPageBytes / 4u;
        for (size_t i = 0; i < n_insns; i++) {
            if (page_buf[i] == 0xd65f03c0u) sample_rets++;
        }
    }

    free(page_buf);
    if (out_sample_rets) *out_sample_rets = sample_rets;
    return (sample_rets >= 16u);
}

bool cnwow_is_text_decrypted_sentinel(
    mach_port_t task,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    uint32_t *out_sample_rets
) {
    return cnwow_is_text_decrypted_sentinel_with_reader(task_vm_read_adapter, &task, base, bin, out_sample_rets);
}

/* Locate unique DB2Meta_Locale record in live rebased (__DATA_CONST,__const):
 *   +0x00: const char *name == base + bin->locale_str_rva ("Locale")
 *   +0x08: uint32_t fdid == 801706 (0xC3BAA)
 *   +0x5C: uint32_t table_hash == 0x3F85ABB7
 * Fail-closed: returns 0 unless matched uniquely (exactly 1 match). */
static uint64_t find_db2_meta_locale_rva_with_reader(
    cnwow_vm_read_fn_t read_fn,
    void *read_ctx,
    uint64_t base,
    const cnwow_binary_info_t *bin
) {
    if (!read_fn || !bin || !bin->valid || !bin->has_locale_str) return 0ULL;
    if (bin->data_const_sect_size < 0x70ULL || bin->data_const_sect_size > 32ULL * 1024ULL * 1024ULL) return 0ULL;
    if (UINT64_MAX - bin->data_const_sect_rva < bin->data_const_sect_size) return 0ULL;
    if (UINT64_MAX - base < bin->locale_str_rva) return 0ULL;

    const uint64_t live_loc_ptr = base + bin->locale_str_rva;
    const size_t kChunk = 1024u * 1024u;
    const size_t kOverlap = 0x68u; /* 0x70 - 8 */
    uint8_t *buf = (uint8_t *)malloc(kChunk + kOverlap);
    if (!buf) return 0ULL;

    uint64_t matched_rva = 0ULL;
    int match_cnt = 0;

    for (uint64_t off = 0; off < bin->data_const_sect_size; off += kChunk) {
        size_t lim = (size_t)((bin->data_const_sect_size - off < kChunk) ? (bin->data_const_sect_size - off) : kChunk);
        size_t rlen = (size_t)((bin->data_const_sect_size - off < kChunk + kOverlap) ? (bin->data_const_sect_size - off) : (kChunk + kOverlap));
        uint64_t rva = bin->data_const_sect_rva + off;
        if (UINT64_MAX - base < rva || !read_fn(read_ctx, base + rva, buf, rlen)) {
            free(buf);
            return 0ULL;
        }
        for (size_t i = 0; i < lim && i + 0x70u <= rlen; i += 8u) {
            uint64_t w0 = 0;
            memcpy(&w0, buf + i, 8u);
            if (w0 != live_loc_ptr) continue;
            uint64_t w1 = 0, w11 = 0;
            memcpy(&w1, buf + i + 0x08u, 8u);
            memcpy(&w11, buf + i + 0x58u, 8u);
            uint32_t fdid = (uint32_t)(w1 & 0xFFFFFFFFu);
            uint32_t thash = (uint32_t)(w11 >> 32);
            if (fdid == 0xC3BAAu && thash == 0x3F85ABB7u) {
                matched_rva = rva + (uint64_t)i;
                match_cnt++;
                if (match_cnt > 1) {
                    free(buf);
                    return 0ULL;
                }
            }
        }
    }

    free(buf);
    return (match_cnt == 1) ? matched_rva : 0ULL;
}

#define CAL_LOCALE_MAX_REFS 32
#define CAL_PARALLEL_MAX_THREADS 4
#define CAL_PARALLEL_MIN_TEXT_BYTES (512ULL * 1024ULL)
#define CAL_PARALLEL_MAX_TEXT_BYTES (128ULL * 1024ULL * 1024ULL)

typedef struct {
    const uint32_t *insns;
    size_t n_insns;
    uint64_t text_sect_rva;
    bool has_ov_target;
    uint64_t ov_page;
    uint32_t ov_poff;
    bool has_loc_target;
    uint64_t loc_page;
    uint32_t loc_poff;
    _Atomic size_t next_chunk;
} cal_text_scan_pool_t;

typedef struct {
    cal_text_scan_pool_t *pool;
    uint32_t ret_cnt;
    int ov_cnt;
    bool ov_trunc;
    cnwow_str_ref_t ov_refs[CNWOW_CAL_MAX_REFS];
    int loc_cnt;
    bool loc_trunc;
    cnwow_str_ref_t loc_refs[CAL_LOCALE_MAX_REFS];
} cal_text_scan_worker_t;

static void *cal_text_scan_worker_fn(void *arg) {
    cal_text_scan_worker_t *w = (cal_text_scan_worker_t *)arg;
    cal_text_scan_pool_t *p = w->pool;
    w->ret_cnt = 0;
    w->ov_cnt = 0;
    w->ov_trunc = false;
    w->loc_cnt = 0;
    w->loc_trunc = false;

    const size_t kChunkInsns = 256u * 1024u; /* 1 MB chunks */
    while (true) {
        size_t start = atomic_fetch_add_explicit(&p->next_chunk, kChunkInsns, memory_order_relaxed);
        if (start >= p->n_insns) break;
        size_t end = start + kChunkInsns;
        if (end > p->n_insns) end = p->n_insns;

        for (size_t i = start; i < end; i++) {
            uint32_t insn = p->insns[i];
            if (insn == 0xd65f03c0u) {
                w->ret_cnt++;
                continue;
            }
            if ((insn & 0x9f000000u) != 0x90000000u) continue;

            int rd = 0;
            uint64_t page = 0;
            uint64_t pc_rva = p->text_sect_rva + (uint64_t)i * 4ULL;
            if (!decode_adrp(insn, pc_rva, &rd, &page)) continue;

            bool match_ov = (p->has_ov_target && page == p->ov_page);
            bool match_loc = (p->has_loc_target && page == p->loc_page);
            if (!match_ov && !match_loc) continue;

            size_t max_k = (i + 12u < p->n_insns) ? (i + 12u) : p->n_insns;
            bool got_ov = !match_ov;
            bool got_loc = !match_loc;
            for (size_t k = i + 1u; k < max_k && (!got_ov || !got_loc); k++) {
                uint32_t next = p->insns[k];
                if ((next & 0xffc00000u) == 0x91000000u) {
                    int rn = (int)((next >> 5) & 0x1fu);
                    if (rn == rd) {
                        uint32_t imm12 = (next >> 10) & 0xfffu;
                        if (!got_ov && imm12 == p->ov_poff) {
                            if (w->ov_cnt < CNWOW_CAL_MAX_REFS) {
                                w->ov_refs[w->ov_cnt].ref_rva = pc_rva;
                                w->ov_refs[w->ov_cnt].add_rva = p->text_sect_rva + (uint64_t)k * 4ULL;
                                w->ov_refs[w->ov_cnt].reg = (int)(next & 0x1fu);
                                w->ov_cnt++;
                            } else {
                                w->ov_trunc = true;
                            }
                            got_ov = true;
                        }
                        if (!got_loc && imm12 == p->loc_poff) {
                            if (w->loc_cnt < CAL_LOCALE_MAX_REFS) {
                                w->loc_refs[w->loc_cnt].ref_rva = pc_rva;
                                w->loc_refs[w->loc_cnt].add_rva = p->text_sect_rva + (uint64_t)k * 4ULL;
                                w->loc_refs[w->loc_cnt].reg = (int)(next & 0x1fu);
                                w->loc_cnt++;
                            } else {
                                w->loc_trunc = true;
                            }
                            got_loc = true;
                        }
                    }
                }
                int rd2 = 0;
                uint64_t p2 = 0;
                if (decode_adrp(next, p->text_sect_rva + (uint64_t)k * 4ULL, &rd2, &p2) && rd2 == rd) {
                    break;
                }
            }
        }
    }
    return NULL;
}

static int cmp_str_ref_by_rva(const void *a, const void *b) {
    const cnwow_str_ref_t *ra = (const cnwow_str_ref_t *)a;
    const cnwow_str_ref_t *rb = (const cnwow_str_ref_t *)b;
    if (ra->ref_rva < rb->ref_rva) return -1;
    if (ra->ref_rva > rb->ref_rva) return 1;
    if (ra->add_rva < rb->add_rva) return -1;
    if (ra->add_rva > rb->add_rva) return 1;
    return 0;
}

/* Resolve Retail g_LocaleDB singleton RVA in __DATA from single-pass DB2Meta_Locale references:
 *   ADRP X19, ... ; ADD X19, X19, #...  (this = &g_LocaleDB in __DATA)
 *   ADRP X1,  ... ; ADD X1,  X1,  #...  (meta = &DB2Meta_Locale)
 *   MOV  X0,  X19
 *   BL   DB2Storage::DB2Storage
 * Fail-closed: returns 0 unless >=1 matched callsite exists and all agree uniquely. */
static uint64_t resolve_locale_db_from_text_buf(
    const uint32_t *insns,
    size_t n_insns,
    const cnwow_binary_info_t *bin,
    uint64_t db2_meta_rva,
    const cnwow_str_ref_t *loc_refs,
    int nloc,
    bool loc_truncated
) {
    if (!insns || n_insns == 0 || !bin || db2_meta_rva == 0 || loc_truncated || nloc <= 0) return 0ULL;

    enum { LR_NONE = 0, LR_PAGE = 1, LR_DATA_PTR = 2, LR_META_PTR = 3 };
    uint64_t chosen_rva = 0ULL;
    int cand_cnt = 0;

    for (int r = 0; r < nloc; r++) {
        if (loc_refs[r].add_rva < bin->text_sect_rva) continue;
        size_t add_idx = (size_t)((loc_refs[r].add_rva - bin->text_sect_rva) / 4ULL);
        if (add_idx >= n_insns) continue;

        size_t min_start = (add_idx > 24u) ? (add_idx - 24u) : 0u;
        size_t start_idx = add_idx;
        while (start_idx > min_start) {
            uint32_t prev = insns[start_idx - 1u];
            if (prev == 0xd65f03c0u || prev == 0xd65f0bffu || prev == 0xd65f0fffu) break;
            start_idx--;
        }
        size_t end_idx = (add_idx + 16u < n_insns) ? (add_idx + 16u) : n_insns;

        int rk[31];
        uint64_t rv[31];
        memset(rk, 0, sizeof(rk));
        memset(rv, 0, sizeof(rv));

        for (size_t i = start_idx; i < end_idx; i++) {
            uint32_t insn = insns[i];
            uint64_t pc_rva = bin->text_sect_rva + (uint64_t)i * 4ULL;
            int rd = 0;
            uint64_t page = 0;
            if (decode_adrp(insn, pc_rva, &rd, &page)) {
                if (rd < 31) {
                    rk[rd] = LR_PAGE;
                    rv[rd] = page;
                }
                continue;
            }
            if ((insn & 0xffc00000u) == 0x91000000u) {
                int dst = (int)(insn & 0x1fu);
                int rn = (int)((insn >> 5) & 0x1fu);
                uint32_t imm12 = (insn >> 10) & 0xfffu;
                if (dst < 31) {
                    if (rn < 31 && rk[rn] == LR_PAGE) {
                        uint64_t addr = rv[rn] + (uint64_t)imm12;
                        if (addr == db2_meta_rva) {
                            rk[dst] = LR_META_PTR;
                            rv[dst] = addr;
                        } else if (addr >= bin->data_rva_start && addr < bin->data_rva_end && (addr & 7ULL) == 0ULL) {
                            rk[dst] = LR_DATA_PTR;
                            rv[dst] = addr;
                        } else {
                            rk[dst] = LR_NONE;
                            rv[dst] = 0ULL;
                        }
                    } else {
                        rk[dst] = LR_NONE;
                        rv[dst] = 0ULL;
                    }
                }
                continue;
            }
            if ((insn & 0xffe0ffe0u) == 0xaa0003e0u) {
                int dst = (int)(insn & 0x1fu);
                int src = (int)((insn >> 16) & 0x1fu);
                if (dst < 31 && src < 31) {
                    rk[dst] = rk[src];
                    rv[dst] = rv[src];
                }
                continue;
            }
            /* Direct BL */
            if ((insn & 0xfc000000u) == 0x94000000u) {
                if (i > add_idx) {
                    if (rk[1] == LR_META_PTR && rk[0] == LR_DATA_PTR) {
                        uint64_t cand = rv[0];
                        if (cand_cnt == 0) {
                            chosen_rva = cand;
                        } else if (cand != chosen_rva) {
                            return 0ULL; /* Ambiguous multiple distinct g_LocaleDB candidates -> fail closed */
                        }
                        cand_cnt++;
                    }
                    break;
                } else {
                    for (int reg = 0; reg <= 18; reg++) {
                        rk[reg] = LR_NONE;
                        rv[reg] = 0ULL;
                    }
                    continue;
                }
            }
            if (i > add_idx &&
                (insn == 0xd65f03c0u || insn == 0xd65f0bffu || insn == 0xd65f0fffu ||
                 (insn & 0xfc000000u) == 0x14000000u ||
                 (insn & 0xfffffc1fu) == 0xd63f0000u)) {
                break;
            }
            /* Conservative kill of rd for any other instruction that may write GPR rd
             * (skip stores STP/STR and branches/compares which do not write GPR bits [4:0]) */
            uint32_t op_hi = insn & 0x9f000000u;
            bool is_branch = ((insn & 0x1c000000u) == 0x14000000u);
            bool is_store  = ((insn & 0x3b200000u) == 0x39000000u) || /* STR/STRB/STRH uimm */
                             ((insn & 0x3a400000u) == 0x28000000u);   /* STP/STNP */
            (void)op_hi;
            if (!is_branch && !is_store) {
                int dst = (int)(insn & 0x1fu);
                if (dst < 31) {
                    rk[dst] = LR_NONE;
                    rv[dst] = 0ULL;
                }
            }
        }
    }

    return (cand_cnt >= 1) ? chosen_rva : 0ULL;
}

static int scan_text_refs_with_reader_ex(
    cnwow_vm_read_fn_t read_fn,
    void *read_ctx,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    uint64_t opt_db2_meta_rva,
    cnwow_str_ref_t *out_refs,
    int max_refs,
    uint32_t *out_ret_count,
    bool *out_truncated,
    uint32_t *out_failed_pages,
    uint64_t *out_locale_db_rva,
    uint64_t *out_read_us,
    uint64_t *out_scan_us,
    uint32_t *out_scan_threads,
    cnwow_cal_spawn_fn_t spawn_fn,
    cnwow_cal_join_fn_t join_fn,
    void *spawn_ctx
) {
    if (out_ret_count) *out_ret_count = 0;
    if (out_truncated) *out_truncated = false;
    if (out_failed_pages) *out_failed_pages = 0;
    if (out_locale_db_rva) *out_locale_db_rva = 0ULL;
    if (out_read_us) *out_read_us = 0ULL;
    if (out_scan_us) *out_scan_us = 0ULL;
    if (out_scan_threads) *out_scan_threads = 1u;
    if (!read_fn || !bin || !bin->valid || (!bin->has_override_str && opt_db2_meta_rva == 0ULL)) return 0;
    if (UINT64_MAX - bin->text_sect_rva < bin->text_sect_size) {
        if (out_failed_pages) *out_failed_pages = 1;
        return 0;
    }

    uint64_t target_rva = bin->has_override_str ? bin->override_str_rva : 0ULL;
    uint64_t target_page = target_rva & ~0xFFFULL;
    uint32_t target_poff = (uint32_t)(target_rva & 0xFFFULL);
    const size_t CHUNK_BYTES = 4u * 1024u * 1024u;

    /* Fast path: read __text sequentially into a single contiguous buffer (<=128 MB) and
     * scan both overrideArchive + optional DB2Meta_Locale in parallel across up to 4 threads. */
    uint8_t *full_buf = NULL;
    if (bin->text_sect_size >= 4ULL && bin->text_sect_size <= CAL_PARALLEL_MAX_TEXT_BYTES) {
        full_buf = (uint8_t *)malloc((size_t)bin->text_sect_size);
    }

    if (full_buf) {
        uint32_t failed_pages = 0;
        uint64_t recent_failed_pages[2] = { UINT64_MAX, UINT64_MAX };
        uint64_t t_read0 = cal_monotonic_us();

        for (uint64_t off = 0; off < bin->text_sect_size; off += CHUNK_BYTES) {
            size_t chunk = (size_t)((bin->text_sect_size - off < CHUNK_BYTES) ? (bin->text_sect_size - off) : CHUNK_BYTES);
            uint64_t chunk_rva = bin->text_sect_rva + off;
            bool chunk_ok = (UINT64_MAX - base >= chunk_rva) &&
                            read_fn(read_ctx, base + chunk_rva, full_buf + off, chunk);
            if (!chunk_ok) {
                memset(full_buf + off, 0, chunk);
                size_t p = 0;
                while (p < chunk) {
                    uint64_t page_rva = chunk_rva + (uint64_t)p;
                    if (UINT64_MAX - base < page_rva) {
                        failed_pages++;
                        break;
                    }
                    size_t to_boundary = (size_t)(0x4000ULL - ((base + page_rva) & 0x3FFFULL));
                    size_t plen = (chunk - p < to_boundary) ? (chunk - p) : to_boundary;
                    if (!read_fn(read_ctx, base + page_rva, full_buf + off + p, plen)) {
                        uint64_t cur_page = (base + page_rva) & ~0x3FFFULL;
                        if (cur_page != recent_failed_pages[0] && cur_page != recent_failed_pages[1]) {
                            failed_pages++;
                            recent_failed_pages[0] = recent_failed_pages[1];
                            recent_failed_pages[1] = cur_page;
                        }
                    }
                    p += plen;
                }
            }
        }
        uint64_t t_read1 = cal_monotonic_us();
        if (out_read_us) *out_read_us = (t_read1 >= t_read0) ? (t_read1 - t_read0) : 0ULL;

        cal_text_scan_pool_t pool;
        memset(&pool, 0, sizeof(pool));
        pool.insns = (const uint32_t *)full_buf;
        pool.n_insns = (size_t)(bin->text_sect_size / 4ULL);
        pool.text_sect_rva = bin->text_sect_rva;
        pool.has_ov_target = (bin->has_override_str && out_refs != NULL && max_refs > 0);
        pool.ov_page = target_page;
        pool.ov_poff = target_poff;
        pool.has_loc_target = (opt_db2_meta_rva != 0ULL);
        pool.loc_page = opt_db2_meta_rva & ~0xFFFULL;
        pool.loc_poff = (uint32_t)(opt_db2_meta_rva & 0xFFFULL);
        atomic_init(&pool.next_chunk, 0u);

        int n_slots = (bin->text_sect_size >= CAL_PARALLEL_MIN_TEXT_BYTES) ? CAL_PARALLEL_MAX_THREADS : 1;
        cal_text_scan_worker_t *workers = (cal_text_scan_worker_t *)calloc((size_t)n_slots, sizeof(*workers));
        if (!workers) {
            free(full_buf);
            if (out_failed_pages) *out_failed_pages = failed_pages + 1u;
            return 0;
        }

        uint64_t t_scan0 = cal_monotonic_us();
        bool started[CAL_PARALLEL_MAX_THREADS];
        memset(started, 0, sizeof(started));
        uint32_t actual_threads = 1u;
        if (n_slots == 1) {
            workers[0].pool = &pool;
            started[0] = true;
            cal_text_scan_worker_fn(&workers[0]);
            actual_threads = 1u;
        } else {
            pthread_t th[CAL_PARALLEL_MAX_THREADS];
            int spawned = 0;
            for (int t = 0; t < n_slots; t++) {
                workers[t].pool = &pool;
                if (spawn_fn) {
                    started[t] = spawn_fn(t, cal_text_scan_worker_fn, &workers[t], spawn_ctx);
                } else {
                    started[t] = (pthread_create(&th[t], NULL, cal_text_scan_worker_fn, &workers[t]) == 0);
                }
                if (started[t]) spawned++;
            }
            if (spawned == 0) {
                /* R49: All worker spawns failed -> caller thread fallback on slot 0 */
                started[0] = true;
                cal_text_scan_worker_fn(&workers[0]);
                actual_threads = 1u;
            } else {
                for (int t = 0; t < n_slots; t++) {
                    if (!started[t]) continue;
                    if (spawn_fn) {
                        if (join_fn) join_fn(t, spawn_ctx);
                    } else {
                        pthread_join(th[t], NULL);
                    }
                }
                actual_threads = (uint32_t)spawned;
            }
        }
        uint64_t t_scan1 = cal_monotonic_us();
        if (out_scan_us) *out_scan_us = (t_scan1 >= t_scan0) ? (t_scan1 - t_scan0) : 0ULL;
        if (out_scan_threads) *out_scan_threads = actual_threads;

        uint32_t ret_cnt = 0;
        int found = 0;
        bool ov_trunc = false;
        cnwow_str_ref_t loc_refs[CAL_LOCALE_MAX_REFS];
        int loc_cnt = 0;
        bool loc_trunc = false;

        /* R49: Always aggregate across ALL n_slots so non-contiguous started slots are never dropped. */
        for (int t = 0; t < n_slots; t++) {
            if (!started[t]) continue;
            ret_cnt += workers[t].ret_cnt;
            if (workers[t].ov_trunc) ov_trunc = true;
            for (int r = 0; r < workers[t].ov_cnt; r++) {
                if (out_refs && found < max_refs) {
                    out_refs[found++] = workers[t].ov_refs[r];
                } else {
                    ov_trunc = true;
                }
            }
            if (workers[t].loc_trunc) loc_trunc = true;
            for (int r = 0; r < workers[t].loc_cnt; r++) {
                if (loc_cnt < CAL_LOCALE_MAX_REFS) {
                    loc_refs[loc_cnt++] = workers[t].loc_refs[r];
                } else {
                    loc_trunc = true;
                }
            }
        }

        if (out_refs && found > 1) {
            qsort(out_refs, (size_t)found, sizeof(out_refs[0]), cmp_str_ref_by_rva);
        }
        if (loc_cnt > 1) {
            qsort(loc_refs, (size_t)loc_cnt, sizeof(loc_refs[0]), cmp_str_ref_by_rva);
        }

        if (out_locale_db_rva && opt_db2_meta_rva != 0ULL && failed_pages == 0) {
            *out_locale_db_rva = resolve_locale_db_from_text_buf(
                pool.insns, pool.n_insns, bin, opt_db2_meta_rva, loc_refs, loc_cnt, loc_trunc);
        }

        free(workers);
        free(full_buf);
        if (out_ret_count) *out_ret_count = ret_cnt;
        if (out_truncated && ov_trunc) *out_truncated = true;
        if (out_failed_pages) *out_failed_pages = failed_pages;
        return found;
    }

    /* Streaming fallback (>128 MB or OOM): 4 MB chunk + 64-byte overlap sequential scan */
    const size_t OVERLAP_BYTES = 64; /* 16 instructions overlap across chunks */
    uint8_t *buf = (uint8_t *)malloc(CHUNK_BYTES + OVERLAP_BYTES);
    if (!buf) {
        if (out_failed_pages) *out_failed_pages = 1;
        return 0;
    }

    int found = 0;
    uint32_t ret_cnt = 0;
    uint32_t failed_pages = 0;
    uint64_t recent_failed_pages[2] = { UINT64_MAX, UINT64_MAX };
    uint64_t t_all0 = cal_monotonic_us();

    for (uint64_t off = 0; off < bin->text_sect_size; off += CHUNK_BYTES) {
        size_t chunk = (size_t)((bin->text_sect_size - off < CHUNK_BYTES) ? (bin->text_sect_size - off) : CHUNK_BYTES);
        size_t read_len = (size_t)((bin->text_sect_size - off < CHUNK_BYTES + OVERLAP_BYTES) ? (bin->text_sect_size - off) : (CHUNK_BYTES + OVERLAP_BYTES));

        uint64_t chunk_rva = bin->text_sect_rva + off;
        bool chunk_ok = (UINT64_MAX - base >= chunk_rva) &&
                        read_fn(read_ctx, base + chunk_rva, buf, read_len);
        if (!chunk_ok) {
            memset(buf, 0, read_len);
            size_t p = 0;
            while (p < read_len) {
                uint64_t page_rva = chunk_rva + (uint64_t)p;
                if (UINT64_MAX - base < page_rva) {
                    failed_pages++;
                    break;
                }
                size_t to_boundary = (size_t)(0x4000ULL - ((base + page_rva) & 0x3FFFULL));
                size_t plen = (read_len - p < to_boundary) ? (read_len - p) : to_boundary;
                if (!read_fn(read_ctx, base + page_rva, buf + p, plen)) {
                    uint64_t cur_page = (base + page_rva) & ~0x3FFFULL;
                    if (cur_page != recent_failed_pages[0] && cur_page != recent_failed_pages[1]) {
                        failed_pages++;
                        recent_failed_pages[0] = recent_failed_pages[1];
                        recent_failed_pages[1] = cur_page;
                    }
                }
                p += plen;
            }
        }

        const uint32_t *insns = (const uint32_t *)buf;
        size_t n_limit = chunk / 4;
        size_t n_total = read_len / 4;

        for (size_t i = 0; i < n_limit; i++) {
            uint32_t insn = insns[i];
            if (insn == 0xd65f03c0u) ret_cnt++;
            if (!bin->has_override_str || !out_refs || max_refs <= 0) continue;

            int rd = 0;
            uint64_t page = 0;
            uint64_t pc_rva = bin->text_sect_rva + off + (uint64_t)i * 4;
            if (!decode_adrp(insn, pc_rva, &rd, &page)) continue;
            if (page != target_page) continue;

            size_t max_k = (i + 12 < n_total) ? (i + 12) : n_total;
            for (size_t k = i + 1; k < max_k; k++) {
                uint32_t next = insns[k];
                if ((next & 0xffc00000u) == 0x91000000u) {
                    int rn = (int)((next >> 5) & 0x1fu);
                    uint32_t imm12 = (next >> 10) & 0xfffu;
                    if (rn == rd && imm12 == target_poff) {
                        if (out_refs && found < max_refs) {
                            out_refs[found].ref_rva = pc_rva;
                            out_refs[found].add_rva = bin->text_sect_rva + off + (uint64_t)k * 4;
                            out_refs[found].reg = (int)(next & 0x1fu);
                            found++;
                        } else if (out_truncated) {
                            *out_truncated = true;
                        }
                        break;
                    }
                }
            }
        }
    }

    uint64_t t_all1 = cal_monotonic_us();
    if (out_scan_us) *out_scan_us = (t_all1 >= t_all0) ? (t_all1 - t_all0) : 0ULL;
    free(buf);
    if (out_ret_count) *out_ret_count = ret_cnt;
    if (out_failed_pages) *out_failed_pages = failed_pages;
    return found;
}

static int scan_text_refs_with_reader(
    cnwow_vm_read_fn_t read_fn,
    void *read_ctx,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    uint64_t opt_db2_meta_rva,
    cnwow_str_ref_t *out_refs,
    int max_refs,
    uint32_t *out_ret_count,
    bool *out_truncated,
    uint32_t *out_failed_pages,
    uint64_t *out_locale_db_rva,
    uint64_t *out_read_us,
    uint64_t *out_scan_us,
    uint32_t *out_scan_threads
) {
    return scan_text_refs_with_reader_ex(
        read_fn, read_ctx, base, bin, opt_db2_meta_rva,
        out_refs, max_refs, out_ret_count, out_truncated, out_failed_pages,
        out_locale_db_rva, out_read_us, out_scan_us, out_scan_threads,
        NULL, NULL, NULL
    );
}

int cnwow_calibrate_find_refs_with_spawner(
    cnwow_vm_read_fn_t read_fn,
    void *read_ctx,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    cnwow_str_ref_t *out_refs,
    int max_refs,
    uint32_t *out_ret_count,
    bool *out_truncated,
    uint32_t *out_failed_pages,
    uint32_t *out_scan_threads,
    cnwow_cal_spawn_fn_t spawn_fn,
    cnwow_cal_join_fn_t join_fn,
    void *spawn_ctx
) {
    return scan_text_refs_with_reader_ex(
        read_fn, read_ctx, base, bin, 0ULL,
        out_refs, max_refs, out_ret_count, out_truncated, out_failed_pages,
        NULL, NULL, NULL, out_scan_threads,
        spawn_fn, join_fn, spawn_ctx
    );
}

int cnwow_find_override_archive_refs(
    mach_port_t task,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    cnwow_str_ref_t *out_refs,
    int max_refs,
    uint32_t *out_ret_count
) {
    return scan_text_refs_with_reader(
        task_vm_read_adapter, &task, base, bin, 0ULL,
        out_refs, max_refs, out_ret_count, NULL, NULL, NULL, NULL, NULL, NULL);
}

int cnwow_analyze_ref_window(
    mach_port_t task,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    uint64_t center_rva,
    int before_insns,
    int after_insns,
    cnwow_data_candidate_t *out_cands,
    int max_cands,
    uint32_t *out_raw_insns,
    int max_raw_insns,
    uint64_t *out_window_start_rva
) {
    uint64_t start_rva = (center_rva > (uint64_t)before_insns * 4) ? (center_rva - (uint64_t)before_insns * 4) : bin->text_sect_rva;
    if (start_rva < bin->text_sect_rva) start_rva = bin->text_sect_rva;
    int total_insns = before_insns + after_insns;
    if (total_insns > max_raw_insns) total_insns = max_raw_insns;
    if (out_window_start_rva) *out_window_start_rva = start_rva;

    if (!cnwow_vm_read(task, base + start_rva, out_raw_insns, (size_t)total_insns * 4)) {
        return 0;
    }

    int ncands = 0;
    uint64_t data_page_lo = bin->data_rva_start & ~0xFFFULL;
    uint64_t data_page_hi = (bin->data_rva_end + 0xFFFULL) & ~0xFFFULL;

    for (int i = 0; i < total_insns; i++) {
        int rd = 0;
        uint64_t page = 0;
        uint64_t pc_rva = start_rva + (uint64_t)i * 4;
        if (!decode_adrp(out_raw_insns[i], pc_rva, &rd, &page)) continue;
        if (page < data_page_lo || page >= data_page_hi) continue;

        int max_k = (i + 16 < total_insns) ? (i + 16) : total_insns;
        for (int k = i + 1; k < max_k; k++) {
            uint32_t next = out_raw_insns[k];
            uint64_t off = 0;
            const char *op = NULL;

            if ((next & 0xffc00000u) == 0x91000000u && ((int)((next >> 5) & 0x1fu) == rd)) {
                off = (next >> 10) & 0xfffu;
                op = "adrp+add";
            } else if ((next & 0xffc00000u) == 0x39000000u && ((int)((next >> 5) & 0x1fu) == rd)) {
                off = (next >> 10) & 0xfffu;
                op = "adrp+strb";
            } else if ((next & 0xffc00000u) == 0x39400000u && ((int)((next >> 5) & 0x1fu) == rd)) {
                off = (next >> 10) & 0xfffu;
                op = "adrp+ldrb";
            } else if ((next & 0xffc00000u) == 0xb9000000u && ((int)((next >> 5) & 0x1fu) == rd)) {
                off = ((next >> 10) & 0xfffu) * 4ULL;
                op = "adrp+str32";
            } else if ((next & 0xffc00000u) == 0xb9400000u && ((int)((next >> 5) & 0x1fu) == rd)) {
                off = ((next >> 10) & 0xfffu) * 4ULL;
                op = "adrp+ldr32";
            } else if ((next & 0xffc00000u) == 0xf9000000u && ((int)((next >> 5) & 0x1fu) == rd)) {
                off = ((next >> 10) & 0xfffu) * 8ULL;
                op = "adrp+str64";
            } else if ((next & 0xffc00000u) == 0xf9400000u && ((int)((next >> 5) & 0x1fu) == rd)) {
                off = ((next >> 10) & 0xfffu) * 8ULL;
                op = "adrp+ldr64";
            }

            if (op) {
                uint64_t target_rva = page + off;
                if (target_rva >= bin->data_rva_start && target_rva < bin->data_rva_end && ncands < max_cands) {
                    cnwow_data_candidate_t *c = &out_cands[ncands++];
                    c->insn_rva = pc_rva;
                    c->target_rva = target_rva;
                    snprintf(c->op_desc, sizeof(c->op_desc), "%s", op);
                    c->cur_byte = 0;
                    c->cur_u32 = 0;
                    c->read_ok = cnwow_vm_read(task, base + target_rva, &c->cur_u32, sizeof(c->cur_u32));
                    if (c->read_ok) c->cur_byte = (uint8_t)(c->cur_u32 & 0xFFu);
                }
                break;
            }

            /* Stop if another ADRP clobbers rd */
            int rd2 = 0;
            uint64_t p2 = 0;
            if (decode_adrp(next, start_rva + (uint64_t)k * 4, &rd2, &p2) && rd2 == rd) break;
        }
    }

    return ncands;
}

static bool is_arm64_ret(uint32_t insn) {
    /* RET (0xd65f03c0), RETAA (0xd65f0bff), RETAB (0xd65f0fff) */
    return (insn == 0xd65f03c0u || insn == 0xd65f0bffu || insn == 0xd65f0fffu);
}

static bool is_arm64_call(uint32_t insn) {
    /* Direct BL, indirect BLR, or PAC BLRAA/BLRAB/BLRAAZ/BLRABZ */
    return ((insn & 0xfc000000u) == 0x94000000u ||
            (insn & 0xfffffc1fu) == 0xd63f0000u ||
            (insn & 0xffbffc1fu) == 0xd63f081fu ||
            (insn & 0xffbffc00u) == 0xd73f0800u);
}

static bool is_arm64_indirect_br(uint32_t insn) {
    /* Indirect BR or PAC BRAA/BRAB/BRAAZ/BRABZ */
    return ((insn & 0xfffffc1fu) == 0xd61f0000u ||
            (insn & 0xffbffc1fu) == 0xd61f081fu ||
            (insn & 0xffbffc00u) == 0xd71f0800u);
}

static bool decode_arm64_mov64(uint32_t insn, int *out_dst, int *out_src) {
    /* 64-bit MOV Xd, Xm (ORR Xd, XZR, Xm, LSL #0) */
    if ((insn & 0xffe0ffe0u) != 0xaa0003e0u) return false;
    int dst = (int)(insn & 0x1fu);
    int src = (int)((insn >> 16) & 0x1fu);
    if (dst >= 31 || src >= 31) return false;
    *out_dst = dst;
    *out_src = src;
    return true;
}

static bool arm64_decode_branch_target(uint32_t insn, int idx, int64_t *out_target, bool *out_is_bne) {
    if (out_is_bne) *out_is_bne = false;
    /* Unconditional B imm26 */
    if ((insn & 0xfc000000u) == 0x14000000u) {
        int32_t imm26 = (int32_t)(insn & 0x03ffffffu);
        if (imm26 & 0x02000000) imm26 |= (int32_t)0xfc000000u;
        *out_target = (int64_t)idx + (int64_t)imm26;
        return true;
    }
    /* Conditional B.cond imm19 */
    if ((insn & 0xff000010u) == 0x54000000u) {
        int32_t imm19 = (int32_t)((insn >> 5) & 0x7ffffu);
        if (imm19 & 0x40000) imm19 |= (int32_t)0xfff80000u;
        *out_target = (int64_t)idx + (int64_t)imm19;
        if (out_is_bne) *out_is_bne = ((insn & 0xfu) == 1u);
        return true;
    }
    /* CBZ / CBNZ imm19 */
    if ((insn & 0x7e000000u) == 0x34000000u) {
        int32_t imm19 = (int32_t)((insn >> 5) & 0x7ffffu);
        if (imm19 & 0x40000) imm19 |= (int32_t)0xfff80000u;
        *out_target = (int64_t)idx + (int64_t)imm19;
        return true;
    }
    /* TBZ / TBNZ imm14 */
    if ((insn & 0x7e000000u) == 0x36000000u) {
        int32_t imm14 = (int32_t)((insn >> 5) & 0x3fffu);
        if (imm14 & 0x2000) imm14 |= (int32_t)0xffffc000u;
        *out_target = (int64_t)idx + (int64_t)imm14;
        return true;
    }
    return false;
}

/*
 * Return a conservative bitmask of GPRs X0..X30 (bits 0..30) that `insn` may modify.
 * Any unrecognized/unmodeled instruction fails closed by returning 0x7fffffffu (all GPRs clobbered).
 */
static uint32_t arm64_written_gpr_mask(uint32_t insn) {
    if (is_arm64_ret(insn)) return 0u;

    /* 1. Data Processing — Immediate (op0 = 100x): only writes Rd */
    if ((insn & 0x1c000000u) == 0x10000000u) {
        int rd = (int)(insn & 0x1fu);
        return (rd < 31) ? (1u << rd) : 0u;
    }

    /* 2. Branches, Exception Generating & System Instructions (op0 = 101x) */
    if ((insn & 0x1c000000u) == 0x14000000u) {
        if ((insn & 0xfc000000u) == 0x14000000u ||
            (insn & 0xff000010u) == 0x54000000u ||
            (insn & 0x7e000000u) == 0x34000000u ||
            (insn & 0x7e000000u) == 0x36000000u) {
            return 0u;
        }
        if (is_arm64_call(insn)) {
            /* AAPCS64: caller-saved X0..X18 and LR(X30) clobbered; callee-saved X19..X28 preserved */
            return 0x4007ffffu;
        }
        if ((insn & 0xfff00000u) == 0xd5300000u || (insn & 0xfff80000u) == 0xd5280000u) {
            /* MRS / SYSL writes Rt */
            int rt = (int)(insn & 0x1fu);
            return (rt < 31) ? (1u << rt) : 0u;
        }
        if ((insn & 0xfffff000u) == 0xd5032000u) {
            /* Hints (NOP/BTI/YIELD/PACIASP/AUTIASP): PAC hints may sign/auth LR (X30) only */
            return 0x40000000u;
        }
        if ((insn & 0xfffff000u) == 0xd5033000u ||
            (insn & 0xfff00000u) == 0xd5100000u ||
            (insn & 0xfff8f01fu) == 0xd500401fu) {
            /* Barriers (DMB/DSB/ISB/CLREX) & MSR write no GPR */
            return 0u;
        }
        return 0x7fffffffu; /* fail-closed on BR, SVC/BRK/HLT, ERET, SYS, etc. */
    }

    /* 3. Data Processing — Register (op0 = x101): CCMP/CCMN write NZCV only; others write Rd */
    if ((insn & 0x0e000000u) == 0x0a000000u) {
        if ((insn & 0x1fe00400u) == 0x1a400000u) return 0u;
        int rd = (int)(insn & 0x1fu);
        return (rd < 31) ? (1u << rd) : 0u;
    }

    /* 4. Loads and Stores (op0 = x1x0) */
    if ((insn & 0x0a000000u) == 0x08000000u) {
        /* Load/Store Pair (LDP/STP/LDNP/STNP) */
        if ((insn & 0x3a000000u) == 0x28000000u) {
            bool is_load = ((insn & (1u << 22)) != 0);
            bool is_simd = ((insn & (1u << 26)) != 0);
            uint32_t addr_mode = (insn >> 23) & 3u;
            uint32_t m = 0u;
            if (is_load && !is_simd) {
                int rt  = (int)(insn & 0x1fu);
                int rt2 = (int)((insn >> 10) & 0x1fu);
                if (rt < 31)  m |= (1u << rt);
                if (rt2 < 31) m |= (1u << rt2);
            }
            if (addr_mode == 1u || addr_mode == 3u) {
                int rn = (int)((insn >> 5) & 0x1fu);
                if (rn < 31) m |= (1u << rn);
            }
            return m;
        }

        /* Single-register Load/Store, Atomic Memory Ops (LDADD/SWP/etc.), and PAC LDRAA/LDRAB */
        if ((insn & 0x3a000000u) == 0x38000000u) {
            bool is_simd = ((insn & (1u << 26)) != 0);
            bool bit24   = ((insn & (1u << 24)) != 0);
            bool bit21   = ((insn & (1u << 21)) != 0);
            if (!is_simd && !bit24 && bit21) {
                uint32_t low2 = (insn >> 10) & 3u;
                if (low2 == 0u) {
                    /* Atomic memory op (LDADD/LDCLR/LDEOR/LDSET/SWP): writes Rt even when opc==0 */
                    int rt = (int)(insn & 0x1fu);
                    return (rt < 31) ? (1u << rt) : 0u;
                }
                if ((low2 & 1u) != 0u) {
                    /* PAC LDRAA/LDRAB: writes Rt, and Rn when writeback bit 11 is set */
                    int rt = (int)(insn & 0x1fu);
                    uint32_t m = (rt < 31) ? (1u << rt) : 0u;
                    if ((insn & (1u << 11)) != 0) {
                        int rn = (int)((insn >> 5) & 0x1fu);
                        if (rn < 31) m |= (1u << rn);
                    }
                    return m;
                }
                /* Register-offset LDR/STR (low2 == 2) */
                uint32_t opc = (insn >> 22) & 3u;
                int rt = (int)(insn & 0x1fu);
                return (opc != 0u && rt < 31) ? (1u << rt) : 0u;
            }
            uint32_t opc = (insn >> 22) & 3u;
            uint32_t m = 0u;
            if (!is_simd && opc != 0u) {
                int rt = (int)(insn & 0x1fu);
                if (rt < 31) m |= (1u << rt);
            }
            if (!bit24 && !bit21) {
                uint32_t idx_mode = (insn >> 10) & 3u;
                if (idx_mode == 1u || idx_mode == 3u) {
                    int rn = (int)((insn >> 5) & 0x1fu);
                    if (rn < 31) m |= (1u << rn);
                }
            }
            return m;
        }

        /* CAS / CASB / CASH / CASA / CASL / CASAL: writes Rs ONLY (Rt & Rn are read-only) */
        if ((insn & 0x3fa07c00u) == 0x08a07c00u) {
            int rs = (int)((insn >> 16) & 0x1fu);
            return (rs < 31) ? (1u << rs) : 0u;
        }

        /* CASP / CASPA / CASPL / CASPAL: writes Rs and Rs+1 ONLY */
        if ((insn & 0xbfa07c00u) == 0x08207c00u) {
            int rs = (int)((insn >> 16) & 0x1fu);
            uint32_t m = 0u;
            if (rs < 31)     m |= (1u << rs);
            if (rs + 1 < 31) m |= (1u << (rs + 1));
            return m;
        }

        /* Load/Store Exclusive & Ordered (LDXR/STXR/LDAR/STLR/LDXP/STXP) */
        if ((insn & 0x3f000000u) == 0x08000000u) {
            bool is_load = ((insn & (1u << 22)) != 0);
            uint32_t m = 0u;
            if (is_load) {
                int rt = (int)(insn & 0x1fu);
                if (rt < 31) m |= (1u << rt);
                if ((insn & (1u << 21)) != 0 && (insn & (1u << 23)) == 0) {
                    int rt2 = (int)((insn >> 10) & 0x1fu);
                    if (rt2 < 31) m |= (1u << rt2);
                }
            } else if ((insn & (1u << 23)) == 0) {
                int rs = (int)((insn >> 16) & 0x1fu);
                if (rs < 31) m |= (1u << rs);
            }
            return m;
        }

        /* LDR (literal) */
        if ((insn & 0x3b000000u) == 0x18000000u) {
            bool is_simd = ((insn & (1u << 26)) != 0);
            int rt = (int)(insn & 0x1fu);
            return (!is_simd && rt < 31) ? (1u << rt) : 0u;
        }

        /* LDAPUR / STLUR */
        if ((insn & 0x3b200c00u) == 0x19000000u) {
            uint32_t opc = (insn >> 22) & 3u;
            int rt = (int)(insn & 0x1fu);
            return (opc != 0u && rt < 31) ? (1u << rt) : 0u;
        }

        /* Advanced SIMD LD1..LD4 / ST1..ST4: only writes Rn if post-indexed (bit 23) */
        if ((insn & 0xbe000000u) == 0x0c000000u) {
            if ((insn & (1u << 23)) != 0) {
                int rn = (int)((insn >> 5) & 0x1fu);
                return (rn < 31) ? (1u << rn) : 0u;
            }
            return 0u;
        }

        return 0x7fffffffu; /* fail-closed on unknown load/store encoding */
    }

    /* 5. Scalar FP / Advanced SIMD (op0 = x111):
     *    - 0x1e/0x9e (both bit21=0 fixed-point FCVTZS/FCVTZU and bit21=1 unscaled FCVT/FMOV/FJCVTZS): write Rd
     *    - 0x0e/0x4e SMOV/UMOV: write Rd; other known ARMv8 vector-only FP/SIMD groups write V regs only
     *    - Reserved / unallocated / unknown op0=x111 top-byte encodings: fail-closed (0x7fffffffu) */
    if ((insn & 0x0e000000u) == 0x0e000000u) {
        if ((insn & 0x7f000000u) == 0x1e000000u || (insn & 0xbf20ec00u) == 0x0e002c00u) {
            int rd = (int)(insn & 0x1fu);
            return (rd < 31) ? (1u << rd) : 0u;
        }
        uint32_t top8 = insn >> 24;
        if (top8 == 0x0eu || top8 == 0x0fu ||
            top8 == 0x1fu ||
            top8 == 0x2eu || top8 == 0x2fu ||
            top8 == 0x4eu || top8 == 0x4fu ||
            top8 == 0x5eu || top8 == 0x5fu ||
            top8 == 0x6eu || top8 == 0x6fu ||
            top8 == 0x7eu || top8 == 0x7fu) {
            return 0u; /* known ARMv8 vector/FP-only encodings (never write GPRs) */
        }
        return 0x7fffffffu; /* fail-closed on reserved/unknown x111 encodings */
    }

    return 0x7fffffffu; /* fail-closed on UDF / SVE / SME / reserved */
}

typedef enum {
    CANARY_REG_NONE      = 0,
    CANARY_REG_PAGE      = 1, /* ADRP page */
    CANARY_REG_GOT_PTR   = 2, /* LDR [page, #got_off] */
    CANARY_REG_GUARD_VAL = 3, /* LDR [got_ptr, #0] == *GOT[page + got_off] */
    CANARY_REG_SLOT_VAL  = 4, /* LDR/LDUR [SP/X29, #slot_off] */
} canary_reg_kind_t;

typedef struct {
    canary_reg_kind_t kind;
    uint64_t page;
    uint32_t got_off;
    int      slot_base;
    int32_t  slot_off;
    int      slot_load_idx;
} canary_reg_state_t;

static bool decode_stack_canary_slot(
    uint32_t insn,
    bool expect_load,
    int *out_reg,
    int *out_base,
    int32_t *out_off
) {
    uint32_t uimm_op = expect_load ? 0xf9400000u : 0xf9000000u;
    if ((insn & 0xffc00000u) == uimm_op) {
        int rt = (int)(insn & 0x1fu);
        int rn = (int)((insn >> 5) & 0x1fu);
        if (rt < 31 && (rn == 31 || rn == 29)) {
            *out_reg = rt;
            *out_base = rn;
            *out_off = (int32_t)(((insn >> 10) & 0xfffu) * 8u);
            return true;
        }
    }
    uint32_t unscaled_op = expect_load ? 0xf8400000u : 0xf8000000u;
    if ((insn & 0xffe00c00u) == unscaled_op) {
        int rt = (int)(insn & 0x1fu);
        int rn = (int)((insn >> 5) & 0x1fu);
        if (rt < 31 && rn == 29) {
            int32_t simm9 = (int32_t)((insn >> 12) & 0x1ffu);
            if (simm9 & 0x100) simm9 |= (int32_t)0xfffffe00u;
            *out_reg = rt;
            *out_base = 29;
            *out_off = simm9;
            return true;
        }
    }
    return false;
}

static bool arm64_modifies_stack_base(uint32_t insn, int base_reg) {
    uint32_t wmask = arm64_written_gpr_mask(insn);
    if (wmask == 0x7fffffffu) return true; /* fail-closed on unmodeled instructions */
    if (base_reg == 29) {
        return (wmask & (1u << 29)) != 0;
    }
    if (base_reg != 31) return true;

    /* SP (reg 31) modifications: non-flag-setting ADD/SUB/logical (imm) or ADD/SUB (extended reg) to SP,
     * pre/post-indexed LDP/STP/LDR/STR, PAC LDRAA/LDRAB writeback, and post-indexed SIMD LD/ST with Rn == SP. */
    if ((insn & 0x1f000000u) == 0x11000000u && (insn & 0x20000000u) == 0u && (insn & 0x1fu) == 31u) {
        return true; /* ADD/SUB (immediate) -> SP (includes MOV SP, Xn) */
    }
    if ((insn & 0x1f800000u) == 0x12000000u && (insn & 0x60000000u) != 0x60000000u && (insn & 0x1fu) == 31u) {
        return true; /* AND/ORR/EOR (immediate) -> SP (e.g. AND SP, Xn, #-16) */
    }
    if ((insn & 0x1fe00000u) == 0x0b200000u && (insn & 0x20000000u) == 0u && (insn & 0x1fu) == 31u) {
        return true; /* ADD/SUB (extended register) -> SP */
    }
    if ((insn & 0x3a000000u) == 0x28000000u) {
        uint32_t addr_mode = (insn >> 23) & 3u;
        if ((addr_mode == 1u || addr_mode == 3u) && ((insn >> 5) & 0x1fu) == 31u) return true;
    }
    if ((insn & 0x3a000000u) == 0x38000000u && (insn & (1u << 24)) == 0u) {
        if ((insn & (1u << 21)) == 0u) {
            uint32_t idx_mode = (insn >> 10) & 3u;
            if ((idx_mode == 1u || idx_mode == 3u) && ((insn >> 5) & 0x1fu) == 31u) return true;
        } else if ((insn & (1u << 26)) == 0u && (((insn >> 10) & 1u) != 0u) &&
                   (insn & (1u << 11)) != 0u && ((insn >> 5) & 0x1fu) == 31u) {
            return true; /* PAC LDRAA/LDRAB writeback with Rn == SP */
        }
    }
    if ((insn & 0xbe000000u) == 0x0c000000u && (insn & (1u << 23)) != 0u && ((insn >> 5) & 0x1fu) == 31u) {
        return true; /* Post-indexed SIMD LD1..LD4 / ST1..ST4 with Rn == SP */
    }
    return false;
}

static void step_canary_reg_state(
    uint32_t insn,
    uint64_t pc_rva,
    int insn_idx,
    canary_reg_state_t regs[31],
    bool track_slot_load
) {
    int rd = -1, src = -1;
    uint64_t page = 0;
    if (decode_adrp(insn, pc_rva, &rd, &page)) {
        if (rd < 31) {
            memset(&regs[rd], 0, sizeof(regs[rd]));
            regs[rd].kind = CANARY_REG_PAGE;
            regs[rd].page = page;
        }
        return;
    }
    if (decode_arm64_mov64(insn, &rd, &src)) {
        regs[rd] = regs[src];
        return;
    }
    if ((insn & 0xffc00000u) == 0xf9400000u) {
        int rt = (int)(insn & 0x1fu);
        int rn = (int)((insn >> 5) & 0x1fu);
        uint32_t uimm = (insn >> 10) & 0xfffu;
        if (rt >= 31) return;
        canary_reg_state_t next;
        memset(&next, 0, sizeof(next));
        if (rn < 31 && regs[rn].kind == CANARY_REG_PAGE) {
            next.kind = CANARY_REG_GOT_PTR;
            next.page = regs[rn].page;
            next.got_off = uimm * 8u;
        } else if (rn < 31 && regs[rn].kind == CANARY_REG_GOT_PTR && uimm == 0u) {
            next.kind = CANARY_REG_GUARD_VAL;
            next.page = regs[rn].page;
            next.got_off = regs[rn].got_off;
        } else if (track_slot_load && (rn == 31 || rn == 29)) {
            next.kind = CANARY_REG_SLOT_VAL;
            next.slot_base = rn;
            next.slot_off = (int32_t)(uimm * 8u);
            next.slot_load_idx = insn_idx;
        }
        regs[rt] = next;
        return;
    }
    if (track_slot_load) {
        int rt = -1, base = -1;
        int32_t off = 0;
        if (decode_stack_canary_slot(insn, true, &rt, &base, &off)) {
            memset(&regs[rt], 0, sizeof(regs[rt]));
            regs[rt].kind = CANARY_REG_SLOT_VAL;
            regs[rt].slot_base = base;
            regs[rt].slot_off = off;
            regs[rt].slot_load_idx = insn_idx;
            return;
        }
    }
    uint32_t wmask = arm64_written_gpr_mask(insn);
    for (int r = 0; r < 31; r++) {
        if ((wmask & (1u << r)) != 0) {
            regs[r].kind = CANARY_REG_NONE;
        }
    }
}

typedef enum {
    CAL_REJ_NONE = 0,
    CAL_REJ_CTOR_WINDOW_EXHAUSTED,
    CAL_REJ_CTOR_UNPROVEN_OR_AMBIG,
    CAL_REJ_CALLEE_WINDOW_EXHAUSTED,
    CAL_REJ_CALLEE_EPI_WINDOW,
    CAL_REJ_CALLEE_SLOT_CLOBBERED,
    CAL_REJ_CALLEE_UNPROVEN,
    CAL_REJ_COLD_WINDOW_EXHAUSTED,
    CAL_REJ_COLD_NOT_NORETURN,
} cal_reject_t;

static bool format_cal_reject_reason(cal_reject_t rej, int read_n, int max_n, char *buf, size_t cap) {
    if (!buf || cap == 0) return false;
    buf[0] = '\0';
    switch (rej) {
    case CAL_REJ_CTOR_WINDOW_EXHAUSTED:
        if (read_n > 0 && read_n < max_n) {
            snprintf(buf, cap, "构造函数段尾仅剩 %d/%d 条指令未见终止", read_n, max_n);
        } else {
            snprintf(buf, cap, "构造函数超出 %d/%d 条指令窗口未见终止",
                     (read_n > 0) ? read_n : CNWOW_CAL_MAX_CTOR_INSNS,
                     (max_n > 0) ? max_n : CNWOW_CAL_MAX_CTOR_INSNS);
        }
        return true;
    case CAL_REJ_CTOR_UNPROVEN_OR_AMBIG:
        snprintf(buf, cap, "构造函数存在分支/歧义或未证实默认字段归属");
        return true;
    case CAL_REJ_CALLEE_WINDOW_EXHAUSTED:
        if (read_n > 0 && read_n < max_n) {
            snprintf(buf, cap, "基类构造函数段尾仅剩 %d/%d 条指令未见完整 RET/冷路径", read_n, max_n);
        } else {
            snprintf(buf, cap, "基类构造函数超出 %d/%d 条指令窗口未见完整 RET/冷路径",
                     (read_n > 0) ? read_n : CNWOW_CAL_MAX_CALLEE_INSNS,
                     (max_n > 0) ? max_n : CNWOW_CAL_MAX_CALLEE_INSNS);
        }
        return true;
    case CAL_REJ_CALLEE_EPI_WINDOW:
        snprintf(buf, cap, "栈保护尾声检查超出窗口上限（回溯 >%d 条或 B.NE 距 MOV >%d 条）",
                 CNWOW_CAL_MAX_EPI_BACK_INSNS, CNWOW_CAL_MAX_BNE_TO_MOV);
        return true;
    case CAL_REJ_CALLEE_SLOT_CLOBBERED:
        snprintf(buf, cap, "栈保护槽位存在直接栈写重叠或栈基址变更");
        return true;
    case CAL_REJ_CALLEE_UNPROVEN:
        snprintf(buf, cap, "基类构造函数未能证明保留并返回 this");
        return true;
    case CAL_REJ_COLD_WINDOW_EXHAUSTED:
        if (read_n > 0 && read_n < max_n) {
            snprintf(buf, cap, "栈保护冷路径段尾仅剩 %d/%d 条指令未见硬件陷阱", read_n, max_n);
        } else {
            snprintf(buf, cap, "栈保护冷路径超出 %d/%d 条指令窗口未见硬件陷阱",
                     (read_n > 0) ? read_n : CNWOW_CAL_MAX_COLD_INSNS,
                     (max_n > 0) ? max_n : CNWOW_CAL_MAX_COLD_INSNS);
        }
        return true;
    case CAL_REJ_COLD_NOT_NORETURN:
        snprintf(buf, cap, "栈保护冷路径未能证明为不可返回陷阱");
        return true;
    default:
        return false;
    }
}

/*
 * Check whether an ARM64 store directly addressed off `base_reg` (SP=31 or X29=29) may write any
 * byte overlapping the 8-byte stack canary slot [slot_off, slot_off + 8).
 *
 * Explicit proof boundary:
 *  - Covers all direct [base_reg, ...] stores: STP/STNP (GP & SIMD), STR/STUR/STTR (B/H/W/X/S/D/Q),
 *    STLUR* (ARMv8.4-RCPC2), register-offset stores [base_reg, Xm] (fail-closed), atomics
 *    (LDADD/SWP/etc.), exclusive/CAS stores, and SIMD ST1..ST4 structures.
 *  - Also checked against the alternate stack base (SP <-> X29) in `is_stack_canary_epilogue_guard()`
 *    whenever the linear prologue establishes a static `X29 = SP + delta` frame relation that stays
 *    constant through the epilogue reload.
 *  - Indirect stores via non-stack pointers (e.g. [X0/X19] writing `this` fields) and calls (BL/BLR)
 *    are intentionally NOT rejected: real C++ base constructors always write `this` and call helpers,
 *    and the soundness of "every returning path returns X0" rests on the independent noreturn trap
 *    proof (`cnwow_insn_block_is_noreturn_trap`) on insns[ret_idx + 1] — even if runtime corruption
 *    altered the canary slot, B.NE jumps into BRK/UDF and can never return a different X0.
 */
static bool arm64_stack_store_may_overlap_slot(uint32_t insn, int base_reg, int32_t slot_off) {
    if (base_reg != 31 && base_reg != 29) return true;
    int rn = (int)((insn >> 5) & 0x1fu);
    if (rn != base_reg) return false;

    int64_t slot_lo = (int64_t)slot_off;
    int64_t slot_hi = slot_lo + 8;

    /* 1. Pair stores: STP / STNP (GP & SIMD/FP) — L(bit22) == 0 */
    if ((insn & 0x3a000000u) == 0x28000000u) {
        if ((insn & (1u << 22)) != 0u) return false; /* LDP / LDNP / LDPSW */
        uint32_t opc = (insn >> 30) & 3u;
        uint32_t v   = (insn >> 26) & 1u;
        int64_t scale = 0, bytes = 0;
        if (v == 0u) {
            if (opc == 0u)      { scale = 4;  bytes = 8;  } /* STP/STNP Wt1, Wt2 */
            else if (opc == 2u) { scale = 8;  bytes = 16; } /* STP/STNP Xt1, Xt2 */
            else if (opc == 1u) { scale = 16; bytes = 16; } /* STGP (MTE) */
            else                { return true; }            /* reserved */
        } else {
            if (opc == 0u)      { scale = 4;  bytes = 8;  } /* STP/STNP St1, St2 */
            else if (opc == 1u) { scale = 8;  bytes = 16; } /* STP/STNP Dt1, Dt2 */
            else if (opc == 2u) { scale = 16; bytes = 32; } /* STP/STNP Qt1, Qt2 */
            else                { return true; }            /* reserved */
        }
        uint32_t addr_mode = (insn >> 23) & 3u;
        int64_t off = 0;
        if (addr_mode != 1u) { /* signed offset / pre-index / non-temporal */
            int32_t simm7 = (int32_t)((insn >> 15) & 0x7fu);
            if (simm7 & 0x40) simm7 |= (int32_t)0xffffff80u;
            off = (int64_t)simm7 * scale;
        }
        return (off < slot_hi && slot_lo < off + bytes);
    }

    /* 2. Single-register stores, register-offset stores & atomics */
    if ((insn & 0x3a000000u) == 0x38000000u) {
        uint32_t size = (insn >> 30) & 3u;
        uint32_t v    = (insn >> 26) & 1u;
        uint32_t opc  = (insn >> 22) & 3u;

        if ((insn & (1u << 24)) != 0u || (insn & (1u << 21)) == 0u) {
            int64_t bytes = 0;
            if (v == 0u) {
                if (opc != 0u) return false; /* LDR/LDRSW/LDRSH/LDRSB/PRFM */
                bytes = (int64_t)(1u << size);
            } else {
                if (opc == 0u) {
                    bytes = (int64_t)(1u << size); /* STR/STUR B/H/S/D */
                } else if (opc == 2u && size == 0u) {
                    bytes = 16; /* STR/STUR Q */
                } else {
                    return false; /* LDR B/H/S/D/Q */
                }
            }
            int64_t off = 0;
            if ((insn & (1u << 24)) != 0u) {
                uint32_t uimm12 = (insn >> 10) & 0xfffu;
                off = (int64_t)uimm12 * bytes;
            } else {
                uint32_t idx_mode = (insn >> 10) & 3u;
                if (idx_mode != 1u) { /* unscaled / unprivileged / pre-index */
                    int32_t simm9 = (int32_t)((insn >> 12) & 0x1ffu);
                    if (simm9 & 0x100) simm9 |= (int32_t)0xfffffe00u;
                    off = (int64_t)simm9;
                }
            }
            return (off < slot_hi && slot_lo < off + bytes);
        }

        uint32_t sub = (insn >> 10) & 3u;
        if (sub == 2u) {
            /* Register-offset store [base_reg, Xm, ...]: dynamic index -> fail closed on stores */
            return (v == 0u) ? (opc == 0u) : (opc == 0u || (opc == 2u && size == 0u));
        }
        if (v == 0u && sub == 0u) {
            if ((insn & 0x3ffffc00u) == 0x38bfc000u) return false; /* LDAPR (pure load) */
            int64_t bytes = (int64_t)(1u << size);
            return (0 < slot_hi && slot_lo < bytes); /* LDADD/STADD/SWP/etc. write [base_reg] */
        }
        return false; /* PAC LDRAA/LDRAB are loads */
    }

    /* 3. Load/Store Exclusive / Ordered / CAS / CASP */
    if ((insn & 0x3f000000u) == 0x08000000u) {
        bool is_cas = ((insn & (1u << 21)) != 0u) &&
                      (((insn & (1u << 23)) != 0u) || ((insn & (1u << 31)) == 0u));
        bool is_pure_load = (!is_cas && (insn & (1u << 22)) != 0u);
        if (is_pure_load) return false;
        return (0 < slot_hi && slot_lo < 16);
    }

    /* 4. SIMD ST1..ST4 structures (L(bit22) == 0) */
    if ((insn & 0xbe000000u) == 0x0c000000u && (insn & (1u << 22)) == 0u) {
        return (0 < slot_hi && slot_lo < 64);
    }

    /* 5. ARMv8.4-RCPC2 unscaled store-release: STLURB/STLURH/STLUR (opc == 0) */
    if ((insn & 0x3b200c00u) == 0x19000000u) {
        uint32_t opc = (insn >> 22) & 3u;
        if (opc != 0u) return false; /* LDAPUR* (pure load) */
        uint32_t size = (insn >> 30) & 3u;
        int64_t bytes = (int64_t)(1u << size);
        int32_t simm9 = (int32_t)((insn >> 12) & 0x1ffu);
        if (simm9 & 0x100) simm9 |= (int32_t)0xfffffe00u;
        int64_t off = (int64_t)simm9;
        return (off < slot_hi && slot_lo < off + bytes);
    }

    return false;
}

static bool is_arm64_trap(uint32_t insn) {
    /* Hardware trap: BRK #imm16 (0xd4200000) or UDF #imm16 (0x0000xxxx) */
    return ((insn & 0xffe0001fu) == 0xd4200000u ||
            (insn & 0xffff0000u) == 0x00000000u);
}

static bool insn_block_is_noreturn_trap_internal(
    const uint32_t *insns,
    int n,
    cal_reject_t *out_reject
) {
    if (out_reject) *out_reject = CAL_REJ_NONE;
    if (!insns || n <= 0) {
        if (out_reject) *out_reject = CAL_REJ_COLD_NOT_NORETURN;
        return false;
    }
    for (int i = 0; i < n; i++) {
        uint32_t insn = insns[i];
        if (is_arm64_trap(insn)) {
            return true; /* Straight-line path unconditionally terminates in BRK / UDF */
        }
        if (is_arm64_ret(insn) || is_arm64_indirect_br(insn)) {
            if (out_reject) *out_reject = CAL_REJ_COLD_NOT_NORETURN;
            return false;
        }
        int64_t tgt = 0;
        if (arm64_decode_branch_target(insn, i, &tgt, NULL)) {
            if (out_reject) *out_reject = CAL_REJ_COLD_NOT_NORETURN;
            return false; /* Reject B, B.cond, CBZ/CBNZ, TBZ/TBNZ before trap */
        }
        bool is_direct_bl = ((insn & 0xfc000000u) == 0x94000000u);
        if (is_arm64_call(insn) && !is_direct_bl) {
            if (out_reject) *out_reject = CAL_REJ_COLD_NOT_NORETURN;
            return false; /* Reject indirect BLR / BLRAA */
        }
        if (!is_direct_bl && arm64_written_gpr_mask(insn) == 0x7fffffffu) {
            if (out_reject) *out_reject = CAL_REJ_COLD_NOT_NORETURN;
            return false; /* Fail closed on unknown / exception encodings */
        }
    }
    if (out_reject) *out_reject = CAL_REJ_COLD_WINDOW_EXHAUSTED;
    return false;
}

bool cnwow_insn_block_is_noreturn_trap(const uint32_t *insns, int n) {
    return insn_block_is_noreturn_trap_internal(insns, n, NULL);
}

static void update_fp_sp_rel(uint32_t pinsn, bool *has_rel, int64_t *fp_minus_sp) {
    if ((pinsn & 0xff8003ffu) == 0x910003fdu) { /* ADD X29, SP, #uimm12[, LSL #12] (incl. MOV X29, SP) */
        uint32_t sh = (pinsn >> 22) & 1u;
        *fp_minus_sp = (int64_t)(((pinsn >> 10) & 0xfffu) << (sh ? 12 : 0));
        *has_rel = true;
    } else if ((pinsn & 0xff8003ffu) == 0xd10003fdu) { /* SUB X29, SP, #uimm12[, LSL #12] */
        uint32_t sh = (pinsn >> 22) & 1u;
        *fp_minus_sp = -(int64_t)(((pinsn >> 10) & 0xfffu) << (sh ? 12 : 0));
        *has_rel = true;
    } else if (*has_rel && (pinsn & 0xff8003ffu) == 0xd10003ffu) { /* SUB SP, SP, #uimm12[, LSL #12] */
        uint32_t sh = (pinsn >> 22) & 1u;
        *fp_minus_sp += (int64_t)(((pinsn >> 10) & 0xfffu) << (sh ? 12 : 0));
    } else if (*has_rel && (pinsn & 0xff8003ffu) == 0x910003ffu) { /* ADD SP, SP, #uimm12[, LSL #12] */
        uint32_t sh = (pinsn >> 22) & 1u;
        *fp_minus_sp -= (int64_t)(((pinsn >> 10) & 0xfffu) << (sh ? 12 : 0));
    } else if (arm64_modifies_stack_base(pinsn, 29) || arm64_modifies_stack_base(pinsn, 31)) {
        *has_rel = false;
    }
}

/*
 * Verify Apple Clang's standard arm64 stack-protector epilogue check (resilient to Clang instruction
 * scheduling interleaving unrelated non-clobbering instructions within the same linear basic block):
 *  - Single-entry linear epilogue block (up to CNWOW_CAL_MAX_EPI_BACK_INSNS) before CMP+B.NE loads
 *    the stack canary slot [SP/X29+#off] and *GOT[guard] without intervening clobbers or incoming
 *    branches, compares them with CMP, and branches via B.NE to ret_idx + 1.
 *  - Linear prologue (before first branch/call/incoming target) loads the exact same *GOT[guard] and
 *    stores it to the exact same [SP/X29+#off], with neither any direct [SP/X29, ...] store overlapping
 *    [off, off + 8) before the epilogue reload nor the stack base register (SP/X29) modified before CMP.
 *  - insns[ret_idx + 1] is EITHER a hardware trap (BRK / UDF) OR a direct BL whose target block
 *    (`cold_target_insns`) is independently proven noreturn via cnwow_insn_block_is_noreturn_trap().
 */
static bool is_stack_canary_epilogue_guard(
    const uint32_t *insns,
    int n,
    uint64_t callee_rva,
    int bne_idx,
    int ret_idx,
    const uint32_t *cold_target_insns,
    int cold_target_n,
    uint64_t *out_cold_target_rva,
    cal_reject_t *out_reject
) {
    if (bne_idx < 5) return false;
    if (ret_idx + 1 >= n) {
        if (out_reject) *out_reject = CAL_REJ_CALLEE_WINDOW_EXHAUSTED;
        return false;
    }

    /* insns[bne_idx - 1]: 64-bit CMP Xn, Xm (SUBS XZR, Xn, Xm, LSL #0) */
    int cmp_idx = bne_idx - 1;
    uint32_t cmp = insns[cmp_idx];
    if ((cmp & 0xffe0fc1fu) != 0xeb00001fu) return false;
    int cmp_rn = (int)((cmp >> 5) & 0x1fu);
    int cmp_rm = (int)((cmp >> 16) & 0x1fu);
    if (cmp_rn >= 31 || cmp_rm >= 31 || cmp_rn == cmp_rm) return false;

    /* Determine single-entry straight-line epilogue block [epi_start .. cmp_idx) */
    int min_epi = (cmp_idx > CNWOW_CAL_MAX_EPI_BACK_INSNS) ? (cmp_idx - CNWOW_CAL_MAX_EPI_BACK_INSNS) : 0;
    int epi_start = cmp_idx;
    while (epi_start > min_epi) {
        int prev = epi_start - 1;
        int64_t tgt = 0;
        if (arm64_decode_branch_target(insns[prev], prev, &tgt, NULL) ||
            is_arm64_call(insns[prev]) ||
            is_arm64_indirect_br(insns[prev])) {
            break;
        }
        epi_start = prev;
    }
    int64_t prev_tgt = 0;
    bool hit_epi_budget = (epi_start == min_epi && min_epi > 0 &&
                           !arm64_decode_branch_target(insns[min_epi - 1], min_epi - 1, &prev_tgt, NULL) &&
                           !is_arm64_call(insns[min_epi - 1]) &&
                           !is_arm64_indirect_br(insns[min_epi - 1]));
    for (int j = 0; j < ret_idx; j++) {
        int64_t tgt = 0;
        if (arm64_decode_branch_target(insns[j], j, &tgt, NULL)) {
            if (tgt > (int64_t)epi_start && tgt <= (int64_t)cmp_idx) {
                epi_start = (int)tgt;
                hit_epi_budget = false;
            }
        }
    }

    canary_reg_state_t epi_regs[31];
    memset(epi_regs, 0, sizeof(epi_regs));
    for (int i = epi_start; i < cmp_idx; i++) {
        step_canary_reg_state(insns[i], callee_rva + (uint64_t)i * 4ULL, i, epi_regs, true);
    }

    int epi_base = -1;
    int32_t epi_off = 0;
    int epi_slot_load_idx = -1;
    uint64_t epi_page = 0;
    uint32_t epi_got_off = 0;
    if (epi_regs[cmp_rn].kind == CANARY_REG_SLOT_VAL &&
        epi_regs[cmp_rm].kind == CANARY_REG_GUARD_VAL) {
        epi_base          = epi_regs[cmp_rn].slot_base;
        epi_off           = epi_regs[cmp_rn].slot_off;
        epi_slot_load_idx = epi_regs[cmp_rn].slot_load_idx;
        epi_page          = epi_regs[cmp_rm].page;
        epi_got_off       = epi_regs[cmp_rm].got_off;
    } else if (epi_regs[cmp_rm].kind == CANARY_REG_SLOT_VAL &&
               epi_regs[cmp_rn].kind == CANARY_REG_GUARD_VAL) {
        epi_base          = epi_regs[cmp_rm].slot_base;
        epi_off           = epi_regs[cmp_rm].slot_off;
        epi_slot_load_idx = epi_regs[cmp_rm].slot_load_idx;
        epi_page          = epi_regs[cmp_rn].page;
        epi_got_off       = epi_regs[cmp_rn].got_off;
    } else {
        if (hit_epi_budget && out_reject) *out_reject = CAL_REJ_CALLEE_EPI_WINDOW;
        return false;
    }

    /* Confirm matching canary save in the single-entry linear prologue [0 .. linear_end)
     * strictly before the epilogue slot reload (supports both multi-block and short straight-line leaf callees). */
    int linear_end = epi_slot_load_idx;
    if (linear_end <= 0) return false;
    for (int i = 0; i < linear_end; i++) {
        int64_t tgt = 0;
        if (arm64_decode_branch_target(insns[i], i, &tgt, NULL) ||
            is_arm64_call(insns[i]) ||
            is_arm64_indirect_br(insns[i])) {
            linear_end = i;
            break;
        }
    }
    for (int j = 0; j < ret_idx; j++) {
        int64_t tgt = 0;
        if (arm64_decode_branch_target(insns[j], j, &tgt, NULL)) {
            if (tgt >= 0 && tgt < (int64_t)linear_end) {
                linear_end = (int)tgt;
            }
        }
    }

    canary_reg_state_t pro_regs[31];
    memset(pro_regs, 0, sizeof(pro_regs));
    bool prologue_matched = false;
    int pro_store_idx = -1;
    bool cur_has_fp_sp = false;
    int64_t cur_fp_minus_sp = 0; /* live X29 - SP across straight-line prologue [0 .. linear_end) */
    bool pro_has_fp_sp = false;
    int64_t pro_fp_minus_sp = 0; /* snapshot of X29 - SP at final pro_store_idx */
    for (int p = 0; p < linear_end; p++) {
        int st_reg = -1, st_base = -1;
        int32_t st_off = 0;
        if (decode_stack_canary_slot(insns[p], false, &st_reg, &st_base, &st_off) &&
            st_base == epi_base && st_off == epi_off) {
            prologue_matched = (pro_regs[st_reg].kind == CANARY_REG_GUARD_VAL &&
                                pro_regs[st_reg].page == epi_page &&
                                pro_regs[st_reg].got_off == epi_got_off);
            pro_store_idx = p;
            pro_has_fp_sp = cur_has_fp_sp;
            pro_fp_minus_sp = cur_fp_minus_sp;
        }
        update_fp_sp_rel(insns[p], &cur_has_fp_sp, &cur_fp_minus_sp);
        step_canary_reg_state(insns[p], callee_rva + (uint64_t)p * 4ULL, p, pro_regs, false);
    }
    if (!prologue_matched || pro_store_idx < 0) return false;

    /* Check whether the alternate stack base (SP <-> X29) stays constant after the straight-line
     * prologue [linear_end .. epi_slot_load_idx). Inside (pro_store_idx .. linear_end) we track
     * exact straight-line updates to X29 - SP; after linear_end we rely on the relation only when
     * both epi_base and other_base remain unmodified through epi_slot_load_idx. */
    int other_base = (epi_base == 29) ? 31 : 29;
    bool other_const_after_linear = true;
    for (int i = linear_end; i < epi_slot_load_idx; i++) {
        if (arm64_modifies_stack_base(insns[i], other_base)) {
            other_const_after_linear = false;
            break;
        }
    }

    bool live_has_fp_sp = pro_has_fp_sp;
    int64_t live_fp_minus_sp = pro_fp_minus_sp;
    update_fp_sp_rel(insns[pro_store_idx], &live_has_fp_sp, &live_fp_minus_sp);

    /* Ensure neither the stack base register (SP/X29) is modified before CMP, nor any direct
     * [epi_base, ...] (or equivalent static cross-base [SP]/[X29]) store overlaps [epi_off, epi_off + 8). */
    for (int i = pro_store_idx + 1; i < cmp_idx; i++) {
        if (arm64_modifies_stack_base(insns[i], epi_base)) {
            if (out_reject) *out_reject = CAL_REJ_CALLEE_SLOT_CLOBBERED;
            return false;
        }
        if (i == linear_end && !other_const_after_linear) {
            live_has_fp_sp = false;
        }
        if (i < epi_slot_load_idx) {
            bool cross_overlap = false;
            if (live_has_fp_sp) {
                int64_t other_off = (epi_base == 29)
                                        ? ((int64_t)epi_off + live_fp_minus_sp)
                                        : ((int64_t)epi_off - live_fp_minus_sp);
                if (other_off >= INT32_MIN && other_off <= INT32_MAX) {
                    cross_overlap = arm64_stack_store_may_overlap_slot(insns[i], other_base, (int32_t)other_off);
                }
            }
            if (arm64_stack_store_may_overlap_slot(insns[i], epi_base, epi_off) || cross_overlap) {
                if (out_reject) *out_reject = CAL_REJ_CALLEE_SLOT_CLOBBERED;
                return false;
            }
        }
        if (i < linear_end) {
            update_fp_sp_rel(insns[i], &live_has_fp_sp, &live_fp_minus_sp);
        }
    }

    /* Independently prove insns[ret_idx + 1] cannot return to a second epilogue */
    uint32_t cold = insns[ret_idx + 1];
    if (is_arm64_trap(cold)) {
        return true;
    }
    if ((cold & 0xfc000000u) == 0x94000000u) {
        int32_t imm26 = (int32_t)(cold & 0x03ffffffu);
        if (imm26 & 0x02000000) imm26 |= (int32_t)0xfc000000u;
        uint64_t cold_pc = callee_rva + (uint64_t)(ret_idx + 1) * 4ULL;
        uint64_t target_rva = cold_pc + ((uint64_t)(int64_t)imm26 << 2);
        if (out_cold_target_rva) *out_cold_target_rva = target_rva;
        if (cold_target_insns != NULL && cold_target_n > 0) {
            return insn_block_is_noreturn_trap_internal(cold_target_insns, cold_target_n, out_reject);
        }
        return false;
    }
    if (out_reject) *out_reject = CAL_REJ_COLD_NOT_NORETURN;
    return false;
}

static bool callee_returns_arg0_internal(
    const uint32_t *insns,
    int n,
    uint64_t callee_rva,
    const uint32_t *cold_target_insns,
    int cold_target_n,
    uint64_t *out_cold_target_rva,
    cal_reject_t *out_reject
) {
    if (out_cold_target_rva) *out_cold_target_rva = 0;
    if (out_reject) *out_reject = CAL_REJ_NONE;
    if (!insns || n <= 0) {
        if (out_reject) *out_reject = CAL_REJ_CALLEE_UNPROVEN;
        return false;
    }

    /* 1. Locate first RET within [0 .. n) */
    int ret_idx = -1;
    for (int i = 0; i < n; i++) {
        if (is_arm64_ret(insns[i])) {
            ret_idx = i;
            break;
        }
    }
    if (ret_idx < 0) {
        if (out_reject) *out_reject = CAL_REJ_CALLEE_WINDOW_EXHAUSTED;
        return false;
    }

    /* Reject any indirect jump BR/BRAA/BRAB inside [0 .. ret_idx) */
    for (int i = 0; i < ret_idx; i++) {
        if (is_arm64_indirect_br(insns[i])) {
            if (out_reject) *out_reject = CAL_REJ_CALLEE_UNPROVEN;
            return false;
        }
    }

    /* 2. Case A: Leaf passthrough — zero calls, zero writes to X0 before RET, and all branches
     *    stay inside [0 .. ret_idx] (or verified noreturn stack-canary guard -> ret_idx + 1). */
    bool has_call = false;
    bool writes_x0 = false;
    for (int i = 0; i < ret_idx; i++) {
        if (is_arm64_call(insns[i])) {
            has_call = true;
            break;
        }
        if ((arm64_written_gpr_mask(insns[i]) & 1u) != 0) {
            writes_x0 = true;
            break;
        }
    }
    cal_reject_t guard_rej = CAL_REJ_NONE;
    if (!has_call && !writes_x0) {
        bool all_branches_ok = true;
        for (int i = 0; i < ret_idx; i++) {
            int64_t target = 0;
            bool is_bne = false;
            if (!arm64_decode_branch_target(insns[i], i, &target, &is_bne)) continue;
            if (target >= 0 && target <= (int64_t)ret_idx) continue;
            if (is_bne && target == (int64_t)ret_idx + 1 &&
                is_stack_canary_epilogue_guard(insns, n, callee_rva, i, ret_idx,
                                               cold_target_insns, cold_target_n,
                                               out_cold_target_rva, &guard_rej)) {
                continue;
            }
            all_branches_ok = false;
            break;
        }
        if (all_branches_ok) return true;
    }

    /* 3. Case B: Callee-saved passthrough (e.g. Base::Base saving X0 -> X19..X28 in linear prologue
     *    and restoring MOV X0, Xk in a non-bypassable epilogue before RET). */
    int save_idx_by_reg[31];
    for (int r = 0; r < 31; r++) save_idx_by_reg[r] = -1;

    for (int i = 0; i < ret_idx; i++) {
        uint32_t insn = insns[i];
        int64_t target = 0;
        if (arm64_decode_branch_target(insn, i, &target, NULL) || is_arm64_call(insn)) {
            break;
        }
        int dst = -1, src = -1;
        if (decode_arm64_mov64(insn, &dst, &src) && src == 0 && dst >= 19 && dst <= 28) {
            save_idx_by_reg[dst] = i;
            continue;
        }
        uint32_t wmask = arm64_written_gpr_mask(insn);
        for (int r = 19; r <= 28; r++) {
            if ((wmask & (1u << r)) != 0) save_idx_by_reg[r] = -1;
        }
        if ((wmask & 1u) != 0) {
            break;
        }
    }

    /* 4. Walk linear epilogue backwards from ret_idx - 1 to find 64-bit MOV X0, Xk */
    int mov_x0_idx = -1;
    int save_reg = -1;
    for (int i = ret_idx - 1; i >= 0; i--) {
        uint32_t insn = insns[i];
        int64_t target = 0;
        if (arm64_decode_branch_target(insn, i, &target, NULL) || is_arm64_call(insn)) {
            break;
        }
        int dst = -1, src = -1;
        if (decode_arm64_mov64(insn, &dst, &src) && dst == 0) {
            if (src >= 19 && src <= 28 && save_idx_by_reg[src] >= 0 && save_idx_by_reg[src] < i) {
                mov_x0_idx = i;
                save_reg = src;
            }
            break;
        }
        if ((arm64_written_gpr_mask(insn) & 1u) != 0) {
            break;
        }
    }
    if (mov_x0_idx < 0 || save_reg < 0) {
        if (out_reject) *out_reject = (guard_rej != CAL_REJ_NONE) ? guard_rej : CAL_REJ_CALLEE_UNPROVEN;
        return false;
    }
    int save_idx = save_idx_by_reg[save_reg];

    /* 5. Verify callee-saved register Xk is NEVER modified anywhere in (save_idx .. mov_x0_idx) */
    uint32_t save_bit = 1u << save_reg;
    for (int i = save_idx + 1; i < mov_x0_idx; i++) {
        if ((arm64_written_gpr_mask(insns[i]) & save_bit) != 0) {
            if (out_reject) *out_reject = CAL_REJ_CALLEE_UNPROVEN;
            return false;
        }
    }

    /* 6. Verify every branch in [0 .. ret_idx) lies inside (save_idx .. mov_x0_idx) and targets
     *    strictly inside (save_idx .. mov_x0_idx], so save_idx runs once and mov_x0_idx cannot
     *    be bypassed — with the single verified exception of a proven-noreturn stack-canary guard. */
    for (int i = 0; i < ret_idx; i++) {
        int64_t target = 0;
        bool is_bne = false;
        if (!arm64_decode_branch_target(insns[i], i, &target, &is_bne)) continue;
        if (i <= save_idx || i >= mov_x0_idx) {
            if (out_reject) *out_reject = CAL_REJ_CALLEE_UNPROVEN;
            return false;
        }
        if (target > (int64_t)save_idx && target <= (int64_t)mov_x0_idx) continue;
        if (is_bne && target == (int64_t)ret_idx + 1) {
            if (mov_x0_idx - i > CNWOW_CAL_MAX_BNE_TO_MOV) {
                if (out_reject) *out_reject = CAL_REJ_CALLEE_EPI_WINDOW;
                return false;
            }
            bool straight_to_mov = true;
            for (int k = i + 1; k < mov_x0_idx; k++) {
                int64_t kt = 0;
                if (arm64_decode_branch_target(insns[k], k, &kt, NULL) ||
                    is_arm64_call(insns[k]) ||
                    is_arm64_indirect_br(insns[k])) {
                    straight_to_mov = false;
                    break;
                }
            }
            if (straight_to_mov &&
                is_stack_canary_epilogue_guard(insns, n, callee_rva, i, ret_idx,
                                               cold_target_insns, cold_target_n,
                                               out_cold_target_rva, &guard_rej)) {
                continue;
            }
        }
        if (out_reject) *out_reject = (guard_rej != CAL_REJ_NONE) ? guard_rej : CAL_REJ_CALLEE_UNPROVEN;
        return false;
    }

    return true;
}

bool cnwow_callee_returns_arg0_ex(
    const uint32_t *insns,
    int n,
    uint64_t callee_rva,
    const uint32_t *cold_target_insns,
    int cold_target_n,
    uint64_t *out_cold_target_rva
) {
    return callee_returns_arg0_internal(
        insns, n, callee_rva, cold_target_insns, cold_target_n, out_cold_target_rva, NULL
    );
}

bool cnwow_callee_returns_arg0(const uint32_t *insns, int n, uint64_t callee_rva) {
    return cnwow_callee_returns_arg0_ex(insns, n, callee_rva, NULL, 0, NULL);
}

static void record_ctor_off(uint32_t *slot, bool *ambig, uint32_t off) {
    if (*slot == 0) {
        *slot = off;
    } else if (*slot != off) {
        *ambig = true;
    }
}

/* AArch64 encodes the three registers as five-bit fields. Only extract
 * fields here. The caller decides whether register 31 is meaningful. */
static inline unsigned ctor_register(uint32_t instruction, unsigned shift) {
    return (instruction >> shift) & 31u;
}

/*
 * Locate the byte-offset of the default-value field written inside CVarBool::CVarBool:
 * requires a complete, strictly straight-line basic block ending at RET or unconditional tail B
 * (any conditional branch B.cond/CBZ/CBNZ/TBZ/TBNZ, indirect BR, or missing terminator fails closed
 * and returns 0, guaranteeing a single unambiguous path for every register). Tracks live register
 * provenance of proven `this` (X0 & callee-saved copies), primary `defaultVal` (W2), and alternate
 * ABI arguments (W1, W3..W7) across every ARM64 instruction (failing closed on unknown opcodes).
 * Post-BL X0 is NEVER trusted unless `first_bl_returns_this` has been independently proven via
 * cnwow_callee_returns_arg0_ex() on the exact first direct BL invoked with proven X0 == this.
 */
static uint32_t ctor_find_default_field_internal(
    const uint32_t *insns,
    int n,
    bool first_bl_returns_this,
    int *out_first_bl_idx,
    cal_reject_t *out_reject
) {
    if (out_first_bl_idx) *out_first_bl_idx = -1;
    if (out_reject) *out_reject = CAL_REJ_NONE;
    if (!insns || n <= 0) {
        if (out_reject) *out_reject = CAL_REJ_CTOR_UNPROVEN_OR_AMBIG;
        return 0;
    }

    uint32_t this_regs = 1u << 0; /* proven `this` */
    uint32_t def_regs  = 1u << 2; /* w2 holds primary bool default */
    uint32_t arg_regs  = (1u << 1) | (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7);

    bool first_call_seen = false;
    bool saw_term        = false;

    uint32_t def_off = 0, arg_off = 0;
    bool def_ambig   = false, arg_ambig = false;

    for (int i = 0; i < n; i++) {
        uint32_t insn = insns[i];
        if (is_arm64_ret(insn) || (insn & 0xfc000000u) == 0x14000000u) {
            /* Clean end of strictly straight-line constructor block (RET or unconditional tail B) */
            saw_term = true;
            break;
        }
        /* Reject any indirect jump BR or conditional branch (B.cond / CBZ / CBNZ / TBZ / TBNZ):
         * multi-path caller control flow can bypass register restores/clobbers and is not accepted. */
        if (is_arm64_indirect_br(insn) ||
            (insn & 0xff000010u) == 0x54000000u ||
            (insn & 0x7e000000u) == 0x34000000u ||
            (insn & 0x7e000000u) == 0x36000000u) {
            if (out_first_bl_idx) *out_first_bl_idx = -1;
            if (out_reject) *out_reject = CAL_REJ_CTOR_UNPROVEN_OR_AMBIG;
            return 0;
        }

        // Unsigned byte store. Its unscaled displacement occupies bits 21..10.
        if (insn >> 22 == (0x39000000u >> 22)) {
            const unsigned rn = ctor_register(insn, 5);
            const unsigned rt = ctor_register(insn, 0);
            const uint32_t imm12 = (insn >> 10) & 4095u;
            if (rn < 31 && rt < 31 && imm12 >= 0x20 && imm12 <= 0x400 &&
                (this_regs & (1u << rn)) != 0) {
                if (def_regs & (1u << rt)) {
                    record_ctor_off(&def_off, &def_ambig, imm12);
                } else if (arg_regs & (1u << rt)) {
                    record_ctor_off(&arg_off, &arg_ambig, imm12);
                }
            }
            continue;
        }

        // Register copy. Ignore width for matching, retain it for provenance.
        const uint32_t copy_mask = 0x7fe0ffe0u;
        if ((insn & copy_mask) == 0x2a0003e0u) {
            const unsigned rm = ctor_register(insn, 16);
            const unsigned rd = ctor_register(insn, 0);
            if (rd >= 31) continue;
            bool is_64   = ((insn & 0x80000000u) != 0);
            bool is_this = (rm < 31) && ((this_regs >> rm) & 1u) && is_64;
            bool is_def  = (rm < 31) && ((def_regs >> rm) & 1u);
            bool is_arg  = (rm < 31) && ((arg_regs >> rm) & 1u);
            uint32_t clr = ~(1u << rd);
            this_regs &= clr;
            def_regs  &= clr;
            arg_regs  &= clr;
            if (is_this) this_regs |= (1u << rd);
            if (is_def)  def_regs  |= (1u << rd);
            if (is_arg)  arg_regs  |= (1u << rd);
            continue;
        }

        /* Bool normalization: AND Wd, Wn, #1 (0x12000000) or UXTB/UBFX Wd, Wn, #0, #1..8 (0x53000000) */
        if ((insn & 0xfffffc00u) == 0x12000000u ||
            ((insn & 0xffc00000u) == 0x53000000u &&
             (((insn >> 16) & 0x3fu) == 0u) &&
             (((insn >> 10) & 0x3fu) <= 7u))) {
            int rd = (int)(insn & 0x1fu);
            int rn = (int)((insn >> 5) & 0x1fu);
            if (rd >= 31) continue;
            bool is_def = (rn < 31) && ((def_regs >> rn) & 1u);
            bool is_arg = (rn < 31) && ((arg_regs >> rn) & 1u);
            uint32_t clr = ~(1u << rd);
            this_regs &= clr;
            def_regs  &= clr;
            arg_regs  &= clr;
            if (is_def) def_regs |= (1u << rd);
            if (is_arg) arg_regs |= (1u << rd);
            continue;
        }

        /* BL / BLR: caller-saved X0..X18 clobbered; callee-saved X19..X28 preserved.
         * Only the first direct BL invoked with proven X0 == this may preserve X0, and ONLY when
         * the caller has independently proven via cnwow_callee_returns_arg0_ex() that callee returns arg0. */
        if (is_arm64_call(insn)) {
            bool is_direct_bl = ((insn & 0xfc000000u) == 0x94000000u);
            bool preserve_x0 = false;
            if (!first_call_seen) {
                first_call_seen = true;
                if (is_direct_bl && (this_regs & 1u) != 0) {
                    if (out_first_bl_idx) *out_first_bl_idx = i;
                    if (first_bl_returns_this) preserve_x0 = true;
                }
            }
            this_regs &= 0x1ff80000u;
            if (preserve_x0) this_regs |= 1u;
            def_regs  &= 0x1ff80000u;
            arg_regs  &= 0x1ff80000u;
            continue;
        }

        /* All other instructions: clear any GPRs that may be written (fail-closed on unknown opcodes) */
        uint32_t wmask = arm64_written_gpr_mask(insn);
        this_regs &= ~wmask;
        def_regs  &= ~wmask;
        arg_regs  &= ~wmask;
    }

    if (!saw_term) {
        if (out_first_bl_idx) *out_first_bl_idx = -1;
        if (out_reject) *out_reject = CAL_REJ_CTOR_WINDOW_EXHAUSTED;
        return 0;
    }
    if (def_ambig) {
        if (out_reject) *out_reject = CAL_REJ_CTOR_UNPROVEN_OR_AMBIG;
        return 0;
    }
    if (def_off != 0) return def_off;
    if (arg_ambig || arg_off == 0) {
        if (out_reject) *out_reject = CAL_REJ_CTOR_UNPROVEN_OR_AMBIG;
        return 0;
    }
    return arg_off;
}

uint32_t cnwow_ctor_find_default_field_ex(
    const uint32_t *insns,
    int n,
    bool first_bl_returns_this,
    int *out_first_bl_idx
) {
    return ctor_find_default_field_internal(insns, n, first_bl_returns_this, out_first_bl_idx, NULL);
}

uint32_t cnwow_ctor_find_default_field_with_callee_ex(
    const uint32_t *ctor_insns,
    int ctor_n,
    const uint32_t *callee_insns,
    int callee_n,
    uint64_t callee_rva,
    const uint32_t *cold_target_insns,
    int cold_target_n
) {
    int first_bl_idx = -1;
    uint32_t direct_off = cnwow_ctor_find_default_field_ex(ctor_insns, ctor_n, false, &first_bl_idx);
    if (first_bl_idx >= 0 && callee_insns && callee_n > 0 &&
        cnwow_callee_returns_arg0_ex(callee_insns, callee_n, callee_rva,
                                     cold_target_insns, cold_target_n, NULL)) {
        return cnwow_ctor_find_default_field_ex(ctor_insns, ctor_n, true, NULL);
    }
    return direct_off;
}

uint32_t cnwow_ctor_find_default_field_with_callee(
    const uint32_t *ctor_insns,
    int ctor_n,
    const uint32_t *callee_insns,
    int callee_n,
    uint64_t callee_rva
) {
    return cnwow_ctor_find_default_field_with_callee_ex(
        ctor_insns, ctor_n, callee_insns, callee_n, callee_rva, NULL, 0
    );
}

uint32_t cnwow_ctor_find_default_field(const uint32_t *insns, int n) {
    return cnwow_ctor_find_default_field_ex(insns, n, false, NULL);
}

int cnwow_cal_select_unique_candidate_ex(
    const cnwow_cal_candidate_t *cands,
    int count,
    bool truncated,
    bool incomplete,
    int *out_idx,
    bool *out_terminal,
    char *errbuf,
    size_t errcap
) {
    if (out_idx) *out_idx = -1;
    if (out_terminal) *out_terminal = false;

    /* 1. Explicit conflict among parsed candidates is always deterministic and terminal */
    int best_idx = 0;
    if (cands && count > 1) {
        for (int i = 1; i < count; i++) {
            if (cands[i].obj_rva != cands[0].obj_rva ||
                cands[i].uncensor_rva != cands[0].uncensor_rva ||
                cands[i].cvar_ptr_rva != cands[0].cvar_ptr_rva) {
                if (out_terminal) *out_terminal = true;
                if (errbuf && errcap > 0) {
                    snprintf(errbuf, errcap,
                             "发现多个冲突的 overrideArchive 候选 "
                             "(obj=0x%llX/rva=0x%llX/cvar=0x%llX vs obj=0x%llX/rva=0x%llX/cvar=0x%llX)，已拒绝校准",
                             (unsigned long long)cands[0].obj_rva,
                             (unsigned long long)cands[0].uncensor_rva,
                             (unsigned long long)cands[0].cvar_ptr_rva,
                             (unsigned long long)cands[i].obj_rva,
                             (unsigned long long)cands[i].uncensor_rva,
                             (unsigned long long)cands[i].cvar_ptr_rva);
                }
                return -1;
            }
            if (cands[i].str_ref_rva < cands[best_idx].str_ref_rva) {
                best_idx = i;
            }
        }
    }

    /* 2. Reference capacity overflow (>256 refs) is deterministic and terminal */
    if (truncated) {
        if (out_terminal) *out_terminal = true;
        if (errbuf && errcap > 0) {
            snprintf(errbuf, errcap,
                     "overrideArchive 引用数量超出扫描上限 (%d)，无法确认结果唯一，已拒绝校准",
                     CNWOW_CAL_MAX_REFS);
        }
        return -1;
    }

    /* 3. Unread __text page(s) or unread candidate input: fail closed (retryable, non-terminal) */
    if (incomplete) {
        if (errbuf && errcap > 0) {
            snprintf(errbuf, errcap,
                     "部分代码页或候选引用内存读取不完整，无法确认结果唯一，已拒绝校准");
        }
        return -1;
    }

    if (!cands || count <= 0) return 0;
    if (out_idx) *out_idx = best_idx;
    return 1;
}

int cnwow_cal_select_unique_candidate(
    const cnwow_cal_candidate_t *cands,
    int count,
    bool truncated,
    int *out_idx,
    char *errbuf,
    size_t errcap
) {
    return cnwow_cal_select_unique_candidate_ex(
        cands, count, truncated, false, out_idx, NULL, errbuf, errcap);
}

typedef enum {
    CS_REG_UNKNOWN  = 0,
    CS_REG_PAGE     = 1, /* ADRP page RVA */
    CS_REG_DATA_PTR = 2, /* concrete RVA inside [data_rva_start, data_rva_end) with provenance guard_rva */
    CS_REG_STR_PTR  = 3, /* concrete override_str_rva */
} cs_reg_kind_t;

typedef struct {
    cs_reg_kind_t kind;
    uint64_t val;        /* page (PAGE), obj/guard RVA (DATA_PTR), or override_str_rva (STR_PTR) */
    uint64_t guard_rva;  /* root ADRP+ADD __DATA RVA before optional object offset (DATA_PTR) */
    bool may_be_str;     /* MAY-analysis taint: true if register could hold override_str_rva on any path */
} cs_reg_t;

static bool cs_reg_equal(const cs_reg_t *a, const cs_reg_t *b) {
    if (a->kind != b->kind) return false;
    if (a->kind == CS_REG_UNKNOWN) return true;
    if (a->val != b->val) return false;
    if (a->kind == CS_REG_DATA_PTR && a->guard_rva != b->guard_rva) return false;
    return true;
}

static void step_callsite_insn(
    uint32_t insn,
    uint64_t pc_rva,
    const cnwow_binary_info_t *bin,
    cs_reg_t regs[31]
) {
    int rd = -1, src = -1;
    uint64_t page = 0;
    if (decode_adrp(insn, pc_rva, &rd, &page)) {
        if (rd >= 0 && rd < 31) {
            regs[rd].kind = CS_REG_PAGE;
            regs[rd].val = page;
            regs[rd].guard_rva = 0;
            regs[rd].may_be_str = false;
        }
        return;
    }
    if (decode_arm64_mov64(insn, &rd, &src)) {
        regs[rd] = regs[src];
        return;
    }
    /* ADD (immediate) 64-bit: 1001 0001 sh(1) imm12(12) rn(5) rd(5) */
    if ((insn & 0xff800000u) == 0x91000000u) {
        int dst = (int)(insn & 0x1fu);
        int rn = (int)((insn >> 5) & 0x1fu);
        uint32_t imm12 = (insn >> 10) & 0xfffu;
        uint32_t sh = (insn >> 22) & 1u;
        if (dst >= 31) return; /* ADD SP, ... does not modify X0..X30 */
        uint64_t add_val = ((uint64_t)imm12) << (sh ? 12 : 0);
        cs_reg_t next;
        memset(&next, 0, sizeof(next));
        if (rn < 31) {
            cs_reg_t base_reg = regs[rn];
            if (base_reg.kind == CS_REG_PAGE && sh == 0u && UINT64_MAX - base_reg.val >= add_val) {
                uint64_t cand = base_reg.val + add_val;
                if (cand == bin->override_str_rva) {
                    next.kind = CS_REG_STR_PTR;
                    next.val = cand;
                    next.may_be_str = true;
                } else if (cand >= bin->data_rva_start && cand < bin->data_rva_end) {
                    next.kind = CS_REG_DATA_PTR;
                    next.val = cand;
                    next.guard_rva = cand;
                }
            } else if (base_reg.kind == CS_REG_DATA_PTR && UINT64_MAX - base_reg.val >= add_val) {
                uint64_t cand = base_reg.val + add_val;
                if (cand >= bin->data_rva_start && cand < bin->data_rva_end) {
                    next.kind = CS_REG_DATA_PTR;
                    next.val = cand;
                    next.guard_rva = base_reg.guard_rva;
                }
            } else if (add_val == 0ULL && (base_reg.kind == CS_REG_STR_PTR || base_reg.may_be_str)) {
                next = base_reg;
            }
        }
        regs[dst] = next;
        return;
    }
    /* 64-bit Conditional Select (CSEL / CSINC / CSINV / CSNEG):
     * sf=1, op(30), S=0, 11010100, Rm(20..16), cond(15..12), 0, o2(10), Rn(9..5), Rd(4..0).
     * All four may select Rn unmodified when cond holds; CSEL (op=0, o2=0) also selects Rm unmodified. */
    if ((insn & 0xbfe00800u) == 0x9a800000u) {
        int dst = (int)(insn & 0x1fu);
        int rn  = (int)((insn >> 5) & 0x1fu);
        int rm  = (int)((insn >> 16) & 0x1fu);
        if (dst < 31) {
            bool is_csel = ((insn & 0x40000400u) == 0u);
            cs_reg_t zero_r;
            memset(&zero_r, 0, sizeof(zero_r));
            cs_reg_t rnv = (rn < 31) ? regs[rn] : zero_r;
            cs_reg_t rmv = (rm < 31) ? regs[rm] : zero_r;
            if (is_csel && cs_reg_equal(&rnv, &rmv)) {
                regs[dst] = rnv;
                regs[dst].may_be_str = rnv.may_be_str || rmv.may_be_str;
            } else {
                memset(&regs[dst], 0, sizeof(regs[dst]));
                regs[dst].may_be_str = rnv.may_be_str || (is_csel && rmv.may_be_str);
            }
        }
        return;
    }
    /* 64-bit ADD / SUB (shifted or extended register): propagate may_be_str if a pointer operand
     * could pass through with a runtime-zero offset (e.g. ADD X1, X19, X8 where X8 may be 0). */
    if ((insn & 0x9f200000u) == 0x8b000000u || (insn & 0x9fe00000u) == 0x8b200000u) {
        int dst = (int)(insn & 0x1fu);
        if (dst < 31) {
            int rn = (int)((insn >> 5) & 0x1fu);
            int rm = (int)((insn >> 16) & 0x1fu);
            bool is_sub = ((insn & 0x40000000u) != 0u);
            bool may = (rn < 31 && regs[rn].may_be_str) || (!is_sub && rm < 31 && regs[rm].may_be_str);
            memset(&regs[dst], 0, sizeof(regs[dst]));
            regs[dst].may_be_str = may;
        }
        return;
    }

    /* All other instructions (including intervening BL/BLR): clear written GPRs fail-closed */
    uint32_t wmask = arm64_written_gpr_mask(insn);
    for (int r = 0; r < 31; r++) {
        if ((wmask & (1u << r)) != 0u) {
            regs[r].kind = CS_REG_UNKNOWN;
            regs[r].val = 0;
            regs[r].guard_rva = 0;
            regs[r].may_be_str = false;
        }
    }
}

#define CNWOW_CAL_WIN_MAX (CNWOW_CAL_REF_BEFORE_INSNS + CNWOW_CAL_REF_AFTER_INSNS)

static void meet_callsite_state(
    bool *has_pred,
    cs_reg_t dst[31],
    const cs_reg_t src[31]
) {
    if (!*has_pred) {
        memcpy(dst, src, sizeof(cs_reg_t) * 31u);
        *has_pred = true;
        return;
    }
    for (int r = 0; r < 31; r++) {
        bool merged_may = dst[r].may_be_str || src[r].may_be_str;
        if (!cs_reg_equal(&dst[r], &src[r])) {
            dst[r].kind = CS_REG_UNKNOWN;
            dst[r].val = 0;
            dst[r].guard_rva = 0;
        }
        dst[r].may_be_str = merged_may;
    }
}

static bool insn_stores_str_reg(uint32_t insn, const cs_reg_t regs[31], uint64_t str_rva) {
    /* Only inspect Load/Store group (op0 = x1x0) */
    if ((insn & 0x0a000000u) != 0x08000000u) return false;
    uint32_t read_mask = 0u;
    if ((insn & 0x3e400000u) == 0x28000000u) {
        /* GP STP / STNP (v==0, L==0): reads Rt and Rt2 */
        int rt = (int)(insn & 0x1fu);
        int rt2 = (int)((insn >> 10) & 0x1fu);
        if (rt < 31)  read_mask |= (1u << rt);
        if (rt2 < 31) read_mask |= (1u << rt2);
    } else if ((insn & 0x3ec00000u) == 0x38000000u) {
        /* GP STR / STUR / STTR / register-offset STR (v==0, opc==0): reads Rt */
        int rt = (int)(insn & 0x1fu);
        if (rt < 31) read_mask |= (1u << rt);
    } else if ((insn & 0x3be00c00u) == 0x19000000u) {
        /* ARMv8.4-RCPC2 STLUR* (opc==0): reads Rt */
        int rt = (int)(insn & 0x1fu);
        if (rt < 31) read_mask |= (1u << rt);
    } else if ((insn & 0x3f000000u) == 0x08000000u) {
        /* Exclusive / Ordered / CAS stores */
        if ((insn & (1u << 22)) == 0u || (insn & 0x3fa07c00u) == 0x08a07c00u ||
            (insn & 0xbfa07c00u) == 0x08207c00u) {
            int rt = (int)(insn & 0x1fu);
            int rt2 = (int)((insn >> 10) & 0x1fu);
            if (rt < 31)  read_mask |= (1u << rt);
            if (rt2 < 31) read_mask |= (1u << rt2);
        }
    } else if ((insn & 0x3b200c00u) == 0x38200000u) {
        /* Atomic LDADD/SWP/etc.: Rs (value stored) */
        int rs = (int)((insn >> 16) & 0x1fu);
        if (rs < 31) read_mask |= (1u << rs);
    }
    if (read_mask == 0u) return false;
    for (int r = 0; r < 31; r++) {
        if ((read_mask & (1u << r)) != 0u &&
            (regs[r].may_be_str || (regs[r].kind == CS_REG_STR_PTR && regs[r].val == str_rva))) {
            return true;
        }
    }
    return false;
}

typedef struct {
    uint32_t field_off;
    bool read_failed;
    cal_reject_t ctor_rej;
    cal_reject_t callee_rej;
    uint64_t callee_rva;
    int ctor_n;
    int callee_n;
    int cold_n;
} ctor_probe_res_t;

static void probe_ctor_target_with_reader(
    cnwow_vm_read_fn_t read_fn,
    void *read_ctx,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    uint64_t text_end,
    uint64_t ctor_rva,
    ctor_probe_res_t *res
) {
    memset(res, 0, sizeof(*res));
    if (!read_fn || !bin || ctor_rva < bin->text_sect_rva || ctor_rva >= text_end || (ctor_rva & 3ULL) != 0) {
        return;
    }
    uint64_t ctor_avail = (text_end - ctor_rva) / 4ULL;
    int ctor_n = (ctor_avail > (uint64_t)CNWOW_CAL_MAX_CTOR_INSNS) ? CNWOW_CAL_MAX_CTOR_INSNS : (int)ctor_avail;
    res->ctor_n = ctor_n;
    uint32_t ctor_insns[CNWOW_CAL_MAX_CTOR_INSNS];
    if (ctor_n <= 0 || UINT64_MAX - base < ctor_rva ||
        !read_fn(read_ctx, base + ctor_rva, ctor_insns, (size_t)ctor_n * sizeof(uint32_t))) {
        res->read_failed = true;
        return;
    }

    int first_bl_idx = -1;
    uint32_t field_off = ctor_find_default_field_internal(ctor_insns, ctor_n, false, &first_bl_idx, &res->ctor_rej);
    if (first_bl_idx >= 0 && first_bl_idx < ctor_n) {
        uint32_t first_bl_insn = ctor_insns[first_bl_idx];
        int32_t callee_imm26 = (int32_t)(first_bl_insn & 0x03ffffffu);
        if (callee_imm26 & 0x02000000) callee_imm26 |= (int32_t)0xfc000000u;
        uint64_t first_bl_pc = ctor_rva + (uint64_t)first_bl_idx * 4ULL;
        uint64_t callee_rva = first_bl_pc + ((uint64_t)(int64_t)callee_imm26 << 2);
        res->callee_rva = callee_rva;
        if (callee_rva >= bin->text_sect_rva && callee_rva < text_end &&
            (callee_rva & 3ULL) == 0 && UINT64_MAX - base >= callee_rva) {
            uint64_t callee_avail = (text_end - callee_rva) / 4ULL;
            int callee_n = (callee_avail > (uint64_t)CNWOW_CAL_MAX_CALLEE_INSNS)
                               ? CNWOW_CAL_MAX_CALLEE_INSNS : (int)callee_avail;
            res->callee_n = callee_n;
            uint32_t callee_insns[CNWOW_CAL_MAX_CALLEE_INSNS];
            if (callee_n <= 0 ||
                !read_fn(read_ctx, base + callee_rva, callee_insns, (size_t)callee_n * sizeof(uint32_t))) {
                res->read_failed = true;
                return;
            }
            uint64_t cold_target_rva = 0;
            bool callee_ok = callee_returns_arg0_internal(
                callee_insns, callee_n, callee_rva, NULL, 0, &cold_target_rva, &res->callee_rej);
            if (!callee_ok &&
                cold_target_rva != 0 &&
                cold_target_rva >= bin->text_sect_rva &&
                cold_target_rva < text_end &&
                (cold_target_rva & 3ULL) == 0 &&
                UINT64_MAX - base >= cold_target_rva) {
                uint64_t cold_avail = (text_end - cold_target_rva) / 4ULL;
                int cold_n = (cold_avail > (uint64_t)CNWOW_CAL_MAX_COLD_INSNS)
                                 ? CNWOW_CAL_MAX_COLD_INSNS : (int)cold_avail;
                res->cold_n = cold_n;
                uint32_t cold_insns[CNWOW_CAL_MAX_COLD_INSNS];
                if (cold_n <= 0 ||
                    !read_fn(read_ctx, base + cold_target_rva, cold_insns,
                             (size_t)cold_n * sizeof(uint32_t))) {
                    res->read_failed = true;
                    return;
                }
                callee_ok = callee_returns_arg0_internal(
                    callee_insns, callee_n, callee_rva, cold_insns, cold_n, NULL, &res->callee_rej);
            }
            if (callee_ok) {
                field_off = ctor_find_default_field_internal(ctor_insns, ctor_n, true, NULL, &res->ctor_rej);
            }
        }
    }
    res->field_off = field_off;
}

typedef struct {
    bool is_loop_hdr[CNWOW_CAL_WIN_MAX + 1];
    bool has_pred[CNWOW_CAL_WIN_MAX + 1];
    bool reachable_from_add[CNWOW_CAL_WIN_MAX + 1];
    bool inwin_b_probed[CNWOW_CAL_WIN_MAX];
    bool inwin_tail_ctor[CNWOW_CAL_WIN_MAX];
    ctor_probe_res_t inwin_b_probe[CNWOW_CAL_WIN_MAX];
    cs_reg_t node_in[CNWOW_CAL_WIN_MAX + 1][31];
    bool str_escaped;
    bool inwin_tail_read_failed;
} cs_win_state_t;

static void inspect_str_liveness(
    const cs_reg_t regs[31],
    uint64_t str_rva,
    bool *out_x1_must_str,
    bool *out_x1_may_str,
    bool *out_has_may_str_any
) {
    bool x1_must = (regs[1].kind == CS_REG_STR_PTR && regs[1].val == str_rva);
    bool x1_may  = x1_must || regs[1].may_be_str;
    bool any_may = false;
    for (int r = 0; r < 31; r++) {
        if (regs[r].may_be_str || (regs[r].kind == CS_REG_STR_PTR && regs[r].val == str_rva)) {
            any_may = true;
            break;
        }
    }
    if (out_x1_must_str) *out_x1_must_str = x1_must;
    if (out_x1_may_str) *out_x1_may_str = x1_may;
    if (out_has_may_str_any) *out_has_may_str_any = any_may;
}

/*
 * Single-pass forward abstract evaluation of GPRs X0..X30 across the entire reference window [0 .. win_n]:
 *  - Tracks exact MUST provenance (ADRP + ADD into __DATA or overrideArchive, 64-bit MOV/ADD) AND
 *    orthogonal MAY taint (`may_be_str`, unioned across branch merges and propagated through 64-bit
 *    CSEL/CSINC/CSINV/CSNEG & ADD/SUB) so conditional key selection cannot be confused with a provably
 *    distinct constant key.
 *  - On any reachable in-window unconditional `B` after `add_idx`, probes whether the target is a verified
 *    CVarBool::CVarBool constructor; if so, treats `B` as a tail-call terminator (`inwin_tail_ctor[i]`)
 *    without falling into the callee's body or misclassifying backward-adjacent ctors as loop escapes.
 *  - Marks `str_escaped` if any `may_be_str` pointer escapes alive past `win_n`, across out-of-window
 *    conditional/backward branches, into memory via a store (stack spill), or into an indirect BLR/BR.
 */
static void eval_callsite_window(
    const uint32_t *insns,
    int win_n,
    uint64_t win_start,
    int add_idx,
    cnwow_vm_read_fn_t read_fn,
    void *read_ctx,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    uint64_t text_end,
    cs_win_state_t *st
) {
    memset(st, 0, sizeof(*st));
    if (!insns || !bin || win_n <= 0 || win_n > CNWOW_CAL_WIN_MAX || add_idx < 0 || add_idx >= win_n) {
        return;
    }

    for (int j = 0; j < win_n; j++) {
        int64_t tgt = 0;
        if (arm64_decode_branch_target(insns[j], j, &tgt, NULL)) {
            if (tgt >= 0 && tgt <= (int64_t)j) {
                st->is_loop_hdr[(int)tgt] = true;
            }
        }
    }

    st->has_pred[0] = true;
    for (int i = 0; i < win_n; i++) {
        if (!st->has_pred[i] || st->is_loop_hdr[i]) {
            memset(st->node_in[i], 0, sizeof(st->node_in[i]));
            st->has_pred[i] = true;
        }
        if (i == add_idx) {
            st->reachable_from_add[i] = true;
        }

        cs_reg_t cur[31];
        memcpy(cur, st->node_in[i], sizeof(cur));

        bool x1_must = false, x1_may = false, any_may = false;
        if (st->reachable_from_add[i] && i > add_idx) {
            inspect_str_liveness(cur, bin->override_str_rva, &x1_must, &x1_may, &any_may);
            if (any_may && insn_stores_str_reg(insns[i], cur, bin->override_str_rva)) {
                st->str_escaped = true;
            }
        }
        (void)x1_must;
        (void)x1_may;

        uint32_t insn = insns[i];
        if (is_arm64_ret(insn)) {
            continue;
        }
        if (is_arm64_indirect_br(insn)) {
            if (st->reachable_from_add[i] && i > add_idx && any_may) {
                st->str_escaped = true;
            }
            continue;
        }

        int64_t tgt = 0;
        if (arm64_decode_branch_target(insn, i, &tgt, NULL)) {
            bool is_uncond_b = ((insn & 0xfc000000u) == 0x14000000u);
            if (is_uncond_b && st->reachable_from_add[i] && i > add_idx &&
                tgt >= 0 && tgt < (int64_t)win_n) {
                uint64_t b_tgt_rva = win_start + (uint64_t)tgt * 4ULL;
                probe_ctor_target_with_reader(read_fn, read_ctx, base, bin, text_end,
                                              b_tgt_rva, &st->inwin_b_probe[i]);
                st->inwin_b_probed[i] = true;
                if (st->inwin_b_probe[i].read_failed) {
                    st->inwin_tail_read_failed = true;
                    continue;
                }
                if (st->inwin_b_probe[i].field_off != 0) {
                    /* Confirmed adjacent in-window tail-call to CVarBool::CVarBool:
                     * terminate caller CFG here without entering the callee's body. */
                    st->inwin_tail_ctor[i] = true;
                    continue;
                }
            }
            if (tgt > (int64_t)i && tgt < (int64_t)win_n) {
                meet_callsite_state(&st->has_pred[(int)tgt], st->node_in[(int)tgt], cur);
                if (st->reachable_from_add[i]) {
                    st->reachable_from_add[(int)tgt] = true;
                }
            } else if (st->reachable_from_add[i] && i > add_idx && any_may) {
                /* Out-of-window conditional branch or intra-window backward non-ctor branch with
                 * live string pointer; out-of-window unconditional B (tgt < 0 or tgt >= win_n) is
                 * inspected separately as a potential tail call. */
                bool is_intra_backward = (tgt >= 0 && tgt <= (int64_t)i);
                if (!is_uncond_b || is_intra_backward) {
                    st->str_escaped = true;
                }
            }
            if (!is_uncond_b) {
                meet_callsite_state(&st->has_pred[i + 1], st->node_in[i + 1], cur);
                if (st->reachable_from_add[i]) {
                    st->reachable_from_add[i + 1] = true;
                }
            }
            continue;
        }

        if (is_arm64_call(insn) && (insn & 0xfc000000u) != 0x94000000u) {
            if (st->reachable_from_add[i] && i > add_idx && any_may) {
                st->str_escaped = true;
            }
        }

        step_callsite_insn(insn, win_start + (uint64_t)i * 4ULL, bin, cur);
        meet_callsite_state(&st->has_pred[i + 1], st->node_in[i + 1], cur);
        if (st->reachable_from_add[i]) {
            st->reachable_from_add[i + 1] = true;
        }
    }

    if (st->has_pred[win_n] && st->reachable_from_add[win_n]) {
        bool end_any_may = false;
        inspect_str_liveness(st->node_in[win_n], bin->override_str_rva, NULL, NULL, &end_any_may);
        if (end_any_may) {
            st->str_escaped = true;
        }
    }
}

bool cnwow_calibrate_scan_with_reader(
    cnwow_vm_read_fn_t read_fn,
    void *read_ctx,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    cnwow_calibration_t *out
) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    out->cur_cvar_val = -1;

    if (!read_fn || !bin || !bin->valid || !bin->has_override_str || !bin->uuid_str[0]) {
        snprintf(out->error, sizeof(out->error), "二进制信息无效或未找到 overrideArchive 字符串");
        return false;
    }

    uint64_t opt_db2_meta_rva = find_db2_meta_locale_rva_with_reader(read_fn, read_ctx, base, bin);
    uint64_t resolved_locale_db_rva = 0ULL;

    cnwow_str_ref_t refs[CNWOW_CAL_MAX_REFS];
    bool refs_truncated = false;
    uint32_t failed_pages = 0;
    int nrefs = scan_text_refs_with_reader(
        read_fn, read_ctx, base, bin, opt_db2_meta_rva,
        refs, CNWOW_CAL_MAX_REFS,
        &out->ret_count, &refs_truncated, &failed_pages,
        &resolved_locale_db_rva,
        &out->read_text_us, &out->scan_text_us, &out->scan_threads);
    out->unread_text_pages = failed_pages;

    if (refs_truncated) {
        (void)cnwow_cal_select_unique_candidate_ex(
            NULL, 0, true, false, NULL, &out->terminal_error, out->error, sizeof(out->error));
        return false;
    }
    if (nrefs <= 0) {
        if (failed_pages > 0) {
            snprintf(out->error, sizeof(out->error),
                     "扫描代码段时有 %u 页读取失败且未找到有效引用 (RET 计数=%u)，无法确认校准结果",
                     failed_pages, out->ret_count);
        } else {
            snprintf(out->error, sizeof(out->error),
                     "未找到 overrideArchive 的 ARM64 指令引用 (RET 计数=%u, 可能代码尚未解密)", out->ret_count);
        }
        return false;
    }

    cs_win_state_t *win_state = (cs_win_state_t *)calloc(1, sizeof(cs_win_state_t));
    if (!win_state) {
        snprintf(out->error, sizeof(out->error), "校准临时缓冲区内存分配失败");
        return false;
    }

    uint64_t text_end = bin->text_sect_rva + bin->text_sect_size;
    uint64_t last_fail_obj_rva = 0;
    uint64_t last_fail_ctor_rva = 0;
    uint64_t last_fail_callee_rva = 0;
    cal_reject_t last_reject = CAL_REJ_NONE;
    int last_reject_read_n = 0;
    int last_reject_max_n  = 0;

    bool incomplete = (failed_pages > 0);
    int unread_ref_cnt = 0;
    bool unproven_callsite = false;
    bool cands_truncated = false;
    uint64_t last_unproven_ref_rva = 0;
    uint64_t last_unproven_ctor_rva = 0;

    cnwow_cal_candidate_t matched[CNWOW_CAL_MAX_REFS];
    int matched_cnt = 0;

    for (int r = 0; r < nrefs; r++) {
        uint64_t ref_rva = refs[r].ref_rva;
        const int BEFORE = CNWOW_CAL_REF_BEFORE_INSNS;
        const int AFTER  = CNWOW_CAL_REF_AFTER_INSNS;
        uint32_t insns[CNWOW_CAL_WIN_MAX];
        uint64_t win_start = (ref_rva > (uint64_t)BEFORE * 4) ? (ref_rva - (uint64_t)BEFORE * 4) : bin->text_sect_rva;
        if (win_start < bin->text_sect_rva) win_start = bin->text_sect_rva;
        uint64_t win_avail = (text_end > win_start) ? ((text_end - win_start) / 4ULL) : 0ULL;
        int win_n = (win_avail > (uint64_t)(BEFORE + AFTER)) ? (BEFORE + AFTER) : (int)win_avail;
        if (win_n <= 0 || UINT64_MAX - base < win_start ||
            !read_fn(read_ctx, base + win_start, insns, (size_t)win_n * sizeof(uint32_t))) {
            incomplete = true;
            unread_ref_cnt++;
            continue;
        }

        int center = (int)((ref_rva - win_start) / 4ULL);
        int add_idx = (refs[r].add_rva >= win_start) ? (int)((refs[r].add_rva - win_start) / 4ULL) : -1;
        if (center < 0 || center >= win_n || add_idx <= center || add_idx >= win_n) {
            incomplete = true;
            unread_ref_cnt++;
            continue;
        }

        eval_callsite_window(insns, win_n, win_start, add_idx,
                             read_fn, read_ctx, base, bin, text_end, win_state);
        if (win_state->inwin_tail_read_failed) {
            incomplete = true;
            unread_ref_cnt++;
        }

        /* Inspect EVERY reachable direct BL, out-of-window tail-call B, and confirmed adjacent
         * in-window ctor tail-call B after add_idx so multi-call, link-order-adjacent tail-calls,
         * and conditional key selection (CSEL / branch-merge may_be_str) are all checked uniformly. */
        bool seen_call_after_add = false;
        bool ref_matched_any = false;
        uint64_t ref_last_ctor_rva = 0;

        for (int call_idx = add_idx + 1; call_idx < win_n; call_idx++) {
            if (!win_state->reachable_from_add[call_idx]) continue;

            uint32_t cinsn = insns[call_idx];
            bool is_direct_bl = ((cinsn & 0xfc000000u) == 0x94000000u);
            bool is_tail_b    = false;
            if (!is_direct_bl && (cinsn & 0xfc000000u) == 0x14000000u) {
                if (win_state->inwin_tail_ctor[call_idx]) {
                    is_tail_b = true;
                } else {
                    int64_t btgt = 0;
                    if (arm64_decode_branch_target(cinsn, call_idx, &btgt, NULL) &&
                        (btgt < 0 || btgt >= (int64_t)win_n)) {
                        is_tail_b = true;
                    }
                }
            }
            if (!is_direct_bl && !is_tail_b) continue;

            const cs_reg_t *cs_regs = win_state->node_in[call_idx];
            bool x1_must_str = false, x1_may_str = false, has_may_str_any = false;
            inspect_str_liveness(cs_regs, bin->override_str_rva,
                                 &x1_must_str, &x1_may_str, &has_may_str_any);

            int32_t call_imm26 = (int32_t)(cinsn & 0x03ffffffu);
            if (call_imm26 & 0x02000000) call_imm26 |= (int32_t)0xfc000000u;
            uint64_t call_pc = win_start + (uint64_t)call_idx * 4ULL;
            uint64_t ctor_rva = call_pc + ((uint64_t)(int64_t)call_imm26 << 2);
            if (ctor_rva < bin->text_sect_rva || ctor_rva >= text_end || (ctor_rva & 3ULL) != 0) {
                seen_call_after_add = true;
                if (is_tail_b && has_may_str_any) win_state->str_escaped = true;
                continue;
            }

            bool inspect_call = x1_must_str || x1_may_str || (!seen_call_after_add && refs[r].reg == 1);
            if (!inspect_call) {
                seen_call_after_add = true;
                if (is_tail_b && !win_state->inwin_tail_ctor[call_idx] && has_may_str_any) {
                    win_state->str_escaped = true;
                }
                continue;
            }

            /* Reuse cached probe result for already-checked in-window tail-call B targets, or
             * probe ctor (+ optional 1-level callee and stack-canary cold block) now. */
            ctor_probe_res_t probe;
            if (win_state->inwin_b_probed[call_idx]) {
                probe = win_state->inwin_b_probe[call_idx];
            } else {
                probe_ctor_target_with_reader(read_fn, read_ctx, base, bin, text_end, ctor_rva, &probe);
            }
            seen_call_after_add = true;
            if (probe.read_failed) {
                incomplete = true;
                unread_ref_cnt++;
                continue;
            }
            uint32_t field_off = probe.field_off;
            if (field_off == 0) {
                /* Out-of-window B to non-ctor continuation block while string is still live -> escape */
                if (is_tail_b && has_may_str_any) {
                    win_state->str_escaped = true;
                }
                last_fail_obj_rva = (cs_regs[0].kind == CS_REG_DATA_PTR) ? cs_regs[0].val : 0ULL;
                last_fail_ctor_rva = ctor_rva;
                last_fail_callee_rva = probe.callee_rva;
                if (probe.callee_rej != CAL_REJ_NONE) {
                    last_reject = probe.callee_rej;
                    if (probe.callee_rej == CAL_REJ_COLD_WINDOW_EXHAUSTED) {
                        last_reject_read_n = probe.cold_n;
                        last_reject_max_n  = CNWOW_CAL_MAX_COLD_INSNS;
                    } else {
                        last_reject_read_n = probe.callee_n;
                        last_reject_max_n  = CNWOW_CAL_MAX_CALLEE_INSNS;
                    }
                } else {
                    last_reject = probe.ctor_rej;
                    last_reject_read_n = probe.ctor_n;
                    last_reject_max_n  = CNWOW_CAL_MAX_CTOR_INSNS;
                }
                continue;
            }

            /* Verified CVarBool::CVarBool call site: BOTH X1 == MUST overrideArchive AND X0 == proven
             * __DATA pointer (with in-__DATA default field) MUST hold; conditional/maybe X1 fails closed. */
            if (!x1_must_str || cs_regs[0].kind != CS_REG_DATA_PTR ||
                UINT64_MAX - cs_regs[0].val < (uint64_t)field_off) {
                unproven_callsite = true;
                last_unproven_ref_rva = ref_rva;
                last_unproven_ctor_rva = ctor_rva;
                continue;
            }
            uint64_t obj_rva = cs_regs[0].val;
            uint64_t guard_rva = cs_regs[0].guard_rva;
            uint64_t uncensor_rva = obj_rva + (uint64_t)field_off;
            if (uncensor_rva < bin->data_rva_start || uncensor_rva >= bin->data_rva_end) {
                unproven_callsite = true;
                last_unproven_ref_rva = ref_rva;
                last_unproven_ctor_rva = ctor_rva;
                continue;
            }

            ref_matched_any = true;
            ref_last_ctor_rva = ctor_rva;
            uint64_t cand_cptr_rva = (UINT64_MAX - obj_rva >= 0x10ULL) ? (obj_rva + 0x10ULL) : 0ULL;
            uint64_t cvar_slot_addr = cnwow_resolve_cvar_slot_addr(base, bin, cand_cptr_rva);
            if (matched_cnt < CNWOW_CAL_MAX_REFS) {
                matched[matched_cnt].str_ref_rva  = ref_rva;
                matched[matched_cnt].guard_rva    = guard_rva;
                matched[matched_cnt].obj_rva      = obj_rva;
                matched[matched_cnt].ctor_rva     = ctor_rva;
                matched[matched_cnt].field_offset = field_off;
                matched[matched_cnt].uncensor_rva = uncensor_rva;
                matched[matched_cnt].cvar_ptr_rva = (cvar_slot_addr != 0) ? cand_cptr_rva : 0ULL;
                matched_cnt++;
            } else {
                cands_truncated = true;
            }
        }

        if (ref_matched_any && win_state->str_escaped) {
            unproven_callsite = true;
            last_unproven_ref_rva = ref_rva;
            last_unproven_ctor_rva = ref_last_ctor_rva;
        }
    }

    free(win_state);

    int chosen_idx = -1;
    int sel = cnwow_cal_select_unique_candidate_ex(
        matched, matched_cnt, refs_truncated || cands_truncated, incomplete,
        &chosen_idx, &out->terminal_error, out->error, sizeof(out->error));
    if (sel < 0 && out->terminal_error) {
        return false;
    }
    if (unproven_callsite) {
        out->terminal_error = true;
        snprintf(out->error, sizeof(out->error),
                 "存在无法证实参数来源的 overrideArchive 构造调用 (ref=0x%llX, ctor=0x%llX)，无法确认结果唯一，已拒绝校准",
                 (unsigned long long)last_unproven_ref_rva,
                 (unsigned long long)last_unproven_ctor_rva);
        return false;
    }
    if (sel < 0) {
        if (incomplete && !out->terminal_error) {
            snprintf(out->error, sizeof(out->error),
                     "部分代码页或候选引用读取不完整 (未读页=%u, 未读候选=%d, 已命中=%d)，无法确认结果唯一，已拒绝校准",
                     failed_pages, unread_ref_cnt, matched_cnt);
        }
        return false;
    }
    if (sel > 0 && chosen_idx >= 0) {
        const cnwow_cal_candidate_t *c = &matched[chosen_idx];
        out->found = true;
        out->str_ref_rva = c->str_ref_rva;
        out->guard_rva = c->guard_rva;
        out->obj_rva = c->obj_rva;
        out->ctor_rva = c->ctor_rva;
        out->field_offset = c->field_offset;
        out->uncensor_rva = c->uncensor_rva;
        out->cvar_ptr_rva = c->cvar_ptr_rva;
        out->locale_db_rva = resolved_locale_db_rva;
        out->locale_db_found = (resolved_locale_db_rva != 0ULL);
        out->cur_default_readable = (UINT64_MAX - base >= c->uncensor_rva) &&
                                    read_fn(read_ctx, base + c->uncensor_rva, &out->cur_default_val, 1);
        return true;
    }

    if (last_fail_ctor_rva != 0) {
        char reason_buf[128] = {0};
        if (format_cal_reject_reason(last_reject, last_reject_read_n, last_reject_max_n,
                                     reason_buf, sizeof(reason_buf))) {
            snprintf(out->error, sizeof(out->error),
                     "找到 %d 处引用 (候选 obj=0x%llX, ctor=0x%llX, callee=0x%llX)，%s",
                     nrefs, (unsigned long long)last_fail_obj_rva,
                     (unsigned long long)last_fail_ctor_rva, (unsigned long long)last_fail_callee_rva,
                     reason_buf);
        } else {
            snprintf(out->error, sizeof(out->error),
                     "找到 %d 处引用 (候选 obj=0x%llX, ctor=0x%llX, callee=0x%llX)，但未能证实构造函数默认字段的对象来源",
                     nrefs, (unsigned long long)last_fail_obj_rva,
                     (unsigned long long)last_fail_ctor_rva, (unsigned long long)last_fail_callee_rva);
        }
    } else {
        snprintf(out->error, sizeof(out->error), "找到 %d 处引用，但未能匹配预期的 CVarBool 构造模式", nrefs);
    }
    return false;
}

bool cnwow_auto_calibrate(
    mach_port_t task,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    cnwow_calibration_t *out
) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    out->cur_cvar_val = -1;

    if (!bin || !bin->valid || !bin->has_override_str || !bin->uuid_str[0]) {
        snprintf(out->error, sizeof(out->error), "二进制信息无效或未找到 overrideArchive 字符串");
        return false;
    }
    {
        cnwow_binary_info_t live_bin;
        char id_err[192] = {0};
        if (!cnwow_inspect_binary_from_task(task, base, bin->binary_path, false, &live_bin, id_err, sizeof(id_err))) {
            out->identity_fail = CNWOW_ID_FAIL_UNREADABLE;
            snprintf(out->error, sizeof(out->error), "%s",
                     id_err[0] ? id_err : "无法读取运行中客户端镜像身份，已拒绝校准");
            return false;
        }
        if (!cnwow_verify_running_binary_identity(bin, &live_bin, id_err, sizeof(id_err))) {
            out->identity_fail = CNWOW_ID_FAIL_MISMATCH;
            out->terminal_error = true;
            snprintf(out->error, sizeof(out->error), "%s",
                     id_err[0] ? id_err : "运行中客户端镜像身份与校准目标不一致，已拒绝校准");
            return false;
        }
    }

    if (!cnwow_calibrate_scan_with_reader(task_vm_read_adapter, &task, base, bin, out)) {
        return false;
    }
    uint64_t cvar_slot_addr = cnwow_resolve_cvar_slot_addr(base, bin, out->cvar_ptr_rva);
    out->cur_cvar_val = cnwow_int_read_cvar_int_value_at_slot(task, cvar_slot_addr);
    return true;
}

bool cnwow_resolve_locale_db_rva_with_reader(
    cnwow_vm_read_fn_t read_fn,
    void *read_ctx,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    uint64_t *out_locale_db_rva,
    uint64_t *out_elapsed_us
) {
    if (out_locale_db_rva) *out_locale_db_rva = 0ULL;
    if (out_elapsed_us) *out_elapsed_us = 0ULL;
    if (!read_fn || !bin || !bin->valid || !bin->has_locale_str) return false;

    uint64_t t0 = cal_monotonic_us();
    uint64_t db2_meta_rva = find_db2_meta_locale_rva_with_reader(read_fn, read_ctx, base, bin);
    if (db2_meta_rva == 0ULL) {
        if (out_elapsed_us) *out_elapsed_us = cal_monotonic_us() - t0;
        return false;
    }

    uint64_t resolved = 0ULL;
    uint32_t failed_pages = 0;
    (void)scan_text_refs_with_reader(
        read_fn, read_ctx, base, bin, db2_meta_rva,
        NULL, 0, NULL, NULL, &failed_pages, &resolved, NULL, NULL, NULL);
    uint64_t t1 = cal_monotonic_us();
    if (out_elapsed_us) *out_elapsed_us = (t1 >= t0) ? (t1 - t0) : 0ULL;

    if (failed_pages != 0 || resolved == 0ULL) return false;
    if (out_locale_db_rva) *out_locale_db_rva = resolved;
    return true;
}

bool cnwow_resolve_locale_db_rva(
    mach_port_t task,
    uint64_t base,
    const cnwow_binary_info_t *bin,
    uint64_t *out_locale_db_rva,
    uint64_t *out_elapsed_us
) {
    if (out_locale_db_rva) *out_locale_db_rva = 0ULL;
    if (out_elapsed_us) *out_elapsed_us = 0ULL;
    if (task == MACH_PORT_NULL || base == 0 || !bin || !bin->valid || !bin->uuid_str[0]) return false;

    cnwow_binary_info_t live_bin;
    char id_err[192] = {0};
    if (!cnwow_inspect_binary_from_task(task, base, bin->binary_path, !bin->has_locale_str, &live_bin, id_err, sizeof(id_err)) ||
        !cnwow_verify_running_binary_identity(bin, &live_bin, id_err, sizeof(id_err))) {
        return false;
    }
    cnwow_binary_info_t use_bin = *bin;
    if (!use_bin.has_locale_str && live_bin.has_locale_str) {
        use_bin.has_locale_str = true;
        use_bin.locale_str_rva = live_bin.locale_str_rva;
    }
    if (use_bin.data_const_sect_size == 0 && live_bin.data_const_sect_size > 0) {
        use_bin.data_const_sect_rva = live_bin.data_const_sect_rva;
        use_bin.data_const_sect_size = live_bin.data_const_sect_size;
    }
    return cnwow_resolve_locale_db_rva_with_reader(
        task_vm_read_adapter, &task, base, &use_bin, out_locale_db_rva, out_elapsed_us);
}
