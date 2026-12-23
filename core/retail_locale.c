#include "core_internal.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <mach/mach_vm.h>

/*
 * core/retail_locale.c — Pure macOS-Native Retail (_retail_) 12.0 Loading Screen Engine
 *
 * Strictly zero full-heap scanning, zero NEON, zero mach_vm_region, zero mach_vm_remap:
 *   1. Starts from the statically anchored __DATA global singleton `g_LocaleDB` (base + locale_db_rva).
 *   2. Performs an R13-hardened bounded offset-agnostic pointer walk (depth=1, budget=64, ~18 KB / ~18 us).
 *   3. Verifies the exact 3x0x28 Locale.db2 common_data open-addressed hash-table descriptor array
 *      (load_factor 0.75f, bucket capacities, empty-slot counts, key-6 ClientDisplayExpansion in 0..11,
 *      plus sibling columns B2=(16,1)+(9,1) and B3=(8,4)+(6,5)).
 *   4. Surgically writes 4-byte target expansion (11 = 12.0 Midnight) only when cur_val != target.
 */

#define RETAIL_MAX_EXPANSION 11u

static const uint8_t PAIR_65[8]  = { 0x06,0,0,0, 0x05,0,0,0 };
static const uint8_t PAIR_84[8]  = { 0x08,0,0,0, 0x04,0,0,0 };
static const uint8_t PAIR_91[8]  = { 0x09,0,0,0, 0x01,0,0,0 };
static const uint8_t PAIR_161[8] = { 0x10,0,0,0, 0x01,0,0,0 };
#define EMPTY_KEY   0xfffffffeu
#define DELETED_KEY 0xffffffffu

static uint64_t retail_monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static uint64_t retail_elapsed_us(uint64_t t0) {
    uint64_t t1 = retail_monotonic_us();
    return (t1 >= t0) ? (t1 - t0) : 0ULL;
}

static bool retail_task_read_adapter(void *ctx, uint64_t addr, void *buf, size_t len) {
    if (!ctx) return false;
    return cnwow_vm_read(*(const mach_port_t *)ctx, addr, buf, len);
}

static cnwow_vm_boundary_t retail_task_boundary_adapter(void *ctx, uint64_t next_page_addr) {
    if (!ctx) return CNWOW_VM_BOUNDARY_UNKNOWN;
    return cnwow_vm_query_page_boundary(*(const mach_port_t *)ctx, next_page_addr);
}

/* Slots may be unaligned. Only the key identifies an unused slot. */
static inline uint32_t slot_word(const uint8_t *p) {
    uint32_t word;
    memcpy(&word, p, sizeof(word));
    return word;
}

static inline bool is_valid_map_cap(uint64_t cap) {
    return (cap == 8ULL || cap == 16ULL || cap == 32ULL || cap == 64ULL);
}

static bool read_checked_map(cnwow_vm_read_fn_t read_fn, void *ctx, uint64_t ptr,
                             uint8_t *buckets, size_t cap, size_t count, unsigned column,
                             bool *nonzero_tail, cnwow_retail_bfs_result_t *stats) {
    stats->vm_read_calls++;
    if (!read_fn(ctx, ptr, buckets, cap * 8u)) {
        stats->vm_read_failures++;
        stats->dependent_read_failures++;
        stats->checks.read_errors[column]++;
        return false;
    }
    stats->bytes_read += cap * 8u;
    size_t empty = 0;
    for (size_t i = 0; i < cap; i++) {
        const uint8_t *slot = buckets + i * 8u;
        uint32_t key = slot_word(slot);
        if (key == DELETED_KEY) {
            stats->checks.reserved[column]++;
            return false;
        }
        if (key == EMPTY_KEY) {
            empty++;
            /* Diagnostics only. Never interpret this value as a record. */
            if (slot_word(slot + 4) != 0) *nonzero_tail = true;
        }
    }
    if (empty != cap - count) {
        stats->checks.bad_counts[column]++;
        return false;
    }
    return true;
}

static bool map_has_slot_pair(const uint8_t *buckets, size_t cap, const uint8_t pair[8]) {
    for (size_t i = 0; i < cap; i++) {
        if (memcmp(buckets + i * 8u, pair, 8) == 0) return true;
    }
    return false;
}

static bool verify_retail_desc_with_reader(
    cnwow_vm_read_fn_t read_fn,
    void *read_ctx,
    const uint8_t *buf,
    size_t size,
    uint64_t buf_va,
    size_t p,
    uint64_t *out_val_addr,
    uint64_t *out_desc_addr,
    uint32_t *out_cur_val,
    cnwow_retail_bfs_result_t *stats
) {
    if (!read_fn || !stats || p + 0x70u > size) return false;

    uint32_t lf0 = 0, lf1 = 0, lf2 = 0;
    memcpy(&lf0, buf + p + 0x00u, 4);
    if (lf0 != 0x3f400000u) return false;
    memcpy(&lf1, buf + p + 0x28u, 4);
    if (lf1 != 0x3f400000u) return false;
    memcpy(&lf2, buf + p + 0x50u, 4);
    if (lf2 != 0x3f400000u) return false;

    uint64_t cap0 = 0, ptr0 = 0, cnt0 = 0;
    uint64_t cap1 = 0, ptr1 = 0, cnt1 = 0;
    uint64_t cap2 = 0, ptr2 = 0, cnt2 = 0;
    memcpy(&cap0, buf + p + 0x08u, 8);
    memcpy(&ptr0, buf + p + 0x10u, 8);
    memcpy(&cnt0, buf + p + 0x18u, 8);
    memcpy(&cap1, buf + p + 0x30u, 8);
    memcpy(&ptr1, buf + p + 0x38u, 8);
    memcpy(&cnt1, buf + p + 0x40u, 8);
    memcpy(&cap2, buf + p + 0x58u, 8);
    memcpy(&ptr2, buf + p + 0x60u, 8);
    memcpy(&cnt2, buf + p + 0x68u, 8);

    if (!is_valid_map_cap(cap0) || !is_valid_map_cap(cap1) || !is_valid_map_cap(cap2)) return false;
    if (cnt0 < 1ULL || cnt0 > cap0 || cnt1 < 2ULL || cnt1 > cap1 || cnt2 < 2ULL || cnt2 > cap2) return false;
    if (!cnwow_int_is_valid_user_ptr(ptr0) || !cnwow_int_is_valid_user_ptr(ptr1) || !cnwow_int_is_valid_user_ptr(ptr2)) return false;
    if (ptr0 == ptr1 || ptr0 == ptr2 || ptr1 == ptr2) return false;

    stats->checks.candidates++;
    bool nonzero_tail = false;
    uint8_t buckets[64 * 8];
    if (!read_checked_map(read_fn, read_ctx, ptr0, buckets, cap0, cnt0, 0, &nonzero_tail, stats))
        return false;

    int hit_slot = -1;
    uint32_t cur = 0;
    for (size_t s = 0; s < cap0; s++) {
        const uint8_t *slot = buckets + s * 8u;
        if (slot_word(slot) != 6u) continue;
        cur = slot_word(slot + 4);
        if (hit_slot >= 0 || cur > RETAIL_MAX_EXPANSION) {
            stats->checks.bad_records[0]++;
            return false;
        }
        hit_slot = (int)s;
    }
    if (hit_slot < 0) {
        stats->checks.bad_records[0]++;
        return false;
    }

    if (!read_checked_map(read_fn, read_ctx, ptr1, buckets, cap1, cnt1, 1, &nonzero_tail, stats))
        return false;
    if (!map_has_slot_pair(buckets, cap1, PAIR_161) || !map_has_slot_pair(buckets, cap1, PAIR_91)) {
        stats->checks.bad_records[1]++;
        return false;
    }
    if (!read_checked_map(read_fn, read_ctx, ptr2, buckets, cap2, cnt2, 2, &nonzero_tail, stats))
        return false;
    if (!map_has_slot_pair(buckets, cap2, PAIR_84) || !map_has_slot_pair(buckets, cap2, PAIR_65)) {
        stats->checks.bad_records[2]++;
        return false;
    }

    if (nonzero_tail) stats->checks.nonzero_tail_matches++;
    if (out_val_addr) *out_val_addr = ptr0 + (uint64_t)hit_slot * 8ULL + 4ULL;
    if (out_desc_addr) *out_desc_addr = buf_va + (uint64_t)p;
    if (out_cur_val) *out_cur_val = cur;
    return true;
}

static void record_bfs_hit(cnwow_retail_bfs_result_t *out, const cnwow_retail_bfs_hit_t *h) {
    if (!out || !h || h->val_addr == 0) return;
    for (int i = 0; i < out->count; i++) {
        if (out->items[i].val_addr == h->val_addr) {
            if ((h->desc_addr != 0 && out->items[i].desc_addr != 0 && out->items[i].desc_addr != h->desc_addr) ||
                out->items[i].cur_val != h->cur_val) {
                out->same_addr_conflict = true;
            }
            return;
        }
    }
    if (out->count >= CNWOW_RETAIL_BFS_MAX_HITS) {
        out->capacity_overflow = true;
        return;
    }
    out->items[out->count++] = *h;
}

typedef struct {
    uint64_t addr;
    int depth;
    uint64_t hops[4];
    uint32_t hop_offs[4];
} retail_bfs_node_t;

void cnwow_retail_bfs_walk_with_boundary(
    cnwow_vm_read_fn_t read_fn,
    cnwow_vm_boundary_fn_t boundary_fn,
    void *read_ctx,
    uint64_t root_addr,
    int max_depth,
    int max_nodes,
    size_t node_read_bytes,
    cnwow_retail_bfs_result_t *out
) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    uint64_t t0 = retail_monotonic_us();

    if (!read_fn || !cnwow_int_is_valid_user_ptr(root_addr) || max_depth < 0 || max_nodes <= 0) {
        out->capture_gap = true;
        uint64_t t1 = retail_monotonic_us();
        out->elapsed_us = (t1 >= t0) ? (t1 - t0) : 0ULL;
        return;
    }
    if (max_nodes > 4096) max_nodes = 4096;
    if (node_read_bytes < 0x100u) node_read_bytes = 0x100u;
    if (node_read_bytes > 4096u) node_read_bytes = 4096u;

    retail_bfs_node_t *q = (retail_bfs_node_t *)calloc((size_t)(max_nodes + 16), sizeof(*q));
    uint64_t *visited = (uint64_t *)calloc((size_t)(max_nodes + 16), sizeof(*visited));
    uint8_t *buf = (uint8_t *)malloc(node_read_bytes);
    if (!q || !visited || !buf) {
        free(q);
        free(visited);
        free(buf);
        out->capture_gap = true;
        uint64_t t1 = retail_monotonic_us();
        out->elapsed_us = (t1 >= t0) ? (t1 - t0) : 0ULL;
        return;
    }

    int qhead = 0, qtail = 0, nvis = 0;
    visited[nvis++] = root_addr;
    q[qtail].addr = root_addr;
    q[qtail].depth = 0;
    q[qtail].hops[0] = root_addr;
    qtail++;

    while (qhead < qtail) {
        retail_bfs_node_t cur = q[qhead++];
        size_t rlen = node_read_bytes;
        bool read_ok = false;
        bool verified_page_end_clamp = false;
        out->vm_read_calls++;
        if (read_fn(read_ctx, cur.addr, buf, rlen)) {
            read_ok = true;
        } else {
            out->vm_read_failures++;
            /* First clamp to exact remaining bytes in the current vm_page_size page so heap objects
             * allocated 8..1023B before an unmapped guard page are read completely up to the exact
             * VM page boundary without over-truncating 264..511B objects to 256B (0x100). */
            uint64_t page_sz = (uint64_t)vm_page_size;
            if (page_sz == 0) page_sz = 16384ULL;
            uint64_t page_rem = page_sz - (cur.addr & (page_sz - 1ULL));
            if (page_rem >= 8ULL && page_rem < (uint64_t)node_read_bytes) {
                rlen = (size_t)page_rem;
                out->vm_read_calls++;
                if (read_fn(read_ctx, cur.addr, buf, rlen)) {
                    read_ok = true;
                    /* R57: Independently query the kernel VM map for cur.addr + page_rem rather
                     * than re-probing with boolean read_fn (whose `false` conflates transient read
                     * failures on a mapped page with a genuine unmapped/PROT_NONE page boundary).
                     * Without an independent UNMAPPED proof (including boundary_fn == NULL), fail
                     * closed so child_short_reads++ blocks premature completeness confirmation. */
                    if (cur.depth > 0 && boundary_fn != NULL && UINT64_MAX - cur.addr >= page_rem) {
                        if (boundary_fn(read_ctx, cur.addr + page_rem) == CNWOW_VM_BOUNDARY_UNMAPPED) {
                            verified_page_end_clamp = true;
                        }
                    }
                } else {
                    out->vm_read_failures++;
                }
            }
            if (!read_ok) {
                rlen = node_read_bytes / 2u;
                while (rlen >= 0x70u) {
                    out->vm_read_calls++;
                    if (read_fn(read_ctx, cur.addr, buf, rlen)) {
                        read_ok = true;
                        break;
                    }
                    out->vm_read_failures++;
                    rlen /= 2u;
                }
            }
        }
        if (!read_ok) {
            if (cur.depth == 0) out->capture_gap = true;
            else out->child_read_failures++;
            continue;
        }
        if (rlen < node_read_bytes) {
            if (cur.depth == 0) {
                out->root_short_read = true;
            } else if (verified_page_end_clamp) {
                out->child_page_end_clamps++;
            } else {
                out->child_short_reads++;
            }
        }
        out->nodes_visited++;
        out->bytes_read += (uint64_t)rlen;

        for (size_t off = 0; off + 0x70u <= rlen; off += 4u) {
            uint64_t vaddr = 0, daddr = 0;
            uint32_t cval = 0;
            if (verify_retail_desc_with_reader(read_fn, read_ctx, buf, rlen, cur.addr, off,
                                               &vaddr, &daddr, &cval, out)) {
                cnwow_retail_bfs_hit_t hit;
                memset(&hit, 0, sizeof(hit));
                hit.val_addr = vaddr;
                hit.desc_addr = daddr;
                hit.cur_val = cval;
                hit.depth = cur.depth;
                memcpy(hit.hops, cur.hops, sizeof(hit.hops));
                memcpy(hit.hop_offs, cur.hop_offs, sizeof(hit.hop_offs));
                hit.hop_offs[cur.depth < 4 ? cur.depth : 3] = (uint32_t)off;
                record_bfs_hit(out, &hit);
            }
        }

        if (cur.depth >= max_depth) continue;
        for (size_t off = 0; off + 8u <= rlen; off += 8u) {
            uint64_t ptr = 0;
            memcpy(&ptr, buf + off, 8u);
            if (!cnwow_int_is_valid_user_ptr(ptr)) continue;
            bool dup = false;
            for (int v = 0; v < nvis; v++) {
                if (visited[v] == ptr) { dup = true; break; }
            }
            if (dup) continue;
            if (nvis >= max_nodes) {
                out->node_budget_truncated = true;
                continue;
            }
            visited[nvis++] = ptr;
            retail_bfs_node_t nxt = cur;
            nxt.addr = ptr;
            nxt.depth = cur.depth + 1;
            if (nxt.depth < 4) {
                nxt.hops[nxt.depth] = ptr;
                nxt.hop_offs[cur.depth] = (uint32_t)off;
            }
            q[qtail++] = nxt;
        }
    }

    free(q);
    free(visited);
    free(buf);
    uint64_t t1 = retail_monotonic_us();
    out->elapsed_us = (t1 >= t0) ? (t1 - t0) : 0ULL;
}

void cnwow_retail_bfs_walk_with_reader(
    cnwow_vm_read_fn_t read_fn,
    void *read_ctx,
    uint64_t root_addr,
    int max_depth,
    int max_nodes,
    size_t node_read_bytes,
    cnwow_retail_bfs_result_t *out
) {
    /* R57 fail-closed: boolean-only reader cannot prove unmapped VM page boundaries. */
    cnwow_retail_bfs_walk_with_boundary(
        read_fn, NULL, read_ctx, root_addr, max_depth, max_nodes, node_read_bytes, out);
}

bool cnwow_retail_bfs_scan_task(
    mach_port_t task,
    uint64_t base,
    uint64_t locale_db_rva,
    int max_depth,
    int max_nodes,
    cnwow_retail_bfs_result_t *out
) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (task == MACH_PORT_NULL || base == 0 || locale_db_rva == 0 || UINT64_MAX - base < locale_db_rva) {
        out->capture_gap = true;
        return false;
    }
    cnwow_retail_bfs_walk_with_boundary(
        retail_task_read_adapter, retail_task_boundary_adapter, &task, base + locale_db_rva,
        max_depth, max_nodes, 1024u, out);
    return !out->capture_gap;
}

int cnwow_patch_retail_locale_direct_ex(
    pid_t pid,
    uint64_t expected_start_us,
    const cnwow_binary_info_t *bin,
    uint64_t locale_db_rva,
    int target_expansion,
    cnwow_retail_direct_t *out
) {
    cnwow_retail_direct_t local;
    if (!out) out = &local;
    memset(out, 0, sizeof(*out));
    uint64_t t0 = retail_monotonic_us();

    if (target_expansion < 0 || (uint32_t)target_expansion > RETAIL_MAX_EXPANSION ||
        !bin || !bin->valid || !bin->uuid_str[0] ||
        locale_db_rva == 0 || (locale_db_rva & 7ULL) != 0 ||
        locale_db_rva < bin->data_rva_start ||
        bin->data_rva_end < bin->data_rva_start ||
        bin->data_rva_end - bin->data_rva_start < 8ULL ||
        locale_db_rva > bin->data_rva_end - 8ULL) {
        out->capture_gap = true;
        out->elapsed_us = retail_elapsed_us(t0);
        return 0;
    }

    if (expected_start_us != 0 && !cnwow_verify_proc_start_us(pid, expected_start_us)) {
        out->capture_gap = true;
        out->elapsed_us = retail_elapsed_us(t0);
        return 0;
    }

    mach_port_t task = MACH_PORT_NULL;
    if (cnwow_attach_task(pid, &task) != KERN_SUCCESS || task == MACH_PORT_NULL) {
        out->capture_gap = true;
        out->elapsed_us = retail_elapsed_us(t0);
        return 0;
    }
    if (expected_start_us != 0 && !cnwow_verify_proc_start_us(pid, expected_start_us)) {
        mach_port_deallocate(mach_task_self(), task);
        out->capture_gap = true;
        out->elapsed_us = retail_elapsed_us(t0);
        return 0;
    }

    uint64_t base = 0;
    char method[32] = {0};
    if (!cnwow_get_main_base(task, &base, method, sizeof(method)) || base == 0 ||
        UINT64_MAX - base < locale_db_rva) {
        mach_port_deallocate(mach_task_self(), task);
        out->capture_gap = true;
        out->elapsed_us = retail_elapsed_us(t0);
        return 0;
    }

    /* Fail-closed running Mach-O UUID & segment verification before touching any memory */
    cnwow_binary_info_t live_bin;
    char id_err[192] = {0};
    if (!cnwow_inspect_binary_from_task(task, base, bin->binary_path, false, &live_bin, id_err, sizeof(id_err)) ||
        !cnwow_verify_running_binary_identity(bin, &live_bin, id_err, sizeof(id_err))) {
        mach_port_deallocate(mach_task_self(), task);
        out->capture_gap = true;
        out->elapsed_us = retail_elapsed_us(t0);
        return 0;
    }

    cnwow_retail_bfs_result_t bfs;
    cnwow_retail_bfs_walk_with_boundary(
        retail_task_read_adapter, retail_task_boundary_adapter, &task, base + locale_db_rva,
        CNWOW_RETAIL_BFS_DEPTH, CNWOW_RETAIL_BFS_BUDGET, 1024u, &bfs);

    out->nodes_visited = bfs.nodes_visited;
    out->bytes_read = bfs.bytes_read;
    out->capture_gap = bfs.capture_gap;
    out->truncated = (bfs.capacity_overflow || bfs.node_budget_truncated);
    out->conflict = bfs.same_addr_conflict;
    out->root_short_read = bfs.root_short_read;
    out->dependent_read_failed = (bfs.dependent_read_failures > 0);
    out->child_read_failures = bfs.child_read_failures;
    out->child_short_reads = bfs.child_short_reads;
    out->child_page_end_clamps = bfs.child_page_end_clamps;
    out->checks = bfs.checks;
    out->matched = bfs.count;
    out->hit_count = (bfs.count <= CNWOW_RETAIL_BFS_MAX_HITS) ? bfs.count : CNWOW_RETAIL_BFS_MAX_HITS;
    for (int i = 0; i < out->hit_count; i++) {
        out->hits[i].val_addr = bfs.items[i].val_addr;
        out->hits[i].desc_addr = bfs.items[i].desc_addr;
        out->hits[i].cur_val = bfs.items[i].cur_val;
    }

    /* Fail-closed on root capture gap or same-address content conflict: zero writes.
     * Note: truncation blocks final confirmation in result_verifier (separate layer from write gating). */
    if (!bfs.capture_gap && !bfs.same_addr_conflict) {
        uint32_t want = (uint32_t)target_expansion;
        for (int i = 0; i < bfs.count; i++) {
            if (bfs.items[i].cur_val == want) {
                out->already_target++;
            } else {
                kern_return_t wkr = mach_vm_write(
                    task,
                    (mach_vm_address_t)bfs.items[i].val_addr,
                    (vm_offset_t)(uintptr_t)&want,
                    sizeof(want)
                );
                if (wkr == KERN_SUCCESS) {
                    out->patched++;
                } else {
                    out->write_failed++;
                }
            }
        }
    }

    mach_port_deallocate(mach_task_self(), task);
    uint64_t t1 = retail_monotonic_us();
    out->elapsed_us = (t1 >= t0) ? (t1 - t0) : 0ULL;
    return out->patched;
}
