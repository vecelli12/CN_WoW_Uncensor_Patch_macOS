#include "helper_internal.h"

#include <string.h>

/* ---- R6 / Q5 / R13 Pure Implementation-Agnostic Verification & Set-Diff Primitives ---- */
void rv_hit_set_init(rv_hit_set_t *s, uint64_t generation) {
    if (!s) return;
    memset(s, 0, sizeof(*s));
    s->generation = generation;
}

void rv_hit_set_add(rv_hit_set_t *s, uint64_t val_addr, uint64_t desc_addr, uint32_t cur_val) {
    if (!s || val_addr == 0) return;
    for (int i = 0; i < s->count; i++) {
        if (s->items[i].val_addr == val_addr) {
            if ((desc_addr != 0 && s->items[i].desc_addr != 0 && s->items[i].desc_addr != desc_addr) ||
                s->items[i].cur_val != cur_val) {
                s->same_addr_conflict = true;
            } else if (desc_addr != 0 && s->items[i].desc_addr == 0) {
                s->items[i].desc_addr = desc_addr;
            }
            return;
        }
    }
    if (s->count >= RV_MAX_HITS) {
        s->capacity_overflow = true;
        return;
    }
    s->items[s->count].val_addr = val_addr;
    s->items[s->count].desc_addr = desc_addr;
    s->items[s->count].cur_val = cur_val;
    s->count++;
}

void rv_compare_sets(const rv_hit_set_t *ref, const rv_hit_set_t *cand, rv_diff_result_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ref || !cand) {
        out->any_overflow_or_gap = true;
        out->verdict = RV_DIFF_UNDECIDED;
        return;
    }
    out->generation_mismatch = (ref->generation != cand->generation);
    out->any_overflow_or_gap = (ref->capacity_overflow || cand->capacity_overflow ||
                                ref->node_budget_truncated || cand->node_budget_truncated ||
                                ref->capture_gap || cand->capture_gap);

    for (int i = 0; i < ref->count; i++) {
        bool matched = false;
        for (int j = 0; j < cand->count; j++) {
            if (cand->items[j].val_addr == ref->items[i].val_addr) {
                matched = true;
                out->intersection++;
                if (cand->items[j].cur_val != ref->items[i].cur_val ||
                    cand->items[j].desc_addr != ref->items[i].desc_addr) {
                    out->content_mismatch++;
                }
                break;
            }
        }
        if (!matched) out->ref_only++;
    }
    for (int j = 0; j < cand->count; j++) {
        bool matched = false;
        for (int i = 0; i < ref->count; i++) {
            if (ref->items[i].val_addr == cand->items[j].val_addr) {
                matched = true;
                break;
            }
        }
        if (!matched) out->cand_only++;
    }

    if (out->generation_mismatch) {
        out->verdict = RV_DIFF_GEN_CONFLICT;
    } else if (out->any_overflow_or_gap) {
        out->verdict = RV_DIFF_UNDECIDED;
    } else if (ref->same_addr_conflict || cand->same_addr_conflict || out->content_mismatch > 0) {
        out->verdict = RV_DIFF_CONTENT_CONFLICT;
    } else if (out->ref_only > 0 || out->cand_only > 0) {
        out->verdict = RV_DIFF_MISMATCH;
    } else if (ref->count == 0 && cand->count == 0) {
        out->verdict = RV_DIFF_BOTH_EMPTY_UNPROVEN;
    } else {
        out->verdict = RV_DIFF_EXACT_MATCH;
    }
}

void rv_evaluate_contract(const rv_contract_input_t *in, rv_contract_output_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!in || !in->session_valid || in->any_conflict) {
        out->coverage = RV_COV_CONFLICT;
        out->stability = in && in->prior_confirmed ? RV_STAB_INVALIDATED : RV_STAB_UNCHECKED;
        out->allow_fallback_to_legacy = false;
        out->allow_stop_waiting = false;
        out->stop_immediately = true;
        return;
    }
    if (!in->sample_complete) {
        out->coverage = RV_COV_UNDECIDED;
        out->stability = in->content_or_gen_changed ? RV_STAB_INVALIDATED : RV_STAB_PENDING;
        out->allow_fallback_to_legacy = true;
        out->allow_stop_waiting = false;
        return;
    }
    if (in->expected_set_closed && in->cand_equals_expected) {
        out->coverage = RV_COV_COMPLETE;
    } else if (in->partial_subset_seen) {
        out->coverage = RV_COV_PARTIAL;
    } else {
        out->coverage = RV_COV_UNKNOWN;
    }

    if (in->content_or_gen_changed) {
        out->stability = RV_STAB_INVALIDATED;
    } else if (out->coverage == RV_COV_COMPLETE && in->recheck_clean_same_gen) {
        out->stability = RV_STAB_CONFIRMED;
    } else if (out->coverage == RV_COV_COMPLETE || out->coverage == RV_COV_PARTIAL) {
        out->stability = RV_STAB_PENDING;
    } else {
        out->stability = RV_STAB_UNCHECKED;
    }

    out->allow_fallback_to_legacy = (out->coverage != RV_COV_COMPLETE);
    out->allow_stop_waiting = (out->coverage == RV_COV_COMPLETE &&
                               out->stability == RV_STAB_CONFIRMED &&
                               in->phase_ended_or_retriggerable);
}

/* ---- Pure macOS-Native Retail g_LocaleDB Direct State Machine ---- */
retail_plan_t retail_plan_next(
    const tracked_proc_t *p,
    uint64_t now_ms,
    bool *out_urgent
) {
    if (!p || p->retail_done || p->retail_gave_up) return RETAIL_PLAN_WAIT;

    uint64_t age_ms = (now_ms >= p->launch_ms) ? (now_ms - p->launch_ms) : 0ULL;

    /* Missing sidecar anchor -> one-time ~20ms on-demand g_LocaleDB self-heal */
    if (p->retail_locale_db_rva == 0ULL) {
        if (p->retail_anchor_attempted) return RETAIL_PLAN_GIVE_UP;
        if (out_urgent) *out_urgent = true;
        return RETAIL_PLAN_RESOLVE_ANCHOR;
    }

    if (!p->retail_patched) {
        if (age_ms >= (uint64_t)RETAIL_ACTIVE_S * 1000ULL) {
            return RETAIL_PLAN_GIVE_UP;
        }
        uint64_t interval_ms = (age_ms < RETAIL_FAST_WINDOW_MS)
                                   ? RETAIL_FAST_INTERVAL_MS
                                   : RETAIL_SLOW_INTERVAL_MS;
        if (age_ms < RETAIL_FAST_WINDOW_MS && out_urgent) *out_urgent = true;
        if (p->last_retail_scan_ms == 0 ||
            (now_ms >= p->last_retail_scan_ms && (now_ms - p->last_retail_scan_ms) >= interval_ms)) {
            return RETAIL_PLAN_PATCH;
        }
        return RETAIL_PLAN_WAIT;
    }

    /* Direct patch succeeded: wait +1.5s then run a single ~18us stability confirmation pass */
    if (out_urgent) *out_urgent = true;
    return (now_ms >= p->retail_confirm_at_ms) ? RETAIL_PLAN_CONFIRM : RETAIL_PLAN_WAIT;
}

static void build_hit_set_from_direct(
    const cnwow_retail_direct_t *res,
    uint64_t generation,
    bool normalize_target_val,
    uint32_t target_val,
    rv_hit_set_t *out
) {
    rv_hit_set_init(out, generation);
    if (!res) {
        out->capture_gap = true;
        return;
    }
    out->capture_gap = (res->capture_gap || res->root_short_read || res->dependent_read_failed ||
                        res->child_read_failures > 0ULL || res->child_short_reads > 0ULL);
    out->node_budget_truncated = res->truncated;
    out->same_addr_conflict = res->conflict;

    int n = res->hit_count;
    if (n < 0) n = 0;
    if (n > RV_MAX_HITS) {
        n = RV_MAX_HITS;
        out->capacity_overflow = true;
    }
    /* R44 fail-closed: matched > 0 without matching hit identities cannot prove set equality */
    if (res->matched > 0 && res->hit_count != res->matched) {
        out->capture_gap = true;
    }
    for (int i = 0; i < n; i++) {
        if (res->hits[i].val_addr == 0ULL) {
            out->capture_gap = true;
            continue;
        }
        uint32_t v = normalize_target_val ? target_val : res->hits[i].cur_val;
        rv_hit_set_add(out, res->hits[i].val_addr, res->hits[i].desc_addr, v);
    }
}

static bool hit_sets_have_desc_mismatch(const rv_hit_set_t *expected, const rv_hit_set_t *cand) {
    if (!expected || !cand) return false;
    for (int i = 0; i < expected->count; i++) {
        for (int j = 0; j < cand->count; j++) {
            if (cand->items[j].val_addr == expected->items[i].val_addr) {
                if (expected->items[i].desc_addr != 0ULL &&
                    cand->items[j].desc_addr != 0ULL &&
                    expected->items[i].desc_addr != cand->items[j].desc_addr) {
                    return true;
                }
                break;
            }
        }
    }
    return false;
}

/* The production budget is much smaller (64 nodes, 120 s). Saturate
 * diagnostic counters rather than wrapping or affecting verification. */
static uint32_t log_count(uint64_t n) {
    return n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
}

static void record_retail_scan(retail_scan_log_t *log, const cnwow_retail_direct_t *res) {
    log->attempts = log_count((uint64_t)log->attempts + 1);
    log->nodes = log_count(res->nodes_visited);
    log->bytes = log_count(res->bytes_read);
    log->child_errors = log_count(res->child_read_failures);
    log->child_short = log_count(res->child_short_reads);
    log->page_clamps = log_count(res->child_page_end_clamps);
    log->gap = res->capture_gap;
    log->truncated = res->truncated;
    log->root_short = res->root_short_read;
    log->bucket_error = res->dependent_read_failed;
    cnwow_retail_checks_t *t = &log->totals;
    const cnwow_retail_checks_t *c = &res->checks;
    t->candidates = log_count((uint64_t)t->candidates + c->candidates);
    t->nonzero_tail_matches = log_count((uint64_t)t->nonzero_tail_matches + c->nonzero_tail_matches);
    for (int i = 0; i < 3; i++) {
        t->read_errors[i] = log_count((uint64_t)t->read_errors[i] + c->read_errors[i]);
        t->bad_counts[i] = log_count((uint64_t)t->bad_counts[i] + c->bad_counts[i]);
        t->reserved[i] = log_count((uint64_t)t->reserved[i] + c->reserved[i]);
        t->bad_records[i] = log_count((uint64_t)t->bad_records[i] + c->bad_records[i]);
    }
}

retail_evt_t retail_apply_direct_result(
    tracked_proc_t *p,
    retail_plan_t plan,
    const cnwow_retail_direct_t *res,
    uint64_t done_ms,
    bool *out_broadcast
) {
    if (out_broadcast) *out_broadcast = false;
    if (!p || !res) return RETAIL_EVT_NONE;

    /* R44: Revoked session must never advance or confirm */
    if (p->session_revoked) {
        rv_contract_input_t ci;
        rv_contract_output_t co;
        memset(&ci, 0, sizeof(ci));
        ci.session_valid = false;
        ci.prior_confirmed = p->retail_confirmed;
        rv_evaluate_contract(&ci, &co);
        p->retail_confirmed = false;
        p->retail_coverage = co.coverage;
        p->retail_stability = co.stability;
        p->retail_done = true;
        return RETAIL_EVT_NONE;
    }

    record_retail_scan(&p->retail_log, res);
    uint64_t since_first = (p->retail_first_match_ms > 0 && done_ms >= p->retail_first_match_ms)
                               ? (done_ms - p->retail_first_match_ms)
                               : 0ULL;

    /* R47: Separate actual mach_vm_write failure from pre-write content conflict (0 writes attempted) */
    if (res->write_failed > 0) {
        bool was_wf = p->retail_write_failed;
        p->retail_write_failed = true;
        p->retail_conflict = res->conflict;
        p->retail_confirmed = false;
        p->retail_coverage = RV_COV_CONFLICT;
        p->retail_stability = RV_STAB_INVALIDATED;
        if (plan == RETAIL_PLAN_CONFIRM ||
            (p->retail_patched && since_first >= RETAIL_STABILITY_LIMIT_MS)) {
            p->retail_done = true;
        }
        if (!was_wf || plan == RETAIL_PLAN_CONFIRM) {
            if (out_broadcast) *out_broadcast = true;
            return RETAIL_EVT_WRITE_FAILED;
        }
        return RETAIL_EVT_NONE;
    }

    if (res->conflict) {
        bool was_cf = p->retail_conflict;
        p->retail_conflict = true;
        p->retail_write_failed = false;
        p->retail_confirmed = false;
        p->retail_coverage = RV_COV_CONFLICT;
        p->retail_stability = RV_STAB_INVALIDATED;
        if (plan == RETAIL_PLAN_CONFIRM ||
            (p->retail_patched && since_first >= RETAIL_STABILITY_LIMIT_MS)) {
            p->retail_done = true;
        }
        if (!was_cf || plan == RETAIL_PLAN_CONFIRM) {
            if (out_broadcast) *out_broadcast = true;
            return RETAIL_EVT_CONFLICT;
        }
        return RETAIL_EVT_NONE;
    }

    if (plan == RETAIL_PLAN_CONFIRM) {
        rv_hit_set_t cand;
        build_hit_set_from_direct(res, p->retail_set_gen, false, (uint32_t)RETAIL_TARGET_EXP, &cand);

        rv_diff_result_t diff;
        rv_compare_sets(&p->retail_expected_set, &cand, &diff);

        /* R44-1A: Full coverage strictly requires zero walk read gaps (including child read
         * failures and genuine child short reads; verified unmapped page-end clamps in core
         * do NOT increment child_short_reads because 0 mapped bytes were lost). */
        bool sample_complete = (!res->capture_gap && !res->truncated &&
                                !res->root_short_read && !res->dependent_read_failed &&
                                res->child_read_failures == 0ULL && res->child_short_reads == 0ULL &&
                                !cand.capture_gap && !cand.capacity_overflow &&
                                !cand.node_budget_truncated && !cand.same_addr_conflict);
        bool desc_conflict = hit_sets_have_desc_mismatch(&p->retail_expected_set, &cand);
        bool value_mutated = (res->patched > 0) || (diff.content_mismatch > 0 && !desc_conflict);

        /* Descriptor identity conflict on the same val_addr across rounds -> fail closed as conflict */
        if (desc_conflict || cand.same_addr_conflict || diff.verdict == RV_DIFF_GEN_CONFLICT) {
            p->retail_conflict = true;
            p->retail_write_failed = false;
            p->retail_confirmed = false;
            p->retail_coverage = RV_COV_CONFLICT;
            p->retail_stability = RV_STAB_INVALIDATED;
            p->retail_done = true;
            if (out_broadcast) *out_broadcast = true;
            return RETAIL_EVT_CONFLICT;
        }

        bool has_baseline = (p->retail_expected_set.count > 0 && p->retail_set_gen > 0ULL);
        bool exact_clean = (has_baseline && !p->retail_baseline_incomplete &&
                            sample_complete &&
                            diff.verdict == RV_DIFF_EXACT_MATCH &&
                            res->matched > 0 &&
                            res->patched == 0 &&
                            res->already_target == res->matched &&
                            !value_mutated);

        /* Detect legitimate re-baseline scenarios (never confirm on the transition round itself):
         *  (a) Superset addition (all expected members still present + new verified member(s)),
         *  (b) Clean full-turnover generation replacement (zero read gaps anywhere & count >= expected),
         *  (c) R51: Baseline was originally captured under an incomplete/truncated walk and a clean
         *      full sample now reproduces the exact same member set -> promote to clean baseline and
         *      require one additional independent clean recheck before confirming. */
        bool can_rebaseline_superset = (sample_complete && has_baseline &&
                                        diff.ref_only == 0 && diff.cand_only > 0 &&
                                        cand.count > 0);
        bool can_rebaseline_turnover = (sample_complete && has_baseline &&
                                        diff.ref_only > 0 && diff.cand_only > 0 &&
                                        cand.count >= p->retail_expected_set.count);
        bool can_rebaseline_promote  = (sample_complete && has_baseline &&
                                        p->retail_baseline_incomplete &&
                                        diff.ref_only == 0 && diff.cand_only == 0 &&
                                        diff.intersection == cand.count &&
                                        cand.count > 0 &&
                                        res->matched > 0);

        rv_contract_input_t ci;
        rv_contract_output_t co;
        memset(&ci, 0, sizeof(ci));
        ci.session_valid = true;
        ci.any_conflict = false;
        ci.prior_confirmed = p->retail_confirmed;
        ci.sample_complete = sample_complete;
        ci.expected_set_closed = has_baseline && !p->retail_baseline_incomplete;
        ci.cand_equals_expected = exact_clean;
        ci.partial_subset_seen = (diff.intersection > 0);
        ci.recheck_clean_same_gen = exact_clean;
        ci.content_or_gen_changed = (value_mutated || can_rebaseline_superset || can_rebaseline_turnover);
        ci.phase_ended_or_retriggerable = exact_clean;

        rv_evaluate_contract(&ci, &co);

        if (co.allow_stop_waiting && exact_clean) {
            p->retail_write_failed = false;
            p->retail_conflict = false;
            p->retail_unverified = false;
            p->retail_confirmed = true;
            p->retail_done = true;
            p->retail_coverage = co.coverage;
            p->retail_stability = co.stability;
            if (out_broadcast) *out_broadcast = true;
            return RETAIL_EVT_CONFIRM_DONE;
        }

        p->retail_confirmed = false;
        p->retail_coverage = co.coverage;
        p->retail_stability = co.stability;

        /* Timing contract for RETAIL_STABILITY_LIMIT_MS (15s):
         *  - An already-scheduled final recheck that arrives exact_clean on an unrevoked session
         *    confirms above (no additional retry needed).
         *  - Otherwise, RETAIL_STABILITY_LIMIT_MS strictly bounds whether another retry/re-baseline
         *    round may be scheduled: since_first < 15000 rearms; since_first >= 15000 terminates
         *    honestly as RETAIL_EVT_CONFIRM_UNVERIFIED. */
        if (since_first < RETAIL_STABILITY_LIMIT_MS) {
            if (can_rebaseline_superset || can_rebaseline_turnover || can_rebaseline_promote) {
                p->retail_set_gen++;
                build_hit_set_from_direct(res, p->retail_set_gen, true, (uint32_t)RETAIL_TARGET_EXP, &p->retail_expected_set);
                p->retail_baseline_incomplete = false;
                if (can_rebaseline_promote) {
                    p->retail_coverage = RV_COV_COMPLETE;
                    p->retail_stability = RV_STAB_PENDING;
                }
            }
            p->retail_confirm_at_ms = done_ms + RETAIL_CONFIRM_DELAY_MS;
            if (res->patched > 0 || can_rebaseline_superset || can_rebaseline_turnover || can_rebaseline_promote) {
                return RETAIL_EVT_CONFIRM_REARMED;
            }
            return RETAIL_EVT_NONE;
        }

        p->retail_unverified = true;
        p->retail_done = true;
        if (out_broadcast) *out_broadcast = true;
        return RETAIL_EVT_CONFIRM_UNVERIFIED;
    }

    /* RETAIL_PLAN_PATCH */
    if (res->matched > 0 && !res->capture_gap) {
        bool was_patched = p->retail_patched;
        bool incomplete_first = (res->truncated || res->root_short_read ||
                                 res->dependent_read_failed ||
                                 res->child_read_failures > 0ULL ||
                                 res->child_short_reads > 0ULL ||
                                 res->hit_count != res->matched);
        p->retail_patched = true;
        p->retail_write_failed = false;
        p->retail_conflict = false;
        p->retail_confirmed = false;
        if (p->retail_first_match_ms == 0) p->retail_first_match_ms = done_ms;
        p->retail_confirm_at_ms = done_ms + RETAIL_CONFIRM_DELAY_MS;
        p->retail_set_gen++;
        build_hit_set_from_direct(res, p->retail_set_gen, true, (uint32_t)RETAIL_TARGET_EXP, &p->retail_expected_set);
        p->retail_baseline_incomplete = incomplete_first || p->retail_expected_set.capture_gap;
        p->retail_coverage = p->retail_baseline_incomplete ? RV_COV_UNDECIDED : RV_COV_COMPLETE;
        p->retail_stability = RV_STAB_PENDING;
        if (!was_patched) {
            if (out_broadcast) *out_broadcast = true;
            return RETAIL_EVT_PATCHED;
        }
    }
    return RETAIL_EVT_NONE;
}

bool retail_proc_eligible_locked(const tracked_proc_t *p) {
    return (p &&
            p->flavor == CNWOW_FLAVOR_RETAIL &&
            p->bin_id_state == BIN_ID_VERIFIED &&
            !p->session_revoked &&
            !p->paused_launch &&
            !p->need_restart &&
            !p->calibrating &&
            !p->non_cn_skipped &&
            !p->region_perm_denied &&
            !p->region_unknown &&
            !p->retail_done &&
            !p->retail_gave_up);
}
