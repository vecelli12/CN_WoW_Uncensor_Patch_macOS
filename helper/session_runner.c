#include "helper_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <pthread/qos.h>

static bool real_inspect_running_binary(
    pid_t pid,
    uint64_t expected_start_us,
    const char *path,
    bool scan_strings,
    cnwow_binary_info_t *out,
    char *err,
    size_t errcap
) {
    if (expected_start_us != 0 && !cnwow_verify_proc_start_us(pid, expected_start_us)) {
        if (err) snprintf(err, errcap, "目标进程已退出或 PID 已复用");
        return false;
    }
    mach_port_t task = MACH_PORT_NULL;
    if (cnwow_attach_task(pid, &task) != KERN_SUCCESS || task == MACH_PORT_NULL) {
        if (err) snprintf(err, errcap, "无法附加到运行中进程校验镜像身份");
        return false;
    }
    if (expected_start_us != 0 && !cnwow_verify_proc_start_us(pid, expected_start_us)) {
        mach_port_deallocate(mach_task_self(), task);
        if (err) snprintf(err, errcap, "目标进程已退出或 PID 已复用");
        return false;
    }
    uint64_t base = 0;
    char method[32] = {0};
    for (int i = 0; i < 3000 && helper_is_running(); i++) {
        if (cnwow_get_main_base(task, &base, method, sizeof(method)) && base != 0) break;
        usleep(1000);
    }
    bool ok = false;
    if (base != 0) {
        ok = cnwow_inspect_binary_from_task(task, base, path, scan_strings, out, err, errcap);
    } else if (err) {
        snprintf(err, errcap, "未获取到运行中进程的主镜像基址");
    }
    mach_port_deallocate(mach_task_self(), task);
    return ok;
}


bool run_calibrate_retry_loop(
    cal_attempt_fn_t attempt_fn,
    void *ctx,
    int max_attempts,
    useconds_t sleep_us,
    cnwow_calibration_t *out,
    int *out_attempts
) {
    if (out_attempts) *out_attempts = 0;
    if (!attempt_fn || !out || max_attempts <= 0) return false;
    memset(out, 0, sizeof(*out));
    out->cur_cvar_val = -1;
    for (int attempt = 0; attempt < max_attempts && helper_is_running(); attempt++) {
        if (sleep_us > 0) usleep(sleep_us);
        if (out_attempts) (*out_attempts)++;
        cal_step_result_t step = attempt_fn(ctx, out);
        if (step == CAL_STEP_OK) return true;
        if (step == CAL_STEP_TERMINAL) return false;
    }
    return false;
}

typedef struct {
    pid_t pid;
    uint64_t expected_start_us;
    const cnwow_binary_info_t *bin;
} real_cal_ctx_t;

static cal_step_result_t real_calibrate_attempt(void *vctx, cnwow_calibration_t *out) {
    const real_cal_ctx_t *ctx = (const real_cal_ctx_t *)vctx;
    out->identity_fail = CNWOW_ID_FAIL_NONE;
    if ((kill(ctx->pid, 0) != 0 && errno == ESRCH) ||
        (ctx->expected_start_us != 0 && !cnwow_verify_proc_start_us(ctx->pid, ctx->expected_start_us))) {
        out->identity_fail = CNWOW_ID_FAIL_MISMATCH;
        snprintf(out->error, sizeof(out->error), "目标进程在校准完成前已退出或 PID 已复用");
        return CAL_STEP_TERMINAL;
    }
    mach_port_t task = MACH_PORT_NULL;
    if (cnwow_attach_task(ctx->pid, &task) != KERN_SUCCESS || task == MACH_PORT_NULL) {
        out->identity_fail = CNWOW_ID_FAIL_UNREADABLE;
        return CAL_STEP_RETRY;
    }
    if (ctx->expected_start_us != 0 && !cnwow_verify_proc_start_us(ctx->pid, ctx->expected_start_us)) {
        mach_port_deallocate(mach_task_self(), task);
        out->identity_fail = CNWOW_ID_FAIL_MISMATCH;
        snprintf(out->error, sizeof(out->error), "目标进程在校准完成前已退出或 PID 已复用");
        return CAL_STEP_TERMINAL;
    }
    uint64_t base = 0;
    char m[32] = {0};
    cal_step_result_t res = CAL_STEP_RETRY;
    if (!cnwow_get_main_base(task, &base, m, sizeof(m))) {
        out->identity_fail = CNWOW_ID_FAIL_UNREADABLE;
    } else {
        cnwow_binary_info_t live_bin;
        char id_err[192] = {0};
        if (!cnwow_inspect_binary_from_task(task, base, ctx->bin->binary_path, false, &live_bin, id_err, sizeof(id_err))) {
            out->identity_fail = CNWOW_ID_FAIL_UNREADABLE;
            snprintf(out->error, sizeof(out->error), "%s",
                     id_err[0] ? id_err : "无法读取运行中进程镜像身份，已中止校准");
            mach_port_deallocate(mach_task_self(), task);
            return CAL_STEP_TERMINAL;
        }
        if (!cnwow_verify_running_binary_identity(ctx->bin, &live_bin, id_err, sizeof(id_err))) {
            out->identity_fail = CNWOW_ID_FAIL_MISMATCH;
            snprintf(out->error, sizeof(out->error), "%s",
                     id_err[0] ? id_err : "运行中进程镜像身份与校准目标不一致");
            mach_port_deallocate(mach_task_self(), task);
            return CAL_STEP_TERMINAL;
        }
        if (cnwow_auto_calibrate(task, base, ctx->bin, out)) {
            res = CAL_STEP_OK;
        } else if (out->terminal_error || out->identity_fail != CNWOW_ID_FAIL_NONE) {
            res = CAL_STEP_TERMINAL;
        }
    }
    mach_port_deallocate(mach_task_self(), task);
    return res;
}

static bool real_calibrate_running_binary(
    pid_t pid,
    uint64_t expected_start_us,
    const cnwow_binary_info_t *bin,
    cnwow_calibration_t *out
) {
    if (!bin || !out) return false;
    memset(out, 0, sizeof(*out));
    out->cur_cvar_val = -1;

    /* Fast path: attach once, poll 4-page __text decryption sentinel every 2ms (instead of
     * blind 500ms retry sleeps), then immediately launch single-pass 4-thread calibration. */
    uint64_t deadline_ms = helper_monotonic_ms() + 15000ULL;
    mach_port_t task = MACH_PORT_NULL;
    while (helper_is_running() && helper_monotonic_ms() < deadline_ms) {
        if ((kill(pid, 0) != 0 && errno == ESRCH) ||
            (expected_start_us != 0 && !cnwow_verify_proc_start_us(pid, expected_start_us))) {
            out->identity_fail = CNWOW_ID_FAIL_MISMATCH;
            snprintf(out->error, sizeof(out->error), "目标进程在校准完成前已退出或 PID 已复用");
            return false;
        }
        if (cnwow_attach_task(pid, &task) == KERN_SUCCESS && task != MACH_PORT_NULL) {
            break;
        }
        usleep(2000);
    }

    if (task != MACH_PORT_NULL) {
        if (expected_start_us != 0 && !cnwow_verify_proc_start_us(pid, expected_start_us)) {
            mach_port_deallocate(mach_task_self(), task);
            out->identity_fail = CNWOW_ID_FAIL_MISMATCH;
            snprintf(out->error, sizeof(out->error), "目标进程在校准完成前已退出或 PID 已复用");
            return false;
        }
        uint64_t base = 0;
        char m[32] = {0};
        while (helper_is_running() && helper_monotonic_ms() < deadline_ms) {
            if (cnwow_get_main_base(task, &base, m, sizeof(m)) && base != 0) break;
            usleep(1000);
        }
        if (base != 0) {
            cnwow_binary_info_t live_bin;
            char id_err[192] = {0};
            if (!cnwow_inspect_binary_from_task(task, base, bin->binary_path, false, &live_bin, id_err, sizeof(id_err))) {
                out->identity_fail = CNWOW_ID_FAIL_UNREADABLE;
                snprintf(out->error, sizeof(out->error), "%s",
                         id_err[0] ? id_err : "无法读取运行中进程镜像身份，已中止校准");
                mach_port_deallocate(mach_task_self(), task);
                return false;
            }
            if (!cnwow_verify_running_binary_identity(bin, &live_bin, id_err, sizeof(id_err))) {
                out->identity_fail = CNWOW_ID_FAIL_MISMATCH;
                snprintf(out->error, sizeof(out->error), "%s",
                         id_err[0] ? id_err : "运行中进程镜像身份与校准目标不一致");
                mach_port_deallocate(mach_task_self(), task);
                return false;
            }

            /* Poll 64 KB 4-page decryption sentinel every 2ms until __text decrypts */
            uint64_t next_live_ms = helper_monotonic_ms() + 100ULL;
            bool sentinel_ready = false;
            while (helper_is_running() && helper_monotonic_ms() < deadline_ms) {
                uint32_t sample_rets = 0;
                if (cnwow_is_text_decrypted_sentinel(task, base, bin, &sample_rets)) {
                    sentinel_ready = true;
                    break;
                }
                uint64_t now_ms = helper_monotonic_ms();
                if (now_ms >= next_live_ms) {
                    next_live_ms = now_ms + 100ULL;
                    if ((kill(pid, 0) != 0 && errno == ESRCH) ||
                        (expected_start_us != 0 && !cnwow_verify_proc_start_us(pid, expected_start_us))) {
                        out->identity_fail = CNWOW_ID_FAIL_MISMATCH;
                        snprintf(out->error, sizeof(out->error), "目标进程在校准完成前已退出或 PID 已复用");
                        mach_port_deallocate(mach_task_self(), task);
                        return false;
                    }
                }
                usleep(2000);
            }

            if (sentinel_ready) {
                if (cnwow_auto_calibrate(task, base, bin, out)) {
                    mach_port_deallocate(mach_task_self(), task);
                    return true;
                }
                if (out->terminal_error || out->identity_fail != CNWOW_ID_FAIL_NONE) {
                    mach_port_deallocate(mach_task_self(), task);
                    return false;
                }
            }
        }
        mach_port_deallocate(mach_task_self(), task);
    }

    /* Fallback retry loop (50ms cadence, up to 10s) for rare partial-decryption edge cases */
    real_cal_ctx_t ctx = { pid, expected_start_us, bin };
    return run_calibrate_retry_loop(real_calibrate_attempt, &ctx, 200, 50000, out, NULL);
}

bool real_pin_target_binary(
    pid_t pid,
    uint64_t expected_start_us,
    const cnwow_binary_info_t *bin,
    uint64_t rva,
    uint64_t cvar_ptr_rva,
    cnwow_pin_phase1_cb_t on_phase1,
    void *cb_ctx,
    cnwow_pin_report_t *rep
) {
    return cnwow_pin_uncensor_inst_ex(
        pid, expected_start_us, bin, rva, cvar_ptr_rva, PIN_WINDOW_MS, PATCH_GUARD_MS,
        &g_running, on_phase1, cb_ctx, rep
    );
}

static const uncensor_target_ops_t k_real_uncensor_ops = {
    .verify_instance   = cnwow_verify_proc_start_us,
    .inspect_disk      = cnwow_inspect_binary_ex,
    .inspect_running   = real_inspect_running_binary,
    .calibrate_running = real_calibrate_running_binary,
    .pin_target        = real_pin_target_binary,
};

/*
 * Resolve & confirm the running process's Mach-O identity (R6 P1 #2):
 *  - Always reads the running process's live in-memory Mach-O header/UUID; fails closed if unreadable.
 *  - If the disk binary is readable, confirms disk UUID & segment layout match the running image;
 *    if disk was replaced while an older image is still running, stops immediately with zero writes/saves.
 *  - If disk fopen() failed (e.g. external SSD TCC EPERM), uses the verified running in-memory image.
 */
static bool resolve_verified_client_binary(
    pid_t pid,
    uint64_t start_time_us,
    const char *path,
    bool scan_strings,
    const uncensor_target_ops_t *ops,
    cnwow_binary_info_t *out,
    char *err,
    size_t errcap
) {
    memset(out, 0, sizeof(*out));
    if (err && errcap > 0) err[0] = '\0';
    if (!ops || !ops->inspect_disk || !ops->inspect_running) return false;

    cnwow_binary_info_t disk_bin;
    char disk_err[192] = {0};
    bool disk_ok = ops->inspect_disk(path, scan_strings, &disk_bin, disk_err, sizeof(disk_err));

    cnwow_binary_info_t live_bin;
    char live_err[192] = {0};
    bool live_ok = ops->inspect_running(pid, start_time_us, path, (!disk_ok && scan_strings),
                                        &live_bin, live_err, sizeof(live_err));
    if (!live_ok) {
        if (err) {
            snprintf(err, errcap, "无法确认运行中客户端镜像身份: %s",
                     live_err[0] ? live_err : (disk_err[0] ? disk_err : "读取失败"));
        }
        return false;
    }

    if (disk_ok) {
        if (!cnwow_verify_running_binary_identity(&disk_bin, &live_bin, err, errcap)) {
            return false;
        }
        *out = disk_bin;
        return true;
    }

    *out = live_bin;
    return true;
}

/* ---- Per-PID Anti-Censorship Worker Thread ---- */
typedef struct {
    pid_t pid;
    uint64_t start_time_us;
    cnwow_flavor_t flavor;
    char path[4096];
} worker_arg_t;

typedef struct {
    pid_t pid;
    uint64_t start_time_us;
    uint64_t instance_id;
    uint64_t session_gen;
    cnwow_flavor_t flavor;
    uint64_t rva;
} phase1_ctx_t;

void revoke_tracked_session_locked(tracked_proc_t *p) {
    if (!p) return;
    p->session_revoked = true;
    p->bin_id_state = BIN_ID_REJECTED;
    p->pin_ok = false;
    p->calibrating = false;
    p->need_restart = false;
    p->first_effect = FIRST_EFFECT_FAILED;
    p->last_confirm_epoch_s = 0;
    p->retail_patched = false;
    p->retail_confirmed = false;
    p->retail_coverage = RV_COV_CONFLICT;
    p->retail_stability = RV_STAB_INVALIDATED;
    p->session_gen++;
}

static bool proc_matches_session_locked(
    const tracked_proc_t *p,
    pid_t pid,
    uint64_t start_time_us,
    uint64_t instance_id,
    uint64_t session_gen
) {
    if (!p || p->pid != pid || p->start_time_us != start_time_us) return false;
    if (instance_id != 0 && p->instance_id != instance_id) return false;
    if (session_gen != 0 && p->session_gen != session_gen) return false;
    return true;
}

static void apply_identity_fail_locked(tracked_proc_t *p, cnwow_id_fail_t id_fail) {
    if (!p) return;
    if (id_fail == CNWOW_ID_FAIL_MISMATCH) {
        revoke_tracked_session_locked(p);
    } else if (id_fail == CNWOW_ID_FAIL_UNREADABLE && p->bin_id_state == BIN_ID_VERIFIED) {
        p->bin_id_state = BIN_ID_PENDING;
    }
}

static void on_uncensor_phase1(const cnwow_pin_report_t *rep, void *vctx) {
    const phase1_ctx_t *ctx = (const phase1_ctx_t *)vctx;
    uint64_t now_ms = helper_monotonic_ms();
    time_t now_s = time(NULL);
    bool applied = false;

    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < g_proc_count; i++) {
        if (!proc_matches_session_locked(&g_procs[i], ctx->pid, ctx->start_time_us,
                                         ctx->instance_id, ctx->session_gen)) {
            continue;
        }
        if (g_procs[i].session_revoked) {
            /* R4: Discard stale callback for an already-revoked instance */
            break;
        }
        applied = true;
        if (rep->identity_fail != CNWOW_ID_FAIL_NONE) {
            apply_identity_fail_locked(&g_procs[i], rep->identity_fail);
        }
        g_procs[i].pin_done = true;
        g_procs[i].pin_ok = rep->ok;
        g_procs[i].cvar_val_after = rep->cvar_val_after;
        if (rep->ok && rep->cvar_val_after == 0) {
            g_procs[i].first_effect = FIRST_EFFECT_VERIFIED;
            g_procs[i].last_confirm_ms = now_ms;
            g_procs[i].last_confirm_epoch_s = now_s;
        } else if (rep->ok && rep->cvar_val_after < 0) {
            g_procs[i].first_effect = FIRST_EFFECT_LOCKED;
            g_procs[i].last_confirm_ms = now_ms;
            g_procs[i].last_confirm_epoch_s = now_s;
        } else {
            g_procs[i].first_effect = FIRST_EFFECT_FAILED;
        }
        break;
    }
    pthread_mutex_unlock(&g_lock);

    if (!applied) return;

    if (rep->ok) {
        const char *mode_str = rep->used_remap ? "共享内存直写" : "内核直写";
        if (rep->cvar_val_after == 0) {
            if (rep->cvar_zero_writes > 0) {
                emit_log("反和谐已生效 [%s] (PID %d, %s, 拦截=%llu次, CVar纠偏=%llu次, 轮询与复核VM读=%llu次, 耗时=%llums, RVA 0x%llX, overrideArchive=0 已验证)",
                         cnwow_flavor_name(ctx->flavor), ctx->pid, mode_str,
                         (unsigned long long)rep->saw_nonzero_cnt,
                         (unsigned long long)rep->cvar_zero_writes,
                         (unsigned long long)rep->cvar_vm_reads,
                         (unsigned long long)rep->elapsed_ms,
                         (unsigned long long)ctx->rva);
            } else {
                emit_log("反和谐已生效 [%s] (PID %d, %s, 拦截=%llu次, 轮询与复核VM读=%llu次, 耗时=%llums, RVA 0x%llX, overrideArchive=0 已验证)",
                         cnwow_flavor_name(ctx->flavor), ctx->pid, mode_str,
                         (unsigned long long)rep->saw_nonzero_cnt,
                         (unsigned long long)rep->cvar_vm_reads,
                         (unsigned long long)rep->elapsed_ms,
                         (unsigned long long)ctx->rva);
            }
        } else if (rep->cvar_val_after > 0) {
            emit_log("警告: 反和谐锁定后游戏 CVar 值仍为 %d (PID %d, %s, 拦截=%llu次, 耗时=%llums)，请重开一次",
                     rep->cvar_val_after, ctx->pid, mode_str,
                     (unsigned long long)rep->saw_nonzero_cnt,
                     (unsigned long long)rep->elapsed_ms);
        } else {
            emit_log("反和谐已锁定 [%s] (PID %d, %s, 耗时=%llums, RVA 0x%llX)",
                     cnwow_flavor_name(ctx->flavor), ctx->pid, mode_str,
                     (unsigned long long)rep->elapsed_ms,
                     (unsigned long long)ctx->rva);
        }
    } else {
        emit_log("反和谐失败 (PID %d): %s", ctx->pid, rep->error);
    }

    broadcast_state();
}

void set_tracked_bin_id_state(pid_t pid, uint64_t start_time_us, bin_id_state_t state) {
    bool wake_retail = false;
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < g_proc_count; i++) {
        if (g_procs[i].pid == pid && g_procs[i].start_time_us == start_time_us) {
            if (state == BIN_ID_REJECTED) {
                revoke_tracked_session_locked(&g_procs[i]);
            } else if (!g_procs[i].session_revoked) {
                g_procs[i].bin_id_state = state;
                if (state == BIN_ID_VERIFIED &&
                    g_procs[i].flavor == CNWOW_FLAVOR_RETAIL &&
                    !g_procs[i].paused_launch) {
                    wake_retail = true;
                }
            }
            break;
        }
    }
    if (wake_retail) {
        g_retail_wake_seq++;
        pthread_cond_broadcast(&g_watch_cond);
    }
    pthread_mutex_unlock(&g_lock);
}

bool is_tracked_bin_id_verified(pid_t pid, uint64_t expected_start_us) {
    if (expected_start_us == 0) return false;
    bool ok = false;
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < g_proc_count; i++) {
        if (g_procs[i].pid == pid && g_procs[i].start_time_us == expected_start_us) {
            ok = (g_procs[i].bin_id_state == BIN_ID_VERIFIED && !g_procs[i].session_revoked);
            break;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return ok;
}

static bool mark_tracked_pin_failed(pid_t pid, uint64_t start_time_us) {
    bool updated = false;
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < g_proc_count; i++) {
        if (g_procs[i].pid == pid && g_procs[i].start_time_us == start_time_us) {
            g_procs[i].calibrating = false;
            g_procs[i].pin_done = true;
            g_procs[i].pin_ok = false;
            updated = true;
        }
    }
    pthread_mutex_unlock(&g_lock);
    if (updated) {
        broadcast_state();
    }
    return updated;
}

typedef struct {
    pid_t pid;
    uint64_t start_time_us;
    uint64_t instance_id;
    uint64_t session_gen;
} session_cal_commit_ctx_t;

static bool session_cal_commit_eligible_locked(void *raw_ctx) {
    const session_cal_commit_ctx_t *ctx = (const session_cal_commit_ctx_t *)raw_ctx;
    if (!ctx) return false;
    for (int i = 0; i < g_proc_count; i++) {
        if (proc_matches_session_locked(&g_procs[i], ctx->pid, ctx->start_time_us,
                                        ctx->instance_id, ctx->session_gen) &&
            !g_procs[i].session_revoked) {
            return true;
        }
    }
    return false;
}

static bool save_session_sidecar(const uncensor_target_ops_t *ops, const char *dir,
                                 uid_t uid, const sidecar_offset_entry_t *record) {
    if (!dir || !dir[0]) return false;
    char path[1024];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, SIDECAR_FILENAME);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    return sync_and_persist_sidecar_at_ex(dir, path, uid, ops->cache_read, ops->cache_write,
                                         record, NULL, NULL);
}

bool save_background_sidecar(const char *dir, const char *path, uid_t uid,
                             const sidecar_offset_entry_t *record, bool *accepted) {
    bool saved = persist_sidecar_at_ex(dir, path, uid, NULL, record, accepted, NULL);
    /* The I/O gate is released. A single write may have saved other rows too. */
    if (saved) broadcast_state();
    return saved;
}

/* An unrelated client may have no optional fields but still finish a pending
 * primary write. Share the same retry rule with the warm path. Never do I/O
 * under g_lock. The persistence layer rechecks the primary under its I/O gate. */
static bool retry_pending_sidecar(const uncensor_target_ops_t *ops, const char *dir, uid_t uid) {
    pthread_mutex_lock(&g_lock);
    bool pending = !g_cache_load_degraded && !g_cache_dirty && sidecar_dirty_locked();
    pthread_mutex_unlock(&g_lock);
    return pending && save_session_sidecar(ops, dir, uid, NULL);
}

void run_uncensor_target_with_ops(
    pid_t pid,
    uint64_t start_time_us,
    cnwow_flavor_t flavor,
    const char *path,
    const uncensor_target_ops_t *ops,
    const char *cache_dir,
    const char *cache_file,
    uid_t cache_uid
) {
    if (!ops || !ops->verify_instance || start_time_us == 0 || !ops->verify_instance(pid, start_time_us)) {
        set_tracked_bin_id_state(pid, start_time_us, BIN_ID_REJECTED);
        if (mark_tracked_pin_failed(pid, start_time_us)) {
            emit_log("PID %d 实例身份核验失败，已终止反和谐以避免误附加", pid);
        }
        return;
    }

    cnwow_binary_info_t bin;
    char err[256] = {0};
    if (!resolve_verified_client_binary(pid, start_time_us, path, false, ops, &bin, err, sizeof(err))) {
        set_tracked_bin_id_state(pid, start_time_us, BIN_ID_REJECTED);
        emit_log("PID %d 二进制身份核验失败: %s", pid, err);
        mark_tracked_pin_failed(pid, start_time_us);
        return;
    }

    uint64_t rva = 0, cvar_ptr_rva = 0;
    bool need_recover = false;
    pthread_mutex_lock(&g_lock);
    bool cached = lookup_offset_locked(bin.uuid_str, &rva, &cvar_ptr_rva);
    if (!cached && g_cache_load_degraded) need_recover = true;
    pthread_mutex_unlock(&g_lock);

    if (need_recover) {
        (void)sync_and_persist_offsets_ex(
            cache_dir, cache_file, cache_uid,
            ops->cache_read, ops->cache_write,
            false, NULL, 0, 0, NULL, NULL
        );
        pthread_mutex_lock(&g_lock);
        cached = lookup_offset_locked(bin.uuid_str, &rva, &cvar_ptr_rva);
        pthread_mutex_unlock(&g_lock);
    }

    if (!cached) {
        /* Full parse including __cstring scan, re-confirming running image identity matches bin */
        cnwow_binary_info_t full_bin;
        if (!resolve_verified_client_binary(pid, start_time_us, path, true, ops, &full_bin, err, sizeof(err)) ||
            !cnwow_verify_running_binary_identity(&bin, &full_bin, err, sizeof(err))) {
            set_tracked_bin_id_state(pid, start_time_us, BIN_ID_REJECTED);
            emit_log("PID %d 校准前镜像身份核验失败: %s", pid, err);
            mark_tracked_pin_failed(pid, start_time_us);
            return;
        }
        bin = full_bin;

        uint64_t cal_inst_id = 0;
        uint64_t cal_gen = 0;
        bool cal_still_active = false;
        pthread_mutex_lock(&g_lock);
        for (int i = 0; i < g_proc_count; i++) {
            if (g_procs[i].pid == pid && g_procs[i].start_time_us == start_time_us && !g_procs[i].session_revoked) {
                g_procs[i].bin_id_state = BIN_ID_VERIFIED;
                g_procs[i].calibrating = true;
                cal_inst_id = g_procs[i].instance_id;
                cal_gen = g_procs[i].session_gen;
                cal_still_active = true;
            }
        }
        pthread_mutex_unlock(&g_lock);
        if (!cal_still_active) return;
        broadcast_state();
        emit_log("本机暂无匹配记录 [%s] (UUID %.8s…)，正在识别游戏版本…",
                 cnwow_flavor_name(flavor), bin.uuid_str);

        cnwow_calibration_t cal;
        memset(&cal, 0, sizeof(cal));
        bool cal_ok = ops->calibrate_running(pid, start_time_us, &bin, &cal);
        if (cal_ok && !ops->verify_instance(pid, start_time_us)) {
            set_tracked_bin_id_state(pid, start_time_us, BIN_ID_REJECTED);
            cal_ok = false;
            snprintf(cal.error, sizeof(cal.error), "目标进程在校准提交前已退出或 PID 已复用");
        }

        sidecar_offset_entry_t record = {0};
        bool cache_saved = false, extra_pending = false;
        bool evicted_old = false;
        bool session_still_eligible = true;

        if (cal_ok) {
            /* R20 C37: Re-verify instance/session eligibility BEFORE writing shared cache or logging success. */
            session_still_eligible = false;
            pthread_mutex_lock(&g_lock);
            for (int i = 0; i < g_proc_count; i++) {
                if (proc_matches_session_locked(&g_procs[i], pid, start_time_us, cal_inst_id, cal_gen) &&
                    !g_procs[i].session_revoked) {
                    session_still_eligible = true;
                    break;
                }
            }
            pthread_mutex_unlock(&g_lock);
            if (!session_still_eligible) {
                broadcast_state();
                return;
            }

            session_cal_commit_ctx_t commit_ctx = {
                .pid = pid,
                .start_time_us = start_time_us,
                .instance_id = cal_inst_id,
                .session_gen = cal_gen,
            };
            cache_sync_result_t sres;
            (void)sync_and_persist_offsets_checked(
                cache_dir, cache_file, cache_uid,
                ops->cache_read, ops->cache_write,
                true, bin.uuid_str, cal.uncensor_rva, cal.cvar_ptr_rva,
                session_cal_commit_eligible_locked, &commit_ctx,
                &sres
            );
            if (sres.commit_aborted) {
                broadcast_state();
                return;
            }
            evicted_old = sres.evicted_old;
            if (!sres.entry_accepted) {
                cal_ok = false;
                snprintf(cal.error, sizeof(cal.error), "%s",
                         sres.entry_conflict
                             ? "同 UUID 偏移记录与现有缓存冲突，已保留原有记录并拒绝提交"
                             : "校准记录未能写入偏移缓存");
            } else {
                record.schema_ver = SIDECAR_SCHEMA_VER;
                snprintf(record.uuid, sizeof(record.uuid), "%s", bin.uuid_str);
                record.bound_uncensor_rva = cal.uncensor_rva;
                record.bound_cvar_ptr_rva = cal.cvar_ptr_rva;
                record.cxa_guard_rva = cal.guard_rva;
                if (flavor == CNWOW_FLAVOR_RETAIL) record.locale_db_rva = cal.locale_db_rva;
                if (record.cxa_guard_rva || record.locale_db_rva) {
                    /* Read back the actual record below, including a possible concurrent retry. */
                    (void)save_session_sidecar(ops, cache_dir, cache_uid, &record);
                } else {
                    (void)retry_pending_sidecar(ops, cache_dir, cache_uid);
                }
            }
        }

        bool committed_to_session = false;
        if (cal_ok) {
            pthread_mutex_lock(&g_lock);
            for (int i = 0; i < g_proc_count; i++) {
                if (proc_matches_session_locked(&g_procs[i], pid, start_time_us, cal_inst_id, cal_gen) &&
                    !g_procs[i].session_revoked) {
                    g_procs[i].calibrating = false;
                    g_procs[i].need_restart = true;
                    g_procs[i].restart_reason = RESTART_REASON_NEW_BUILD_CALIBRATED;
                    g_procs[i].first_effect = FIRST_EFFECT_UNKNOWN;
                    g_procs[i].cal_record = record;
                    cache_saved = calibration_saved_locked(&record, &extra_pending);
                    committed_to_session = true;
                }
            }
            pthread_mutex_unlock(&g_lock);
        } else {
            bool wake_retail = false;
            pthread_mutex_lock(&g_lock);
            for (int i = 0; i < g_proc_count; i++) {
                if (proc_matches_session_locked(&g_procs[i], pid, start_time_us, cal_inst_id, cal_gen)) {
                    if (cal.identity_fail != CNWOW_ID_FAIL_NONE) {
                        apply_identity_fail_locked(&g_procs[i], cal.identity_fail);
                    }
                    g_procs[i].calibrating = false;
                    g_procs[i].pin_done = true;
                    g_procs[i].pin_ok = false;
                    g_procs[i].first_effect = FIRST_EFFECT_FAILED;
                    if (g_procs[i].flavor == CNWOW_FLAVOR_RETAIL &&
                        g_procs[i].bin_id_state == BIN_ID_VERIFIED &&
                        !g_procs[i].session_revoked &&
                        !g_procs[i].paused_launch) {
                        g_procs[i].retail_bin = bin;
                        wake_retail = true;
                    }
                }
            }
            if (wake_retail) {
                g_retail_wake_seq++;
                pthread_cond_broadcast(&g_watch_cond);
            }
            pthread_mutex_unlock(&g_lock);
        }

        if (cal_ok && committed_to_session) {
            if (evicted_old) {
                emit_log("提示: 偏移缓存已满 (%d 条)，已自动淘汰最早的旧版本记录", MAX_OFFSETS);
            }
            if (!cache_saved) {
                emit_log("[警告] 游戏版本识别完成，缓存写盘失败。请保持后台运行，完全退出游戏后重开");
            } else if (extra_pending) {
                emit_log("[警告] 游戏版本识别完成，基本信息已保存，扩展信息暂未保存。请完全退出游戏后重开");
            } else {
                emit_log("游戏版本识别完成，已自动缓存。请完全退出游戏，再从战网启动");
            }
        } else if (!cal_ok) {
            emit_log("游戏版本识别失败，原因是 %s", cal.error[0] ? cal.error : "未知错误");
        }
        broadcast_state();
        return;
    }

    /* Populate verified Retail binary + cached g_LocaleDB anchor BEFORE releasing BIN_ID_VERIFIED */
    uint64_t inst_id = 0, sess_gen = 0;
    pthread_mutex_lock(&g_lock);
    uint64_t cached_locale_db_rva = 0ULL;
    if (flavor == CNWOW_FLAVOR_RETAIL) {
        sidecar_offset_entry_t sc;
        if (lookup_sidecar_for_main_locked(bin.uuid_str, rva, cvar_ptr_rva, &sc) == SIDECAR_MATCH_VALID &&
            sc.locale_db_rva != 0ULL) {
            cached_locale_db_rva = sc.locale_db_rva;
        }
    }
    for (int i = 0; i < g_proc_count; i++) {
        if (g_procs[i].pid == pid && g_procs[i].start_time_us == start_time_us) {
            inst_id = g_procs[i].instance_id;
            sess_gen = g_procs[i].session_gen;
            if (flavor == CNWOW_FLAVOR_RETAIL) {
                g_procs[i].retail_bin = bin;
                g_procs[i].retail_locale_db_rva = cached_locale_db_rva;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_lock);

    /* Binary identity confirmed: release Retail loading screen thread immediately in parallel,
     * independent of whether pin_target succeeds or fails. */
    set_tracked_bin_id_state(pid, start_time_us, BIN_ID_VERIFIED);

    phase1_ctx_t pctx = { pid, start_time_us, inst_id, sess_gen, flavor, rva };
    cnwow_pin_report_t rep;
    memset(&rep, 0, sizeof(rep));
    ops->pin_target(pid, start_time_us, &bin, rva, cvar_ptr_rva, on_uncensor_phase1, &pctx, &rep);
    if (rep.identity_fail != CNWOW_ID_FAIL_NONE) {
        pthread_mutex_lock(&g_lock);
        for (int i = 0; i < g_proc_count; i++) {
            if (g_procs[i].pid == pid && g_procs[i].start_time_us == start_time_us) {
                apply_identity_fail_locked(&g_procs[i], rep.identity_fail);
                break;
            }
        }
        pthread_mutex_unlock(&g_lock);
    }
    if (rep.late_intercepts > 0) {
        emit_log("登录阶段补充拦截 [%s] (PID %d): 重新压回 %llu 次",
                 cnwow_flavor_name(flavor), pid, (unsigned long long)rep.late_intercepts);
    }

    /* Retry deferred saves once on a warm launch. Never block initial handling,
     * never publish an auxiliary file ahead of its primary file. */
    pthread_mutex_lock(&g_lock);
    bool main_dirty = g_cache_dirty;
    pthread_mutex_unlock(&g_lock);
    bool main_ok = !main_dirty || sync_and_persist_offsets_ex(
        cache_dir, cache_file, cache_uid, ops->cache_read, ops->cache_write,
        false, NULL, 0, 0, NULL, NULL);
    bool extra_ok = main_ok && retry_pending_sidecar(ops, cache_dir, cache_uid);
    if ((main_dirty && main_ok) || extra_ok) broadcast_state();
}

static void *uncensor_worker(void *arg) {
    worker_arg_t *wa = (worker_arg_t *)arg;
    pid_t pid = wa->pid;
    uint64_t start_time_us = wa->start_time_us;
    cnwow_flavor_t flavor = wa->flavor;
    char path[4096];
    snprintf(path, sizeof(path), "%s", wa->path);
    free(wa);

    run_uncensor_target_with_ops(
        pid, start_time_us, flavor, path, &k_real_uncensor_ops,
        CACHE_DIR, CACHE_FILE, default_cache_required_uid()
    );
    return NULL;
}


bool real_spawn_uncensor_worker(pid_t pid, uint64_t start_time_us, cnwow_flavor_t flavor, const char *path) {
    worker_arg_t *wa = (worker_arg_t *)malloc(sizeof(worker_arg_t));
    if (!wa) return false;
    wa->pid = pid;
    wa->start_time_us = start_time_us;
    wa->flavor = flavor;
    snprintf(wa->path, sizeof(wa->path), "%s", path);
    pthread_t th;
    if (pthread_create(&th, NULL, uncensor_worker, wa) != 0) {
        free(wa);
        return false;
    }
    pthread_detach(th);
    return true;
}


static const retail_patch_ops_t k_real_retail_ops = {
    .verify_instance = cnwow_verify_proc_start_us,
    .verify_bin_id   = is_tracked_bin_id_verified,
    .patch_direct    = cnwow_patch_retail_locale_direct_ex,
};

/*
 * Confirm live (pid, expected_start_us) AND shared binary-identity state (BIN_ID_VERIFIED) BEFORE
 * performing any Retail g_LocaleDB direct read/patch. Returns false with zero patch callbacks if
 * the process exited, PID was reused, or binary identity is still pending / was rejected.
 */
bool retail_execute_todo_item(
    pid_t pid,
    uint64_t expected_start_us,
    const cnwow_binary_info_t *bin,
    uint64_t locale_db_rva,
    const retail_patch_ops_t *ops,
    cnwow_retail_direct_t *out
) {
    if (out) memset(out, 0, sizeof(*out));
    if (!ops || !ops->verify_instance || !ops->verify_bin_id || !ops->patch_direct ||
        expected_start_us == 0 || !bin || !bin->valid || locale_db_rva == 0ULL) {
        return false;
    }
    if (!ops->verify_instance(pid, expected_start_us)) return false;
    if (!ops->verify_bin_id(pid, expected_start_us)) return false;

    ops->patch_direct(pid, expected_start_us, bin, locale_db_rva, RETAIL_TARGET_EXP, out);
    return true;
}

static bool resolve_retail_anchor_live(
    pid_t pid,
    uint64_t expected_start_us,
    const cnwow_binary_info_t *bin,
    uint64_t *out_rva,
    uint64_t *out_elapsed_us
) {
    if (out_rva) *out_rva = 0ULL;
    if (out_elapsed_us) *out_elapsed_us = 0ULL;
    if (!bin || !bin->valid || expected_start_us == 0 || !cnwow_verify_proc_start_us(pid, expected_start_us)) {
        return false;
    }
    mach_port_t task = MACH_PORT_NULL;
    if (cnwow_attach_task(pid, &task) != KERN_SUCCESS || task == MACH_PORT_NULL) return false;
    if (!cnwow_verify_proc_start_us(pid, expected_start_us)) {
        mach_port_deallocate(mach_task_self(), task);
        return false;
    }

    uint64_t base = 0;
    char m[32] = {0};
    uint64_t deadline = helper_monotonic_ms() + 10000ULL;
    while (helper_is_running() && helper_monotonic_ms() < deadline) {
        if (cnwow_get_main_base(task, &base, m, sizeof(m)) && base != 0) break;
        usleep(1000);
    }
    if (base == 0) {
        mach_port_deallocate(mach_task_self(), task);
        return false;
    }

    /* Wait for 4-page __text decryption sentinel (2ms cadence) before 4-thread resolve */
    bool dec_ready = false;
    while (helper_is_running() && helper_monotonic_ms() < deadline) {
        uint32_t srets = 0;
        if (cnwow_is_text_decrypted_sentinel(task, base, bin, &srets)) {
            dec_ready = true;
            break;
        }
        if ((kill(pid, 0) != 0 && errno == ESRCH) || !cnwow_verify_proc_start_us(pid, expected_start_us)) {
            break;
        }
        usleep(2000);
    }

    bool ok = false;
    if (dec_ready) {
        for (int attempt = 0; attempt < 3 && helper_is_running(); attempt++) {
            if (attempt > 0) {
                usleep(100000);
                if (!cnwow_verify_proc_start_us(pid, expected_start_us)) break;
            }
            if (cnwow_resolve_locale_db_rva(task, base, bin, out_rva, out_elapsed_us)) {
                ok = true;
                break;
            }
        }
    }
    mach_port_deallocate(mach_task_self(), task);
    return ok;
}

void retail_format_give_up_log(
    pid_t pid,
    bool anchor_failed,
    bool write_failed,
    bool conflict,
    char *buf,
    size_t cap
) {
    if (!buf || cap == 0) return;
    if (anchor_failed) {
        snprintf(buf, cap,
                 "正式服载入界面 (PID %d): 未定位到 g_LocaleDB 静态锚点（反和谐不受影响），已停止监听",
                 pid);
    } else if (write_failed) {
        snprintf(buf, cap,
                 "正式服载入界面 (PID %d): g_LocaleDB 运行时表写入失败且未能恢复，已停止监听",
                 pid);
    } else if (conflict) {
        snprintf(buf, cap,
                 "正式服载入界面 (PID %d): g_LocaleDB 运行时表检测到结果冲突（未尝试写入），已停止监听",
                 pid);
    } else {
        snprintf(buf, cap,
                 "正式服载入界面 (PID %d): 2分钟内 g_LocaleDB 未出现运行时解析表（反和谐不受影响），已停止监听",
                 pid);
    }
}

void *retail_thread(void *arg) {
    (void)arg;
    bool cur_urgent_qos = false;
    while (helper_is_running()) {
        pid_t todo_pid[MAX_PROCS];
        uint64_t todo_start[MAX_PROCS];
        uint64_t todo_inst_id[MAX_PROCS];
        uint64_t todo_session_gen[MAX_PROCS];
        cnwow_binary_info_t todo_bin[MAX_PROCS];
        uint64_t todo_locale_rva[MAX_PROCS];
        retail_plan_t todo_plan[MAX_PROCS];
        int ntodo = 0;

        pid_t gave_up_pids[MAX_PROCS];
        bool gave_up_anchor_failed[MAX_PROCS];
        bool gave_up_write_failed[MAX_PROCS];
        bool gave_up_conflict[MAX_PROCS];
        uint64_t gave_up_attempts[MAX_PROCS];
        uint64_t gave_up_nodes[MAX_PROCS];
        uint64_t gave_up_bytes[MAX_PROCS];
        uint64_t gave_up_cfail[MAX_PROCS];
        uint64_t gave_up_cshort[MAX_PROCS];
        bool gave_up_gap[MAX_PROCS];
        bool gave_up_rshort[MAX_PROCS];
        bool gave_up_dfail[MAX_PROCS];
        int ngave = 0;

        bool any_urgent = false;
        uint64_t now_ms = helper_monotonic_ms();
        uint64_t rseq = 0;

        /* R45 (Option 1A): Global pause applies ONLY to newly launched windows (`paused_launch=true`),
         * which `retail_proc_eligible_locked` already excludes. Already-running authorized sessions
         * cleanly finish their ~1.5s g_LocaleDB patch/confirm without stalling or silently timing out. */
        pthread_mutex_lock(&g_lock);
        rseq = g_retail_wake_seq;
        for (int i = 0; i < g_proc_count; i++) {
            if (!retail_proc_eligible_locked(&g_procs[i])) continue;
            retail_plan_t plan = retail_plan_next(&g_procs[i], now_ms, &any_urgent);
            if (plan == RETAIL_PLAN_GIVE_UP) {
                g_procs[i].retail_gave_up = true;
                g_procs[i].retail_done = true;
                gave_up_pids[ngave] = g_procs[i].pid;
                gave_up_anchor_failed[ngave] = g_procs[i].retail_anchor_failed;
                gave_up_write_failed[ngave] = g_procs[i].retail_write_failed;
                gave_up_conflict[ngave] = g_procs[i].retail_conflict;
                gave_up_attempts[ngave] = g_procs[i].retail_scan_attempts;
                gave_up_nodes[ngave] = g_procs[i].retail_last_nodes;
                gave_up_bytes[ngave] = g_procs[i].retail_last_bytes;
                gave_up_cfail[ngave] = g_procs[i].retail_last_cfail;
                gave_up_cshort[ngave] = g_procs[i].retail_last_cshort;
                gave_up_gap[ngave] = g_procs[i].retail_last_gap;
                gave_up_rshort[ngave] = g_procs[i].retail_last_rshort;
                gave_up_dfail[ngave] = g_procs[i].retail_last_dfail;
                ngave++;
            } else if (plan == RETAIL_PLAN_RESOLVE_ANCHOR ||
                       plan == RETAIL_PLAN_PATCH ||
                       plan == RETAIL_PLAN_CONFIRM) {
                if (plan != RETAIL_PLAN_RESOLVE_ANCHOR) {
                    g_procs[i].last_retail_scan_ms = now_ms;
                }
                todo_pid[ntodo] = g_procs[i].pid;
                todo_start[ntodo] = g_procs[i].start_time_us;
                todo_inst_id[ntodo] = g_procs[i].instance_id;
                todo_session_gen[ntodo] = g_procs[i].session_gen;
                todo_bin[ntodo] = g_procs[i].retail_bin;
                todo_locale_rva[ntodo] = g_procs[i].retail_locale_db_rva;
                todo_plan[ntodo] = plan;
                ntodo++;
            }
        }
        pthread_mutex_unlock(&g_lock);

        if (any_urgent != cur_urgent_qos) {
            pthread_set_qos_class_self_np(any_urgent ? QOS_CLASS_USER_INTERACTIVE : QOS_CLASS_UTILITY, 0);
            cur_urgent_qos = any_urgent;
        }

        if (ngave > 0) {
            for (int i = 0; i < ngave; i++) {
                char msg[256];
                retail_format_give_up_log(gave_up_pids[i], gave_up_anchor_failed[i],
                                          gave_up_write_failed[i], gave_up_conflict[i], msg, sizeof(msg));
                if (!gave_up_anchor_failed[i] && !gave_up_write_failed[i] && !gave_up_conflict[i]) {
                    emit_log("%s [扫描=%llu次, 节点=%llu, 读=%.1fKB, 缺口=%d, 根短=%d, 子短=%llu, 子错=%llu, 桶错=%d]",
                             msg,
                             (unsigned long long)gave_up_attempts[i],
                             (unsigned long long)gave_up_nodes[i],
                             (double)gave_up_bytes[i] / 1024.0,
                             gave_up_gap[i] ? 1 : 0,
                             gave_up_rshort[i] ? 1 : 0,
                             (unsigned long long)gave_up_cshort[i],
                             (unsigned long long)gave_up_cfail[i],
                             gave_up_dfail[i] ? 1 : 0);
                } else {
                    emit_log("%s", msg);
                }
            }
            broadcast_state();
        }

        const int disp_ver = RETAIL_TARGET_EXP + 1;
        for (int i = 0; i < ntodo && helper_is_running(); i++) {
            if (todo_plan[i] == RETAIL_PLAN_RESOLVE_ANCHOR) {
                uint64_t resolved_rva = 0ULL, resolve_us = 0ULL;
                bool ok_anchor = resolve_retail_anchor_live(
                    todo_pid[i], todo_start[i], &todo_bin[i], &resolved_rva, &resolve_us);

                bool still_valid = false;
                uint64_t main_u = 0ULL, main_c = 0ULL, prev_guard = 0ULL;
                bool has_main = false;
                pthread_mutex_lock(&g_lock);
                for (int j = 0; j < g_proc_count; j++) {
                    if (proc_matches_session_locked(&g_procs[j], todo_pid[i], todo_start[i],
                                                    todo_inst_id[i], todo_session_gen[i]) &&
                        !g_procs[j].session_revoked &&
                        g_procs[j].bin_id_state == BIN_ID_VERIFIED) {
                        still_valid = true;
                        g_procs[j].retail_anchor_attempted = true;
                        if (ok_anchor && resolved_rva != 0ULL) {
                            g_procs[j].retail_locale_db_rva = resolved_rva;
                            has_main = lookup_offset_locked(todo_bin[i].uuid_str, &main_u, &main_c);
                            if (has_main) {
                                sidecar_offset_entry_t prev_sc;
                                if (lookup_sidecar_for_main_locked(todo_bin[i].uuid_str, main_u, main_c, &prev_sc) == SIDECAR_MATCH_VALID) {
                                    prev_guard = prev_sc.cxa_guard_rva;
                                }
                            }
                        } else {
                            g_procs[j].retail_anchor_failed = true;
                        }
                        break;
                    }
                }
                pthread_mutex_unlock(&g_lock);

                if (still_valid && ok_anchor && resolved_rva != 0ULL) {
                    bool sc_accepted = false;
                    bool sc_wrote = false;
                    if (has_main) {
                        sidecar_offset_entry_t sc;
                        memset(&sc, 0, sizeof(sc));
                        sc.schema_ver = SIDECAR_SCHEMA_VER;
                        snprintf(sc.uuid, sizeof(sc.uuid), "%s", todo_bin[i].uuid_str);
                        sc.bound_uncensor_rva = main_u;
                        sc.bound_cvar_ptr_rva = main_c;
                        sc.cxa_guard_rva = prev_guard;
                        sc.locale_db_rva = resolved_rva;
                        sc_wrote = save_background_sidecar(CACHE_DIR, SIDECAR_FILE,
                                                           default_cache_required_uid(), &sc, &sc_accepted);
                    }
                    if (sc_wrote) {
                        emit_log("正式服载入界面 (PID %d): 已自动补齐并保存 g_LocaleDB 锚点 0x%llX (%.1f ms)",
                                 todo_pid[i], (unsigned long long)resolved_rva, (double)resolve_us / 1000.0);
                    } else if (sc_accepted) {
                        emit_log("正式服载入界面 (PID %d): 已自动补齐 g_LocaleDB 锚点 0x%llX (%.1f ms，仅本次内存生效，附表未落盘)",
                                 todo_pid[i], (unsigned long long)resolved_rva, (double)resolve_us / 1000.0);
                    } else {
                        emit_log("正式服载入界面 (PID %d): 本次会话已解析 g_LocaleDB 锚点 0x%llX (%.1f ms，未写入附表缓存)",
                                 todo_pid[i], (unsigned long long)resolved_rva, (double)resolve_us / 1000.0);
                    }
                    any_urgent = true;
                }
                continue;
            }

            cnwow_retail_direct_t res;
            if (!retail_execute_todo_item(todo_pid[i], todo_start[i], &todo_bin[i], todo_locale_rva[i],
                                          &k_real_retail_ops, &res)) {
                continue;
            }
            uint64_t done_ms = helper_monotonic_ms();

            bool found = false;
            bool need_broadcast = false;
            retail_evt_t evt = RETAIL_EVT_NONE;

            pthread_mutex_lock(&g_lock);
            for (int j = 0; j < g_proc_count; j++) {
                if (proc_matches_session_locked(&g_procs[j], todo_pid[i], todo_start[i],
                                                todo_inst_id[i], todo_session_gen[i])) {
                    if (g_procs[j].session_revoked || g_procs[j].bin_id_state != BIN_ID_VERIFIED) {
                        break;
                    }
                    found = true;
                    evt = retail_apply_direct_result(&g_procs[j], todo_plan[i], &res, done_ms, &need_broadcast);
                    if (evt == RETAIL_EVT_CONFIRM_DONE) {
                        g_procs[j].last_confirm_ms = done_ms;
                        g_procs[j].last_confirm_epoch_s = time(NULL);
                    }
                    break;
                }
            }
            pthread_mutex_unlock(&g_lock);

            if (!found) continue;

            double kb = (double)res.bytes_read / 1024.0;
            double ms = (double)res.elapsed_us / 1000.0;
            switch (evt) {
                case RETAIL_EVT_WRITE_FAILED:
                    emit_log("警告: 正式服载入界面 g_LocaleDB 写入失败 (PID %d, 失败=%d, %.2f ms)",
                             todo_pid[i], res.write_failed, ms);
                    break;
                case RETAIL_EVT_CONFLICT:
                    emit_log("警告: 正式服载入界面 g_LocaleDB 结果冲突，未尝试写入 (PID %d, %.2f ms)",
                             todo_pid[i], ms);
                    break;
                case RETAIL_EVT_PATCHED:
                    if (res.patched > 0) {
                        emit_log("正式服载入界面 (PID %d): g_LocaleDB 直达修改 %d 处 → %d.0 (读取 %.1f KB / %llu 节点, %.2f ms，1.5 秒后复核稳定…)",
                                 todo_pid[i], res.patched, disp_ver, kb,
                                 (unsigned long long)res.nodes_visited, ms);
                    } else {
                        emit_log("正式服载入界面 (PID %d): g_LocaleDB 已确认为 %d.0 (%d 处无需修改, 读取 %.1f KB, %.2f ms，1.5 秒后复核稳定…)",
                                 todo_pid[i], disp_ver, res.matched, kb, ms);
                    }
                    break;
                case RETAIL_EVT_CONFIRM_REARMED:
                    if (res.patched > 0) {
                        emit_log("正式服载入界面 (PID %d): g_LocaleDB 复核补修 %d 处 → %d.0 (%.2f ms，继续复核…)",
                                 todo_pid[i], res.patched, disp_ver, ms);
                    } else {
                        emit_log("正式服载入界面 (PID %d): g_LocaleDB 完整基准已更新/换代 (%d 处)，继续复核 (%.2f ms)",
                                 todo_pid[i], res.matched, ms);
                    }
                    break;
                case RETAIL_EVT_CONFIRM_DONE:
                    emit_log("正式服载入界面 (PID %d): g_LocaleDB 复核稳定 (%d 处 = %d.0, 读取 %.1f KB / %llu 节点, 页尾钳位=%llu, %.2f ms)，已完成",
                             todo_pid[i], res.matched, disp_ver, kb,
                             (unsigned long long)res.nodes_visited,
                             (unsigned long long)res.child_page_end_clamps, ms);
                    break;
                case RETAIL_EVT_CONFIRM_UNVERIFIED:
                    emit_log("正式服载入界面 (PID %d): g_LocaleDB 复核未完整确认 (匹配=%d, 缺口=%d, 截断=%d, 根短读=%d, 依赖读错=%d, 子读错=%llu, 子短读=%llu, 页尾钳位=%llu)，已停止监听",
                             todo_pid[i], res.matched, res.capture_gap ? 1 : 0, res.truncated ? 1 : 0,
                             res.root_short_read ? 1 : 0, res.dependent_read_failed ? 1 : 0,
                             (unsigned long long)res.child_read_failures,
                             (unsigned long long)res.child_short_reads,
                             (unsigned long long)res.child_page_end_clamps);
                    break;
                case RETAIL_EVT_NONE:
                default:
                    break;
            }

            if (need_broadcast) broadcast_state();
        }

        long sleep_ns = any_urgent ? 40000000L : 250000000L;
        struct timespec rel = { 0, sleep_ns };
        pthread_mutex_lock(&g_lock);
        if (helper_is_running() && g_retail_wake_seq == rseq) {
            pthread_cond_timedwait_relative_np(&g_watch_cond, &g_lock, &rel);
        }
        pthread_mutex_unlock(&g_lock);
    }
    return NULL;
}

