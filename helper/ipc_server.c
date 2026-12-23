#include "helper_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <sys/socket.h>

client_slot_t g_clients[MAX_CLIENTS] = {{0}};
int g_client_count = 0;
uint64_t g_server_epoch = 1;
uint64_t g_snapshot_seq = 0;

char g_log_ring[LOG_RING_CAP][LOG_ENTRY_CAP] = {{0}};
int g_log_ring_head = 0;
int g_log_ring_count = 0;

void init_server_epoch_locked(void) {
    uint64_t e = wall_now_us();
    g_server_epoch = (e > 0) ? e : 1ULL;
    g_snapshot_seq = 0;
}

/* Non-blocking framed write helper: attempts immediate send when queue is empty,
 * buffers any short-write / EAGAIN remainder for main()'s select(wfds) drain. */
void queue_to_client_locked(client_slot_t *c, const char *data, size_t len) {
    if (!c || c->dead || len == 0) return;
    const char *p = data;
    size_t rem = len;

    if (c->outlen == 0) {
        while (rem > 0) {
            ssize_t n = send(c->fd, p, rem, 0);
            if (n > 0) {
                p += (size_t)n;
                rem -= (size_t)n;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                c->dead = true;
                return;
            }
        }
    }

    if (rem > 0) {
        if (c->outlen + rem > CLIENT_OUTBUF_CAP) {
            c->dead = true;
            return;
        }
        memcpy(c->outbuf + c->outlen, p, rem);
        c->outlen += rem;
    }
}

void flush_client_outbuf_locked(client_slot_t *c) {
    if (!c || c->dead || c->outlen == 0) return;
    size_t off = 0;
    while (off < c->outlen) {
        ssize_t n = send(c->fd, c->outbuf + off, c->outlen - off, 0);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            c->dead = true;
            c->outlen = 0;
            return;
        }
    }
    if (off > 0) {
        size_t left = c->outlen - off;
        if (left > 0) memmove(c->outbuf, c->outbuf + off, left);
        c->outlen = left;
    }
}

void send_line_to_fd_locked(int fd, const char *line) {
    size_t len = strlen(line);
    for (int i = 0; i < g_client_count; i++) {
        if (g_clients[i].fd == fd && !g_clients[i].dead) {
            queue_to_client_locked(&g_clients[i], line, len);
            break;
        }
    }
}

void broadcast_line_locked(const char *line) {
    size_t len = strlen(line);
    for (int i = 0; i < g_client_count; i++) {
        if (!g_clients[i].dead) {
            queue_to_client_locked(&g_clients[i], line, len);
        }
    }
}

void emit_log(const char *fmt, ...) {
    char msg[LOG_MESSAGE_CAP];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    time_t now = time(NULL);
    struct tm lt;
    localtime_r(&now, &lt);

    char entry[LOG_ENTRY_CAP];
    snprintf(entry, sizeof(entry), "[%02d:%02d:%02d] %s",
             lt.tm_hour, lt.tm_min, lt.tm_sec, msg);

    char line[LOG_ENTRY_CAP + 8];
    snprintf(line, sizeof(line), "LOG\t%s\n", entry);

    pthread_mutex_lock(&g_lock);
    snprintf(g_log_ring[g_log_ring_head], LOG_ENTRY_CAP, "%s", entry);
    g_log_ring_head = (g_log_ring_head + 1) % LOG_RING_CAP;
    if (g_log_ring_count < LOG_RING_CAP) g_log_ring_count++;
    broadcast_line_locked(line);
    pthread_mutex_unlock(&g_lock);
}


bool is_supported_flavor(cnwow_flavor_t flavor) {
    return (flavor == CNWOW_FLAVOR_RETAIL || flavor == CNWOW_FLAVOR_FOREVER);
}

static void accumulate_proc_state(state_bucket_t *b, const tracked_proc_t *p) {
    if (p->unsupported_flavor_skipped) return;
    b->present = true;
    /* R20: monotonic revocation takes precedence over any prior active/pinning/restart state */
    if (p->session_revoked) b->any_failed = true;
    else if (p->non_cn_skipped) b->any_non_cn = true;
    else if (p->region_perm_denied) b->any_perm_denied = true;
    else if (p->region_unknown) b->any_region_unknown = true;
    else if (p->paused_launch) b->any_paused = true;
    else if (p->calibrating) b->any_calibrating = true;
    else if (p->need_restart) b->any_need_restart = true;
    else if (p->pin_done) {
        if (p->pin_ok && p->cvar_val_after == 0)
            b->any_verified = true;
        else if (p->pin_ok && p->cvar_val_after < 0)
            b->any_locked = true;
        else
            b->any_failed = true;
    } else if (p->pin_started) {
        b->any_pinning = true;
    }
}

static const char *resolve_bucket_state(const state_bucket_t *b, bool is_global) {
    if (!b->present) {
        return (is_global && !g_uncensor_enabled) ? "paused" : "idle";
    }
    if (b->any_calibrating) return "calibrating";
    if (b->any_pinning) return "pinning";
    if (b->any_failed) return "failed";
    if (b->any_need_restart) return "need_restart";
    if (b->any_locked) return "locked";
    if (b->any_perm_denied) return "perm_denied";
    if (b->any_region_unknown) return "region_unknown";
    if (b->any_verified && b->any_paused) return "partial";
    if (b->any_verified) return "active";
    if (b->any_paused) return "paused";
    if (b->any_non_cn) return "non_cn";
    return "idle";
}

int encode_sip_ipc_status(int sip_rc) {
    if (sip_rc == 0) return 1;  /* allowed (debugging restrictions disabled) */
    if (sip_rc > 0)  return 0;  /* confirmed restricted (EPERM) */
    return -1;                  /* detection failed / unknown */
}

typedef struct {
    int sip_ipc;
    bool bnet_running;
    bool has_game;
    bool has_forever;
    bool has_retail;
    int active_proc_count;
    const char *uncensor_state;
    const char *forever_state;
    const char *retail_state;
    bool enabled;
    bool fast_gear;
    int rpatch;
    bool any_perm_denied;
} state_summary_t;

static void compute_state_summary_locked(state_summary_t *out) {
    int active_proc_count = 0;
    state_bucket_t all_b, forever_b, retail_b;
    memset(&all_b, 0, sizeof(all_b));
    memset(&forever_b, 0, sizeof(forever_b));
    memset(&retail_b, 0, sizeof(retail_b));
    bool any_retail_confirmed = false;
    bool any_retail_verifying = false;
    bool any_retail_unverified = false;
    bool any_retail_scanning = false;
    bool any_retail_gave_up = false;
    bool any_retail_write_failed = false;
    bool any_retail_conflict = false;

    for (int i = 0; i < g_proc_count; i++) {
        if (g_procs[i].unsupported_flavor_skipped) continue;
        active_proc_count++;
        accumulate_proc_state(&all_b, &g_procs[i]);
        if (g_procs[i].flavor == CNWOW_FLAVOR_FOREVER) {
            accumulate_proc_state(&forever_b, &g_procs[i]);
        } else if (g_procs[i].flavor == CNWOW_FLAVOR_RETAIL) {
            accumulate_proc_state(&retail_b, &g_procs[i]);
            if (!g_procs[i].non_cn_skipped && !g_procs[i].region_perm_denied &&
                !g_procs[i].region_unknown && !g_procs[i].paused_launch &&
                !g_procs[i].need_restart && !g_procs[i].calibrating &&
                !g_procs[i].session_revoked &&
                g_procs[i].bin_id_state != BIN_ID_REJECTED &&
                !(g_procs[i].bin_id_state != BIN_ID_VERIFIED && g_procs[i].pin_done && !g_procs[i].pin_ok)) {
                if (g_procs[i].retail_write_failed) {
                    any_retail_write_failed = true;
                } else if (g_procs[i].retail_conflict) {
                    any_retail_conflict = true;
                } else if (g_procs[i].retail_patched) {
                    if (g_procs[i].retail_unverified) any_retail_unverified = true;
                    else if (g_procs[i].retail_confirmed) any_retail_confirmed = true;
                    else any_retail_verifying = true;
                } else if (g_procs[i].retail_gave_up) {
                    any_retail_gave_up = true;
                } else {
                    any_retail_scanning = true;
                }
            }
        }
    }
    bool has_game = (active_proc_count > 0);
    bool any_retail_touched = (any_retail_confirmed || any_retail_verifying || any_retail_unverified);

    int rpatch = 0;
    if (any_retail_write_failed) rpatch = 3;
    else if (any_retail_conflict) rpatch = 7;
    else if (any_retail_touched && (any_retail_gave_up || any_retail_scanning)) rpatch = 4;
    else if (any_retail_unverified) rpatch = 5;
    else if (any_retail_verifying) rpatch = 6;
    else if (any_retail_confirmed) rpatch = 1;
    else if (any_retail_gave_up) rpatch = 2;

    out->sip_ipc = encode_sip_ipc_status(cnwow_check_sip_debug_allowed());
    out->bnet_running = g_bnet_running;
    out->has_game = has_game;
    out->has_forever = forever_b.present;
    out->has_retail = retail_b.present;
    out->active_proc_count = active_proc_count;
    out->uncensor_state = resolve_bucket_state(&all_b, true);
    out->forever_state  = resolve_bucket_state(&forever_b, false);
    out->retail_state   = resolve_bucket_state(&retail_b, false);
    out->enabled = g_uncensor_enabled;
    out->fast_gear = g_fast_gear;
    out->rpatch = rpatch;
    out->any_perm_denied = all_b.any_perm_denied;
}

static const char *proc_single_state_token(const tracked_proc_t *p) {
    state_bucket_t b;
    memset(&b, 0, sizeof(b));
    accumulate_proc_state(&b, p);
    return resolve_bucket_state(&b, false);
}

static const char *flavor_wire_token(cnwow_flavor_t f) {
    if (f == CNWOW_FLAVOR_FOREVER) return "forever";
    if (f == CNWOW_FLAVOR_RETAIL)  return "retail";
    return "unknown";
}

static const char *restart_reason_token(restart_reason_t r) {
    switch (r) {
        case RESTART_REASON_ALREADY_RUNNING:      return "already_running";
        case RESTART_REASON_NEW_BUILD_CALIBRATED: return "new_build_calibrated";
        case RESTART_REASON_UNVERIFIED:           return "unverified";
        case RESTART_REASON_NONE:
        default:                                  return "none";
    }
}

static const char *first_effect_token(first_effect_state_t f) {
    switch (f) {
        case FIRST_EFFECT_UNKNOWN:  return "unknown";
        case FIRST_EFFECT_VERIFIED: return "verified";
        case FIRST_EFFECT_LOCKED:   return "locked";
        case FIRST_EFFECT_FAILED:   return "failed";
        case FIRST_EFFECT_NA:
        default:                    return "na";
    }
}

static const char *rv_cov_token(rv_coverage_state_t c) {
    switch (c) {
        case RV_COV_PARTIAL:   return "partial";
        case RV_COV_COMPLETE:  return "complete";
        case RV_COV_UNDECIDED: return "undecided";
        case RV_COV_CONFLICT:  return "conflict";
        case RV_COV_UNKNOWN:
        default:               return "unknown";
    }
}

static const char *rv_stab_token(rv_stability_state_t s) {
    switch (s) {
        case RV_STAB_PENDING:     return "pending";
        case RV_STAB_CONFIRMED:   return "confirmed";
        case RV_STAB_INVALIDATED: return "invalidated";
        case RV_STAB_UNCHECKED:
        default:                  return "unchecked";
    }
}

static const char *proc_retail_rpatch_token(const tracked_proc_t *p) {
    if (!p || p->flavor != CNWOW_FLAVOR_RETAIL) return "na";
    if (p->non_cn_skipped || p->region_perm_denied || p->region_unknown ||
        p->paused_launch || p->need_restart || p->calibrating ||
        p->session_revoked || p->bin_id_state == BIN_ID_REJECTED ||
        (p->bin_id_state != BIN_ID_VERIFIED && p->pin_done && !p->pin_ok)) {
        return "na";
    }
    if (p->retail_write_failed) return "3";
    if (p->retail_conflict) return "7";
    if (p->retail_patched) {
        if (p->retail_unverified) return "5";
        if (p->retail_confirmed)  return "1";
        return "6";
    }
    if (p->retail_gave_up) return "2";
    return "0";
}

void build_state_line_locked(char *buf, size_t cap) {
    state_summary_t s;
    compute_state_summary_locked(&s);
    snprintf(buf, cap,
             "STATE\tsip=%d\tbnet=%d\tgame=%d\tforever=%d\tretail=%d\tprocs=%d\tuncensor=%s\tfstate=%s\trstate=%s\tenabled=%d\tgear=%s\trpatch=%d\tperm=%d\n",
             s.sip_ipc, s.bnet_running ? 1 : 0, s.has_game ? 1 : 0,
             s.has_forever ? 1 : 0, s.has_retail ? 1 : 0, s.active_proc_count,
             s.uncensor_state, s.forever_state, s.retail_state,
             s.enabled ? 1 : 0, s.fast_gear ? "fast" : "idle", s.rpatch,
             s.any_perm_denied ? 1 : 0);
}

/*
 * Build a complete atomic Protocol v2 snapshot (SNAP_BEGIN + exact `count` INST lines + SNAP_END)
 * into `buf` (max SNAP_FRAME_MAX_BYTES). Returns total byte length on success, or 0 if `buf`
 * cannot hold the entire frame (never emits a truncated partial snapshot).
 * Privacy invariant: emits ONLY anonymous server-epoch instance_id and wall-clock timestamps —
 * NEVER raw PID, absolute addresses, file paths, or character names.
 */
size_t build_snapshot_frames_locked(uint64_t seq, char *buf, size_t cap) {
    if (!buf || cap == 0) return 0;
    if (cap > SNAP_FRAME_MAX_BYTES) cap = SNAP_FRAME_MAX_BYTES;

    state_summary_t s;
    compute_state_summary_locked(&s);
    uint64_t epoch = g_server_epoch ? g_server_epoch : 1ULL;
    bool cap_trunc = g_proc_cap_exceeded || (g_proc_count >= MAX_PROCS);
    long long wage_ms = -1;
    if (g_watcher_last_tick_ms > 0) {
        uint64_t now_ms = helper_monotonic_ms();
        wage_ms = (now_ms >= g_watcher_last_tick_ms) ? (long long)(now_ms - g_watcher_last_tick_ms) : 0LL;
    }

    size_t pos = 0;
    int n = snprintf(buf + pos, cap - pos,
                     "SNAP_BEGIN\tepoch=%llu\tseq=%llu\tcount=%d\tcap_trunc=%d"
                     "\twseq=%llu\twage_ms=%lld"
                     "\tsip=%d\tbnet=%d\tgame=%d\tforever=%d\tretail=%d\tprocs=%d"
                     "\tuncensor=%s\tfstate=%s\trstate=%s\tenabled=%d\tgear=%s\trpatch=%d\tperm=%d\n",
                     (unsigned long long)epoch, (unsigned long long)seq,
                     s.active_proc_count, cap_trunc ? 1 : 0,
                     (unsigned long long)g_worker_tick_seq, wage_ms,
                     s.sip_ipc, s.bnet_running ? 1 : 0, s.has_game ? 1 : 0,
                     s.has_forever ? 1 : 0, s.has_retail ? 1 : 0, s.active_proc_count,
                     s.uncensor_state, s.forever_state, s.retail_state,
                     s.enabled ? 1 : 0, s.fast_gear ? "fast" : "idle", s.rpatch,
                     s.any_perm_denied ? 1 : 0);
    if (n < 0 || (size_t)n >= cap - pos) return 0;
    pos += (size_t)n;

    int emitted = 0;
    for (int i = 0; i < g_proc_count; i++) {
        const tracked_proc_t *p = &g_procs[i];
        if (p->unsupported_flavor_skipped) continue;
        uint64_t iid = p->instance_id ? p->instance_id : (uint64_t)(i + 1);
        const char *st_tok = proc_single_state_token(p);
        const char *rp_tok = proc_retail_rpatch_token(p);
        const char *rcov_tok = (p->flavor == CNWOW_FLAVOR_RETAIL) ? rv_cov_token(p->retail_coverage) : "na";
        const char *rstab_tok = (p->flavor == CNWOW_FLAVOR_RETAIL) ? rv_stab_token(p->retail_stability) : "na";
        long long lts = (long long)p->launch_epoch_s;
        long long cts = (long long)p->last_confirm_epoch_s;
        bool extra_pending = false;
        bool saved = p->need_restart && p->restart_reason == RESTART_REASON_NEW_BUILD_CALIBRATED &&
                     calibration_saved_locked(&p->cal_record, &extra_pending);

        n = snprintf(buf + pos, cap - pos,
                     "INST\tepoch=%llu\tseq=%llu\tid=%llu\tflavor=%s\tstate=%s"
                     "\trestart=%d\treason=%s\tpersisted=%d%s\tfirst=%s"
                     "\trpatch=%s\trcov=%s\trstab=%s\tlaunch_ts=%lld\tconfirm_ts=%lld\n",
                     (unsigned long long)epoch, (unsigned long long)seq,
                     (unsigned long long)iid,
                     flavor_wire_token(p->flavor), st_tok,
                     p->need_restart ? 1 : 0,
                     restart_reason_token(p->restart_reason),
                     saved ? 1 : 0, extra_pending ? "\textra_pending=1" : "",
                     first_effect_token(p->first_effect),
                     rp_tok, rcov_tok, rstab_tok, lts, cts);
        if (n < 0 || (size_t)n >= cap - pos) return 0;
        pos += (size_t)n;
        emitted++;
    }

    if (emitted != s.active_proc_count) return 0;

    n = snprintf(buf + pos, cap - pos,
                 "SNAP_END\tepoch=%llu\tseq=%llu\tcount=%d\n",
                 (unsigned long long)epoch, (unsigned long long)seq, emitted);
    if (n < 0 || (size_t)n >= cap - pos) return 0;
    pos += (size_t)n;
    return pos;
}

static void queue_atomic_payload_locked(client_slot_t *c, const char *data, size_t len) {
    if (!c || c->dead || len == 0) return;
    /* Slow-reader isolation: if the entire frame cannot fit into the client's remaining outbuf,
     * drop ONLY this slow client rather than emitting a half-frame. */
    if (c->outlen + len > CLIENT_OUTBUF_CAP) {
        c->dead = true;
        return;
    }
    queue_to_client_locked(c, data, len);
}

void broadcast_state(void) {
    char legacy_line[512];
    char *snap_buf = NULL;
    size_t snap_len = 0;

    pthread_mutex_lock(&g_lock);
    bool any_v2 = false;
    bool any_v1 = false;
    for (int i = 0; i < g_client_count; i++) {
        if (g_clients[i].dead) continue;
        if (g_clients[i].caps_inst_v1) any_v2 = true;
        else any_v1 = true;
    }

    if (any_v1) {
        build_state_line_locked(legacy_line, sizeof(legacy_line));
    }
    if (any_v2) {
        g_snapshot_seq++;
        snap_buf = (char *)malloc(SNAP_FRAME_MAX_BYTES);
        if (snap_buf) {
            snap_len = build_snapshot_frames_locked(g_snapshot_seq, snap_buf, SNAP_FRAME_MAX_BYTES);
        }
    }

    for (int i = 0; i < g_client_count; i++) {
        if (g_clients[i].dead) continue;
        if (g_clients[i].caps_inst_v1) {
            if (snap_buf && snap_len > 0) {
                queue_atomic_payload_locked(&g_clients[i], snap_buf, snap_len);
            }
        } else if (any_v1) {
            queue_to_client_locked(&g_clients[i], legacy_line, strlen(legacy_line));
        }
    }
    pthread_mutex_unlock(&g_lock);
    free(snap_buf);
}

static void handle_hello_cmd(int fd, const char *line) {
    /* Parse HELLO\tproto=<N>\tcaps=<comma-separated> */
    uint32_t req_proto = 0;
    bool proto_valid = false;
    bool req_inst_v1 = false;
    const char *p = line + 5; /* right after "HELLO" */
    while (*p == '\t') {
        p++;
        const char *end = strchr(p, '\t');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len > 6 && strncmp(p, "proto=", 6) == 0) {
            char numbuf[32];
            size_t nlen = len - 6;
            if (nlen > 0 && nlen < sizeof(numbuf) && p[6] >= '0' && p[6] <= '9') {
                memcpy(numbuf, p + 6, nlen);
                numbuf[nlen] = '\0';
                char *ep = NULL;
                unsigned long v = strtoul(numbuf, &ep, 10);
                if (ep && *ep == '\0' && v >= 1UL && v <= 0xFFFFFFFFUL) {
                    req_proto = (uint32_t)v;
                    proto_valid = true;
                } else {
                    proto_valid = false;
                }
            } else {
                proto_valid = false;
            }
        } else if (len > 5 && strncmp(p, "caps=", 5) == 0) {
            const char *c = p + 5;
            size_t clen = len - 5;
            const char *cur = c;
            const char *cend = c + clen;
            while (cur < cend) {
                const char *comma = memchr(cur, ',', (size_t)(cend - cur));
                size_t toklen = comma ? (size_t)(comma - cur) : (size_t)(cend - cur);
                if (toklen == 7 && memcmp(cur, "inst_v1", 7) == 0) {
                    req_inst_v1 = true;
                }
                if (!comma) break;
                cur = comma + 1;
            }
        }
        if (!end) break;
        p = end;
    }

    char *snap_buf = (char *)malloc(SNAP_FRAME_MAX_BYTES);
    pthread_mutex_lock(&g_lock);
    client_slot_t *target = NULL;
    for (int i = 0; i < g_client_count; i++) {
        if (g_clients[i].fd == fd && !g_clients[i].dead) {
            target = &g_clients[i];
            break;
        }
    }
    if (target) {
        uint64_t epoch = g_server_epoch ? g_server_epoch : 1ULL;
        if (proto_valid && req_proto == HELPER_PROTO_MAJOR) {
            target->negotiated_proto = HELPER_PROTO_MAJOR;
            target->caps_inst_v1 = req_inst_v1;
            char ok_line[160];
            snprintf(ok_line, sizeof(ok_line),
                     "HELLO_OK\tproto=%d\tepoch=%llu\tcaps=%s\n",
                     HELPER_PROTO_MAJOR, (unsigned long long)epoch,
                     req_inst_v1 ? "inst_v1" : "");
            queue_to_client_locked(target, ok_line, strlen(ok_line));
            if (req_inst_v1 && snap_buf) {
                g_snapshot_seq++;
                size_t slen = build_snapshot_frames_locked(g_snapshot_seq, snap_buf, SNAP_FRAME_MAX_BYTES);
                if (slen > 0) queue_atomic_payload_locked(target, snap_buf, slen);
            }
        } else if (proto_valid && req_proto == 1) {
            target->negotiated_proto = 1;
            target->caps_inst_v1 = false;
            char ok_line[160];
            snprintf(ok_line, sizeof(ok_line),
                     "HELLO_OK\tproto=1\tepoch=%llu\tcaps=\n",
                     (unsigned long long)epoch);
            queue_to_client_locked(target, ok_line, strlen(ok_line));
        } else {
            target->negotiated_proto = 1;
            target->caps_inst_v1 = false;
            char err_line[160];
            snprintf(err_line, sizeof(err_line),
                     "HELLO_ERR\treason=unsupported_proto\tmin_proto=1\tmax_proto=%d\n",
                     HELPER_PROTO_MAJOR);
            queue_to_client_locked(target, err_line, strlen(err_line));
        }
    }
    pthread_mutex_unlock(&g_lock);
    free(snap_buf);
}

void handle_client_cmd(int fd, const char *line) {
    if (strcmp(line, "ENABLED\t0") == 0 || strcmp(line, "ENABLED\t1") == 0) {
        bool next = (line[8] == '1');
        bool changed = false;
        pthread_mutex_lock(&g_lock);
        if (g_uncensor_enabled != next) {
            g_uncensor_enabled = next;
            changed = true;
            g_watch_wake_seq++;
            pthread_cond_broadcast(&g_watch_cond);
        }
        pthread_mutex_unlock(&g_lock);
        if (changed) {
            emit_log(next ? "反和谐已启用（后台此后新识别的游戏窗口将自动生效）"
                          : "反和谐已暂停（仅影响后台此后新识别的游戏窗口，已接管窗口保持现状）");
            broadcast_state();
        }
    } else if (strcmp(line, "WAKE") == 0) {
        pthread_mutex_lock(&g_lock);
        g_wake_until = time(NULL) + 15;
        g_fast_gear = g_uncensor_enabled;
        g_watch_wake_seq++;
        pthread_cond_broadcast(&g_watch_cond);
        pthread_mutex_unlock(&g_lock);
        broadcast_state();
    } else if (strncmp(line, "HELLO", 5) == 0 && (line[5] == '\0' || line[5] == '\t')) {
        handle_hello_cmd(fd, line);
    } else if (strcmp(line, "PING") == 0 || strcmp(line, "STATUS") == 0) {
        char st[512];
        char *snap_buf = NULL;
        pthread_mutex_lock(&g_lock);
        client_slot_t *target = NULL;
        for (int i = 0; i < g_client_count; i++) {
            if (g_clients[i].fd == fd && !g_clients[i].dead) {
                target = &g_clients[i];
                break;
            }
        }
        if (target) {
            if (target->caps_inst_v1) {
                g_snapshot_seq++;
                snap_buf = (char *)malloc(SNAP_FRAME_MAX_BYTES);
                if (snap_buf) {
                    size_t slen = build_snapshot_frames_locked(g_snapshot_seq, snap_buf, SNAP_FRAME_MAX_BYTES);
                    if (slen > 0) queue_atomic_payload_locked(target, snap_buf, slen);
                }
            } else {
                build_state_line_locked(st, sizeof(st));
                queue_to_client_locked(target, st, strlen(st));
            }
        }
        pthread_mutex_unlock(&g_lock);
        free(snap_buf);
    }
}


/*
 * Stateful per-connection line framer (#14):
 *  - Handles partial commands split across recv() calls without executing incomplete fragments.
 *  - Delivers multiple coalesced lines in order.
 *  - Drops overlong unterminated lines (> CLIENT_INBUF_CAP-1) cleanly until the next '\n'.
 *  - On EOF (eof == true), flushes any remaining valid non-empty trailing line.
 */
int extract_client_lines(client_slot_t *c, const char *chunk, size_t n, bool eof,
                                char out_lines[][CLIENT_INBUF_CAP], int max_lines,
                                size_t *out_consumed) {
    int count = 0;
    size_t i = 0;
    for (; i < n; i++) {
        if (count >= max_lines) break;
        char ch = chunk[i];
        if (c->in_discard) {
            if (ch == '\n') c->in_discard = false;
            continue;
        }
        if (ch == '\n') {
            while (c->inlen > 0 && c->inbuf[c->inlen - 1] == '\r') c->inlen--;
            if (c->inlen > 0) {
                memcpy(out_lines[count], c->inbuf, c->inlen);
                out_lines[count][c->inlen] = '\0';
                count++;
            }
            c->inlen = 0;
        } else {
            if (c->inlen + 1 < CLIENT_INBUF_CAP) {
                c->inbuf[c->inlen++] = ch;
            } else {
                /* Line exceeds buffer cap without '\n': discard until next newline */
                c->inlen = 0;
                c->in_discard = true;
            }
        }
    }
    if (eof && i == n && !c->in_discard && c->inlen > 0 && count < max_lines) {
        while (c->inlen > 0 && c->inbuf[c->inlen - 1] == '\r') c->inlen--;
        if (c->inlen > 0) {
            memcpy(out_lines[count], c->inbuf, c->inlen);
            out_lines[count][c->inlen] = '\0';
            count++;
        }
        c->inlen = 0;
    }
    if (out_consumed) *out_consumed = i;
    return count;
}

/* Allow root (0) and interactive macOS user accounts (UID >= 500, including enterprise AD/LDAP high UIDs),
 * while explicitly rejecting reserved unprivileged/invalid sentinel UIDs (nobody = 65534 / -2, invalid = -1). */
bool is_permitted_client_uid(uid_t euid) {
    if (euid == 0) return true;
    if (euid < 500) return false;
    if (euid == (uid_t)65534 || euid == (uid_t)-2 || euid == (uid_t)-1) return false;
    return true;
}

