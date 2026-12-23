#ifndef CNWOW_HELPER_INTERNAL_H
#define CNWOW_HELPER_INTERNAL_H

#include "../core/mach_patcher.h"
#include "instance_lock.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/types.h>

#define SOCK_PATH                  "/var/run/cnwow-patcher.sock"
#define PID_PATH                   "/var/run/cnwow-patcher.pid"
#define CACHE_DIR                  "/Library/Application Support/CN-WoW Patcher"
#define CACHE_FILENAME             "offsets.tsv"
#define CACHE_FILE                 "/Library/Application Support/CN-WoW Patcher/offsets.tsv"
#define SIDECAR_FILENAME           "offsets_v3.tsv"
#define SIDECAR_FILE               "/Library/Application Support/CN-WoW Patcher/offsets_v3.tsv"
#define SIDECAR_SCHEMA_VER         3u

#define MAX_CLIENTS                8
#define MAX_PROCS                  16
#define MAX_OFFSETS                64
#define LOG_RING_CAP               50
#define LOG_MESSAGE_CAP            512
#define LOG_ENTRY_CAP              560
#define CLIENT_INBUF_CAP           1024
#define CLIENT_OUTBUF_CAP          32768
#define HELPER_PROTO_MAJOR         2
#define SNAP_FRAME_MAX_BYTES       24576
#define PIN_WINDOW_MS              3500
#define PATCH_GUARD_MS             20000    /* 20s conservative post-startup login/hotfix guard, then release handle */
#define RETAIL_TARGET_EXP          11       /* 12.0 Midnight (expansion index 11) */
#define RETAIL_ACTIVE_S            120      /* Max startup wait for g_LocaleDB to populate */
#define RETAIL_FAST_WINDOW_MS      15000ULL /* Startup critical window: 40ms cadence (~18 us/check = ~0.04% CPU) */
#define RETAIL_FAST_INTERVAL_MS    40ULL
#define RETAIL_SLOW_INTERVAL_MS    250ULL   /* Slow cold-boot interval (15s..120s) */
#define RETAIL_CONFIRM_DELAY_MS    1500ULL  /* Post-patch stability confirmation delay */
#define RETAIL_STABILITY_LIMIT_MS  15000ULL /* Hard cap on stability re-arms after first direct match */

typedef enum {
    REGION_UNKNOWN     = 0,
    REGION_CN          = 1,
    REGION_NON_CN      = 2,
    REGION_PERM_DENIED = 3,
} cnwow_region_t;

typedef struct {
    int fd;
    bool dead;
    uint32_t negotiated_proto;  /* 1 = legacy STATE only (default), 2 = atomic SNAP_BEGIN/INST/SNAP_END */
    bool caps_inst_v1;          /* true ONLY after explicit HELLO opt-in */
    char inbuf[CLIENT_INBUF_CAP];
    size_t inlen;
    bool in_discard;            /* dropping an overlong unterminated line until '\n' */
    char outbuf[CLIENT_OUTBUF_CAP];
    size_t outlen;
} client_slot_t;

typedef struct {
    char uuid[40];
    uint64_t uncensor_rva;
    uint64_t cvar_ptr_rva;
    bool saved;  /* In memory only. Read from disk, or included in a successful save. */
} offset_entry_t;

typedef struct {
    uint32_t schema_ver;
    char uuid[40];
    uint64_t bound_uncensor_rva;
    uint64_t bound_cvar_ptr_rva;
    uint64_t cxa_guard_rva;
    uint64_t locale_db_rva;
    bool dirty_in_mem;         /* R22: accepted in memory; clear only after an actual disk save */
    uint32_t dirty_clear_mask; /* R53: explicit field-clear intent pending disk recovery */
} sidecar_offset_entry_t;

typedef enum {
    SIDECAR_MATCH_VALID   = 0, /* schema & main (uuid, uncensor_rva, cvar_ptr_rva) all match */
    SIDECAR_MATCH_MISSING = 1, /* main entry valid, no sidecar entry present */
    SIDECAR_MATCH_STALE   = 2, /* sidecar entry exists for uuid, but bound main record/schema differs */
    SIDECAR_MATCH_NO_MAIN = 3, /* main entry absent; sidecar alone is never trusted */
} sidecar_match_status_t;

typedef enum {
    BIN_ID_PENDING  = 0, /* initial state before worker confirms Mach-O identity */
    BIN_ID_VERIFIED = 1, /* live Mach-O verified (and matches disk when disk is readable) */
    BIN_ID_REJECTED = 2, /* instance/binary identity rejected or worker failed to start */
} bin_id_state_t;

typedef enum {
    RESTART_REASON_NONE                 = 0,
    RESTART_REASON_ALREADY_RUNNING      = 1, /* game was already running before helper started */
    RESTART_REASON_NEW_BUILD_CALIBRATED = 2, /* newly calibrated unknown build (first_effect=unknown) */
    RESTART_REASON_UNVERIFIED           = 3, /* first-launch effect could not be verified */
} restart_reason_t;

typedef enum {
    FIRST_EFFECT_NA       = 0, /* skipped, paused, or not applicable */
    FIRST_EFFECT_UNKNOWN  = 1, /* calibrated on unknown build or unverified */
    FIRST_EFFECT_VERIFIED = 2, /* overrideArchive=0 verified after Phase 1 */
    FIRST_EFFECT_LOCKED   = 3, /* default byte locked, CVar readback unavailable */
    FIRST_EFFECT_FAILED   = 4, /* pin failed or CVar remained non-zero */
} first_effect_state_t;

typedef enum {
    RV_COV_UNKNOWN   = 0,
    RV_COV_PARTIAL   = 1,
    RV_COV_COMPLETE  = 2,
    RV_COV_UNDECIDED = 3, /* truncated / overflowed / capture gap */
    RV_COV_CONFLICT  = 4, /* content conflict or revoked session */
} rv_coverage_state_t;

typedef enum {
    RV_STAB_UNCHECKED   = 0,
    RV_STAB_PENDING     = 1,
    RV_STAB_CONFIRMED   = 2,
    RV_STAB_INVALIDATED = 3, /* mutated or generation changed after prior confirm */
} rv_stability_state_t;

#define RV_MAX_HITS 64

typedef struct {
    uint64_t val_addr;
    uint64_t desc_addr;
    uint32_t cur_val;
} rv_hit_entry_t;

typedef struct {
    rv_hit_entry_t items[RV_MAX_HITS];
    int count;
    uint64_t generation;
    bool capacity_overflow;     /* R13: >= 65 distinct val_addr encountered */
    bool node_budget_truncated; /* R13: BFS node budget exhausted */
    bool capture_gap;           /* R13: snapshot/region read incomplete */
    bool same_addr_conflict;    /* R13: duplicate val_addr with differing desc_addr or cur_val */
} rv_hit_set_t;

typedef enum {
    RV_DIFF_EXACT_MATCH        = 0,
    RV_DIFF_MISMATCH           = 1,
    RV_DIFF_UNDECIDED          = 2, /* overflow / truncation / capture gap */
    RV_DIFF_CONTENT_CONFLICT   = 3, /* same val_addr with different desc_addr or cur_val */
    RV_DIFF_GEN_CONFLICT       = 4, /* generation mismatch between ref and cand */
    RV_DIFF_BOTH_EMPTY_UNPROVEN = 5, /* both empty with no independent non-empty expectation */
} rv_diff_verdict_t;

typedef struct {
    int intersection;
    int ref_only;
    int cand_only;
    int content_mismatch;
    bool generation_mismatch;
    bool any_overflow_or_gap;
    rv_diff_verdict_t verdict;
} rv_diff_result_t;

typedef struct {
    bool session_valid;
    bool sample_complete;
    bool expected_set_closed;
    bool cand_equals_expected;
    bool partial_subset_seen;
    bool any_conflict;
    bool prior_confirmed;
    bool recheck_clean_same_gen;
    bool content_or_gen_changed;
    bool phase_ended_or_retriggerable;
} rv_contract_input_t;

typedef struct {
    rv_coverage_state_t coverage;
    rv_stability_state_t stability;
    bool allow_fallback_to_legacy;
    bool allow_stop_waiting;
    bool stop_immediately;
} rv_contract_output_t;

/* Captured by value while holding g_lock, formatted after unlock. */
typedef struct {
    uint32_t attempts;
    uint32_t nodes, bytes, child_errors, child_short, page_clamps; /* last scan */
    bool gap, truncated, root_short, bucket_error;
    cnwow_retail_checks_t totals; /* candidate checks across this instance */
} retail_scan_log_t;

typedef struct {
    pid_t pid;
    uint64_t start_time_us;
    uint64_t instance_id;       /* R10: monotonic unique ID within daemon server_epoch */
    uint64_t session_gen;       /* R4: bumped/revoked to reject stale callbacks */
    bool session_revoked;       /* R4: per-instance revocation barrier */
    time_t launch_epoch_s;      /* R10: wall-clock launch timestamp for UI disambiguation */
    time_t last_confirm_epoch_s;/* R11: wall-clock timestamp of last real instance confirmation */
    uint64_t last_confirm_ms;   /* R11: monotonic timestamp of last real instance confirmation */
    cnwow_flavor_t flavor;
    char path[4096];
    bin_id_state_t bin_id_state;
    bool pin_started;
    bool pin_done;
    bool pin_ok;
    int32_t cvar_val_after;     /* 0 = verified active, >0 = missed, -1 = unknown */
    bool calibrating;
    bool need_restart;
    restart_reason_t restart_reason;
    first_effect_state_t first_effect;
    sidecar_offset_entry_t cal_record;  /* Expected main binding and optional fields. Never sent over IPC. */
    bool paused_launch;         /* launched while anti-censorship was paused */
    bool non_cn_skipped;        /* portal != CN: non-CN servers are uncensored & unblocked natively */
    bool region_unknown;        /* Config.wtf missing or no valid portal: fail-closed skip */
    bool region_perm_denied;    /* Config.wtf unreadable due to EPERM/EACCES (macOS TCC on external/protected dir) */
    bool unsupported_flavor_skipped; /* flavor not in supported allowlist (Retail / Forever only) */
    bool path_unknown_boot;     /* pre-existing candidate seen at boot with transient proc_pidpath failure */
    /* Retail locale patching (CN Retail only, pure g_LocaleDB direct pointer engine) */
    cnwow_binary_info_t retail_bin;
    uint64_t retail_locale_db_rva;
    bool retail_anchor_attempted;
    bool retail_anchor_failed;
    uint64_t launch_ms;
    uint64_t last_retail_scan_ms;
    uint64_t retail_first_match_ms;
    uint64_t retail_confirm_at_ms;
    bool retail_patched;        /* true once g_LocaleDB runtime map matched & written cleanly */
    bool retail_confirmed;      /* true ONLY once +1.5s stability check confirms exact expected set == target */
    bool retail_unverified;     /* true if stability cap reached without clean confirmation */
    bool retail_write_failed;   /* true if mach_vm_write actually failed */
    bool retail_conflict;       /* R47: true if pre-write content/descriptor conflict occurred (0 writes) */
    bool retail_baseline_incomplete; /* R44: true if first patch pass was truncated/incomplete */
    bool retail_done;           /* true after final confirmation or terminal failure */
    bool retail_gave_up;
    rv_coverage_state_t retail_coverage;
    rv_stability_state_t retail_stability;
    rv_hit_set_t retail_expected_set; /* R44: per-session baseline hit identities */
    uint64_t retail_set_gen;          /* R44: baseline generation counter */
    retail_scan_log_t retail_log;
} tracked_proc_t;

typedef struct {
    bool present;
    bool any_verified;
    bool any_locked;
    bool any_pinning;
    bool any_calibrating;
    bool any_need_restart;
    bool any_failed;
    bool any_paused;
    bool any_non_cn;
    bool any_perm_denied;
    bool any_region_unknown;
} state_bucket_t;

typedef ssize_t (*cache_read_fn_t)(int fd, void *buf, size_t len);
typedef bool (*cache_write_fn_t)(
    const char *dir,
    const char *path,
    const char *content,
    size_t len,
    uid_t required_uid
);

typedef enum {
    CACHE_LOAD_OK      = 0,
    CACHE_LOAD_MISSING = 1,
    CACHE_LOAD_FAILED  = 2,
} cache_load_status_t;

typedef bool (*cache_pre_commit_fn_t)(void *ctx);

typedef struct {
    bool entry_accepted;    /* true iff !add_entry or add_entry was accepted into in-memory cache */
    bool entry_conflict;    /* true iff add_entry was rejected due to same-UUID conflict */
    bool commit_aborted;    /* true iff pre_commit_check_locked aborted commit (e.g. C45 session revoked) */
    bool evicted_old;       /* true iff add_entry evicted an oldest dynamic record */
    bool wrote_disk;        /* true iff atomic disk write succeeded */
    bool recovery_conflict; /* true iff degraded-cache recovery discarded >=1 conflicting session record */
    bool persisted;         /* true iff on-disk cache reflects current accepted table */
} cache_sync_result_t;

typedef struct {
    bool (*verify_instance)(pid_t pid, uint64_t expected_start_us);
    bool (*inspect_disk)(const char *path, bool scan_strings, cnwow_binary_info_t *out, char *err, size_t errcap);
    bool (*inspect_running)(pid_t pid, uint64_t expected_start_us, const char *path, bool scan_strings,
                            cnwow_binary_info_t *out, char *err, size_t errcap);
    bool (*calibrate_running)(pid_t pid, uint64_t expected_start_us, const cnwow_binary_info_t *bin,
                              cnwow_calibration_t *out);
    bool (*pin_target)(pid_t pid, uint64_t expected_start_us, const cnwow_binary_info_t *bin,
                       uint64_t rva, uint64_t cvar_ptr_rva, cnwow_pin_phase1_cb_t on_phase1,
                       void *cb_ctx, cnwow_pin_report_t *rep);
    cache_read_fn_t cache_read;
    cache_write_fn_t cache_write;
} uncensor_target_ops_t;

typedef enum {
    CAL_STEP_RETRY    = 0, /* transient / incomplete / decrypting -> continue startup retries */
    CAL_STEP_OK       = 1, /* calibrated successfully */
    CAL_STEP_TERMINAL = 2, /* deterministic rejection (exit/identity/conflict/truncated) -> stop immediately */
} cal_step_result_t;

typedef cal_step_result_t (*cal_attempt_fn_t)(void *ctx, cnwow_calibration_t *out);

typedef struct {
    bool baseline_established;
    bool scan_err_logged;
    uint64_t ms_since_heartbeat;
} watch_ctx_t;

typedef struct {
    int (*scan_processes)(cnwow_proc_t *out, int max_count, bool *out_bnet_running);
    cnwow_region_t (*classify_region_fn)(const char *exec_path, char *out_portal, size_t cap);
    bool (*spawn_worker)(pid_t pid, uint64_t start_time_us, cnwow_flavor_t flavor, const char *path);
} watch_ops_t;

typedef enum {
    RETAIL_PLAN_WAIT           = 0, /* Not due yet */
    RETAIL_PLAN_RESOLVE_ANCHOR = 1, /* One-time ~20ms on-demand g_LocaleDB anchor self-heal if sidecar lacked it */
    RETAIL_PLAN_PATCH          = 2, /* Direct g_LocaleDB bounded BFS walk + surgical 4-byte write */
    RETAIL_PLAN_CONFIRM        = 3, /* Post-1.5s stability verification pass via g_LocaleDB */
    RETAIL_PLAN_GIVE_UP        = 4, /* 2-min window expired without g_LocaleDB populating a parsed table */
} retail_plan_t;

typedef enum {
    RETAIL_EVT_NONE = 0,
    RETAIL_EVT_PATCHED,
    RETAIL_EVT_CONFIRM_REARMED,
    RETAIL_EVT_CONFIRM_DONE,
    RETAIL_EVT_CONFIRM_UNVERIFIED,
    RETAIL_EVT_WRITE_FAILED,
    RETAIL_EVT_CONFLICT,
} retail_evt_t;

typedef struct {
    bool (*verify_instance)(pid_t pid, uint64_t expected_start_us);
    bool (*verify_bin_id)(pid_t pid, uint64_t expected_start_us);
    int (*patch_direct)(pid_t pid, uint64_t expected_start_us, const cnwow_binary_info_t *bin,
                        uint64_t locale_db_rva, int target_expansion, cnwow_retail_direct_t *out);
} retail_patch_ops_t;

/* ---- Shared State Owned by helper/cnwow_helper.c ---- */
extern volatile sig_atomic_t g_running;
extern pthread_mutex_t g_lock;
extern pthread_cond_t  g_watch_cond;
extern uint64_t g_watch_wake_seq;
extern uint64_t g_retail_wake_seq;
extern tracked_proc_t g_procs[MAX_PROCS];
extern int g_proc_count;
extern bool g_proc_cap_exceeded;
extern uint64_t g_next_instance_id;
extern uint64_t g_worker_tick_seq;
extern uint64_t g_watcher_last_tick_ms;
extern bool g_bnet_running;
extern bool g_uncensor_enabled;
extern bool g_fast_gear;
extern time_t g_wake_until;

bool helper_is_running(void);
void log_cache_startup(int count, bool read_failed, bool init_pending);
void helper_request_stop(void);
uint64_t wall_now_us(void);
uint64_t helper_monotonic_ms(void);
uint64_t alloc_instance_id_locked(void);
#ifdef CNWOW_HELPER_TEST
extern uint64_t (*g_test_monotonic_ms_fn)(void);
#endif

/* ---- Shared State & API Owned by helper/ipc_server.c ---- */
extern client_slot_t g_clients[MAX_CLIENTS];
extern int g_client_count;
extern uint64_t g_server_epoch;
extern uint64_t g_snapshot_seq;
extern char g_log_ring[LOG_RING_CAP][LOG_ENTRY_CAP];
extern int g_log_ring_head;
extern int g_log_ring_count;

void init_server_epoch_locked(void);
void queue_to_client_locked(client_slot_t *c, const char *data, size_t len);
void flush_client_outbuf_locked(client_slot_t *c);
void send_line_to_fd_locked(int fd, const char *line);
void broadcast_line_locked(const char *line);
void emit_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
bool is_supported_flavor(cnwow_flavor_t flavor);
int encode_sip_ipc_status(int sip_rc);
void build_state_line_locked(char *buf, size_t cap);
size_t build_snapshot_frames_locked(uint64_t seq, char *buf, size_t cap);
void broadcast_state(void);
void handle_client_cmd(int fd, const char *line);
int extract_client_lines(client_slot_t *c, const char *chunk, size_t n, bool eof,
                         char out_lines[][CLIENT_INBUF_CAP], int max_lines,
                         size_t *out_consumed);
bool is_permitted_client_uid(uid_t euid);

/* ---- Shared State & API Owned by helper/offset_cache.c ---- */
extern offset_entry_t g_offsets[MAX_OFFSETS];
extern int g_offset_count;
extern bool g_cache_load_degraded;
extern bool g_cache_dirty;
extern sidecar_offset_entry_t g_sidecar_offsets[MAX_OFFSETS];
extern int g_sidecar_count;
extern bool g_sidecar_load_degraded;

uid_t default_cache_required_uid(void);
bool atomic_write_file_in_dir(
    const char *dir,
    const char *path,
    const char *content,
    size_t len,
    uid_t required_uid
);
bool add_offset_locked(const char *uuid, uint64_t uncensor_rva, uint64_t cvar_ptr_rva, bool *out_evicted);
bool lookup_offset_locked(const char *uuid, uint64_t *out_rva, uint64_t *out_cvar_ptr);
void parse_offset_line_into_stage(
    const char *line,
    offset_entry_t *staged,
    int *inout_count
);
cache_load_status_t read_offsets_stage_from_dir(
    const char *dir,
    const char *path,
    uid_t required_uid,
    cache_read_fn_t read_fn,
    offset_entry_t *stage,
    int *stage_count
);
bool sync_and_persist_offsets_checked(
    const char *dir,
    const char *path,
    uid_t required_uid,
    cache_read_fn_t read_fn,
    cache_write_fn_t write_fn,
    bool add_entry,
    const char *uuid,
    uint64_t uncensor_rva,
    uint64_t cvar_ptr_rva,
    cache_pre_commit_fn_t pre_commit_check_locked,
    void *pre_commit_ctx,
    cache_sync_result_t *out_res
);
bool sync_and_persist_offsets_detailed(
    const char *dir,
    const char *path,
    uid_t required_uid,
    cache_read_fn_t read_fn,
    cache_write_fn_t write_fn,
    bool add_entry,
    const char *uuid,
    uint64_t uncensor_rva,
    uint64_t cvar_ptr_rva,
    cache_sync_result_t *out_res
);
bool sync_and_persist_offsets_full(
    const char *dir,
    const char *path,
    uid_t required_uid,
    cache_read_fn_t read_fn,
    cache_write_fn_t write_fn,
    bool add_entry,
    const char *uuid,
    uint64_t uncensor_rva,
    uint64_t cvar_ptr_rva,
    bool *out_evicted,
    bool *out_wrote_disk,
    bool *out_recovery_conflict
);
bool sync_and_persist_offsets_ex(
    const char *dir,
    const char *path,
    uid_t required_uid,
    cache_read_fn_t read_fn,
    cache_write_fn_t write_fn,
    bool add_entry,
    const char *uuid,
    uint64_t uncensor_rva,
    uint64_t cvar_ptr_rva,
    bool *out_evicted,
    bool *out_wrote_disk
);
cache_load_status_t load_offsets_at_ex(
    const char *dir,
    const char *path,
    uid_t required_uid,
    cache_read_fn_t read_fn,
    bool *out_save_ok
);
void load_offsets(void);

/* ---- R5 Version- & Content-Bound Sidecar Cache API (offsets_v3.tsv) ---- */
void parse_sidecar_line_into_stage(
    const char *line,
    sidecar_offset_entry_t *staged,
    int *inout_count
);
cache_load_status_t read_sidecar_stage_from_dir(
    const char *dir,
    const char *path,
    uid_t required_uid,
    cache_read_fn_t read_fn,
    sidecar_offset_entry_t *out_staged,
    int *out_count
);
bool add_sidecar_offset_locked(const sidecar_offset_entry_t *entry, bool *out_evicted);
int prune_orphan_sidecar_locked(void);
bool calibration_saved_locked(const sidecar_offset_entry_t *expected, bool *extra_pending);
bool sidecar_dirty_locked(void);
sidecar_match_status_t lookup_sidecar_for_main_locked(
    const char *uuid,
    uint64_t main_uncensor_rva,
    uint64_t main_cvar_ptr_rva,
    sidecar_offset_entry_t *out
);
cache_load_status_t load_sidecar_at_ex(
    const char *dir,
    const char *path,
    uid_t required_uid,
    cache_read_fn_t read_fn
);
#define SIDECAR_CLEAR_NONE      0u
#define SIDECAR_CLEAR_CXA_GUARD (1u << 0)
#define SIDECAR_CLEAR_LOCALE_DB (1u << 1)

bool sync_and_persist_sidecar_merged_ex(
    const char *dir,
    const char *path,
    uid_t required_uid,
    cache_read_fn_t read_fn,
    cache_write_fn_t write_fn,
    const sidecar_offset_entry_t *opt_add,
    uint32_t clear_mask,
    bool *out_accepted,
    bool *out_evicted
);
bool sync_and_persist_sidecar_at_ex(
    const char *dir,
    const char *path,
    uid_t required_uid,
    cache_read_fn_t read_fn,
    cache_write_fn_t write_fn,
    const sidecar_offset_entry_t *opt_add,
    bool *out_accepted,
    bool *out_evicted
);
bool persist_sidecar_at_ex(
    const char *dir,
    const char *path,
    uid_t required_uid,
    cache_write_fn_t write_fn,
    const sidecar_offset_entry_t *opt_add,
    bool *out_accepted,
    bool *out_evicted
);

/* ---- Pure Result Verification API Owned by helper/result_verifier.c ---- */
void rv_hit_set_init(rv_hit_set_t *s, uint64_t generation);
void rv_hit_set_add(rv_hit_set_t *s, uint64_t val_addr, uint64_t desc_addr, uint32_t cur_val);
void rv_compare_sets(const rv_hit_set_t *ref, const rv_hit_set_t *cand, rv_diff_result_t *out);
void rv_evaluate_contract(const rv_contract_input_t *in, rv_contract_output_t *out);
retail_plan_t retail_plan_next(
    const tracked_proc_t *p,
    uint64_t now_ms,
    bool *out_urgent
);
retail_evt_t retail_apply_direct_result(
    tracked_proc_t *p,
    retail_plan_t plan,
    const cnwow_retail_direct_t *res,
    uint64_t done_ms,
    bool *out_broadcast
);
bool retail_proc_eligible_locked(const tracked_proc_t *p);

/* ---- Session & Worker Runner API Owned by helper/session_runner.c ---- */
bool run_calibrate_retry_loop(
    cal_attempt_fn_t attempt_fn,
    void *ctx,
    int max_attempts,
    useconds_t sleep_us,
    cnwow_calibration_t *out,
    int *out_attempts
);
bool real_pin_target_binary(
    pid_t pid,
    uint64_t expected_start_us,
    const cnwow_binary_info_t *bin,
    uint64_t rva,
    uint64_t cvar_ptr_rva,
    cnwow_pin_phase1_cb_t on_phase1,
    void *cb_ctx,
    cnwow_pin_report_t *rep
);
void set_tracked_bin_id_state(pid_t pid, uint64_t start_time_us, bin_id_state_t state);
void revoke_tracked_session_locked(tracked_proc_t *p);
bool is_tracked_bin_id_verified(pid_t pid, uint64_t expected_start_us);
void run_uncensor_target_with_ops(
    pid_t pid,
    uint64_t start_time_us,
    cnwow_flavor_t flavor,
    const char *path,
    const uncensor_target_ops_t *ops,
    const char *cache_dir,
    const char *cache_file,
    uid_t cache_uid
);
bool real_spawn_uncensor_worker(pid_t pid, uint64_t start_time_us, cnwow_flavor_t flavor, const char *path);
bool retail_execute_todo_item(
    pid_t pid,
    uint64_t expected_start_us,
    const cnwow_binary_info_t *bin,
    uint64_t locale_db_rva,
    const retail_patch_ops_t *ops,
    cnwow_retail_direct_t *out
);
void retail_format_give_up_log(
    pid_t pid,
    bool anchor_failed,
    bool write_failed,
    bool conflict,
    const retail_scan_log_t *scan,
    char *buf,
    size_t cap
);
bool save_background_sidecar(const char *dir, const char *path, uid_t uid,
                             const sidecar_offset_entry_t *record, bool *accepted);
void *retail_thread(void *arg);

/* ---- Process Watcher API Owned by helper/proc_watcher.c ---- */
cnwow_region_t classify_region(const char *exec_path, char *out_portal, size_t cap);
void emit_perm_denied_log(pid_t pid, cnwow_flavor_t flavor);
void watch_step(
    watch_ctx_t *wctx,
    const watch_ops_t *ops,
    uint32_t *out_sleep_ms,
    uint64_t *out_seq_before_sleep
);
void *watch_thread(void *arg);

#endif /* CNWOW_HELPER_INTERNAL_H */
