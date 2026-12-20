#include "../core/mach_patcher.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>
#include <signal.h>
#include <mach/mach_error.h>

#define CNWOW_PROBE_DEFAULT_PIN_MS 3000u
#define CNWOW_PROBE_MIN_PIN_MS     1u
#define CNWOW_PROBE_MAX_PIN_MS     600000u /* 10 minutes upper bound for diagnostic pin */

/* Polarity matches core/uncensor_pin.c running_flag: 1 = running, 0 = stop requested */
static volatile sig_atomic_t g_running = 1;
static void on_sigint(int sig) {
    (void)sig;
    __atomic_store_n(&g_running, 0, __ATOMIC_RELAXED);
}

static bool probe_is_running(void) {
    return __atomic_load_n(&g_running, __ATOMIC_RELAXED) != 0;
}

static void probe_install_stop_handlers(void) {
    __atomic_store_n(&g_running, 1, __ATOMIC_RELAXED);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigint;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* no SA_RESTART so blocking syscalls/sleeps exit promptly */
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
}

static bool parse_probe_hex_u64(const char *s, bool allow_zero, uint64_t *out) {
    if (!s || !s[0] || !out) return false;
    const char *p = s;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
    }
    if (!p[0]) return false;
    for (const char *q = p; *q; q++) {
        if (!isxdigit((unsigned char)*q)) return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, 16);
    if (errno == ERANGE || !end || *end != '\0') return false;
    if (!allow_zero && v == 0) return false;
    *out = (uint64_t)v;
    return true;
}

static bool parse_probe_duration_ms(const char *s, uint32_t *out) {
    if (!s || !s[0] || !out) return false;
    for (const char *q = s; *q; q++) {
        if (!isdigit((unsigned char)*q)) return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno == ERANGE || !end || *end != '\0') return false;
    if (v < (unsigned long long)CNWOW_PROBE_MIN_PIN_MS ||
        v > (unsigned long long)CNWOW_PROBE_MAX_PIN_MS) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static bool parse_probe_pin_args(
    int argc,
    char **argv,
    uint64_t *out_rva,
    uint64_t *out_cvar_ptr_rva,
    uint32_t *out_duration_ms,
    char *errbuf,
    size_t errcap
) {
    if (!argv || !out_rva || !out_cvar_ptr_rva || !out_duration_ms) return false;
    if (errbuf && errcap > 0) errbuf[0] = '\0';
    if (argc < 3 || argc > 5) {
        if (errbuf && errcap > 0) {
            snprintf(errbuf, errcap, "参数个数错误（需要 1~3 个参数: <rva_hex> [cvar_ptr_rva_hex] [duration_ms]）");
        }
        return false;
    }

    uint64_t rva = 0;
    if (!parse_probe_hex_u64(argv[2], false, &rva)) {
        if (errbuf && errcap > 0) {
            snprintf(errbuf, errcap, "无效的十六进制 RVA: %s", argv[2] ? argv[2] : "(null)");
        }
        return false;
    }

    uint64_t cvar_ptr = 0;
    if (argc >= 4 && !parse_probe_hex_u64(argv[3], true, &cvar_ptr)) {
        if (errbuf && errcap > 0) {
            snprintf(errbuf, errcap, "无效的十六进制 CVar* RVA: %s", argv[3] ? argv[3] : "(null)");
        }
        return false;
    }

    uint32_t dur = CNWOW_PROBE_DEFAULT_PIN_MS;
    if (argc >= 5 && !parse_probe_duration_ms(argv[4], &dur)) {
        if (errbuf && errcap > 0) {
            snprintf(errbuf, errcap, "无效的时长(ms): %s（仅接受 %u~%u 的纯十进制整数）",
                     argv[4] ? argv[4] : "(null)",
                     CNWOW_PROBE_MIN_PIN_MS, CNWOW_PROBE_MAX_PIN_MS);
        }
        return false;
    }

    *out_rva = rva;
    *out_cvar_ptr_rva = cvar_ptr;
    *out_duration_ms = dur;
    return true;
}

static void print_binary_info(const char *label, const char *path) {
    cnwow_binary_info_t info;
    char err[256] = {0};
    printf("  [%s] %s\n", label, path);
    if (access(path, R_OK) != 0) {
        printf("    未安装或不可读\n");
        return;
    }
    if (!cnwow_inspect_binary(path, &info, err, sizeof(err))) {
        printf("    解析失败: %s\n", err);
        return;
    }
    printf("    UUID:            %s\n", info.uuid_str);
    printf("    __TEXT vmaddr:   0x%llX (vmsize 0x%llX)\n",
           (unsigned long long)info.text_vmaddr, (unsigned long long)info.text_vmsize);
    printf("    __TEXT,__text:   RVA 0x%llX .. 0x%llX (%.1f MB)\n",
           (unsigned long long)info.text_sect_rva,
           (unsigned long long)(info.text_sect_rva + info.text_sect_size),
           (double)info.text_sect_size / (1024.0 * 1024.0));
    printf("    __DATA 写保护界: RVA 0x%llX .. 0x%llX (%.1f MB)\n",
           (unsigned long long)info.data_rva_start,
           (unsigned long long)info.data_rva_end,
           (double)(info.data_rva_end - info.data_rva_start) / (1024.0 * 1024.0));
    if (info.has_override_str) {
        printf("    overrideArchive: RVA 0x%llX (已定位)\n",
               (unsigned long long)info.override_str_rva);
    } else {
        printf("    overrideArchive: 未在 __cstring 中找到\n");
    }
}

static int cmd_status(void) {
    printf("=== CN-WoW Patcher (macOS) 环境检查 ===\n");
    int sip = cnwow_check_sip_debug_allowed();
    if (sip == 0) {
        printf("SIP 调试限制:   已放行 (CSR_ALLOW_TASK_FOR_PID = OK)\n");
    } else if (sip == 1) {
        printf("SIP 调试限制:   已启用 (阻止 task_for_pid，需在恢复模式执行 csrutil enable --without debug)\n");
    } else {
        printf("SIP 调试限制:   未知\n");
    }
    printf("当前运行 UID:   %d (%s)\n", (int)geteuid(), geteuid() == 0 ? "root" : "普通用户");
    printf("战网运行状态:   %s\n", cnwow_is_bnet_running() ? "运行中" : "未运行");

    cnwow_proc_t procs[16];
    int n = cnwow_find_wow_procs(procs, 16);
    if (n < 0) {
        printf("运行中 WoW 进程: 读取失败\n");
    } else {
        printf("运行中 WoW 进程: %d 个\n", n);
        for (int i = 0; i < n; i++) {
            printf("  - PID %-6d [%s] %s\n", procs[i].pid, cnwow_flavor_name(procs[i].flavor), procs[i].path);
        }
    }

    printf("\n本机已安装客户端静态分析 (arm64):\n");
    print_binary_info("_forever_", "/Applications/World of Warcraft/_forever_/World of Warcraft.app/Contents/MacOS/World of Warcraft");
    print_binary_info("_retail_",  "/Applications/World of Warcraft/_retail_/World of Warcraft.app/Contents/MacOS/World of Warcraft");
    return 0;
}

static void format_default_byte_str(const cnwow_calibration_t *cal, char *buf, size_t cap) {
    if (!buf || cap == 0) return;
    if (!cal || !cal->cur_default_readable) {
        snprintf(buf, cap, "不可读");
    } else {
        snprintf(buf, cap, "%u", (unsigned)cal->cur_default_val);
    }
}

static int cmd_calibrate(void) {
    printf("=== 闸门 1 & 闸门 2：附加验证 + 自动定位 overrideArchive ===\n");
    if (geteuid() != 0) {
        printf("错误: 请使用 sudo 运行 calibrate (当前 UID=%d)\n", (int)geteuid());
        return 1;
    }
    int sip = cnwow_check_sip_debug_allowed();
    printf("SIP 调试状态: %s\n", sip == 0 ? "已放行 (OK)" : "未放行 (预计会失败)");

    cnwow_proc_t procs[16];
    int n = cnwow_find_wow_procs(procs, 16);
    if (n <= 0) {
        printf("未检测到运行中的 World of Warcraft 进程。请先启动游戏到登录/选人界面后再运行。\n");
        return 1;
    }

    cnwow_proc_t *p = &procs[0];
    printf("目标进程: PID=%d [%s]\n  路径: %s\n", p->pid, cnwow_flavor_name(p->flavor), p->path);

    cnwow_binary_info_t bin;
    char err[256] = {0};
    if (!cnwow_inspect_binary(p->path, &bin, err, sizeof(err))) {
        printf("二进制静态分析失败: %s\n", err);
        return 1;
    }
    printf("UUID: %s | overrideArchive 字符串 RVA: 0x%llX\n",
           bin.uuid_str, (unsigned long long)bin.override_str_rva);

    /* Gate 1: task_for_pid + read ASLR base */
    mach_port_t task = MACH_PORT_NULL;
    kern_return_t kr = cnwow_attach_task(p->pid, &task);
    if (kr != KERN_SUCCESS || task == MACH_PORT_NULL) {
        printf("[闸门 1 失败] task_for_pid(%d) 返回 kr=%d (%s)\n",
               p->pid, kr, mach_error_string(kr));
        return 2;
    }
    printf("[闸门 1 通过] task_for_pid(%d) 成功! task=0x%x\n", p->pid, task);

    uint64_t base = 0;
    char method[64] = {0};
    if (!cnwow_get_main_base(task, &base, method, sizeof(method))) {
        printf("[失败] 无法解析进程 __TEXT ASLR 基址\n");
        mach_port_deallocate(mach_task_self(), task);
        return 3;
    }
    printf("[基址获取] __TEXT base = 0x%llX (via %s)\n", (unsigned long long)base, method);

    /* Verify overrideArchive string in target process memory */
    char str_check[64] = {0};
    if (cnwow_vm_read(task, base + bin.override_str_rva, str_check, sizeof(str_check) - 1)) {
        printf("[内存读验] base+0x%llX 处字符串 = \"%s\"\n",
               (unsigned long long)bin.override_str_rva, str_check);
    } else {
        printf("[警告] 读取目标字符串内存失败\n");
    }

    /* Gate 2: auto-calibrate overrideArchive default-value RVA */
    printf("\n正在自动校准 overrideArchive 默认值偏移 (扫描 %.1f MB 解密代码段)...\n",
           (double)bin.text_sect_size / (1024.0 * 1024.0));
    cnwow_calibration_t cal;
    if (cnwow_auto_calibrate(task, base, &bin, &cal)) {
        printf("[闸门 2 自动校准成功!]\n");
        printf("  ARM64 RET 计数:     %u (__text 已解密, %u 参与线程: 读 %.2fms + 扫 %.2fms)\n",
               cal.ret_count, cal.scan_threads,
               (double)cal.read_text_us / 1000.0, (double)cal.scan_text_us / 1000.0);
        printf("  字符串引用 RVA:     0x%llX\n", (unsigned long long)cal.str_ref_rva);
        printf("  __cxa_guard RVA:    0x%llX\n", (unsigned long long)cal.guard_rva);
        printf("  CVarBool 对象 RVA:  0x%llX\n", (unsigned long long)cal.obj_rva);
        printf("  构造函数 RVA:       0x%llX (field offset = +0x%X)\n",
               (unsigned long long)cal.ctor_rva, cal.field_offset);
        printf("  >>> 反和谐目标 RVA: 0x%llX <<<\n", (unsigned long long)cal.uncensor_rva);
        printf("  CVar* 指针 RVA:     0x%llX\n", (unsigned long long)cal.cvar_ptr_rva);
        if (cal.locale_db_found) {
            printf("  g_LocaleDB RVA:     0x%llX (正式服 12.0 静态锚点)\n",
                   (unsigned long long)cal.locale_db_rva);
        }
        char def_byte_str[32] = {0};
        format_default_byte_str(&cal, def_byte_str, sizeof(def_byte_str));
        printf("  当前默认值字节:     %s\n", def_byte_str);
        printf("  当前 CVar 运行值:   %d\n", cal.cur_cvar_val);
        mach_port_deallocate(mach_task_self(), task);
        return 0;
    }

    printf("[自动校准未命中] %s\n", cal.error);
    mach_port_deallocate(mach_task_self(), task);
    return 4;
}

typedef struct {
    pid_t pid;
    uint64_t start_time_us;
} pin_seen_t;

typedef struct {
    pin_seen_t entries[32];
    int count;
} pin_tracker_t;

static void pin_tracker_prune(pin_tracker_t *tr, const cnwow_proc_t *cur, int n) {
    if (!tr || n < 0) return; /* preserve tracker on transient sysctl failure */
    int w = 0;
    for (int i = 0; i < tr->count; i++) {
        bool alive = false;
        for (int j = 0; j < n; j++) {
            if (tr->entries[i].pid == cur[j].pid &&
                tr->entries[i].start_time_us == cur[j].start_time_us) {
                alive = true;
                break;
            }
        }
        if (alive) {
            if (w != i) tr->entries[w] = tr->entries[i];
            w++;
        }
    }
    tr->count = w;
}

static bool pin_tracker_contains(const pin_tracker_t *tr, pid_t pid, uint64_t start_time_us) {
    for (int i = 0; i < tr->count; i++) {
        if (tr->entries[i].pid == pid && tr->entries[i].start_time_us == start_time_us) {
            return true;
        }
    }
    return false;
}

static void pin_tracker_record(pin_tracker_t *tr, pid_t pid, uint64_t start_time_us) {
    if (pin_tracker_contains(tr, pid, start_time_us)) return;
    if (tr->count < 32) {
        tr->entries[tr->count].pid = pid;
        tr->entries[tr->count].start_time_us = start_time_us;
        tr->count++;
    }
}

static bool pin_tracker_seed_initial(pin_tracker_t *tr, const cnwow_proc_t *initial, int n_init) {
    if (!tr || n_init < 0) return false;
    memset(tr, 0, sizeof(*tr));
    for (int i = 0; i < n_init; i++) {
        pin_tracker_record(tr, initial[i].pid, initial[i].start_time_us);
    }
    return true;
}

static int cmd_pin(uint64_t rva, uint64_t cvar_ptr_rva, uint32_t duration_ms, bool once) {
    if (geteuid() != 0) {
        printf("错误: 请使用 sudo 运行 pin\n");
        return 1;
    }
    if (rva == 0) {
        printf("错误: 无效的目标 RVA: 0\n");
        return 1;
    }

    probe_install_stop_handlers();

    /* Record already-running PIDs (with start_time_us) so we wait for a fresh game launch */
    cnwow_proc_t initial[16];
    int n_init = cnwow_find_wow_procs(initial, 16);
    pin_tracker_t tracker;
    if (!pin_tracker_seed_initial(&tracker, initial, n_init)) {
        printf("错误: 初始进程枚举失败，无法确认已运行 WoW 进程，已安全退出\n");
        return 2;
    }
    if (n_init > 0) {
        printf("注意: 当前已有 %d 个运行中的 WoW 进程，将忽略旧进程，等待新启动的游戏进程...\n", n_init);
    }

    printf("=== 反和谐盲写监视已启动 ===\n");
    printf("目标 RVA: 0x%llX | 校验 CVar* RVA: 0x%llX | 持续窗口: %u ms\n",
           (unsigned long long)rva, (unsigned long long)cvar_ptr_rva, duration_ms);
    printf("等待新游戏进程启动...\n");
    fflush(stdout);

    while (probe_is_running()) {
        cnwow_proc_t cur[16];
        int n = cnwow_find_wow_procs(cur, 16);
        if (n < 0) {
            usleep(5000);
            continue;
        }
        pin_tracker_prune(&tracker, cur, n);
        for (int i = 0; i < n && probe_is_running(); i++) {
            if (!pin_tracker_contains(&tracker, cur[i].pid, cur[i].start_time_us)) {
                pin_tracker_record(&tracker, cur[i].pid, cur[i].start_time_us);
                printf("\n[捕获新进程] PID=%d [%s] %s\n",
                       cur[i].pid, cnwow_flavor_name(cur[i].flavor), cur[i].path);
                fflush(stdout);

                cnwow_binary_info_t bin;
                char err[256] = {0};
                if (!cnwow_inspect_binary(cur[i].path, &bin, err, sizeof(err))) {
                    printf("  [错误] 二进制解析失败: %s\n", err);
                    continue;
                }
                cnwow_pin_report_t rep;
                if (cnwow_pin_uncensor_inst_ex(
                        cur[i].pid, cur[i].start_time_us, &bin, rva, cvar_ptr_rva,
                        duration_ms, 0, &g_running, NULL, NULL, &rep)) {
                    printf("  [成功] mode=%s base=0x%llX target=0x%llX%s\n",
                           rep.used_remap ? "mach_vm_remap共享直写" : "mach_vm_write回退",
                           (unsigned long long)rep.base, (unsigned long long)rep.target_addr,
                           probe_is_running() ? "" : " (已收到停止信号提前结束)");
                    printf("         拦截非零=%llu 次, CVar就绪=%llu ms, 总耗时=%llu ms, 写操作=%llu 次 (CVar清零=%llu)\n",
                           (unsigned long long)rep.saw_nonzero_cnt,
                           (unsigned long long)rep.cvar_init_ms,
                           (unsigned long long)rep.elapsed_ms,
                           (unsigned long long)rep.writes_ok,
                           (unsigned long long)rep.cvar_zero_writes);
                    printf("         2B 指标: CVar 轮询与复核VM读=%llu 次, P1迭代=%llu, P1线程CPU=%.2f ms\n",
                           (unsigned long long)rep.cvar_vm_reads,
                           (unsigned long long)rep.phase1_iters,
                           (double)rep.phase1_cpu_us / 1000.0);
                    printf("         初始值=%u, 结束默认值=%u, 结束后 CVar 运行值=%d\n",
                           (unsigned)rep.first_seen_val,
                           (unsigned)rep.last_seen_val,
                           rep.cvar_val_after);
                } else if (!probe_is_running()) {
                    printf("  [中断] 收到停止信号，已中止等待 (%s)\n", rep.error);
                } else {
                    printf("  [失败] %s\n", rep.error);
                }
                fflush(stdout);
                if (once) return rep.ok ? 0 : (probe_is_running() ? 2 : 130);
            }
        }
        if (probe_is_running()) {
            usleep(5000); /* 5ms poll */
        }
    }
    printf("\n已退出监视。\n");
    return 0;
}

/* Both diagnostic formats use the pre-existing dump command's session.
 * Keep display and traversal separate so a short read can be reported without
 * changing which other sections are requested. */
static void print_raw_dump(mach_port_t task, uint64_t base, pid_t pid,
                           int argc, char **argv) {
    printf("PID=%d base=0x%llX\n", pid, (unsigned long long)base);
    for (int a = 2; a < argc; a++) {
        char *colon = strchr(argv[a], ':');
        if (!colon) continue;
        uint64_t rva = strtoull(argv[a], NULL, 16);
        size_t len = (size_t)strtoull(colon + 1, NULL, 0);
        if (len == 0 || len > 4096) continue;
        uint8_t buf[4096];
        printf("\n=== DUMP RVA 0x%llX (%zu bytes) ===\n", (unsigned long long)rva, len);
        if (!cnwow_vm_read(task, base + rva, buf, len)) {
            printf("  读取失败\n");
            continue;
        }
        for (size_t i = 0; i < len; i += 16) {
            printf("  0x%08llX:", (unsigned long long)(rva + i));
            for (size_t j = 0; j < 16 && i + j < len; j += 4) {
                uint32_t w = 0;
                memcpy(&w, buf + i + j, (i + j + 4 <= len) ? 4 : (len - i - j));
                printf(" %08x", w);
            }
            printf("\n");
        }
    }
}

typedef struct {
    mach_port_t task;
    uint64_t origin;
} report_source_t;

enum { REPORT_WORDS = 128, DETAIL_WORDS = 48, DETAIL_LIMIT = 4, REPORT_REFS = 16 };

static bool describe_reference_image(const cnwow_proc_t *process, cnwow_binary_info_t *image) {
    char message[256] = "";
    if (!cnwow_inspect_binary(process->path, image, message, sizeof message)) {
        printf("二进制静态分析失败: %s\n", message);
        return false;
    }
    printf("PID=%d [%s] UUID=%s\nstr_rva=0x%llX text=0x%llX+0x%llX data=0x%llX-0x%llX\n",
           process->pid, cnwow_flavor_name(process->flavor), image->uuid_str,
           (unsigned long long)image->override_str_rva, (unsigned long long)image->text_sect_rva,
           (unsigned long long)image->text_sect_size, (unsigned long long)image->data_rva_start,
           (unsigned long long)image->data_rva_end);
    return true;
}

static void print_report_rows(report_source_t input, uint64_t offset,
                              uint64_t selected, size_t length) {
    uint32_t rows[REPORT_WORDS];
    if (length > REPORT_WORDS || !cnwow_vm_read(input.task, input.origin + offset,
                                               rows, sizeof(*rows) * length)) {
        printf("  读取 0x%llX 失败\n", (unsigned long long)offset);
        return;
    }
    for (size_t row = 0; row != length; ++row, offset += sizeof(*rows)) {
        const char *prefix = selected == offset ? "  >>" : "    ";
        printf("%s0x%08llX: %08x\n", prefix, (unsigned long long)offset, rows[row]);
    }
}

/* Render the same bounded report as earlier releases. Re-read the index
 * independently of the rendered rows, including when rendering failed. */
static void print_report_section(report_source_t input, cnwow_str_ref_t item, uint64_t first) {
    uint32_t words[REPORT_WORDS];
    const uint64_t half = sizeof(words) / 2;
    uint64_t from = first;
    if (item.ref_rva >= first && item.ref_rva - first >= half) from = item.ref_rva - half;
    print_report_rows(input, from, item.ref_rva, REPORT_WORDS);
    if (!cnwow_vm_read(input.task, input.origin + from, words, sizeof words)) return;

    size_t remaining = DETAIL_LIMIT;
    for (size_t row = 0; remaining && row < REPORT_WORDS; ++row) {
        const uint64_t at = from + row * sizeof(*words);
        if (at <= item.ref_rva || words[row] >> 26 != 0x25u) continue;
        /* Sign-extend the encoded displacement in a wide signed type. */
        const int64_t units = (int64_t)((words[row] & 0x03ffffffu) ^ 0x02000000u) - 0x02000000;
        const uint64_t dest = at + (uint64_t)(units * 4);
        printf("\n--- BL @0x%llX -> 0x%llX ---\n", (unsigned long long)at, (unsigned long long)dest);
        print_report_rows(input, dest, 0, DETAIL_WORDS);
        --remaining;
    }
}

static void print_reference_report(report_source_t input, const cnwow_binary_info_t *image,
                                   const char *method) {
    cnwow_str_ref_t items[REPORT_REFS];
    uint32_t count = 0;
    printf("base=0x%llX (%s)\n", (unsigned long long)input.origin, method);
    int total = cnwow_find_override_archive_refs(input.task, input.origin, image,
                                                 items, REPORT_REFS, &count);
    printf("RET=%u refs=%d\n", count, total);
    for (int index = 0; index < total && index < REPORT_REFS; ++index) {
        cnwow_str_ref_t item = items[index];
        printf("\n=== REF %d adrp=0x%llX add=0x%llX reg=x%d ===\n", index,
               (unsigned long long)item.ref_rva, (unsigned long long)item.add_rva, item.reg);
        print_report_section(input, item, image->text_sect_rva);
    }
}

static int cmd_dump(int argc, char **argv, bool references) {
    if (geteuid() != 0) {
        printf("错误: 请使用 sudo 运行 %s\n", argv[1]);
        return 1;
    }
    cnwow_proc_t procs[16];
    int n = cnwow_find_wow_procs(procs, 16);
    if (n <= 0) {
        printf("未检测到运行中的 World of Warcraft 进程。\n");
        return 1;
    }
    cnwow_binary_info_t image = {0};
    if (references && !describe_reference_image(&procs[0], &image)) return 1;
    mach_port_t task = MACH_PORT_NULL;
    kern_return_t kr = cnwow_attach_task(procs[0].pid, &task);
    if (kr != KERN_SUCCESS || task == MACH_PORT_NULL) {
        printf("task_for_pid(%d) 失败: %s\n", procs[0].pid, mach_error_string(kr));
        return 2;
    }
    uint64_t base = 0;
    char method[64] = {0};
    if (!cnwow_get_main_base(task, &base, method, sizeof(method))) {
        printf("无法获取基址\n");
        mach_port_deallocate(mach_task_self(), task);
        return 3;
    }
    if (references) {
        print_reference_report((report_source_t){task, base}, &image, method);
    } else {
        print_raw_dump(task, base, procs[0].pid, argc, argv);
    }
    mach_port_deallocate(mach_task_self(), task);
    return 0;
}

#ifndef CNWOW_PROBE_TEST
int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "status") == 0) {
        return cmd_status();
    }
    if (strcmp(argv[1], "calibrate") == 0) {
        return cmd_calibrate();
    }
    const bool reference_report = strcmp(argv[1], "refdump") == 0;
    if (reference_report || strcmp(argv[1], "dump") == 0) {
        return cmd_dump(argc, argv, reference_report);
    }
    if (strcmp(argv[1], "pin") == 0 || strcmp(argv[1], "pin-once") == 0) {
        uint64_t rva = 0, cvar_ptr = 0;
        uint32_t dur = CNWOW_PROBE_DEFAULT_PIN_MS;
        char perr[256] = {0};
        if (!parse_probe_pin_args(argc, argv, &rva, &cvar_ptr, &dur, perr, sizeof(perr))) {
            printf("错误: %s\n", perr);
            printf("用法: sudo %s %s <rva_hex> [cvar_ptr_rva_hex] [duration_ms: %u..%u]\n",
                   argv[0], argv[1], CNWOW_PROBE_MIN_PIN_MS, CNWOW_PROBE_MAX_PIN_MS);
            return 1;
        }
        return cmd_pin(rva, cvar_ptr, dur, strcmp(argv[1], "pin-once") == 0);
    }
    printf("用法:\n");
    printf("  %s status                    检查 SIP、战网与本地游戏二进制信息\n", argv[0]);
    printf("  sudo %s calibrate            附加运行中 WoW，验证闸门 1 并定位 overrideArchive 偏移\n", argv[0]);
    printf("  sudo %s %-20s 导出 overrideArchive 引用附近的 ARM64 指令（诊断用）\n", argv[0], "refdump");
    printf("  sudo %s dump <rva:len> ...   读取运行中 WoW 指定 RVA 内存 (十六进制)\n", argv[0]);
    printf("  sudo %s pin <rva_hex> [cvar_ptr_rva_hex] [ms] 监视新启动的 WoW 并执行反和谐盲写测试\n", argv[0]);
    return 1;
}
#endif /* CNWOW_PROBE_TEST */
