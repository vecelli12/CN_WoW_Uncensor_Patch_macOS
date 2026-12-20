/* Exercise both developer reports through the CLI with synthetic inputs only.
 * No root access, running game, task port or installed game files are needed. */
#include "../core/mach_patcher.h"
#include <assert.h>
#include <unistd.h>
#include <string.h>
#include <mach/mach_error.h>

enum scenario { NONROOT, NONE, NO_FILE, NO_PORT, NO_BASE, EMPTY, NORMAL,
                CLIPPED, FIRST_FAIL, SECOND_FAIL, CHILD_FAIL, RAW, RAW_FAIL };
static enum scenario which;
static unsigned releases, reads, inspections;
static uid_t fake_uid(void) { return which == NONROOT ? 501 : 0; }
static int fake_list(cnwow_proc_t *p, int capacity) {
    assert(which != NONROOT && capacity > 0);
    if (which == NONE) return 0;
    *p = (cnwow_proc_t){ .pid = 42, .path = "fixture" };
    return 1;
}
static bool fake_info(const char *path, cnwow_binary_info_t *info, char *err, size_t cap) {
    ++inspections;
    assert(strcmp(path, "fixture") == 0);
    if (which == NO_FILE) { snprintf(err, cap, "fixture"); return false; }
    *info = (cnwow_binary_info_t){ .text_sect_rva = 4096, .text_sect_size = 4096,
                                   .uuid_str = "TEST" };
    return true;
}
static kern_return_t fake_open(pid_t p, mach_port_t *task) {
    assert(p == 42);
    if (which == NO_PORT) return KERN_FAILURE;
    *task = 27;
    return KERN_SUCCESS;
}
static kern_return_t fake_close(mach_port_t self, mach_port_t task) {
    (void)self;
    assert(task == 27 && ++releases == 1);
    return KERN_SUCCESS;
}
static bool fake_base(mach_port_t task, uint64_t *base, char *method, size_t cap) {
    assert(task == 27);
    snprintf(method, cap, "fixture");
    *base = 16384;
    return which != NO_BASE;
}
static int fake_list_refs(mach_port_t task, uint64_t base, const cnwow_binary_info_t *info,
                          cnwow_str_ref_t *refs, int limit, uint32_t *count) {
    assert(task == 27 && base == 16384 && limit > 0);
    *count = 7;
    if (which == EMPTY) return 0;
    refs[0] = (cnwow_str_ref_t){ .ref_rva = info->text_sect_rva + (which == CLIPPED ? 0 : 256),
                                 .add_rva = 4400, .reg = 1 };
    return 1;
}
static bool fake_read(mach_port_t task, uint64_t address, void *dst, size_t n) {
    assert(task == 27);
    ++reads;
    if ((which == FIRST_FAIL && reads == 1) || (which == SECOND_FAIL && reads == 2) ||
        (which == CHILD_FAIL && reads == 3) || which == RAW_FAIL) return false;
    memset(dst, 0, n);
    if (n == 512) {
        assert(address == 20480);
        uint32_t sample[128] = {0};
        sample[64] = 0x94000000;
        sample[65] = 0x94000002;
        sample[66] = 0x97ffffff;
        sample[67] = sample[68] = sample[69] = 0x94000000;
        memcpy(dst, sample, n);
    }
    return true;
}
#define geteuid fake_uid
#define cnwow_find_wow_procs fake_list
#define cnwow_inspect_binary fake_info
#define cnwow_attach_task fake_open
#define mach_port_deallocate fake_close
#define cnwow_get_main_base fake_base
#define cnwow_find_override_archive_refs fake_list_refs
#define cnwow_vm_read fake_read
#define main diagnostic_cli
#include "../cli/cnwow_probe.c"
#undef main

int main(int argc, char **argv) {
    (void)argv;
    static const int codes[] = {1,1,1,2,3,0,0,0,0,0,0,0,0};
    for (which = NONROOT; which <= RAW_FAIL; ++which) {
        bool raw = which == RAW || which == RAW_FAIL;
        char *args[] = { "fixture", raw ? "dump" : "refdump", "1000:7", NULL };
        inspections = reads = releases = 0;
        FILE *capture = tmpfile();
        assert(capture);
        assert(fflush(stdout) == 0);
        int saved = dup(STDOUT_FILENO);
        assert(saved >= 0 && dup2(fileno(capture), STDOUT_FILENO) >= 0);
        int code = diagnostic_cli(raw ? 3 : 2, args);
        assert(fflush(stdout) == 0 && dup2(saved, STDOUT_FILENO) >= 0);
        close(saved);
        rewind(capture);
        char result[32768] = {0};
        size_t n = fread(result, 1, sizeof(result) - 1, capture);
        assert(n > 0 && !ferror(capture) && feof(capture));
        fclose(capture);
        if (argc > 1) printf("%d %d %u %u\n%s", which, code, reads, releases, result);
        assert(code == codes[which]);
        assert(inspections == (unsigned)(!raw && which >= NO_FILE));
        assert(releases == (unsigned)(which >= NO_BASE));
        if (which <= EMPTY) assert(reads == 0);
        if (which == EMPTY) assert(strstr(result, "RET=7 refs=0"));
        if (which == NORMAL || which == CLIPPED) {
            assert(reads == 6);
            assert(strstr(result, which == CLIPPED ? ">>0x00001000" : ">>0x00001100"));
            assert(strstr(result, "0x1104 -> 0x110C") && strstr(result, "0x1108 -> 0x1104"));
        }
        if (which == FIRST_FAIL || which == CHILD_FAIL) assert(strstr(result, "失败"));
        if (which == SECOND_FAIL) assert(reads == 2 && !strstr(result, "--- BL"));
        if (raw) assert(reads == 1 && strstr(result, "7 bytes"));
    }
    puts("[OK] 13 offline diagnostic cases including errors, formatting, bounds and cleanup");
    return 0;
}
