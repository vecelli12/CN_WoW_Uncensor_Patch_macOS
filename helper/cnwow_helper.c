#include "helper_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <time.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>

#define HELPER_VER        "3.0.1"
#define HELPER_BUILD      3102

volatile sig_atomic_t g_running = 1;

pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t  g_watch_cond = PTHREAD_COND_INITIALIZER;
uint64_t g_watch_wake_seq = 0;
uint64_t g_retail_wake_seq = 0;

tracked_proc_t g_procs[MAX_PROCS] = {{0}};
int g_proc_count = 0;
bool g_proc_cap_exceeded = false;
uint64_t g_next_instance_id = 1;
uint64_t g_worker_tick_seq = 0;
uint64_t g_watcher_last_tick_ms = 0;

bool g_bnet_running = false;
bool g_uncensor_enabled = true;
bool g_fast_gear = false;
time_t g_wake_until = 0;

bool helper_is_running(void) {
    return __atomic_load_n(&g_running, __ATOMIC_RELAXED) != 0;
}

void helper_request_stop(void) {
    __atomic_store_n(&g_running, 0, __ATOMIC_RELAXED);
}

#ifndef CNWOW_HELPER_TEST
static void on_signal(int sig) {
    (void)sig;
    helper_request_stop();
}
#endif


void log_cache_startup(int count, bool read_failed, bool init_pending) {
    if (read_failed) {
        emit_log("[警告] 后台服务 v%s 已启动，缓存读取失败，已保留原文件", HELPER_VER);
    } else if (init_pending) {
        emit_log("[警告] 后台服务 v%s 已启动，缓存初始化未保存", HELPER_VER);
    } else if (count == 0) {
        emit_log("后台服务 v%s 已启动，本机暂无缓存记录，首次启动游戏时将自动识别", HELPER_VER);
    } else {
        emit_log("后台服务 v%s 已启动，已加载 %d 条缓存记录", HELPER_VER, count);
    }
}

uint64_t wall_now_us(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}

#ifdef CNWOW_HELPER_TEST
uint64_t (*g_test_monotonic_ms_fn)(void) = NULL;
#endif

uint64_t helper_monotonic_ms(void) {
#ifdef CNWOW_HELPER_TEST
    if (g_test_monotonic_ms_fn) {
        return g_test_monotonic_ms_fn();
    }
#endif
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

uint64_t alloc_instance_id_locked(void) {
    if (g_next_instance_id == 0) g_next_instance_id = 1;
    return g_next_instance_id++;
}


#ifndef CNWOW_HELPER_TEST
static int g_pid_fd = -1;

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    if (geteuid() != 0) {
        fprintf(stderr, "cnwow-helper must run as root\n");
        return 1;
    }

    g_pid_fd = cnwow_acquire_instance_lock(PID_PATH, 0);
    if (g_pid_fd < 0) {
        fprintf(stderr, "cnwow-helper: failed to acquire instance lock (%s)\n", PID_PATH);
        return 1;
    }

    load_offsets();
    {
        pthread_mutex_lock(&g_lock);
        init_server_epoch_locked();
        int noff = g_offset_count;
        bool read_failed = g_cache_load_degraded;
        bool init_pending = g_cache_dirty;
        pthread_mutex_unlock(&g_lock);
        log_cache_startup(noff, read_failed, init_pending);
    }

    unlink(SOCK_PATH);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("socket");
        cnwow_release_instance_lock(&g_pid_fd);
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", SOCK_PATH);

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        close(srv);
        cnwow_release_instance_lock(&g_pid_fd);
        return 1;
    }
    chmod(SOCK_PATH, 0666);
    if (listen(srv, 8) != 0) {
        perror("listen");
        close(srv);
        unlink(SOCK_PATH);
        cnwow_release_instance_lock(&g_pid_fd);
        return 1;
    }
    fcntl(srv, F_SETFL, O_NONBLOCK);

    pthread_t th_watch, th_retail;
    if (pthread_create(&th_watch, NULL, watch_thread, NULL) != 0) {
        fprintf(stderr, "cnwow-helper: failed to start watch_thread\n");
        close(srv);
        unlink(SOCK_PATH);
        cnwow_release_instance_lock(&g_pid_fd);
        return 1;
    }
    if (pthread_create(&th_retail, NULL, retail_thread, NULL) != 0) {
        fprintf(stderr, "cnwow-helper: failed to start retail_thread\n");
        helper_request_stop();
        pthread_mutex_lock(&g_lock);
        g_watch_wake_seq++;
        pthread_cond_broadcast(&g_watch_cond);
        pthread_mutex_unlock(&g_lock);
        pthread_join(th_watch, NULL);
        close(srv);
        unlink(SOCK_PATH);
        cnwow_release_instance_lock(&g_pid_fd);
        return 1;
    }

    while (helper_is_running()) {
        /* Sole owner of client close(fd): reap any slots marked dead by worker threads */
        int dead_fds[MAX_CLIENTS];
        int ndead = 0;
        fd_set rfds, wfds;
        FD_ZERO(&rfds);
        FD_ZERO(&wfds);
        FD_SET(srv, &rfds);
        int maxfd = srv;
        bool has_writers = false;

        pthread_mutex_lock(&g_lock);
        int cw = 0;
        for (int i = 0; i < g_client_count; i++) {
            if (g_clients[i].dead) {
                dead_fds[ndead++] = g_clients[i].fd;
            } else {
                if (cw != i) g_clients[cw] = g_clients[i];
                FD_SET(g_clients[cw].fd, &rfds);
                if (g_clients[cw].outlen > 0) {
                    FD_SET(g_clients[cw].fd, &wfds);
                    has_writers = true;
                }
                if (g_clients[cw].fd > maxfd) maxfd = g_clients[cw].fd;
                cw++;
            }
        }
        g_client_count = cw;
        pthread_mutex_unlock(&g_lock);

        for (int i = 0; i < ndead; i++) close(dead_fds[i]);

        struct timeval tv = { 0, 200000 };
        int r = select(maxfd + 1, &rfds, has_writers ? &wfds : NULL, NULL, &tv);
        if (r <= 0) continue;

        if (FD_ISSET(srv, &rfds)) {
            int cfd = accept(srv, NULL, NULL);
            if (cfd >= 0) {
                bool permit = false;
                uid_t euid = (uid_t)-1;
                gid_t egid = (gid_t)-1;
                if (getpeereid(cfd, &euid, &egid) == 0) {
                    permit = is_permitted_client_uid(euid);
                }
                if (!permit) {
                    close(cfd);
                } else {
                    fcntl(cfd, F_SETFL, O_NONBLOCK);
                    char ready[256], st[512];
                    int sip_ipc = encode_sip_ipc_status(cnwow_check_sip_debug_allowed());
                    bool accepted = false;
                    pthread_mutex_lock(&g_lock);
                    snprintf(ready, sizeof(ready),
                             "READY\tpid=%d\tsip=%d\tdaemon=1\tver=%s\tbuild=%d\tenabled=%d\tproto=%d\tepoch=%llu\tcaps=inst_v1\n",
                             (int)getpid(), sip_ipc, HELPER_VER, HELPER_BUILD,
                             g_uncensor_enabled ? 1 : 0,
                             HELPER_PROTO_MAJOR,
                             (unsigned long long)(g_server_epoch ? g_server_epoch : 1ULL));
                    if (g_client_count < MAX_CLIENTS) {
                        int nosig = 1;
                        setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
                        int sndbuf = 65536;
                        setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
                        int slot = g_client_count;
                        memset(&g_clients[slot], 0, sizeof(g_clients[slot]));
                        g_clients[slot].fd = cfd;
                        g_clients[slot].dead = false;
                        g_clients[slot].negotiated_proto = 1;
                        g_clients[slot].caps_inst_v1 = false;
                        g_client_count++;
                        accepted = true;
                        queue_to_client_locked(&g_clients[slot], ready, strlen(ready));
                        build_state_line_locked(st, sizeof(st));
                        queue_to_client_locked(&g_clients[slot], st, strlen(st));
                        /* Replay recent in-memory log ring (oldest -> newest) */
                        int start = (g_log_ring_count < LOG_RING_CAP) ? 0 : g_log_ring_head;
                        for (int li = 0; li < g_log_ring_count; li++) {
                            if (g_clients[slot].dead) break;
                            int idx = (start + li) % LOG_RING_CAP;
                            char hline[LOG_ENTRY_CAP + 8];
                            int hlen = snprintf(hline, sizeof(hline), "HIST\t%s\n", g_log_ring[idx]);
                            if (hlen > 0) {
                                size_t slen = ((size_t)hlen < sizeof(hline)) ? (size_t)hlen : (sizeof(hline) - 1);
                                queue_to_client_locked(&g_clients[slot], hline, slen);
                            }
                        }
                    }
                    pthread_mutex_unlock(&g_lock);
                    if (!accepted) close(cfd);
                }
            }
        }

        /* Drain pending outbound write buffers */
        if (has_writers) {
            pthread_mutex_lock(&g_lock);
            for (int i = 0; i < g_client_count; i++) {
                if (!g_clients[i].dead && g_clients[i].outlen > 0 && FD_ISSET(g_clients[i].fd, &wfds)) {
                    flush_client_outbuf_locked(&g_clients[i]);
                }
            }
            pthread_mutex_unlock(&g_lock);
        }

        int cur_fds[MAX_CLIENTS];
        int ncur = 0;
        pthread_mutex_lock(&g_lock);
        for (int i = 0; i < g_client_count; i++) {
            if (!g_clients[i].dead) cur_fds[ncur++] = g_clients[i].fd;
        }
        pthread_mutex_unlock(&g_lock);

        for (int i = 0; i < ncur; i++) {
            int fd = cur_fds[i];
            if (!FD_ISSET(fd, &rfds)) continue;
            char buf[512];
            ssize_t n = recv(fd, buf, sizeof(buf), 0);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                continue;
            }
            bool is_eof = (n <= 0);
            size_t total_len = is_eof ? 0 : (size_t)n;
            size_t offset = 0;
            bool slot_found = true;
            bool removed = false;

            while (slot_found) {
                char cmd_lines[16][CLIENT_INBUF_CAP];
                int ncmds = 0;
                size_t consumed = 0;
                bool pass_eof = is_eof && (offset == total_len);

                pthread_mutex_lock(&g_lock);
                slot_found = false;
                for (int k = 0; k < g_client_count; k++) {
                    if (g_clients[k].fd == fd) {
                        slot_found = true;
                        ncmds = extract_client_lines(&g_clients[k], buf + offset, total_len - offset,
                                                     pass_eof, cmd_lines, 16, &consumed);
                        break;
                    }
                }
                pthread_mutex_unlock(&g_lock);

                for (int c = 0; c < ncmds; c++) {
                    handle_client_cmd(fd, cmd_lines[c]);
                }
                offset += consumed;
                if (offset >= total_len && (ncmds == 0 || !is_eof)) break;
                if (consumed == 0 && ncmds == 0) break;
            }

            if (is_eof) {
                pthread_mutex_lock(&g_lock);
                int w = 0;
                for (int k = 0; k < g_client_count; k++) {
                    if (g_clients[k].fd == fd) {
                        removed = true;
                    } else {
                        if (w != k) g_clients[w] = g_clients[k];
                        w++;
                    }
                }
                g_client_count = w;
                pthread_mutex_unlock(&g_lock);
                if (removed) close(fd);
            }
        }
    }

    pthread_mutex_lock(&g_lock);
    g_watch_wake_seq++;
    pthread_cond_broadcast(&g_watch_cond);
    pthread_mutex_unlock(&g_lock);

    pthread_join(th_watch, NULL);
    pthread_join(th_retail, NULL);

    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < g_client_count; i++) close(g_clients[i].fd);
    g_client_count = 0;
    pthread_mutex_unlock(&g_lock);

    close(srv);
    unlink(SOCK_PATH);
    cnwow_release_instance_lock(&g_pid_fd);
    return 0;
}
#endif /* CNWOW_HELPER_TEST */
