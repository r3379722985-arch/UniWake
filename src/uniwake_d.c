#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <unistd.h>
#include <bpf/libbpf.h>

#include "common.h"
#include "uniwake.skel.h"

#define LOCK_PATH   "/dev/uniwake.lock"
#define DATA_DIR    "/data/adb/uniwake"
#define CONF_PATH   "/data/adb/uniwake/config.conf"
#define LOG_PATH    "/data/adb/uniwake/events.jsonl"
#define MAX_LOG_SZ  (512 * 1024) /* 512KB 自动轮转 */

static int g_lock_fd = -1;

static int acquire_lock(void) {
    g_lock_fd = open(LOCK_PATH, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (g_lock_fd < 0)
        return -1;
    struct flock fl = {
        .l_type = F_WRLCK,
        .l_whence = SEEK_SET,
        .l_start = 0,
        .l_len = 0,
    };
    if (fcntl(g_lock_fd, F_SETLK, &fl) < 0) {
        close(g_lock_fd);
        g_lock_fd = -1;
        return -1;
    }
    return 0;
}

static void load_config(struct uniwake_bpf *skel) {
    struct wake_config cfg = {
        .hold_thresh_ns = 3000ULL * 1000000ULL, /* 默认 3000ms */
        .only_in_suspend = 1,                   /* 默认仅休眠期捕获 */
    };

    FILE *fp = fopen(CONF_PATH, "r");
    if (fp) {
        char line[128];
        while (fgets(line, sizeof(line), fp)) {
            unsigned long long v = 0;
            if (sscanf(line, "hold_thresh_ms=%llu", &v) == 1 && v >= 100 && v <= 600000) {
                cfg.hold_thresh_ns = v * 1000000ULL;
            } else if (sscanf(line, "only_in_suspend=%llu", &v) == 1 && (v == 0 || v == 1)) {
                cfg.only_in_suspend = (unsigned char)v;
            }
        }
        fclose(fp);
    }

    unsigned int zero = 0;
    bpf_map__update_elem(skel->maps.cfg_map, &zero, sizeof(zero), &cfg, sizeof(cfg), BPF_ANY);
}

static void write_json_str(FILE *fp, const char *s, size_t max_len) {
    fputc('"', fp);
    for (size_t i = 0; i < max_len && s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            fputc('\\', fp);
            fputc(c, fp);
        } else if (c >= 0x20 && c <= 0x7e) {
            fputc(c, fp);
        } else {
            fprintf(fp, "\\u%04x", c);
        }
    }
    fputc('"', fp);
}

static int handle_event(void *ctx, void *data, size_t data_sz) {
    (void)ctx;
    if (data_sz < sizeof(struct wake_event))
        return 0;

    const struct wake_event *e = (const struct wake_event *)data;

    struct stat st;
    if (stat(LOG_PATH, &st) == 0 && st.st_size > MAX_LOG_SZ) {
        rename(LOG_PATH, LOG_PATH ".old");
    }

    FILE *fp = fopen(LOG_PATH, "a");
    if (!fp)
        return 0;

    fprintf(fp, "{"ts_ms":%llu,"hold_ms":%llu,"pid":%u,"uid":%u,"comm":",
            e->ts_ns / 1000000ULL,
            e->hold_ns / 1000000ULL,
            e->pid,
            e->uid);
    write_json_str(fp, e->comm, COMM_LEN);
    fputs(","ws":", fp);
    write_json_str(fp, e->ws_name, WAKE_NAME_LEN);
    fputs("}\n", fp);
    fclose(fp);
    return 0;
}

int main(void) {
    int rc = 0;
    int sfd = -1;
    int epfd = -1;
    struct uniwake_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;

    mkdir(DATA_DIR, 0755);

    if (acquire_lock() < 0) {
        fprintf(stderr, "uniwake_d: already running or lock failed\n");
        return 1;
    }

    if (access("/sys/kernel/btf/vmlinux", R_OK) != 0) {
        fprintf(stderr, "uniwake_d: kernel BTF not available (/sys/kernel/btf/vmlinux)\n");
        rc = 2;
        goto cleanup;
    }

    struct rlimit rlim = { RLIM_INFINITY, RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rlim);

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGHUP);
    if (sigprocmask(SIG_BLOCK, &mask, NULL) < 0) {
        rc = 3;
        goto cleanup;
    }

    sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (sfd < 0) {
        rc = 3;
        goto cleanup;
    }

    skel = uniwake_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "uniwake_d: failed to open/load BPF skeleton (errno=%d)\n", errno);
        rc = 4;
        goto cleanup;
    }

    load_config(skel);

    if (uniwake_bpf__attach(skel) != 0) {
        fprintf(stderr, "uniwake_d: failed to attach tracepoints (errno=%d)\n", errno);
        rc = 5;
        goto cleanup;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "uniwake_d: failed to create ring buffer\n");
        rc = 6;
        goto cleanup;
    }

    epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        rc = 7;
        goto cleanup;
    }

    int rbfd = ring_buffer__epoll_fd(rb);
    struct epoll_event ev = { .events = EPOLLIN };
    ev.data.fd = sfd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, sfd, &ev) < 0) {
        rc = 7;
        goto cleanup;
    }
    ev.data.fd = rbfd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, rbfd, &ev) < 0) {
        rc = 7;
        goto cleanup;
    }

    int running = 1;
    struct epoll_event events[4];
    while (running) {
        int n = epoll_wait(epfd, events, 4, -1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        for (int i = 0; i < n; i++) {
            if (events[i].data.fd == sfd) {
                struct signalfd_siginfo fdsi;
                while (read(sfd, &fdsi, sizeof(fdsi)) == sizeof(fdsi)) {
                    if (fdsi.ssi_signo == SIGHUP) {
                        load_config(skel);
                    } else {
                        running = 0;
                    }
                }
            } else if (events[i].data.fd == rbfd) {
                ring_buffer__consume(rb);
            }
        }
    }

cleanup:
    if (epfd >= 0) close(epfd);
    if (rb) ring_buffer__free(rb);
    if (skel) uniwake_bpf__destroy(skel);
    if (sfd >= 0) close(sfd);
    if (g_lock_fd >= 0) close(g_lock_fd);
    return rc;
}

================================================================================
