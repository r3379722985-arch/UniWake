// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

char LICENSE[] SEC("license") = "GPL";

/* 极简 CO-RE Tracepoint 布局，加载时由 libbpf 通过目标机 BTF 自动重定位 */
struct tp_suspend_resume {
    unsigned int __data_loc_action;
    int val;
    unsigned char start;
} __attribute__((preserve_access_index));

struct tp_wakeup_source {
    unsigned int __data_loc_name;
    unsigned long long state;
} __attribute__((preserve_access_index));

struct ws_key {
    char name[WAKE_NAME_LEN];
};

struct ws_state {
    unsigned long long start_ns;
    unsigned int pid;
    unsigned int uid;
    char comm[COMM_LEN];
};

/* 配置表：用户态 SIGHUP 热重载直接更新 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, unsigned int);
    __type(value, struct wake_config);
} cfg_map SEC(".maps");

/* 运行态：0=正常亮屏(休眠外), 1=已进入休眠布防窗口 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, unsigned int);
    __type(value, unsigned char);
} armed_map SEC(".maps");

/* 活跃唤醒源记录表 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, struct ws_key);
    __type(value, struct ws_state);
} active_ws SEC(".maps");

/* 零拷贝事件环形缓冲区 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline int is_suspend_enter(const char *act) {
    /* 匹配 "suspend_enter" 前缀 */
    return act[0] == 's' && act[1] == 'u' && act[2] == 's' &&
           act[3] == 'p' && act[4] == 'e' && act[5] == 'n' &&
           act[6] == 'd' && act[7] == '_' && act[8] == 'e';
}

SEC("tracepoint/power/suspend_resume")
int handle_suspend_resume(struct tp_suspend_resume *ctx) {
    unsigned int loc = BPF_CORE_READ(ctx, __data_loc_action);
    unsigned char start = BPF_CORE_READ(ctx, start);
    char action[16] = {};

    bpf_probe_read_kernel_str(action, sizeof(action), (const char *)ctx + (loc & 0xffff));

    if (is_suspend_enter(action)) {
        unsigned int zero = 0;
        unsigned char val = start ? 1 : 0;
        bpf_map_update_elem(&armed_map, &zero, &val, BPF_ANY);
    }
    return 0;
}

static __always_inline int should_capture(struct wake_config **out_cfg) {
    unsigned int zero = 0;
    struct wake_config *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!cfg)
        return 0;
    *out_cfg = cfg;

    if (cfg->only_in_suspend) {
        unsigned char *armed = bpf_map_lookup_elem(&armed_map, &zero);
        if (!armed || *armed == 0)
            return 0;
    }
    return 1;
}

SEC("tracepoint/power/wakeup_source_activate")
int handle_ws_activate(struct tp_wakeup_source *ctx) {
    struct wake_config *cfg = 0;
    if (!should_capture(&cfg))
        return 0;

    unsigned int loc = BPF_CORE_READ(ctx, __data_loc_name);
    struct ws_key key = {};
    bpf_probe_read_kernel_str(key.name, sizeof(key.name), (const char *)ctx + (loc & 0xffff));

    struct ws_state st = {};
    st.start_ns = bpf_ktime_get_boot_ns();
    st.pid = bpf_get_current_pid_tgid() >> 32;
    st.uid = bpf_get_current_uid_gid() & 0xffffffff;
    bpf_get_current_comm(st.comm, sizeof(st.comm));

    bpf_map_update_elem(&active_ws, &key, &st, BPF_ANY);
    return 0;
}

SEC("tracepoint/power/wakeup_source_deactivate")
int handle_ws_deactivate(struct tp_wakeup_source *ctx) {
    struct wake_config *cfg = 0;
    if (!should_capture(&cfg))
        return 0;

    unsigned int loc = BPF_CORE_READ(ctx, __data_loc_name);
    struct ws_key key = {};
    bpf_probe_read_kernel_str(key.name, sizeof(key.name), (const char *)ctx + (loc & 0xffff));

    struct ws_state *st = bpf_map_lookup_elem(&active_ws, &key);
    if (!st)
        return 0;

    unsigned long long now = bpf_ktime_get_boot_ns();
    unsigned long long hold = (now > st->start_ns) ? (now - st->start_ns) : 0;

    if (hold >= cfg->hold_thresh_ns) {
        struct wake_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
        if (e) {
            e->ts_ns = now;
            e->hold_ns = hold;
            e->pid = st->pid;
            e->uid = st->uid;
            e->type = EVT_WAKE_HOLD_TIMEOUT;
            __builtin_memcpy(e->ws_name, key.name, WAKE_NAME_LEN);
            __builtin_memcpy(e->comm, st->comm, COMM_LEN);
            bpf_ringbuf_submit(e, 0);
        }
    }

    bpf_map_delete_elem(&active_ws, &key);
    return 0;
}

================================================================================
