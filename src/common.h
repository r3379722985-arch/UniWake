#ifndef __UNIWAKE_COMMON_H__
#define __UNIWAKE_COMMON_H__

#define WAKE_NAME_LEN 48
#define COMM_LEN      16

enum wake_event_type {
    EVT_WAKE_HOLD_TIMEOUT = 1,
};

struct wake_config {
    unsigned long long hold_thresh_ns; /* 持锁告警阈值，默认 3000ms */
    unsigned char only_in_suspend;     /* 1=仅休眠期捕获(默认), 0=全时诊断 */
    unsigned char _pad[7];
};

struct wake_event {
    unsigned long long ts_ns;          /* ktime_get_boot_ns */
    unsigned long long hold_ns;        /* 持锁时长 (ns) */
    unsigned int pid;
    unsigned int uid;
    unsigned char type;
    unsigned char _pad[7];
    char ws_name[WAKE_NAME_LEN];
    char comm[COMM_LEN];
};

#endif /* __UNIWAKE_COMMON_H__ */

================================================================================
