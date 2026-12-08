# UniWake

基于 GKI eBPF + RingBuf + epoll 的**零轮询**息屏异常唤醒捕获守护（MVP v0.1.0）。

抓 tracepoint `suspend_resume` / `wakeup_source`，用 BPF hash 记录每个 wakelock 的持有时长，
超阈值时通过 RingBuf 推给用户态，落 `/data/adb/uniwake/events.jsonl`。只观察、不拦截。

> **状态：源码存档，未验证。** 这套代码从未成功编译或上机运行过（缺少 `clang -target bpf`
> + 静态 `libbpf` 的构建环境）。CI 工作流保留在 `.github/workflows/build.yml`，默认仅手动
> `workflow_dispatch` 触发，构建是否通过尚未确认。请把它当作原型而非可用成品。

## 依赖

- 内核：GKI，带 BTF（`/sys/kernel/btf/vmlinux`）、`CONFIG_BPF_SYSCALL`、tracepoint
  `sched/suspend_resume`、`power/wakeup_source`
- 构建：`clang` + `llvm` + `bpftool` + 静态 `libbpf`/`libelf`/`zlib`/`zstd`（musl 静态链接）
- 运行：root

## 构建

```sh
clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 -Isrc -c src/uniwake.bpf.c -o build/uniwake.bpf.o
bpftool gen skeleton build/uniwake.bpf.o > build/uniwake.skel.h
gcc -O2 -Wall -Wextra -static -Isrc -Ibuild src/uniwake_d.c -o build/uniwake_d $(pkg-config --static --libs libbpf)
```

或手动触发 GitHub Actions（`.github/workflows/build.yml`，QEMU + alpine 容器内交叉构建）。

## 验收（手机端，root）

```sh
sh scripts/test_mvp.sh /data/local/tmp/uniwake_d
```

脚本会写全时诊断配置（`only_in_suspend=0`、`hold_thresh_ms=200`），观察 8 秒事件，
再验证 SIGHUP 热重载与 SIGTERM 优雅退出。

## 设计要点

- 单进程 epoll 事件循环（`epoll_wait(-1)` + `signalfd`），无轮询
- `fcntl` 单实例锁（`/dev/uniwake.lock`）
- 全局配置表 + 休眠布防表 + 活跃 wakelock hash + 256KB RingBuf
- 日志 512KB 自动轮转；`SIGHUP` 热重载配置
- 不做 bpffs pinning，进程退出即自动卸载探针

## 相关

- [UniWall](https://github.com/r3379722985-arch/UniWall)：出站连接审计（Netlink conntrack + sock_diag）
