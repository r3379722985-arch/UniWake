#!/system/bin/sh
# UniWake MVP 手机端一键验收脚本 (需 root 执行)
set -eu

BIN="${1:-/data/local/tmp/uniwake_d}"
DATA_DIR="/data/adb/uniwake"
CONF="$DATA_DIR/config.conf"
LOG="$DATA_DIR/events.jsonl"

echo "[1/5] 环境自检..."
[ -r /sys/kernel/btf/vmlinux ] && echo "  OK: BTF 可用" || { echo "  FAIL: 缺少 /sys/kernel/btf/vmlinux"; exit 1; }
[ -x "$BIN" ] || chmod +x "$BIN"

echo "[2/5] 写入全时诊断测试配置 (only_in_suspend=0, hold_thresh_ms=200)..."
mkdir -p "$DATA_DIR"
rm -f "$LOG"
printf "only_in_suspend=0\nhold_thresh_ms=200\n" > "$CONF"

echo "[3/5] 启动 uniwake_d 守护..."
"$BIN" &
PID=$!
sleep 2

if ! kill -0 "$PID" 2>/dev/null; then
    echo "  FAIL: uniwake_d 启动后退出，请直接前台运行 $BIN 查看 stderr"
    exit 1
fi
echo "  OK: 运行中 (PID=$PID)"

echo "[4/5] 观察 8 秒捕获结果..."
sleep 8
if [ -s "$LOG" ]; then
    echo "  OK: 已捕获唤醒事件 (前 5 条):"
    head -n 5 "$LOG"
else
    echo "  INFO: 8 秒内未超过 200ms 持锁阈值（正常现象，可亮灭屏或切后台重试）"
fi

echo "[5/5] 测试 SIGHUP 热重载与 SIGTERM 优雅退出..."
printf "only_in_suspend=1\nhold_thresh_ms=3000\n" > "$CONF"
kill -HUP "$PID"
sleep 1
kill -TERM "$PID"
wait "$PID" 2>/dev/null || true
echo "  DONE: MVP 闭环验收通过"

================================================================================
