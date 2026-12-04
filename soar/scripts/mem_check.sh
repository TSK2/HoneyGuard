#!/bin/bash
# HoneyGuard 메모리 점검: 서비스별 가동 시간, 현재/최대 메모리, 스레드·파일 핸들 수
for svc in honeyguard-soar honeyguard-dashboard; do
  pid=$(systemctl show -p MainPID --value $svc)
  up=$(systemctl show -p ActiveEnterTimestamp --value $svc)
  cur=$(systemctl show -p MemoryCurrent --value $svc)
  peak=$(systemctl show -p MemoryPeak --value $svc 2>/dev/null)
  echo "== $svc pid=$pid since=$up"
  echo "   cgroup MemoryCurrent=$((cur/1024/1024))MB MemoryPeak=$(( ${peak:-0}/1024/1024 ))MB"
  for p in $pid $(pgrep -P $pid); do
    rss=$(awk '/VmRSS/{print $2}' /proc/$p/status); hwm=$(awk '/VmHWM/{print $2}' /proc/$p/status)
    swp=$(awk '/VmSwap/{print $2}' /proc/$p/status); thr=$(awk '/Threads/{print $2}' /proc/$p/status)
    fds=$(sudo ls /proc/$p/fd | wc -l)
    echo "   pid $p $(ps -o etime= -p $p | tr -d ' ') RSS=$((rss/1024))MB HWM=$((hwm/1024))MB Swap=$((swp/1024))MB threads=$thr fds=$fds cmd=$(ps -o args= -p $p | cut -c1-60)"
  done
done
echo "== system"
free -m
uptime
