#!/bin/bash
# Oracle 센서 메모리 점검: log_sender 가동 시간, 현재/최대 메모리
svc=honeyguard-sender
pid=$(systemctl show -p MainPID --value $svc)
echo "== $svc pid=$pid since=$(systemctl show -p ActiveEnterTimestamp --value $svc)"
echo "   cgroup MemoryCurrent=$(( $(systemctl show -p MemoryCurrent --value $svc)/1024/1024 ))MB"
echo "   $(ps -o etime=,rss=,args= -p $pid | cut -c1-90)"
awk '/VmRSS|VmHWM|VmSwap|Threads/' /proc/$pid/status | tr '\n' ' '; echo
echo "   fds=$(sudo ls /proc/$pid/fd | wc -l)"
free -m
