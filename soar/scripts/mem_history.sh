#!/bin/bash
# 서비스 재시작 이력별 메모리 최대치 (systemd 가 종료 시 기록한 값)
for svc in honeyguard-soar honeyguard-dashboard; do
  echo "== $svc (시작 / 종료 시 기록)"
  sudo journalctl -u $svc --no-pager -o short-iso | grep -E "Started |Consumed" | sed -E 's/ip-[0-9-]+ systemd\[1\]: //' | cut -c1-170
done
