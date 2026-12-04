#!/bin/bash
# 1차 룰 v2 운영 동작 확인: 서비스 상태 + 최근 명령 판정 로그
systemctl is-active honeyguard-soar honeyguard-dashboard
echo "--- 최근 명령 판정 ---"
grep -E "ATT&CK 단계|명령어 입력|1차 룰" ~/soar.log | tail -n 12 | cut -c1-180
echo "--- 오류 수 (soar / dashboard) ---"
grep -ciE "traceback" ~/soar.log ~/dashboard.log
