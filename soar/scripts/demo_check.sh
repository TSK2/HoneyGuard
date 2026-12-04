#!/bin/bash
# 시연 직전 점검 (AWS 에서 실행): bash ~/demo_check.sh [시연할_휴대폰_IP]
echo "== 서비스";   systemctl is-active honeyguard-soar honeyguard-dashboard | paste -sd' '
S=$(curl -s http://127.0.0.1:5000/api/public_status | tr ',' '\n')
echo "== 센서/Cowrie/AI"; echo "$S" | grep -E '"(sensor_ok|sensor_last_seen_sec|cowrie_ok|ai_ok)"' | paste -sd' '
echo "== Slack"; grep -q 'Slack 알림: 켜짐' ~/soar.log && echo "켜짐" || echo "확인 필요 (soar.log 첫 부분에 'Slack 알림: 켜짐' 없음)"
echo "   Slack 시간당 상한(60건) 도달 기록: $(grep -c '시간당 상한' ~/soar.log)회 (0 이면 여유)"
echo "== 판정 엔진"; curl -s -G --data-urlencode "cmd=cat /etc/shadow" http://127.0.0.1:5000/api/ai_test | python3 -c "import sys,json;d=json.load(sys.stdin);print('cat /etc/shadow ->', d['verdict'], d['reason'])"
if [ -n "$1" ]; then
  echo "== 휴대폰 IP $1 현재 차단 여부"
  sudo iptables -C INPUT -s "$1" -j DROP 2>/dev/null && echo "차단 중 -> bash ~/demo_unblock.sh $1 먼저 실행" || echo "차단 안 됨 (시연 가능)"
fi
free -m | awk 'NR==2{print "== 메모리 여유 " $7 " MB"}'
