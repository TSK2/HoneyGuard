#!/bin/bash
# 시연 후 휴대폰 IP 차단 해제 (AWS 에서 실행): bash ~/demo_unblock.sh 1.2.3.4
# 대시보드 '수동 해제'와 같은 방식: DB 에 해제 표시 -> SOAR 가 60초 안에 iptables 규칙 제거
IP="$1"; [ -z "$IP" ] && { echo "사용법: bash ~/demo_unblock.sh <IP>"; exit 1; }
~/venv/bin/python - "$IP" <<'P'
import os, sys, time, mysql.connector
for l in open(os.path.expanduser('~/.honeyguard.env'), encoding='utf-8'):
    l = l.strip()
    if l and not l.startswith('#') and '=' in l:
        k, v = l.split('=', 1); os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
c = mysql.connector.connect(host=os.environ.get('COWRIE_DB_HOST', 'localhost'),
                            user=os.environ.get('COWRIE_DB_USER', 'admin'), password=os.environ['COWRIE_DB_PASSWORD'],
                            database=os.environ.get('COWRIE_DB_NAME', 'cowrie'))
cur = c.cursor()
cur.execute("UPDATE guard_blocks SET released = 1, released_ts = %s WHERE ip = %s AND released = 0", (int(time.time()), sys.argv[1]))
c.commit(); print(f"DB 해제 표시: {cur.rowcount}건")
P
echo "SOAR 가 iptables 규칙을 지우는 중 (최대 70초)..."
for i in $(seq 1 14); do
  sleep 5
  sudo iptables -C INPUT -s "$IP" -j DROP 2>/dev/null || { echo "해제 완료 (${i}x5초)"; exit 0; }
done
echo "아직 남아 있음 -> 직접 제거"; while sudo iptables -D INPUT -s "$IP" -j DROP 2>/dev/null; do :; done; echo "제거 완료"
