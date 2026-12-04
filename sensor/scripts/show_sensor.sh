#!/bin/bash
# 오라클 센서가 AWS 로 로그를 보내고 있음을 보여 줄 때 (오라클에서 실행, 읽기 전용): bash ~/show_sensor.sh
echo "================ 1. 센서 서비스 상태 ================"
echo "  log_sender: $(systemctl is-active honeyguard-sender) (자동 재시작 등록: $(systemctl is-enabled honeyguard-sender))"
echo "  실행 시작: $(systemctl show -p ActiveEnterTimestamp --value honeyguard-sender)"
echo "  Cowrie 허니팟: $(sudo docker ps --filter name=my-cowrie --format '{{.Status}}')"
echo
echo "================ 2. 최근 전송 기록 (AWS 응답 200 = 정상 수신) ================"
grep '전송 완료' ~/sender.log | tail -5 | sed 's/^/  /'
echo "  이번 실행 이후 전송 묶음 수: $(grep -c '전송 완료' ~/sender.log) / 실패 후 재시도: $(grep -c '전송 실패' ~/sender.log)"
echo
echo "================ 3. 밀린 로그 없음 확인 (체크포인트) ================"
python3 - <<'P'
import json, os
cp = json.load(open(os.path.expanduser('~/.honeyguard_sender.pos')))
f = os.path.expanduser('~/cowrie_log/cowrie.json')
st = os.stat(f)
left = st.st_size - cp['pos'] if st.st_ino == cp['inode'] else None
print(f"  Cowrie 로그 크기 {st.st_size:,} B / 전송 완료 위치 {cp['pos']:,} B -> 미전송 {left:,} B" if left is not None
      else "  로그 파일이 교체됨 (다음 전송 때 갱신)")
P
echo
echo "================ 4. 실제로 네트워크에 나가는 모양 (예시 1건, 전송하지 않음) ================"
cd ~ && /home/ubuntu/ai_env/bin/python - <<'P' 2>/dev/null
import json, sys
sys.argv = ['x']
import log_sender as s
ev = {"events": [{"event_id": "cowrie.command.input", "src_ip": "203.0.113.10", "command": "cat /etc/shadow",
                  "timestamp": "2026-11-18T09:00:00Z", "protocol": "ssh"}]}
env = json.loads(s.seal("/api/log", ev))
print("  [원문]  ", json.dumps(ev, ensure_ascii=False)[:110])
print("  [전송본]", json.dumps({k: (v[:44] + '...' if isinstance(v, str) and len(v) > 44 else v) for k, v in env.items()}))
print("  -> AES-256-GCM 암호화. 원문 명령어·IP 는 네트워크에서 보이지 않고, 시각(ts)과 1회용 nonce(n)로 재전송 공격 차단")
P
echo
echo "  실시간으로 보려면: tail -f ~/sender.log"
