# HoneyGuard 수정본 배포 가이드

> 서버 파일 교체는 직접 진행. 순서대로 하면 로그 유실 없이 전환 가능.

## 0. 파일 구성

| 파일 | 올릴 위치 |
|---|---|
| `aws_server/soar_receiver.py` | AWS `~/soar_receiver.py` (기존 위치) |
| `aws_server/dashboard_aws.py` | AWS `~/dashboard_aws.py` (기존 위치) |
| `aws_server/slack_notifier.py` | AWS `~/slack_notifier.py` (**soar_receiver.py 와 같은 폴더**) |
| `aws_server/mitre_map.py` | AWS `~/mitre_map.py` (**soar_receiver.py · dashboard_aws.py 와 같은 폴더**) |
| `aws_server/www/*` | AWS `/var/www/honeyguard/` |
| `aws_server/nginx/honeyguard.conf` | AWS `/etc/nginx/sites-available/honeyguard` |
| `oracle_server/log_sender.py` | Oracle `~/log_sender.py` (기존 위치) |

`app.py`는 구버전이라 서버에서 실행하지 않는 것을 권장 (명령어 인젝션 취약점 있음).

## 1. 공유 키 생성 (한 번만, 아무 서버에서나)

```bash
python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"
```

출력된 값을 아래 두 서버의 env 파일에 **똑같이** 넣는다. 채팅·깃허브 등에 올리지 말 것.

## 2. AWS 서버

```bash
pip3 install --user cryptography waitress      # (Ubuntu 24.04면 --break-system-packages 추가)

cat > ~/.honeyguard.env <<'EOF'
SOAR_SHARED_KEY=<1번에서 만든 키>
COWRIE_DB_PASSWORD=<RDS 비밀번호>
SOAR_NEVER_BLOCK=<내 PC 공인IP>,<Oracle 서버 공인IP>
# 관리자 대시보드 로그인
ADMIN_USER=admin
ADMIN_PASS=<새 관리자 비밀번호>
# Slack 차단 알림 (Incoming Webhook URL, 비우면 알림 끔)
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/XXX/YYY/ZZZ
# ngrok 주소가 바뀌면 코드 수정 없이 이 줄만 변경 (receiver + dashboard 공용)
OLLAMA_BASE_URL=https://<현재 ngrok 주소>
# 전환 기간에만 1 → 끝나면 0 또는 줄 삭제
SOAR_ALLOW_PLAINTEXT=1
EOF
chmod 600 ~/.honeyguard.env
```

> RDS 비밀번호가 기존 코드에 평문으로 들어 있었으므로, 가능하면 RDS 콘솔에서 비밀번호를 바꾸고 새 값을 env에 넣는 것을 권장.

**Nginx**

```bash
sudo mkdir -p /var/www/honeyguard && sudo cp -r www/* /var/www/honeyguard/
sudo cp honeyguard.conf /etc/nginx/sites-available/honeyguard
sudo ln -sf /etc/nginx/sites-available/honeyguard /etc/nginx/sites-enabled/honeyguard
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl reload nginx
```

**보안 그룹(AWS 콘솔)**
- 5000번(SOAR 수신): `0.0.0.0/0` → **Oracle 서버 IP/32** 로 제한
- 8501번(Streamlit 대시보드): **내 PC 공인 IP/32** 로 제한 (관리 화면은 외부에 공개하지 않음)
- 80번(웹사이트): 전체 허용

**대시보드 실행**: 기존과 동일하게 `streamlit run dashboard_aws.py` (env 파일을 자동으로 읽음).
대시보드는 같은 서버의 `http://127.0.0.1:5000/api/public_status` 로 SOAR 엔진 상태를 확인하므로 soar_receiver 와 같은 서버에서 실행.

## 3. Oracle 서버

```bash
pip3 install --user cryptography
cat > ~/.honeyguard.env <<'EOF'
SOAR_SHARED_KEY=<AWS와 동일한 키>
SOAR_AWS_BASE=http://<AWS_PUBLIC_IP>:5000
EOF
chmod 600 ~/.honeyguard.env
```

## 3-1. 오라클 예전 구조 정리 (센서 전용으로 전환)

오라클은 이제 Cowrie + log_sender.py 만 실행합니다. 판정·차단·Slack 알림은 모두 AWS 담당.

```bash
sudo crontab -l ; crontab -l          # Auto_block.py 가 5분마다 실행되는 줄이 있는지 확인
sudo crontab -e                       # 있으면 그 줄 앞에 # 를 붙여 비활성화
sudo python3 ~/Auto_block.py --list   # 오라클에 남은 차단 목록 확인
sudo python3 ~/Auto_block.py --unblock <IP>   # 남아 있으면 하나씩 해제 (허니팟은 공격자를 받아야 함)
```

`Auto_block.py`, `slack_alert.py` 는 삭제하지 말고 `~/old/` 로 옮겨 보관(발표 때 '구 아키텍처' 비교 자료).

**노출된 비밀값 폐기 (필수)** — 두 파일에 아래 값이 평문으로 들어 있었음
- Slack Webhook URL → Slack 앱 설정(Incoming Webhooks)에서 기존 URL 삭제 후 새로 발급 → AWS env 의 `SLACK_WEBHOOK_URL` 에 입력
- Groq API 키(`gsk_...`) → console.groq.com 에서 삭제 (새 구조에서는 사용 안 함)
- 오라클 내부 MySQL `cowrie` 계정 비밀번호 → 계속 쓴다면 변경

## 4. 전환 순서

1. AWS에서 `soar_receiver.py` 재시작 (SOAR_ALLOW_PLAINTEXT=1 상태 → 구버전 sender도 계속 수신)
2. Oracle에서 `log_sender.py` 재시작 → 로그에 `암호화 전송` 확인
3. AWS env에서 `SOAR_ALLOW_PLAINTEXT` 줄 삭제 후 receiver 재시작 → 평문 요청은 401로 거부

시계 차이가 2분 넘으면 401이 나므로 양쪽 `timedatectl` 에서 `System clock synchronized: yes` 확인.

## 5. (선택) systemd 서비스 등록 — 재부팅·크래시 시 자동 재시작

`/etc/systemd/system/soar-receiver.service` (AWS)

```ini
[Unit]
Description=HoneyGuard SOAR receiver
After=network-online.target
[Service]
User=ubuntu
WorkingDirectory=/home/ubuntu
ExecStart=/usr/bin/python3 -u /home/ubuntu/soar_receiver.py
Restart=always
RestartSec=5
MemoryMax=350M
[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/log-sender.service` (Oracle) — `ExecStart`만 `log_sender.py`로 바꾸고 `MemoryMax=150M`.

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now soar-receiver   # Oracle은 log-sender
journalctl -u soar-receiver -f      # 실시간 로그 확인
```

## 6. 동작 확인

```bash
# AWS 내부에서만 동작 (외부/Nginx 경유 시 404)
curl -s http://127.0.0.1:5000/api/public_status | head -c 400
curl -s "http://127.0.0.1:5000/api/ai_test?cmd=wget%20http://x/a.sh"
# 외부에서
curl -s http://<AWS IP>/api/public/health        # {"status":"operational",...}
curl -s -o /dev/null -w '%{http_code}\n' http://<AWS IP>/api/log   # 404
```

## 7. 장애 감지 (heartbeat) 동작 방식

- 오라클 `log_sender.py` 가 1분마다 암호화된 상태 신호를 AWS `/api/heartbeat` 로 전송
- AWS `soar_receiver.py` 가 1분마다 점검하고, **상태가 바뀔 때만** Slack 으로 장애/복구 알림
  - 오라클 센서: 신호가 5분(`SOAR_SENSOR_TIMEOUT`) 동안 없으면 장애
  - Cowrie: cowrie.json 이 1시간(`SOAR_COWRIE_STALE`) 동안 갱신되지 않으면 장애 의심
  - 로컬 AI: 5분마다 Ollama 모델 목록 조회, 실패하면 장애 (1차 룰 차단은 계속 동작)
- 대시보드 상단 칩에 오라클 센서 / Cowrie / 로컬 AI 상태 표시
- 평소 ngrok 을 꺼 두면 "로컬 AI 연결 끊김" 알림이 1번 오고, 켜면 "복구" 알림이 1번 옵니다 (반복 알림 없음)

## 8. 대시보드 테마 (다크 관제센터형)

`streamlit_config/config.toml` 을 서버의 `~/.streamlit/config.toml` 로 복사 (FileZilla 로 upload 폴더에 올린 뒤):

```bash
mkdir -p ~/.streamlit && cp ~/upload/streamlit_config/config.toml ~/.streamlit/config.toml
pkill -f "streamlit run"; sleep 2
cd ~ && nohup ~/venv/bin/streamlit run dashboard_aws.py > ~/dashboard.log 2>&1 &
```

포트(8501)·headless 설정이 config.toml 에 들어 있어서 실행 명령이 짧아졌습니다.

## 9. 대시보드 SSH 터널 전용 접속 (8501 인터넷 비공개)

1. AWS: `~/.streamlit/config.toml` 에 `address = "127.0.0.1"` (수정본 config.toml 에 포함) 후 대시보드 재시작
2. 내 PC: 키 파일 복사본을 `%USERPROFILE%\.ssh\aws-key.pem` 에 두고 `local_pc\dashboard_tunnel.bat` 실행
3. 브라우저 `http://localhost:8501`
4. AWS 보안 그룹 `DashBoard` 에서 8501 인바운드 규칙 삭제 (SSH 22 는 내 IP 만 허용)

## 10. 웹사이트 HTTPS (Let's Encrypt)

1. 무료 도메인(DuckDNS) 생성 → IP <AWS_PUBLIC_IP> 지정
2. 보안 그룹: 443 인바운드 0.0.0.0/0 추가 (80 은 인증서 갱신용으로 유지)
3. `sudo apt install -y certbot` → `certbot certonly --webroot -w /var/www/honeyguard -d 도메인 --deploy-hook "systemctl reload nginx"`
4. `nginx/honeyguard_https.conf` 의 YOUR_DOMAIN 치환 후 sites-available/honeyguard 교체 → `nginx -t` → reload
5. `sudo certbot renew --dry-run` 으로 자동 갱신 확인

## 11. 2차 AI 를 EC2 내부 NLP 모델로 전환 (2026-11-12 반영 완료)

| 파일 | 서버 위치 |
|---|---|
| `aws_server/soar_receiver.py` | `~/soar_receiver.py` |
| `aws_server/nlp_judge.py` (신규) | `~/nlp_judge.py` (soar_receiver.py 와 같은 폴더) |
| `cowire_commands/my_security_model_prod_int8.onnx` | `~/nlp_model/` |
| `cowire_commands/my_security_model_prod/tokenizer.json` | `~/nlp_model/tokenizer.json` |

```bash
~/venv/bin/pip install onnxruntime tokenizers      # torch/transformers 불필요
~/restart_soar.sh                                  # SOAR 재시작 스크립트 (python 프로세스만 종료 후 재실행)
curl -s -G --data-urlencode "cmd=ls -al" http://127.0.0.1:5000/api/ai_test   # engine: nlp, verdict: ALLOW
```

- 이전 방식(노트북 Llama)으로 되돌리기: `~/.honeyguard.env` 에 `SOAR_AI_ENGINE=llm` 추가 후 재시작 (이전 코드 백업: `~/backup_soar/`)
- 주의: `pkill -f soar_receiver` 를 ssh 한 줄 명령 안에서 쓰면 그 ssh 셸 자체도 같이 종료됨 -> `~/restart_soar.sh` 사용
- 메모리: SOAR 프로세스 약 217 MB (모델 포함), 서버 여유 약 400 MB
- 대시보드 재시작: `~/restart_dashboard.sh` (slack_notifier.py 를 바꾸면 SOAR 재시작, dashboard_aws.py 를 바꾸면 대시보드 재시작)
- 노트북 LLM 은 대시보드의 "AI 의도 분석 / AI 방어책 수립" 버튼에서만 사용 (자동 차단과 무관)

## 12. 로그 폭주 대비 (2026-11-12 반영 완료)

| 파일 | 서버 위치 | 재시작 |
|---|---|---|
| `aws_server/soar_receiver.py` | AWS `~/soar_receiver.py` | `~/restart_soar.sh` |
| `oracle_server/log_sender.py` (v3) | Oracle `~/log_sender.py` | `~/restart_sender.sh` |

- 순서: AWS 먼저 (구 센서와도 호환) -> Oracle
- Oracle 접속: `ssh -i oracle-key.key -p <ADMIN_SSH_PORT> ubuntu@<ORACLE_PUBLIC_IP>` (22 번은 Cowrie)
- 센서 체크포인트: `~/.honeyguard_sender.pos` (지우면 다음 실행은 파일 끝부터 = 이전 동작)
- 선택 설정 (env): `SENDER_RATE_MAX`(기본 300건/초), `SOAR_BACKLOG_SEC`(기본 300초), `SOAR_INGEST_CONCURRENCY`(기본 2)
- 이전 버전 백업: AWS `~/backup_soar/soar_receiver_20261112_nlp.py`, Oracle `~/backup_sender/log_sender_20261112_v2.py`

## 13. systemd 자동 재시작 (2026-11-12 반영 완료)

| 서버 | 서비스 | 로그 | 재시작 |
|---|---|---|---|
| AWS | `honeyguard-soar` | `~/soar.log` | `~/restart_soar.sh` 또는 `sudo systemctl restart honeyguard-soar` |
| AWS | `honeyguard-dashboard` | `~/dashboard.log` | `~/restart_dashboard.sh` |
| Oracle | `honeyguard-sender` | `~/sender.log` | `~/restart_sender.sh` |
| Oracle | Cowrie (docker `my-cowrie`) | - | 이미 `restart=unless-stopped` |

- 파일: `aws_server/systemd/*.service`, `oracle_server/systemd/honeyguard-sender.service`, 설치 스크립트 `install_aws.sh`, `install_oracle.sh`
- 크래시(kill -9) 후 5초 안에 자동 재시작 확인, 재부팅 시 자동 시작(enabled)
- 상태: `systemctl status honeyguard-soar` / 중지: `sudo systemctl stop ...` (nohup 으로 따로 띄우지 말 것 -> 포트 중복)

## 14. 보호 효과 리포트

- `aws_server/protect_analysis.py` -> AWS `~/protect_analysis.py`
- 수동: `sudo ~/venv/bin/python ~/protect_analysis.py ~/protect_report.txt`
- 자동: root crontab 매일 00:10 UTC -> `~/protect_reports/YYYY-MM-DD.txt` (iptables 카운터가 쌓일수록 4번 지표가 커짐)
