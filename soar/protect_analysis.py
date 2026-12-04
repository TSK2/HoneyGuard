"""[AWS 에서 실행] 보호 효과 수치화 - 이미 쌓여 있는 로그로 바로 분석

  sudo ~/venv/bin/python protect_analysis.py            (로그 파일을 읽으려면 sudo 필요)

입력 (모두 서버에 이미 있음)
  - RDS: guard_blocks(차단 이력), auth/input + sessions(허니팟 이벤트 시각·IP)
  - /var/log/nginx/access.log*  : 실서비스 웹 접근
  - /var/log/auth.log*          : 실서버 SSH 접속 시도
  - /var/log/honeyguard_iptables.log : 10분마다 기록한 차단 규칙별 DROP 패킷 수

출력 지표
  1) 허니팟 공격 IP 중 실서비스(웹/SSH)에도 접근한 IP 수  -> "허니팟 공격자는 실서버도 노린다"
  2) 그중 허니팟에서 먼저 관측된 IP 비율과 선행 시간         -> "허니팟이 조기 경보 역할"
  3) 차단 유지 중 실서비스 로그에 다시 나타난 횟수 (0 이어야 정상) -> 차단 실효성 검증
  4) iptables 가 실제로 버린 패킷 수 (측정 기간·시간당 환산)
"""
import glob
import gzip
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone

import mysql.connector

ENV = os.path.expanduser('~ubuntu/.honeyguard.env')
for line in open(ENV, encoding='utf-8'):
    line = line.strip()
    if line and not line.startswith('#') and '=' in line:
        k, v = line.split('=', 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser('~ubuntu/protect_report.txt')


def opener(path):
    return gzip.open(path, 'rt', errors='ignore') if path.endswith('.gz') else open(path, errors='ignore')


# ---------- 1. 허니팟 쪽 (RDS) ----------
db = mysql.connector.connect(host=os.environ.get('COWRIE_DB_HOST', 'localhost'),
                             user=os.environ.get('COWRIE_DB_USER', 'admin'),
                             password=os.environ['COWRIE_DB_PASSWORD'],
                             database=os.environ.get('COWRIE_DB_NAME', 'cowrie'))
cur = db.cursor()
cur.execute("""SELECT s.ip, MIN(t.ts) FROM sessions s JOIN (
                 SELECT session, timestamp ts FROM auth UNION ALL SELECT session, timestamp ts FROM input) t
               ON t.session = s.id GROUP BY s.ip""")
hp_first = {ip: ts.replace(tzinfo=timezone.utc).timestamp() for ip, ts in cur.fetchall() if ts}
cur.execute("SELECT ip, blocked_ts, expires_ts, released, released_ts FROM guard_blocks")
blocks = defaultdict(list)
for ip, b, e, rel, rts in cur.fetchall():
    end = int(rts) if rel and rts else int(e or 0)
    blocks[ip].append((int(b or 0), end))
db.close()

# ---------- 2. 실서비스 쪽 (nginx + sshd) ----------
aws_hits = defaultdict(list)          # ip -> [(epoch, 'web'|'ssh')]
NG = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\]')
for f in glob.glob('/var/log/nginx/access.log*'):
    for line in opener(f):
        m = NG.match(line)
        if m:
            try:
                t = datetime.strptime(m.group(2), '%d/%b/%Y:%H:%M:%S %z').timestamp()
            except ValueError:
                continue
            aws_hits[m.group(1)].append((t, 'web'))
SSH = re.compile(r'^(\S+) .*sshd\[\d+\]: .*?(?:Invalid user \S* from|Failed password for .* from|'
                 r'Connection closed by (?:invalid user \S* |authenticating user \S* )?|'
                 r'Disconnected from (?:invalid user \S* |authenticating user \S* )?|'
                 r'banner exchange: Connection from) (\d+\.\d+\.\d+\.\d+)')
for f in glob.glob('/var/log/auth.log*'):
    for line in opener(f):
        m = SSH.match(line)
        if m:
            try:
                t = datetime.fromisoformat(m.group(1)).timestamp()
            except ValueError:
                continue
            aws_hits[m.group(2)].append((t, 'ssh'))

aws_start = min((t for v in aws_hits.values() for t, _ in v), default=0)
hp_ips = set(hp_first)
both = sorted(ip for ip in hp_ips if ip in aws_hits)

# ---------- 3. 지표 계산 ----------
hp_earlier, lead_hours, blocked_both = 0, [], 0
hits_after_detect, hits_during_block = 0, 0
for ip in both:
    first_aws = min(t for t, _ in aws_hits[ip])
    if hp_first[ip] < first_aws:
        hp_earlier += 1
        lead_hours.append((first_aws - hp_first[ip]) / 3600)
    hits_after_detect += sum(1 for t, _ in aws_hits[ip] if t > hp_first[ip])
    if ip in blocks:
        blocked_both += 1
    for b, e in blocks.get(ip, []):
        hits_during_block += sum(1 for t, _ in aws_hits[ip] if b + 5 < t < e)   # 차단 직후 5초 여유

# iptables 카운터: 규칙별 최대 패킷 수 합 (규칙이 사라졌다 다시 생기면 0부터라 최대값 기준 근사)
ipt = defaultdict(int)
ipt_times = []
cur_ts = None
for line in open('/var/log/honeyguard_iptables.log', errors='ignore'):
    line = line.strip()
    if re.match(r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$', line):
        cur_ts = line
        ipt_times.append(line)
        continue
    parts = line.split()
    if len(parts) >= 8 and parts[2] == 'DROP':
        ip = parts[7]
        ipt[ip] = max(ipt[ip], int(parts[0]))
dropped_pkts = sum(ipt.values())
span_h = 0
if len(ipt_times) >= 2:
    t0 = datetime.strptime(ipt_times[0], '%Y-%m-%d %H:%M:%S')
    t1 = datetime.strptime(ipt_times[-1], '%Y-%m-%d %H:%M:%S')
    span_h = (t1 - t0).total_seconds() / 3600
ips_with_drops = sum(1 for v in ipt.values() if v > 0)


def fmt(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime('%Y-%m-%d') if ts else '-'


lead_hours.sort()
med = lead_hours[len(lead_hours) // 2] if lead_hours else 0
lines = [
    f"[보호 효과 분석] 생성 {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
    f"실서비스 로그 기간: {fmt(aws_start)} ~ 현재 (nginx {len(glob.glob('/var/log/nginx/access.log*'))}개 파일, auth.log)",
    f"허니팟 공격 IP: {len(hp_ips):,}개 / 실서비스 접근 IP: {len(aws_hits):,}개",
    f"1) 허니팟 공격 IP 중 실서비스(웹·SSH)에도 접근한 IP: {len(both)}개",
    f"2) 그중 허니팟에서 먼저 관측된 IP: {hp_earlier}개 ({hp_earlier / max(len(both), 1):.0%}), 선행 시간 중앙값 {med:.1f}시간",
    f"   허니팟 탐지 이후 들어온 실서비스 접근: {hits_after_detect:,}건 (차단 대상이 될 수 있었던 접근)",
    f"   두 곳 모두 접근한 IP 중 HoneyGuard 가 차단한 IP: {blocked_both}개",
    f"3) 차단 유지 중 실서비스 로그에 다시 나타난 횟수: {hits_during_block}건 (0 이면 차단이 실제로 동작)",
    f"4) iptables 가 버린 패킷: {dropped_pkts:,}개 / 차단 규칙 {len(ipt)}개 중 실제 재접근 {ips_with_drops}개 IP"
    f" / 측정 {span_h:.1f}시간 (시간당 약 {dropped_pkts / span_h:.0f}개)" if span_h else "4) iptables 카운터 기록 부족",
]
report = "\n".join(lines)
print(report)
with open(OUT, 'w', encoding='utf-8') as f:
    f.write(report + "\n\n[두 곳 모두 접근한 IP 상세: ip, 허니팟 첫 관측, 실서비스 첫 접근, 실서비스 접근 수, 차단 여부]\n")
    for ip in both:
        fa = min(t for t, _ in aws_hits[ip])
        f.write(f"{ip}, {fmt(hp_first[ip])}, {fmt(fa)}, {len(aws_hits[ip])}, {'Y' if ip in blocks else 'N'}\n")
print(f"\n상세: {OUT}")
