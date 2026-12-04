#!/bin/bash
# 교수님께 RDS 테이블 보여드릴 때 (AWS 에서 실행, 읽기 전용): bash ~/show_db.sh
~/venv/bin/python - <<'P'
import os, mysql.connector
from datetime import datetime, timezone, timedelta
for l in open(os.path.expanduser('~/.honeyguard.env'), encoding='utf-8'):
    l = l.strip()
    if l and not l.startswith('#') and '=' in l:
        k, v = l.split('=', 1); os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
db = os.environ.get('COWRIE_DB_NAME', 'cowrie')
c = mysql.connector.connect(host=os.environ.get('COWRIE_DB_HOST', 'localhost'),
                            user=os.environ.get('COWRIE_DB_USER', 'admin'), password=os.environ['COWRIE_DB_PASSWORD'], database=db)
cur = c.cursor()
KST = timezone(timedelta(hours=9))
DESC = {'sessions': '허니팟 접속 세션 (세션 ID, 공격자 IP, SSH/Telnet 구분)',
        'auth': '로그인 시도 (성공/실패, 입력한 계정·비밀번호)',
        'input': '침투 후 입력한 셸 명령어',
        'guard_blocks': 'SOAR 차단 이력 (차단·만료 시각, 방식, 점수, 사유, MITRE, 해제 여부)'}

print("=" * 70, "\n1. 테이블 목록 (MySQL on AWS RDS, DB: %s)" % db)
for t, d in DESC.items():
    cur.execute(f"SELECT COUNT(*) FROM `{t}`")
    print(f"  {t:<13} {cur.fetchone()[0]:>9,}행  - {d}")

print("=" * 70, "\n2. 테이블 구조")
for t in DESC:
    cur.execute(f"SHOW COLUMNS FROM `{t}`")
    cols = ", ".join(f"{r[0]}({r[1]}{', PK' if r[3] == 'PRI' else ''})" for r in cur.fetchall())
    print(f"  [{t}] {cols}")
print("  관계: auth.session, input.session -> sessions.id (세션으로 IP 와 연결), guard_blocks.ip = sessions.ip")

print("=" * 70, "\n3. 최근 데이터 예시")
cur.execute("""SELECT s.ip, a.timestamp, a.success, a.username FROM auth a JOIN sessions s ON s.id = a.session
               ORDER BY a.id DESC LIMIT 3""")
print("  [로그인 시도] ip | 시각(UTC) | 성공 | 계정")
for r in cur.fetchall(): print("   ", r[0], "|", r[1], "|", "성공" if r[2] else "실패", "|", r[3])
cur.execute("""SELECT s.ip, i.timestamp, LEFT(i.input, 60) FROM input i JOIN sessions s ON s.id = i.session
               WHERE i.input <> '' ORDER BY i.id DESC LIMIT 3""")
print("  [명령어] ip | 시각(UTC) | 명령어")
for r in cur.fetchall(): print("   ", r[0], "|", r[1], "|", r[2])
cur.execute("SELECT ip, blocked_ts, expires_ts, method, score, mitre, released FROM guard_blocks ORDER BY blocked_ts DESC LIMIT 3")
print("  [차단 이력] ip | 차단(KST) | 만료(KST) | 방식 | 점수 | MITRE | 해제")
f = lambda ts: datetime.fromtimestamp(int(ts), KST).strftime('%m-%d %H:%M') if ts else '-'
for r in cur.fetchall(): print("   ", r[0], "|", f(r[1]), "|", f(r[2]), "|", r[3], "|", r[4], "|", r[5] or '-', "|", "Y" if r[6] else "N")

print("=" * 70, "\n4. 집계 예시")
cur.execute("SELECT method, COUNT(*) FROM guard_blocks GROUP BY method ORDER BY 2 DESC")
print("  차단 방식별:", ", ".join(f"{m} {n}건" for m, n in cur.fetchall()))
cur.execute("SELECT COUNT(DISTINCT ip) FROM guard_blocks WHERE released = 0 AND expires_ts > UNIX_TIMESTAMP()")
print("  지금 차단 중인 IP:", cur.fetchone()[0], "개")
cur.execute("SELECT COUNT(*) FROM (SELECT ip FROM guard_blocks GROUP BY ip HAVING COUNT(*) >= 2) t")
print("  재범(2회 이상 차단) IP:", cur.fetchone()[0], "개")
P
