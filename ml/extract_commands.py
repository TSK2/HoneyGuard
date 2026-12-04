"""[AWS 서버에서 실행] RDS 의 허니팟 명령어를 날짜와 함께 추출

  ~/venv/bin/python3 extract_commands.py                 # 전체 기간
  ~/venv/bin/python3 extract_commands.py --since 2026-10-01

출력 (~/experiment_data/)
  commands_raw.csv     : 명령어 1건 = 1행 (timestamp_utc, date, week, session, src_ip, protocol, input)
  commands_unique.csv  : 같은 명령어(IP·숫자·해시 일반화)를 하나로 묶은 표
                         template_id, template, example, count, n_ips, first_seen, last_seen, first_week
  -> 라벨링은 commands_unique.csv 기준 (봇 반복 명령어를 한 번만 라벨링)
  -> 날짜 분할은 first_seen 기준 (같은 템플릿이 학습/테스트에 걸치지 않음)

DB 접속 정보는 soar_receiver.py 와 같은 ~/.honeyguard.env 에서 읽음.
메모리 보호를 위해 5,000행씩 나눠서 읽음 (1GB RAM).
"""
import argparse
import csv
import hashlib
import os
import re
from collections import defaultdict

import mysql.connector


def load_env():
    path = os.path.expanduser('~/.honeyguard.env')
    if os.path.isfile(path):
        for line in open(path, encoding='utf-8'):
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_RE = [
    (re.compile(r'[0-9a-f]{32,64}', re.I), '<HASH>'),
    (re.compile(r'https?://\S+', re.I), '<URL>'),
    (re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b'), '<IP>'),
    (re.compile(r'\d+'), '<N>'),
    (re.compile(r'\s+'), ' '),
]


def normalize(cmd):
    """IP·URL·숫자·해시만 다른 봇 변종 명령어를 같은 템플릿으로 묶기 위한 일반화"""
    t = str(cmd).strip().lower()
    for pat, rep in _RE:
        t = pat.sub(rep, t)
    return t.strip()


def iso_week(d):
    y, w, _ = d.isocalendar()
    return f"{y}-W{w:02d}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--since', help='YYYY-MM-DD (UTC) 이후만 추출')
    ap.add_argument('--out', default=os.path.expanduser('~/experiment_data'))
    args = ap.parse_args()
    load_env()
    os.makedirs(args.out, exist_ok=True)

    conn = mysql.connector.connect(
        host=os.environ.get('COWRIE_DB_HOST', 'localhost'),
        user=os.environ.get('COWRIE_DB_USER', 'admin'),
        password=os.environ['COWRIE_DB_PASSWORD'],
        database=os.environ.get('COWRIE_DB_NAME', 'cowrie'),
        connection_timeout=10)
    cur = conn.cursor()
    sql = ("SELECT i.timestamp, i.session, s.ip, "
           "CASE WHEN s.client IS NULL OR UPPER(s.client) LIKE '%TELNET%' THEN 'telnet' ELSE 'ssh' END, i.input "
           "FROM input i JOIN sessions s ON i.session = s.id WHERE i.input IS NOT NULL AND i.input <> ''")
    params = ()
    if args.since:
        sql += " AND i.timestamp >= %s"
        params = (args.since,)
    sql += " ORDER BY i.timestamp ASC"
    cur.execute(sql, params)

    groups = {}
    n = 0
    raw_path = os.path.join(args.out, 'commands_raw.csv')
    with open(raw_path, 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f)
        w.writerow(['timestamp_utc', 'date', 'week', 'session', 'src_ip', 'protocol', 'input', 'template_id'])
        while True:
            rows = cur.fetchmany(5000)
            if not rows:
                break
            for ts, sess, ip, proto, cmd in rows:
                cmd = str(cmd).strip()
                if not cmd:
                    continue
                tmpl = normalize(cmd)
                tid = hashlib.sha1(tmpl.encode('utf-8', 'ignore')).hexdigest()[:12]
                day = ts.strftime('%Y-%m-%d')
                g = groups.get(tid)
                if g is None:
                    g = groups[tid] = {'template': tmpl, 'example': cmd, 'count': 0, 'ips': set(),
                                       'first': ts, 'last': ts}
                g['count'] += 1
                if len(g['ips']) < 5000:
                    g['ips'].add(ip)
                g['last'] = ts
                w.writerow([ts.strftime('%Y-%m-%d %H:%M:%S'), day, iso_week(ts), sess, ip, proto, cmd, tid])
                n += 1
    cur.close()
    conn.close()

    uniq_path = os.path.join(args.out, 'commands_unique.csv')
    with open(uniq_path, 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f)
        w.writerow(['template_id', 'template', 'example', 'count', 'n_ips', 'first_seen', 'last_seen', 'first_week'])
        for tid, g in sorted(groups.items(), key=lambda kv: kv[1]['first']):
            w.writerow([tid, g['template'], g['example'], g['count'], len(g['ips']),
                        g['first'].strftime('%Y-%m-%d %H:%M:%S'), g['last'].strftime('%Y-%m-%d %H:%M:%S'),
                        iso_week(g['first'])])

    weeks = defaultdict(int)
    for g in groups.values():
        weeks[iso_week(g['first'])] += 1
    print(f"추출 완료: 명령어 {n:,}건 -> 고유 템플릿 {len(groups):,}개")
    print("주차별 신규 템플릿 수 (날짜 분할 계획용):")
    for wk in sorted(weeks):
        print(f"  {wk}: {weeks[wk]:,}")
    print(f"파일: {raw_path}\n      {uniq_path}")


if __name__ == '__main__':
    main()
