"""11/13 이후 허니팟에 새로 나온 명령어 수 (테스트 기간 이후 = 학습·평가에 한 번도 안 쓴 데이터)
AWS: ~/venv/bin/python new_cmd_count.py"""
import os, re
import mysql.connector
for line in open(os.path.expanduser('~/.honeyguard.env'), encoding='utf-8'):
    line = line.strip()
    if line and not line.startswith('#') and '=' in line:
        k, v = line.split('=', 1); os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
_RE = [(re.compile(r'[0-9a-f]{32,64}', re.I), '<HASH>'), (re.compile(r'https?://\S+', re.I), '<URL>'),
       (re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b'), '<IP>'), (re.compile(r'\d+'), '<N>'), (re.compile(r'\s+'), ' ')]
def norm(c):
    t = str(c).strip().lower()
    for p, r in _RE: t = p.sub(r, t)
    return t.strip()
db = mysql.connector.connect(host=os.environ.get('COWRIE_DB_HOST', 'localhost'), user=os.environ.get('COWRIE_DB_USER', 'admin'),
                             password=os.environ['COWRIE_DB_PASSWORD'], database=os.environ.get('COWRIE_DB_NAME', 'cowrie'))
cur = db.cursor()
cur.execute("SELECT input, timestamp FROM input WHERE input IS NOT NULL AND input <> ''")
first = {}
n = 0
for inp, ts in cur.fetchall():
    n += 1
    t = norm(inp); d = str(ts)[:10]
    if t not in first or d < first[t][0]:
        first[t] = (d, inp)
print('전체 명령어 이벤트', n, '/ 템플릿', len(first), '/ 기간', min(v[0] for v in first.values()), '~', max(v[0] for v in first.values()))
for a, b in [('2026-10-31', '2026-11-12'), ('2026-11-13', '2026-12-31')]:
    print(f'{a}~{b} 에 처음 나온 템플릿: {sum(1 for d, _ in first.values() if a <= d <= b)}')

