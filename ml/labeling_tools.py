"""[내 PC 에서 실행] 라벨링 시트 생성 / Cohen's kappa 계산 / 최종 데이터셋 병합

필요 패키지: pip install pandas openpyxl

1) 라벨링 시트 만들기
   python labeling_tools.py sheets --unique commands_unique.csv --prev cowrie_commands_labeled.csv \\
          --per-week 150 --peer 100
   -> label_main.xlsx  : 내가 라벨링할 시트 (기존 700개 라벨과 같은 템플릿은 미리 채워 둠 -> 확인만)
   -> label_peer.xlsx  : 동기에게 줄 무작위 100개 (내 라벨·힌트 없이 명령어만)

2) 동기 라벨과 일치도
   python labeling_tools.py kappa --main label_main.xlsx --peer label_peer_done.xlsx
   -> Cohen's kappa, 일치율, 불일치 목록(kappa_disagreements.csv)

3) 최종 데이터셋
   python labeling_tools.py build --main label_main.xlsx --normal normal_commands.csv
   -> dataset_final.csv (input, label, source, date, week, template_id)

라벨 값: 1=악성, 0=정상, ?=판단 보류(평가에서 제외하고 개수만 보고)
"""
import argparse
import hashlib
import re
import sys

import pandas as pd

GUIDE_SHORT = [
    "라벨링 가이드 (요약) - 상세: LABELING_GUIDE.md",
    "",
    "1 (악성): 명령어 자체가 시스템에 해를 주거나 공격 단계를 진행시키는 것",
    "   - 외부 파일 다운로드 후 실행 / 실행 권한 부여 후 실행 (wget, curl, tftp + chmod, ./파일, | sh)",
    "   - 지속성 확보: crontab 등록, authorized_keys 추가, 계정 생성, 비밀번호 변경",
    "   - 방어 회피: 방화벽 해제, 로그·기록 삭제, 보안 프로세스 종료",
    "   - 자격 증명 탈취: /etc/shadow 읽기, 키 파일 수집",
    "   - 리버스 셸, 채굴기 실행, 시스템 파일 파괴(rm -rf /...)",
    "0 (정상): 혼자서는 해가 없는 명령어 (관리자가 쳐도 이상하지 않음)",
    "   - 시스템 정보 확인: uname, whoami, id, cat /proc/cpuinfo, free, ls, ps",
    "   - 화면 출력·표식: echo, printf (sh -c 로 감싸도 내용이 출력뿐이면 0)",
    "   - 이동·종료: cd, exit, clear",
    "? (보류): 위 기준으로도 판단이 어려운 경우 - 고민하지 말고 ? 로 두기",
    "",
    "※ 누가 보냈는지(봇인지)가 아니라 '이 명령어가 무엇을 하는지'로 판단합니다.",
]

_RE = [(re.compile(r'[0-9a-f]{32,64}', re.I), '<HASH>'), (re.compile(r'https?://\S+', re.I), '<URL>'),
       (re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b'), '<IP>'), (re.compile(r'\d+'), '<N>'),
       (re.compile(r'\s+'), ' ')]


def normalize(cmd):
    t = str(cmd).strip().lower()
    for pat, rep in _RE:
        t = pat.sub(rep, t)
    return t.strip()


def write_sheet(df, path, cols, widths, with_guide=True):
    from openpyxl.worksheet.datavalidation import DataValidation
    from openpyxl.styles import Font, PatternFill, Alignment
    with pd.ExcelWriter(path, engine='openpyxl') as xw:
        df[cols].to_excel(xw, sheet_name='라벨링', index=False)
        ws = xw.sheets['라벨링']
        for col, w in widths.items():
            ws.column_dimensions[col].width = w
        for c in ws[1]:
            c.font = Font(bold=True, color='FFFFFF')
            c.fill = PatternFill('solid', fgColor='1F3A5F')
        lab_col = cols.index('label') + 1
        letter = ws.cell(row=1, column=lab_col).column_letter
        dv = DataValidation(type='list', formula1='"0,1,?"', allow_blank=True)
        dv.error = '0, 1, ? 중 하나만 입력하세요'
        ws.add_data_validation(dv)
        dv.add(f"{letter}2:{letter}{len(df) + 1}")
        for row in ws.iter_rows(min_row=2):
            for c in row:
                c.alignment = Alignment(wrap_text=True, vertical='top')
        ws.freeze_panes = 'A2'
        if with_guide:
            g = xw.book.create_sheet('가이드')
            for i, line in enumerate(GUIDE_SHORT, 1):
                g.cell(row=i, column=1, value=line)
            g.column_dimensions['A'].width = 110


def cmd_sheets(a):
    u = pd.read_csv(a.unique)
    u['first_seen'] = pd.to_datetime(u['first_seen'])
    # 주차별 상한: 한 주에 새 템플릿이 너무 많으면 무작위 표본만 (라벨링 시간 절약, 주차 균형 유지)
    if a.per_week:
        u = u.sample(frac=1, random_state=42).groupby('first_week').head(a.per_week)
    u = u.sort_values('first_seen').reset_index(drop=True)
    u['label'] = ''
    u['prefill'] = ''
    u['memo'] = ''
    if a.prev:
        prev = pd.read_csv(a.prev).dropna(subset=['input'])
        pmap = dict(zip(prev['input'].map(normalize), prev['label'].astype(int).astype(str)))
        hit = u['template'].map(pmap)
        u.loc[hit.notna(), 'label'] = hit[hit.notna()]
        u.loc[hit.notna(), 'prefill'] = '기존 라벨'
        # 가이드와 다르게 라벨링됐던 탐지 스크립트(sh -c + printf/echo)는 다시 확인하도록 표시
        probe = u['example'].str.contains(r"check_[0-9a-f]{32}", regex=True, na=False)
        u.loc[probe & (u['label'] == '1'), 'prefill'] = '재확인: 출력뿐인 탐지 스크립트 -> 가이드상 0'
    u['id'] = range(1, len(u) + 1)
    write_sheet(u, a.out_main, ['id', 'template_id', 'example', 'count', 'n_ips', 'first_week', 'label', 'prefill', 'memo'],
                {'A': 6, 'B': 14, 'C': 90, 'D': 8, 'E': 7, 'F': 11, 'G': 7, 'H': 30, 'I': 25})
    peer = u.sample(min(a.peer, len(u)), random_state=7).copy()
    peer['label'] = ''
    peer['memo'] = ''
    write_sheet(peer.sort_values('id'), a.out_peer, ['id', 'example', 'label', 'memo'],
                {'A': 6, 'B': 100, 'C': 7, 'D': 30})
    print(f"내 라벨링 시트: {a.out_main} ({len(u)}개, 기존 라벨 자동 채움 {int((u['prefill'] != '').sum())}개)")
    print(f"동기용 시트: {a.out_peer} ({len(peer)}개, 무작위)")


def _read_labels(path):
    d = pd.read_excel(path, sheet_name='라벨링', dtype={'label': str})
    d['label'] = d['label'].astype(str).str.strip().replace({'1.0': '1', '0.0': '0', 'nan': ''})
    return d


def cmd_kappa(a):
    m, p = _read_labels(a.main), _read_labels(a.peer)
    j = m[['id', 'example', 'label']].merge(p[['id', 'label']], on='id', suffixes=('_me', '_peer'))
    valid = j[j['label_me'].isin(['0', '1']) & j['label_peer'].isin(['0', '1'])]
    if valid.empty:
        sys.exit('비교할 라벨이 없습니다 (0/1 이 채워진 행이 필요).')
    y1, y2 = valid['label_me'].astype(int), valid['label_peer'].astype(int)
    po = (y1 == y2).mean()
    pe = y1.mean() * y2.mean() + (1 - y1.mean()) * (1 - y2.mean())
    kappa = (po - pe) / (1 - pe) if pe < 1 else 1.0
    level = ('거의 완벽' if kappa > .8 else '상당한 일치' if kappa > .6 else '중간' if kappa > .4 else '낮음')
    print(f"비교 {len(valid)}개 (보류·빈칸 {len(j) - len(valid)}개 제외)")
    print(f"일치율 {po:.1%} / Cohen's kappa {kappa:.3f} ({level}, Landis & Koch 기준)")
    print(pd.crosstab(y1.rename('나'), y2.rename('동기')).to_string())
    dis = valid[y1 != y2]
    dis.to_csv('kappa_disagreements.csv', index=False, encoding='utf-8-sig')
    print(f"불일치 {len(dis)}개 -> kappa_disagreements.csv (가이드 보완·최종 라벨 결정에 사용)")


def cmd_build(a):
    m = _read_labels(a.main)
    u = pd.read_csv(a.unique) if a.unique else None
    m = m[m['label'].isin(['0', '1'])].copy()
    hp = pd.DataFrame({'input': m['example'], 'label': m['label'].astype(int), 'source': 'honeypot',
                       'template_id': m['template_id'], 'week': m['first_week']})
    if u is not None:
        hp = hp.merge(u[['template_id', 'first_seen']], on='template_id', how='left')
        hp['date'] = pd.to_datetime(hp.pop('first_seen')).dt.strftime('%Y-%m-%d')
    parts = [hp]
    if a.normal:
        n = pd.read_csv(a.normal)
        n = n[n['label'].astype(str) == '0']
        parts.append(pd.DataFrame({'input': n['input'], 'label': 0, 'source': 'normal:' + n['source'].astype(str),
                                   'template_id': n['input'].map(lambda c: 'N' + hashlib.sha1(normalize(c).encode()).hexdigest()[:11]),
                                   'week': '', 'date': ''}))
    out = pd.concat(parts, ignore_index=True)
    out = out.drop_duplicates(subset=['input'])
    out.to_csv(a.out, index=False, encoding='utf-8-sig')
    print(f"최종 데이터셋 {len(out):,}개 -> {a.out}")
    print(out.groupby('source')['label'].agg(['count', 'sum']).rename(columns={'sum': '악성'}).to_string())


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest='cmd', required=True)
    s = sp.add_parser('sheets')
    s.add_argument('--unique', required=True)
    s.add_argument('--prev', help='기존 라벨 CSV (input,label) - 같은 템플릿 자동 채움')
    s.add_argument('--per-week', type=int, default=0, help='주차별 최대 템플릿 수 (0=전부)')
    s.add_argument('--peer', type=int, default=100)
    s.add_argument('--out-main', default='label_main.xlsx')
    s.add_argument('--out-peer', default='label_peer.xlsx')
    k = sp.add_parser('kappa')
    k.add_argument('--main', required=True)
    k.add_argument('--peer', required=True)
    b = sp.add_parser('build')
    b.add_argument('--main', required=True)
    b.add_argument('--unique', help='commands_unique.csv (날짜 정보)')
    b.add_argument('--normal', help='normal_commands.csv')
    b.add_argument('--out', default='dataset_final.csv')
    a = ap.parse_args()
    {'sheets': cmd_sheets, 'kappa': cmd_kappa, 'build': cmd_build}[a.cmd](a)


if __name__ == '__main__':
    main()
