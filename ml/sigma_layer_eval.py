"""1차 계층 교체 검증: 자체 점수(임의 가중치) -> SigmaHQ 공개 룰(level 기준) 그대로 사용

SigmaHQ(github.com/SigmaHQ/sigma, DRL 1.1) rules/linux/process_creation 123개를 pySigma sqlite 백엔드로
SQL 로 변환한 sigma_linux_proc.json 을 사용한다. 룰 내용/등급은 수정하지 않는다.

명령 한 줄 -> 이벤트 변환
  - ; && || | 줄바꿈 으로 나눈 각 하위 명령: Image = 첫 실행 파일 경로(/usr/bin/<이름>), CommandLine = 하위 명령
  - 줄 전체: Image = /bin/sh, CommandLine = 줄 전체 (SSH exec 채널의 sh -c 실행에 해당)
  - 어느 이벤트든 룰에 걸리면 그 줄은 해당 룰 적중

  cd cowire_commands
  python experiment/sigma_layer_eval.py
출력: experiment/results/sigma_layer.md, sigma_hits.csv
"""
import os
import re
import sys
import json
import shlex
import sqlite3
import argparse
import numpy as np
import pandas as pd
from scipy.stats import binomtest
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score, average_precision_score

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from eval_compare import rule_score, RULE_BLOCK, load_data  # noqa: E402

RES = os.path.join(HERE, 'results')
LEVELS = ['informational', 'low', 'medium', 'high', 'critical']
SPLIT = re.compile(r'\s*(?:;|&&|\|\||\||\n)\s*')
WRAP = {'sudo', 'nohup', 'env', 'nice', 'timeout', 'exec', 'command', 'time', 'busybox'}


def first_exe(sub):
    try:
        toks = shlex.split(sub, posix=True)
    except ValueError:
        toks = sub.split()
    i = 0
    while i < len(toks) and (re.match(r'^\w+=', toks[i]) or toks[i] in ('(', '{', '!')):
        i += 1
    if i < len(toks) and os.path.basename(toks[i]) in WRAP and i + 1 < len(toks) and not toks[i + 1].startswith('-'):
        # busybox wget ... 처럼 래퍼 뒤 실제 프로그램을 Image 로 (busybox 자체 이벤트도 따로 남김)
        return [toks[i], toks[i + 1]]
    return [toks[i]] if i < len(toks) else []


def events(cmd):
    cmd = str(cmd)[:4000]
    ev = [('/bin/sh', cmd)]
    for sub in SPLIT.split(cmd):
        sub = sub.strip().strip('()`$ ')
        if not sub:
            continue
        for exe in first_exe(sub):
            img = exe if '/' in exe else '/usr/bin/' + exe
            ev.append((img, sub))
    return ev


class Sigma:
    def __init__(self, path):
        self.rules = json.load(open(path, encoding='utf-8'))
        self.db = sqlite3.connect(':memory:')
        self.db.create_function('REGEXP', 2, self._regexp)
        self.db.execute('PRAGMA case_sensitive_like = OFF')

    _cache = {}

    @classmethod
    def _regexp(cls, v, p):
        # sqlite 의 'x REGEXP y' 는 regexp(y, x) 로 호출되므로 인자 순서를 둘 다 시도
        if v is None or p is None:
            return 0
        for pat, val in ((v, p), (p, v)):
            r = cls._cache.get(pat)
            if r is None:
                try:
                    r = re.compile(pat, re.I)
                except re.error:
                    r = False
                cls._cache[pat] = r
            if r is not False and pat == v:
                return 1 if r.search(str(val)) else 0
        return 0

    def match(self, cmds):
        """cmds: list[str] -> list[list[(title, level)]]"""
        db = self.db
        db.execute('DROP TABLE IF EXISTS logs')
        db.execute('CREATE TABLE logs (cid INTEGER, Image TEXT, CommandLine TEXT, ParentImage TEXT, '
                   'ParentCommandLine TEXT, User TEXT, LogonId TEXT, CurrentDirectory TEXT)')
        rows = [(i, img, cl, None, None, None, None, None) for i, c in enumerate(cmds) for img, cl in events(c)]
        db.executemany('INSERT INTO logs VALUES (?,?,?,?,?,?,?,?)', rows)
        hits = [[] for _ in cmds]
        for r in self.rules:
            sql = r['sql'].replace('SELECT * FROM logs', 'SELECT DISTINCT cid FROM logs', 1)
            for (cid,) in db.execute(sql):
                hits[cid].append((r['title'], r['level']))
        return hits


def max_level(h):
    return max((LEVELS.index(l) for _, l in h if l in LEVELS), default=-1)


def prf(y, p):
    neg = y == 0
    return dict(P=precision_score(y, p, zero_division=0), R=recall_score(y, p, zero_division=0),
                F1=f1_score(y, p, zero_division=0), FPR=float(p[neg].mean()),
                FP=int(((p == 1) & neg).sum()), FN=int(((p == 0) & (y == 1)).sum()))


def ci(y, p, n=2000):
    rng = np.random.default_rng(0)
    b = [f1_score(y[i], p[i], zero_division=0) for i in (rng.integers(0, len(y), len(y)) for _ in range(n))]
    return f"[{np.percentile(b, 2.5):.3f}, {np.percentile(b, 97.5):.3f}]"


def mcnemar(y, a, b):
    ca, cb = a == y, b == y
    na, nb = int((ca & ~cb).sum()), int((~ca & cb).sum())
    return na, nb, (binomtest(na, na + nb, 0.5).pvalue if na + nb else 1.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rules', default=os.path.join(HERE, 'sigma_linux_proc.json'))
    a = ap.parse_args()
    sg = Sigma(a.rules)
    L = ["# 1차 계층 교체 검증: 자체 점수 -> SigmaHQ 공개 룰\n",
         f"- 룰: SigmaHQ rules/linux/process_creation {len(sg.rules)}개 (수정 없이 사용), "
         f"level 분포 {pd.Series([r['level'] for r in sg.rules]).value_counts().to_dict()}\n"]

    # ---- (1) 학습 기간 실데이터로 '즉시 차단' 등급 검증 (테스트 미사용) ----
    ns = argparse.Namespace(data=HERE, labels='label_main_confirm.xlsx', normal='normal_commands.csv',
                            old='cowrie_commands_labeled.csv', synthetic='synthetic_cowrie_commands.csv',
                            extra=None, test_from='2026-10-31')
    train, test_ld, _ = load_data(ns)
    real = train[train['source'].isin(['honeypot', 'normal'])].reset_index(drop=True)
    yr = real['label'].values.astype(int)
    hr = sg.match(real['input'].tolist())
    lr = np.array([max_level(h) for h in hr])
    sr = np.array([rule_score(c) for c in real['input']])
    L.append(f"## 1. 학습 기간 실데이터 검증 ({len(real)}건: 허니팟 {int((real.source == 'honeypot').sum())}, "
             f"정상 사용 {int((real.source == 'normal').sum())}, 악성 {yr.sum()})\n")
    L.append("즉시 차단 기준별로, 걸린 명령 중 실제 악성 비율(정밀도)과 정상 명령 오차단 수\n")
    L.append("| 즉시 차단 기준 | 적중 | 그중 악성 | 정밀도 | 정상 오차단 |\n|---|---|---|---|---|")
    for name, m in [('(이전) 자체 점수 >= 100', sr >= RULE_BLOCK),
                    ('Sigma critical', lr >= 4), ('Sigma high 이상', lr >= 3),
                    ('Sigma medium 이상', lr >= 2), ('Sigma low 이상', lr >= 1)]:
        n, tp = int(m.sum()), int((m & (yr == 1)).sum())
        L.append(f"| {name} | {n} | {tp} | {tp / n if n else float('nan'):.3f} | {int((m & (yr == 0)).sum())} |")
    L.append("")

    # ---- (2) 테스트 356건: 이전 vs 이후 ----
    pr = pd.read_csv(os.path.join(RES, 'predictions.csv'))
    sc = pd.read_csv(os.path.join(RES, 'objectivity_scores.csv'))
    y = pr['label'].values.astype(int)
    X = pr['input'].astype(str).tolist()
    prob = sc['ai_prob'].values
    dual = (pr['dual_use'] == 1).values
    ht = sg.match(X)
    lt = np.array([max_level(h) for h in ht])
    st = np.array([rule_score(c) for c in X])
    ai = (prob >= 0.5).astype(int)
    variants = {
        '이전: 자체 점수>=100 즉시 차단 + 2차 AI': np.where(st >= RULE_BLOCK, 1, ai),
        '이후: Sigma high 이상 즉시 차단 + 2차 AI': np.where(lt >= 3, 1, ai),
        '(민감도) Sigma medium 이상 + 2차 AI': np.where(lt >= 2, 1, ai),
        '(민감도) 1차 없음, 2차 AI 단독': ai,
        '(참고) 자체 점수 단독': (st >= RULE_BLOCK).astype(int),
        '(참고) Sigma high 이상 단독': (lt >= 3).astype(int),
        '(참고) Sigma 아무 등급이나 적중 단독': (lt >= 0).astype(int),
    }
    L.append(f"## 2. 테스트 {len(y)}건 비교 (악성 {y.sum()}, 시간 분할, 모델은 동일 v2 INT8 - 재학습 없음)\n")
    L.append("| 구성 | Precision | Recall | F1 | F1 95% CI | FPR | 이중용도 오탐 | 1차에서 즉시 차단 |\n"
             "|---|---|---|---|---|---|---|---|")
    first = {'이전': st >= RULE_BLOCK, '이후': lt >= 3, '(민감도) Sigma medium': lt >= 2}
    for k, p in variants.items():
        m = prf(y, p)
        fb = next((int(v.sum()) for kk, v in first.items() if k.startswith(kk)), '-')
        L.append(f"| {k} | {m['P']:.3f} | {m['R']:.3f} | {m['F1']:.3f} | {ci(y, p)} | {m['FPR']:.3f} | "
                 f"{int(p[dual].sum())}/{dual.sum()} | {fb} |")
    before, after = variants['이전: 자체 점수>=100 즉시 차단 + 2차 AI'], variants['이후: Sigma high 이상 즉시 차단 + 2차 AI']
    na, nb, pv = mcnemar(y, after, before)
    L.append(f"\n- 이전 vs 이후 판정이 다른 건수: {int((before != after).sum())}, "
             f"이후만 맞춤 {na} / 이전만 맞춤 {nb}, McNemar p = {pv:.3f}")
    comb_after = np.where(lt >= 3, 1.0, prob)
    comb_before = np.where(st >= RULE_BLOCK, 1.0, prob)
    L.append(f"- 임계값 비의존: 이전 ROC-AUC {roc_auc_score(y, comb_before):.3f} / PR-AUC "
             f"{average_precision_score(y, comb_before):.3f}, 이후 ROC-AUC {roc_auc_score(y, comb_after):.3f} / "
             f"PR-AUC {average_precision_score(y, comb_after):.3f}\n")

    # ---- (3) 적중 룰 목록 (설명 가능성) ----
    L.append("## 3. 테스트에서 적중한 Sigma 룰 (high 이상)\n")
    L.append("| 룰 제목 | level | 적중 | 그중 악성 |\n|---|---|---|---|")
    cnt = {}
    for h, lab in zip(ht, y):
        for t, l in set(h):
            if l in ('high', 'critical'):
                c = cnt.setdefault((t, l), [0, 0])
                c[0] += 1
                c[1] += int(lab)
    for (t, l), (n, m) in sorted(cnt.items(), key=lambda x: -x[1][0]):
        L.append(f"| {t} | {l} | {n} | {m} |")
    L.append("")

    pd.DataFrame({'label': y, 'source': pr['source'], 'old_score': st, 'sigma_max_level':
                  [LEVELS[i] if i >= 0 else '' for i in lt],
                  'sigma_rules': [' / '.join(sorted({t for t, _ in h})) for h in ht]}) \
        .to_csv(os.path.join(RES, 'sigma_hits.csv'), index=False, encoding='utf-8-sig')
    open(os.path.join(RES, 'sigma_layer.md'), 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    print('\n'.join(L))


if __name__ == '__main__':
    main()
