"""진단용 재학습 비교: 기존 v1 설정 seed 3개 vs 라벨 보정 v1fix seed 3개 (test1, test2)
  python experiment/test2/eval_v3.py  -> experiment/test2/results_v3.md
"""
import os, sys, glob
import numpy as np
import pandas as pd
import torch
from sklearn.metrics import f1_score, precision_score, recall_score
from transformers import AutoTokenizer, AutoModelForSequenceClassification
HERE = os.path.dirname(os.path.abspath(__file__)); EXP = os.path.dirname(HERE); ROOT = os.path.dirname(EXP)
sys.path.insert(0, EXP)
from eval_compare import rule_score  # noqa: E402
from rule_v2_eval import sig_hits, block_v2  # noqa: E402

dev = 'cuda' if torch.cuda.is_available() else 'cpu'


def probs(model_dir, texts):
    tok = AutoTokenizer.from_pretrained(model_dir)
    m = AutoModelForSequenceClassification.from_pretrained(model_dir).eval().to(dev)
    out = []
    with torch.no_grad():
        for i in range(0, len(texts), 64):
            x = tok(texts[i:i + 64], return_tensors='pt', padding=True, truncation=True, max_length=256).to(dev)
            out += torch.softmax(m(**x).logits, -1)[:, 1].tolist()
    return np.array(out)


pr = pd.read_csv(os.path.join(EXP, 'results', 'predictions.csv'))
t2 = pd.read_csv(os.path.join(HERE, 'test2_labeled.csv'), encoding='utf-8-sig', dtype={'label': str})
t2 = t2[t2['label'].isin(['0', '1'])].reset_index(drop=True)
sets = {'test1': (pr['input'].astype(str).tolist(), pr['label'].values.astype(int), (pr['dual_use'] == 1).values),
        'test2': (t2['example'].astype(str).tolist(), t2['label'].values.astype(int), np.zeros(len(t2), bool))}
rule = {k: np.array([block_v2(sig_hits(c), 2) for c in X]) for k, (X, _, _) in sets.items()}
groups = {'v1 (기존 라벨)': sorted(glob.glob(os.path.join(ROOT, 'seed_runs', 'v1_s*'))),
          'v1fix (라벨 보정)': sorted(glob.glob(os.path.join(ROOT, 'seed_runs_v3', 'v1fix_s*')))}
groups = {k: [d for d in v if os.path.isdir(d)] for k, v in groups.items()}
rows = []
for g, dirs in groups.items():
    for d in dirs:
        for sname, (X, y, dual) in sets.items():
            p = (probs(d, X) >= 0.5).astype(int)
            e = np.where(rule[sname], 1, p)
            for meth, pred in [('C 단독', p), ('E+ v2 룰 + 모델', e)]:
                neg = y == 0
                rows.append(dict(group=g, seed=os.path.basename(d), set=sname, method=meth,
                                 F1=f1_score(y, pred), P=precision_score(y, pred), R=recall_score(y, pred),
                                 FPR=pred[neg].mean(), dual=pred[dual].mean() if dual.any() else np.nan))
df = pd.DataFrame(rows)
df.to_csv(os.path.join(HERE, 'results_v3_runs.csv'), index=False, encoding='utf-8-sig')
L = ['# 진단용 재학습: 학습 라벨 일관성 보정 전/후 (seed 3개 평균 ± 표준편차)\n',
     '같은 설정(초기 가중치 my_security_model, 3 epoch, seed 42/7/2026)에서 학습 라벨 28개(Mirai busybox 확인 명령 1 -> 0)만 다름.\n'
     '보정 규칙은 test2 오류를 본 뒤 찾은 것이라 test2 수치는 낙관적일 수 있음 (깨끗한 평가는 이후 기간 데이터 필요).\n',
     '| 그룹 | 데이터 | 방식 | F1 | Precision | Recall | FPR | 공격처럼 보이는 정상 오탐 |', '|---|---|---|---|---|---|---|---|']
for (g, s, m), t in df.groupby(['group', 'set', 'method'], sort=False):
    f = lambda c: f"{t[c].mean():.3f} ± {t[c].std():.3f}" if t[c].notna().all() else '-'
    L.append(f"| {g} | {s} | {m} | {f('F1')} | {f('P')} | {f('R')} | {f('FPR')} | {f('dual')} |")
# 참고: D (이전 운영)
for sname, (X, y, dual) in sets.items():
    if sname == 'test1':
        dcol = next(c for c in pr.columns if c.startswith('pred::D ')); dp = pr[dcol].values.astype(int)
    else:
        dp = (np.array([rule_score(c) for c in X]) >= 30).astype(int)
    L.append(f"| (참고) | {sname} | D 룰+LLM | {f1_score(y, dp):.3f} | {precision_score(y, dp):.3f} | {recall_score(y, dp):.3f} | "
             f"{dp[y == 0].mean():.3f} | {dp[dual].mean() if dual.any() else float('nan'):.3f} |")
open(os.path.join(HERE, 'results_v3.md'), 'w', encoding='utf-8').write('\n'.join(L) + '\n')
print('\n'.join(L))
