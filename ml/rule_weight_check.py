"""1차 룰 점수 사후 검증: 학습 데이터(테스트 제외)에서 룰별 실제 악성 비율, 임계값별 성능, 데이터가 매긴 가중치
  cowire_commands 폴더에서: python experiment/rule_weight_check.py
"""
import sys, types, re, numpy as np, pandas as pd
sys.path.insert(0, 'experiment')
import eval_compare as ec
a = types.SimpleNamespace(data='experiment', labels='label_main_confirm.xlsx', normal='normal_commands.csv',
    old='cowrie_commands_labeled.csv', synthetic='synthetic_cowrie_commands.csv', test_from='2026-10-31', extra=None)
train, test, info = ec.load_data(a)
print(info)
# 실험 당시 룰 (account_takeover 제외) - eval_compare 의 rule 정의 사용
sigs = list(ec._SIGNATURES)
real = train[train.source != 'synthetic']   # 실제 데이터만 (합성 제외)
for nm_, df in [('학습 전체(합성 포함)', train), ('학습 중 실제 데이터', real)]:
    print(f'\n== {nm_}: {len(df)}개 (악성 {int(df.label.sum())})')
    print(f"{'룰':<20}{'점수':>5}{'걸린수':>8}{'악성비율':>9}")
    for n, p, sc in sigs:
        r = re.compile(p, re.I); m = df['input'].astype(str).map(lambda c: bool(r.search(c)))
        k = int(m.sum()); print(f"{n:<20}{sc:>5}{k:>8}{(df.label[m].mean() if k else float('nan')):>9.2f}")
# 임계값별 (학습 데이터, 실제 데이터 기준)
sc = np.array([ec.rule_score(c) for c in real['input'].astype(str)]); y = real.label.values
print('\n== 임계값별 성능 (학습 실제 데이터)')
for t in [5, 20, 30, 50, 70, 100, 130]:
    p = sc >= t; tp = (p & (y == 1)).sum(); fp = (p & (y == 0)).sum()
    print(f"  >= {t:>3}: 정밀도 {tp/max(p.sum(),1):.3f}  재현율 {tp/max((y==1).sum(),1):.3f}  오탐 {fp}/{(y==0).sum()}")
# 데이터로 학습한 가중치 (로지스틱 회귀, 룰 일치 여부를 특징으로)
from sklearn.linear_model import LogisticRegression
X = np.array([[1 if re.search(p, c, re.I) else 0 for n, p, s_ in sigs] for c in real['input'].astype(str)])
lr = LogisticRegression(max_iter=2000, C=1.0).fit(X, y)
print('\n== 데이터가 매긴 가중치 (로지스틱 회귀 계수, 학습 실제 데이터) vs 사람이 정한 점수')
for (n, p, s_), w in sorted(zip(sigs, lr.coef_[0]), key=lambda z: -z[1]):
    print(f"  {n:<20} 사람 {s_:>3}  데이터 {w:+.2f}")
