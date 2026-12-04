"""룰 점수 민감도 검증: 자체 점수(100점) 대신 OWASP CRS 심각도 점수(ATT&CK 전술 기준, 임계 5)로 바꿔도 결과가 같은지
  cowire_commands 폴더에서: python experiment/rule_crs_check.py
"""
import sys, re, types, numpy as np, pandas as pd
sys.path.insert(0, 'experiment')
import eval_compare as ec
P = {n: p for n, p, s in ec._SIGNATURES}
# ATT&CK 전술 -> OWASP CRS 심각도 점수 (CRITICAL 5 / ERROR 4 / WARNING 3 / NOTICE 2 / 정보성 0), 차단 임계값 5
CRS = {'reverse_shell': 5, 'crypto_miner': 5, 'download_pipe_exec': 5,
       'persistence': 4, 'defense_evasion': 4, 'pipe_to_shell': 4, 'destructive_rm': 4,
       'downloader': 3, 'base64_decode': 3, 'make_executable': 3,
       'busybox_probe': 2, 'recon': 0}
RX = {n: re.compile(P[n], re.I) for n in CRS}
def crs_score(c):
    c = str(c)[:2000]
    return sum(v for n, v in CRS.items() if RX[n].search(c))
def ev(y, p, dual):
    tp=((p==1)&(y==1)).sum(); fp=((p==1)&(y==0)).sum(); fn=((p==0)&(y==1)).sum()
    P_=tp/max(tp+fp,1); R=tp/max(tp+fn,1); F=2*P_*R/max(P_+R,1e-9)
    return f"P {P_:.3f} R {R:.3f} F1 {F:.3f} FPR {fp/max((y==0).sum(),1):.3f} 겉보기FPR {(p[dual]==1).mean():.3f}"
# 테스트셋 (predictions.csv: 데스크탑 최종 실행 결과)
t = pd.read_csv('experiment/results/predictions.csv')
y = t.label.values; dual = (t.dual_use==1).values
own = np.array([ec.rule_score(c) for c in t.input]); crs = np.array([crs_score(c) for c in t.input])
nlp = t['pred::C DistilBERT-INT8 단독'].values
print('[테스트 356개]')
print(' A 현재 룰 (100점 기준)      ', ev(y, (own>=100).astype(int), dual))
print(' A CRS 방식 (임계 5)          ', ev(y, (crs>=5).astype(int), dual))
print(' E+ 현재 룰 + INT8           ', ev(y, np.where(own>=100,1,nlp), dual))
print(' E+ CRS 방식 + INT8          ', ev(y, np.where(crs>=5,1,nlp), dual))
for th in (4,6,8):
    print(f' A CRS 임계 {th}               ', ev(y, (crs>=th).astype(int), dual))
# 학습 실제 데이터
a = types.SimpleNamespace(data='experiment', labels='label_main_confirm.xlsx', normal='normal_commands.csv',
    old='cowrie_commands_labeled.csv', synthetic='synthetic_cowrie_commands.csv', test_from='2026-10-31', extra=None)
tr,_,_ = ec.load_data(a); r = tr[tr.source!='synthetic']; yr=r.label.values
o2=np.array([ec.rule_score(c) for c in r.input]); c2=np.array([crs_score(c) for c in r.input])
print('[학습 실제 1,072개]')
print(' 현재 룰 100 ', ev(yr,(o2>=100).astype(int), np.zeros(len(yr),bool)))
print(' CRS 임계 5  ', ev(yr,(c2>=5).astype(int), np.zeros(len(yr),bool)))
