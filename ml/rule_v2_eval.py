"""1차 계층 v2: 임의 가중치(100/50/40/30/20/5 + 조합 보너스) 제거 -> MITRE ATT&CK 전술 기반 판정

규칙 (숫자 가중치 없음)
  R1. 단독으로도 공격이 확정되는 기법(SigmaHQ 에 level high 룰이 있는 행위) 적중 -> 즉시 차단
      reverse_shell(T1059.004 + C2), crypto_miner(T1496), download_pipe_exec(T1105 + T1059.004)
  R2. 한 줄에서 서로 다른 ATT&CK 전술(Discovery 제외)이 K 개 이상 연결 -> 공격 체인으로 보고 즉시 차단
  그 외 -> 2차 AI

운영 기준 K 는 테스트를 보기 전에 학습 데이터만으로 정한다: '학습 데이터 정밀도 1.0(오차단 0)'을 만족하는 가장 작은 K.

  python experiment/rule_v2_eval.py   ->  experiment/results/rule_v2.md
"""
import os
import sys
import re
import argparse
import numpy as np
import pandas as pd
from scipy.stats import binomtest
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score, average_precision_score

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from eval_compare import SIGNATURES, rule_score, RULE_BLOCK, load_data  # noqa: E402

RES = os.path.join(HERE, 'results')

# 시그니처 -> (ATT&CK 기법, 전술). MITRE ATT&CK Enterprise 현행판(2026-11 확인, 전술 15개:
# 기존 Defense Evasion 이 Stealth(TA0005) 와 Defense Impairment(TA0112) 로 분리됨) 기준.
# 기법이 여러 전술에 속하면(예: Cron) 시그니처가 탐지하려는 목적의 전술 하나만 쓴다.
ATTACK = {
    'reverse_shell':      ('T1059.004, T1095', {'Execution', 'Command and Control'}),
    'crypto_miner':       ('T1496', {'Impact'}),
    'download_pipe_exec': ('T1105, T1059.004', {'Command and Control', 'Execution'}),
    'downloader':         ('T1105', {'Command and Control'}),
    'make_executable':    ('T1222.002', {'Defense Impairment'}),
    'pipe_to_shell':      ('T1059.004', {'Execution'}),
    'base64_decode':      ('T1140', {'Stealth'}),
    'persistence':        ('T1053.003, T1098.004, T1136.001, T1037.004, T1543.002', {'Persistence'}),
    'defense_impair':     ('T1686, T1685', {'Defense Impairment'}),
    'hide_history':       ('T1070.003', {'Stealth'}),
    'destructive_rm':     ('T1485', {'Impact'}),
    'busybox_probe':      ('T1082', {'Discovery'}),
    'recon':              ('T1082', {'Discovery'}),
}
DECISIVE = {'reverse_shell', 'crypto_miner', 'download_pipe_exec'}   # R1
# 기존 defense_evasion 시그니처(정규식 그대로)를 ATT&CK 현행 전술에 맞춰 둘로 나눔
_IMPAIR = re.compile(r'iptables\s+-F|ufw\s+disable|setenforce\s+0|killall\s+-9', re.I)
_HIDE = re.compile(r'history\s+-c|unset\s+HISTFILE', re.I)


def sig_hits(c):
    c = str(c)[:2000]
    h = {n for n, p, _ in SIGNATURES if p.search(c)}
    if 'defense_evasion' in h:
        h.discard('defense_evasion')
        if _IMPAIR.search(c):
            h.add('defense_impair')
        if _HIDE.search(c):
            h.add('hide_history')
    return h


def tactics(h):
    t = set()
    for n in h:
        t |= ATTACK[n][1]
    return t - {'Discovery'}


def block_v2(h, k):
    return bool(h & DECISIVE) or len(tactics(h)) >= k


def prf(y, p):
    neg = y == 0
    return dict(P=precision_score(y, p, zero_division=0), R=recall_score(y, p, zero_division=0),
                F1=f1_score(y, p, zero_division=0), FPR=float(p[neg].mean()),
                FP=int(((p == 1) & neg).sum()))


def ci(y, p, n=2000):
    rng = np.random.default_rng(0)
    b = [f1_score(y[i], p[i], zero_division=0) for i in (rng.integers(0, len(y), len(y)) for _ in range(n))]
    return f"[{np.percentile(b, 2.5):.3f}, {np.percentile(b, 97.5):.3f}]"


def main():
    ns = argparse.Namespace(data=HERE, labels='label_main_confirm.xlsx', normal='normal_commands.csv',
                            old='cowrie_commands_labeled.csv', synthetic='synthetic_cowrie_commands.csv',
                            extra=None, test_from='2026-10-31')
    train, _, _ = load_data(ns)
    L = ["# 1차 계층 v2 (점수 제거, ATT&CK 전술 기반) 검증\n",
         "| 시그니처 | ATT&CK 기법 | 전술 |\n|---|---|---|"]
    for n in ATTACK:
        L.append(f"| {n} | {ATTACK[n][0]} | {', '.join(sorted(ATTACK[n][1]))} |")
    L.append("\nR1 즉시 차단(단독 확정 기법): " + ', '.join(sorted(DECISIVE)) + "\n")

    # ---- 1. K 결정: 학습 데이터만 사용 ----
    L.append("## 1. 운영 기준 K 결정 (학습 데이터만 사용, 테스트 미사용)\n")
    L.append("| 데이터 | 기준 | 즉시 차단 | 그중 악성 | 정밀도 | 오차단 |\n|---|---|---|---|---|---|")
    chosen = None
    for dname, df in [('학습 전체 4,072', train),
                      ('학습 실데이터(허니팟+정상 사용)', train[train.source.isin(['honeypot', 'normal'])])]:
        y = df['label'].values.astype(int)
        H = [sig_hits(c) for c in df['input']]
        old = np.array([rule_score(c) for c in df['input']]) >= RULE_BLOCK
        rows = [('(이전) 자체 점수 >= 100', old)] + \
               [(f'v2: R1 + 전술 {k}개 이상', np.array([block_v2(h, k) for h in H])) for k in (1, 2, 3)]
        for name, m in rows:
            n, tp = int(m.sum()), int((m & (y == 1)).sum())
            L.append(f"| {dname} | {name} | {n} | {tp} | {tp / n if n else float('nan'):.3f} | {n - tp} |")
            if dname.startswith('학습 전체') and name.startswith('v2') and n - tp == 0 and chosen is None:
                chosen = int(name.split('전술 ')[1][0])
    L.append(f"\n-> 학습 데이터에서 오차단 0 을 만족하는 가장 작은 K = **{chosen}** (이 값으로 고정 후 테스트 1회 평가)\n")

    # ---- 2. 테스트 ----
    pr = pd.read_csv(os.path.join(RES, 'predictions.csv'))
    sc = pd.read_csv(os.path.join(RES, 'objectivity_scores.csv'))
    y = pr['label'].values.astype(int)
    dual = (pr['dual_use'] == 1).values
    prob = sc['ai_prob'].values
    ai = (prob >= 0.5).astype(int)
    H = [sig_hits(c) for c in pr['input']]
    old1 = np.array([rule_score(c) for c in pr['input']]) >= RULE_BLOCK
    new1 = np.array([block_v2(h, chosen) for h in H])
    V = {'이전: 자체 점수>=100 + 2차 AI': (old1, np.where(old1, 1, ai)),
         f'이후: v2(R1 + 전술 {chosen}개) + 2차 AI': (new1, np.where(new1, 1, ai)),
         '1차 없음: 2차 AI 단독': (np.zeros_like(old1), ai),
         '(참고) 이전 1차 단독': (old1, old1.astype(int)),
         '(참고) v2 1차 단독': (new1, new1.astype(int))}
    for k in (1, 3):
        if k != chosen:
            m1 = np.array([block_v2(h, k) for h in H])
            V[f'(민감도) v2 전술 {k}개 + 2차 AI'] = (m1, np.where(m1, 1, ai))
    L.append(f"## 2. 테스트 356건 (악성 {y.sum()}), 모델 동일(v2 INT8, 재학습 없음)\n")
    L.append("| 구성 | 1차 즉시 차단 | Precision | Recall | F1 | F1 95% CI | FPR | 이중용도 오탐 |\n"
             "|---|---|---|---|---|---|---|---|")
    for name, (f1st, p) in V.items():
        m = prf(y, p)
        L.append(f"| {name} | {int(f1st.sum())} | {m['P']:.3f} | {m['R']:.3f} | {m['F1']:.3f} | {ci(y, p)} | "
                 f"{m['FPR']:.3f} | {int(p[dual].sum())}/{dual.sum()} |")
    b, a = V['이전: 자체 점수>=100 + 2차 AI'][1], V[f'이후: v2(R1 + 전술 {chosen}개) + 2차 AI'][1]
    na, nb = int(((a == y) & (b != y)).sum()), int(((b == y) & (a != y)).sum())
    pv = binomtest(na, na + nb, 0.5).pvalue if na + nb else 1.0
    L.append(f"\n- 이전 vs 이후 판정이 다른 건수 {int((a != b).sum())} (이후만 맞춤 {na}, 이전만 맞춤 {nb}, McNemar p={pv:.3f})")
    for nm_, f1st in [('이전', old1), ('이후', new1)]:
        s = np.where(f1st, 1.0, prob)
        L.append(f"- {nm_} 결합 점수: ROC-AUC {roc_auc_score(y, s):.3f}, PR-AUC {average_precision_score(y, s):.3f}")
    L.append("")
    open(os.path.join(RES, 'rule_v2.md'), 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    print('\n'.join(L))


if __name__ == '__main__':
    main()
