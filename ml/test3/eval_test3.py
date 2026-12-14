"""test3 평가 (TEST3_PROTOCOL.md 대로, 재학습 전 모델·임계값 고정)
  cd cowire_commands
  python experiment/test3/eval_test3.py   ->  experiment/test3/results_test3.md, predictions_test3.csv
"""
import os, sys
import numpy as np
import pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__))
EXP = os.path.dirname(HERE); ROOT = os.path.dirname(EXP)
sys.path.insert(0, EXP); sys.path.insert(0, os.path.join(EXP, 'test2'))
sys.path.insert(0, os.path.join(os.path.dirname(ROOT), 'aws_server', '수정본', 'aws_server'))
from eval_compare import rule_score  # noqa: E402
from eval_test2 import onnx_probs, prf, ci, mcnemar, delta  # noqa: E402
from rule_engine import classify_command  # noqa: E402

t3 = pd.read_csv(os.path.join(HERE, 'test3_labeled.csv'), encoding='utf-8-sig', dtype={'label': str})
n_all = len(t3); n_unsure = int((t3['label'] == '?').sum())
t3 = t3[t3['label'].isin(['0', '1'])].reset_index(drop=True)
X = t3['example'].astype(str).tolist(); y = t3['label'].astype(int).values

p_v3 = onnx_probs(os.path.join(ROOT, 'my_security_model_prod_v3_int8.onnx'), os.path.join(ROOT, 'my_security_model_prod_v3', 'tokenizer.json'), X)
p_old = onnx_probs(os.path.join(ROOT, 'my_security_model_prod_int8.onnx'), os.path.join(ROOT, 'my_security_model_prod', 'tokenizer.json'), X)
rule = np.array([1 if classify_command(c)[2] else 0 for c in X])
old_score = np.array([rule_score(c) for c in X])
S = {
    '운영 구성: rule_engine + prod v3 INT8 (현재)': np.where(rule == 1, 1, (p_v3 >= 0.5).astype(int)),
    'rule_engine + 이전 운영 모델 (11/25 이전)': np.where(rule == 1, 1, (p_old >= 0.5).astype(int)),
    'prod v3 INT8 단독': (p_v3 >= 0.5).astype(int),
    'rule_engine 단독': rule,
    'D 룰+LLM 근사 (이전 점수 30점 이상 차단)': (old_score >= 30).astype(int),
}
L = ['# test3 평가 결과 (TEST3_PROTOCOL.md 기준)\n',
     f'first_seen 11/26~12/14, 중복 제거 후 {n_all}개, 애매(?) {n_unsure}개 제외 -> {len(y)}개: 악성 {y.sum()}, 정상(정찰 등) {(y == 0).sum()}',
     '라벨: AI (Claude), 이번에는 사람 검증 없음\n',
     '| 방식 | Precision | Recall | F1 | F1 95% CI | FPR | FP | FN |', '|---|---|---|---|---|---|---|---|']
for k, p in S.items():
    m = prf(y, p)
    L.append(f"| {k} | {m['P']:.3f} | {m['R']:.3f} | {m['F1']:.3f} | {ci(y, p)} | {m['FPR']:.3f} | {m['FP']} | {m['FN']} |")
main_ = S['운영 구성: rule_engine + prod v3 INT8 (현재)']
L += ['', '### 쌍대 비교 (기준: 운영 구성)\n', '| 비교 대상 | 운영만 맞음 | 대상만 맞음 | McNemar p | ΔF1 95% CI |', '|---|---|---|---|---|']
for k in list(S)[1:]:
    na, nb, pv = mcnemar(y, main_, S[k])
    L.append(f'| {k} | {na} | {nb} | {pv:.4f} | {delta(y, main_, S[k])} |')
L += ['', '### 운영 구성 오류 목록\n']
for i in np.where(main_ != y)[0]:
    kind = 'FP' if y[i] == 0 else 'FN'
    L.append(f"- {kind} p={p_v3[i]:.2f} | {X[i][:120].replace('|', '/')}")
out = t3[['template_id', 'example', 'label', 'note']].copy()
out['ai_prob_v3'] = p_v3; out['ai_prob_old'] = p_old; out['rule_block'] = rule
for k, p in S.items():
    out['pred::' + k] = p
out.to_csv(os.path.join(HERE, 'predictions_test3.csv'), index=False, encoding='utf-8-sig')
open(os.path.join(HERE, 'results_test3.md'), 'w', encoding='utf-8').write('\n'.join(L) + '\n')
print('\n'.join(L))
