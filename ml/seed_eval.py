"""여러 seed 로 학습한 모델들의 성능 편차 측정 (GPU 일괄 추론)

작은 데이터셋에서는 학습할 때마다 결과가 흔들리므로, seed 를 바꿔 여러 번 학습한 뒤
평균 ± 표준편차로 보고한다. (테스트셋을 보고 좋은 모델만 고르는 '체리피킹' 방지)

  python experiment/seed_eval.py --data experiment --labels label_main_confirm.xlsx \
         --models seed_runs/base_s42 seed_runs/base_s7 ... --out experiment/results/seed_summary.csv
"""
import argparse
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from eval_compare import load_data, rule_score, metrics, RULE_BLOCK  # noqa: E402


def predict(model_dir, texts, max_len):
    import torch
    from transformers import AutoTokenizer, AutoModelForSequenceClassification
    dev = 'cuda' if torch.cuda.is_available() else 'cpu'
    tok = AutoTokenizer.from_pretrained(model_dir)
    m = AutoModelForSequenceClassification.from_pretrained(model_dir).eval().to(dev)
    out = []
    with torch.no_grad():
        for i in range(0, len(texts), 64):
            x = tok(texts[i:i + 64], return_tensors='pt', padding=True, truncation=True, max_length=max_len).to(dev)
            out += m(**x).logits.argmax(-1).tolist()
    return np.array(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--data', default='experiment')
    ap.add_argument('--labels', default='label_main_confirm.xlsx')
    ap.add_argument('--normal', default='normal_commands.csv')
    ap.add_argument('--old', default='cowrie_commands_labeled.csv')
    ap.add_argument('--synthetic', default='synthetic_cowrie_commands.csv')
    ap.add_argument('--extra', help='(테스트셋에는 영향 없음, 인자 호환용)')
    ap.add_argument('--test-from', default='2026-10-31')
    ap.add_argument('--models', nargs='+', required=True)
    ap.add_argument('--max-len', type=int, default=256)
    ap.add_argument('--out', default='experiment/results/seed_summary.csv')
    a = ap.parse_args()

    _, test, info = load_data(a)
    X, y = test['input'].tolist(), test['label'].values
    dual = (test['dual_use'] == 1).values
    scores = np.array([rule_score(c) for c in X])
    rows = []
    for md in a.models:
        p = predict(md, X, a.max_len)
        name = os.path.basename(os.path.normpath(md))
        group = name.rsplit('_s', 1)[0]
        for mode, pred in (('C 단독', p), ('E+ 룰+모델', np.where(scores >= RULE_BLOCK, 1, p))):
            m = metrics(y, pred, dual, n_boot=200)
            rows.append({'모델': name, '초기화': group, '방식': mode, 'F1': m['F1'], 'Precision': m['Precision'],
                         'Recall': m['Recall'], 'FPR': m['FPR'], 'FPR_겉보기공격형정상': m.get('FPR_겉보기공격형정상', np.nan)})
        print(f"{name}: " + ", ".join(f"{r['방식']} F1 {r['F1']:.3f} FPR {r['FPR']:.3f}" for r in rows[-2:]))
    df = pd.DataFrame(rows)
    df.to_csv(a.out.replace('.csv', '_runs.csv'), index=False, encoding='utf-8-sig')
    summ = (df.groupby(['초기화', '방식'])[['F1', 'Precision', 'Recall', 'FPR', 'FPR_겉보기공격형정상']]
              .agg(['mean', 'std']).round(3))
    summ.to_csv(a.out, encoding='utf-8-sig')
    print("\n===== seed 별 평균 ± 표준편차 =====")
    print(summ.to_string())


if __name__ == '__main__':
    main()
