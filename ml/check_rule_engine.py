"""운영용 rule_engine.py 가 실험 rule_v2_eval.py 와 같은 판정을 내리는지 확인 (배포 전 점검)
  python experiment/check_rule_engine.py
"""
import os
import sys
import argparse
import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(HERE)), 'aws_server', '수정본', 'aws_server'))
from rule_v2_eval import sig_hits, block_v2  # noqa: E402
from eval_compare import load_data  # noqa: E402
from rule_engine import classify_command  # noqa: E402

ns = argparse.Namespace(data=HERE, labels='label_main_confirm.xlsx', normal='normal_commands.csv',
                        old='cowrie_commands_labeled.csv', synthetic='synthetic_cowrie_commands.csv',
                        extra=None, test_from='2026-10-31')
train, _, _ = load_data(ns)
test = pd.read_csv(os.path.join(HERE, 'results', 'predictions.csv'))
for name, df in [('train', train), ('test', test)]:
    y = df['label'].values.astype(int)
    exp = np.array([block_v2(sig_hits(c), 2) for c in df['input']])
    res = [classify_command(c) for c in df['input']]
    ops = np.array([r[2] for r in res])
    acct = np.array(['account_takeover' in r[1] for r in res])
    diff = exp != ops
    print(f"{name}: n={len(df)} 실험 차단 {exp.sum()} / 운영 차단 {ops.sum()} / 불일치 {diff.sum()} "
          f"(그중 account_takeover {int((diff & acct).sum())}, 불일치 중 악성 {int(y[diff].sum())}, 정상 {int((y[diff] == 0).sum())})")
