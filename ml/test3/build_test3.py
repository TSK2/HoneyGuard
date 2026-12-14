"""test3 후보 생성: first_seen 11/26~12/14, 학습+test1+test2 템플릿과 중복 제거 -> 라벨링용 CSV
  cd cowire_commands
  python experiment/test3/build_test3.py
"""
import os, sys, argparse
import pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__))
EXP = os.path.dirname(HERE)
sys.path.insert(0, EXP)
from eval_compare import load_data, normalize  # noqa: E402

ns = argparse.Namespace(data=EXP, labels='label_main_confirm.xlsx', normal='normal_commands.csv',
                        old='cowrie_commands_labeled.csv', synthetic='synthetic_cowrie_commands.csv',
                        extra=None, test_from='2026-10-31')
train, test1, _ = load_data(ns)
t2 = pd.read_csv(os.path.join(EXP, 'test2', 'test2_labeled.csv'), encoding='utf-8-sig', dtype={'label': str})
seen = set(train['input'].map(normalize)) | set(test1['input'].map(normalize)) | set(t2['example'].astype(str).map(normalize))
u = pd.read_csv(os.path.join(HERE, 'commands_unique_1214.csv'), encoding='utf-8-sig')
u['day'] = u['first_seen'].astype(str).str[:10]
w = u[(u['day'] >= '2026-11-26') & (u['day'] <= '2026-12-14')].copy()
w['tmpl'] = w['example'].astype(str).map(normalize)
n_window = len(w)
w = w[~w['tmpl'].isin(seen)].drop_duplicates('tmpl')
w = w.sort_values('first_seen')[['template_id', 'example', 'count', 'n_ips', 'first_seen']].reset_index(drop=True)
w['label'] = ''
w['note'] = ''
w.to_csv(os.path.join(HERE, 'test3_to_label.csv'), index=False, encoding='utf-8-sig')
print(f'window templates {n_window} -> after dedupe {len(w)}')
