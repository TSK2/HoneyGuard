"""운영 배포용 재학습 (prod v4, 2026-12-14)
- prod v3 와 같은 데이터·설정 + test3 112개 (AI 라벨, '?' 제외)
  = 학습 4,072 (라벨 28개 보정) + test1 356 + test2 150 + test3 112
- 설정: 초기 가중치 my_security_model, 3 epoch, seed 42 (prod v3 와 동일)
- test3 까지 학습하므로 이 모델의 성능은 12/15 이후 데이터로만 평가 가능. 현재 보고 수치는 test3 의 prod v3 결과
  cd cowire_commands
  python experiment/test3/train_prod_v4.py
  python experiment/export_onnx.py --model-dir my_security_model_prod_v4 --out my_security_model_prod_v4_int8.onnx
"""
import os, sys
import pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__)); EXP = os.path.dirname(HERE)
sys.path.insert(0, EXP); sys.path.insert(0, os.path.join(EXP, 'test2'))
import eval_compare as ec  # noqa: E402
import relabel_v12  # noqa: E402
relabel_v12.patch()
_load = ec.load_data


def _add(path, col, src):
    t = pd.read_csv(path, encoding='utf-8-sig', dtype={'label': str})
    t = t[t['label'].isin(['0', '1'])]
    a = pd.DataFrame({'input': t[col].astype(str), 'label': t['label'].astype(int), 'source': src})
    a['tmpl'] = a['input'].map(ec.normalize)
    return a


def load_all(a):
    train, test, info = _load(a)
    t2 = _add(os.path.join(EXP, 'test2', 'test2_labeled.csv'), 'example', 'honeypot_test2')
    t3 = _add(os.path.join(HERE, 'test3_labeled.csv'), 'example', 'honeypot_test3')
    train = pd.concat([train, t2, t3], ignore_index=True)
    info['test2_added'] = len(t2); info['test3_added'] = len(t3)
    return train, test, info


ec.load_data = load_all
import train_v2  # noqa: E402

if __name__ == '__main__':
    sys.argv = ['train_v2.py', '--data', 'experiment', '--labels', 'label_main_confirm.xlsx', '--base', 'my_security_model',
                '--epochs', '3', '--seed', '42', '--all-data', '--out', 'my_security_model_prod_v4']
    train_v2.main()
