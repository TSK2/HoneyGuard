"""운영 배포용 재학습 (prod v3)
- 학습 라벨 보정(relabel_v12) + 사용 가능한 모든 라벨 데이터: 학습 4,072 + test1 356 (--all-data) + test2 150 (AI 라벨, 사람 40개 kappa 0.929)
- 설정은 진단 재학습(v1fix)과 동일: 초기 가중치 my_security_model, 3 epoch, seed 42
- 모든 데이터를 학습에 쓰므로 이 모델의 성능은 11/26 이후 데이터(test3)로만 평가 가능
  cd cowire_commands
  python experiment/test2/train_prod_v3.py
"""
import os, sys
import pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__)); EXP = os.path.dirname(HERE)
sys.path.insert(0, EXP); sys.path.insert(0, HERE)
import eval_compare as ec  # noqa: E402
import relabel_v12  # noqa: E402
relabel_v12.patch()
_load = ec.load_data


def load_with_test2(a):
    train, test, info = _load(a)
    t2 = pd.read_csv(os.path.join(HERE, 'test2_labeled.csv'), encoding='utf-8-sig', dtype={'label': str})
    t2 = t2[t2['label'].isin(['0', '1'])]
    add = pd.DataFrame({'input': t2['example'].astype(str), 'label': t2['label'].astype(int), 'source': 'honeypot_test2'})
    add['tmpl'] = add['input'].map(ec.normalize)
    train = pd.concat([train, add], ignore_index=True)
    info['test2_added'] = len(add)
    return train, test, info


ec.load_data = load_with_test2
import train_v2  # noqa: E402

if __name__ == '__main__':
    sys.argv = ['train_v2.py', '--data', 'experiment', '--labels', 'label_main_confirm.xlsx', '--base', 'my_security_model',
                '--epochs', '3', '--seed', '42', '--all-data', '--out', 'my_security_model_prod_v3']
    train_v2.main()
