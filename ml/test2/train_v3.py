"""진단용 재학습: 기존 seed_runs 'v1' 설정과 완전히 같고(초기 가중치 my_security_model, 3 epoch, seed 42/7/2026)
학습 라벨만 relabel_v12 로 일관성 보정. 테스트 데이터는 학습에 쓰지 않음.
  cd cowire_commands
  python experiment/test2/train_v3.py --seed 42 --out seed_runs_v3/v1fix_s42
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); EXP = os.path.dirname(HERE)
sys.path.insert(0, EXP); sys.path.insert(0, HERE)
import relabel_v12  # noqa: E402
relabel_v12.patch()
import train_v2  # noqa: E402

if __name__ == '__main__':
    args = sys.argv[1:]
    sys.argv = ['train_v2.py', '--data', 'experiment', '--labels', 'label_main_confirm.xlsx',
                '--base', 'my_security_model', '--epochs', '3'] + args
    train_v2.main()
