"""DistilBERT 재학습 (v2) - 정상 명령어 포함 + 시간 기준 분할 + 재현성

기존 모델(my_security_model)은 정상 관리 명령어를 본 적이 없어 실제 정상 명령어 오탐률이 높음.
eval_compare.py 와 **완전히 같은 학습 데이터**(테스트 기간 제외)로 다시 학습한다.

  python experiment/train_v2.py --data experiment --out my_security_model_v2
  python experiment/eval_compare.py --data experiment --model-dir my_security_model_v2 ...

변경점 (검수 결과 반영)
  - 학습: 기존 라벨 + 합성 + 테스트 이전 주차 허니팟 + 정상 명령어(학습 절반)
  - 검증: 학습 데이터 안에서 '템플릿 단위'로 10% 분리 (같은 명령어 변종이 검증에 새지 않게)
  - max_length 256 (긴 봇 스크립트 뒷부분 잘림 완화), seed 고정, 체크포인트 1개만 저장
  - 지표: F1 + 오탐률(FPR), 최적 모델은 F1 기준
  - 분할 결과(train_split.csv / val_split.csv) 저장 -> 보고서 재현용
"""
import argparse
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from eval_compare import load_data  # noqa: E402  (실험과 같은 분할 사용)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--data', default='experiment')
    ap.add_argument('--labels', default='label_main.xlsx')
    ap.add_argument('--normal', default='normal_commands.csv')
    ap.add_argument('--old', default='cowrie_commands_labeled.csv')
    ap.add_argument('--synthetic', default='synthetic_cowrie_commands.csv')
    ap.add_argument('--extra', help='추가 학습 라벨 CSV (예: oracle_era_labeled.csv)')
    ap.add_argument('--test-from', default='2026-10-31')
    ap.add_argument('--base', default='distilbert-base-uncased')
    ap.add_argument('--out', default='my_security_model_v2')
    ap.add_argument('--epochs', type=float, default=4)
    ap.add_argument('--max-len', type=int, default=256)
    ap.add_argument('--batch', type=int, default=16)
    ap.add_argument('--max-steps', type=int, default=-1, help='동작 확인용 (기본 -1 = 끝까지)')
    ap.add_argument('--seed', type=int, default=42, help='학습 seed (검증 분할은 항상 42 로 고정)')
    ap.add_argument('--all-data', action='store_true',
                    help='운영 배포용: 실험 평가가 끝난 뒤 테스트 기간 데이터까지 모두 학습 (실험 수치에는 사용 금지)')
    a = ap.parse_args()

    import pandas as pd
    from datasets import Dataset
    from sklearn.metrics import f1_score
    from sklearn.model_selection import GroupShuffleSplit
    from transformers import (AutoTokenizer, AutoModelForSequenceClassification, Trainer,
                              TrainingArguments, set_seed)

    set_seed(a.seed)
    train, test, info = load_data(a)
    if a.all_data:
        train = pd.concat([train, test.drop(columns=['dual_use'], errors='ignore')], ignore_index=True)
        info['train_all_data'] = len(train)
    print('[데이터]', info)
    if info['unlabeled']:
        print(f"  주의: 라벨 없는 템플릿 {info['unlabeled']}개 제외됨")
    tr_idx, va_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.1, random_state=42)
                          .split(train, groups=train['tmpl']))
    tr, va = train.iloc[tr_idx], train.iloc[va_idx]
    os.makedirs(a.out, exist_ok=True)
    tr.to_csv(os.path.join(a.out, 'train_split.csv'), index=False, encoding='utf-8-sig')
    va.to_csv(os.path.join(a.out, 'val_split.csv'), index=False, encoding='utf-8-sig')
    print(f"학습 {len(tr)} (정상 {int((tr.label == 0).sum())}) / 검증 {len(va)} (템플릿 단위 분리)")

    tok = AutoTokenizer.from_pretrained(a.base)

    def enc(df):
        ds = Dataset.from_pandas(df[['input', 'label']].reset_index(drop=True))
        return ds.map(lambda b: tok(b['input'], truncation=True, max_length=a.max_len), batched=True)

    model = AutoModelForSequenceClassification.from_pretrained(a.base, num_labels=2)

    def compute_metrics(p):
        pred = p.predictions.argmax(-1)
        y = p.label_ids
        neg = y == 0
        return {'f1': f1_score(y, pred), 'fpr': float((pred[neg] == 1).mean()) if neg.any() else 0.0}

    args = TrainingArguments(
        output_dir=os.path.join(a.out, '_ckpt'), num_train_epochs=a.epochs, max_steps=a.max_steps,
        per_device_train_batch_size=a.batch, per_device_eval_batch_size=32, learning_rate=2e-5,
        eval_strategy='epoch', save_strategy='epoch', save_total_limit=1, load_best_model_at_end=True,
        metric_for_best_model='f1', seed=a.seed, report_to='none', logging_steps=50)
    if a.max_steps > 0:
        args.eval_strategy = args.save_strategy = 'no'
        args.load_best_model_at_end = False
    from transformers import DataCollatorWithPadding
    trainer = Trainer(model=model, args=args, train_dataset=enc(tr), eval_dataset=enc(va),
                      data_collator=DataCollatorWithPadding(tok), compute_metrics=compute_metrics)
    trainer.train()
    print('[검증셋]', trainer.evaluate())
    trainer.save_model(a.out)
    tok.save_pretrained(a.out)
    print(f"저장 완료: {a.out}  (results 폴더 체크포인트는 지워도 됨: {os.path.join(a.out, '_ckpt')})")


if __name__ == '__main__':
    main()
