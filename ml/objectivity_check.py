"""평가 객관성 점검 (교수님 피드백 11/18 대응)

predictions.csv(시간 분할 테스트 356건, 테스트 기간 미학습 v2 INT8 기준)에 대해
임계값 비의존 지표, 통계적 유의성, 임계값 민감도, 부분집합별 성능을 계산한다.

  python experiment/objectivity_check.py
출력: experiment/results/objectivity.md, objectivity_scores.csv
"""
import os
import sys
import json
import numpy as np
import pandas as pd
from scipy.stats import binomtest
from sklearn.metrics import (roc_auc_score, average_precision_score, f1_score,
                             precision_score, recall_score)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from eval_compare import rule_score, RULE_BLOCK  # noqa: E402

RES = os.path.join(HERE, 'results')
ONNX = os.path.join(ROOT, 'my_security_model_v2_int8.onnx')
TOK = os.path.join(ROOT, 'my_security_model_v2', 'tokenizer.json')
MAX_LEN = 256


def onnx_probs(texts):
    import onnxruntime as ort
    from tokenizers import Tokenizer
    tk = Tokenizer.from_file(TOK)
    tk.enable_truncation(MAX_LEN)
    s = ort.InferenceSession(ONNX, providers=['CPUExecutionProvider'])
    out = []
    for c in texts:
        e = tk.encode(c)
        lg = s.run(None, {'input_ids': np.array([e.ids], dtype=np.int64),
                          'attention_mask': np.array([e.attention_mask], dtype=np.int64)})[0][0]
        z = np.exp(lg - lg.max())
        out.append(float(z[1] / z.sum()))
    return np.array(out)


def col(df, *keys):
    for c in df.columns:
        if c.startswith('pred::') and all(k in c for k in keys):
            return c
    raise KeyError(keys)


def prf(y, p):
    neg = y == 0
    return dict(P=precision_score(y, p, zero_division=0), R=recall_score(y, p, zero_division=0),
                F1=f1_score(y, p, zero_division=0), FPR=float(p[neg].mean()) if neg.any() else float('nan'),
                TP=int(((p == 1) & (y == 1)).sum()), FP=int(((p == 1) & neg).sum()),
                FN=int(((p == 0) & (y == 1)).sum()))


def mcnemar(y, a, b):
    """정확 McNemar: a 만 맞춘 건수 vs b 만 맞춘 건수"""
    ca, cb = a == y, b == y
    n_a, n_b = int((ca & ~cb).sum()), int((~ca & cb).sum())
    pv = binomtest(n_a, n_a + n_b, 0.5).pvalue if n_a + n_b else 1.0
    return n_a, n_b, pv


def paired_delta(y, a, b, n=5000, seed=0):
    rng = np.random.default_rng(seed)
    d = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        d.append(f1_score(y[i], a[i], zero_division=0) - f1_score(y[i], b[i], zero_division=0))
    d = np.array(d)
    return float(np.percentile(d, 2.5)), float(np.percentile(d, 97.5)), float((d <= 0).mean())


def main():
    df = pd.read_csv(os.path.join(RES, 'predictions.csv'))
    y = df['label'].values.astype(int)
    X = df['input'].astype(str).tolist()
    src = df['source'].values
    dual = (df['dual_use'] == 1).values
    L = []

    rs = np.array([rule_score(c) for c in X], dtype=float)
    prob = onnx_probs(X)
    comb = np.where(rs >= RULE_BLOCK, 1.0, prob)   # E+: 룰 100 이상 즉시 차단, 그 외 2차 AI 확률
    pd.DataFrame({'label': y, 'source': src, 'rule_score': rs, 'ai_prob': prob, 'combined': comb}) \
        .to_csv(os.path.join(RES, 'objectivity_scores.csv'), index=False, encoding='utf-8-sig')

    e_plus = df[col(df, 'E+', 'INT8')].values.astype(int)
    rep = int(((comb >= 0.5).astype(int) == e_plus).sum())
    L.append(f"# 평가 객관성 점검 결과\n\n- 테스트: {len(y)}건 (악성 {y.sum()}, 유병률 {y.mean():.3f}), "
             f"시간 분할(2026-10-31 이후), 템플릿 중복 제거, 평가 모델 = v2 INT8 (테스트 기간 미학습)")
    L.append(f"- 재현성: 확률 재계산 후 0.5 기준 판정이 기존 predictions.csv 와 {rep}/{len(y)}건 일치\n")

    L.append("## 1. 임계값 비의존 지표 (ROC-AUC, PR-AUC)\n")
    L.append("| 점수 | ROC-AUC | PR-AUC(AP) |\n|---|---|---|")
    for name, s in [('룰 점수 단독', rs), ('2차 AI 확률 단독(C)', prob), ('E+ 결합 점수', comb)]:
        L.append(f"| {name} | {roc_auc_score(y, s):.3f} | {average_precision_score(y, s):.3f} |")
    L.append(f"| 무작위 분류기(기준선) | 0.500 | {y.mean():.3f} |\n")
    rng = np.random.default_rng(0)
    ra, pa = [], []
    for _ in range(2000):
        i = rng.integers(0, len(y), len(y))
        if y[i].min() == y[i].max():
            continue
        ra.append(roc_auc_score(y[i], comb[i]))
        pa.append(average_precision_score(y[i], comb[i]))
    L.append(f"- E+ 결합 점수 95% CI: ROC-AUC [{np.percentile(ra, 2.5):.3f}, {np.percentile(ra, 97.5):.3f}], "
             f"PR-AUC [{np.percentile(pa, 2.5):.3f}, {np.percentile(pa, 97.5):.3f}]\n")

    L.append("## 2. 2차 AI 임계값 민감도\n")
    L.append("| 임계값 | Precision | Recall | F1 | FPR |\n|---|---|---|---|---|")
    for t in (0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9):
        m = prf(y, (comb >= t).astype(int))
        L.append(f"| {t:.1f} | {m['P']:.3f} | {m['R']:.3f} | {m['F1']:.3f} | {m['FPR']:.3f} |")
    best = max(np.arange(0.05, 0.96, 0.05), key=lambda t: f1_score(y, (comb >= t).astype(int)))
    L.append(f"\n- 테스트에서 F1 최대 임계값(참고용, 운영에 쓰지 않음): {best:.2f}, "
             f"F1 {f1_score(y, (comb >= best).astype(int)):.3f}\n")

    L.append("## 3. 기준선 대비 통계적 유의성 (같은 356건 쌍대 비교)\n")
    L.append("| 비교 대상 | F1(대상) | E+ 만 맞음 | 대상만 맞음 | McNemar p | ΔF1 95% CI | P(ΔF1<=0) |\n"
             "|---|---|---|---|---|---|---|")
    base = {
        '전부 악성 판정(자명한 기준선)': np.ones_like(y),
        'A 룰 단독': df[col(df, 'A ')].values.astype(int),
        'D 룰+LLM (Fail2ban 대응)': df[col(df, 'D ')].values.astype(int),
        'B LLM 단독': df[col(df, 'B ')].values.astype(int),
        'C TF-IDF+LR 단독': df[col(df, 'C ', 'TF-IDF')].values.astype(int),
        'E+ 룰+TF-IDF+LR': df[col(df, 'E+', 'TF-IDF')].values.astype(int),
        'C INT8 단독(룰 없음)': df[col(df, 'C ', 'INT8')].values.astype(int),
    }
    for name, b in base.items():
        na, nb, pv = mcnemar(y, e_plus, b)
        lo, hi, pneg = paired_delta(y, e_plus, b)
        L.append(f"| {name} | {f1_score(y, b, zero_division=0):.3f} | {na} | {nb} | {pv:.4f} | "
                 f"[{lo:+.3f}, {hi:+.3f}] | {pneg:.3f} |")
    L.append("")

    L.append("## 4. 부분집합별 성능 (E+ INT8)\n")
    hp = src == 'honeypot'
    m = prf(y[hp], e_plus[hp])
    L.append(f"- 허니팟 세션 {hp.sum()}건(악성 {y[hp].sum()}): Precision {m['P']:.3f}, Recall {m['R']:.3f}, "
             f"F1 {m['F1']:.3f}, 오탐 {m['FP']}")
    nm = ~hp
    L.append(f"- 실제 정상 사용 {nm.sum()}건: 오탐 {int(e_plus[nm].sum())}건 (FPR {e_plus[nm].mean():.3f})")
    L.append(f"- 이중 용도(겉보기 공격형 정상) {dual.sum()}건: 오탐 {int(e_plus[dual].sum())}건")
    ai = rs < RULE_BLOCK
    m = prf(y[ai], e_plus[ai])
    L.append(f"- 2차 AI 가 실제로 판정한 {ai.sum()}건(룰 100 미만): Recall {m['R']:.3f}, FPR {m['FPR']:.3f}\n")

    open(os.path.join(RES, 'objectivity.md'), 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    print(json.dumps({'rep': rep, 'auc': roc_auc_score(y, comb), 'ap': average_precision_score(y, comb)}))


if __name__ == '__main__':
    main()
