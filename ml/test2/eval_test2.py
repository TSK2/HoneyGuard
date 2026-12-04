"""test2 평가 (TEST2_PROTOCOL.md 대로, 모델·임계값 고정)
  cd cowire_commands
  python experiment/test2/eval_test2.py   ->  experiment/test2/results_test2.md, predictions_test2.csv
"""
import os, sys, argparse
import numpy as np
import pandas as pd
from scipy.stats import binomtest
from sklearn.metrics import f1_score, precision_score, recall_score

HERE = os.path.dirname(os.path.abspath(__file__))
EXP = os.path.dirname(HERE)
ROOT = os.path.dirname(EXP)
sys.path.insert(0, EXP)
from eval_compare import load_data, rule_score, RULE_BLOCK, make_tfidf  # noqa: E402
from rule_v2_eval import sig_hits, block_v2  # noqa: E402

AI_MIN_OLD = 30   # 이전 운영: 30~99점만 LLM 위임


def onnx_probs(onnx, tok_json, texts, max_len=256):
    import onnxruntime as ort
    from tokenizers import Tokenizer
    tk = Tokenizer.from_file(tok_json); tk.enable_truncation(max_len)
    s = ort.InferenceSession(onnx, providers=['CPUExecutionProvider'])
    out = []
    for c in texts:
        e = tk.encode(c)
        lg = s.run(None, {'input_ids': np.array([e.ids], dtype=np.int64),
                          'attention_mask': np.array([e.attention_mask], dtype=np.int64)})[0][0]
        z = np.exp(lg - lg.max()); out.append(float(z[1] / z.sum()))
    return np.array(out)


def prf(y, p):
    neg = y == 0
    return dict(P=precision_score(y, p, zero_division=0), R=recall_score(y, p, zero_division=0),
                F1=f1_score(y, p, zero_division=0), FPR=float(p[neg].mean()) if neg.any() else float('nan'),
                TP=int(((p == 1) & (y == 1)).sum()), FP=int(((p == 1) & neg).sum()), FN=int(((p == 0) & (y == 1)).sum()))


def ci(y, p, n=2000):
    rng = np.random.default_rng(0)
    b = [f1_score(y[i], p[i], zero_division=0) for i in (rng.integers(0, len(y), len(y)) for _ in range(n))]
    return f"[{np.percentile(b, 2.5):.3f}, {np.percentile(b, 97.5):.3f}]"


def mcnemar(y, a, b):
    ca, cb = a == y, b == y
    na, nb = int((ca & ~cb).sum()), int((~ca & cb).sum())
    return na, nb, (binomtest(na, na + nb, 0.5).pvalue if na + nb else 1.0)


def delta(y, a, b, n=5000):
    rng = np.random.default_rng(0)
    d = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        d.append(f1_score(y[i], a[i], zero_division=0) - f1_score(y[i], b[i], zero_division=0))
    return f"[{np.percentile(d, 2.5):+.3f}, {np.percentile(d, 97.5):+.3f}]"


def systems(X, prob_v2, tfidf):
    old = np.array([rule_score(c) for c in X])
    v2r = np.array([block_v2(sig_hits(c), 2) for c in X])
    ai = (prob_v2 >= 0.5).astype(int)
    return {
        'A 룰 단독 (이전 점수)': (old >= RULE_BLOCK).astype(int),
        'C TF-IDF+LR 단독': np.array([tfidf(c) for c in X]),
        'C INT8 단독': ai,
        'D 룰+LLM (이전 운영, 근사: 30점 이상 차단)': (old >= AI_MIN_OLD).astype(int),
        'E+ 이전 점수 룰 + INT8': np.where(old >= RULE_BLOCK, 1, ai),
        'E+ v2 ATT&CK 룰 + INT8 (현재 운영)': np.where(v2r, 1, ai),
    }


def main():
    ns = argparse.Namespace(data=EXP, labels='label_main_confirm.xlsx', normal='normal_commands.csv',
                            old='cowrie_commands_labeled.csv', synthetic='synthetic_cowrie_commands.csv',
                            extra=None, test_from='2026-10-31')
    train, _, _ = load_data(ns)
    tfidf = make_tfidf(train)
    L = ['# test2 평가 결과 (TEST2_PROTOCOL.md 기준)\n']

    # ---- 0. D 근사 검증 (test1) ----
    pr = pd.read_csv(os.path.join(EXP, 'results', 'predictions.csv'))
    dcol = next(c for c in pr.columns if c.startswith('pred::D '))
    bcol = next(c for c in pr.columns if c.startswith('pred::B '))
    old1 = np.array([rule_score(c) for c in pr['input']])
    approx = (old1 >= AI_MIN_OLD).astype(int)
    agree = int((approx == pr[dcol].values).sum())
    L.append(f"## 0. D(룰+LLM) 근사 검증 (test1)\n\n- test1 에서 LLM 단독 BLOCK 비율: {pr[bcol].mean():.3f}"
             f"\n- '이전 점수 30점 이상 차단' 과 실제 D 판정 일치: {agree}/{len(pr)}\n")

    # ---- 1. test2 ----
    t2 = pd.read_csv(os.path.join(HERE, 'test2_labeled.csv'), encoding='utf-8-sig', dtype={'label': str})
    n_unsure = int((t2['label'] == '?').sum())
    t2 = t2[t2['label'].isin(['0', '1'])].reset_index(drop=True)
    X = t2['example'].astype(str).tolist(); y = t2['label'].astype(int).values
    p_v2 = onnx_probs(os.path.join(ROOT, 'my_security_model_v2_int8.onnx'), os.path.join(ROOT, 'my_security_model_v2', 'tokenizer.json'), X)
    p_prod = onnx_probs(os.path.join(ROOT, 'my_security_model_prod_int8.onnx'), os.path.join(ROOT, 'my_security_model_prod', 'tokenizer.json'), X)
    S2 = systems(X, p_v2, tfidf)
    L.append(f"## 1. test2 (first_seen 11/13~11/25, 중복 제거 후 {len(t2) + n_unsure}개, 애매(?) {n_unsure}개 제외 -> "
             f"{len(t2)}개: 악성 {y.sum()}, 정상(정찰 등) {(y == 0).sum()})\n")
    L.append("| 방식 | Precision | Recall | F1 | F1 95% CI | FPR | FP | FN |\n|---|---|---|---|---|---|---|---|")
    for k, p in S2.items():
        m = prf(y, p)
        L.append(f"| {k} | {m['P']:.3f} | {m['R']:.3f} | {m['F1']:.3f} | {ci(y, p)} | {m['FPR']:.3f} | {m['FP']} | {m['FN']} |")
    prod = np.where(np.array([block_v2(sig_hits(c), 2) for c in X]), 1, (p_prod >= 0.5).astype(int))
    m = prf(y, prod)
    L.append(f"| (보조) 운영 배포 prod INT8 + v2 룰 | {m['P']:.3f} | {m['R']:.3f} | {m['F1']:.3f} | {ci(y, prod)} | {m['FPR']:.3f} | {m['FP']} | {m['FN']} |")
    L.append("")
    main_ = S2['E+ v2 ATT&CK 룰 + INT8 (현재 운영)']
    L.append("### 쌍대 비교 (기준: E+ v2 ATT&CK 룰 + INT8)\n")
    L.append("| 비교 대상 | E+ 만 맞음 | 대상만 맞음 | McNemar p | ΔF1 95% CI |\n|---|---|---|---|---|")
    for k in ['D 룰+LLM (이전 운영, 근사: 30점 이상 차단)', 'A 룰 단독 (이전 점수)', 'C INT8 단독', 'C TF-IDF+LR 단독']:
        na, nb, pv = mcnemar(y, main_, S2[k])
        L.append(f"| {k} | {na} | {nb} | {pv:.4f} | {delta(y, main_, S2[k])} |")
    L.append("")

    # ---- 2. test1 + test2 합산 (사전 지정) ----
    y1 = pr['label'].values.astype(int)
    p1 = pd.read_csv(os.path.join(EXP, 'results', 'objectivity_scores.csv'))['ai_prob'].values
    S1 = systems(pr['input'].astype(str).tolist(), p1, tfidf)
    S1['D 룰+LLM (이전 운영, 근사: 30점 이상 차단)'] = pr[dcol].values.astype(int)   # test1 은 실제 LLM 판정 사용
    yy = np.concatenate([y1, y])
    L.append(f"## 2. test1 + test2 합산 (사전 지정 분석, {len(yy)}개, 악성 {yy.sum()})\n")
    L.append("| 방식 | Precision | Recall | F1 | F1 95% CI |\n|---|---|---|---|---|")
    for k in S2:
        p = np.concatenate([S1[k], S2[k]]); m = prf(yy, p)
        L.append(f"| {k} | {m['P']:.3f} | {m['R']:.3f} | {m['F1']:.3f} | {ci(yy, p)} |")
    L.append("")
    a = np.concatenate([S1['E+ v2 ATT&CK 룰 + INT8 (현재 운영)'], main_])
    L.append("| 비교 (합산) | E+ 만 맞음 | 대상만 맞음 | McNemar p | ΔF1 95% CI |\n|---|---|---|---|---|")
    for k in ['D 룰+LLM (이전 운영, 근사: 30점 이상 차단)', 'A 룰 단독 (이전 점수)', 'C INT8 단독', 'C TF-IDF+LR 단독']:
        b = np.concatenate([S1[k], S2[k]]); na, nb, pv = mcnemar(yy, a, b)
        L.append(f"| {k} | {na} | {nb} | {pv:.4f} | {delta(yy, a, b)} |")
    L.append("")

    # ---- 3. 민감도: SSH 클라이언트(Termius) 셸 연동 줄 제외 ----
    term = t2['note'].fillna('').str.contains('Termius').values
    if term.any():
        L.append(f"## 3. 민감도 (사전 계획 외): Termius 셸 연동 스크립트 줄 {term.sum()}개 제외 시 test2\n")
        L.append("| 방식 | Precision | Recall | F1 | FPR |\n|---|---|---|---|---|")
        for k, p in S2.items():
            m = prf(y[~term], p[~term])
            L.append(f"| {k} | {m['P']:.3f} | {m['R']:.3f} | {m['F1']:.3f} | {m['FPR']:.3f} |")
        L.append("")

    out = t2[['template_id', 'example', 'label', 'note']].copy()
    out['ai_prob_v2'] = p_v2; out['ai_prob_prod'] = p_prod
    for k, p in S2.items():
        out['pred::' + k] = p
    out.to_csv(os.path.join(HERE, 'predictions_test2.csv'), index=False, encoding='utf-8-sig')
    open(os.path.join(HERE, 'results_test2.md'), 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    print('\n'.join(L))


if __name__ == '__main__':
    main()
