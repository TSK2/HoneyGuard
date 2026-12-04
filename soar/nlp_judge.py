"""2차 AI 판정: 직접 학습한 DistilBERT (ONNX INT8) 를 EC2 에서 바로 실행

- 모델 폴더(NLP_MODEL_DIR, 기본 ~/nlp_model): my_security_model_prod_int8.onnx, tokenizer.json
  (prod = 실험 평가가 끝난 뒤 테스트 기간 데이터까지 모두 학습한 운영용. 실험 수치는 v2 기준)
- 필요 패키지: ~/venv/bin/pip install onnxruntime tokenizers  (torch/transformers 불필요)
- 메모리: 약 150 MB 추가 (EC2 t2.micro 실측), 판정 중앙값 약 20 ms
- 첫 판정 때 한 번만 로드 (lazy load)
"""
import os
import threading

import numpy as np

MODEL_DIR = os.path.expanduser(os.environ.get('NLP_MODEL_DIR', '~/nlp_model'))
MODEL_FILE = os.environ.get('NLP_MODEL_FILE', 'my_security_model_prod_int8.onnx')
MAX_LEN = 256
MODEL_NAME = 'DistilBERT-INT8 (HoneyGuard v2)'

_lock = threading.Lock()
_state = {"session": None, "tok": None, "error": None}


def _load():
    if _state["session"] is not None:
        return True
    with _lock:
        if _state["session"] is not None:
            return True
        try:
            import onnxruntime as ort
            from tokenizers import Tokenizer
            tok = Tokenizer.from_file(os.path.join(MODEL_DIR, 'tokenizer.json'))
            tok.enable_truncation(MAX_LEN)
            so = ort.SessionOptions()
            so.intra_op_num_threads = 1      # vCPU 가 적은 EC2: 다른 서비스와 CPU 를 나눠 쓰도록 1 스레드
            so.inter_op_num_threads = 1
            _state["session"] = ort.InferenceSession(os.path.join(MODEL_DIR, MODEL_FILE), so,
                                                     providers=['CPUExecutionProvider'])
            _state["tok"] = tok
            _state["error"] = None
            print(f"[NLP 모델] 로드 완료: {os.path.join(MODEL_DIR, MODEL_FILE)}")
            return True
        except Exception as e:
            _state["error"] = str(e)[:200]
            print(f"[NLP 모델 로드 실패] {e}")
            return False


def predict(command):
    """반환: (악성 여부 bool, 악성 확률 float). 로드 실패 시 예외 발생"""
    if not _load():
        raise RuntimeError(_state["error"] or "NLP 모델 로드 실패")
    e = _state["tok"].encode(str(command)[:2000])
    logits = _state["session"].run(None, {
        'input_ids': np.array([e.ids], dtype=np.int64),
        'attention_mask': np.array([e.attention_mask], dtype=np.int64)})[0][0]
    z = np.exp(logits - logits.max())
    prob = float(z[1] / z.sum())
    return int(np.argmax(logits)) == 1, prob


def status():
    """헬스체크용: (정상 여부, 설명)"""
    if _load():
        return True, "정상"
    return False, _state["error"] or "로드 실패"
