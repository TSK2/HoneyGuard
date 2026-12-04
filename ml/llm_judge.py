"""[Ollama 가 돌아가는 노트북에서 실행] 실험용 LLM 판정 결과 만들기

eval_compare.py 의 LLM 판정과 같은 프롬프트·옵션(temperature 0, seed 42)으로
테스트 명령어를 판정해 llm_cache.json 을 만든다. 표준 라이브러리만 사용 (설치 불필요).

  python3 llm_judge.py llm_inputs.csv            # -> llm_cache.json (중간에 끊겨도 다시 실행하면 이어서)

끝나면 llm_cache.json 을 cowire_commands/experiment/results/ 에 넣어 주면 됨.
"""
import csv
import json
import os
import sys
import time
import urllib.request

URL = os.environ.get('OLLAMA_URL', 'http://localhost:11434')
MODEL, TEMP = 'llama3.2', 0.0
OUT = 'llm_cache.json'


def judge(cmd):
    prompt = (f"Honeypot shell command: {str(cmd).strip()[:300]}\n"
              "Block if malware download/exec, reverse shell, persistence, evasion, or mining. "
              "Allow plain recon (ls, whoami, uname).\n"
              'Reply ONLY with JSON in English: {"verdict": "BLOCK" or "ALLOW", "reason": "<max 10 English words>"}')
    body = json.dumps({"model": MODEL, "prompt": prompt, "stream": False, "format": "json", "keep_alive": "30m",
                       "options": {"temperature": TEMP, "num_predict": 50, "num_ctx": 512, "seed": 42}}).encode()
    req = urllib.request.Request(f"{URL}/api/generate", data=body,
                                 headers={"Content-Type": "application/json", "ngrok-skip-browser-warning": "true",
                                          "User-Agent": "HoneyGuard-Experiment/1.0"})
    with urllib.request.urlopen(req, timeout=180) as r:
        txt = json.loads(r.read().decode()).get('response', '')
    return 1 if 'BLOCK' in txt.upper() else 0


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else 'llm_inputs.csv'
    with open(src, encoding='utf-8-sig') as f:
        cmds = [row['input'] for row in csv.DictReader(f)]
    cache = json.load(open(OUT, encoding='utf-8')) if os.path.exists(OUT) else {}
    todo = [c for c in cmds if f"{MODEL}|{TEMP}|{c}" not in cache]
    print(f"전체 {len(cmds)}개 / 남은 판정 {len(todo)}개 (Ollama: {URL})")
    t0 = time.time()
    for i, c in enumerate(todo, 1):
        try:
            t = time.time()
            cache[f"{MODEL}|{TEMP}|{c}"] = judge(c)
            ms = cache.setdefault('_timing_ms', [])
            ms.append(round((time.time() - t) * 1000, 1))
        except Exception as e:
            print(f"  실패(건너뜀): {e}")
            continue
        if i % 10 == 0 or i == len(todo):
            json.dump(cache, open(OUT, 'w', encoding='utf-8'), ensure_ascii=False)
            el = time.time() - t0
            print(f"  {i}/{len(todo)}  평균 {el / i:.1f}초/개  남은 시간 약 {el / i * (len(todo) - i) / 60:.0f}분")
    json.dump(cache, open(OUT, 'w', encoding='utf-8'), ensure_ascii=False)
    print(f"완료 -> {OUT}")


if __name__ == '__main__':
    main()
