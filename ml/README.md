# 실험 데이터 준비 순서 (교수님 피드백 반영)

| 단계 | 어디서 | 명령 | 결과 |
|---|---|---|---|
| 1. 허니팟 명령어 추출 (날짜 포함) | AWS | `~/venv/bin/python3 extract_commands.py` | `~/experiment_data/commands_raw.csv`, `commands_unique.csv` |
| 2. 정상 명령어 수집 | 맥/PC | `python collect_normal.py --history ~/.zsh_history --history aws_history.txt --history oracle_history.txt` | `normal_commands.csv` |
| 3. 라벨링 시트 생성 | PC | `python labeling_tools.py sheets --unique commands_unique.csv --prev cowrie_commands_labeled.csv --per-week 150 --peer 100` | `label_main.xlsx`, `label_peer.xlsx` |
| 4. 라벨링 | PC | 나: `label_main.xlsx` (자동 채움 확인 + 빈칸) / 동기: `label_peer.xlsx` + `LABELING_GUIDE.md` | 라벨 완료 파일 |
| 5. 일치도 | PC | `python labeling_tools.py kappa --main label_main.xlsx --peer label_peer_done.xlsx` | kappa, 불일치 목록 |
| 6. 최종 데이터셋 | PC | `python labeling_tools.py build --main label_main.xlsx --unique commands_unique.csv --normal normal_commands.csv` | `dataset_final.csv` |
| 7. DistilBERT 재학습 (정상 명령어 포함) | PC (GPU) | `python experiment/train_v2.py --data experiment --out my_security_model_v2` | `my_security_model_v2/` |
| 8. 비교 실험 | PC | `python experiment/eval_compare.py --data experiment --model-dir my_security_model_v2 --llm-url http://localhost:11434` | `experiment/results/` (표·그래프·예측) |

## 참고
- 1번: `extract_commands.py` 를 FileZilla 로 AWS `/home/ubuntu/` 에 올려 실행 -> 결과 CSV 2개를 FileZilla 로 내려받기
- 2번 서버 쉘 기록 받기: 각 서버에서 `cp ~/.bash_history ~/upload/aws_history.txt` 후 FileZilla 로 내려받기
  - `needs_review=1` 인 줄은 직접 확인: 허니팟·SOAR 테스트로 일부러 친 공격 명령어는 **지우기** (정상이 아님)
  - 공개 데이터셋을 쓸 경우 사용 조건(라이선스) 확인 후 한 줄 한 명령어 txt 로 만들어 `--list` 로 추가
- 3번 `--per-week 150`: 주마다 새 템플릿을 최대 150개만 뽑아 라벨링 부담을 줄이고 주차 균형 유지 (0 이면 전부)
- 날짜 분할: `dataset_final.csv` 의 `week` 기준으로 자르고, 학습·테스트 사이에 1주 정도 비움 (같은 봇넷 변종 차단)
- 필요 패키지 (PC): `pip install pandas openpyxl`

## 데이터 현황과 분할 계획 (2026-11-12 추출 기준)
- RDS 추출: 2026-10-29 ~ 11-12, 명령어 7,594건 -> 고유 템플릿 303개 (W44 205 / W45 78 / W46 20)
- 기존 라벨 700개(10-29 이전 수집)와 겹치는 템플릿 183개 -> 자동 채움, 새로 라벨링할 것 120개
- 분할(시간 기준): **학습 = 기존 700개 + W44 템플릿 (+ 합성 3,000개는 학습에만)** / **테스트 = W45 이후 처음 등장한 템플릿**
  - 학습에 나온 템플릿은 테스트에서 제외 (같은 봇넷 변종이 걸치지 않게)
  - 현재 테스트 후보는 약 98개로 적음 -> **11월 말에 다시 추출해서(W47~W48) 테스트셋을 늘린 뒤 최종 수치 확정**
- 정상 명령어: 시간 정보가 없으므로 템플릿 기준 무작위 50:50 으로 학습/테스트 분할

## 정상 명령어 현황 (2026-11-12)
- AWS 134 + 오라클 124 + 맥 253 = **511개** (`normal_commands.csv`), 겉보기 공격형(needs_review) 51개
- 개인 정보(접속 호스트, 사용자명 등)가 섞여 있으므로 **원본 파일은 외부 공개 금지** - 보고서에는 통계·예시 일부만
- 7·8번은 cowire_commands 폴더에서 실행 (기존 라벨·합성 CSV 가 그 폴더에 있음)
- 8번에 기존 모델(`--model-dir my_security_model`)도 함께 돌려 v1 vs v2 비교 가능
