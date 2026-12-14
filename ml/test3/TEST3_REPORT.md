# 세 번째 테스트셋(test3) 결과 보고 + 운영 모델 교체 (2026-12-14)

계획서: `TEST3_PROTOCOL.md` (명령 내용을 보기 전 작성, 변경 없음). 결과: `results_test3.md`, 예측: `predictions_test3.csv`

## 절차
1. 운영 RDS 에서 명령어 추출(12/14) -> 처음 관측일 11/26~12/14 템플릿 129개 -> 학습·test1·test2 와 중복 제외 116개
2. AI 라벨(가이드 v1.1 + busybox 확인 명령 = 0): 악성 34 / 정상 78 / 애매 4 (`test3_labeled.csv`, `apply_ai_labels.py`)
3. 재학습 없이 그 시점의 운영 모델(prod v3, 11/25 배포)로 평가 -> 이후 prod v4 재학습·배포

## 결과 (112개: 악성 34, 정상·정찰 78)

| 방식 | Precision | Recall | F1 [95% CI] | FPR |
|---|---|---|---|---|
| **운영 구성: rule_engine + prod v3 INT8** | 0.838 | 0.912 | **0.873 [0.787, 0.946]** | 0.077 |
| rule_engine + 이전 운영 모델 (11/25 이전) | 0.444 | 0.824 | 0.577 [0.452, 0.685] | 0.449 |
| rule_engine 단독 | 1.000 | 0.441 | 0.612 [0.432, 0.757] | 0.000 |
| 룰+LLM 근사 (이전 점수 30점 이상 차단) | 0.562 | 0.529 | 0.545 [0.393, 0.676] | 0.179 |

- 운영 구성이 이전 운영 모델(McNemar p < 0.0001), 룰+LLM 근사(p = 0.0001)보다 유의하게 높음. 룰 단독 대비 p = 0.053
- test2 에서 라벨 보정 후 얻은 0.876 이 낙관적일 수 있다고 했는데, 학습에 한 번도 쓰지 않은 test3 에서도 **0.873** 으로 비슷하게 나와 보정 효과가 확인됨
- 이전 운영 모델은 Mirai busybox 확인 명령을 계속 공격으로 판정해 정찰 명령 오탐률이 44.9%. 라벨 보정 모델은 7.7%
- 운영 구성 오류 9건: 오탐 6건(자기 파일 정리 `rm -rf`, 쓰기 확인, 저장 경로·아키텍처 탐색 스크립트), 미탐 3건(파일에 조각으로 쓴 스크립트 실행 `sh kkat`, 그 스크립트의 일반 문자열 조각, 받은 파일 실행 `./파일 x86`). 미탐 3건 모두 같은 공격 흐름의 앞 단계(다운로드, 16진수 드로핑 명령)는 test3 에서 탐지됨

## 해석과 한계
- 이번 수치가 라벨 보정 모델의 가장 깨끗한 평가: 계획서를 먼저 쓰고, 학습에 없던 이후 기간 명령으로, 모델·임계값을 고정해 평가
- 라벨은 AI 가 붙였고 이번에는 사람 검증을 하지 않음 (test1·test2 에서는 kappa 0.844 / 0.929)
- 악성 34개로 표본이 여전히 작아 신뢰구간이 넓음. 실제 정상 사용 명령은 포함하지 않음 (허니팟 정찰 명령이 음성 표본)
- 룰+LLM 은 실제 LLM 호출이 아니라 test1 에서 100% 일치를 확인한 근사

## 운영 모델 교체 (prod v4, 12/14)
- 학습: `train_prod_v4.py` = prod v3 와 같은 데이터·설정 + test3 112개 (학습 4,072 + test1 356 + test2 150 + test3 112, 초기 가중치 my_security_model, 3 epoch, seed 42)
- INT8 변환: `export_onnx.py` -> `my_security_model_prod_v4_int8.onnx` (67.4 MB, md5 4f117e95...)
- 점검(`check_prod_v4.txt`, 학습 데이터라 성능 평가 아님): INT8 vs PyTorch 판정 623/625 일치, prod v3 와 판정이 다른 명령 8/625, PC CPU 평균 24 ms/건
- AWS 반영: `~/nlp_model/my_security_model_prod_int8.onnx` 교체, 이전 파일 백업 `~/backup_soar/pre_model_v4_20261214/`, honeyguard-soar 재시작, health operational, `check_nlp.py` 정상 (일반 명령 0.00, 다운로드 실행 1.00)
- 롤백: 백업 onnx 를 `~/nlp_model/my_security_model_prod_int8.onnx` 로 복사 후 `sudo systemctl restart honeyguard-soar`
- prod v4 는 test3 까지 학습했으므로, 보고하는 성능은 test3 의 prod v3 값(0.873). prod v4 자체의 평가는 12/15 이후 데이터로만 가능
