# HoneyGuard

[English](README.md) · **한국어**

**공격자를 자동으로 차단하는 가벼운 AI 판정기를 갖춘 멀티 클라우드 허니팟**

한 클라우드 서버의 Cowrie 허니팟이 실제 SSH/Telnet 공격을 수집합니다. 모든 로그인 시도와 명령어는 암호화되어 다른 클라우드 서버의 SOAR 엔진으로 전송되고, 룰 엔진과 경량 INT8 NLP 모델이 악성 여부를 판정합니다. 악성이면 보호 대상 서버에서 공격자 IP를 차단하고 Slack으로 알립니다. Streamlit 대시보드에서 모든 과정을 실시간으로 확인할 수 있습니다.

졸업 프로젝트로 만들었으며, 두 가지 질문에 답하는 것이 목표입니다. *허니팟에서 모은 공격 정보를 실제 방어에 쓸 수 있을까?* 그리고 *그것을 RAM 1GB 무료 티어 서버에서 돌릴 수 있을까?*

<p align="center">
  <img src="docs/img/ui_overview.png" alt="HoneyGuard 대시보드 개요 화면" width="49%">
  <img src="docs/img/ui_blocks.png" alt="자동 차단 목록 화면" width="49%">
</p>

> 스크린샷은 데모 데이터입니다.

## 아키텍처

<p align="center"><img src="docs/img/architecture.png" alt="HoneyGuard 아키텍처: 공격자 → 오라클의 Cowrie 허니팟 → AES-256-GCM 암호화 전송 → AWS의 SOAR 엔진(룰, INT8 NLP, iptables 차단, MySQL, 대시보드) → Slack 알림, 보호 대상 웹 서비스는 차단된 공격자를 막음" width="100%"></p>

<sub>다이어그램 원본: <a href="docs/diagrams/architecture.mmd">docs/diagrams/architecture.mmd</a> (Mermaid)</sub>

| 단계 | 내용 |
|---|---|
| **1 · 유인** | 공격자가 오라클 서버의 Cowrie 허니팟(가짜 SSH/Telnet 셸)에 접속합니다. |
| **2 · 전송** | `log_sender.py`가 Cowrie 이벤트를 묶어 AWS로 보냅니다. AES-256-GCM(공유키)으로 암호화·인증하고, 체크포인트를 남겨 AWS가 멈춰도 로그가 사라지지 않습니다. |
| **3 · 판정·차단** | `soar_receiver.py`가 명령어마다 판정(아래 참고)하고, 보호 대상 서버에서 `iptables`로 공격자 IP를 차단합니다(기간 제한, 재범 시 더 길게). MITRE ATT&CK 기법을 붙여 Slack으로 알립니다. |
| **4 · 보호** | 같은 공격자가 나중에 실제 웹 서비스에 접속하면 이미 차단되어 있습니다. 허니팟이 먼저 발견했기 때문입니다. |

### 판정 흐름

<p align="center"><img src="docs/img/decision_pipeline.png" alt="판정 흐름: 결정적 공격 기법이거나 ATT&amp;CK 전술 2개 이상이면 즉시 차단, 나머지는 INT8 NLP가 차단 또는 기록만 결정" width="85%"></p>

1차 룰은 사람이 임의로 정한 점수를 쓰지 않습니다. 명령어가 *결정적인* ATT&CK 기법(리버스 셸, 채굴기, 다운로드 후 즉시 실행, 계정 탈취)에 해당하거나 **서로 다른 ATT&CK 전술 2개 이상**에 걸칠 때만 즉시 차단합니다. 이 기준(2개)은 학습 데이터에서 정상 명령어가 하나도 차단되지 않는 값으로 정했습니다. 나머지는 모두 INT8 NLP 모델이 판정합니다. LLM(선택, Ollama)은 사람이 읽을 차단 사유를 쓰는 데만 사용합니다.

## 결과

시간 기준으로 학습·테스트를 나누고(학습에 나온 명령어 유형은 테스트에 없음), 두 사람이 따로 라벨을 붙여 일치도를 확인했으며, Arp et al.(USENIX Security 2022)의 보안 머신러닝 평가 함정 체크리스트를 따랐습니다. 자세한 내용, 두 번째·세 번째 테스트셋, 한계: **[모델 카드](docs/MODEL_CARD.md)** (영어)

테스트 1: 명령어 356개 (새로운 허니팟 명령어 유형 101개 + 실제 정상 명령어 255개)

| 방식 | Precision | Recall | F1 [95% CI] | 오탐률(FPR) | 판정 시간 |
|---|---|---|---|---|---|
| 룰 단독 | 1.000 | 0.209 | 0.346 [0.18, 0.49] | 0.000 | 0.03 ms |
| 소형 LLM 단독 (Llama 3.2 3B) | 0.121 | 1.000 | 0.216 [0.16, 0.27] | 1.000 | 3,521 ms |
| 룰 + LLM (이전 구성) | 0.735 | 0.581 | 0.649 [0.52, 0.76] | 0.029 | 247 ms |
| **룰 + DistilBERT INT8** | **0.795** | **0.814** | **0.805 [0.71, 0.89]** | **0.029** | **18.3 ms** |

- 시드 3개 평균 대표값: **F1 0.764 ± 0.010**, ROC-AUC 0.956, PR-AUC 0.809
- 두 라벨러 간 일치도: Cohen's κ 0.844(테스트 1), 0.929(테스트 2)
- 실제 정상 명령어를 학습에 넣자 정상 사용 오탐률이 **26.8% → 2.9~5.2%**로 줄었습니다.
- 더 최근의 두 번째 테스트셋(명령어 150개)에서는 룰 + LLM보다 낮았습니다(F1 0.703 vs 0.889). 주된 원인은 학습 라벨 28개의 불일치였습니다. 두 테스트셋을 합치면 두 구성의 성능은 같았습니다(F1 0.758 vs 0.765).
- 라벨을 고친 뒤 운영 모델을 **미리 계획을 세운 세 번째 테스트셋**(2026-11-26~12-14에 처음 나온 명령어 112개)으로 확인했습니다: **F1 0.873** [0.79, 0.95]. 라벨 보정 전 모델은 0.577, 룰 + LLM은 0.545였습니다.
- RAM 1GB EC2 서버에서 INT8 모델(67 MB)은 메모리를 약 150~170 MB 더 쓰고, 명령어 하나를 약 20 ms에 판정합니다. 외부 GPU나 LLM이 필요 없습니다.

## 저장소 구성

| 경로 | 내용 |
|---|---|
| `sensor/` | 허니팟 쪽 로그 전송기(`log_sender.py`), systemd 설정, 보조 스크립트 |
| `soar/` | SOAR 수신기, 룰 엔진, NLP 판정기, Slack 알림, MITRE 매핑, 대시보드, Nginx/systemd 설정, 미끼 웹사이트(`www/`) |
| `ml/` | 학습(`train_v2.py`), ONNX 변환, 평가·라벨링 도구, 라벨링 가이드 |
| `data/sample_commands.csv` | 라벨이 붙은 샘플 명령어 약 100개 (IP, URL, 도메인, 해시는 가림) |
| `docs/` | [모델 카드](docs/MODEL_CARD.md), 배포 가이드, 룰 기준 근거, 평가 문서 |
| `tools/dashboard_tunnel.bat` | 윈도우에서 SSH 터널로 대시보드 접속 |

## 빠른 시작

1. **공유키** – 32바이트 키를 만들어 두 서버의 `~/.honeyguard.env`에 같은 값을 넣습니다.
   ```bash
   python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"
   ```
2. **설정** – 각 서버에서 `.env.example`을 `~/.honeyguard.env`로 복사해 값을 채우고 `chmod 600`을 적용합니다.
3. **모델** – [Releases](../../releases)에서 `my_security_model_prod_int8.onnx`와 `tokenizer.json`을 받아 `~/nlp_model/`에 넣습니다.
4. **실행** – `soar/deploy/systemd/`와 `sensor/deploy/systemd/`의 systemd 설정을 설치합니다([`docs/DEPLOY_GUIDE.md`](docs/DEPLOY_GUIDE.md) 참고).

요구 사항: Python 3.10 이상(`soar/requirements.txt`, `sensor/requirements.txt` 참고), 센서 서버에 Cowrie 설치

## 데이터와 모델

- **데이터셋:** 전체 라벨 데이터셋은 계속 업데이트 중이라 공개하지 않습니다. `data/sample_commands.csv`에 민감한 값을 가린 샘플이 있습니다. 개인 셸 기록에서 모은 정상 명령어는 공개하지 않습니다.
- **모델:** 라벨이 붙은 허니팟 명령어로 미세조정한 DistilBERT 분류기를 ONNX로 변환하고 INT8로 양자화했습니다. [Releases](../../releases)에서 받을 수 있습니다. 최신 모델은 `model-v4`(2026-12-14)입니다. 세 테스트셋을 포함한 모든 라벨 데이터로 학습했기 때문에 위 테스트 수치가 이 모델의 성능을 그대로 나타내지는 않습니다. 자세한 내용은 [모델 카드](docs/MODEL_CARD.md)를 참고하세요.

## 보안 참고

- 코드에는 비밀값이 없습니다. 모든 값은 `~/.honeyguard.env`에서 읽습니다.
- 관리자 대시보드는 `127.0.0.1`에서만 열리며 SSH 터널로만 접속합니다.
- 이 저장소의 서버 IP, 도메인, 미끼 정보는 모두 예시 값입니다.

## 라이선스

[MIT](LICENSE) © 2026 TSK2
