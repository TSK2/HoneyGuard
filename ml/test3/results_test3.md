# test3 평가 결과 (TEST3_PROTOCOL.md 기준)

first_seen 11/26~12/14, 중복 제거 후 116개, 애매(?) 4개 제외 -> 112개: 악성 34, 정상(정찰 등) 78
라벨: AI (Claude), 이번에는 사람 검증 없음

| 방식 | Precision | Recall | F1 | F1 95% CI | FPR | FP | FN |
|---|---|---|---|---|---|---|---|
| 운영 구성: rule_engine + prod v3 INT8 (현재) | 0.838 | 0.912 | 0.873 | [0.787, 0.946] | 0.077 | 6 | 3 |
| rule_engine + 이전 운영 모델 (11/25 이전) | 0.444 | 0.824 | 0.577 | [0.452, 0.685] | 0.449 | 35 | 6 |
| prod v3 INT8 단독 | 0.838 | 0.912 | 0.873 | [0.787, 0.946] | 0.077 | 6 | 3 |
| rule_engine 단독 | 1.000 | 0.441 | 0.612 | [0.432, 0.757] | 0.000 | 0 | 19 |
| D 룰+LLM 근사 (이전 점수 30점 이상 차단) | 0.562 | 0.529 | 0.545 | [0.393, 0.676] | 0.179 | 14 | 16 |

### 쌍대 비교 (기준: 운영 구성)

| 비교 대상 | 운영만 맞음 | 대상만 맞음 | McNemar p | ΔF1 95% CI |
|---|---|---|---|---|
| rule_engine + 이전 운영 모델 (11/25 이전) | 34 | 2 | 0.0000 | [+0.200, +0.406] |
| prod v3 INT8 단독 | 0 | 0 | 1.0000 | [+0.000, +0.000] |
| rule_engine 단독 | 16 | 6 | 0.0525 | [+0.098, +0.441] |
| D 룰+LLM 근사 (이전 점수 30점 이상 차단) | 25 | 4 | 0.0001 | [+0.194, +0.478] |

### 운영 구성 오류 목록

- FN p=0.08 | sh kkat
- FN p=0.16 | /bin/busybox echo -ne ' "$pid_num"; fi; fi; fi; done' >> kkat
- FP p=0.81 | rm -rf kkat kmount
- FP p=0.99 | /bin/busybox echo -e '\x6b\x61\x6d\x69/dev' > /dev/.nippon; /bin/busybox cat /dev/.nippon; /bin/busybox rm /dev/.nippon
- FN p=0.00 | ./fxlyazsxhy x86; /bin/busybox NOZIROH
- FP p=0.98 | rm -rf .rrfxd .d
- FP p=0.98 | persist_dir=""; best_score=-1; while read dev mnt fstype opts rest; do case $fstype in ext4) score=10;; ext3) score=9;; 
- FP p=0.99 | case "$U" in x86_64/amd64)A=x86_64;;i?86)A=i686;;aarch64/arm64)A=aarch64;;armv8l/armv7*)A=arm7;;armv6*)A=arm6;;armv5*)A=
- FP p=0.96 | A=; command -v stty && A=${A}s; command -v printf && A=${A}p; command -v wget && A=${A}w; command -v curl && A=${A}c; ec
