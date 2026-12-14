"""학습 데이터 라벨 일관성 보정 (진단용 재학습에 사용)

test2 오류 분석에서, 기존 라벨 700개(old_labeled) 안의 Mirai 계열 busybox 확인 명령이 가이드 v1.1
('busybox 존재 확인 = 0', '빈 파일 생성 후 실행 = 0', 'cat /proc/... 정보 확인 = 0')과 달리 1 로 남아 있는 것을 발견.
eval_compare.guide_v11 이 일부 형태만 처리하고 있어, 가이드에 적힌 기준을 아래 형태까지 적용한다.
(가이드 문구는 바꾸지 않음. test2 결과를 본 뒤 찾은 것이므로 재학습 결과는 '진단'으로만 보고)
"""
import re
import eval_compare as ec

_TOK = r'[A-Za-z0-9]{2,16}'
_P = [re.compile(p, re.I) for p in [
    rf'^(/bin/busybox\s+)?cat\s+/proc/mounts\s*;\s*/bin/busybox\s+{_TOK}\s*$',                       # 마운트 정보 + 존재 확인
    rf'^/bin/busybox\s+cp\s+/bin/(echo|busybox)\s+(\S+)\s*;\s*>\s*\2\s*;\s*/bin/busybox\s+chmod\s+777\s+\2\s*;\s*/bin/busybox\s+{_TOK}\s*$',  # 빈 파일 실행 확인
    rf'^/bin/busybox\s+echo\s+\S+\s*\|\s*base64\s+-d\s*;\s*/bin/busybox\s+echo\s+\S+\s*\|\s*openssl\s+base64\s+-d\s*;\s*/bin/busybox\s+{_TOK}\s*$',  # 디코딩 출력만
    rf"^/bin/busybox\s+echo\s+-ne\s+'[^']*'\s*;\s*echo\s+-ne\s+'[^']*'\s*;\s*/bin/busybox\s+{_TOK}\s*$",  # 바이트 출력만
]]
_orig = ec.guide_v11


def guide_v12(cmd, label):
    c = str(cmd).strip()
    if any(p.match(c) for p in _P):
        return 0
    return _orig(cmd, label)


def patch():
    ec.guide_v11 = guide_v12
