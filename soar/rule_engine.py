"""HoneyGuard 1차 판정 (v2, 2026-11-21): 점수 없음, MITRE ATT&CK 전술 기반

이전 방식(시그니처별 100/50/40/30/20/5 점 + 조합 보너스, 합계 100점 이상 차단)은 가중치를
임의로 정했다는 피드백(11/18)에 따라 폐기. 정규식(무엇을 탐지하는지)은 그대로 두고 판정만 바꿈.

  R1. 단독으로 공격이 확정되는 기법 적중 -> 즉시 차단
  R2. 한 줄에서 서로 다른 ATT&CK 전술(Discovery 제외)이 RULE_STAGE_MIN(2)개 이상 -> 공격 체인, 즉시 차단
  그 외 -> 2차 AI (NLP) 판정

RULE_STAGE_MIN = 2 는 테스트를 보기 전에 학습 데이터 4,072개에서 '오차단 0' 을 만족하는 최소값
(1 이면 정상 명령 66건 오차단). 검증: cowire_commands/experiment/rule_v2_eval.py -> results/rule_v2.md
전술 이름은 MITRE ATT&CK Enterprise 현행판(2026-11 확인, 전술 15개) 기준.
"""
import re

# (이름, 정규식, ATT&CK 기법, 전술)
_RULES = [
    ('reverse_shell',      r'/dev/(tcp|udp)/|\bnc(at)?\b.*\s-e\b|\bbash\s+-i\b|\bmkfifo\b',
     'T1059.004, T1095', ('Execution', 'Command and Control')),
    ('crypto_miner',       r'xmrig|minerd|cpuminer|stratum\+tcp', 'T1496', ('Impact',)),
    # [2026-11-12 운영 보강] 실험에서 NLP 가 놓친 계정 탈취 유형 (정상 명령어 511개 중 일치 0건)
    ('account_takeover',   r'>>\s*\S*authorized_keys|echo\s+["\']?ssh-(rsa|ed25519)|\|\s*(sudo\s+)?(chpasswd|passwd)\b'
                           r'|chattr\s+[-+][a-z]*i[a-z]*\s+\S*\.ssh', 'T1098.004', ('Persistence',)),
    ('download_pipe_exec', r'\b(wget|curl)\b[^|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b',
     'T1105, T1059.004', ('Command and Control', 'Execution')),
    ('downloader',         r'\b(wget|curl|tftp|ftpget)\b', 'T1105', ('Command and Control',)),
    ('make_executable',    r'\bchmod\s+(\+x|a\+x|u\+x|[0-7]{3,4})\b', 'T1222.002', ('Defense Impairment',)),
    ('pipe_to_shell',      r'\|\s*(sudo\s+)?(ba|z|da)?sh\b', 'T1059.004', ('Execution',)),
    ('base64_decode',      r'\bbase64\s+(-d|--decode)\b', 'T1140', ('Stealth',)),
    ('persistence',        r'\bcrontab\b|authorized_keys|/etc/rc\.local|systemctl\s+enable|\b(useradd|adduser|passwd)\b',
     'T1053.003, T1098.004, T1136.001, T1037.004, T1543.002', ('Persistence',)),
    # 이전 defense_evasion 을 ATT&CK 현행 전술(Defense Impairment / Stealth)에 맞춰 둘로 나눔 (정규식 동일)
    ('defense_impair',     r'iptables\s+-F|ufw\s+disable|setenforce\s+0|killall\s+-9', 'T1686, T1685', ('Defense Impairment',)),
    ('hide_history',       r'history\s+-c|unset\s+HISTFILE', 'T1070.003', ('Stealth',)),
    ('destructive_rm',     r'\brm\s+-[a-z]*r[a-z]*\s+/(?!tmp)', 'T1485', ('Impact',)),
    ('busybox_probe',      r'busybox', 'T1082', ('Discovery',)),
    ('recon',              r'\b(uname|whoami|lscpu|nproc|free\s+-m)\b|/proc/(cpuinfo|meminfo)', 'T1082', ('Discovery',)),
]
RULES = [(n, re.compile(p, re.IGNORECASE), t, set(tac)) for n, p, t, tac in _RULES]
TACTICS = {n: tac for n, _, _, tac in RULES}
DECISIVE = {'reverse_shell', 'crypto_miner', 'account_takeover', 'download_pipe_exec'}   # R1
RULE_STAGE_MIN = 2                                                                      # R2
CHAIN = 'attack_chain'

RULE_LABELS = {
    'reverse_shell': '리버스 셸 시도', 'crypto_miner': '채굴기 설치 시도', 'account_takeover': '계정 탈취 시도',
    'download_pipe_exec': '다운로드 후 즉시 실행', 'downloader': '악성코드 다운로드',
    'make_executable': '실행 권한 부여', 'pipe_to_shell': '파이프로 셸 실행',
    'base64_decode': 'base64 난독화', 'persistence': '지속성 확보 시도',
    'defense_impair': '방어 무력화', 'hide_history': '흔적 삭제', 'destructive_rm': '시스템 파일 삭제',
    'busybox_probe': 'busybox 탐색', 'recon': '시스템 정찰',
    CHAIN: '공격 단계 연결',
    # 이전 방식 라벨 (과거 DB 기록 표시용)
    'defense_evasion': '방어 회피', 'dropper_chain': '드로퍼 조합', 'download_then_shell': '다운로드 후 셸 실행',
    'obfuscated_exec': '난독화 실행',
}
_ORDER = {n: i for i, (n, *_rest) in enumerate(_RULES)}


def classify_command(cmd):
    """-> (stages, rules, block)
    stages: 서로 다른 ATT&CK 전술 수 (Discovery 제외), rules: 적중 시그니처(+공격 체인 표시), block: 1차 즉시 차단 여부"""
    cmd = str(cmd)[:2000]
    hit = [n for n, p, _, _ in RULES if p.search(cmd)]
    tactics = set()
    for n in hit:
        tactics |= TACTICS[n]
    tactics.discard('Discovery')
    stages = len(tactics)
    decisive = any(n in DECISIVE for n in hit)
    chain = stages >= RULE_STAGE_MIN
    rules = sorted(hit, key=lambda n: (n not in DECISIVE, _ORDER[n]))
    if chain and not decisive:
        rules = [CHAIN] + rules
    return stages, rules, decisive or chain


def tactic_names(rules):
    t = set()
    for n in rules:
        t |= TACTICS.get(n, set())
    t.discard('Discovery')
    return sorted(t)


def risk_level(stages, rules):
    """Slack / 대시보드 표시용 위험도"""
    if any(n in DECISIVE or n == CHAIN for n in rules):
        return '높음'
    return '중간' if stages >= 1 else '낮음'
