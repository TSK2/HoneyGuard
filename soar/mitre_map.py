"""MITRE ATT&CK 기법 매핑 (soar_receiver.py / dashboard_aws.py / slack_notifier.py 공용)

점수(차단 판단)는 soar_receiver.py 의 SIGNATURES 가 그대로 담당하고,
이 모듈은 "어떤 공격 기법인지" 국제 표준 번호(ATT&CK Enterprise, Linux)를 붙이는 역할만 한다.
하나의 명령어에 여러 기법이 해당될 수 있다. 예) wget ... | sh  ->  T1105 + T1059.004
"""
import re

# (기법 ID, 기법 이름, 전술(Tactic), 정규식)
_TECHNIQUES = [
    ('T1105',     'Ingress Tool Transfer',                      '명령 및 제어',   r'\b(wget|curl|tftp|ftpget)\b|\bscp\s'),
    ('T1059.004', 'Unix Shell',                                 '실행',          r'\|\s*(sudo\s+)?(ba|z|da)?sh\b|\bbash\s+-i\b|\b(ba|z|da)?sh\s+(-c\s|\S+\.sh\b)|(^|[;&|]\s*)(\./|/tmp/|/var/tmp/|/dev/shm/)\S+'),
    ('T1071',     'Reverse Shell (Application Layer Protocol)', '명령 및 제어',   r'/dev/(tcp|udp)/|\bnc(at)?\b.*\s-e\b|\bmkfifo\b'),
    ('T1496',     'Resource Hijacking (Cryptomining)',          '영향',          r'xmrig|minerd|cpuminer|stratum\+tcp'),
    ('T1222.002', 'File Permissions Modification',              '방어 회피',      r'\bchmod\s+(\+x|a\+x|u\+x|[0-7]{3,4})\b'),
    ('T1140',     'Deobfuscate/Decode Files',                   '방어 회피',      r'\bbase64\s+(-d|--decode)\b'),
    ('T1053.003', 'Scheduled Task: Cron',                       '지속성',        r'\bcrontab\b|/etc/cron'),
    ('T1098.004', 'SSH Authorized Keys',                        '지속성',        r'authorized_keys'),
    ('T1136.001', 'Create Local Account',                       '지속성',        r'\b(useradd|adduser)\b'),
    ('T1098',     'Account Manipulation',                       '지속성',        r'\bpasswd\b|\bchpasswd\b'),
    ('T1037.004', 'RC Scripts',                                 '지속성',        r'/etc/rc\.local|/etc/init\.d/'),
    ('T1543.002', 'Systemd Service',                            '지속성',        r'systemctl\s+enable|/etc/systemd/system'),
    ('T1562.004', 'Disable System Firewall',                    '방어 회피',      r'iptables\s+-F|ufw\s+disable'),
    ('T1562.001', 'Disable Security Tools',                     '방어 회피',      r'setenforce\s+0'),
    ('T1070.003', 'Clear Command History',                      '방어 회피',      r'history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|rm\s+.*\.bash_history'),
    ('T1070.004', 'File Deletion',                              '방어 회피',      r'\brm\s+-[a-z]*f'),
    ('T1489',     'Service Stop (경쟁 봇 제거)',                   '영향',          r'killall\s+-9|pkill\s+-9|kill\s+-9'),
    ('T1003.008', 'Credential Dumping (/etc/shadow)',           '자격 증명 접근',  r'/etc/shadow'),
    ('T1087.001', 'Local Account Discovery',                    '탐색',          r'/etc/passwd\b|\bcat\s+/etc/group\b|\blastlog\b'),
    ('T1033',     'System Owner/User Discovery',                '탐색',          r'\b(whoami|id|w|who)\b(\s|$|;)'),
    ('T1082',     'System Information Discovery',               '탐색',          r'\b(uname|lscpu|nproc|hostnamectl)\b|free\s+-m|/proc/(cpuinfo|meminfo|version)|/etc/(os-release|issue)|\bbusybox\b'),
    ('T1046',     'Network Service Discovery',                  '탐색',          r'\b(nmap|masscan|zmap)\b'),
    ('T1016',     'Network Configuration Discovery',            '탐색',          r'\b(ifconfig|ip\s+(a|addr|route)|netstat|arp\s+-a|route\s+-n)\b'),
    ('T1057',     'Process Discovery',                          '탐색',          r'\bps\s+(-?aux|-ef)\b|\btop\s+-b'),
]
TECHNIQUES = [(tid, name, tactic, re.compile(p, re.IGNORECASE)) for tid, name, tactic, p in _TECHNIQUES]
TECHNIQUE_INFO = {tid: (name, tactic) for tid, name, tactic, _ in _TECHNIQUES}

# 로그인 이벤트 기반 기법
BRUTE_FORCE = ('T1110.001', 'Password Guessing', '자격 증명 접근')
VALID_ACCOUNT = ('T1078', 'Valid Accounts', '초기 접근')
TECHNIQUE_INFO[BRUTE_FORCE[0]] = BRUTE_FORCE[1:]
TECHNIQUE_INFO[VALID_ACCOUNT[0]] = VALID_ACCOUNT[1:]


def mitre_ids(command):
    """명령어 -> 해당하는 ATT&CK 기법 ID 목록 (매칭 순서 유지, 중복 없음)"""
    cmd = str(command or '')[:2000]
    return [tid for tid, _, _, pat in TECHNIQUES if pat.search(cmd)]


def format_ids(ids, with_name=False, limit=6):
    """['T1105', 'T1059.004'] -> 'T1105, T1059.004'  (with_name=True 면 'T1105 Ingress Tool Transfer, ...')"""
    ids = list(dict.fromkeys(ids))[:limit]
    if with_name:
        return ', '.join(f"{i} {TECHNIQUE_INFO.get(i, ('', ''))[0]}".strip() for i in ids)
    return ', '.join(ids)


def attack_url(tid):
    """T1059.004 -> https://attack.mitre.org/techniques/T1059/004/"""
    return "https://attack.mitre.org/techniques/" + tid.replace('.', '/') + "/"
