"""HoneyGuard Slack 알림 모듈 (AWS SOAR 엔진 전용)

예전 오라클 쪽 slack_alert.py(DB 폴링 데몬) + Auto_block.py(차단 알림)를 하나로 합쳐 AWS 로 옮긴 버전.
soar_receiver.py 가 로그를 받는 즉시 호출하므로 DB 를 5초마다 다시 조회할 필요가 없음.

알림 단계 (기존 slack_alert.py 와 동일한 체계 유지)
  [자동 방어]  IP 차단 완료                       -> 차단될 때마다 1건 (재범 회차 · 해제 예정 시각 포함)
  [Level 3]    쉘 명령어 실행                       -> 같은 IP 명령어를 30초 모아서 1건 (룰 분석 결과 포함)
  [Level 2]    로그인 성공(쉘 진입)                 -> 같은 IP 10분에 1건
  [특수 경보]  타겟형 계정명(관리자/프로젝트 키워드)  -> 같은 IP 하루 1건
  [Level 1]    24시간 로그인 실패 50회 돌파          -> 같은 IP 하루 1건

비밀값(SLACK_WEBHOOK_URL)은 코드에 적지 않고 ~/.honeyguard.env 에서 읽음.
"""
import os
import re
import html
import time
import queue
import threading
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

import requests

from mitre_map import format_ids, attack_url

KST = timezone(timedelta(hours=9))

SLACK_WEBHOOK_URL = os.environ.get('SLACK_WEBHOOK_URL', '').strip()
# soar_receiver.py 의 2차 AI 엔진 설정과 동일 (nlp: 100점 미만 전부 / llm: 30~99점)
_AI_ENGINE = os.environ.get('SOAR_AI_ENGINE', 'nlp').strip().lower()
from rule_engine import risk_level  # noqa: E402  (1차 룰 v2 위험도)
AI_NAME = 'NLP 모델' if _AI_ENGINE == 'nlp' else 'Llama 3.2'
BOT_ALERT_THRESHOLD = int(os.environ.get('SLACK_BOT_THRESHOLD', '50'))
SHELL_BATCH_SECONDS = 30
LOGIN_ALERT_COOLDOWN = 600
SHELL_ALERT_COOLDOWN = 600          # 같은 IP 쉘 알림 최소 간격 (봇이 명령어를 계속 치면 채널이 도배되는 문제 방지)
MAX_ALERTS_PER_HOUR = 60            # 전체 알림 상한 (Slack 웹훅 속도 제한 보호)
SEND_SHELL_TRIVIAL = os.environ.get('SLACK_SHELL_TRIVIAL', '0') == '1'   # 1이면 ls/uname 같은 단순 정찰도 알림
SENSITIVE_KEYWORDS = [k.strip().lower() for k in
                      os.environ.get('SLACK_SENSITIVE_KEYWORDS', 'honeygard,honeyguard,dbadmin').split(',')
                      if k.strip()]

TRIVIAL_PART = re.compile(
    r'^(ls|pwd|whoami|id|uname|cd|exit|logout|clear|w|who|uptime|hostname|ifconfig|free|nproc|lscpu|df|ps|'
    r'history|date|true|grep|wc|head|tail|echo)(\s|$)'
    r'|^cat\s+/proc/(cpuinfo|meminfo|version)\b|^cat\s+/etc/(issue|os-release)\b',
    re.IGNORECASE)


def is_trivial(cmd):
    if re.search(r'[><`]|\$\(', cmd):
        return False
    parts = [p.strip() for p in re.split(r'[;&|]+', cmd) if p.strip()]
    return bool(parts) and all(TRIVIAL_PART.match(p) for p in parts)


def esc(text):
    """공격자가 입력한 문자열이 슬랙 서식/멘션(@channel 등)을 깨지 않도록 이스케이프"""
    return html.escape(str(text), quote=False).replace('```', "'''")


def kst_now():
    return datetime.now(KST).strftime('%Y-%m-%d %H:%M:%S')


class _Bounded:
    def __init__(self, maxsize):
        self.maxsize, self.d, self.lock = maxsize, OrderedDict(), threading.Lock()

    def get(self, k, default=None):
        with self.lock:
            return self.d.get(k, default)

    def put(self, k, v):
        with self.lock:
            self.d[k] = v
            self.d.move_to_end(k)
            while len(self.d) > self.maxsize:
                self.d.popitem(last=False)

    def pop(self, k):
        with self.lock:
            return self.d.pop(k, None)

    def keys(self):
        with self.lock:
            return list(self.d.keys())


class SlackNotifier:
    def __init__(self, webhook_url=SLACK_WEBHOOK_URL, rule_labels=None):
        self.url = webhook_url
        self.enabled = bool(webhook_url)
        self.rule_labels = rule_labels or {}
        self._q = queue.Queue(maxsize=300)
        self._alerted = _Bounded(20000)        # (kind, ip) -> ts
        self._fails = _Bounded(20000)          # ip -> (count, window_start)
        self._shell = _Bounded(5000)           # ip -> {'first', 'cmds', 'rules', 'score'}
        self._recent_cmds = _Bounded(5000)     # ip -> 최근 명령어 (차단 알림에 첨부)
        self._sent = []                        # 최근 1시간 전송 시각
        if self.enabled:
            threading.Thread(target=self._sender, daemon=True).start()
            threading.Thread(target=self._flusher, daemon=True).start()

    # ---------------- 내부: 전송 ----------------
    def _cooldown_ok(self, kind, ip, seconds):
        last = self._alerted.get((kind, ip))
        if last and time.time() - last < seconds:
            return False
        self._alerted.put((kind, ip), time.time())
        return True

    def _enqueue(self, payload, label):
        if not self.enabled:
            return
        try:
            self._q.put_nowait((payload, label))
        except queue.Full:
            print(f"[Slack] 대기열 포화로 알림 생략: {label}")

    def _sender(self):
        while True:
            payload, label = self._q.get()
            now = time.time()
            self._sent = [t for t in self._sent if now - t < 3600]
            if len(self._sent) >= MAX_ALERTS_PER_HOUR:
                print(f"[Slack] 시간당 상한({MAX_ALERTS_PER_HOUR}건) 도달, 생략: {label}")
                continue
            try:
                r = requests.post(self.url, json=payload, timeout=5)
                if r.status_code == 429:
                    time.sleep(int(r.headers.get('Retry-After', '5')))
                elif r.status_code >= 300:
                    print(f"[Slack] 전송 실패 HTTP {r.status_code}: {label}")
                else:
                    self._sent.append(now)
                    print(f"[Slack] 발송 완료: {label}")
            except requests.RequestException as e:
                print(f"[Slack] 전송 에러: {e}")
            time.sleep(1.1)   # Slack 웹훅 권장 속도: 초당 1건

    def _message(self, title, ip, details, color, context_text="", extra_title=None, extra_text=None, fields=None):
        blocks = [
            {"type": "header", "text": {"type": "plain_text", "text": title, "emoji": True}},
            {"type": "section", "fields": fields or [
                {"type": "mrkdwn", "text": f"*공격자 IP:*\n`{ip}`"},
                {"type": "mrkdwn", "text": f"*탐지 시간 (KST):*\n{kst_now()}"},
            ]},
        ]
        if details:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": details[:2800]}})
        if context_text:
            blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": context_text[:2000]}]})
        if extra_text:
            blocks.append({"type": "divider"})
            blocks.append({"type": "section", "text": {"type": "mrkdwn",
                                                       "text": f"*{extra_title or '분석'}:*\n{extra_text[:1500]}"}})
        return {"text": title if ip == '-' else f"{title} ({ip})", "attachments": [{"color": color, "blocks": blocks}]}

    # ---------------- 이벤트 훅 (soar_receiver.py 에서 호출) ----------------
    def on_login_failed(self, ip, username, password):
        if not self.enabled:
            return
        user = str(username or '')
        if any(k in user.lower() for k in SENSITIVE_KEYWORDS) and self._cooldown_ok('target', ip, 86400):
            self._enqueue(self._message(
                "[특수 경보] 정밀 타겟형 정찰 탐지!", ip,
                f"*시도된 유저명:*\n`{esc(user)}`\n*비밀번호:*\n`{esc(password)}`", "#ff9900",
                "관리자 신상이나 프로젝트 환경을 노린 타겟형 공격일 확률이 높습니다."), f"타겟형 정찰 {ip}")

        now = time.time()
        cnt, start = self._fails.get(ip, (0, now))
        if now - start > 86400:
            cnt, start = 0, now
        cnt += 1
        self._fails.put(ip, (cnt, start))
        if cnt >= BOT_ALERT_THRESHOLD and self._cooldown_ok('bot', ip, 86400):
            self._enqueue(self._message(
                "[Level 1: 관심] 무차별 봇 공격 경보", ip,
                f"*누적 실패 횟수:* {cnt}회 돌파", "#36a64f",
                "최근 24시간 내 로그인 실패가 누적된 봇으로 추정됩니다. (짧은 시간 집중 공격은 SOAR 가 자동 차단)"),
                f"봇 경보 {ip}")

    def on_login_success(self, ip, username, password):
        if self.enabled and self._cooldown_ok('login', ip, LOGIN_ALERT_COOLDOWN):
            self._enqueue(self._message(
                "[Level 2: 경계] 공격자 내부 진입 성공!", ip,
                f"*성공한 계정:*\n`{esc(username)}` / `{esc(password)}`", "#ffcc00",
                "허니팟 쉘에 진입했습니다. 곧 악성 명령어가 실행될 수 있습니다."), f"로그인 성공 {ip}")

    def on_command(self, ip, command, score, rules, techniques=None):
        if not self.enabled or not command:
            return
        recent = self._recent_cmds.get(ip) or []
        recent = (recent + [str(command)])[-20:]
        self._recent_cmds.put(ip, recent)

        buf = self._shell.get(ip) or {'first': time.time(), 'cmds': [], 'rules': set(), 'score': 0, 'mitre': []}
        if len(buf['cmds']) < 200:
            buf['cmds'].append(str(command))
        buf['rules'].update(rules or [])
        buf.setdefault('mitre', [])
        buf['mitre'] = list(dict.fromkeys(buf['mitre'] + list(techniques or [])))
        buf['score'] = max(buf['score'], int(score or 0))
        self._shell.put(ip, buf)

    def on_block(self, ip, method, score, summary, reason, offense_num, ttl_hours, mitre=''):
        if not self.enabled:
            return
        expire = (datetime.now(KST) + timedelta(hours=ttl_hours)).strftime('%Y-%m-%d %H:%M')
        tag = f"재범 {offense_num}회차 · {ttl_hours}h" if offense_num > 1 else f"초범 · {ttl_hours}h"
        cmds = self._recent_cmds.get(ip) or []
        cmd_text = esc("\n".join(c[:200] for c in cmds[-10:]))[:1000] or '(명령어 없음 - 로그인 시도만 관측)'
        fields = [
            {"type": "mrkdwn", "text": f"*공격자 IP*\n`{ip}`"},
            {"type": "mrkdwn", "text": f"*탐지 방식*\n{esc(method)}"},
            {"type": "mrkdwn", "text": f"*ATT&CK 단계 / 처벌*\n{score}개 · {tag}"},
            {"type": "mrkdwn", "text": f"*차단 해제 예정 (KST)*\n{expire}"},
        ]
        self._enqueue(self._message(
            "[자동 방어] 공격 IP 차단 완료", ip,
            f"*사유*\n{esc(summary)}\n*MITRE ATT&CK*\n{self._mitre_links(mitre)}\n*관측된 명령어 (최근)*\n```{cmd_text}```", "#d00000",
            f"AWS iptables DROP 적용 · 근거: {esc(str(reason).splitlines()[0])[:300]}", fields=fields),
            f"차단 {ip}")
        self._shell.pop(ip)   # 차단 알림에 명령어가 포함됐으므로 같은 내용의 쉘 알림은 생략

    def on_health(self, ok, title, detail):
        """장애/복구 알림 (센서·Cowrie·AI). 상태가 바뀔 때만 호출됨"""
        if not self.enabled:
            return
        fields = [
            {"type": "mrkdwn", "text": f"*상태*\n{'정상' if ok else '장애'}"},
            {"type": "mrkdwn", "text": f"*감지 시간 (KST)*\n{kst_now()}"},
        ]
        self._enqueue(self._message(title, '-', esc(detail), "#2eb67d" if ok else "#8b0000",
                                    "HoneyGuard SOAR 장애 감지 (heartbeat)", fields=fields), title)

    @staticmethod
    def _mitre_links(mitre):
        ids = [x.strip() for x in str(mitre or '').split(',') if x.strip()] if isinstance(mitre, str) else list(mitre or [])
        if not ids:
            return '-'
        names = format_ids(ids, with_name=True).split(', ')
        return ' · '.join(f"<{attack_url(i)}|{esc(n)}>" for i, n in zip(ids, names))

    # ---------------- 쉘 명령어 묶음 처리 ----------------
    def _flusher(self):
        while True:
            time.sleep(5)
            now = time.time()
            for ip in self._shell.keys():
                buf = self._shell.get(ip)
                if not buf or now - buf['first'] < SHELL_BATCH_SECONDS:
                    continue
                self._shell.pop(ip)
                try:
                    self._flush_one(ip, buf)
                except Exception as e:
                    print(f"[Slack] 쉘 알림 처리 오류: {e}")

    def _flush_one(self, ip, buf):
        cmds = list(dict.fromkeys(c.strip() for c in buf['cmds'] if c.strip()))
        meaningful = [c for c in cmds if not is_trivial(c)]
        if not meaningful and not SEND_SHELL_TRIVIAL:
            return
        if not self._cooldown_ok('shell', ip, SHELL_ALERT_COOLDOWN):
            return
        shown = cmds[:15]
        body = "\n".join(c[:300] for c in shown)
        if len(cmds) > len(shown):
            body += f"\n... 외 {len(cmds) - len(shown)}개"
        if buf['rules']:
            labels = ', '.join(self.rule_labels.get(r, r) for r in sorted(buf['rules']))
            risk = risk_level(buf['score'], buf['rules'])
            analysis = f"룰 탐지: {labels}\nATT&CK 공격 단계 {buf['score']}개 (위험도 {risk})"
            if risk != '높음':
                analysis += f"\n→ 2차 AI({AI_NAME}) 검증 대상: 차단 판정 시 별도 차단 알림이 발송됩니다."
        else:
            analysis = "단순 시스템 정찰/탐색 명령어입니다."
        self._enqueue(self._message(
            "[Level 3: 심각] 쉘 명령어 실행 탐지!", ip,
            f"*입력 명령어 ({len(cmds)}개):*\n```{esc(body)}```\n*MITRE ATT&CK:* {self._mitre_links(buf.get('mitre'))}", "#ff4b4b",
            "분석 방식: 로컬 룰 (실시간)", extra_title="분석", extra_text=esc(analysis)), f"쉘 명령어 {ip}")
