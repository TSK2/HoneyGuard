"""Oracle(미끼 허니팟) -> AWS SOAR 로그 전송기 (AES-256-GCM 암호화 버전)

- 모든 전송 데이터는 AES-256-GCM 으로 암호화 + 무결성(위조 방지) + 인증(공유키 소유자만 전송 가능)
- 타임스탬프 + 1회용 nonce 로 재전송(Replay) 공격 차단 (수신측 soar_receiver.py 에서 검증)
- 배치 전송(최대 100건/0.5초) + keep-alive 로 HTTP 오버헤드 감소
- AWS 일시 장애 시 메모리 버퍼(최대 5000건)에 보관 후 지수 백오프 재전송 -> 로그 유실 최소화
- 이벤트마다 uid 를 붙여 재전송 시 수신측에서 중복 저장되지 않음
- [폭주 대비 v3] 버퍼가 차면 오래된 로그를 버리지 않고 cowrie.json 읽기를 잠시 멈춤 (파일이 디스크 버퍼 역할)
  + 전송 위치 체크포인트(재시작해도 이어서 전송) + 복구 시 전송 속도 제한 + AWS 의 429/503 Retry-After 준수
"""
import os
import time
import json
import base64
import hashlib
import threading
from collections import OrderedDict, deque
import requests

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    raise SystemExit("[실행 오류] cryptography 패키지가 필요합니다: pip3 install cryptography")


def _load_env_file():
    path = os.environ.get('HONEYGUARD_ENV_FILE', os.path.expanduser('~/.honeyguard.env'))
    if not os.path.isfile(path):
        return
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            k, v = line.split('=', 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_env_file()

# 1. 설정값 (~/.honeyguard.env 또는 환경변수로 덮어쓰기 가능)
LOG_FILE = os.environ.get("COWRIE_LOG_FILE", "/home/ubuntu/cowrie_log/cowrie.json")
AWS_BASE = os.environ.get("SOAR_AWS_BASE", "http://127.0.0.1:5000").rstrip('/')
AWS_LOG_PATH = "/api/log"
AWS_SYNC_PATH = "/api/sync_sessions"
AWS_HEARTBEAT_PATH = "/api/heartbeat"
HEARTBEAT_SEC = 60       # 1분마다 "살아 있음" 신호 (AWS 가 5분간 못 받으면 Slack 장애 알림)

BATCH_MAX = 100          # 한 번에 보낼 최대 이벤트 수
BATCH_WAIT_SEC = 0.5     # 배치를 모으는 최대 대기 시간
QUEUE_MAX = 5000         # 메모리에 올려 둘 최대 이벤트 수 (넘으면 파일 읽기를 멈춤, 버리지 않음)
CACHE_MAX = 20000        # 세션/IP 프로토콜 캐시 상한
SEND_RATE_MAX = int(os.environ.get("SENDER_RATE_MAX", "300"))   # 밀린 로그 전송 속도 상한 (건/초)
CHECKPOINT_FILE = os.environ.get("SENDER_CHECKPOINT", os.path.expanduser("~/.honeyguard_sender.pos"))

try:
    _KEY = base64.b64decode(os.environ.get("SOAR_SHARED_KEY", ""))
except Exception:
    _KEY = b''
if len(_KEY) != 32:
    raise SystemExit("[실행 오류] SOAR_SHARED_KEY(base64 32바이트)가 설정되지 않았습니다. AWS 서버와 같은 키를 넣어주세요.")
_aes = AESGCM(_KEY)

http = requests.Session()
http.headers.update({"Content-Type": "application/json", "User-Agent": "HoneyGuard-Sensor/2.0"})


def seal(path, obj):
    """dict -> 암호화 봉투(JSON 문자열). AAD에 경로와 시각을 묶어 다른 API로의 재사용/재전송 차단"""
    ts = int(time.time())
    nonce = os.urandom(12)  # 매 요청마다 새 nonce (GCM 필수 조건)
    aad = f"honeyguard|v1|{path}|{ts}".encode()
    plain = json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    ct = _aes.encrypt(nonce, plain, aad)
    return json.dumps({"v": 1, "ts": ts,
                       "n": base64.b64encode(nonce).decode(),
                       "ct": base64.b64encode(ct).decode()})


def post_sealed(path, obj, timeout=5):
    return http.post(AWS_BASE + path, data=seal(path, obj), timeout=timeout)


class BoundedMap(OrderedDict):
    """오래된 세션부터 자동 삭제되는 dict (장시간 실행 시 메모리 무한 증가 방지)"""
    def __init__(self, maxsize):
        super().__init__()
        self.maxsize = maxsize

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        self.move_to_end(key)
        if len(self) > self.maxsize:
            self.popitem(last=False)


session_proto_map = BoundedMap(CACHE_MAX)
ip_proto_map = BoundedMap(CACHE_MAX)

outbox = deque()          # 항목: (payload, inode, 파일 위치) - 길이는 읽기 쪽에서 QUEUE_MAX 로 제한
outbox_lock = threading.Lock()
outbox_event = threading.Event()
reader_paused = False


def save_checkpoint(inode, pos):
    """AWS 가 200 으로 받은 마지막 이벤트의 파일 위치 저장 (재시작 시 이어서 전송)"""
    try:
        tmp = CHECKPOINT_FILE + ".tmp"
        with open(tmp, "w") as cf:
            json.dump({"inode": inode, "pos": pos}, cf)
        os.replace(tmp, CHECKPOINT_FILE)
    except OSError as e:
        print(f"[경고] 체크포인트 저장 실패: {e}")


def load_checkpoint():
    try:
        with open(CHECKPOINT_FILE) as cf:
            d = json.load(cf)
        return int(d["inode"]), int(d["pos"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def preload_and_sync_sessions(filepath):
    """기존 로그를 스캔해 세션 프로토콜을 복원하고, AWS RDS의 과거 Telnet 분류를 암호화 전송으로 보정"""
    if not os.path.exists(filepath):
        return
    telnet_items = {}
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                if not ('"cowrie.session.connect"' in line or '"cowrie.client.version"' in line
                        or '"protocol"' in line or 'elnet' in line):
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                detected = detect_protocol(data)
                sid, src_ip = data.get("session"), data.get("src_ip")
                if detected == "telnet" and (sid or src_ip):
                    telnet_items[(sid or "", src_ip or "")] = 1

        telnet_cnt = sum(1 for v in session_proto_map.values() if v == 'telnet')
        print(f"[*] 기존 세션 프로토콜 캐시 복원 완료: 총 {len(session_proto_map)}개 세션 (Telnet: {telnet_cnt}개)")

        items = [{"session": s, "src_ip": i} for s, i in telnet_items]
        for i in range(0, len(items), 500):  # 500건씩 나눠 암호화 전송
            chunk = items[i:i + 500]
            try:
                res = post_sealed(AWS_SYNC_PATH, {"telnet_sessions": chunk}, timeout=10)
                print(f"[*] AWS RDS 과거 Telnet 세션 보정 전송: {len(chunk)}건 -> 응답 {res.status_code}")
            except requests.exceptions.RequestException as e:
                print(f"[경고] 과거 세션 보정 요청 실패: {e}")
                break
    except Exception as e:
        print(f"[경고] 초기 세션 스캔 중 오류: {e}")


def detect_protocol(log_data):
    sid = log_data.get("session", "")
    src_ip = log_data.get("src_ip", "")
    eid = log_data.get("eventid", "")
    proto = str(log_data.get("protocol") or "").lower().strip()
    dst_port = log_data.get("dst_port")
    system_field = str(log_data.get("system") or "").lower()

    if "telnet" in proto or "telnet" in system_field or dst_port in (23, 2223, "23", "2223"):
        if sid:
            session_proto_map[sid] = "telnet"
        if src_ip:
            ip_proto_map[src_ip] = "telnet"
        return "telnet"

    if "ssh" in proto or "ssh" in system_field or eid == "cowrie.client.version" or dst_port in (22, 2222, "22", "2222"):
        if sid and sid not in session_proto_map:
            session_proto_map[sid] = "ssh"
        if src_ip and src_ip not in ip_proto_map:
            ip_proto_map[src_ip] = "ssh"
        return session_proto_map.get(sid, "ssh")

    if sid and sid in session_proto_map:
        return session_proto_map[sid]
    if src_ip and src_ip in ip_proto_map:
        return ip_proto_map[src_ip]
    return "ssh"


def sender_loop():
    """outbox 에 쌓인 이벤트를 배치로 암호화 전송. 실패 시 되돌려 놓고 지수 백오프 재시도"""
    global sent_total
    backoff = 1
    while True:
        outbox_event.wait(timeout=1)
        with outbox_lock:
            catching_up = len(outbox) >= BATCH_MAX
        if not catching_up:
            time.sleep(BATCH_WAIT_SEC)  # 평소: 짧게 모아서 한 번에 전송 / 밀린 로그가 있으면 바로 전송
        with outbox_lock:
            n = min(len(outbox), BATCH_MAX)
            items = [outbox.popleft() for _ in range(n)]
            if not outbox:
                outbox_event.clear()
        if not items:
            continue
        batch = [it[0] for it in items]
        t_start = time.time()
        try:
            res = post_sealed(AWS_LOG_PATH, {"events": batch})
            if res.status_code == 200:
                sent_total += len(batch)
                backoff = 1
                save_checkpoint(items[-1][1], items[-1][2])
                last = batch[-1]
                print(f"[전송 완료] {len(batch)}건 암호화 전송 | 마지막: {last['src_ip']} "
                      f"{last['protocol'].upper()} {last['event_id'].split('.')[-1]} -> AWS 200")
                # 밀린 로그 복구 시 전송 속도 제한 (AWS 순간 부하 방지)
                wait = len(batch) / SEND_RATE_MAX - (time.time() - t_start)
                if wait > 0:
                    time.sleep(wait)
                continue
            if res.status_code == 400:
                print(f"[전송 폐기] 형식 오류로 {len(batch)}건 폐기 (응답 400)")
                save_checkpoint(items[-1][1], items[-1][2])
                continue
            if res.status_code in (429, 503):
                # AWS 가 바쁨: 같은 배치를 되돌려 놓고 서버가 알려준 시간만큼 쉼 (유실 없음)
                try:
                    retry = min(max(float(res.headers.get("Retry-After", "2")), 1.0), 60.0)
                except ValueError:
                    retry = 2.0
                with outbox_lock:
                    outbox.extendleft(reversed(items))
                    outbox_event.set()
                print(f"[AWS 혼잡] HTTP {res.status_code} -> {retry:.0f}초 후 재전송 (대기 {len(outbox)}건)")
                time.sleep(retry)
                continue
            raise requests.exceptions.RequestException(f"HTTP {res.status_code} (401이면 키 불일치/시계 오차 확인)")
        except requests.exceptions.RequestException as e:
            with outbox_lock:
                outbox.extendleft(reversed(items))   # 버리지 않음 (읽기 쪽이 QUEUE_MAX 에서 멈추므로 메모리 상한 유지)
                outbox_event.set()
            print(f"[전송 실패] {e} | {backoff}초 후 재시도 (대기 {len(outbox)}건)")
            time.sleep(backoff)
            backoff = min(backoff * 2, 30)


sent_total = 0


def heartbeat_loop():
    """센서 상태를 1분마다 AWS 로 보냄: 전송 대기 건수 + Cowrie 로그 마지막 갱신 경과 시간"""
    hb_http = requests.Session()   # 로그 전송과 연결을 분리 (스레드 간 세션 공유 방지)
    hb_http.headers.update(http.headers)
    while True:
        try:
            age = int(time.time() - os.stat(LOG_FILE).st_mtime) if os.path.exists(LOG_FILE) else None
            with outbox_lock:
                q = len(outbox)
            body = seal(AWS_HEARTBEAT_PATH, {"sensor": "oracle-cowrie", "queue": q, "cowrie_log_age": age,
                                              "sent_total": sent_total, "paused": reader_paused, "version": 3})
            hb_http.post(AWS_BASE + AWS_HEARTBEAT_PATH, data=body, timeout=5)
        except Exception as e:
            print(f"[heartbeat 실패] {e}")
        time.sleep(HEARTBEAT_SEC)


def make_uid(log_data):
    raw = f"{log_data.get('session')}|{log_data.get('timestamp')}|{log_data.get('eventid')}|{log_data.get('input', '')}|{log_data.get('username', '')}"
    return hashlib.sha1(raw.encode('utf-8', 'ignore')).hexdigest()[:20]


def tail_and_send():
    if not os.path.exists(LOG_FILE):
        print(f"[오류] 로그 파일을 찾을 수 없습니다: {LOG_FILE}")
        return

    preload_and_sync_sessions(LOG_FILE)
    threading.Thread(target=sender_loop, daemon=True).start()
    threading.Thread(target=heartbeat_loop, daemon=True).start()
    print(f"[*] 오라클 로그 실시간 모니터링 및 암호화 전송 시작... (대상: {AWS_BASE}{AWS_LOG_PATH}, AES-256-GCM)")

    target_events = {"cowrie.session.connect", "cowrie.login.success",
                     "cowrie.login.failed", "cowrie.command.input"}

    global reader_paused
    current_inode = os.stat(LOG_FILE).st_ino
    f = open(LOG_FILE, 'rb')   # 바이너리로 읽어 정확한 파일 위치(체크포인트) 기록
    cp = load_checkpoint()
    size = os.path.getsize(LOG_FILE)
    if cp and cp[0] == current_inode and cp[1] <= size:
        f.seek(cp[1])
        print(f"[*] 체크포인트에서 이어서 전송: 미전송 {size - cp[1]:,} 바이트")
    elif cp:
        print("[*] 마지막 전송 후 로그 로테이션됨 -> 현재 cowrie.json 처음부터 전송")
    else:
        f.seek(0, 2)
        save_checkpoint(current_inode, f.tell())   # 첫 실행: 지금 위치부터 기록 (이후 재시작은 이어서 전송)

    while True:
        # 메모리 버퍼가 차면 읽기를 멈춤: 로그는 cowrie.json 에 그대로 남아 있으므로 유실 없음
        with outbox_lock:
            qlen = len(outbox)
        # 꽉 차면 멈추고, 80% 아래로 내려가면 재개 (멈춤/재개가 너무 자주 반복되지 않게)
        full = qlen >= QUEUE_MAX or (reader_paused and qlen > QUEUE_MAX * 0.8)
        if full:
            if not reader_paused:
                print(f"[버퍼 {QUEUE_MAX}건 도달] AWS 전송이 따라올 때까지 로그 읽기 일시 정지 (유실 없음)")
            reader_paused = True
            time.sleep(0.5)
            continue
        if reader_paused:
            print("[*] 로그 읽기 재개")
            reader_paused = False

        pos_before = f.tell()
        raw = f.readline()
        if raw and not raw.endswith(b'\n'):
            f.seek(pos_before)      # Cowrie 가 아직 쓰는 중인 줄: 완성될 때까지 기다림 (반쪽 줄 유실 방지)
            raw = b''
        if not raw:
            try:
                st = os.stat(LOG_FILE)
                if st.st_ino != current_inode:
                    print("[*] 로그 파일 로테이션 감지! 새 cowrie.json 파일을 다시 엽니다.")
                    f.close()
                    f = open(LOG_FILE, 'rb')
                    current_inode = st.st_ino
                    continue
                if st.st_size < f.tell():  # copytruncate 방식 로테이션 대응
                    f.seek(0)
                    continue
            except OSError:
                pass
            time.sleep(0.5)
            continue

        line_pos = f.tell()
        try:
            log_data = json.loads(raw.decode('utf-8', errors='ignore'))
        except json.JSONDecodeError:
            continue

        event_id = log_data.get("eventid", "")
        resolved_proto = detect_protocol(log_data)
        if event_id not in target_events:
            continue

        payload = {
            "uid": make_uid(log_data),
            "timestamp": log_data.get("timestamp"),
            "event_id": event_id,
            "src_ip": log_data.get("src_ip"),
            "session": log_data.get("session", ""),
            "protocol": resolved_proto,
            "dst_port": log_data.get("dst_port", ""),
            "command": log_data.get("input", ""),
            "username": log_data.get("username", ""),
            "password": log_data.get("password", ""),
        }
        with outbox_lock:
            outbox.append((payload, current_inode, line_pos))
        outbox_event.set()


if __name__ == "__main__":
    tail_and_send()
