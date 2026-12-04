import streamlit as st
import streamlit.components.v1 as components
import mysql.connector
import json
import os
import requests
import pandas as pd
import glob
import re
import html
import time
import hmac
import ipaddress
from collections import OrderedDict
import plotly.express as px
from mitre_map import mitre_ids, TECHNIQUE_INFO, attack_url

# 1차 룰 v2(점수 삭제, ATT&CK 전술 기반) 적용 시각. guard_blocks.score 는 이 시각 이후 'ATT&CK 공격 단계 수'
# 이전 기록의 score 는 폐기된 점수 방식이라 표시하지 않음 (DB 원본은 보존)
RULE_V2_SINCE = 1795235620


# ==========================================
# 0-0. 비밀값 로더 (soar_receiver.py 와 같은 ~/.honeyguard.env 공유)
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

# ==========================================
# 0. 설정 / 공통 상수
# ==========================================
# [보안] 관리자 계정은 env 파일에서만 읽음 (코드 기본 비밀번호 제거)
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "")
LOGIN_MAX_FAILS = 5              # 연속 실패 허용 횟수
LOGIN_LOCK_SEC = 300             # 초과 시 잠금 시간 (5분)
SESSION_IDLE_SEC = 60 * 60       # 1시간 동안 조작이 없으면 자동 로그아웃

# 로컬 Ollama (Ngrok 터널링) 설정 - soar_receiver.py 와 같은 env 값 사용
OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")

# 같은 서버에서 도는 SOAR 엔진 내부 상태 API (127.0.0.1 전용)
SOAR_STATUS_URL = os.environ.get("SOAR_STATUS_URL", "http://127.0.0.1:5000/api/public_status")

DB_CONFIG = {
    'host': os.environ.get('COWRIE_DB_HOST', 'localhost'),
    'user': os.environ.get('COWRIE_DB_USER', 'admin'),
    'password': os.environ.get('COWRIE_DB_PASSWORD', ''),
    'database': os.environ.get('COWRIE_DB_NAME', 'cowrie'),
    'connection_timeout': 5,
}
LOG_DIR = os.path.expanduser('~/cowrie_log')
KST = 'Asia/Seoul'
LIVE_AUTH_LIMIT = 10000
LIVE_CMD_LIMIT = 5000

EVENT_COLUMNS = ['timestamp', 'src_ip', 'protocol', 'event', 'username', 'password', 'input']
EVENT_LABELS = {'login_failed': '로그인 실패', 'login_success': '로그인 성공', 'command': '명령어 실행'}
PROTO_COLORS = {'SSH': '#38BDF8', 'Telnet': '#F59E0B', 'Unknown': '#64748B'}
# 다크 관제센터 팔레트 (CSS / 차트 공용)
C_BG, C_CARD, C_LINE = '#0B1220', '#111A2E', '#1E2A44'
C_TEXT, C_MUTED, C_ACCENT = '#E2E8F0', '#94A3B8', '#22D3EE'
C_RED, C_AMBER, C_GREEN = '#F43F5E', '#F59E0B', '#10B981'
TACTIC_COLORS = {'명령 및 제어': '#F43F5E', '실행': '#FB7185', '영향': '#E11D48', '지속성': '#F59E0B',
                 '방어 회피': '#A78BFA', '자격 증명 접근': '#F97316', '탐색': '#38BDF8', '초기 접근': '#22D3EE'}
PROTO_LABELS = {'ssh': 'SSH', 'telnet': 'Telnet'}
JSON_EVENT_MAP = {
    'cowrie.login.failed': 'login_failed',
    'cowrie.login.success': 'login_success',
    'cowrie.command.input': 'command',
}
AUTH_EVENTS = ['login_failed', 'login_success']
MODE_LIVE = '실시간 DB (최근 24시간)'
MODE_PAST = '과거 로그 파일'
FREQ_MAP = {'1분': 'min', '10분': '10min', '1시간': '60min'}


# ==========================================
# 1. 데이터 로딩 (메모리 보호 및 60초 캐싱 적용)
# ==========================================
def normalize_events(df):
    if df is None or df.empty:
        return pd.DataFrame(columns=EVENT_COLUMNS)
    df = df.copy()
    for col in EVENT_COLUMNS:
        if col not in df.columns:
            df[col] = None
    # [모순 수정] DB/로그는 UTC, 차단 이력은 KST 로 섞여 표시되던 문제 -> 화면 전체를 KST 로 통일
    df['timestamp'] = (pd.to_datetime(df['timestamp'], utc=True, errors='coerce')
                       .dt.tz_convert(KST).dt.tz_localize(None))
    df = df.dropna(subset=['timestamp'])
    return df[EVENT_COLUMNS].reset_index(drop=True)


@st.cache_data(ttl=60, show_spinner=False, max_entries=3)
def load_events_db(refresh_bucket=0):
    """refresh_bucket: 자동 갱신 주기마다 값이 바뀌어 캐시가 자연스럽게 갱신됨
    (기존: 5초마다 st.cache_data.clear() 로 '모든' 캐시를 지워 DB를 계속 재조회)
    반환: (DataFrame, 조회 상한 도달 여부)"""
    conn = None
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        cursor = conn.cursor(dictionary=True)
        proto_sql = "CASE WHEN s.client IS NULL OR UPPER(s.client) LIKE '%TELNET%' THEN 'Telnet' ELSE 'SSH' END"
        q_auth = f"""
            SELECT a.timestamp, s.ip AS src_ip, {proto_sql} AS protocol,
                   CASE WHEN a.success = 1 THEN 'login_success' ELSE 'login_failed' END AS event,
                   a.username, a.password, NULL AS input
            FROM auth a JOIN sessions s ON a.session = s.id
            WHERE a.timestamp >= UTC_TIMESTAMP() - INTERVAL 1 DAY
            ORDER BY a.timestamp DESC LIMIT {LIVE_AUTH_LIMIT}
        """
        q_cmd = f"""
            SELECT i.timestamp, s.ip AS src_ip, {proto_sql} AS protocol,
                   'command' AS event, NULL AS username, NULL AS password, i.input
            FROM input i JOIN sessions s ON i.session = s.id
            WHERE i.timestamp >= UTC_TIMESTAMP() - INTERVAL 1 DAY
            ORDER BY i.timestamp DESC LIMIT {LIVE_CMD_LIMIT}
        """
        cursor.execute(q_auth)
        rows_auth = cursor.fetchall()
        cursor.execute(q_cmd)
        rows_cmd = cursor.fetchall()
        cursor.close()

        truncated = len(rows_auth) >= LIVE_AUTH_LIMIT or len(rows_cmd) >= LIVE_CMD_LIMIT
        all_rows = rows_auth + rows_cmd
        del rows_auth, rows_cmd
        if not all_rows:
            return normalize_events(None), False
        return normalize_events(pd.DataFrame(all_rows)), truncated
    except Exception:
        return normalize_events(None), False
    finally:
        if conn is not None and conn.is_connected():
            conn.close()


# [제거됨] sync_db_archives_to_local_files()
#    과거 로그 파일 생성은 soar_receiver.py 의 backfill 이 전담합니다.
#    (기존에는 대시보드와 SOAR 엔진 두 프로세스가 같은 파일을 동시에 쓰고, 과거 로그 메뉴를 열 때마다
#     auth/input 전체를 스캔하는 무거운 쿼리를 실행했음)


@st.cache_data(ttl=300, show_spinner=False, max_entries=2)  # 1GB RAM: 과거 파일은 최대 2개만 캐시
def load_events_file(log_file_path, mtime):
    if not log_file_path or not os.path.exists(log_file_path):
        return normalize_events(None)

    # 파일명에서 날짜(YYYY-MM-DD)를 추출하여 해당 날짜 외의 현재/타 날짜 로그가 섞여 있더라도 원천 필터링
    base_name = os.path.basename(log_file_path)
    date_match = re.search(r'(\d{4}-\d{2}-\d{2})', base_name)
    target_date_prefix = date_match.group(1) if date_match else None

    rows, proto_by_session = [], {}
    try:
        with open(log_file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                try:
                    data = json.loads(line.strip())
                except json.JSONDecodeError:
                    continue
                eid, sid = data.get('eventid'), data.get('session')
                ts_raw = str(data.get('timestamp') or '').strip()

                # 파일명의 날짜(예: 2026-11-02)와 일치하지 않는 현재 로그가 섞여 있으면 즉시 건너뜀
                if target_date_prefix and ts_raw and not ts_raw.startswith(target_date_prefix):
                    continue

                inline_proto = str(data.get('protocol') or '').lower()
                sys_field = str(data.get('system') or '').lower()
                dst_port = data.get('dst_port')

                if 'telnet' in inline_proto or 'telnet' in sys_field or dst_port in (23, 2223, '23', '2223'):
                    if sid:
                        proto_by_session[sid] = 'telnet'
                elif 'ssh' in inline_proto or eid == 'cowrie.client.version' or dst_port in (22, 2222, '22', '2222'):
                    if sid:
                        proto_by_session.setdefault(sid, 'ssh')

                if eid in JSON_EVENT_MAP:
                    row_proto = proto_by_session.get(sid) or ('telnet' if 'telnet' in inline_proto else ('ssh' if 'ssh' in inline_proto else None))
                    rows.append({
                        'timestamp': ts_raw,
                        'src_ip': data.get('src_ip'),
                        'session': sid,
                        'protocol_raw': row_proto,
                        'event': JSON_EVENT_MAP[eid],
                        'username': data.get('username'),
                        'password': data.get('password'),
                        'input': data.get('input'),
                    })
    except Exception:
        return normalize_events(None)
    if not rows:
        return normalize_events(None)
    df = pd.DataFrame(rows)
    del rows
    # [최적화] 행 단위 apply -> 벡터 연산 (수만 행에서 수십 배 빠름)
    sess_proto = df['session'].map(proto_by_session)
    df['protocol'] = sess_proto.fillna(df['protocol_raw']).map(PROTO_LABELS).fillna('SSH')
    return normalize_events(df)


@st.cache_data(ttl=300, show_spinner=False)
def list_log_files():
    os.makedirs(LOG_DIR, exist_ok=True)
    today_utc = pd.Timestamp.now(tz='UTC').strftime('%Y-%m-%d')
    # cowrie.json.YYYY-MM-DD 형식만 매칭하며(활성 cowrie.json 제외), 오늘(현재) 날짜 파일도 제외하여 순수 과거 로그만 노출
    raw_files = glob.glob(os.path.join(LOG_DIR, 'cowrie.json.*'))
    past_files = []
    for f in raw_files:
        if not os.path.isfile(f) or os.path.getsize(f) == 0:
            continue
        base = os.path.basename(f)
        m = re.search(r'^cowrie\.json\.(\d{4}-\d{2}-\d{2})$', base)
        if m:
            file_date = m.group(1)
            if file_date < today_utc:
                past_files.append(f)
    past_files.sort(reverse=True)
    return past_files


def format_log_file(path):
    try:
        size_mb = os.path.getsize(path) / (1024 * 1024)
        return f"{os.path.basename(path)}  ·  {size_mb:.1f} MB"
    except OSError:
        return os.path.basename(path)


# ==========================================
# 2. 화면용 데이터 가공
# ==========================================
def build_cmd(df):
    d = df[df['event'] == 'command']
    if d.empty:
        return pd.DataFrame()
    return d.sort_values('timestamp', ascending=False).head(20)[['timestamp', 'src_ip', 'protocol', 'input']].reset_index(drop=True)


def build_bot(df):
    d = df[df['event'] == 'login_failed']
    if d.empty:
        return pd.DataFrame()
    out = d.groupby(['src_ip', 'protocol']).agg(
        failed_attempts=('event', 'size'), last_attempt=('timestamp', 'max')
    ).reset_index()
    return out.sort_values('failed_attempts', ascending=False).head(20).reset_index(drop=True)


def build_counts(df, col):
    d = df[df['event'].isin(AUTH_EVENTS)]
    d = d[d[col].notna() & (d[col].astype(str) != '')]
    if d.empty:
        return pd.DataFrame()
    out = d.groupby(col).size().reset_index(name='count')
    return out.sort_values('count', ascending=False).head(30).reset_index(drop=True)


def build_top_ips(df, n=10):
    d = df.dropna(subset=['src_ip'])
    if d.empty:
        return pd.DataFrame()
    g = d.groupby(['src_ip', 'protocol']).size().unstack(fill_value=0)
    total = g.sum(axis=1)
    for p in ['SSH', 'Telnet']:
        if p not in g.columns:
            g[p] = 0
    g = g[['SSH', 'Telnet']]
    g.columns.name = None
    g.insert(0, 'attack_count', total)
    return g.sort_values('attack_count', ascending=False).head(n).reset_index()


def trend_frame(df, freq):
    d = df[df['event'].isin(['command', 'login_failed'])]
    if d.empty:
        return pd.DataFrame()
    g = d.assign(bucket=d['timestamp'].dt.floor(freq)).groupby(['bucket', 'protocol']).size().unstack(fill_value=0)
    full = pd.date_range(g.index.min(), g.index.max(), freq=freq)
    g = g.reindex(full, fill_value=0)
    g.index.name = 'bucket'
    g.columns.name = None
    return g.reset_index().melt(id_vars='bucket', var_name='protocol', value_name='count')


def hour_delta(d):
    if d.empty:
        return None
    tmax = d['timestamp'].max()
    h1, h2 = tmax - pd.Timedelta(hours=1), tmax - pd.Timedelta(hours=2)
    cur = int((d['timestamp'] > h1).sum())
    prev = int(((d['timestamp'] > h2) & (d['timestamp'] <= h1)).sum())
    return cur - prev


def fmt_remaining(sec):
    if sec <= 0:
        return "만료"
    minutes = int(sec) // 60
    days, rem = divmod(minutes, 1440)
    hours, mins = divmod(rem, 60)
    if days:
        return f"{days}일 {hours}시간"
    if hours:
        return f"{hours}시간 {mins}분"
    return f"{mins}분"


@st.cache_data(ttl=30, show_spinner=False, max_entries=3)
def load_blocks(refresh_bucket=0):
    """[모순 수정]
    - 기존: 대시보드가 화면 조회 중에 UPDATE released=1 을 실행 -> iptables 는 그대로인데 DB만 '해제됨'이 되는
      역할 충돌. 이제 대시보드는 읽기 전용이고, 만료 해제(iptables + DB)는 soar_receiver.py 가 60초마다 전담.
    - 기존: 최근 2000건만 읽은 뒤 회차를 계산 -> 오래된 이력이 잘려 재범 회차가 실제보다 작게 표시됨.
      이제 전체 이력 기준 회차(offense_num)를 DB에서 계산."""
    conn = None
    cols = ['ip', 'blocked_ts', 'expires_ts', 'method', 'score', 'summary', 'reason', 'released', 'released_ts', 'offense_num', 'mitre']
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        cursor = conn.cursor(dictionary=True)
        try:
            cursor.execute("""
                SELECT * FROM (
                    SELECT g.*,
                           ROW_NUMBER() OVER (PARTITION BY ip ORDER BY blocked_ts, id) AS offense_num
                    FROM guard_blocks g
                ) t ORDER BY blocked_ts DESC LIMIT 2000
            """)
            rows = cursor.fetchall()
        except mysql.connector.Error as e:
            if getattr(e, 'errno', None) == 1146:
                raise
            # MySQL 5.7 (윈도 함수 미지원) 대비: 회차는 경량 쿼리로 따로 계산
            cursor.execute("SELECT * FROM guard_blocks ORDER BY blocked_ts DESC LIMIT 2000")
            rows = cursor.fetchall()
            cursor.execute("SELECT id, ip FROM guard_blocks ORDER BY blocked_ts, id")
            counter, num = {}, {}
            for r in cursor.fetchall():
                counter[r['ip']] = counter.get(r['ip'], 0) + 1
                num[r['id']] = counter[r['ip']]
            for r in rows:
                r['offense_num'] = num.get(r['id'], 1)
        cursor.close()
        if not rows:
            return pd.DataFrame(columns=cols), 'ok'
        df = pd.DataFrame(rows)
        if 'mitre' not in df.columns:      # SOAR 재시작 전(컬럼 추가 전)에도 동작
            df['mitre'] = None
        df['reason'] = df['reason'].astype(str).str.slice(0, 1000)
        return df[cols], 'ok'
    except mysql.connector.Error as e:
        if getattr(e, 'errno', None) == 1146:
            return pd.DataFrame(), 'no_table'
        return pd.DataFrame(), f'error: {e}'
    except Exception as e:
        return pd.DataFrame(), f'error: {e}'
    finally:
        if conn is not None and conn.is_connected():
            conn.close()


def fmt_ttl_badge(hours, offense_cnt):
    days = round(hours / 24, 1)
    day_str = f"{int(days)}일" if days == int(days) else f"{days}일"
    if offense_cnt >= 2:
        mult = max(1, round(hours / 24))  # [수정] 90일 상한에 걸려도 실제 배수가 표시되도록 시간 기준으로 계산
        return f"{hours}h ({day_str} · {mult}배)"
    return f"{hours}h ({day_str})"


def extract_past_period_bounds(selected_file, df_events):
    """선택한 과거 로그 파일명(cowrie.json.YYYY-MM-DD, UTC 날짜) 기준 기간의 시작/종료 Unix Timestamp 와 라벨"""
    if selected_file:
        base = os.path.basename(selected_file)
        m = re.search(r'(\d{4}-\d{2}-\d{2})', base)
        if m:
            d_str = m.group(1)
            start_dt = pd.Timestamp(f"{d_str} 00:00:00", tz='UTC')
            end_dt = pd.Timestamp(f"{d_str} 23:59:59", tz='UTC')
            label = (f"{start_dt.tz_convert(KST):%Y-%m-%d %H:%M} ~ {end_dt.tz_convert(KST):%m-%d %H:%M} KST")
            return int(start_dt.timestamp()), int(end_dt.timestamp()), label

    if df_events is not None and not df_events.empty:
        min_ts = df_events['timestamp'].min().tz_localize(KST)
        max_ts = df_events['timestamp'].max().tz_localize(KST)
        label = f"{min_ts.strftime('%Y-%m-%d %H:%M')} ~ {max_ts.strftime('%m-%d %H:%M')} KST"
        return int(min_ts.timestamp()), int(max_ts.timestamp()), label

    return None, None, None


def prepare_blocks(df, is_live=True, period_start_ts=None, period_end_ts=None):
    """[모순 수정] 기존에는 화면에서 TTL 을 '보정 계산'해 표시하고, 상태는 DB 원래 만료시각으로 판정해서
    '차단 중'인데 남은 시간이 다르거나, 화면의 해제 예정 시각과 실제 iptables 해제 시각이 어긋날 수 있었음.
    TTL 보정은 soar_receiver.py 가 시작 시 DB 자체를 고치므로, 대시보드는 DB 값을 그대로 신뢰해 표시."""
    cols = ['status', 'src_ip', 'offense_count', 'ttl_badge', 'method', 'mitre', 'summary', 'score', 'blocked_at', 'expires_at', 'remaining', 'reason', 'in_period_new']
    if df.empty:
        return pd.DataFrame(columns=cols)
    now = time.time()

    d = df.copy()
    d['b'] = pd.to_numeric(d['blocked_ts'], errors='coerce').fillna(0).astype('int64')
    d['e'] = pd.to_numeric(d['expires_ts'], errors='coerce').fillna(0).astype('int64')
    d['rel'] = pd.to_numeric(d['released'], errors='coerce').fillna(0).astype(int) == 1
    d['rts'] = pd.to_numeric(d['released_ts'], errors='coerce')
    d['offense_num'] = pd.to_numeric(d['offense_num'], errors='coerce').fillna(1).astype(int)
    d['ttl_h'] = ((d['e'] - d['b']) / 3600.0).round().clip(lower=1).astype(int)
    # 실제로 차단이 끝난 시각: 수동/조기 해제면 released_ts, 아니면 expires_ts
    d['end'] = d['rts'].where(d['rel'] & d['rts'].notna() & (d['rts'] >= d['b']), d['e'])

    if not is_live and period_start_ts is not None and period_end_ts is not None:
        d = d[(d['b'] <= period_end_ts) & (d['end'] >= period_start_ts)]
    d = d.sort_values('b', ascending=False)
    if d.empty:
        return pd.DataFrame(columns=cols)

    def to_kst(series):
        return pd.to_datetime(series, unit='s', utc=True).dt.tz_convert(KST).dt.tz_localize(None)

    if is_live:
        active = (~d['rel']) & (d['e'] > now)
        status = ['차단 중' if a else '해제됨' for a in active]
        remaining = [fmt_remaining(e - now) if a else '해제 완료' for a, e in zip(active, d['e'])]
        in_period_new = [True] * len(d)
    else:
        ref_start = period_start_ts if period_start_ts is not None else 0
        ref_end = period_end_ts if period_end_ts is not None else now
        status, remaining, in_period_new = [], [], []
        for b, e, end in zip(d['b'], d['e'], d['end']):
            is_new = ref_start <= b <= ref_end
            in_period_new.append(is_new)
            if end <= ref_end:
                status.append('기간 내 해제' if is_new else '해제됨')
                remaining.append('기간 내 만료')
            else:
                status.append('당시 차단' if is_new else '차단 유지')
                remaining.append(fmt_remaining(e - ref_end))

    out = pd.DataFrame({
        'status': status,
        'src_ip': d['ip'].astype(str).values,
        'offense_count': [f"{n}회차" for n in d['offense_num']],
        'ttl_badge': [fmt_ttl_badge(h, n) for h, n in zip(d['ttl_h'], d['offense_num'])],
        'method': d['method'].fillna('-').astype(str).values,
        'summary': d['summary'].fillna('').astype(str).values,
        'score': pd.to_numeric(d['score'], errors='coerce').where((d['b'] >= RULE_V2_SINCE)
                                                                 & (pd.to_numeric(d['score'], errors='coerce') <= 10)).values,
        'blocked_at': to_kst(d['b']).values,
        'expires_at': to_kst(d['e']).values,
        'remaining': remaining,
        'reason': d['reason'].fillna('').astype(str).values,
        'in_period_new': in_period_new,
        'mitre': d['mitre'].fillna('-').astype(str).values if 'mitre' in d.columns else '-',
    })
    return out[cols]


# ==========================================
# 3. 외부 API (AI 분석 / 위치 조회)
# ==========================================
@st.cache_resource
def _ollama_session():
    return requests.Session()   # keep-alive 로 ngrok TLS 연결 재사용


@st.cache_data(ttl=1800, show_spinner=False, max_entries=50)
def _ai_generate(prompt):
    """성공한 응답만 30분 캐시 (실패는 예외라 캐시되지 않음 -> Ollama 복구 후 바로 재시도 가능)"""
    headers = {
        "Content-Type": "application/json",
        "ngrok-skip-browser-warning": "true",
        "User-Agent": "HoneyGuard-Dashboard/1.0"
    }
    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "keep_alive": "30m",
        "options": {"temperature": 0.1, "num_predict": 90, "num_ctx": 1024}
    }
    res = _ollama_session().post(f"{OLLAMA_BASE_URL}/api/generate", headers=headers, json=payload, timeout=90)
    if res.status_code != 200:
        raise RuntimeError(f"HTTP {res.status_code}")
    ans = res.json().get("response", "").strip()
    if not ans:
        raise RuntimeError("빈 응답")
    return ans


def analyze_with_ai(data_text, analysis_type="command"):
    """반환: (성공 여부, 결과 문자열)"""
    if not data_text:
        return False, "분석할 데이터가 없습니다."
    trimmed_text = str(data_text).strip()[:500]
    if analysis_type == "command":
        prompt = (f"Analyze these attacker shell commands:\n{trimmed_text}\n\n"
                  "In 2 concise English sentences, state the attacker's intent and 1 mitigation action.")
    else:
        prompt = (f"Analyze this brute-force log summary:\n{trimmed_text}\n\n"
                  "In 2 concise English sentences, state the severity and 1 firewall mitigation.")
    try:
        return True, _ai_generate(prompt)
    except Exception as e:
        return False, (f"노트북 LLM(Ollama) 연결 실패: {str(e)[:120]}\n"
                       "이 분석 버튼은 노트북 Ollama + ngrok 을 켜야 동작합니다. (자동 차단은 서버의 2차 AI 가 계속 수행)")


def show_ai_result(state_key):
    """[보안·UX] AI 결과를 세션에 보관해 다른 버튼을 눌러도 사라지지 않게 하고,
    공격자 명령어가 섞인 LLM 출력은 마크다운(링크·이미지)으로 렌더링하지 않고 일반 텍스트로만 표시"""
    res = st.session_state.get(state_key)
    if not res:
        return
    ok, text = res
    with st.container(border=True):
        st.caption("AI 분석 결과 (노트북 LLM, Llama 3.2)" if ok else "AI 분석 실패")
        st.text(text)


@st.cache_data(ttl=15, show_spinner=False)
def load_soar_status():
    """같은 서버에서 도는 SOAR 엔진(soar_receiver.py)의 내부 상태. 실패하면 None (엔진 중지 상태)"""
    try:
        r = requests.get(SOAR_STATUS_URL, timeout=2)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None


def release_block_now(ip):
    """관리자 수동 해제: DB를 해제 상태로 바꾸면 soar_receiver.py 가 60초 안에 iptables 규칙을 제거"""
    conn = None
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        cur = conn.cursor()
        now_ts = int(time.time())
        cur.execute("UPDATE guard_blocks SET released = 1, released_ts = %s "
                    "WHERE ip = %s AND released = 0", (now_ts, ip))
        conn.commit()
        n = cur.rowcount
        cur.close()
        return n
    except Exception:
        return -1
    finally:
        if conn is not None and conn.is_connected():
            conn.close()


@st.cache_resource
def geo_store():
    return OrderedDict()   # [수정] 크기 제한 (무한 증가 방지, 최대 3000개)


def _is_public_ip(ip):
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_reserved or a.is_link_local or a.is_multicast)


def get_geo_data(ips):
    store = geo_store()
    headers = {'User-Agent': 'Mozilla/5.0'}
    target_ips, missing_ips = [], []

    for ip in ips:
        ip = str(ip)
        if not _is_public_ip(ip):   # [버그 수정] 기존 '172.' 접두사는 172.217.x 같은 공인 IP까지 제외했음
            continue
        target_ips.append(ip)
        if ip not in store:
            missing_ips.append(ip)

    if missing_ips:
        try:
            res = requests.post(
                "http://ip-api.com/batch?fields=status,query,country,city,lat,lon,isp",
                json=missing_ips[:100],
                headers=headers,
                timeout=3
            ).json()
            if isinstance(res, list):
                for item in res:
                    if item.get('status') == 'success':
                        q_ip = item.get('query')
                        while len(store) >= 3000:
                            store.popitem(last=False)
                        store[q_ip] = {
                            'ip': q_ip,
                            'lat': item['lat'],
                            'lon': item['lon'],
                            'country': item.get('country', ''),
                            'city': item.get('city', ''),
                            'isp': item.get('isp', '')
                        }
        except Exception:
            pass

    rows = [store[ip] for ip in target_ips if ip in store]
    return pd.DataFrame(rows)


# ==========================================
# 4. 렌더링 헬퍼
# ==========================================
APP_CSS = """
<style>
[data-testid="stSidebar"], [data-testid="stSidebarCollapsedControl"], [data-testid="collapsedControl"] { display: none !important; }
[data-testid="stHeader"] { background: transparent; }
.stApp { background: radial-gradient(1200px 500px at 85% -10%, rgba(34,211,238,.07), transparent 60%), #0B1220; }
.block-container { padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1600px; }

/* 헤더 */
.brand { display: flex; align-items: center; gap: .7rem; }
.brand-mark { width: 38px; height: 38px; border-radius: 10px; display: grid; place-items: center;
              background: linear-gradient(135deg, #22D3EE, #2563EB); box-shadow: 0 0 18px rgba(34,211,238,.35); }
.app-title { font-size: 1.45rem; font-weight: 800; letter-spacing: -0.02em; line-height: 1.15; margin: 0; color: #F1F5F9; }
.app-sub { color: #94A3B8; font-size: .8rem; margin-top: .15rem; }
.login-title { text-align: center; margin-top: 15vh; font-size: 1.85rem; }
.login-sub { text-align: center; margin-bottom: 3rem; }

/* 상태 칩 */
.chip-row { display: flex; gap: .4rem; flex-wrap: wrap; margin: .8rem 0 .9rem 0; }
.chip { padding: .22rem .7rem; border-radius: 999px; font-size: .76rem; color: #CBD5E1;
        border: 1px solid #1E2A44; background: rgba(17,26,46,.85); }
.chip b { font-weight: 700; color: #F1F5F9; }
.dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; margin-right: .4rem; background: #64748B; vertical-align: 1px; }
.dot.on { background: #10B981; box-shadow: 0 0 8px #10B981; }
.warn-chip { border-color: rgba(244,63,94,.55) !important; background: rgba(244,63,94,.12) !important; }
.warn-chip .dot { background: #F43F5E; box-shadow: 0 0 8px #F43F5E; }

/* 카드(컨테이너) */
[data-testid="stVerticalBlockBorderWrapper"] { background: rgba(17,26,46,.72); border-color: #1E2A44 !important;
                                              border-radius: 14px !important; }
.sec-title { font-size: 1rem; font-weight: 700; letter-spacing: -0.01em; margin: .1rem 0 .1rem 0; color: #F1F5F9; }
.sec-title::before { content: ""; display: inline-block; width: 3px; height: .95em; background: #22D3EE;
                     border-radius: 2px; margin-right: .5rem; vertical-align: -2px; }
.sec-cap { color: #94A3B8; font-size: .78rem; margin-bottom: .6rem; }

/* KPI */
[data-testid="stMetric"] { background: linear-gradient(180deg, rgba(30,42,68,.55), rgba(17,26,46,.55));
                           border-radius: 14px; }
[data-testid="stMetricValue"] { font-size: 1.85rem; font-weight: 800; letter-spacing: -0.02em; color: #F8FAFC;
                                font-variant-numeric: tabular-nums; }
[data-testid="stMetricLabel"] { color: #94A3B8; }
.kpi-danger [data-testid="stMetricValue"] { color: #F43F5E; }


/* 표 */
[data-testid="stDataFrame"] { border: 1px solid #1E2A44; border-radius: 10px; }

.tagbox { background: rgba(11,18,32,.6); border: 1px solid #1E2A44;
          padding: 20px; border-radius: 12px; text-align: center; line-height: 2.0; min-height: 220px; }
.mini-row { display: flex; justify-content: space-between; align-items: center; padding: .55rem .2rem;
            border-bottom: 1px solid #1E2A44; font-size: .84rem; }
.mini-row:last-child { border-bottom: 0; }
.mini-ip { font-family: ui-monospace, Menlo, Consolas, monospace; color: #F8FAFC; font-weight: 600; }
.mini-sub { color: #94A3B8; font-size: .74rem; }
.badge { padding: .1rem .5rem; border-radius: 6px; font-size: .72rem; font-weight: 700; white-space: nowrap; }
.badge-red { background: rgba(244,63,94,.15); color: #FB7185; border: 1px solid rgba(244,63,94,.35); }
.badge-amber { background: rgba(245,158,11,.15); color: #FBBF24; border: 1px solid rgba(245,158,11,.35); }
</style>
"""

def section(title, caption=""):
    cap = f'<div class="sec-cap">{html.escape(caption)}</div>' if caption else ''
    st.markdown(f'<div class="sec-title">{html.escape(title)}</div>{cap}', unsafe_allow_html=True)

def chip(label, value, live=None):
    dot = ''
    if live is not None:
        dot = f'<span class="dot {"on" if live else ""}"></span>'
    return f'<span class="chip">{dot}{html.escape(label)} <b>{html.escape(value)}</b></span>'

def style_fig(fig, height=320):
    fig.update_layout(height=height, margin=dict(t=24, b=10, l=10, r=10),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(color=C_MUTED, size=12), hoverlabel=dict(bgcolor=C_CARD, bordercolor=C_LINE),
                      legend_title_text="프로토콜", legend=dict(orientation="h", y=1.12, x=0, font=dict(color=C_TEXT)))
    fig.update_xaxes(gridcolor=C_LINE, zerolinecolor=C_LINE, linecolor=C_LINE)
    fig.update_yaxes(gridcolor=C_LINE, zerolinecolor=C_LINE, linecolor=C_LINE)
    return fig

def render_echarts_map(df_geo):
    TARGET_LON, TARGET_LAT = 126.7052, 37.4563
    lines_data, scatter_data = [], []
    for _, row in df_geo.iterrows():
        lines_data.append({"coords": [[row['lon'], row['lat']], [TARGET_LON, TARGET_LAT]]})
        label = f"{row['ip']} ({row.get('country', '')}) - {int(row.get('count', 1))}건"
        scatter_data.append({"name": label, "value": [row['lon'], row['lat'], 1]})
    scatter_data.append({"name": "HoneyPot Server (KR)", "value": [TARGET_LON, TARGET_LAT, 1], "itemStyle": {"color": "#22D3EE"}})

    # [보안] 외부 API(국가명 등) 문자열이 </script> 로 스크립트를 깨지 못하도록 이스케이프
    lines_json = json.dumps(lines_data).replace('</', '<\\/')
    scatter_json = json.dumps(scatter_data).replace('</', '<\\/')

    html_code = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <script src="https://cdn.jsdelivr.net/npm/echarts@5.5.0/dist/echarts.min.js"></script>
        <script src="https://fastly.jsdelivr.net/npm/echarts@4.9.0/map/js/world.js"></script>
    </head>
    <body style="margin: 0; padding: 0; background-color: transparent;">
        <div id="main" style="width: 100%; height: 390px;"></div>
        <script>
            var chart = echarts.init(document.getElementById('main'), 'dark');
            var option = {{
                backgroundColor: 'transparent',
                geo: {{ map: 'world', roam: true, zoom: 1.5, center: [{TARGET_LON}, {TARGET_LAT}], itemStyle: {{ areaColor: '#16213A', borderColor: '#2A3A5E' }}, emphasis: {{ itemStyle: {{ areaColor: '#1E2E50' }} }} }},
                tooltip: {{ trigger: 'item', formatter: function (params) {{ return params.seriesType === 'effectScatter' ? params.data.name : ''; }} }},
                series: [
                    {{ type: 'lines', zlevel: 1, effect: {{ show: true, period: 4, trailLength: 0.6, color: '#F43F5E', symbolSize: 4 }}, lineStyle: {{ color: '#F43F5E', width: 1, opacity: 0.3, curveness: 0.3 }}, data: {lines_json} }},
                    {{ type: 'effectScatter', coordinateSystem: 'geo', zlevel: 2, rippleEffect: {{ brushType: 'stroke', scale: 4 }}, symbolSize: 6, itemStyle: {{ color: '#F43F5E' }}, data: {scatter_json} }}
                ]
            }};
            chart.setOption(option);
        </script>
    </body>
    </html>
    """
    components.html(html_code, height=395)

def render_tag_cloud(df, text_col, color_rgb="0, 255, 204"):
    if df.empty:
        return
    max_cnt = df['count'].max()
    min_cnt = df['count'].min()
    tags_html = '<div class="tagbox">'
    for _, row in df.iterrows():
        text = html.escape(str(row[text_col]))
        cnt = row['count']
        size = 20 if max_cnt == min_cnt else 14 + 22 * ((cnt - min_cnt) / (max_cnt - min_cnt))
        opacity = 1.0 if max_cnt == min_cnt else 0.5 + 0.5 * ((cnt - min_cnt) / (max_cnt - min_cnt))
        tags_html += f'<span style="font-size: {size}px; color: rgba({color_rgb}, {opacity}); padding: 0 10px; font-weight: bold;" title="{cnt}회 시도됨">{text}</span>'
    tags_html += '</div>'
    st.markdown(tags_html, unsafe_allow_html=True)

def selectable_table(name, df, column_config=None, height=330, source_df=None):
    key = f"tbl_{name}_{st.session_state[f'tbl_ver_{name}']}"
    ev = st.dataframe(df, key=key, on_select="rerun", selection_mode="single-row",
                      hide_index=True, height=height, width='stretch', column_config=column_config)
    rows = ev.selection.rows
    if rows:
        target = source_df if source_df is not None else df
        return name, target.iloc[rows[0]]
    return None

def render_compare_top(df_cmp, col, n=10):
    d = df_cmp[df_cmp['event'].isin(AUTH_EVENTS)]
    d = d[d[col].notna() & (d[col].astype(str) != '')].copy()
    if d.empty:
        st.info("데이터가 없습니다.")
        return
    d[col] = d[col].astype(str)
    top = d[col].value_counts().head(n).index.tolist()
    g = d[d[col].isin(top)].groupby([col, 'protocol']).size().reset_index(name='count')
    fig = px.bar(g, x='count', y=col, color='protocol', orientation='h', barmode='group',
                 color_discrete_map=PROTO_COLORS, category_orders={col: top})
    fig.update_yaxes(autorange='reversed', title=None)
    fig.update_xaxes(title="시도 횟수")
    st.plotly_chart(style_fig(fig, 380), width='stretch')

def render_protocol_compare(df_all):
    df_cmp = df_all[df_all['protocol'].isin(['SSH', 'Telnet'])]
    if df_cmp.empty:
        st.info("SSH / Telnet 비교에 사용할 데이터가 없습니다.")
        return

    cmp_tab = st.segmented_control(
        "비교 탭", ["개요", "시간대 추이", "계정 · 비밀번호 Top 10"],
        default="개요", key="cmp_tab_sel", label_visibility="collapsed"
    ) or "개요"

    if cmp_tab == "개요":
        cols = st.columns(2)
        for c, proto in zip(cols, ['SSH', 'Telnet']):
            d = df_cmp[df_cmp['protocol'] == proto]
            with c:
                with st.container(border=True):
                    st.markdown(f"**{proto}**  ·  포트 {'22' if proto == 'SSH' else '23'}")
                    m1, m2, m3, m4 = st.columns(4)
                    m1.metric("전체 이벤트", f"{len(d):,}")
                    m2.metric("로그인 실패", f"{(d['event'] == 'login_failed').sum():,}")
                    m3.metric("명령어 실행", f"{(d['event'] == 'command').sum():,}")
                    m4.metric("고유 IP", f"{d['src_ip'].nunique():,}")
        c1, c2 = st.columns([1.7, 1])
        with c1:
            g = df_cmp.groupby(['event', 'protocol']).size().reset_index(name='count')
            g['event'] = g['event'].map(EVENT_LABELS)
            fig = px.bar(g, x='event', y='count', color='protocol', barmode='group',
                         color_discrete_map=PROTO_COLORS, text_auto=True,
                         category_orders={'event': list(EVENT_LABELS.values())})
            fig.update_xaxes(title=None)
            fig.update_yaxes(title="건수")
            st.plotly_chart(style_fig(fig), width='stretch')
        with c2:
            share = df_cmp['protocol'].value_counts().reset_index()
            share.columns = ['protocol', 'count']
            fig = px.pie(share, values='count', names='protocol', hole=0.55,
                         color='protocol', color_discrete_map=PROTO_COLORS)
            fig.update_traces(textposition='inside', textinfo='percent+label')
            fig.update_layout(showlegend=False)
            st.plotly_chart(style_fig(fig), width='stretch')

    elif cmp_tab == "시간대 추이":
        unit = st.segmented_control("집계 단위", list(FREQ_MAP.keys()), default="10분",
                                    key="cmp_unit", label_visibility="collapsed") or "10분"
        trend = trend_frame(df_cmp, FREQ_MAP[unit])
        if trend.empty:
            st.info("데이터가 없습니다.")
        else:
            fig = px.line(trend, x='bucket', y='count', color='protocol', color_discrete_map=PROTO_COLORS)
            fig.update_xaxes(title=None)
            fig.update_yaxes(title="공격 건수")
            st.plotly_chart(style_fig(fig, 360), width='stretch')

    elif cmp_tab == "계정 · 비밀번호 Top 10":
        c_u, c_p = st.columns(2)
        with c_u:
            st.caption("계정명 Top 10")
            render_compare_top(df_cmp, 'username')
        with c_p:
            st.caption("비밀번호 Top 10")
            render_compare_top(df_cmp, 'password')

# ==========================================
# 5. 공격자 상세 모달
# ==========================================
@st.dialog("공격자 상세 분석", width="large")
def ip_detail_dialog(ip, df, focus_cmd=None, block_info=None):
    d = df[df['src_ip'] == ip]
    geo = get_geo_data([ip])

    st.markdown(f"### {ip}")
    if not geo.empty:
        g = geo.iloc[0]
        place = ", ".join([x for x in [g['city'], g['country']] if x])
        st.caption(f"{place}  ·  {g['isp']}" if g['isp'] else place)
    else:
        st.caption("위치 정보를 조회할 수 없거나 내부(사설) IP입니다.")

    protos = ", ".join(sorted(d['protocol'].dropna().unique())) or "-"
    first_seen = d['timestamp'].min().strftime('%Y-%m-%d %H:%M:%S') if not d.empty else "-"
    last_seen = d['timestamp'].max().strftime('%Y-%m-%d %H:%M:%S') if not d.empty else "-"
    st.markdown(
        f'<div class="chip-row">{chip("프로토콜", protos)}{chip("최초 관측", first_seen)}{chip("마지막 관측", last_seen)}</div>',
        unsafe_allow_html=True)

    if block_info:
        with st.container(border=True):
            st.markdown(f"**{block_info['status']}**  ·  누적 **{block_info.get('offense_count', '1회차')}** ({block_info.get('ttl_badge', '24h')})  ·  {block_info['method']}  ·  ATT&CK 단계 {'-' if pd.isna(block_info['score']) else int(block_info['score'])}")
            st.text(block_info['summary'] or '-')   # [보안] AI 사유가 섞인 문자열은 마크다운 렌더링 안 함
            if block_info.get('mitre') and block_info['mitre'] != '-':
                links = [f"[{t}]({attack_url(t)})" for t in str(block_info['mitre']).split(', ') if t]
                st.markdown("MITRE ATT&CK: " + " · ".join(links))
            st.caption(f"차단 {block_info['blocked_at']}  ·  해제 예정 {block_info['expires_at']}"
                       f"  ·  남은 시간 {block_info['remaining']}")
            if block_info.get('reason'):
                with st.expander("판정 근거 상세"):
                    st.text(block_info['reason'])
            if block_info.get('status') == '차단 중':
                with st.expander("관리자 조치: 수동 차단 해제"):
                    st.caption("오탐(정상 사용자 차단)일 때 사용합니다. DB를 해제 상태로 바꾸면 SOAR 엔진이 1분 안에 iptables 규칙을 제거합니다. "
                               "해제 이력은 남으므로 다시 공격하면 재범 가중 처벌이 적용됩니다.")
                    confirm = st.checkbox(f"{ip} 차단을 해제합니다.", key=f"rel_chk_{ip}")
                    if st.button("수동 해제 실행", key=f"rel_btn_{ip}", type="primary", disabled=not confirm):
                        n = release_block_now(ip)
                        if n > 0:
                            load_blocks.clear()
                            st.success(f"{ip} 해제 요청 완료 ({n}건). 1분 안에 방화벽에서 제거됩니다.")
                        elif n == 0:
                            st.info("이미 해제된 IP입니다.")
                        else:
                            st.error("DB 연결 오류로 해제하지 못했습니다.")
    if d.empty:
        st.caption("현재 선택한 데이터 범위에는 이 IP의 로그가 없습니다. (메뉴에서 데이터 소스를 바꿔 보세요)")

    if focus_cmd:
        st.caption("선택한 명령어")
        st.code(str(focus_cmd), language="bash")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("전체 이벤트", f"{len(d):,}")
    m2.metric("로그인 실패", f"{(d['event'] == 'login_failed').sum():,}")
    m3.metric("로그인 성공", f"{(d['event'] == 'login_success').sum():,}")
    m4.metric("명령어 실행", f"{(d['event'] == 'command').sum():,}")

    t_cred, t_cmd, t_ai = st.tabs(["시도한 계정", "실행한 명령어", "AI 분석"])

    with t_cred:
        a, b = st.columns(2)
        u = build_counts(d, 'username')
        p = build_counts(d, 'password')
        with a:
            st.caption("계정명 Top 10")
            if u.empty:
                st.info("기록이 없습니다.")
            else:
                st.dataframe(u.head(10).rename(columns={'username': '계정명', 'count': '횟수'}),
                             hide_index=True, width='stretch')
        with b:
            st.caption("비밀번호 Top 10")
            if p.empty:
                st.info("기록이 없습니다.")
            else:
                st.dataframe(p.head(10).rename(columns={'password': '비밀번호', 'count': '횟수'}),
                             hide_index=True, width='stretch')

    cmds = d[d['event'] == 'command'].sort_values('timestamp', ascending=False)
    with t_cmd:
        if cmds.empty:
            st.info("실행된 명령어가 없습니다.")
        else:
            cmd_tbl = cmds.head(50)[['timestamp', 'protocol', 'input']].copy()
            cmd_tbl['mitre'] = cmd_tbl['input'].map(lambda c: ', '.join(mitre_ids(c)) or '-')
            st.dataframe(cmd_tbl.rename(
                columns={'timestamp': '시각', 'protocol': '프로토콜', 'input': '명령어', 'mitre': 'MITRE ATT&CK'}),
                hide_index=True, width='stretch', height=280)

    with t_ai:
        c1, c2 = st.columns(2)
        ai_key = f"ai_dlg_{ip}"
        if not cmds.empty:
            if c1.button("명령어 의도 분석", key="ai_cmd_btn"):
                with st.spinner("AI 분석 중... (최대 90초)"):
                    st.session_state[ai_key] = analyze_with_ai("\n".join(cmds.head(8)['input'].astype(str).tolist()), "command")
        fails = d[d['event'] == 'login_failed']
        if not fails.empty:
            if c2.button("대응 방안 제안", key="ai_bot_btn"):
                top_users = build_counts(fails, 'username')
                users = top_users.head(5)['username'].astype(str).tolist() if not top_users.empty else ['-']
                summary = f"{ip}: {len(fails)} failed login attempts. Top usernames: {', '.join(users)}"
                with st.spinner("AI 분석 중... (최대 90초)"):
                    st.session_state[ai_key] = analyze_with_ai(summary, "bot")
        if cmds.empty and fails.empty:
            st.info("분석할 데이터가 없습니다.")
        show_ai_result(ai_key)


# ==========================================
# 6. 페이지 구성 & [추가] 로그인 뷰
# ==========================================
st.set_page_config(page_title="Honeypot Security Monitor", layout="wide", initial_sidebar_state="collapsed")
st.markdown(APP_CSS, unsafe_allow_html=True)

# ---- 로그인 체크 ----
@st.cache_resource
def login_guard():
    """프로세스 전체에서 공유하는 로그인 실패 기록 (브라우저 새로고침/새 세션으로 우회 불가)"""
    return {"fails": 0, "locked_until": 0.0}


if not ADMIN_PASS:
    st.error("ADMIN_PASS 가 설정되지 않았습니다. 서버의 ~/.honeyguard.env 에 ADMIN_USER / ADMIN_PASS 를 추가한 뒤 다시 실행하세요.")
    st.stop()

if 'authenticated' not in st.session_state:
    st.session_state['authenticated'] = False

# 장시간 미사용 세션 자동 로그아웃
if st.session_state['authenticated'] and time.time() - st.session_state.get('last_active', 0) > SESSION_IDLE_SEC:
    st.session_state['authenticated'] = False
    st.session_state['logout_reason'] = "장시간 사용하지 않아 자동 로그아웃되었습니다."

if not st.session_state['authenticated']:
    st.markdown('<div class="app-title login-title">Honeypot Security Monitor</div>', unsafe_allow_html=True)
    st.markdown('<div class="app-sub login-sub">관리자 로그인이 필요합니다.</div>', unsafe_allow_html=True)

    guard = login_guard()
    col1, col2, col3 = st.columns([1.2, 1, 1.2])
    with col2:
        if st.session_state.get('logout_reason'):
            st.info(st.session_state.pop('logout_reason'))
        locked_left = int(guard["locked_until"] - time.time())
        with st.form("login_form"):
            user = st.text_input("아이디 (Admin ID)")
            pwd = st.text_input("비밀번호 (Password)", type="password")
            submitted = st.form_submit_button("로그인", width='stretch', disabled=locked_left > 0)
            if locked_left > 0:
                st.error(f"로그인 실패가 반복되어 {locked_left // 60 + 1}분간 잠겼습니다.")
            elif submitted:
                # [보안] 타이밍 공격에 안전한 비교
                ok = (hmac.compare_digest(user.encode(), ADMIN_USER.encode())
                      & hmac.compare_digest(pwd.encode(), ADMIN_PASS.encode()))
                if ok:
                    guard["fails"] = 0
                    st.session_state['authenticated'] = True
                    st.session_state['last_active'] = time.time()
                    st.rerun()
                else:
                    guard["fails"] += 1
                    time.sleep(1)  # 무차별 대입 속도 저하
                    if guard["fails"] >= LOGIN_MAX_FAILS:
                        guard["fails"] = 0
                        guard["locked_until"] = time.time() + LOGIN_LOCK_SEC
                        st.error("로그인 실패가 반복되어 5분간 잠깁니다.")
                    else:
                        st.error(f"아이디 또는 비밀번호가 일치하지 않습니다. ({guard['fails']}/{LOGIN_MAX_FAILS})")
    st.stop()

st.session_state['last_active'] = time.time()


# ---- (이하 기존 대시보드 로직 - 로그인 성공 시에만 실행됨) ----
for _n in ['cmd', 'bot', 'ips', 'blk']:
    st.session_state.setdefault(f"tbl_ver_{_n}", 0)

# ---- 헤더 + 메뉴(팝오버) + 로그아웃 ----
head_l, head_r = st.columns([6, 1.8], vertical_alignment="center")
with head_l:
    st.markdown(
        '<div class="brand"><div class="brand-mark"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" '
        'stroke="#0B1220" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 4 5v6c0 5 3.4 '
        '9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3z"/><path d="m9 12 2 2 4-4"/></svg></div><div>'
        '<div class="app-title">HoneyGuard SOC</div>'
        '<div class="app-sub">Multi-Cloud (Oracle → AWS) 위협 관제 · AI 자동 대응  ·  SSH (22) / Telnet (23)</div>'
        '</div></div>',
        unsafe_allow_html=True)

with head_r:
    # 우측 상단 메뉴 쪼개기 (팝오버 / 로그아웃 버튼)
    pop_col, logout_col = st.columns([1, 1])
    with pop_col:
        with st.popover("데이터 · 필터", icon=":material/tune:"):
            st.markdown("**데이터 소스**")
            mode = st.radio("데이터 소스", [MODE_LIVE, MODE_PAST], key="mode", label_visibility="collapsed")
            is_live = (mode == MODE_LIVE)

            selected_file = None
            if not is_live:
                log_files = list_log_files()
                if log_files:
                    selected_file = st.selectbox("과거 로그 파일", log_files, format_func=format_log_file, key="log_file")
                    st.caption(f"{len(log_files)}개의 로그 파일을 찾았습니다.")
                else:
                    st.warning(f"{LOG_DIR} 경로에 로그 파일이 없습니다.")

            st.markdown("**프로토콜**")
            proto_filter = st.segmented_control("프로토콜", ["전체", "SSH", "Telnet"], default="전체",
                                                key="proto", label_visibility="collapsed") or "전체"

            st.markdown("**갱신**")
            auto_refresh = st.toggle("자동 갱신", value=False, disabled=not is_live, key="auto_refresh",
                                     help="실시간 DB 모드에서만 사용할 수 있습니다.")
            refresh_sec = st.segmented_control("갱신 주기", [15, 30, 60], default=30, key="refresh_sec",
                                               format_func=lambda v: f"{v}초", disabled=not auto_refresh) or 30
            if st.button("지금 새로고침", key="clear_cache", icon=":material/refresh:"):
                # [최적화] 전체 캐시 삭제 대신 DB 조회 캐시만 비움 (위치정보·AI 결과·과거 파일 캐시는 유지)
                load_events_db.clear()
                load_blocks.clear()
                load_soar_status.clear()
                st.rerun()
                
    with logout_col:
        if st.button("로그아웃", width='stretch'):
            st.session_state['authenticated'] = False
            st.rerun()

# ---- 데이터 로드 ----
# 자동 갱신 주기마다 캐시 키가 바뀌어 새 데이터를 읽음 (수동 조회 시에는 60초 캐시 유지)
refresh_bucket = int(time.time() // refresh_sec) if (is_live and auto_refresh) else 0
live_truncated = False
if is_live:
    df_all, live_truncated = load_events_db(refresh_bucket)
    source_label = "실시간 DB · 최근 24시간"
elif selected_file:
    df_all = load_events_file(selected_file, os.path.getmtime(selected_file))
    source_label = os.path.basename(selected_file)
else:
    df_all = normalize_events(None)
    source_label = "로그 파일 없음"

df_view = df_all if proto_filter == "전체" else df_all[df_all['protocol'] == proto_filter]

# ---- 상태 칩 ----
chips = [chip("소스", source_label, live=(is_live and auto_refresh)),
         chip("프로토콜", proto_filter)]
if not df_all.empty:
    chips.append(chip("기간", f"{df_all['timestamp'].min():%m-%d %H:%M} ~ {df_all['timestamp'].max():%m-%d %H:%M}"))
chips.append(chip("이벤트", f"{len(df_view):,}건"))
if is_live:
    chips.append(chip("프로토콜 구분", "추정 (sessions.client 기준)"))
chips.append(chip("시간대", "KST (한국시간)"))
soar = load_soar_status()
if soar is None:
    chips.append('<span class="chip warn-chip"><span class="dot"></span>SOAR 엔진 <b>응답 없음</b></span>')
else:
    chips.append(chip("SOAR 엔진", "가동 중", live=True))
    for key, label in (("sensor_ok", "오라클 센서"), ("cowrie_ok", "Cowrie"), ("ai_ok", "2차 AI")):
        state = soar.get(key)
        if state is True:
            chips.append(chip(label, "정상", live=True))
        elif state is False:
            chips.append(f'<span class="chip warn-chip"><span class="dot"></span>{label} <b>장애</b></span>')
    if soar.get('ai_queue'):
        chips.append(chip("AI 검증 대기", f"{int(soar['ai_queue'])}건"))
if live_truncated:
    chips.append(f'<span class="chip warn-chip">조회 상한 도달 <b>최근 {LIVE_AUTH_LIMIT:,}+{LIVE_CMD_LIMIT:,}건만 집계</b></span>')
st.markdown(f'<div class="chip-row">{"".join(chips)}</div>', unsafe_allow_html=True)

if df_all.empty:
    st.info("표시할 데이터가 없습니다. 우측 상단 메뉴에서 데이터 소스를 확인해 주세요.")

# ---- 자동 차단 이력 로드 (실시간 vs 과거 로그 기간 연동) ----
df_blk_raw, blk_status = load_blocks(refresh_bucket)
past_start_ts, past_end_ts, past_period_label = (None, None, None) if is_live else extract_past_period_bounds(selected_file, df_all)
df_blocks = prepare_blocks(df_blk_raw, is_live=is_live, period_start_ts=past_start_ts, period_end_ts=past_end_ts)

# ---- 화면 전환 (선택한 화면만 계산·렌더링 -> 서버/브라우저 부담 감소) ----
PAGES = ["개요", "차단 관리", "공격 분석", "상세 로그"]
_n_active = int((df_blocks['status'] == '차단 중').sum()) if (blk_status == 'ok' and is_live and not df_blocks.empty) else 0
page = st.segmented_control(
    "화면", PAGES, default="개요", key="page", label_visibility="collapsed",
    format_func=lambda p: f"차단 관리  {_n_active}" if (p == "차단 관리" and _n_active) else p) or "개요"

picks = []
ai_ran = False

# ---- MITRE ATT&CK 기법 분포 ----
@st.cache_data(ttl=120, show_spinner=False, max_entries=4)
def mitre_distribution(commands):
    """명령어 목록 -> 기법별 (명령어 수, 공격 IP 수). 같은 명령어는 한 번만 정규식 검사 (봇 반복 명령어 대비)"""
    rows = []
    for cmd, ip in commands:
        rows.append((cmd, ip))
    df = pd.DataFrame(rows, columns=['cmd', 'ip'])
    if df.empty:
        return pd.DataFrame()
    uniq = {c: mitre_ids(c) for c in df['cmd'].unique()}
    df['tid'] = df['cmd'].map(uniq)
    df = df.explode('tid').dropna(subset=['tid'])
    if df.empty:
        return pd.DataFrame()
    g = df.groupby('tid').agg(commands=('cmd', 'size'), ips=('ip', 'nunique')).reset_index()
    g['name'] = g['tid'].map(lambda t: TECHNIQUE_INFO.get(t, ('', ''))[0])
    g['tactic'] = g['tid'].map(lambda t: TECHNIQUE_INFO.get(t, ('', ''))[1])
    g['label'] = g['tid'] + ' ' + g['name']
    return g.sort_values('commands', ascending=False).reset_index(drop=True)


if page == "개요":
    # ---- KPI 카드 ----
    k1, k2, k3, k4, k5, k6 = st.columns(6)
    n_fail = int((df_view['event'] == 'login_failed').sum())
    n_cmd = int((df_view['event'] == 'command').sum())
    n_ssh = int((df_all['protocol'] == 'SSH').sum())
    n_tel = int((df_all['protocol'] == 'Telnet').sum())
    ratio = f"{round(n_ssh * 100 / (n_ssh + n_tel))} : {round(n_tel * 100 / (n_ssh + n_tel))}" if (n_ssh + n_tel) else "-"
    delta_help = "최근 1시간과 그 직전 1시간의 증감입니다. (데이터의 마지막 시각 기준)"
    k1.metric("전체 이벤트", f"{len(df_view):,}", delta=hour_delta(df_view), delta_color="inverse", border=True,
              help="로그인 시도와 명령어 실행을 합친 건수입니다. " + delta_help)
    k2.metric("로그인 실패", f"{n_fail:,}", delta=hour_delta(df_view[df_view['event'] == 'login_failed']),
              delta_color="inverse", border=True, help="무차별 대입(brute-force) 시도의 규모를 보여줍니다. " + delta_help)
    k3.metric("명령어 실행", f"{n_cmd:,}", delta=hour_delta(df_view[df_view['event'] == 'command']),
              delta_color="inverse", border=True, help="로그인에 성공한 공격자가 입력한 명령어 수입니다. " + delta_help)
    k4.metric("고유 공격 IP", f"{df_view['src_ip'].nunique():,}", border=True, help="중복을 제외한 공격자 IP 수입니다.")
    k5.metric("SSH : Telnet", ratio, border=True, help="프로토콜 필터와 무관하게 전체 이벤트 기준 비율(%)입니다.")
    if blk_status == 'ok':
        if is_live:
            k6.metric("차단 중 IP", f"{int((df_blocks['status'] == '차단 중').sum()):,}", border=True,
                      help="SOAR 방어 엔진이 현재 방화벽에서 차단하고 있는 IP 수입니다.")
        else:
            k6.metric("해당 기간 차단 IP", f"{df_blocks['src_ip'].nunique():,}", border=True,
                      help=f"선택한 과거 로그 기간({past_period_label or source_label}) 동안 차단되었거나 차단이 유지된 고유 IP 수입니다.")
    else:
        k6.metric("차단 중 IP" if is_live else "해당 기간 차단 IP", "-", border=True,
                  help="아직 차단 기록이 없거나 차단 목록을 불러오지 못했습니다.")

    st.write("")

    # ---- 추이 그래프 + 지도 ----
    col_trend, col_map = st.columns([1.7, 1])

    with col_trend:
        with st.container(border=True):
            h1, h2 = st.columns([3, 1.4], vertical_alignment="center")
            with h1:
                section("시간대별 공격 추이", "로그인 실패와 명령어 실행을 합산한 건수")
            with h2:
                unit = st.segmented_control("집계 단위", list(FREQ_MAP.keys()), default="10분",
                                            key="trend_unit", label_visibility="collapsed") or "10분"
            trend = trend_frame(df_view, FREQ_MAP[unit])
            if trend.empty:
                st.info("데이터가 부족합니다.")
            else:
                fig = px.area(trend, x='bucket', y='count', color='protocol', color_discrete_map=PROTO_COLORS)
                fig.update_xaxes(title=None)
                fig.update_yaxes(title="공격 건수")
                st.plotly_chart(style_fig(fig, 420), width='stretch')

    with col_map:
        with st.container(border=True):
            section("공격 발원지", "상위 20개 IP 기준")
            top20 = build_top_ips(df_view, 20)
            df_geo = pd.DataFrame()
            if not top20.empty:
                df_geo = get_geo_data(top20['src_ip'].tolist())
                if not df_geo.empty:
                    df_geo = df_geo.merge(top20[['src_ip', 'attack_count']].rename(
                        columns={'src_ip': 'ip', 'attack_count': 'count'}), on='ip', how='left')
            map_mode = st.segmented_control("지도 보기", ["지도", "국가별 비중"], default="지도",
                                            key="map_mode_sel", label_visibility="collapsed") or "지도"
            if map_mode == "지도":
                if not df_geo.empty:
                    render_echarts_map(df_geo)
                else:
                    st.info("공인 IP 데이터가 없습니다.")
            else:
                if not df_geo.empty:
                    cc = df_geo.groupby('country')['count'].sum().reset_index().sort_values('count', ascending=False)
                    fig = px.pie(cc, values='count', names='country', hole=0.55,
                                 color_discrete_sequence=px.colors.sequential.YlOrRd[::-1])
                    fig.update_traces(textposition='inside', textinfo='percent+label')
                    fig.update_layout(showlegend=False, height=390, margin=dict(t=10, b=10, l=10, r=10),
                                      paper_bgcolor="rgba(0,0,0,0)")
                    st.plotly_chart(fig, width='stretch')
                else:
                    st.info("공인 IP 데이터가 없습니다.")


    # ---- 개요: 최근 차단 / 주요 공격 기법 요약 ----
    st.write("")
    ov_l, ov_r = st.columns([1, 1])
    with ov_l:
        with st.container(border=True):
            section("최근 차단", "SOAR 가 방금 차단한 IP (전체 목록은 '차단 관리' 화면)")
            recent = df_blocks.head(6) if (blk_status == 'ok' and not df_blocks.empty) else pd.DataFrame()
            if recent.empty:
                st.caption("차단 기록이 없습니다.")
            else:
                rows_html = []
                for _, r in recent.iterrows():
                    badge = 'badge-red' if r['status'] in ('차단 중', '당시 차단') else 'badge-amber'
                    when = r['blocked_at'].strftime('%m-%d %H:%M') if hasattr(r['blocked_at'], 'strftime') else str(r['blocked_at'])
                    rows_html.append(
                        f'<div class="mini-row"><div><div class="mini-ip">{html.escape(str(r["src_ip"]))}</div>'
                        f'<div class="mini-sub">{html.escape(str(r["method"]))} · {html.escape(str(r["offense_count"]))} · '
                        f'{html.escape(str(r["mitre"]))}</div></div>'
                        f'<div style="text-align:right"><span class="badge {badge}">{html.escape(str(r["status"]))}</span>'
                        f'<div class="mini-sub">{when}</div></div></div>')
                st.markdown("".join(rows_html), unsafe_allow_html=True)
    with ov_r:
        with st.container(border=True):
            section("주요 공격 기법 Top 5", "MITRE ATT&CK 기준 (전체 분석은 '공격 분석' 화면)")
            _cmd = df_view[df_view['event'] == 'command'][['input', 'src_ip']].dropna(subset=['input'])
            _dist = mitre_distribution(tuple(map(tuple, _cmd.astype(str).values.tolist())))
            if _dist.empty:
                st.caption("분류할 명령어가 없습니다.")
            else:
                top5 = _dist.head(5)
                fig = px.bar(top5, x='commands', y='label', color='tactic', orientation='h',
                             color_discrete_map=TACTIC_COLORS, labels={'commands': '명령어 수', 'label': '', 'tactic': '전술'})
                fig.update_yaxes(autorange='reversed', title=None)
                fig = style_fig(fig, 250)
                fig.update_layout(showlegend=False)
                st.plotly_chart(fig, width='stretch')


if page == "차단 관리":
    # ---- 자동 차단 현황 (행 클릭 시 상세 모달) ----
    with st.container(border=True):
        bh1, bh2 = st.columns([3, 1.8], vertical_alignment="center")
        with bh1:
            if is_live:
                section("자동 차단 현황", "SOAR 방어 엔진이 실시간으로 차단한 IP와 사유 · 프로토콜 필터와 무관하게 표시됩니다.")
            else:
                section(
                    f"자동 차단 현황 ({past_period_label or source_label})",
                    "선택한 과거 로그 파일 기간에 신규 차단되었거나 해당 기간 동안 차단 상태가 유지되었던 이력입니다."
                )
        with bh2:
            if is_live:
                blk_view = st.segmented_control("보기", ["차단 중", "전체 이력"], default="차단 중",
                                                key="blk_view_live", label_visibility="collapsed") or "차단 중"
            else:
                blk_view = st.segmented_control("보기", ["기간 내 신규 차단", "기간 내 활성 전체"], default="기간 내 신규 차단",
                                                key="blk_view_past", label_visibility="collapsed") or "기간 내 신규 차단"
        if blk_status == 'no_table':
            st.info("아직 차단 기록이 없습니다. SOAR 방어 엔진이 첫 차단을 기록하면 이곳에 표시됩니다.")
        elif blk_status != 'ok':
            st.warning(f"차단 목록을 불러오지 못했습니다. ({blk_status})")
        elif df_blocks.empty:
            if is_live:
                st.info("아직 차단 기록이 없습니다.")
            else:
                st.info(f"선택한 과거 로그 기간({past_period_label or source_label})에 해당하는 차단 이력이 없습니다.")
        else:
            n_repeat = int((df_blocks['offense_count'] != '1회차').sum())
            if is_live:
                kst_now = pd.Timestamp.now(tz='Asia/Seoul').tz_localize(None)
                n_active = int((df_blocks['status'] == '차단 중').sum())
                n_new = int((df_blocks['blocked_at'] >= kst_now - pd.Timedelta(hours=24)).sum())
                st.markdown(
                    f'<div class="chip-row">{chip("차단 중", f"{n_active}개")}{chip("재범 가중 처벌(3배수)", f"{n_repeat}건")}'
                    f'{chip("최근 24시간 신규", f"{n_new}건")}{chip("누적 이력", f"{len(df_blocks)}건")}</div>', unsafe_allow_html=True)
                if blk_view == "차단 중":
                    shown = df_blocks[df_blocks['status'] == '차단 중']
                else:
                    shown = df_blocks
            else:
                n_period_new = int(df_blocks['in_period_new'].sum())
                n_period_all = len(df_blocks)
                st.markdown(
                    f'<div class="chip-row">{chip("조회 기간", past_period_label or source_label)}'
                    f'{chip("기간 내 신규 차단", f"{n_period_new}건")}'
                    f'{chip("기간 내 활성(유지 포함)", f"{n_period_all}건")}'
                    f'{chip("재범 가중 처벌(3배수)", f"{n_repeat}건")}</div>', unsafe_allow_html=True)
                if blk_view == "기간 내 신규 차단":
                    shown = df_blocks[df_blocks['in_period_new']]
                else:
                    shown = df_blocks

            f1, f2 = st.columns([3, 1], vertical_alignment="center")
            with f1:
                q = st.text_input("IP / 사유 검색", key="blk_search", placeholder="IP 또는 사유 키워드로 검색 (예: 45.135, 무차별, AI)",
                                  label_visibility="collapsed").strip()
            if q:
                shown = shown[shown['src_ip'].str.contains(q, regex=False, case=False)
                              | shown['summary'].str.contains(q, regex=False, case=False)
                              | shown['method'].str.contains(q, regex=False, case=False)]
            with f2:
                export = shown.drop(columns=['in_period_new']).copy()
                st.download_button("CSV 내보내기", export.to_csv(index=False).encode('utf-8-sig'),
                                   file_name=f"guard_blocks_{pd.Timestamp.now(tz=KST):%Y%m%d_%H%M}.csv",
                                   mime="text/csv", icon=":material/download:", width='stretch',
                                   disabled=export.empty)
            shown = shown.head(100).reset_index(drop=True)
            if shown.empty and q:
                st.info(f"'{q}' 검색 결과가 없습니다.")
            elif shown.empty:
                if is_live:
                    st.success("현재 차단 중인 IP가 없습니다.")
                else:
                    st.info("해당 조건에 일치하는 과거 차단 기록이 없습니다. 우측 탭에서 '기간 내 활성 전체'를 선택해 보세요.")
            else:
                shown_ui = shown.drop(columns=['reason', 'in_period_new']).copy()
                shown_ui['blocked_at'] = shown_ui['blocked_at'].dt.strftime('%Y-%m-%d %H:%M')
                shown_ui['expires_at'] = shown_ui['expires_at'].dt.strftime('%Y-%m-%d %H:%M')
                res = selectable_table("blk", shown_ui, height=460, source_df=shown, column_config={
                    "status": st.column_config.TextColumn("상태", width="small"),
                    "src_ip": st.column_config.TextColumn("차단 IP"),
                    "offense_count": st.column_config.TextColumn("누적 적발", width="small"),
                    "ttl_badge": st.column_config.TextColumn("차단 기간(TTL)", width="small"),
                    "method": st.column_config.TextColumn("탐지 방식", width="small"),
                    "summary": st.column_config.TextColumn("사유 요약", width="large"),
                    "score": st.column_config.ProgressColumn("ATT&CK 단계", format="%d", min_value=0, max_value=5,
                                                             help="1차 룰 v2: 서로 다른 공격 단계 수 (11/21 이전 기록은 표시 안 함)"),
                    "blocked_at": st.column_config.TextColumn("차단 시각", width="small"),
                    "expires_at": st.column_config.TextColumn("해제 예정", width="small"),
                    "remaining": st.column_config.TextColumn("남은 시간" if is_live else "기준 시점 잔여", width="small"),
                    "mitre": st.column_config.TextColumn("MITRE ATT&CK", width="small"),
                })
                if res:
                    picks.append(res)


if page == "공격 분석":
    with st.container(border=True):
        section("MITRE ATT&CK 공격 기법 분포", "허니팟에서 실행된 명령어를 국제 표준 공격 기법(ATT&CK)으로 분류 · 현재 데이터 소스와 프로토콜 필터 기준")
        cmd_rows = df_view[df_view['event'] == 'command'][['input', 'src_ip']].dropna(subset=['input'])
        dist = mitre_distribution(tuple(map(tuple, cmd_rows.astype(str).values.tolist())))
        if dist.empty:
            st.info("분류할 명령어가 없습니다.")
        else:
            c1, c2 = st.columns([1.7, 1])
            with c1:
                top = dist.head(12)
                fig = px.bar(top, x='commands', y='label', color='tactic', orientation='h', color_discrete_map=TACTIC_COLORS,
                             hover_data={'ips': True, 'tactic': True, 'label': False},
                             labels={'commands': '명령어 수', 'label': '', 'tactic': '전술', 'ips': '공격 IP 수'})
                fig.update_yaxes(autorange='reversed', title=None)
                fig = style_fig(fig, 420)
                fig.update_layout(legend_title_text="전술(Tactic)")
                st.plotly_chart(fig, width='stretch')
            with c2:
                tac = dist.groupby('tactic')['commands'].sum().reset_index().sort_values('commands', ascending=False)
                fig = px.pie(tac, values='commands', names='tactic', hole=0.55, color='tactic', color_discrete_map=TACTIC_COLORS)
                fig.update_traces(textposition='inside', textinfo='percent+label')
                fig.update_layout(showlegend=False)
                st.plotly_chart(style_fig(fig, 420), width='stretch')
            with st.expander("기법 상세 표 (클릭하면 MITRE 공식 설명으로 이동)"):
                tbl = dist[['tid', 'name', 'tactic', 'commands', 'ips']].copy()
                tbl['link'] = tbl['tid'].map(attack_url)
                st.dataframe(tbl, hide_index=True, width='stretch', column_config={
                    "tid": st.column_config.TextColumn("기법 ID", width="small"),
                    "name": st.column_config.TextColumn("기법 이름"),
                    "tactic": st.column_config.TextColumn("전술", width="small"),
                    "commands": st.column_config.NumberColumn("명령어 수", format="%d"),
                    "ips": st.column_config.NumberColumn("공격 IP 수", format="%d"),
                    "link": st.column_config.LinkColumn("MITRE 설명", display_text="열기"),
                })

    # ---- SSH vs Telnet 비교 ----
    with st.container(border=True):
        section("SSH vs Telnet 비교", "프로토콜 필터와 상관없이 항상 두 프로토콜을 함께 비교합니다.")
        render_protocol_compare(df_all)


if page == "상세 로그":
    # ---- 상세 로그 ----
    with st.container(border=True):
        section("상세 로그", "표의 행을 클릭하면 해당 공격자의 상세 분석 창이 열립니다.")
        log_tab = st.segmented_control(
            "상세 로그 탭", ["명령어 로그", "무차별 대입 탐지", "상위 공격 IP", "자주 시도된 계정 정보"],
            default="명령어 로그", key="log_tab_sel", label_visibility="collapsed"
        ) or "명령어 로그"

        if log_tab == "명령어 로그":
            df_cmd = build_cmd(df_view)
            if df_cmd.empty:
                st.info("명령어 기록이 없습니다.")
            else:
                df_cmd_ui = df_cmd.copy()
                df_cmd_ui['timestamp'] = df_cmd_ui['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
                res = selectable_table("cmd", df_cmd_ui, source_df=df_cmd, column_config={
                    "timestamp": st.column_config.TextColumn("시각"),
                    "src_ip": st.column_config.TextColumn("공격자 IP"),
                    "protocol": st.column_config.TextColumn("프로토콜", width="small"),
                    "input": st.column_config.TextColumn("입력 명령어", width="large"),
                })
                if res:
                    picks.append(res)
                if st.button("AI 의도 분석", key="btn_cmd"):
                    ai_ran = True
                    with st.spinner("AI 분석 중... (최대 90초)"):
                        st.session_state['ai_main_cmd'] = analyze_with_ai("\n".join(df_cmd.head(8)['input'].astype(str).tolist()), "command")
                show_ai_result('ai_main_cmd')

        elif log_tab == "무차별 대입 탐지":
            df_bot = build_bot(df_view)
            if df_bot.empty:
                st.success("무차별 대입 기록이 없습니다.")
            else:
                max_fail = int(df_bot['failed_attempts'].max())
                df_bot_ui = df_bot.copy()
                df_bot_ui['last_attempt'] = df_bot_ui['last_attempt'].dt.strftime('%Y-%m-%d %H:%M:%S')
                res = selectable_table("bot", df_bot_ui, source_df=df_bot, column_config={
                    "src_ip": st.column_config.TextColumn("공격자 IP"),
                    "protocol": st.column_config.TextColumn("프로토콜", width="small"),
                    "failed_attempts": st.column_config.ProgressColumn("로그인 실패 횟수", format="%d 회",
                                                                       min_value=0, max_value=max_fail),
                    "last_attempt": st.column_config.TextColumn("마지막 시도"),
                })
                if res:
                    picks.append(res)
                if st.button("AI 방어책 수립", key="btn_bot"):
                    ai_ran = True
                    with st.spinner("AI 분석 중... (최대 90초)"):
                        st.session_state['ai_main_bot'] = analyze_with_ai(df_bot.head(8).to_string(index=False), "bot")
                show_ai_result('ai_main_bot')

        elif log_tab == "상위 공격 IP":
            df_top = build_top_ips(df_view, 10)
            if df_top.empty:
                st.info("탐지된 공격자 IP가 없습니다.")
            else:
                max_attack = int(df_top['attack_count'].max())
                res = selectable_table("ips", df_top, column_config={
                    "src_ip": st.column_config.TextColumn("공격자 IP"),
                    "attack_count": st.column_config.ProgressColumn("누적 공격 횟수", format="%d 회",
                                                                    min_value=0, max_value=max_attack),
                    "SSH": st.column_config.NumberColumn("SSH", format="%d", width="small"),
                    "Telnet": st.column_config.NumberColumn("Telnet", format="%d", width="small"),
                })
                if res:
                    picks.append(res)

        elif log_tab == "자주 시도된 계정 정보":
            df_user = build_counts(df_view, 'username')
            df_pw = build_counts(df_view, 'password')
            cu, cp = st.columns(2)
            with cu:
                st.caption("자주 시도된 계정명  (글자가 클수록 많이 시도됨)")
                if df_user.empty:
                    st.info("수집된 계정명이 없습니다.")
                else:
                    render_tag_cloud(df_user, 'username', '255, 170, 0')
            with cp:
                st.caption("자주 시도된 비밀번호  (글자가 클수록 많이 시도됨)")
                if df_pw.empty:
                    st.info("수집된 비밀번호가 없습니다.")
                else:
                    render_tag_cloud(df_pw, 'password', '0, 255, 204')

# ---- 선택된 행이 있으면 상세 모달 열기 ----
dialog_opened = False
if picks:
    name, row = picks[0]
    for n, _ in picks:
        st.session_state[f"tbl_ver_{n}"] += 1
    dialog_opened = True
    ip_detail_dialog(str(row['src_ip']), df_all, row['input'] if name == 'cmd' else None,
                     row.to_dict() if name == 'blk' else None)

# ---- 자동 갱신 ----
# [최적화] 기존: 5초마다 '모든' 캐시를 지우고 DB를 다시 조회 (1GB RAM 서버에 큰 부담)
#          -> 15/30/60초 선택, 캐시 키(refresh_bucket)만 바꿔 필요한 쿼리만 다시 실행
if auto_refresh and is_live and not dialog_opened and not ai_ran:
    time.sleep(refresh_sec)
    st.rerun()
