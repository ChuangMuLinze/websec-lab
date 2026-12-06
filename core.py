"""websec-lab 基础设施：数据库、会话、进度、页面外壳、内网服务。"""
import os
import re
import sqlite3
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "progress.db")
HOST = "127.0.0.1"
PORT = 65415
INTERNAL_PORT = 65416
APP_TOKEN = secrets.token_hex(16)          # 只在本进程内，给 SSRF 抓取器用
LOCK = threading.Lock()
SESSIONS = {}


# ---------- 数据库 ----------
def db():
    c = sqlite3.connect(DB, timeout=5)
    c.row_factory = sqlite3.Row
    c.create_function("sleep", 1, lambda s: (time.sleep(min(float(s), 5)), 0)[1])
    return c


def state_get(key, default=None):
    with db() as c:
        r = c.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def state_set(key, value):
    with db() as c:
        c.execute("INSERT INTO state(key,value) VALUES(?,?) "
                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT, password TEXT);
        CREATE TABLE IF NOT EXISTS profiles(id INTEGER PRIMARY KEY, name TEXT, bio TEXT);
        CREATE TABLE IF NOT EXISTS secrets(id INTEGER PRIMARY KEY, name TEXT, flag TEXT);
        CREATE TABLE IF NOT EXISTS blind_secret(id INTEGER PRIMARY KEY, secret TEXT);
        CREATE TABLE IF NOT EXISTS inbox(id INTEGER PRIMARY KEY, private TEXT);
        CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS progress(level_id TEXT PRIMARY KEY, attempts INTEGER DEFAULT 0,
            first_seen REAL, last_seen REAL, passed_at REAL, failures INTEGER DEFAULT 0);
        """)
        if not c.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            c.execute("INSERT INTO users VALUES(1,'admin',?)", (secrets.token_hex(16),))
            c.execute("INSERT INTO users VALUES(2,'alice',?)", (secrets.token_hex(8),))
            c.execute("INSERT INTO users VALUES(3,'bob',?)", (secrets.token_hex(8),))
        if not c.execute("SELECT 1 FROM profiles LIMIT 1").fetchone():
            c.execute("INSERT INTO profiles VALUES(1,'小明','喜欢打篮球，正在学安全')")
            c.execute("INSERT INTO profiles VALUES(2,'小红','图书馆常客')")
            c.execute("INSERT INTO profiles VALUES(3,'阿强','刚入坑 CTF')")
        if not c.execute("SELECT 1 FROM secrets LIMIT 1").fetchone():
            c.execute("INSERT INTO secrets VALUES(1,'union_flag',?)",
                      ("flag{union_" + secrets.token_hex(4) + "}",))
        if not c.execute("SELECT 1 FROM blind_secret LIMIT 1").fetchone():
            c.execute("INSERT INTO blind_secret VALUES(1,?)",
                      (''.join(secrets.choice('0123456789abcdef') for _ in range(3)),))
        if not c.execute("SELECT 1 FROM inbox LIMIT 1").fetchone():
            c.execute("INSERT INTO inbox VALUES(1,?)",
                      ("私密字条：" + "flag{idor_" + secrets.token_hex(4) + "}",))
            for i in range(2, 6):
                c.execute("INSERT INTO inbox VALUES(?,?)", (i, "没什么特别的留言 %d" % i))
    if not state_get("internal_key"):
        state_set("internal_key", "internal-" + secrets.token_hex(6))
    if not state_get("victim_sid"):
        state_set("victim_sid", "victim-" + secrets.token_hex(8))
    if not state_get("victim_nick"):
        state_set("victim_nick", "小明")
    if not state_get("vault"):
        state_set("vault", "locked")
    if not state_get("streak"):
        state_set("streak", "0")


# ---------- 会话 ----------
def session(sid):
    """返回 (session_dict, 是否新建)。"""
    with LOCK:
        if sid and sid in SESSIONS:
            return SESSIONS[sid], False
        sid = sid or secrets.token_hex(9)
        s = {"sid": sid, "user": None, "uid": 7, "name": "游客7号",
             "xtok": {}, "csrf_token": secrets.token_hex(8),
             "bait": "", "created": time.time()}
        SESSIONS[sid] = s
        return s, True


def xtok(sess, lid):
    if lid not in sess["xtok"]:
        sess["xtok"][lid] = "x" + secrets.token_hex(4)
    return sess["xtok"][lid]


# ---------- 进度 ----------
def record_visit(lid):
    now = time.time()
    with db() as c:
        r = c.execute("SELECT level_id FROM progress WHERE level_id=?", (lid,)).fetchone()
        if r:
            c.execute("UPDATE progress SET attempts=attempts+1, last_seen=? WHERE level_id=?", (now, lid))
        else:
            c.execute("INSERT INTO progress(level_id,attempts,first_seen,last_seen) VALUES(?,1,?,?)",
                      (lid, now, now))


def record_fail(lid):
    with db() as c:
        c.execute("UPDATE progress SET failures=failures+1, last_seen=? WHERE level_id=?",
                  (time.time(), lid))
    # 打错一次，连续通过清零
    state_set("streak", "0")


def is_passed(lid):
    with db() as c:
        r = c.execute("SELECT passed_at FROM progress WHERE level_id=?", (lid,)).fetchone()
    return bool(r and r["passed_at"])


def mark_pass(lid):
    if is_passed(lid):
        return False
    now = time.time()
    with db() as c:
        c.execute("UPDATE progress SET passed_at=? WHERE level_id=?", (now, lid))
        if c.execute("SELECT changes()").fetchone()[0] == 0:
            c.execute("INSERT INTO progress(level_id,attempts,first_seen,last_seen,passed_at) "
                      "VALUES(?,1,?,?,?)", (lid, now, now, now))
    state_set("streak", int(state_get("streak", "0")) + 1)
    return True


def pstate(lid):
    with db() as c:
        r = c.execute("SELECT * FROM progress WHERE level_id=?", (lid,)).fetchone()
    return dict(r) if r else {}


def ago(ts):
    if not ts:
        return "未开始"
    d = time.time() - ts
    if d < 90:
        return "刚刚"
    if d < 3600:
        return "%d 分钟前" % (d // 60)
    if d < 86400:
        return "%.1f 小时前" % (d / 3600)
    return "%d 天前" % (d // 86400)


def stuck(ts):
    if not ts:
        return "—"
    d = time.time() - ts
    if d < 60:
        return "%d 秒" % d
    if d < 3600:
        return "%d 分钟" % (d // 60)
    return "%.1f 小时" % (d / 3600)


# ---------- HTML ----------
def esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


CSS = """
body{font-family:sans-serif;max-width:760px;margin:0 auto;padding:12px;background:#12161c;color:#dfe6ee;line-height:1.55}
a{color:#6fb4ff}h1{font-size:20px;margin:4px 0 10px}h2{font-size:17px;margin:18px 0 8px}
.card{background:#1a2029;border:1px solid #2b3442;border-radius:8px;padding:12px;margin:10px 0}
.h{border-left:4px solid #6fb4ff;padding-left:10px}.k{margin:3px 0;font-size:14px;color:#b9c6d6}
.ok{border-left:4px solid #46c46a;background:#16241b}.bad{border-left:4px solid #e05d5d;background:#241818}
.p{background:#0e1218;border:1px solid #2b3442;border-radius:6px;padding:8px;overflow-x:auto;font-size:13px;white-space:pre-wrap;word-break:break-all}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{border-bottom:1px solid #2b3442;padding:6px;text-align:left}
input,textarea{background:#0e1218;border:1px solid #3a4557;color:#dfe6ee;padding:6px;border-radius:5px;width:100%;box-sizing:border-box}
button{background:#2d6cdf;color:#fff;border:0;padding:8px 14px;border-radius:6px;font-size:15px}
details{margin:8px 0;background:#1a2029;border:1px solid #2b3442;border-radius:8px;padding:8px}
summary{cursor:pointer;color:#ffce6b}.tk{font-size:13px;color:#9fb0c4}
"""


def shell(title, body):
    return ("<!doctype html><html><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>%s</title><style>%s</style></head><body>%s</body></html>") % (esc(title), CSS, body)


# ---------- 内网服务（SSRF 关卡用） ----------
class _Internal(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if (self.path.split("?")[0] == "/secret"
                and self.headers.get("X-From-App") == APP_TOKEN):
            body = "欢迎，内部员工。密钥是：" + state_get("internal_key")
            code = 200
        else:
            body = "403 内部网络：只接受来自应用服务（websec-lab）的请求"
            code = 403
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def start_internal():
    srv = ThreadingHTTPServer((HOST, INTERNAL_PORT), _Internal)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
