#!/usr/bin/env python3
"""websec-lab：本机 Web 安全自测关卡集（只用标准库）。

启动：python3 lab.py
打开：http://127.0.0.1:65415
"""
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import core
import levels


def home():
    A, B = levels.A_GROUP, levels.B_GROUP
    pa = sum(1 for i in A if core.is_passed(i))
    pb = sum(1 for i in B if core.is_passed(i))
    total = pa + pb
    n = len(levels.ORDER)
    streak = int(core.state_get("streak", "0"))

    # 建议：最久没碰的未通过关卡；都通过了就挑最久没复习的
    pick, reason = None, ""
    cands = [(core.pstate(i).get("last_seen") or 0, i) for i in levels.ORDER if not core.is_passed(i)]
    if cands:
        cands.sort(key=lambda x: (x[0], levels.ORDER.index(x[1])))
        pick = cands[0][1]
        seen = core.pstate(pick).get("last_seen")
        reason = ("这关你还没碰过。" if not seen else "你已经 %s 没碰它了。" % core.ago(seen))
    else:
        cands = sorted(((core.pstate(i).get("passed_at") or 0, levels.ORDER.index(i), i)
                        for i in levels.ORDER))
        pick = cands[0][2]
        reason = "十关都通了，挑一关最久没复习的重打一遍。"

    def row(i):
        st = core.pstate(i)
        L = levels.LEVELS[i]
        if st.get("passed_at"):
            state = "✅ 已通过"
            took = "通过于 %s" % core.ago(st["passed_at"])
        elif st.get("attempts"):
            state = "🟡 进行中"
            took = "卡了 %s · 来过 %d 次" % (core.stuck(st.get("first_seen")), st["attempts"])
        else:
            state = "⬜ 未开始"
            took = "—"
        return ("<tr><td><a href='/l/%s'>%s</a></td><td>%s</td><td class='tk'>%s</td></tr>"
                % (i, L["title"].split(" · ", 1)[1], state, took))

    tbl = "".join("<h2>%s（%d/%d）</h2><table>%s</table>" % (
        name, got, len(grp), "".join(row(i) for i in grp))
        for name, grp, got in (("A 组 · 巩固", A, pa), ("B 组 · 新东西", B, pb)))

    body = ("<h1>本机 Web 安全关卡集</h1>"
            "<div class='card'><b>A 组 %d/%d　B 组 %d/%d　总计 %d/%d</b>"
            "<div class='k'>当前连续通过数：<b>%d</b>（打错一次清零）</div></div>"
            "<div class='card ok'><b>今天练这关：</b><a href='/l/%s'>%s</a>"
            "<div class='k'>%s</div></div>"
            "%s"
            "<p class='tk'>只在本机 127.0.0.1:65415 运行，单人使用，进度存在 progress.db。</p>"
            "<p class='tk'>内网服务：127.0.0.1:65416（第 5 关用）。</p>") % (
        pa, len(A), pb, len(B), total, n, streak, pick,
        levels.LEVELS[pick]["title"], reason, tbl)
    return 200, levels.HTML, core.shell("websec-lab 关卡列表", body), {}


class Lab(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "websec-lab"

    def log_message(self, fmt, *args):
        pass

    def _sid(self):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "sid" and v:
                    return v
        return ""

    def _post(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        return {k: v[0] for k, v in parse_qs(data, keep_blank_values=True).items()}

    def _send(self, code, ctype, body, headers=None, new_sid=None):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        if new_sid:
            self.send_header("Set-Cookie", "sid=%s; Path=/; HttpOnly; SameSite=Lax" % new_sid)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _dispatch(self, method):
        u = urlsplit(self.path)
        path = u.path.rstrip("/") or "/"
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        body = self._post() if method == "POST" else {}
        sess, new = core.session(self._sid())
        try:
            if path == "/":
                res = home()
            else:
                res = levels.handle(method, path, q, body, sess)
                if res is None:
                    res = (404, levels.HTML, core.shell("404", "<h1>404</h1><a href='/'>回首页</a>"), {})
        except Exception as e:  # 任何一关出错都不该拖垮服务
            res = (500, levels.TEXT, "服务器内部错误：%s" % e, {})
        if path.startswith("/l/") and method == "POST":
            try:
                with open(os.path.join(core.BASE, "actions.log"), "a") as f:
                    f.write("%s %s %s %s\n" % (time.strftime("%m-%d %H:%M:%S"), method, path,
                                               str(body)[:300].replace("\n", " ")))
            except OSError:
                pass
        self._send(res[0], res[1], res[2], res[3] if len(res) > 3 else None,
                   new_sid=sess["sid"] if new else None)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


def main():
    core.init_db()
    core.start_internal()
    srv = ThreadingHTTPServer((core.HOST, core.PORT), Lab)
    srv.daemon_threads = True
    print("websec-lab 已启动：http://%s:%d   (Ctrl+C 停止)" % (core.HOST, core.PORT))
    print("内网服务在 %s:%d" % (core.HOST, core.INTERNAL_PORT))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")


if __name__ == "__main__":
    main()
