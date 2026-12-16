#!/usr/bin/env python3
"""edge-panel - one page, one port: a login, a list of the device services you can open, and the nginx pieces that
carry them.

The server exposes a single HTTPS port (nginx, proxying to this program on 127.0.0.1). The landing page shows one
button per target (name -> server-side loopback port, the other end of a reverse tunnel); every /t/<slug>/ path is
gated by the same login through nginx's auth_request, so one session covers all of them. Targets are added and
removed here; the program writes the nginx location for each one and reloads nginx.

Standard library only.
"""
import argparse
import base64
import hashlib
import hmac
import html
import http.cookies
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ARGS = None
DATA = DB_PATH = None
TARGET_DIR = None
NGINX_BIN = "nginx"
CERT = KEY = ""
BASE = "/"
SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
LOGIN_TRIES = {}
LOGIN_LOCK = threading.Lock()


def load_args():
    global ARGS, DATA, DB_PATH, TARGET_DIR, NGINX_BIN, CERT, KEY, BASE
    p = argparse.ArgumentParser(description="edge-panel: one page for the device services behind a reverse tunnel")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9099)
    p.add_argument("--base", default="/")
    p.add_argument("--data", default="/var/lib/edge-panel")
    p.add_argument("--target-dir", default="/www/server/portal-targets",
                   help="where the per-target nginx location files go (included by the portal server block)")
    p.add_argument("--nginx", default="nginx")
    p.add_argument("--set-password", action="store_true")
    ARGS = p.parse_args()
    DATA = ARGS.data
    DB_PATH = os.path.join(DATA, "panel.db")
    TARGET_DIR = ARGS.target_dir
    NGINX_BIN = ARGS.nginx
    BASE = ARGS.base if ARGS.base.startswith("/") else "/" + ARGS.base
    if not BASE.endswith("/"):
        BASE += "/"
    os.makedirs(DATA, mode=0o700, exist_ok=True)
    os.makedirs(TARGET_DIR, mode=0o755, exist_ok=True)


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  port INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  upstream_host TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, ip TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS sessions (tok TEXT PRIMARY KEY, csrf TEXT NOT NULL, exp INTEGER NOT NULL, ip TEXT, agent TEXT NOT NULL DEFAULT '');
"""


def db():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with db() as c:
        c.executescript(SCHEMA)
        cols = [r["name"] for r in c.execute("PRAGMA table_info(targets)")]
        sc = [x["name"] for x in c.execute("PRAGMA table_info(sessions)")]
        if sc and "agent" not in sc:
            c.execute("ALTER TABLE sessions ADD COLUMN agent TEXT NOT NULL DEFAULT ''")
        if "hidden" not in cols:
            c.execute("ALTER TABLE targets ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0")
        if "upstream_host" not in cols:
            c.execute("ALTER TABLE targets ADD COLUMN upstream_host TEXT NOT NULL DEFAULT ''")


def setting(k, v=None):
    with db() as c:
        if v is None:
            r = c.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
            return r["v"] if r else None
        c.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
        return v


def event(ip, action, detail=""):
    with db() as c:
        c.execute("INSERT INTO events(ts,ip,action,detail) VALUES(?,?,?,?)",
                  (time.strftime("%Y-%m-%d %H:%M:%S"), ip, action, detail[:500]))


def admin_hash(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$%s$%s" % (salt.hex(), dk.hex())


def admin_verify(pw, stored):
    try:
        kind, salt, want = stored.split("$", 2)
        dk = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, dklen=32)
        return hmac.compare_digest(dk.hex(), want)
    except Exception:
        return False


# ---- nginx target locations ------------------------------------------------------------------------------------------
SLUG_RE = re.compile(r"^[0-9]{1,5}$")


def target_conf(t):
    if not isinstance(t, dict):
        t = dict(t)
    slug = t["slug"]
    port = t["port"]
    conf = """# edge-panel target %(slug)s -> 127.0.0.1:%(port)d (managed; do not edit)
location = /%(slug)s { return 301 /%(slug)s/; }
location ^~ /%(slug)s/ {
    auth_request /_edge_auth;
    proxy_pass http://127.0.0.1:%(port)d/;
    proxy_http_version 1.1;
    proxy_set_header Host              %(host)s;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    %(origin)s
    proxy_set_header X-Forwarded-Prefix /%(slug)s;
    proxy_set_header Upgrade           $http_upgrade;
    proxy_set_header Connection        $connection_upgrade;
    proxy_buffering off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_redirect default;
    %(redir)s
}
""" % {"slug": slug, "port": port,
       "host": (t.get("upstream_host") or "$host"),
       "origin": (("proxy_set_header Origin http://%s;" % t["upstream_host"]) if t.get("upstream_host") else ""),
       "redir": ("" if slug == "80" else
                 'proxy_redirect ~^https?://[^/]+/(?!' + slug + '/)(.*)$ /' + slug + '/$1;\n    '
                 'proxy_redirect ~^/(?!' + slug + '/)(.*)$ /' + slug + '/$1;')}
    if slug == "80":
        # the OpenWrt panel (LuCI) loads assets and CGI from the site root, not from /80/
        for prefix in ("/cgi-bin/", "/luci-static/", "/luci/", "/static/"):
            conf += """
location ^~ %(p)s {
    auth_request /_edge_auth;
    proxy_pass http://127.0.0.1:%(port)d;
    proxy_http_version 1.1;
    proxy_set_header Host %(host)s;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
""" % {"p": prefix, "port": port, "host": (t.get("upstream_host") or "$host")}
    return conf


def conf_path(slug):
    return os.path.join(TARGET_DIR, slug + ".conf")


def nginx_cmd(*a):
    return subprocess.run([NGINX_BIN] + list(a), capture_output=True, text=True, timeout=60)


def apply_target(t, reload=True):
    path = conf_path(t["slug"])
    new = target_conf(t)
    old = open(path, encoding="utf-8").read() if os.path.exists(path) else None
    os.makedirs(TARGET_DIR, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(new)
    test = nginx_cmd("-t")
    if test.returncode != 0:
        if old is None:
            os.unlink(path)
        else:
            open(path, "w", encoding="utf-8").write(old)
        return False, (test.stderr or test.stdout).strip()
    if reload:
        if nginx_cmd("-s", "reload").returncode != 0:
            return False, "nginx reload failed"
    return True, ""


def drop_target(slug, reload=True):
    path = conf_path(slug)
    if not os.path.exists(path):
        return True, ""
    old = open(path, encoding="utf-8").read()
    os.unlink(path)
    test = nginx_cmd("-t")
    if test.returncode != 0:
        open(path, "w", encoding="utf-8").write(old)
        return False, (test.stderr or test.stdout).strip()
    if reload:
        nginx_cmd("-s", "reload")
    return True, ""


def reload_later(delay=0.6):
    """reload nginx after the response is on the wire: a reload during a proxied POST can reset that connection."""
    def _later():
        time.sleep(delay)
        nginx_cmd("-s", "reload")
    threading.Thread(target=_later, daemon=True).start()


def trigger_device_sync():
    """Ask the device to sync now through the always-tunnelled control endpoint (best effort)."""
    def _run():
        try:
            with db() as c:
                row = c.execute("SELECT port FROM targets WHERE name='control' OR slug='13401' LIMIT 1").fetchone()
            if not row:
                return
            urllib.request.urlopen("http://127.0.0.1:%d/sync" % int(row["port"]), timeout=3).read()
        except Exception:
            pass
    threading.Thread(target=_run, daemon=True).start()


def set_ssh_entry(on):
    """The SSH forward is controlled here, never shown as a portal card; it is a hidden target."""
    with db() as c:
        row = c.execute("SELECT * FROM targets WHERE slug='22' LIMIT 1").fetchone()
        if on and not row:
            c.execute("INSERT INTO targets(name,slug,port,note,upstream_host,enabled,hidden,created) VALUES(?,?,?,?,?,?,?,datetime('now'))",
                      ("ssh", "22", 10022, "", "127.0.0.1:22", 1, 1))
        elif on and row:
            c.execute("UPDATE targets SET hidden=1, enabled=1, port=10022, upstream_host='127.0.0.1:22' WHERE slug='22'")
        elif not on and row:
            c.execute("DELETE FROM targets WHERE slug='22'")
    drop_target("22")
    return True, ""


# ---- pages -----------------------------------------------------------------------------------------------------------
CSS = """
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 -apple-system,'Segoe UI',Roboto,'Noto Sans SC',sans-serif;background:#f5f6f8;color:#1c1e21}
@media(prefers-color-scheme:dark){body{background:#141518;color:#e6e7e9}header{background:#1c1e22!important}.card{background:#1c1e22!important;border-color:#2b2e34!important}}
header{background:#fff;border-bottom:1px solid #e3e5e8;padding:0 22px;display:flex;align-items:center;gap:20px;height:54px}
header b{font-size:16px}header a{color:inherit;text-decoration:none;opacity:.75}header a:hover{opacity:1}
main{max-width:960px;margin:0 auto;padding:26px}
h1{font-size:21px;margin:0 0 6px}h2{font-size:16px;margin:22px 0 10px}
.sub{opacity:.65;margin:0 0 20px}
.card{background:#fff;border:1px solid #e3e5e8;border-radius:12px;padding:18px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:14px}
.tile{background:#fff;border:1px solid #e3e5e8;border-radius:12px;padding:16px;display:flex;flex-direction:column;gap:10px}
.tile b{font-size:16px}.tile .p{opacity:.6;font-size:13px;font-family:ui-monospace,Menlo,monospace}
.tile a.open{display:inline-block;text-align:center;background:#2f6feb;color:#fff;padding:8px 12px;border-radius:8px;text-decoration:none}
@media(prefers-color-scheme:dark){.tile{background:#1c1e22;border-color:#2b2e34}}
input,textarea{font:inherit;padding:8px 10px;border:1px solid #cfd3d8;border-radius:8px;background:transparent;color:inherit;width:100%}
label{display:block;font-size:13px;opacity:.7;margin:10px 0 4px}
button{font:inherit;padding:8px 13px;border-radius:8px;border:1px solid #cfd3d8;background:#fff;cursor:pointer;color:inherit}
@media(prefers-color-scheme:dark){button{background:#26292f;border-color:#3a3e45}}
button.primary{background:#2f6feb;border-color:#2f6feb;color:#fff}
button.danger{color:#c0392b;border-color:#e0b4ae}
.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1;min-width:150px}
.muted{opacity:.6;font-size:13px}.mono{font-family:ui-monospace,Menlo,monospace;font-size:13px}
.flash{padding:10px 14px;border-radius:8px;margin-bottom:14px;background:#e8f5e9;border:1px solid #b7dfb9;color:#1b4332}
.flash.err{background:#fdecea;border-color:#f5c2bd;color:#8b1e1e}
input::placeholder,textarea::placeholder{color:#7c838f;opacity:1}
@media(prefers-color-scheme:dark){.flash{background:#1e3324;border-color:#2f5c3a;color:#c9f2d3}.flash.err{background:#3a211f;border-color:#6b2f29;color:#ffd6d0}input::placeholder,textarea::placeholder{color:#98a0aa}}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid #eceef1}
header b{white-space:nowrap;flex:0 0 auto}
header nav{display:flex;align-items:center;gap:18px;flex:1 1 auto;min-width:0;overflow-x:auto;white-space:nowrap;scrollbar-width:none}
header nav::-webkit-scrollbar{display:none}
header nav a{white-space:nowrap;flex:0 0 auto}
header>form{display:flex;margin-left:auto;flex:0 0 auto}
header>form button{white-space:nowrap}
.ua{max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
@media(max-width:640px){
 header{padding:0 12px;gap:12px;height:auto;min-height:50px;flex-wrap:wrap}
 header b{font-size:15px}
 header nav{gap:14px;max-width:100%;-webkit-overflow-scrolling:touch}
 header nav::-webkit-scrollbar{display:none}
 header>form{margin-left:auto!important}
 header a{font-size:14px}
 main{padding:14px}
 h1{font-size:19px}
 .card{padding:14px;border-radius:10px}
 .row>*{min-width:100%}
 th,td{padding:6px 4px;font-size:13px}
 .col-session{display:none}
 .ua{max-width:120px}
 .tile{padding:14px}
}
"""


def page(title, body, sess=None, flash="", err=""):
    nav = ""
    if sess:
        nav = ('<nav><a href="%s">服务</a><a href="%ssettings">设置</a><a href="%sevents">事件</a></nav>'
               '<form method="post" action="%slogout" style="margin-left:auto">'
               '<input type="hidden" name="csrf" value="%s"><button>退出</button></form>'
               % (BASE, BASE, BASE, BASE, sess["csrf"]))
    msg = ""
    if flash:
        msg += '<div class="flash">%s</div>' % html.escape(flash)
    if err:
        msg += '<div class="flash err">%s</div>' % html.escape(err)
    return ("<!doctype html><html lang=zh><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>%s</title><style>%s</style></head><body>"
            "<header><b>设备门户</b>%s</header><main>%s%s</main></body></html>"
            % (html.escape(title), CSS, nav, msg, body)).encode()


def login_page(err=""):
    body = ('<div class="card" style="max-width:380px;margin:8vh auto">'
            '<h1>登录</h1><form method="post" action="%slogin">'
            '<label>密码</label><input type=password name=password autofocus required>'
            '<label style="display:flex;align-items:center;gap:8px;margin-top:12px"><input type=checkbox name=remember value=1 style="width:auto"> 记住此浏览器 30 天</label>'
            '<div style="margin-top:14px"><button class=primary>登录</button></div></form>%s</div>'
            % (BASE, ('<div class="flash err">%s</div>' % html.escape(err)) if err else ""))
    return page("登录", body)


def setup_page(token, err=""):
    body = ('<div class="card" style="max-width:420px;margin:8vh auto">'
            '<h1>首次设置</h1><p class=sub>还没有登录密码，设置之后才能进入（至少 8 位）。</p>'
            '<form method="post" action="%ssetup">'
            '<input type=hidden name=token value="%s">'
            '<label>新密码</label><input type=password name=password autofocus required minlength=8>'
            '<label>再输一次</label><input type=password name=confirm required minlength=8>'
            '<div style="margin-top:14px"><button class=primary>设置并进入</button></div></form>%s</div>'
            % (BASE, token, ('<div class="flash err">%s</div>' % html.escape(err)) if err else ""))
    return page("首次设置", body)


def needs_setup():
    return not setting("admin_hash")


def tunnel_user():
    return setting("tunnel_user") or setting("tunnel_user", "u30tun")


def ensure_tunnel_user():
    u = tunnel_user()
    try:
        pwd.getpwnam(u)
    except KeyError:
        subprocess.run(["useradd", "-r", "-m", "-d", "/var/lib/" + u, "-s", "/usr/sbin/nologin",
                        "-c", "edge-panel tunnel", u], capture_output=True)
    return pwd.getpwnam(u)


def write_device_key(device, pubkey, ports):
    """one authorized_keys line per device, rewritten on every sync; only the loopback ports it forwards"""
    try:
        pw = ensure_tunnel_user()
    except KeyError:
        return False
    d = os.path.join(pw.pw_dir, ".ssh")
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chown(d, pw.pw_uid, pw.pw_gid)
    ak = os.path.join(d, "authorized_keys")
    keep = []
    if os.path.exists(ak):
        with open(ak, encoding="utf-8") as f:
            keep = [l for l in f.read().splitlines() if ("edge-panel:%s" % device) not in l]
    opts = "restrict,port-forwarding," + ",".join('permitlisten="127.0.0.1:%d"' % p for p in sorted(ports))
    parts = pubkey.split()
    key = " ".join(parts[:2]) if len(parts) >= 2 else pubkey.strip()
    keep.append("%s %s edge-panel:%s" % (opts, key, device))
    tmp = ak + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(keep) + "\n")
    os.chmod(tmp, 0o600)
    os.chown(tmp, pw.pw_uid, pw.pw_gid)
    os.replace(tmp, ak)
    return True


def sync_token():
    tok = setting("sync_token")
    if not tok:
        tok = setting("sync_token", secrets.token_urlsafe(24))
    return tok


def setup_token():
    return setting("setup_token") or setting("setup_token", secrets.token_urlsafe(24))


def new_session(ip, remember=False, agent=""):
    tok = secrets.token_urlsafe(32)
    age = 30 * 24 * 3600 if remember else 8 * 3600
    s = {"csrf": secrets.token_urlsafe(24), "exp": time.time() + age, "ip": ip, "agent": agent[:160]}
    with SESSIONS_LOCK:
        SESSIONS[tok] = s
    with db() as c:
        c.execute("INSERT OR REPLACE INTO sessions(tok,csrf,exp,ip,agent) VALUES(?,?,?,?,?)",
                  (tok, s["csrf"], int(s["exp"]), ip, s["agent"]))
    return tok


def get_session(handler):
    raw = handler.headers.get("Cookie")
    if not raw:
        return None
    jar = http.cookies.SimpleCookie()
    try:
        jar.load(raw)
    except Exception:
        return None
    m = jar.get("ep_session")
    if not m:
        return None
    with SESSIONS_LOCK:
        s = SESSIONS.get(m.value)
        if s and s["exp"] >= time.time():
            return s
        SESSIONS.pop(m.value, None)
    # maybe a remembered session from before a restart
    with db() as c:
        row = c.execute("SELECT csrf,exp,ip FROM sessions WHERE tok=?", (m.value,)).fetchone()
    if row and row["exp"] >= time.time():
        s = {"csrf": row["csrf"], "exp": row["exp"], "ip": row["ip"]}
        with SESSIONS_LOCK:
            SESSIONS[m.value] = s
        return s
    return None


def drop_session(handler):
    raw = handler.headers.get("Cookie")
    if not raw:
        return
    jar = http.cookies.SimpleCookie()
    try:
        jar.load(raw)
    except Exception:
        return
    m = jar.get("ep_session")
    if m:
        with SESSIONS_LOCK:
            SESSIONS.pop(m.value, None)
        with db() as c:
            c.execute("DELETE FROM sessions WHERE tok=?", (m.value,))


def cookie_header(handler, tok, age=8 * 3600):
    attrs = "Path=/; HttpOnly; SameSite=Lax"
    if handler.headers.get("X-Forwarded-Proto") == "https":
        attrs += "; Secure"
    return {"Set-Cookie": "ep_session=%s; %s; Max-Age=%d" % (tok, attrs, int(age))}


class Handler(BaseHTTPRequestHandler):
    server_version = "edge-panel"

    def log_message(self, fmt, *a):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % a))

    # -- plumbing ----------------------------------------------------------------------------------------------------
    def _send(self, body, status=200, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, target, flash="", err=""):
        q = urllib.parse.urlencode({k: v for k, v in (("msg", flash), ("err", err)) if v})
        self._send(b"", 303, {"Location": BASE + target + (("?" + q) if q else "")})

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1024 * 1024:
            return {}
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"),
                                                          keep_blank_values=True).items()}

    def _rel(self):
        path = urllib.parse.urlsplit(self.path).path
        if not path.startswith(BASE):
            return None
        return path[len(BASE):].strip("/")

    def _need(self):
        s = get_session(self)
        if not s:
            self._send(b"", 303, {"Location": BASE + "login"})
        return s

    def _csrf(self, s, form):
        return s and hmac.compare_digest(s["csrf"], form.get("csrf", ""))

    # -- routes ------------------------------------------------------------------------------------------------------
    def do_GET(self):
        try:
            self.route("GET")
        except Exception:
            traceback.print_exc()
            self._send(page("错误", "<div class=card>内部错误，见日志</div>"), 500)

    def do_POST(self):
        try:
            self.route("POST")
        except Exception:
            traceback.print_exc()
            self._send(page("错误", "<div class=card>内部错误，见日志</div>"), 500)

    def route(self, method):
        rel = self._rel()
        if rel is None:
            return self._send(b"not found", 404)
        if rel == "api/sync" and method == "POST":
            return self.api_sync()
        if rel == "_auth":
            s = get_session(self)
            return self._send(b"", 204 if s else 401)
        if needs_setup() and rel != "setup":
            return self._send(b"", 303, {"Location": BASE + "setup"})
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        flash, err = q.get("msg", [""])[0], q.get("err", [""])[0]
        if rel in ("", "/"):
            return self.index(flash, err)
        if rel == "login":
            return self.login(method)
        if rel == "setup":
            return self.setup_view(method)
        if rel == "logout" and method == "POST":
            return self.logout()
        if rel == "token/rotate" and method == "POST":
            return self.rotate_token()
        if rel == "sessions":
            return self.sessions_view(flash, err)
        if rel == "sessions/revoke" and method == "POST":
            return self.session_revoke()
        if rel == "settings":
            return self.settings(method, flash, err)
        if rel == "events":
            return self.events(flash, err)
        if rel == "new":
            return self.target_new(method, flash, err)
        m = re.fullmatch(r"t/([0-9]+)/edit", rel)
        if m:
            return self.target_edit(int(m.group(1)), flash, err)
        m = re.fullmatch(r"t/([0-9]+)/delete", rel)
        if m and method == "POST":
            return self.target_delete(int(m.group(1)))
        m = re.fullmatch(r"t/([0-9]+)/toggle", rel)
        if m and method == "POST":
            return self.target_toggle(int(m.group(1)))
        return self._send(b"not found", 404)

    # -- login/setup -------------------------------------------------------------------------------------------------
    def login(self, method):
        ip = self.headers.get("X-Real-IP") or self.client_address[0]
        if method == "GET":
            return self._send(login_page())
        if needs_setup():
            return self._send(b"", 303, {"Location": BASE + "setup"})
        now = time.time()
        with LOGIN_LOCK:
            tries = [t for t in LOGIN_TRIES.get(ip, []) if now - t < 60]
            if len(tries) >= 5:
                return self._send(login_page("尝试过于频繁，请稍后再试"), 429)
            LOGIN_TRIES[ip] = tries
        form = self._form()
        pw = form.get("password", "")
        if not pw or not admin_verify(pw, setting("admin_hash") or ""):
            with LOGIN_LOCK:
                LOGIN_TRIES.setdefault(ip, []).append(now)
            event(ip, "login-failed")
            time.sleep(0.3)
            return self._send(login_page("密码不正确"), 401)
        remember = form.get("remember") == "1"
        tok = new_session(ip, remember, (self.headers.get("User-Agent") or "")[:160])
        event(ip, "login")
        self._send(b"", 303, {"Location": BASE, **cookie_header(self, tok, 30 * 24 * 3600 if remember else 8 * 3600)})

    def setup_view(self, method):
        if not needs_setup():
            return self._send(b"", 303, {"Location": BASE})
        ip = self.headers.get("X-Real-IP") or self.client_address[0]
        if method == "GET":
            tok = setup_token()
            return self._send(setup_page(tok), 200,
                              {"Set-Cookie": "ep_setup=%s; Path=%s; HttpOnly; SameSite=Lax; Max-Age=3600" % (tok, BASE)})
        form = self._form()
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie") or "")
        except Exception:
            pass
        m = jar.get("ep_setup")
        cookie = m.value if m else ""
        if not cookie or not hmac.compare_digest(form.get("token", ""), cookie) \
                or not hmac.compare_digest(cookie, setup_token()):
            return self._send(setup_page(setup_token(), "页面已过期，请刷新后重试"), 400)
        pw, pw2 = form.get("password", ""), form.get("confirm", "")
        if len(pw) < 8:
            return self._send(setup_page(setup_token(), "密码至少 8 位"), 400)
        if pw != pw2:
            return self._send(setup_page(setup_token(), "两次输入不一致"), 400)
        setting("admin_hash", admin_hash(pw))
        with db() as c:
            c.execute("DELETE FROM settings WHERE k='setup_token'")
        tok = new_session(ip)
        event(ip, "setup")
        self._send(b"", 303, {"Location": BASE, **cookie_header(self, tok)})

    def logout(self):
        s = get_session(self)
        if s and self._csrf(s, self._form()):
            drop_session(self)
        self._send(b"", 303, {"Location": BASE + "login"})

    def rotate_token(self):
        s = self._need()
        if not s:
            return
        if not self._csrf(s, self._form()):
            return self._send(b"bad csrf", 400)
        setting("sync_token", secrets.token_urlsafe(24))
        event(self.client_address[0], "token-rotate")
        self._redirect("", flash="同步密钥已重置")

    # -- landing -----------------------------------------------------------------------------------------------------
    def index(self, flash, err):
        s = self._need()
        if not s:
            return
        with db() as c:
            targets = c.execute("SELECT * FROM targets ORDER BY id").fetchall()
        tiles = []
        for t in targets:
            if t["hidden"]:
                continue
            url = "%s%s/" % (BASE, t["slug"])
            state = "" if t["enabled"] else '<span class="muted">（已停用）</span>'
            open_btn = ('<a class="open" href="%s">打开</a>' % url) if t["enabled"] else ""
            tiles.append(
                '<div class="tile"><b>%s</b>%s<div class="p">/%s/ → MU300 的 %s 端口</div>%s'
                '<div style="display:flex;gap:6px;margin-top:auto">'
                '<form method=post action="%st/%d/toggle"><input type=hidden name=csrf value="%s">'
                '<button>%s</button></form>'
                '<form method=post action="%st/%d/delete" onsubmit="return confirm(\'删除 %s？\')">'
                '<input type=hidden name=csrf value="%s"><button class=danger>删除</button></form>'
                '<a href="%st/%d/edit" style="margin-left:auto"><button>编辑</button></a></div></div>'
                % (html.escape(t["name"]), state, html.escape(t["slug"]), html.escape(t["slug"]), open_btn,
                   BASE, t["id"], s["csrf"], "停用" if t["enabled"] else "启用",
                   BASE, t["id"], html.escape(t["name"]), s["csrf"],
                   BASE, t["id"]))
        grid = ('<div class="grid">%s</div>' % "".join(tiles) if tiles
                else '<div class="card muted">还没有入口。点下面“添加入口”，把隧道映射出来的端口填进来。</div>')
        new_btn = ('<p style="margin-top:18px"><a href="%snew"><button class=primary>＋ 添加入口</button></a></p>'
                   % BASE)
        host = html.escape(self.headers.get("Host") or "")
        sync_block = ('<details style="margin-top:16px"><summary style="cursor:pointer">设备同步（MU300）</summary>'
                      '<div class=card style="margin-top:10px">'
                      '<p class=muted>在设备的「服务 → SSH 隧道」里填这两项，点“保存并同步”，入口会自动出现/更新；'
                      '设备上删掉的转发也会在这里消失。</p>'
                      '<div class=mono>同步地址：https://%s</div>'
                      '<div class=mono>同步密钥：%s</div>'
                      '<form method=post action="%stoken/rotate" style="margin-top:10px">'
                      '<input type=hidden name=csrf value="%s">'
                      '<button>重置同步密钥</button></form></div></details>'
                      % (host, html.escape(sync_token()), BASE, s["csrf"]))
        body = ('<h1>设备门户</h1><p class=sub>点一个按钮就进入对应的服务。每个入口都走同一个登录。</p>'
                + grid + new_btn + sync_block)
        self._send(page("设备服务", body, s, flash, err))

    def target_form(self, t, data, err, s):
        d = data or {}
        cur = t or {"name": "", "slug": "", "port": "", "note": "", "upstream_host": ""}
        def v(k):
            if k in d:
                return html.escape(str(d[k]))
            if t is not None and k in t.keys():
                return html.escape(str(t[k]))
            return ""
        action = "%st/%d/edit" % (BASE, t["id"]) if t else BASE + "new"
        body = ('<h1>%s</h1><p class=sub>名字是按钮上显示的；设备端口就是 MU300 上服务的端口，也是 URL 里的 /&lt;端口&gt;/。'
                '服务器内部端口自动安排。</p>'
                '<div class=card><form method=post action="%s"><input type=hidden name=csrf value="%s">'
                '<div class=row><div><label>名字</label><input name=name value="%s" placeholder="例如 DSH"></div>'
                '<div><label>设备端口（URL 路径）</label><input name=slug value="%s" placeholder="例如 3443"></div>'
                '</div><input type=hidden name=port value="">'
                '<label>后端 Host（可选，给后端看的 Host；后端只认自己的地址时填它）</label><input name=upstream_host value="%s">'
                '<label>备注（可选）</label><input name=note value="%s">'
                '<p class=muted>保存后 nginx 会 -t 校验并 reload，失败会回滚。</p>'
                '<p><button class=primary>保存</button> <a href="%s">返回</a></p></form></div>'
                % ("编辑入口" if t else "添加入口", action, s["csrf"], v("name"), v("slug"),
                   v("upstream_host"), v("note"), BASE))
        self._send(page("入口", body, s, "", err))

    def target_new(self, method, flash, err):
        s = self._need()
        if not s:
            return
        if method == "POST":
            form = self._form()
            if not self._csrf(s, form):
                return self._send(b"bad csrf", 400)
            data, errors = self.parse_target(form, None)
            if errors:
                return self.target_form(None, data, "; ".join(errors), s)
            with db() as c:
                cur = c.execute("INSERT INTO targets(name,slug,port,note,enabled,created) VALUES(?,?,?,?,1,?)",
                                (data["name"], data["slug"], data["port"], data["note"],
                                 time.strftime("%Y-%m-%d %H:%M:%S")))
                tid = cur.lastrowid
                t = c.execute("SELECT * FROM targets WHERE id=?", (tid,)).fetchone()
            ok, out = apply_target(t)
            if not ok:
                with db() as c:
                    c.execute("DELETE FROM targets WHERE id=?", (tid,))
                return self.target_form(None, data, "nginx 校验失败：" + out[:300], s)
            event(self.client_address[0], "target-add", data["slug"])
            trigger_device_sync()
            return self._redirect("", flash="已添加")
        return self.target_form(None, {}, "", s)

    def target_edit(self, tid, flash, err):
        s = self._need()
        if not s:
            return
        with db() as c:
            t = c.execute("SELECT * FROM targets WHERE id=?", (tid,)).fetchone()
        if not t:
            return self._send(b"not found", 404)
        if self.command == "POST":
            form = self._form()
            if not self._csrf(s, form):
                return self._send(b"bad csrf", 400)
            data, errors = self.parse_target(form, t)
            if errors:
                return self.target_form(t, data, "; ".join(errors), s)
            old_slug = t["slug"]
            with db() as c:
                c.execute("UPDATE targets SET name=?,slug=?,port=?,note=?,upstream_host=? WHERE id=?",
                          (data["name"], data["slug"], data["port"], data["note"], data["upstream_host"], tid))
                t = c.execute("SELECT * FROM targets WHERE id=?", (tid,)).fetchone()
            if old_slug != t["slug"]:
                drop_target(old_slug)
            ok, out = apply_target(t)
            if not ok:
                return self.target_form(t, data, "nginx 校验失败：" + out[:300], s)
            event(self.client_address[0], "target-edit", t["slug"])
            trigger_device_sync()
            return self._redirect("", flash="已保存")
        return self.target_form(t, {}, "", s)

    def parse_target(self, form, old):
        errors = []
        name = (form.get("name") or "").strip()
        if not name or len(name) > 60:
            errors.append("名字必填（≤60）")
        slug = (form.get("slug") or "").strip().lower()
        if not SLUG_RE.match(slug) or not 1 <= int(slug) <= 65535:
            errors.append("设备端口必须是 1-65535 的数字")
        else:
            with db() as c:
                q = "SELECT 1 FROM targets WHERE slug=?"
                args = [slug]
                if old is not None:
                    q += " AND id<>?"
                    args.append(old["id"])
                if c.execute(q, args).fetchone():
                    errors.append("这个设备端口已经有入口了")
        try:
            port = int(form.get("port") or ((10000 + int(slug)) if slug and (10000 + int(slug)) <= 65535 else slug) or 0)
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            errors.append("端口必须是 1-65535")
            port = 0
        note = (form.get("note") or "").strip()[:200]
        uh = (form.get("upstream_host") or "").strip()
        if uh and not re.fullmatch(r"[A-Za-z0-9._:\-]{1,100}", uh):
            errors.append("后端 Host 只能填 host 或 host:port")
        return {"name": name, "slug": slug, "port": port, "note": note, "upstream_host": uh}, errors

    def target_delete(self, tid):
        s = self._need()
        if not s:
            return
        if not self._csrf(s, self._form()):
            return self._send(b"bad csrf", 400)
        with db() as c:
            t = c.execute("SELECT * FROM targets WHERE id=?", (tid,)).fetchone()
        if not t:
            return self._send(b"not found", 404)
        ok, out = drop_target(t["slug"])
        if not ok:
            return self._redirect("", err="nginx 校验失败：" + out[:200])
        with db() as c:
            c.execute("DELETE FROM targets WHERE id=?", (tid,))
        event(self.client_address[0], "target-delete", t["slug"])
        trigger_device_sync()
        self._redirect("", flash="已删除")

    def target_toggle(self, tid):
        s = self._need()
        if not s:
            return
        if not self._csrf(s, self._form()):
            return self._send(b"bad csrf", 400)
        with db() as c:
            t = c.execute("SELECT * FROM targets WHERE id=?", (tid,)).fetchone()
        if not t:
            return self._send(b"not found", 404)
        if t["enabled"]:
            ok, out = drop_target(t["slug"])
            new = 0
        else:
            with db() as c:
                c.execute("UPDATE targets SET enabled=1 WHERE id=?", (tid,))
            t = dict(t)
            t["enabled"] = 1
            ok, out = apply_target(t)
            new = 1
        if not ok:
            return self._redirect("", err="nginx 校验失败：" + out[:200])
        with db() as c:
            c.execute("UPDATE targets SET enabled=? WHERE id=?", (new, tid))
        event(self.client_address[0], "target-toggle", "%s=%s" % (t["slug"], new))
        self._redirect("", flash="已切换")

    def api_sync(self):
        auth = self.headers.get("Authorization", "")
        want = setting("sync_token")
        if not want or not auth.startswith("Bearer ") or not hmac.compare_digest(auth[7:], want):
            return self._send(b'{"ok":0,"error":"bad token"}', 401, {"Content-Type": "application/json"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except Exception:
            return self._send(b'{"ok":0,"error":"bad json"}', 400, {"Content-Type": "application/json"})
        device = (str(data.get("device") or "mu300")).strip()[:40] or "mu300"
        with db() as c:
            rows = c.execute("SELECT * FROM targets ORDER BY id").fetchall()
        # a forward spec is "remote:local:name" and the device splits it on spaces: only plain names go down
        fwd = [{"port": int(r["slug"]), "remote": int(r["port"]),
                "name": r["name"] if re.fullmatch(r"[A-Za-z0-9._-]{1,24}", r["name"] or "") else ""}
               for r in rows]
        pubkey = (data.get("pubkey") or "").strip()
        if pubkey:
            write_device_key(device, pubkey, [x["remote"] for x in fwd])
        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").split(":")[0]
        body = json.dumps({"ok": 1, "targets": len(fwd),
                           "ssh_host": host, "ssh_port": 22, "ssh_user": tunnel_user(), "forwards": fwd},
                          separators=(",", ":")).encode()
        self._send(body, 200, {"Content-Type": "application/json"})

    # -- settings/events ---------------------------------------------------------------------------------------------
    def _browser_table(self, s):
        import hashlib as _h
        me = ""
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie") or "")
        except Exception:
            pass
        m = jar.get("ep_session")
        if m:
            me = _h.sha256(m.value.encode()).hexdigest()[:16]
        rows = []
        with db() as c:
            for r in c.execute("SELECT tok,exp,ip,agent FROM sessions WHERE exp>? ORDER BY exp DESC", (int(time.time()),)):
                sid = _h.sha256(r["tok"].encode()).hexdigest()[:16]
                cur = ' <span class="muted">（当前）</span>' if sid == me else ""
                rows.append(
                    "<tr><td>%s%s</td><td class=ua title=\"%s\">%s</td><td>%s</td><td>"
                    "<form method=post action=\"%ssessions/revoke\"><input type=hidden name=csrf value=\"%s\">"
                    "<input type=hidden name=id value=\"%s\"><button class=danger>移除</button></form></td></tr>"
                    % (html.escape(r["ip"] or ""), cur, html.escape(r["agent"] or ""), html.escape(r["agent"] or ""),
                       time.strftime("%m-%d %H:%M", time.localtime(r["exp"])), BASE, s["csrf"], sid))
        return ("<p class=muted>勾选“记住此浏览器 30 天”登录的会列在这里；移除后该浏览器需要重新登录。</p>"
                "<table><tr><th>地址</th><th>浏览器</th><th>到期</th><th></th></tr>%s</table>"
                % ("".join(rows) or "<tr><td colspan=4 class=muted>暂无</td></tr>"))

    def sessions_view(self, flash, err):
        # browsers are managed on the password page now
        self._redirect("settings", flash=flash or "浏览器管理已合并到本页")

    def session_revoke(self):
        s = self._need()
        if not s:
            return
        form = self._form()
        if not self._csrf(s, form):
            return self._send(b"bad csrf", 400)
        import hashlib as _h
        target = form.get("id", "")
        with db() as c:
            rows = c.execute("SELECT tok FROM sessions").fetchall()
        for r in rows:
            if _h.sha256(r["tok"].encode()).hexdigest()[:16] == target:
                with db() as c:
                    c.execute("DELETE FROM sessions WHERE tok=?", (r["tok"],))
                with SESSIONS_LOCK:
                    SESSIONS.pop(r["tok"], None)
                break
        event(self.client_address[0], "session-revoke", target)
        self._redirect("sessions", flash="已移除")

    def settings(self, method, flash, err):
        s = self._need()
        if not s:
            return
        if method == "POST":
            form = self._form()
            if not self._csrf(s, form):
                return self._send(b"bad csrf", 400)
            kind = form.get("form", "")
            if kind == "password":
                new = form.get("new", "")
                if len(new) < 8:
                    return self._redirect("settings", err="新密码至少 8 位")
                setting("admin_hash", admin_hash(new))
                event(self.client_address[0], "password")
                return self._redirect("settings", flash="密码已更新")
            if kind == "ssh":
                on = form.get("ssh_on") == "1"
                ok, out = set_ssh_entry(on)
                if not ok:
                    return self._redirect("settings", err="nginx 校验失败：" + out[:200])
                setting("ssh_on", "1" if on else "0")
                event(self.client_address[0], "ssh-entry", "on" if on else "off")
                trigger_device_sync()
                return self._redirect("settings", flash="SSH 入口已" + ("开启" if on else "关闭"))
            return self._redirect("settings", err="未知操作")
        with db() as c:
            ssh_on = bool(c.execute("SELECT 1 FROM targets WHERE slug='22' LIMIT 1").fetchone())
        body = ('<h1>设置</h1>'
                '<h2>登录密码</h2><div class=card><form method=post action="%ssettings">'
                '<input type=hidden name=csrf value="%s"><input type=hidden name=form value=password>'
                '<label>新密码（至少 8 位）</label><input type=password name=new minlength=8 required>'
                '<p><button class=primary>保存密码</button></p></form></div>'
                '<h2>SSH 入口</h2><div class=card><form method=post action="%ssettings">'
                '<input type=hidden name=csrf value="%s"><input type=hidden name=form value=ssh>'
                '<label style="display:flex;align-items:center;gap:8px;opacity:1"><input type=checkbox name=ssh_on value=1 style="width:auto"%s> 开启 SSH 入口</label>'
                '<p class=muted style="margin:6px 0 0">开启后隧道会转发 22 端口（服务器 127.0.0.1:10022），关闭则移除该转发并关闭 /22/ 页面。</p>'
                '<p><button>保存开关</button></p></form></div>'
                '<h2>记住的浏览器</h2><div class=card>%s</div>'
                % (BASE, s["csrf"], BASE, s["csrf"], ' checked' if ssh_on else '', self._browser_table(s)))
        self._send(page("设置", body, s, flash, err))

    def events(self, flash, err):
        s = self._need()
        if not s:
            return
        with db() as c:
            rows = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 200").fetchall()
        tr = "".join("<tr><td class=mono>%s</td><td>%s</td><td>%s</td></tr>"
                     % (html.escape(r["ts"]), html.escape(r["action"]),
                        html.escape((r["detail"] or "") + " " + (r["ip"] or ""))) for r in rows)
        body = ("<h1>事件</h1><div class=card><table><tr><th>时间</th><th>动作</th><th>说明</th></tr>%s</table></div>"
                % (tr or "<tr><td colspan=3 class=muted>暂无</td></tr>"))
        self._send(page("事件", body, s, flash, err))


def main():
    load_args()
    init_db()
    sync_token()
    if ARGS.set_password:
        pw = sys.stdin.readline().strip()
        if len(pw) < 10:
            print("password too short (10+)", file=sys.stderr)
            return 1
        setting("admin_hash", admin_hash(pw))
        print("password set")
        return 0
    if not setting("admin_hash"):
        print("edge-panel: no password yet; open the portal and set one", flush=True)
    httpd = ThreadingHTTPServer((ARGS.host, ARGS.port), Handler)
    httpd.daemon_threads = True
    print("edge-panel: http://%s:%d%s (data %s, targets %s)" % (ARGS.host, ARGS.port, BASE, DATA, TARGET_DIR),
          flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
