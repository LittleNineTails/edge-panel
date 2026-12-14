#!/usr/bin/env python3
"""edge-panel - a small panel for the nginx reverse-proxy entries of this server and their basic-auth users.

One file, Python's standard library only. It writes nginx vhost files, tests them with `nginx -t`, reloads nginx,
keeps the users' htpasswd files in step with its database, and shows the last requests and 401s of each entry.

    python3 app.py --host 127.0.0.1 --port 9099 --base /panel/ --data /var/lib/edge-panel
                   --vhost-dir /www/server/panel/vhost/nginx --log-dir /www/wwwlogs

The panel itself is served behind nginx (see nginx/panel.conf.example) and has its own login: the administrator
password is hashed with scrypt in the panel's database. Basic-auth users are hashed with bcrypt (apache2-utils'
htpasswd) and never leave the htpasswd files.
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
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --------------------------------------------------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------------------------------------------------
ARGS = None
DATA = None
DB_PATH = None
HTPASSWD_DIR = None
BACKUP_DIR = None
VHOST_DIR = None
LOG_DIR = None
BASE = "/"
CERT = ""
KEY = ""
NGINX_BIN = "nginx"

SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
LOGIN_TRIES = {}
LOGIN_LOCK = threading.Lock()


def load_args():
    global ARGS, DATA, DB_PATH, HTPASSWD_DIR, BACKUP_DIR, VHOST_DIR, LOG_DIR, BASE, CERT, KEY, NGINX_BIN
    p = argparse.ArgumentParser(description="edge-panel: nginx reverse proxies and their users")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9099)
    p.add_argument("--base", default="/", help="URL prefix the panel is served under, e.g. /panel/")
    p.add_argument("--data", default="/var/lib/edge-panel")
    p.add_argument("--vhost-dir", default="/etc/nginx/conf.d", help="directory nginx includes (*.conf)")
    p.add_argument("--log-dir", default="/var/log/nginx")
    p.add_argument("--cert", default="", help="default TLS certificate chain for HTTPS sites")
    p.add_argument("--key", default="", help="default TLS private key for HTTPS sites")
    p.add_argument("--nginx", default="nginx")
    p.add_argument("--set-password", action="store_true", help="read a new administrator password from stdin and exit")
    ARGS = p.parse_args()
    DATA = ARGS.data
    DB_PATH = os.path.join(DATA, "panel.db")
    HTPASSWD_DIR = os.path.join(DATA, "htpasswd")
    BACKUP_DIR = os.path.join(DATA, "backups")
    VHOST_DIR = ARGS.vhost_dir
    LOG_DIR = ARGS.log_dir
    CERT, KEY = ARGS.cert, ARGS.key
    NGINX_BIN = ARGS.nginx
    BASE = ARGS.base if ARGS.base.startswith("/") else "/" + ARGS.base
    if not BASE.endswith("/"):
        BASE += "/"
    os.makedirs(DATA, mode=0o700, exist_ok=True)
    os.makedirs(HTPASSWD_DIR, mode=0o755, exist_ok=True)
    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)


# --------------------------------------------------------------------------------------------------------------------
# database
# --------------------------------------------------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sites (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  port INTEGER NOT NULL,
  tls INTEGER NOT NULL DEFAULT 0,
  server_name TEXT NOT NULL DEFAULT '_',
  upstream TEXT NOT NULL,
  auth INTEGER NOT NULL DEFAULT 1,
  allow TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL,
  username TEXT NOT NULL,
  hash TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created TEXT NOT NULL,
  UNIQUE (site_id, username)
);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, ip TEXT, action TEXT, detail TEXT);
"""


def db():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = ON")
    return c


def init_db():
    with db() as c:
        c.executescript(SCHEMA)


def setting(k, v=None):
    with db() as c:
        if v is None:
            row = c.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
            return row["v"] if row else None
        c.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
        return v


def event(ip, action, detail=""):
    with db() as c:
        c.execute("INSERT INTO events(ts,ip,action,detail) VALUES(?,?,?,?)",
                  (time.strftime("%Y-%m-%d %H:%M:%S"), ip, action, detail[:500]))


# --------------------------------------------------------------------------------------------------------------------
# passwords
# --------------------------------------------------------------------------------------------------------------------
def admin_hash(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$%s$%s" % (salt.hex(), dk.hex())


def admin_verify(pw, stored):
    try:
        kind, salt, want = stored.split("$", 2)
        if kind != "scrypt":
            return False
        dk = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, dklen=32)
        return hmac.compare_digest(dk.hex(), want)
    except Exception:
        return False


def user_hash(pw):
    """bcrypt through apache2-utils' htpasswd, {SHA} without it."""
    try:
        r = subprocess.run(["htpasswd", "-nB", "x"], input=(pw + "\n" + pw + "\n").encode(),
                           capture_output=True, timeout=20)
        if r.returncode == 0 and b":$2" in r.stdout:
            return r.stdout.decode().strip().split(":", 1)[1]
    except Exception:
        pass
    return "{SHA}" + base64.b64encode(hashlib.sha1(pw.encode()).digest()).decode()


# --------------------------------------------------------------------------------------------------------------------
# nginx: render, test, reload
# --------------------------------------------------------------------------------------------------------------------
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.*_-]{1,100}$")
UPSTREAM_RE = re.compile(r"^127\.0\.0\.1:([0-9]{1,5})$")


def render_site(s):
    name = s["name"]
    out = ["# managed by edge-panel for site %r - do not edit by hand; the panel rewrites this file" % name, "server {"]
    if s["tls"]:
        out.append("    listen %d ssl;" % s["port"])
        out.append("    http2 on;")
    else:
        out.append("    listen %d;" % s["port"])
    out.append("    server_name %s;" % s["server_name"])
    if s["tls"]:
        out.append("    ssl_certificate     %s;" % CERT)
        out.append("    ssl_certificate_key %s;" % KEY)
        out.append("    ssl_protocols TLSv1.2 TLSv1.3;")
        out.append("    ssl_prefer_server_ciphers on;")
    if s["auth"]:
        out.append('    auth_basic "edge-panel %s";' % name)
        out.append("    auth_basic_user_file %s/%s.htpasswd;" % (HTPASSWD_DIR, name))
    for net in [x.strip() for x in s["allow"].split(",") if x.strip()]:
        out.append("    allow %s;" % net)
    if s["allow"].strip():
        out.append("    deny all;")
    out.append("    client_max_body_size 0;")
    out.append("    location / {")
    out.append("        proxy_pass http://%s;" % s["upstream"])
    out.append("        proxy_http_version 1.1;")
    out.append("        proxy_set_header Host              $host;")
    out.append("        proxy_set_header X-Real-IP         $remote_addr;")
    out.append("        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;")
    out.append("        proxy_set_header X-Forwarded-Proto $scheme;")
    out.append("        proxy_set_header Upgrade           $http_upgrade;")
    out.append('        proxy_set_header Connection        $connection_upgrade;')
    out.append("        proxy_buffering off;")
    out.append("        proxy_read_timeout 3600s;")
    out.append("        proxy_send_timeout 3600s;")
    out.append("    }")
    out.append("    access_log %s/%s.log;" % (LOG_DIR, name))
    out.append("    error_log  %s/%s.error.log;" % (LOG_DIR, name))
    out.append("}")
    return "\n".join(out) + "\n"


def nginx_cmd(*args):
    return subprocess.run([NGINX_BIN] + list(args), capture_output=True, text=True, timeout=60)


def conf_path(name):
    return os.path.join(VHOST_DIR, name + ".conf")


def port_in_use(port, old_port=None):
    """true when something already listens on port (the same site's own port does not count)."""
    if old_port == port:
        return False
    s = socket.socket()
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def apply_site(s):
    """write the vhost, nginx -t, reload; on a failed test put the old file back."""
    path = conf_path(s["name"])
    new = render_site(s)
    old = None
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            old = f.read()
    tmp = path + ".edge-panel.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(new)
    os.replace(tmp, path)
    test = nginx_cmd("-t")
    if test.returncode != 0:
        if old is None:
            os.unlink(path)
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(old)
        return False, (test.stderr or test.stdout).strip()
    if nginx_cmd("-s", "reload").returncode != 0:
        # -t does not bind sockets: a port already in use only shows at the reload, so put the old file back
        if old is None:
            os.unlink(path)
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(old)
        nginx_cmd("-s", "reload")
        return False, "nginx could not load it (a port already in use?); the previous configuration is back"
    return True, ""


def remove_site_conf(name):
    path = conf_path(name)
    if not os.path.exists(path):
        return True, ""
    with open(path, encoding="utf-8") as f:
        old = f.read()
    os.replace(path, os.path.join(BACKUP_DIR, "%s.%s.conf" % (name, time.strftime("%Y%m%d%H%M%S"))))
    test = nginx_cmd("-t")
    if test.returncode != 0:
        with open(path, "w", encoding="utf-8") as f:
            f.write(old)
        return False, (test.stderr or test.stdout).strip()
    nginx_cmd("-s", "reload")
    return True, ""


def rebuild_htpasswd(site):
    with db() as c:
        rows = c.execute("SELECT username, hash FROM users WHERE site_id=? AND enabled=1 ORDER BY username",
                         (site["id"],)).fetchall()
    path = os.path.join(HTPASSWD_DIR, site["name"] + ".htpasswd")
    body = "".join("%s:%s\n" % (r["username"], r["hash"]) for r in rows)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(body)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


# --------------------------------------------------------------------------------------------------------------------
# validation
# --------------------------------------------------------------------------------------------------------------------
def parse_site_form(form, old=None):
    errors = []
    name = (form.get("name") or "").strip().lower()
    if old is None:
        if not NAME_RE.match(name):
            errors.append("名称只能是小写字母、数字和 -（1-32 位）")
        elif os.path.exists(conf_path(name)):
            errors.append("已有同名站点")
    else:
        name = old["name"]
    try:
        port = int(form.get("port") or 0)
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        errors.append("端口必须是 1-65535")
        port = 0
    tls = 1 if form.get("tls") else 0
    server_name = (form.get("server_name") or "_").strip() or "_"
    if not HOST_RE.match(server_name):
        errors.append("域名只能包含字母、数字、. * _ -")
    upstream = (form.get("upstream") or "").strip()
    m = UPSTREAM_RE.match(upstream)
    if not m or not 1 <= int(m.group(1)) <= 65535:
        errors.append("上游必须是 127.0.0.1:端口")
    allow = ",".join(x.strip() for x in (form.get("allow") or "").split(",") if x.strip())
    for net in allow.split(","):
        if not net:
            continue
        try:
            ipaddress.ip_network(net, strict=False)
        except ValueError:
            errors.append("白名单里有无效的网段：%s" % net)
    auth = 1 if form.get("auth") else 0
    if auth:
        with db() as c:
            n = c.execute("SELECT COUNT(*) n FROM users WHERE site_id=? AND enabled=1",
                          (old["id"] if old else -1,)).fetchone()["n"]
        if old is not None and n == 0:
            errors.append("开启 Basic Auth 至少需要一个启用中的用户")
    return {
        "name": name, "port": port, "tls": tls, "server_name": server_name,
        "upstream": upstream, "auth": auth, "allow": allow,
    }, errors


# --------------------------------------------------------------------------------------------------------------------
# html
# --------------------------------------------------------------------------------------------------------------------
CSS = """
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 -apple-system,'Segoe UI',Roboto,'Noto Sans SC',sans-serif;background:#f5f6f8;color:#1c1e21}
@media(prefers-color-scheme:dark){body{background:#141518;color:#e6e7e9}header{background:#1c1e22!important}}
header{background:#fff;border-bottom:1px solid #e3e5e8;padding:0 24px;display:flex;align-items:center;gap:24px;height:56px}
header b{font-size:16px}header a{color:inherit;text-decoration:none;opacity:.75}header a:hover{opacity:1}
main{max-width:1080px;margin:0 auto;padding:24px}
h1{font-size:20px;margin:0 0 16px}h2{font-size:16px;margin:24px 0 10px}
.card{background:#fff;border:1px solid #e3e5e8;border-radius:10px;padding:18px;margin-bottom:18px}
@media(prefers-color-scheme:dark){.card{background:#1c1e22;border-color:#2b2e34}}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #eceef1;vertical-align:top}
@media(prefers-color-scheme:dark){th,td{border-color:#2b2e34}}
input,select{font:inherit;padding:7px 9px;border:1px solid #cfd3d8;border-radius:7px;background:transparent;color:inherit;width:100%}
label{display:block;font-size:13px;opacity:.7;margin:10px 0 4px}
button{font:inherit;padding:8px 14px;border-radius:7px;border:1px solid #cfd3d8;background:#fff;cursor:pointer;color:inherit}
@media(prefers-color-scheme:dark){button{background:#26292f;border-color:#3a3e45}}
button.primary{background:#2f6feb;border-color:#2f6feb;color:#fff}
button.danger{color:#c0392b;border-color:#e0b4ae}
.row{display:flex;gap:12px;flex-wrap:wrap}.row>*{flex:1;min-width:180px}
.muted{opacity:.6;font-size:13px}.pill{padding:1px 8px;border-radius:99px;font-size:12px;background:#e8f0fe;color:#1a56db}
.pill.off{background:#fde8e8;color:#c81e1e}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.flash{padding:10px 14px;border-radius:8px;margin-bottom:16px;background:#e8f5e9;border:1px solid #b7dfb9}
.flash.err{background:#fdecea;border-color:#f5c2bd}
pre{overflow:auto;background:#0f1115;color:#d6d8dc;padding:12px;border-radius:8px;font-size:12px;max-height:340px}
"""


def setup_page(token, err=""):
    body = ('<div class="card" style="max-width:420px;margin:8vh auto">'
            '<h1>首次设置</h1>'
            '<p class=muted>还没有管理员密码。设置之后才能进入；密码至少 10 位。</p>'
            '<form method="post" action="%ssetup">'
            '<input type=hidden name=token value="%s">'
            '<label>新密码</label><input type=password name=password autofocus required minlength=10>'
            '<label>再输一次</label><input type=password name=confirm required minlength=10>'
            '<div style="margin-top:14px"><button class=primary>设置并进入</button></div>'
            '</form>%s</div>'
            % (BASE, token, ('<div class="flash err">%s</div>' % html.escape(err)) if err else ""))
    return page("首次设置", body)


def page(title, body, sess=None, flash="", err=""):
    nav = ""
    if sess:
        nav = ('<a href="%s">站点</a><a href="%ssettings">设置</a><a href="%sevents">事件</a>'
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
            "<title>%s - edge-panel</title><style>%s</style></head><body>"
            "<header><b>edge-panel</b>%s</header><main>%s%s</main></body></html>"
            % (html.escape(title), CSS, nav, msg, body)).encode()


def login_page(err=""):
    body = ('<div class="card" style="max-width:380px;margin:8vh auto">'
            '<h1>edge-panel</h1>'
            '<form method="post" action="%slogin">'
            '<label>管理员密码</label><input type=password name=password autofocus required>'
            '<div style="margin-top:14px"><button class=primary>登录</button></div>'
            '</form></div>' % BASE)
    return page("登录", body, None, "", err)


# --------------------------------------------------------------------------------------------------------------------
# first run
# --------------------------------------------------------------------------------------------------------------------
def needs_setup():
    return not setting("admin_hash")


def setup_token():
    tok = setting("setup_token")
    if not tok:
        tok = setting("setup_token", secrets.token_urlsafe(24))
    return tok


# --------------------------------------------------------------------------------------------------------------------
# sessions
# --------------------------------------------------------------------------------------------------------------------
def new_session(ip):
    tok = secrets.token_urlsafe(32)
    with SESSIONS_LOCK:
        SESSIONS[tok] = {"csrf": secrets.token_urlsafe(24), "exp": time.time() + 8 * 3600, "ip": ip}
    return tok


def get_session(handler):
    cookie = handler.headers.get("Cookie")
    if not cookie:
        return None
    jar = http.cookies.SimpleCookie()
    try:
        jar.load(cookie)
    except Exception:
        return None
    m = jar.get("ep_session")
    if not m:
        return None
    with SESSIONS_LOCK:
        s = SESSIONS.get(m.value)
        if not s:
            return None
        if s["exp"] < time.time():
            SESSIONS.pop(m.value, None)
            return None
        return s


def drop_session(handler):
    cookie = handler.headers.get("Cookie")
    if not cookie:
        return
    jar = http.cookies.SimpleCookie()
    jar.load(cookie)
    m = jar.get("ep_session")
    if m:
        with SESSIONS_LOCK:
            SESSIONS.pop(m.value, None)


# --------------------------------------------------------------------------------------------------------------------
# log reading
# --------------------------------------------------------------------------------------------------------------------
ACCESS_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) ')


def read_log(name, limit=400):
    path = os.path.join(LOG_DIR, name + ".log")
    rows = []
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 200 * 1024))
            data = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return rows
    for line in data[-limit:]:
        m = ACCESS_RE.match(line)
        if m:
            rows.append({"ip": m.group(1), "time": m.group(2), "request": m.group(3), "status": m.group(4)})
    return rows


# --------------------------------------------------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------------------------------------------------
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
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, target, flash="", err=""):
        q = urllib.parse.urlencode({k: v for k, v in (("msg", flash), ("err", err)) if v})
        loc = BASE + target + (("?" + q) if q else "")
        self._send(b"", 303, {"Location": loc})

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1024 * 1024:
            return {}
        raw = self.rfile.read(n).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}

    def _cookie_header(self, tok):
        attrs = "Path=%s; HttpOnly; SameSite=Strict" % BASE
        if self.headers.get("X-Forwarded-Proto") == "https":
            attrs += "; Secure"
        return {"Set-Cookie": "ep_session=%s; %s; Max-Age=28800" % (tok, attrs)}

    def _rel(self):
        path = urllib.parse.urlsplit(self.path).path
        if not path.startswith(BASE):
            return None
        return path[len(BASE):].strip("/")

    def _need_session(self):
        s = get_session(self)
        if not s:
            self._send(b"", 303, {"Location": BASE + "login"})
        return s

    def _check_csrf(self, s, form):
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
        if needs_setup() and rel != "setup":
            return self._send(b"", 303, {"Location": BASE + "setup"})
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        flash = q.get("msg", [""])[0]
        err = q.get("err", [""])[0]
        if rel in ("", "/"):
            return self.dashboard(flash, err)
        if rel == "login":
            return self.login(method)
        if rel == "setup":
            return self.setup_view(method)
        if rel == "logout" and method == "POST":
            return self.logout()
        if rel == "settings":
            return self.settings(method, flash, err)
        if rel == "events":
            return self.events(flash, err)
        if rel == "site/new":
            return self.site_new(method, flash, err)
        m = re.fullmatch(r"site/([0-9]+)", rel)
        if m:
            return self.site_show(int(m.group(1)), flash, err)
        m = re.fullmatch(r"site/([0-9]+)/edit", rel)
        if m:
            return self.site_edit(int(m.group(1)), err)
        m = re.fullmatch(r"site/([0-9]+)/save", rel)
        if m and method == "POST":
            return self.site_save(int(m.group(1)))
        m = re.fullmatch(r"site/([0-9]+)/toggle", rel)
        if m and method == "POST":
            return self.site_toggle(int(m.group(1)))
        m = re.fullmatch(r"site/([0-9]+)/delete", rel)
        if m and method == "POST":
            return self.site_delete(int(m.group(1)))
        m = re.fullmatch(r"site/([0-9]+)/user", rel)
        if m and method == "POST":
            return self.user_add(int(m.group(1)))
        m = re.fullmatch(r"site/([0-9]+)/user/([0-9]+)/delete", rel)
        if m and method == "POST":
            return self.user_delete(int(m.group(1)), int(m.group(2)))
        m = re.fullmatch(r"site/([0-9]+)/user/([0-9]+)/password", rel)
        if m and method == "POST":
            return self.user_password(int(m.group(1)), int(m.group(2)))
        return self._send(b"not found", 404)

    # -- pages -------------------------------------------------------------------------------------------------------
    def dashboard(self, flash, err):
        s = self._need_session()
        if not s:
            return
        with db() as c:
            sites = c.execute("""SELECT s.*, (SELECT COUNT(*) FROM users u WHERE u.site_id=s.id AND u.enabled=1) users
                                 FROM sites s ORDER BY s.id""").fetchall()
        rows = []
        for x in sites:
            state = '<span class="pill">启用</span>' if x["enabled"] else '<span class="pill off">停用</span>'
            auth = "开" if x["auth"] else "关"
            rows.append(
                "<tr><td><a href='%ssite/%d'>%s</a></td><td class=mono>%s%d%s</td><td>%s</td>"
                "<td class=mono>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                "<td><form method=post action='%ssite/%d/toggle' style=display:inline>"
                "<input type=hidden name=csrf value='%s'><button>%s</button></form> "
                "<form method=post action='%ssite/%d/delete' style=display:inline onsubmit=\"return confirm('删除站点 %s？')\">"
                "<input type=hidden name=csrf value='%s'><button class=danger>删除</button></form></td></tr>"
                % (BASE, x["id"], html.escape(x["name"]), "", x["port"], "", x["server_name"],
                   html.escape(x["upstream"]), auth, x["users"], state,
                   BASE, x["id"], s["csrf"], "停用" if x["enabled"] else "启用",
                   BASE, x["id"], html.escape(x["name"]), s["csrf"]))
        body = ("<h1>站点</h1><div class=card><table><tr><th>名称</th><th>监听</th><th>域名</th><th>上游</th>"
                "<th>认证</th><th>用户</th><th>状态</th><th></th></tr>%s</table>"
                "<p style='margin-top:16px'><a href='%ssite/new'><button class=primary>新增站点</button></a></p></div>"
                % ("".join(rows) or "<tr><td colspan=8 class=muted>还没有站点</td></tr>", BASE))
        self._send(page("站点", body, s, flash, err))

    def login(self, method):
        ip = self.headers.get("X-Real-IP") or self.client_address[0]
        if method == "GET":
            return self._send(login_page())
        form = self._form()
        now = time.time()
        with LOGIN_LOCK:
            tries = [t for t in LOGIN_TRIES.get(ip, []) if now - t < 60]
            if len(tries) >= 5:
                return self._send(login_page("尝试过于频繁，请一分钟后再试"), 429)
            LOGIN_TRIES[ip] = tries
        if needs_setup():
            return self._send(b"", 303, {"Location": BASE + "setup"})
        stored = setting("admin_hash")
        pw = form.get("password", "")
        if not pw or not stored or not admin_verify(pw, stored):
            with LOGIN_LOCK:
                LOGIN_TRIES.setdefault(ip, []).append(now)
            event(ip, "login-failed")
            time.sleep(0.3)
            return self._send(login_page("密码不正确"), 401)
        tok = new_session(ip)
        event(ip, "login")
        self._send(b"", 303, {"Location": BASE, **self._cookie_header(tok)})

    def setup_view(self, method):
        if not needs_setup():
            return self._send(b"", 303, {"Location": BASE})
        ip = self.headers.get("X-Real-IP") or self.client_address[0]
        if method == "GET":
            tok = setup_token()
            return self._send(setup_page(tok), 200,
                              {"Set-Cookie": "ep_setup=%s; Path=%s; HttpOnly; SameSite=Strict; Max-Age=3600"
                               % (tok, BASE)})
        form = self._form()
        cookie = ""
        raw = self.headers.get("Cookie")
        if raw:
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(raw)
                m = jar.get("ep_setup")
                cookie = m.value if m else ""
            except Exception:
                cookie = ""
        if not cookie or not hmac.compare_digest(form.get("token", ""), cookie) \
                or not hmac.compare_digest(cookie, setup_token()):
            return self._send(setup_page(setup_token(), "页面已过期，请刷新后重试"), 400,
                              {"Set-Cookie": "ep_setup=%s; Path=%s; HttpOnly; SameSite=Strict; Max-Age=3600"
                               % (setup_token(), BASE)})
        pw, pw2 = form.get("password", ""), form.get("confirm", "")
        if len(pw) < 10:
            return self._send(setup_page(setup_token(), "密码至少 10 位"), 400)
        if pw != pw2:
            return self._send(setup_page(setup_token(), "两次输入不一致"), 400)
        setting("admin_hash", admin_hash(pw))
        with db() as c:
            c.execute("DELETE FROM settings WHERE k='setup_token'")
        tok = new_session(ip)
        event(ip, "setup")
        self._send(b"", 303, {"Location": BASE, **self._cookie_header(tok)})

    def logout(self):
        s = get_session(self)
        if s and self._check_csrf(s, self._form()):
            drop_session(self)
        self._send(b"", 303, {"Location": BASE + "login"})

    def settings(self, method, flash, err):
        s = self._need_session()
        if not s:
            return
        if method == "POST":
            form = self._form()
            if not self._check_csrf(s, form):
                return self._send(b"bad csrf", 400)
            cur, new = form.get("current", ""), form.get("new", "")
            if not admin_verify(cur, setting("admin_hash") or ""):
                return self._redirect("settings", err="当前密码不正确")
            if len(new) < 10:
                return self._redirect("settings", err="新密码至少 10 位")
            setting("admin_hash", admin_hash(new))
            event(self.client_address[0], "admin-password")
            return self._redirect("settings", flash="管理员密码已更新")
        body = ("<h1>设置</h1><div class=card><h2>修改管理员密码</h2>"
                "<form method=post action='%ssettings'><input type=hidden name=csrf value='%s'>"
                "<label>当前密码</label><input type=password name=current required>"
                "<label>新密码（至少 10 位）</label><input type=password name=new required>"
                "<p><button class=primary>保存</button></p></form></div>" % (BASE, s["csrf"]))
        self._send(page("设置", body, s, flash, err))

    def events(self, flash, err):
        s = self._need_session()
        if not s:
            return
        with db() as c:
            rows = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 200").fetchall()
        tr = "".join("<tr><td class=mono>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                     % (html.escape(r["ts"]), html.escape(r["ip"] or ""), html.escape(r["action"]),
                        html.escape(r["detail"] or "")) for r in rows)
        body = ("<h1>事件</h1><div class=card><table><tr><th>时间</th><th>IP</th><th>动作</th><th>说明</th></tr>%s</table></div>"
                % (tr or "<tr><td colspan=4 class=muted>暂无</td></tr>"))
        self._send(page("事件", body, s, flash, err))

    def site_new(self, method, flash, err):
        s = self._need_session()
        if not s:
            return
        if method == "POST":
            form = self._form()
            if not self._check_csrf(s, form):
                return self._send(b"bad csrf", 400)
            data, errors = parse_site_form(form, None)
            if not errors and port_in_use(data["port"]):
                errors.append("端口 %d 已被占用" % data["port"])
            if errors:
                return self.site_form(None, data, "; ".join(errors), s)
            with db() as c:
                cur = c.execute("""INSERT INTO sites(name,port,tls,server_name,upstream,auth,allow,enabled,created)
                                   VALUES(?,?,?,?,?,?,?,1,?)""",
                                (data["name"], data["port"], data["tls"], data["server_name"], data["upstream"],
                                 data["auth"], data["allow"], time.strftime("%Y-%m-%d %H:%M:%S")))
                site_id = cur.lastrowid
            rebuild_htpasswd({"id": site_id, "name": data["name"]})
            with db() as c:
                site = c.execute("SELECT * FROM sites WHERE id=?", (site_id,)).fetchone()
            ok, out = apply_site(site)
            if not ok:
                with db() as c:
                    c.execute("DELETE FROM sites WHERE id=?", (site_id,))
                return self.site_form(None, data, "nginx 校验失败：" + out[:400], s)
            event(self.client_address[0], "site-create", data["name"])
            return self._redirect("site/%d" % site_id, flash="站点已创建")
        return self.site_form(None, {"tls": 1, "server_name": "_", "auth": 1, "allow": ""}, "", s)

    def site_form(self, site, data, err, s):
        d = dict(data or {})
        cur = site or {"name": "", "port": 8443, "tls": 1, "server_name": "_", "upstream": "127.0.0.1:13080",
                       "auth": 1, "allow": ""}
        val = lambda k, dv="": html.escape(str(d.get(k, cur[k] if k in cur else dv)))
        checked = lambda k: " checked" if (d.get(k, cur[k] if k in cur else 0)) else ""
        title = "编辑站点" if site else "新增站点"
        body = ("<h1>%s</h1><div class=card><form method=post action='%s'>"
                "<input type=hidden name=csrf value='%s'>"
                "<div class=row><div><label>名称（小写字母/数字/-）</label><input name=name value='%s'%s></div>"
                "<div><label>监听端口</label><input name=port type=number min=1 max=65535 value='%s'></div></div>"
                "<div class=row><div><label>域名 / server_name（_ 表示任意）</label><input name=server_name value='%s'></div>"
                "<div><label>上游（只允许 127.0.0.1:端口）</label><input name=upstream value='%s'></div></div>"
                "<div class=row><div><label><input type=checkbox name=tls value=1 style=width:auto%s> HTTPS（用服务器现有证书）</label></div>"
                "<div><label><input type=checkbox name=auth value=1 style=width:auto%s> 开启 Basic Auth</label></div></div>"
                "<label>IP 白名单（逗号分隔 CIDR，留空表示不限制）</label><input name=allow value='%s'>"
                "<p class=muted>保存时 nginx 会先 -t 校验，失败会回滚。</p>"
                "<p><button class=primary>保存</button> <a href='%s'>返回</a></p></form></div>"
                % (title, "%ssite/%d/save" % (BASE, site["id"]) if site else BASE + "site/new",
                   s["csrf"], val("name"), " readonly" if site else "", val("port"), val("server_name"), val("upstream"),
                   checked("tls"), checked("auth"), val("allow"), BASE))
        self._send(page(title, body, s, "", err))

    def site_show(self, sid, flash, err):
        s = self._need_session()
        if not s:
            return
        with db() as c:
            site = c.execute("SELECT * FROM sites WHERE id=?", (sid,)).fetchone()
            users = c.execute("SELECT * FROM users WHERE site_id=? ORDER BY username", (sid,)).fetchall()
        if not site:
            return self._send(b"not found", 404)

        urows = "".join(
            "<tr><td class=mono>%s</td><td>%s</td><td>%s</td><td>"
            "<form method=post action='%ssite/%d/user/%d/password' style=display:inline>"
            "<input type=hidden name=csrf value='%s'><input name=password placeholder='新密码' style='width:140px'>"
            "<button>改密</button></form> "
            "<form method=post action='%ssite/%d/user/%d/delete' style=display:inline onsubmit=\"return confirm('删除用户 %s？')\">"
            "<input type=hidden name=csrf value='%s'><button class=danger>删除</button></form></td></tr>"
            % (html.escape(u["username"]), "启用" if u["enabled"] else "停用", html.escape(u["created"]),
               BASE, sid, u["id"], s["csrf"], BASE, sid, u["id"], html.escape(u["username"]), s["csrf"])
            for u in users)
        logs = read_log(site["name"], 200)
        bad = sum(1 for r in logs if r["status"] in ("401", "403"))
        top = {}
        for r in logs:
            if r["status"] == "401":
                top[r["ip"]] = top.get(r["ip"], 0) + 1
        top_s = ", ".join("%s ×%d" % (html.escape(k), v) for k, v in sorted(top.items(), key=lambda x: -x[1])[:5]) or "无"
        logrows = "".join("<tr><td class=mono>%s</td><td class=mono>%s</td><td class=mono>%s</td><td>%s</td></tr>"
                          % (html.escape(r["ip"]), html.escape(r["time"]), html.escape(r["request"][:80]),
                             r["status"]) for r in reversed(logs[-40:]))
        body = ("<h1>%s</h1>"
                "<div class=card><table>"
                "<tr><th>监听</th><td class=mono>%d%s</td></tr>"
                "<tr><th>域名</th><td>%s</td></tr>"
                "<tr><th>上游</th><td class=mono>%s</td></tr>"
                "<tr><th>Basic Auth</th><td>%s</td></tr>"
                "<tr><th>白名单</th><td>%s</td></tr>"
                "<tr><th>状态</th><td>%s</td></tr></table>"
                "<p style='margin-top:14px'><a href='%ssite/%d/edit'><button>编辑</button></a> "
                "<form method=post action='%ssite/%d/toggle' style=display:inline><input type=hidden name=csrf value='%s'>"
                "<button>%s</button></form></p></div>"
                "<div class=card><h2>账号（Basic Auth）</h2><table><tr><th>用户名</th><th>状态</th><th>创建</th><th></th></tr>%s</table>"
                "<form method=post action='%ssite/%d/user' style='margin-top:14px'>"
                "<input type=hidden name=csrf value='%s'><div class=row>"
                "<div><label>用户名</label><input name=username></div>"
                "<div><label>密码</label><input name=password type=password></div>"
                "<div style='flex:0 0 auto;min-width:0'><label>&nbsp;</label><button class=primary>添加</button></div>"
                "</div></form></div>"
                "<div class=card><h2>最近请求</h2><p class=muted>401/403：%d 次；失败最多的 IP：%s</p>"
                "<table><tr><th>IP</th><th>时间</th><th>请求</th><th>状态</th></tr>%s</table></div>"
                % (html.escape(site["name"]), site["port"], " ssl" if site["tls"] else "", html.escape(site["server_name"]),
                   html.escape(site["upstream"]), "开" if site["auth"] else "关", html.escape(site["allow"] or "—"),
                   "启用" if site["enabled"] else "停用", BASE, sid, BASE, sid, s["csrf"],
                   "停用" if site["enabled"] else "启用", urows or "<tr><td colspan=4 class=muted>还没有用户</td></tr>",
                   BASE, sid, s["csrf"], bad, top_s,
                   logrows or "<tr><td colspan=4 class=muted>没有日志</td></tr>"))
        self._send(page(site["name"], body, s, flash, err))

    def site_edit_with_error(self, site, err, s):
        return self.site_form(site, dict(site), err, s)

    def site_edit(self, sid, err):
        s = self._need_session()
        if not s:
            return
        with db() as c:
            site = c.execute("SELECT * FROM sites WHERE id=?", (sid,)).fetchone()
        if not site:
            return self._send(b"not found", 404)
        self.site_form(site, dict(site), err, s)

    def site_save(self, sid):
        s = self._need_session()
        if not s:
            return
        form = self._form()
        if not self._check_csrf(s, form):
            return self._send(b"bad csrf", 400)
        with db() as c:
            site = c.execute("SELECT * FROM sites WHERE id=?", (sid,)).fetchone()
        if not site:
            return self._send(b"not found", 404)
        data, errors = parse_site_form(form, site)
        if not errors and port_in_use(data["port"], site["port"]):
            errors.append("端口 %d 已被占用" % data["port"])
        if errors:
            return self.site_form(site, data, "; ".join(errors), s)
        with db() as c:
            c.execute("UPDATE sites SET port=?,tls=?,server_name=?,upstream=?,auth=?,allow=? WHERE id=?",
                      (data["port"], data["tls"], data["server_name"], data["upstream"], data["auth"], data["allow"], sid))
        with db() as c:
            site = c.execute("SELECT * FROM sites WHERE id=?", (sid,)).fetchone()
        rebuild_htpasswd(site)
        ok, out = apply_site(site)
        if not ok:
            return self.site_form(site, data, "nginx 校验失败：" + out[:400], s)
        event(self.client_address[0], "site-update", site["name"])
        self._redirect("site/%d" % sid, flash="已保存")

    def site_toggle(self, sid):
        s = self._need_session()
        if not s:
            return
        if not self._check_csrf(s, self._form()):
            return self._send(b"bad csrf", 400)
        with db() as c:
            site = c.execute("SELECT * FROM sites WHERE id=?", (sid,)).fetchone()
        if not site:
            return self._send(b"not found", 404)
        if site["enabled"]:
            ok, out = remove_site_conf(site["name"])
            new = 0
        else:
            with db() as c:
                c.execute("UPDATE sites SET enabled=1 WHERE id=?", (sid,))
            site = dict(site)
            site["enabled"] = 1
            ok, out = apply_site(site)
            new = 1
        if not ok:
            return self._redirect("site/%d" % sid, err="nginx 校验失败：" + out[:300])
        with db() as c:
            c.execute("UPDATE sites SET enabled=? WHERE id=?", (new, sid))
        event(self.client_address[0], "site-toggle", "%s -> %s" % (site["name"], new))
        self._redirect("site/%d" % sid, flash="已切换")

    def site_delete(self, sid):
        s = self._need_session()
        if not s:
            return
        if not self._check_csrf(s, self._form()):
            return self._send(b"bad csrf", 400)
        with db() as c:
            site = c.execute("SELECT * FROM sites WHERE id=?", (sid,)).fetchone()
        if not site:
            return self._send(b"not found", 404)
        ok, out = remove_site_conf(site["name"])
        if not ok:
            return self._redirect("site/%d" % sid, err="nginx 校验失败：" + out[:300])
        with db() as c:
            c.execute("DELETE FROM users WHERE site_id=?", (sid,))
            c.execute("DELETE FROM sites WHERE id=?", (sid,))
        try:
            os.unlink(os.path.join(HTPASSWD_DIR, site["name"] + ".htpasswd"))
        except OSError:
            pass
        event(self.client_address[0], "site-delete", site["name"])
        self._redirect("", flash="站点已删除")

    def user_add(self, sid):
        s = self._need_session()
        if not s:
            return
        form = self._form()
        if not self._check_csrf(s, form):
            return self._send(b"bad csrf", 400)
        with db() as c:
            site = c.execute("SELECT * FROM sites WHERE id=?", (sid,)).fetchone()
        if not site:
            return self._send(b"not found", 404)
        name = (form.get("username") or "").strip()
        pw = form.get("password") or ""
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", name):
            return self._redirect("site/%d" % sid, err="用户名只能是字母、数字、. _ -（1-32 位）")
        if len(pw) < 8:
            return self._redirect("site/%d" % sid, err="密码至少 8 位")
        try:
            with db() as c:
                c.execute("INSERT INTO users(site_id,username,hash,enabled,created) VALUES(?,?,?,1,?)",
                          (sid, name, user_hash(pw), time.strftime("%Y-%m-%d %H:%M:%S")))
        except sqlite3.IntegrityError:
            return self._redirect("site/%d" % sid, err="用户已存在")
        rebuild_htpasswd(dict(site))
        event(self.client_address[0], "user-add", "%s/%s" % (site["name"], name))
        self._redirect("site/%d" % sid, flash="用户已添加")

    def user_delete(self, sid, uid):
        s = self._need_session()
        if not s:
            return
        if not self._check_csrf(s, self._form()):
            return self._send(b"bad csrf", 400)
        with db() as c:
            site = c.execute("SELECT * FROM sites WHERE id=?", (sid,)).fetchone()
            c.execute("DELETE FROM users WHERE id=? AND site_id=?", (uid, sid))
        if site:
            rebuild_htpasswd(dict(site))
            event(self.client_address[0], "user-delete", site["name"])
        self._redirect("site/%d" % sid, flash="用户已删除")

    def user_password(self, sid, uid):
        s = self._need_session()
        if not s:
            return
        form = self._form()
        if not self._check_csrf(s, form):
            return self._send(b"bad csrf", 400)
        pw = form.get("password") or ""
        if len(pw) < 8:
            return self._redirect("site/%d" % sid, err="密码至少 8 位")
        with db() as c:
            site = c.execute("SELECT * FROM sites WHERE id=?", (sid,)).fetchone()
            c.execute("UPDATE users SET hash=? WHERE id=? AND site_id=?", (user_hash(pw), uid, sid))
        if site:
            rebuild_htpasswd(dict(site))
            event(self.client_address[0], "user-password", site["name"])
        self._redirect("site/%d" % sid, flash="密码已更新")


# --------------------------------------------------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------------------------------------------------
def main():
    load_args()
    init_db()
    if ARGS.set_password:
        pw = sys.stdin.readline().strip()
        if len(pw) < 10:
            print("password too short (10+)", file=sys.stderr)
            return 1
        setting("admin_hash", admin_hash(pw))
        print("administrator password set")
        return 0
    if not setting("admin_hash"):
        print("edge-panel: no administrator password yet; open %ssetup in the browser and set one" % BASE, flush=True)
    httpd = ThreadingHTTPServer((ARGS.host, ARGS.port), Handler)
    httpd.daemon_threads = True
    print("edge-panel: http://%s:%d%s (data %s)" % (ARGS.host, ARGS.port, BASE, DATA), flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
