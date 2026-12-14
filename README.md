# edge-panel

服务器侧的小面板：管理 nginx 反向代理条目和它们的 Basic Auth 账号，看每个条目最近的请求和 401。
单文件 Python（只用标准库），跑在 `127.0.0.1:9099`，由 nginx 以 `https://<域名>/panel/` 对外提供。

```
浏览器 ──► nginx :443  /panel/ ──► 127.0.0.1:9099 (edge-panel, 自己的登录)
                                   │
                                   ├─ 写 /www/server/panel/vhost/nginx/<站点>.conf
                                   ├─ 生成 /var/lib/edge-panel/htpasswd/<站点>.htpasswd（bcrypt）
                                   └─ nginx -t 通过后 reload；失败自动回滚
```

## 功能

- **站点**：名称、监听端口、HTTPS（复用服务器现有证书）、`server_name`、上游（只允许 `127.0.0.1:端口`）、
  Basic Auth 开关、IP 白名单（CIDR）。保存前检查端口占用、`nginx -t`，失败回滚。
- **账号**：每个站点独立的用户表，bcrypt（`htpasswd -nB`）写入 htpasswd，增删、改密即时生效。
- **观测**：每个站点最近 200 条请求、401/403 计数、失败最多的 IP；面板自身的事件（登录、改密、站点变更）。
- **开关**：站点可停用（移走 conf 并 reload，备份留在 `backups/`）。
- **自身安全**：只监听回环；管理员密码用 scrypt（`hashlib.scrypt`）存库；登录限速 5 次/分钟；
  Session Cookie `HttpOnly; SameSite=Strict; Secure`；所有写操作校验 CSRF；输出全部 HTML 转义。

## 安装 / 运行

```sh
sudo install -d -m 700 /opt/edge-panel /var/lib/edge-panel
sudo install -m 755 app.py /opt/edge-panel/app.py

sudo tee /etc/systemd/system/edge-panel.service >/dev/null <<'EOF'
[Unit]
Description=edge-panel - nginx reverse proxy panel
After=network.target nginx.service

[Service]
Type=simple
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 /opt/edge-panel/app.py --host 127.0.0.1 --port 9099 --base /panel/ --data /var/lib/edge-panel
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now edge-panel
```

**没有默认密码。** 第一次打开面板时，任何路径都会跳到 `/panel/setup`，只有在浏览器里设定管理员密码之后才能进入；
设完之后 `/setup` 自动失效，登录页才出现。也可以不经过网页，直接从命令行设：

```sh
printf '%s\n' '你的强密码' | python3 /opt/edge-panel/app.py --set-password --data /var/lib/edge-panel
```

nginx 里把 `/panel/` 交给它（`auth_basic off`，因为它有自己的登录）：

```nginx
location = /panel { return 301 /panel/; }
location ^~ /panel/ {
    auth_basic off;
    proxy_pass http://127.0.0.1:9099;
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

`proxy_pass` **不要**带结尾斜杠，否则应用收到的路径里没有 `/panel/` 前缀。

## 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--host` / `--port` | `127.0.0.1` / `9099` | 监听地址 |
| `--base` | `/` | 对外路径前缀（`/panel/`） |
| `--data` | `/var/lib/edge-panel` | SQLite、htpasswd、备份、初始密码 |
| `--vhost-dir` | `/etc/nginx/conf.d` | 生成的站点文件写到这里（nginx 的 `include` 目录；宝塔是 `/www/server/panel/vhost/nginx`） |
| `--log-dir` | `/var/log/nginx` | 站点访问日志，面板只读（宝塔是 `/www/wwwlogs`） |
| `--cert` / `--key` | 空 | HTTPS 站点的默认证书；不配就只能在站点里用 HTTP |
| `--nginx` | `nginx` | 可执行文件路径（测试时可用 `/bin/true`） |
| `--set-password` | — | 从 stdin 读新管理员密码后退出 |

## 数据与备份

```
/var/lib/edge-panel/
├── panel.db                站点、用户、事件
├── htpasswd/<站点>.htpasswd
└── backups/                被替换/删除的 vhost 备份
```

备份就是打包这个目录。面板重启后内存里的 session 会失效，需要重新登录（这是有意的）。

## 限制

- 只管理**由面板创建**的站点；手工写的 vhost（比如已有的 443 域名站点）不会被列出，也不会被改动。
- 生成的配置用 `$connection_upgrade`（WebSocket），要求 nginx 的 `http {}` 里已有该 `map`（宝塔默认有）。
- 端口占用检查基于本机 bind 测试：绑在具体 IP 上的服务也能检测到，但防火墙/安全组仍需自己在云控制台放行。
- 面板以 root 运行（要写 vhost、reload nginx）。它只监听回环，公网入口是 nginx 的 `/panel/`。
- 首次设置页在密码设定前是公开的（这是“初次使用直接提示设置密码”的代价）：装好后请立刻打开设好，
  或者先用 `--set-password` 设完再对外开放。
