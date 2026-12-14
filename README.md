# edge-panel

服务器侧的一个页面、一个端口：登录之后，把**设备上要访问的服务**列成一排按钮（DSH、路由面板、任意 web 服务），
点哪个就进哪个，入口随时加减；所有入口共用同一个登录。单文件 Python，只用标准库。

```
浏览器 ──► https://服务器:9443/            nginx（TLS，一个端口）
                                     │
                                     ├── /            → edge-panel 页面（登录、入口列表）
                                     ├── /_edge_auth  → 登录校验（nginx auth_request）
                                     └── /3443/      → 127.0.0.1:13080（隧道另一端 = 设备 3080）
                                         /13081/    → 127.0.0.1:13081（设备 192.168.78.1:80）
```

- **一个端口**：nginx 只开 9443（或你选的端口），其余服务都挂在 `/<设备端口>/` 下面；
- **一个登录**：每个 `/t/` 请求先由 nginx 的 `auth_request` 问面板 `/_auth`，没有会话就 401；
- **入口可增删**：页面上的「＋ 添加入口」/「删除」，面板写/删
  `/www/server/portal-targets/<设备端口>.conf`，`nginx -t` 通过后 reload，失败回滚；
- **密码管理**：首次打开是「首次设置」（没有默认密码），之后在「登录密码」页改。

## 入口是什么

一个入口 = 名字 + 设备端口 + 服务器端口：

| 字段 | 例子 | 说明 |
|---|---|---|
| 名字 | `DSH` | 按钮上显示的文字 |
| 设备端口 | `3443` | URL 里的 `/3443/`，就是 MU300 上服务的端口 |
| 服务器端口 | `13080` | 服务器 `127.0.0.1` 上的端口，也就是反向隧道映射出来的那个 |

服务器端口来自设备侧的 `mu300-tunnel`：设备把本机 3080（DSH）映射成服务器的 13080，把 192.168.78.1:80
映射成 13081，面板里就加两个入口：`dsh` → 13080、`panel` → 13081。

> 路径前缀 `/3443/` 会原样转发给后端，所以后端最好支持“挂在子路径下”。DSH 用
> `--public-url https://服务器:9443/3443/ --trusted-host 服务器:9443` 就能工作；不支持的旧程序可能需要
> 单独的端口（那就不是“一个端口”了）。

## 设备同步

门户在首页「设备同步」里给出 **同步地址**（`https://服务器:9443`）和 **同步密钥**。设备的
`mu300-tunnel set --sync-url ... --sync-token ...` 后执行 `mu300-tunnel sync`（LuCI 里是“保存并同步到服务器”），
门户会按转发里的“设备端口”自动建/删入口，并写对应的 nginx location：

- 设备端 `13080:3443:dsh` → 门户 `https://服务器:9443/3443/` → `127.0.0.1:13080`；
- 设备上删掉这条转发再同步，门户的 `/3443/` 也会消失。

同步是设备 → 服务器的单向调用，用 Bearer token 认证；密钥可在首页重置（重置后设备要重新填）。

## 安装

```sh
sudo install -d -m 700 /opt/edge-panel /var/lib/edge-panel /www/server/portal-targets
sudo install -m 755 app.py /opt/edge-panel/app.py

sudo tee /etc/systemd/system/edge-panel.service >/dev/null <<'EOF'
[Unit]
Description=edge-panel - one page for the device services
After=network.target nginx.service

[Service]
Type=simple
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 /opt/edge-panel/app.py --host 127.0.0.1 --port 9099 --base / \
  --data /var/lib/edge-panel --target-dir /www/server/portal-targets --nginx nginx
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now edge-panel
```

nginx 那边一个 server 块（证书换成你自己的）：

```nginx
server {
    listen 9443 ssl;
    http2 on;
    server_name _;
    ssl_certificate     /path/fullchain.pem;
    ssl_certificate_key /path/privkey.pem;
    error_page 497 =301 https://$host:9443$request_uri;

    location = /_edge_auth {
        internal;
        proxy_pass http://127.0.0.1:9099/_auth;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Original-URI $request_uri;
        proxy_set_header Cookie $http_cookie;
    }

    include /www/server/portal-targets/*.conf;     # 面板写的入口

    location / {
        proxy_pass http://127.0.0.1:9099;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

`proxy_pass` 不要带结尾斜杠（否则面板收到的路径没有前缀）。

## 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--host` / `--port` | `127.0.0.1` / `9099` | 只监听回环，公网走 nginx |
| `--base` | `/` | 面板自己的路径前缀 |
| `--data` | `/var/lib/edge-panel` | SQLite、初始密码状态 |
| `--target-dir` | `/www/server/portal-targets` | 每个入口一个 nginx location 文件 |
| `--nginx` | `nginx` | 可执行文件（测试可传 `/bin/true`） |
| `--set-password` | — | 从 stdin 读密码后退出（无网页时的兜底） |

## 安全

- 面板只监听 `127.0.0.1`；公网只有 nginx 的 9443，TLS 由 nginx 终止；
- 管理员密码 scrypt 存库，首次使用必须在网页里设（没有默认值）；登录限速 5 次/分钟；
- 所有 `/t/` 路径都要通过 `auth_request`，没登录直接 401，不会漏出后端；
- 会话 Cookie：`HttpOnly; SameSite=Lax; Secure`（HTTPS 下）；
- 新增/删除入口都校验 CSRF，写 nginx 前先 `nginx -t`，失败回滚。

## 数据

```
/var/lib/edge-panel/panel.db    入口、事件、密码
/www/server/portal-targets/*.conf   每个入口的 nginx location（面板生成）
```

备份打包这两处即可。面板重启后内存里的会话失效，需要重新登录。
