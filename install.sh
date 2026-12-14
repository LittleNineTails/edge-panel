#!/bin/sh
# Install edge-panel on this host: /opt/edge-panel/app.py, a systemd unit, and the data directory.
#
#   sudo sh install.sh                       # nginx from the distribution: /etc/nginx/conf.d, /var/log/nginx
#   sudo sh install.sh --vhost-dir /www/server/panel/vhost/nginx --log-dir /www/wwwlogs \
#        --cert /path/fullchain.pem --key /path/privkey.pem     # e.g. a BT panel host
#
# It does not touch nginx's configuration: add the /panel/ location (see README) yourself.
set -eu

PREFIX=/opt/edge-panel
DATA=/var/lib/edge-panel
BASE=/panel/
PORT=9099
HOST=127.0.0.1
VHOST=/etc/nginx/conf.d
LOG=/var/log/nginx
CERT=
KEY=
NGINX=nginx

while [ $# -gt 0 ]; do
    case $1 in
        --prefix) PREFIX=$2; shift 2 ;;
        --data) DATA=$2; shift 2 ;;
        --base) BASE=$2; shift 2 ;;
        --port) PORT=$2; shift 2 ;;
        --host) HOST=$2; shift 2 ;;
        --vhost-dir) VHOST=$2; shift 2 ;;
        --log-dir) LOG=$2; shift 2 ;;
        --cert) CERT=$2; shift 2 ;;
        --key) KEY=$2; shift 2 ;;
        --nginx) NGINX=$2; shift 2 ;;
        -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" = 0 ] || { echo "run as root (sudo sh install.sh ...)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
[ -f "$HERE/app.py" ] || { echo "app.py is not next to install.sh" >&2; exit 1; }

install -d -m 700 "$PREFIX" "$DATA"
install -m 755 "$HERE/app.py" "$PREFIX/app.py"

ARGS="--host $HOST --port $PORT --base $BASE --data $DATA --vhost-dir $VHOST --log-dir $LOG --nginx $NGINX"
[ -z "$CERT" ] || ARGS="$ARGS --cert $CERT"
[ -z "$KEY" ] || ARGS="$ARGS --key $KEY"

cat > /etc/systemd/system/edge-panel.service <<EOF
[Unit]
Description=edge-panel - nginx reverse proxy panel
After=network.target nginx.service

[Service]
Type=simple
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 $PREFIX/app.py $ARGS
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now edge-panel
sleep 1
systemctl --no-pager --lines=0 status edge-panel || true

cat <<EOF

edge-panel is on http://$HOST:$PORT$BASE (nginx puts it on the public side)

next:
 1. put the /panel/ location into nginx (README) and reload it
 2. open the panel and set the administrator password (there is none until you do)
EOF
