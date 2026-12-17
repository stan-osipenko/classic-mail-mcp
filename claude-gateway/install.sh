#!/usr/bin/env bash
# Separate HTTPS entry for Claude: its own mail container (HTTP, loopback) + OAuth gateway + Caddy site.
# The existing stdio instance and its files are only read, never changed.
#   ./install.sh install https://mail.example.com /path/to/existing/config.json IMAGE
#   ./install.sh remove      stop and disable everything; data stays in $ROOT
#   ./install.sh update      new gateway code from this checkout: test, copy, restart every gateway, check
# Run install again after a mailbox password change: it rebuilds config.json from the existing one.
set -euo pipefail
ROOT=${ROOT:-$HOME/services/mail-claude}
UNIT=mail-claude.service
CONTAINER=mail-claude
BACKEND_PORT=18790
GATEWAY_PORT=18791
CADDY=/etc/caddy/Caddyfile
BEGIN='# BEGIN mail-claude'
END='# END mail-claude'
HERE=$(cd "$(dirname "$0")" && pwd)
umask 077

caddy_without_site() { sudo sed "/^$BEGIN\$/,/^$END\$/d" "$CADDY"; }

caddy_apply() { # $1 = new Caddyfile; the old one is kept and restored if the new one is rejected
    sudo caddy validate --adapter caddyfile --config "$1" >/dev/null 2>&1 || { echo 'Caddy rejected the config; nothing changed'; return 1; }
    local backup="$CADDY.bak-mail-claude-$(date +%Y%m%d%H%M%S)"
    sudo cp -p "$CADDY" "$backup"
    sudo tee "$CADDY" < "$1" >/dev/null
    sudo systemctl reload caddy || { sudo cp -p "$backup" "$CADDY"; sudo systemctl reload caddy; echo 'Caddy reload failed; restored'; return 1; }
    echo "Caddy updated, previous file: $backup"
}

run_tests() { (cd "$HERE" && PYTHONDONTWRITEBYTECODE=1 "$ROOT/venv/bin/python" -W ignore -m unittest -q test_gateway test_mail_wait); }

update() { # code only: config, container and tokens stay; the previous files come back if a gateway does not start
    local units unit port tmp
    "$ROOT/venv/bin/pip" install -q -r "$HERE/requirements.txt"
    run_tests
    for f in gateway.py mail_wait.py; do [ -f "$ROOT/$f" ] && cp -p "$ROOT/$f" "$ROOT/$f.prev"; done
    cp "$HERE/gateway.py" "$HERE/mail_wait.py" "$ROOT/"
    units=$(systemctl list-unit-files 'mail-claude*.service' --no-legend | awk '{print $1}')
    for unit in $units; do
        sudo systemctl restart "$unit"
        port=$(systemctl show -p Environment "$unit" | grep -o 'GATEWAY_PORT=[0-9]*' | cut -d= -f2)
        if ! curl -fsS --retry 15 --retry-delay 1 --retry-all-errors -o /dev/null "http://127.0.0.1:$port/healthz"; then
            echo "$unit does not answer: restoring the previous code"
            for f in gateway.py mail_wait.py; do [ -f "$ROOT/$f.prev" ] && cp -p "$ROOT/$f.prev" "$ROOT/$f"; done
            [ -f "$ROOT/mail_wait.py.prev" ] || rm -f "$ROOT/mail_wait.py"
            for u in $units; do sudo systemctl restart "$u"; done
            exit 1
        fi
        echo "$unit: ok"
    done
    # Wait URLs (/wait/*) must reach the gateways
    if sudo grep -q "^$BEGIN" "$CADDY" && ! sudo sed -n "/^# BEGIN mail-claude/,/^# END mail-claude/p" "$CADDY" | grep -q '/wait/\*'; then
        tmp=$(mktemp)
        sudo sed "/^# BEGIN mail-claude/,/^# END mail-claude/ s|@gateway path /mcp /connect /authorize /token /register /revoke /.well-known/\*\$|& /wait/*|" "$CADDY" > "$tmp"
        caddy_apply "$tmp"; rm -f "$tmp"
    fi
}

remove() {
    local tmp; tmp=$(mktemp)
    if sudo grep -q "^$BEGIN\$" "$CADDY"; then caddy_without_site > "$tmp"; caddy_apply "$tmp"; fi
    rm -f "$tmp"
    sudo systemctl disable --now "$UNIT" 2>/dev/null || true
    sudo docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    echo "Removed. Data is still in $ROOT"
}

install_all() {
    local url=${1%/} source=$2 image=$3 host tmp
    [[ $url =~ ^https://[a-z0-9.-]+$ ]] || { echo 'The public URL must be https://host'; exit 1; }
    host=${url#https://}
    sudo docker image inspect "$image" >/dev/null
    mkdir -p "$ROOT/private" "$ROOT/mail" "$ROOT/data"
    python3 - "$source" "$ROOT" <<'PY'
import json, secrets, sys
from pathlib import Path
source, root = Path(sys.argv[1]), Path(sys.argv[2])
token, target = root/'private/backend-token', root/'mail/config.json'
if not token.exists(): token.write_text(secrets.token_urlsafe(48))
old = json.loads(target.read_text()) if target.exists() else {}
target.write_text(json.dumps({'accounts': json.loads(source.read_text())['accounts'],
    'encryptionKey': old.get('encryptionKey') or secrets.token_urlsafe(48), 'bearerToken': token.read_text().strip()}))
PY
    [ -x "$ROOT/venv/bin/python" ] || python3 -m venv "$ROOT/venv"
    "$ROOT/venv/bin/pip" install -q -r "$HERE/requirements.txt"
    run_tests
    cp "$HERE/gateway.py" "$HERE/mail_wait.py" "$ROOT/"
    sudo docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    sudo docker run -d --name "$CONTAINER" --restart unless-stopped --init --user "$(id -u):$(id -g)" \
        --memory 256m --read-only --tmpfs /tmp:size=32m --cap-drop=ALL --security-opt=no-new-privileges \
        --log-opt max-size=5m --log-opt max-file=3 -p "127.0.0.1:$BACKEND_PORT:8080" \
        --mount "type=bind,src=$ROOT/mail/config.json,dst=/run/secrets/config.json,readonly" \
        --mount "type=bind,src=$ROOT/data,dst=/data" \
        -e TRANSPORT=http -e AUTH_MODE=bearer -e ACCESS_MODE=read-write -e APP_CONFIG_FILE=/run/secrets/config.json \
        "$image" >/dev/null
    sudo tee "/etc/systemd/system/$UNIT" >/dev/null <<UNITFILE
[Unit]
Description=OAuth HTTPS gateway: mail for Claude
After=network-online.target docker.service
Wants=network-online.target

[Service]
User=$(id -un)
WorkingDirectory=$ROOT
Environment=GATEWAY_PUBLIC_URL=$url GATEWAY_PRIVATE=$ROOT/private GATEWAY_PORT=$GATEWAY_PORT
Environment=GATEWAY_BACKEND=http://127.0.0.1:$BACKEND_PORT/mcp
ExecStart=$ROOT/venv/bin/python $ROOT/gateway.py
Restart=always
RestartSec=5
MemoryMax=200M
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=$ROOT/private

[Install]
WantedBy=multi-user.target
UNITFILE
    sudo chmod 644 "/etc/systemd/system/$UNIT"
    sudo systemctl daemon-reload
    sudo systemctl enable "$UNIT"
    sudo systemctl restart "$UNIT"
    for port in $BACKEND_PORT/status $GATEWAY_PORT/healthz; do
        curl -fsS --retry 20 --retry-delay 1 --retry-all-errors -o /dev/null "http://127.0.0.1:$port" || { echo "No answer on $port"; exit 1; }
    done
    tmp=$(mktemp)
    { caddy_without_site; cat <<SITE
$BEGIN
$host {
    log {
        output discard
    }
    @gateway path /mcp /connect /authorize /token /register /revoke /.well-known/* /wait/*
    handle @gateway {
        request_body {
            max_size 12MB
        }
        reverse_proxy 127.0.0.1:$GATEWAY_PORT {
            flush_interval -1
            transport http {
                dial_timeout 5s
                response_header_timeout 180s
            }
        }
    }
    handle {
        respond 404
    }
}
$END
SITE
    } > "$tmp"
    caddy_apply "$tmp"
    rm -f "$tmp"
    echo "Ready: $url/mcp"
    [ -f "$ROOT/private/owner-code.json" ] || echo "Next: GATEWAY_PRIVATE=$ROOT/private $ROOT/venv/bin/python $ROOT/gateway.py new-code"
}

case ${1:-} in
    install) [ $# -eq 4 ] || { sed -n 2,7p "$0"; exit 1; }; install_all "$2" "$3" "$4" ;;
    remove) remove ;;
    update) update ;;
    *) sed -n 2,7p "$0"; exit 1 ;;
esac
