#!/usr/bin/env bash
# Separate sign-in for one more person to the mail server set up by install.sh: own address, own code, own tokens.
# The mail container is shared; the main entry is not changed.
#   ./owner.sh add NAME https://mail-name.example.com PORT
#   ./owner.sh remove NAME      stop and disable; data stays in $ROOT/owners/NAME
# Then create the personal code: GATEWAY_PRIVATE=$ROOT/owners/NAME $ROOT/venv/bin/python $ROOT/gateway.py new-code
set -euo pipefail
ROOT=${ROOT:-$HOME/services/mail-claude}
BACKEND_PORT=18790
CADDY=/etc/caddy/Caddyfile
CMD=${1:-}; NAME=${2:-}
[[ $CMD =~ ^(add|remove)$ && $NAME =~ ^[a-z][a-z0-9-]{1,20}$ ]] || { sed -n 2,7p "$0"; exit 1; }
UNIT=mail-claude-$NAME.service
BEGIN="# BEGIN mail-claude-$NAME"
END="# END mail-claude-$NAME"
DIR=$ROOT/owners/$NAME
umask 077

caddy_without_site() { sudo sed "/^$BEGIN\$/,/^$END\$/d" "$CADDY"; }

caddy_apply() { # $1 = new Caddyfile; the old one is kept and restored if the new one is rejected
    sudo caddy validate --adapter caddyfile --config "$1" >/dev/null 2>&1 || { echo 'Caddy rejected the config; nothing changed'; return 1; }
    local backup="$CADDY.bak-mail-claude-$NAME-$(date +%Y%m%d%H%M%S)"
    sudo cp -p "$CADDY" "$backup"
    sudo tee "$CADDY" < "$1" >/dev/null
    sudo systemctl reload caddy || { sudo cp -p "$backup" "$CADDY"; sudo systemctl reload caddy; echo 'Caddy reload failed; restored'; return 1; }
    echo "Caddy updated, previous file: $backup"
}

if [ "$CMD" = remove ]; then
    tmp=$(mktemp)
    if sudo grep -q "^$BEGIN\$" "$CADDY"; then caddy_without_site > "$tmp"; caddy_apply "$tmp"; fi
    rm -f "$tmp"
    sudo systemctl disable --now "$UNIT" 2>/dev/null || true
    echo "Removed. Data is still in $DIR"; exit 0
fi

URL=${3:-}; URL=${URL%/}; PORT=${4:-}
[[ $URL =~ ^https://[a-z0-9.-]+$ && $PORT =~ ^[0-9]{4,5}$ ]] || { sed -n 2,7p "$0"; exit 1; }
[ -f "$ROOT/private/backend-token" ] || { echo 'Run install.sh first'; exit 1; }
mkdir -p "$DIR"
ln -sfn ../../private/backend-token "$DIR/backend-token"
sudo tee "/etc/systemd/system/$UNIT" >/dev/null <<UNITFILE
[Unit]
Description=OAuth HTTPS gateway: mail for Claude, $NAME
After=network-online.target docker.service
Wants=network-online.target

[Service]
User=$(id -un)
WorkingDirectory=$ROOT
Environment=GATEWAY_PUBLIC_URL=$URL GATEWAY_PRIVATE=$DIR GATEWAY_PORT=$PORT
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
ReadWritePaths=$DIR

[Install]
WantedBy=multi-user.target
UNITFILE
sudo chmod 644 "/etc/systemd/system/$UNIT"
sudo systemctl daemon-reload
sudo systemctl enable "$UNIT" 2>/dev/null
sudo systemctl restart "$UNIT"
curl -fsS --retry 20 --retry-delay 1 --retry-all-errors -o /dev/null "http://127.0.0.1:$PORT/healthz" || { echo "No answer on $PORT"; exit 1; }
tmp=$(mktemp)
{ caddy_without_site; cat <<SITE
$BEGIN
${URL#https://} {
    log {
        output discard
    }
    @gateway path /mcp /connect /authorize /token /register /revoke /.well-known/* /wait/*
    handle @gateway {
        request_body {
            max_size 12MB
        }
        reverse_proxy 127.0.0.1:$PORT {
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
caddy_apply "$tmp"; rm -f "$tmp"
echo "Ready: $URL/mcp"
[ -f "$DIR/owner-code.json" ] || echo 'Next: create the personal code (see the top of this file)'
