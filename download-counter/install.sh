#!/usr/bin/env bash
# Zohara download counter, on a server that already runs Nginx. Run with: sudo bash install.sh
#
# The website sends an empty POST to https://$DOMAIN/hit when someone presses Download (the download itself goes
# straight to the object storage, so it never depends on this server). Nginx writes one line per hit holding ONLY the
# time: no IP address, browser name or cookie. A timer turns that into the page https://$DOMAIN/stats.
#
# It adds its own site file and does not edit any other site. Undo: sudo bash install.sh --remove
set -euo pipefail

DOMAIN="${DOMAIN:-publicasiaserver.duckdns.org}"
ORIGIN="${ORIGIN:-https://zohara-website.onrender.com}"
# The name must sort after the other sites, so that they stay Nginx's default site.
CONF=/etc/nginx/sites-available/zohara-counter.conf
LINK=/etc/nginx/sites-enabled/zohara-counter.conf
LOGDIR=/var/log/zohara-counter   # not under /var/log/nginx, whose logs are deleted after two weeks
WEB=/var/www/zohara-counter

say() { printf '\n==> %s\n' "$*"; }
die() { printf '\n!! %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run it with sudo"

if [ "${1:-}" = --remove ]; then
    systemctl disable --now zohara-counter.timer 2>/dev/null || true
    rm -f "$LINK" "$CONF" /etc/systemd/system/zohara-counter.{service,timer} /usr/local/bin/zohara-counter-stats
    systemctl daemon-reload
    nginx -t && systemctl reload nginx
    echo "Removed. The counts stay in $LOGDIR."
    exit 0
fi

command -v nginx >/dev/null || die "nginx is not installed"
nginx -t 2>/dev/null || die "the current Nginx settings already fail 'nginx -t'; nothing was changed"

say "Backing up the Nginx settings"
backup="/root/nginx-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
tar -czf "$backup" -C /etc nginx
echo "$backup"

say "Adding the counter site"
install -d -o www-data -g adm -m 750 "$LOGDIR"
touch "$LOGDIR/hits.log"; chown www-data:adm "$LOGDIR/hits.log"; chmod 640 "$LOGDIR/hits.log"
install -d -m 755 "$WEB"

if [ -f "$CONF" ] && grep -q ssl_certificate "$CONF"; then
    echo "already installed with HTTPS; keeping $CONF"
else
    cat > "$CONF" <<EOF
# Zohara download counter (written by download-counter/install.sh)
log_format zohara_hit '\$time_iso8601';

# Count only a POST sent by the website.
map "\$request_method \$http_origin" \$zohara_count {
    default 0;
    "POST $ORIGIN" 1;
}

server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN;
    access_log off;

    location = /hit {
        access_log $LOGDIR/hits.log zohara_hit if=\$zohara_count;
        return 204;
    }
    location = /stats {
        default_type text/html;
        alias $WEB/stats.html;
    }
    location / { return 404; }
}
EOF
    ln -sf "$CONF" "$LINK"
fi

if ! nginx -t; then
    rm -f "$LINK" "$CONF"
    die "Nginx rejected the new site, so it was removed. Your other sites are unchanged."
fi
systemctl reload nginx

say "Setting up the stats page"
cat > /usr/local/bin/zohara-counter-stats <<'EOF'
#!/bin/sh
# Writes the stats page from the hit log. Days are UTC.
set -eu
LOG="${LOG:-/var/log/zohara-counter/hits.log}"
OUT="${OUT:-/var/www/zohara-counter/stats.html}"
today="$(date -u +%F)"
week="$(date -u -d '6 days ago' +%F)"
# The log is in server time with its offset; convert each line to a UTC day.
cat "$LOG" | date -u -f - +%F | awk -v today="$today" -v week="$week" -v now="$(date -u '+%F %H:%M')" '
    { total++; day[$1]++; if ($1 == today) t++; if ($1 >= week) w++ }
    END {
        print "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\">"
        print "<meta name=robots content=noindex><title>Zohara downloads</title>"
        print "<body style=\"font:18px sans-serif;max-width:30em;margin:2em auto;padding:0 1em\">"
        print "<h1>Zohara OS: Download clicks</h1>"
        printf "<p>Today: <b>%d</b><p>Last 7 days: <b>%d</b><p>Total: <b>%d</b>\n", t, w, total
        print "<table cellpadding=4><tr><th align=left>Day<th>Clicks"
        n = 0
        for (d in day) days[++n] = d
        for (i = 2; i <= n; i++) { v = days[i]; for (j = i - 1; j > 0 && days[j] < v; j--) days[j+1] = days[j]; days[j+1] = v }
        for (i = 1; i <= n && i <= 30; i++) printf "<tr><td>%s<td align=right>%d\n", days[i], day[days[i]]
        print "</table><p><small>Updated " now " UTC. Clicks, not finished downloads.</small>"
    }' > "$OUT.tmp"
chmod 644 "$OUT.tmp"
mv "$OUT.tmp" "$OUT"
EOF
chmod 755 /usr/local/bin/zohara-counter-stats
cat > /etc/systemd/system/zohara-counter.service <<'EOF'
[Unit]
Description=Zohara download counter: write the stats page
[Service]
Type=oneshot
ExecStart=/usr/local/bin/zohara-counter-stats
EOF
cat > /etc/systemd/system/zohara-counter.timer <<'EOF'
[Unit]
Description=Update the Zohara download stats every 5 minutes
[Timer]
OnBootSec=1min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now zohara-counter.timer
systemctl start zohara-counter.service

say "Opening port 443 on this machine (the Oracle console rule is separate)"
if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
    ufw allow 443/tcp
else
    iptables -C INPUT -p tcp --dport 443 -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport 443 -j ACCEPT
    # Oracle's Ubuntu images load this file at boot. Only one line is added; the live rules (Docker's too) are not saved.
    rules=/etc/iptables/rules.v4
    if [ -f "$rules" ] && ! grep -q -- '--dport 443 ' "$rules"; then
        cp "$rules" "$rules.before-zohara"
        sed -i '0,/--dport 22 /s/^.*--dport 22 .*$/&\n-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT/' "$rules"
    fi
fi

say "HTTPS certificate (certbot asks for your email and agreement)"
command -v certbot >/dev/null || { apt-get update -qq && apt-get install -y certbot python3-certbot-nginx; }
certbot --nginx -d "$DOMAIN" || die "no certificate yet. Check that $DOMAIN points to this server and port 80 is reachable, then run this again."
nginx -t && systemctl reload nginx

say "Done. Your numbers: https://$DOMAIN/stats  (needs port 443 open in the Oracle console too)"
