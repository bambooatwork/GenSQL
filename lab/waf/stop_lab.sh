#!/bin/bash
# Stop every part that run_lab.sh started.
# Environment: LAB_ROOT (default /tmp/waf), APP_PORT (default 9041).
LAB_ROOT=${LAB_ROOT:-/tmp/waf}
APP_PORT=${APP_PORT:-9041}
HTTPD=${HTTPD:-/opt/homebrew/opt/httpd/bin/httpd}

for pl in 1 2 3 4; do
    "$HTTPD" -f "$LAB_ROOT/httpd-pl$pl.conf" -k stop 2>/dev/null || true
done
if [ -f "$LAB_ROOT/run/mysqld.pid" ]; then
    kill "$(cat "$LAB_ROOT/run/mysqld.pid")" 2>/dev/null || true
fi
pkill -f "php -S 127.0.0.1:$APP_PORT app.php" 2>/dev/null || true
echo "Lab stopped."
