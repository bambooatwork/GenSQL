#!/bin/bash
# Start the lab: MySQL on 3307, the PHP app on APP_PORT, four Apache instances
# with CRS at PL1 to PL4 on ports 8080 to 8083.
# Environment: LAB_ROOT (default /tmp/waf), APP_PORT (default 9041).
set -e
LAB_ROOT=${LAB_ROOT:-/tmp/waf}
APP_PORT=${APP_PORT:-9041}
HERE=$(cd "$(dirname "$0")" && pwd)
HTTPD=${HTTPD:-/opt/homebrew/opt/httpd/bin/httpd}
MYSQLD=${MYSQLD:-mysqld}

check_build() {
    if [ ! -f "$LAB_ROOT/ModSecurity/apache2/.libs/mod_security2.so" ]; then
        echo "ModSecurity module not found in $LAB_ROOT." >&2
        echo "Build it first; see README.md." >&2
        exit 1
    fi
    if [ ! -d "$LAB_ROOT/coreruleset/rules" ]; then
        echo "CRS not found in $LAB_ROOT/coreruleset. See README.md." >&2
        exit 1
    fi
}

start_mysql() {
    if ! command -v "$MYSQLD" >/dev/null 2>&1; then
        echo "mysqld not found on PATH." >&2
        exit 1
    fi
    mkdir -p "$LAB_ROOT/run"
    if mysql --socket="$LAB_ROOT/mysql.sock" -u root -e 'SELECT 1' >/dev/null 2>&1; then
        echo "MySQL already up on 127.0.0.1:3307"
        return
    fi
    # A socket file can be left behind by a stopped server.
    rm -f "$LAB_ROOT/mysql.sock" "$LAB_ROOT/run/mysqld.pid"
    nohup "$MYSQLD" --datadir="$LAB_ROOT/mysql" --port=3307 \
        --socket="$LAB_ROOT/mysql.sock" --mysqlx=0 \
        --pid-file="$LAB_ROOT/run/mysqld.pid" \
        --log-error="$LAB_ROOT/mysql.log" >/dev/null 2>&1 &
    for _ in $(seq 1 30); do
        mysql --socket="$LAB_ROOT/mysql.sock" -u root -e 'SELECT 1' >/dev/null 2>&1 && break
        sleep 1
    done
    if ! mysql --socket="$LAB_ROOT/mysql.sock" -u root -e 'SELECT 1' >/dev/null 2>&1; then
        echo "MySQL is not answering on $LAB_ROOT/mysql.sock. See $LAB_ROOT/mysql.log." >&2
        exit 1
    fi
    echo "MySQL ready on 127.0.0.1:3307"
}

start_app() {
    if curl -s -o /dev/null "http://127.0.0.1:$APP_PORT/num?id=1" 2>/dev/null; then
        echo "PHP app already up on 127.0.0.1:$APP_PORT"
        return
    fi
    ( cd "$HERE" && nohup php -S "127.0.0.1:$APP_PORT" app.php >"$LAB_ROOT/logs/php.log" 2>&1 & )
    sleep 1
    echo "PHP app on 127.0.0.1:$APP_PORT"
}

start_waf() {
    for spec in "1 8080" "2 8081" "3 8082" "4 8083"; do
        set -- $spec
        LAB_ROOT="$LAB_ROOT" APP_PORT="$APP_PORT" bash "$HERE/gen_conf.sh" "$1" "$2"
        if [ -f "$LAB_ROOT/run/httpd-pl$1.pid" ] && kill -0 "$(cat "$LAB_ROOT/run/httpd-pl$1.pid")" 2>/dev/null; then
            echo "PL$1 already up on port $2"
            continue
        fi
        "$HTTPD" -f "$LAB_ROOT/httpd-pl$1.conf" -k start \
            >>"$LAB_ROOT/logs/httpd-start.log" 2>&1 </dev/null
    done
    echo "Apache + CRS on 8080 to 8083"
}

check_build
mkdir -p "$LAB_ROOT/logs"
start_mysql
start_app
start_waf
echo "Lab is up. Run: python3 $HERE/probe.py"
