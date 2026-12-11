#!/bin/bash
# Detection and dump benchmark: GenSQL vs sqlmap, on the MySQL app in lab/waf.
# Starts MySQL (3307) and the PHP app, runs both tools on the same three
# vectors plus a table dump, prints one line per run, then stops both services.
#
# Environment:
#   LAB_ROOT    MySQL data and socket folder (default /tmp/waf)
#   APP_PORT    port for the PHP app (default 9040)
#   SQLMAP_DIR  folder that holds sqlmap.py (default /tmp/tools/sqlmap)
#   REPO        repository root (default: two folders above this script)
#   TIMEOUT     seconds per run (default 300)
set -u
LAB_ROOT=${LAB_ROOT:-/tmp/waf}
APP_PORT=${APP_PORT:-9040}
SQLMAP_DIR=${SQLMAP_DIR:-/tmp/tools/sqlmap}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=${REPO:-$(cd "$HERE/../.." && pwd)}
TIMEOUT=${TIMEOUT:-300}
OUT=${OUT:-/tmp/mysql_bench}
mkdir -p "$OUT"

cleanup() {
    [ -n "${PHP_PID:-}" ] && kill "$PHP_PID" 2>/dev/null
    [ -f "$LAB_ROOT/run/mysqld.pid" ] && kill "$(cat "$LAB_ROOT/run/mysqld.pid")" 2>/dev/null
}
trap cleanup EXIT

wait_mysql() {
    for _ in $(seq 1 30); do
        mysql --socket="$LAB_ROOT/mysql.sock" -u root -e 'SELECT 1' >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

echo "== setup =="
if ! wait_mysql; then
    rm -f "$LAB_ROOT/mysql.sock" "$LAB_ROOT/run/mysqld.pid"
    mysqld --datadir="$LAB_ROOT/mysql" --port=3307 \
        --socket="$LAB_ROOT/mysql.sock" --mysqlx=0 \
        --pid-file="$LAB_ROOT/run/mysqld.pid" \
        --log-error="$LAB_ROOT/mysql.log" >/dev/null 2>&1 &
    wait_mysql || { echo "MySQL did not start. See $LAB_ROOT/mysql.log." >&2; exit 1; }
fi
mysql --socket="$LAB_ROOT/mysql.sock" -u root < "$REPO/lab/waf/schema.sql" || exit 1
echo "MySQL on 127.0.0.1:3307, rows loaded"

( cd "$REPO/lab/waf" && exec php -S "127.0.0.1:$APP_PORT" app.php >"$OUT/php.log" 2>&1 ) &
PHP_PID=$!
for _ in $(seq 1 20); do
    curl -s -o /dev/null "http://127.0.0.1:$APP_PORT/num?id=1" && break
    sleep 0.5
done
if ! curl -s "http://127.0.0.1:$APP_PORT/num?id=1" | grep -q luther; then
    echo "PHP app did not answer on $APP_PORT." >&2
    exit 1
fi
echo "PHP app on 127.0.0.1:$APP_PORT"

run_one() {   # run_one TOOL NAME ARGS...
    local tool=$1 name=$2; shift 2
    local start secs rc log result techs
    log="$OUT/${tool}_${name}.txt"
    start=$(python3 -c 'import time; print(time.time())')
    if [ "$tool" = "gensql" ]; then
        ( cd "$REPO" && timeout "$TIMEOUT" python3 gensql.py "$@" \
            --batch --flush-session >"$log" 2>&1 )
    else
        ( cd "$SQLMAP_DIR" && timeout "$TIMEOUT" python3 sqlmap.py "$@" \
            --batch --flush-session --output-dir="$OUT/sqlmap_out" >"$log" 2>&1 )
    fi
    rc=$?
    secs=$(python3 -c "print('%.1f' % ($(python3 -c 'import time; print(time.time())') - $start))")
    if grep -qiE "is injectable|appears to be '.*' injectable|\[CONFIRMED\]" "$log"; then
        result=YES
    elif grep -qiE "does not seem to be injectable|all tested parameters do not appear" "$log"; then
        result=NO
    elif [ "$rc" -eq 124 ]; then
        result=TIMEOUT
    else
        result=UNCLEAR
    fi
    techs=$(grep -oE "'[^']+' injectable" "$log" | sed "s/' injectable//;s/^'//" | cut -c1-26 | paste -sd ';' -)
    printf '%-7s %-12s %-8s %6ss rc=%-3s %s\n' "$tool" "$name" "$result" "$secs" "$rc" "$techs"
}

echo
echo "== detection =="
for tool in gensql sqlmap; do
    run_one "$tool" GET-num  -u "http://127.0.0.1:$APP_PORT/num?id=1"
    run_one "$tool" GET-str  -u "http://127.0.0.1:$APP_PORT/name?name=luther"
    run_one "$tool" POST-num -u "http://127.0.0.1:$APP_PORT/num" --data "id=1"
done

echo
echo "== dump (users) =="
for tool in gensql sqlmap; do
    run_one "$tool" DUMP-users -u "http://127.0.0.1:$APP_PORT/num?id=1" \
        -D bench -T users --dump
    rows=$(grep -c "luther@example.com" "$OUT/${tool}_DUMP-users.txt" || true)
    printf '%-7s %-12s rows_with_luther_email=%s\n' "$tool" "DUMP-check" "$rows"
done

echo
echo "Logs in $OUT"
