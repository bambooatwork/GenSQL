#!/bin/bash
# Write one Apache config for one CRS paranoia level.
# Usage: gen_conf.sh LEVEL PORT
# Environment:
#   LAB_ROOT  working folder for logs, pid files and the ModSecurity build (default /tmp/waf)
#   APP_PORT  port of the PHP test app (default 9041)
set -e
PL=${1:?usage: gen_conf.sh LEVEL PORT}
PORT=${2:?usage: gen_conf.sh LEVEL PORT}
LAB_ROOT=${LAB_ROOT:-/tmp/waf}
APP_PORT=${APP_PORT:-9041}
CRS=$LAB_ROOT/coreruleset
MOD=$LAB_ROOT/ModSecurity/apache2/.libs/mod_security2.so

mkdir -p "$LAB_ROOT/run" "$LAB_ROOT/logs" "$LAB_ROOT/tmp" "$LAB_ROOT/www"
[ -f "$CRS/crs-setup.conf" ] || cp "$CRS/crs-setup.conf.example" "$CRS/crs-setup.conf"

cat > "$LAB_ROOT/httpd-pl$PL.conf" <<EOF
ServerRoot "/opt/homebrew/opt/httpd"
ServerName 127.0.0.1
Listen $PORT
PidFile $LAB_ROOT/run/httpd-pl$PL.pid
ErrorLog $LAB_ROOT/logs/error-pl$PL.log
CustomLog $LAB_ROOT/logs/access-pl$PL.log common
LogLevel warn
User $(id -un)
Group $(id -gn)
DocumentRoot "$LAB_ROOT/www"
LoadModule mpm_event_module lib/httpd/modules/mod_mpm_event.so
LoadModule authz_core_module lib/httpd/modules/mod_authz_core.so
LoadModule authz_host_module lib/httpd/modules/mod_authz_host.so
LoadModule log_config_module lib/httpd/modules/mod_log_config.so
LoadModule mime_module lib/httpd/modules/mod_mime.so
LoadModule unixd_module lib/httpd/modules/mod_unixd.so
LoadModule proxy_module lib/httpd/modules/mod_proxy.so
LoadModule proxy_http_module lib/httpd/modules/mod_proxy_http.so
LoadModule unique_id_module lib/httpd/modules/mod_unique_id.so
LoadModule security2_module $MOD
<IfModule security2_module>
    SecRuleEngine On
    SecRequestBodyAccess On
    SecResponseBodyAccess Off
    SecTmpDir $LAB_ROOT/tmp
    SecDataDir $LAB_ROOT/tmp
    SecAuditEngine RelevantOnly
    SecAuditLogRelevantStatus "^(?:5|4(?!04))"
    SecAuditLogParts ABIJDEFHZ
    SecAuditLogType Serial
    SecAuditLog $LAB_ROOT/logs/audit-pl$PL.log
    SecDebugLog $LAB_ROOT/logs/debug-pl$PL.log
    SecDebugLogLevel 0
    Include $CRS/crs-setup.conf
    # A rule id of 9000100 is free: CRS uses 910xxx and 950xxx.
    SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:9000100,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
    SecAction "id:900999,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=$PL,setvar:tx.detection_paranoia_level=$PL"
    Include $CRS/rules/*.conf
</IfModule>
ProxyPreserveHost On
ProxyPass "/" "http://127.0.0.1:$APP_PORT/"
ProxyPassReverse "/" "http://127.0.0.1:$APP_PORT/"
EOF
echo "wrote $LAB_ROOT/httpd-pl$PL.conf on port $PORT -> app port $APP_PORT"
