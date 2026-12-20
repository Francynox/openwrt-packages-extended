#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG="$(cd "${SCRIPT_DIR}/.." && pwd)"
LUCI="$(cd "${PKG}/../luci-app-keepalived-failover" && pwd)"
MOCK_DIR="${SCRIPT_DIR}/mock"
UCODE_LIB_PATH="${PKG}/files/usr/share/ucode"
BIN="${PKG}/files/usr/bin/keepalived-failover"
RPCD="${PKG}/files/usr/libexec/rpcd/keepalived-failover"

TDIR="$(mktemp -d)"
trap 'rm -rf "${TDIR}"' EXIT

run_kf() {
	ucode -L "${MOCK_DIR}/*.uc" -L "${UCODE_LIB_PATH}/*.uc" -- "${BIN}" "$@"
}

run_rpcd() {
	ucode -L "${MOCK_DIR}/*.uc" -L "${UCODE_LIB_PATH}/*.uc" -- "${RPCD}" "$@"
}

echo "=== 1. Ucode syntax checks ==="
ucode -L "${MOCK_DIR}/*.uc" -L "${UCODE_LIB_PATH}/*.uc" -e "import * as kf from 'keepalived_failover'; exit(0);"
ucode -L "${MOCK_DIR}/*.uc" -L "${UCODE_LIB_PATH}/*.uc" -c "${BIN}"
ucode -L "${MOCK_DIR}/*.uc" -L "${UCODE_LIB_PATH}/*.uc" -c "${RPCD}"
echo "PASS: all ucode files compile cleanly"

mkdir -p "${TDIR}/config" "${TDIR}/status" "${TDIR}/state" "${TDIR}/init.d" "${TDIR}/logs"

export KEEPALIVED_STATUS_DIR="${TDIR}/status"
export KEEPALIVED_FAILOVER_STATE_DIR="${TDIR}/state"
export KEEPALIVED_FAILOVER_LOCK_FILE="${TDIR}/failover.lock"
export KEEPALIVED_FAILOVER_INITD_DIR="${TDIR}/init.d"
export KEEPALIVED_FAILOVER_CONF_DIR="${TDIR}/config"
export KEEPALIVED_FAILOVER_QUIET=1
export MOCK_UCI_DIR="${TDIR}/config"

make_init() {
	local name="$1"
	cat > "${TDIR}/init.d/${name}" <<EOF
#!/bin/sh
STATE="${TDIR}/logs/${name}.running"
LOG="${TDIR}/logs/actions.log"
if ls -l /proc/\$\$/fd 2>/dev/null | grep -q "failover.lock"; then
	echo "FD_LEAK ${name} \$1" >> "${TDIR}/logs/fd_leak.log"
fi
case "\$1" in
	running) [ -f "\$STATE" ] && exit 0 || exit 1 ;;
	start)   echo "${name}:start" >> "\$LOG"; touch "\$STATE"; exit 0 ;;
	stop)    echo "${name}:stop" >> "\$LOG"; rm -f "\$STATE"; exit 0 ;;
	restart) echo "${name}:restart" >> "\$LOG"; touch "\$STATE"; exit 0 ;;
	reload)  echo "${name}:reload" >> "\$LOG"; exit 0 ;;
	*)       exit 1 ;;
esac
EOF
	chmod +x "${TDIR}/init.d/${name}"
}

make_init dnsmasq
make_init nginx
make_init haproxy
make_init keepalived

cat > "${TDIR}/config/keepalived-failover" <<'EOF'
config globals 'globals'
	option enabled '1'

config service
	option enabled '1'
	option service 'dnsmasq'
	option target_type 'instance'
	option target_name 'VI_1'
	option on_master 'start_or_restart'
	option on_backup 'stop'
	option on_fault 'stop'
	option on_stop 'stop'

config service
	option enabled '1'
	option service 'nginx'
	option target_type 'group'
	option target_name 'VG_MAIN'
	option on_master 'start'
	option on_backup 'stop'
	option on_stop 'stop'

config service
	option enabled '1'
	option service '..'
	option target_type 'instance'
	option target_name 'VI_1'
	option on_master 'start'

config service
	option enabled '1'
	option service 'keepalived'
	option target_type 'instance'
	option target_name 'VI_1'
	option on_master 'start'
EOF

echo "=== 2. handle + start_or_restart + O_CLOEXEC + invalid '..' / 'keepalived' ==="
run_kf handle NOTIFY_MASTER INSTANCE VI_1
grep -qx "dnsmasq:start" "${TDIR}/logs/actions.log"
[ ! -f "${TDIR}/logs/fd_leak.log" ] || { echo "FAIL: lock FD leaked"; cat "${TDIR}/logs/fd_leak.log"; exit 1; }
jq -e '.sections | to_entries | map(select(.value.service == "..")) | .[0].value.outcome == "invalid_service"' "${TDIR}/state/state.json" >/dev/null
jq -e '.sections | to_entries | map(select(.value.service == "keepalived")) | .[0].value.outcome == "invalid_service"' "${TDIR}/state/state.json" >/dev/null
[ ! -f "${TDIR}/logs/keepalived.running" ]
run_kf handle NOTIFY_MASTER INSTANCE VI_1
tail -n 1 "${TDIR}/logs/actions.log" | grep -qx "dnsmasq:restart"
echo "PASS"

echo "=== 3. shutdown matches group rules ==="
touch "${TDIR}/logs/nginx.running"
run_kf handle shutdown
tail -n 1 "${TDIR}/logs/actions.log" | grep -qx "nginx:stop"
[ -f "${TDIR}/logs/dnsmasq.running" ]
echo "PASS"

echo "=== 4. reconcile refuses stale STATUS when keepalived is stopped ==="
mkdir -p "${TDIR}/status/VI_1_INSTANCE" "${TDIR}/status/VG_MAIN_GROUP"
echo "NOTIFY_MASTER" > "${TDIR}/status/VI_1_INSTANCE/STATUS"
echo "1700000000" > "${TDIR}/status/VI_1_INSTANCE/TIME"
echo "NOTIFY_MASTER" > "${TDIR}/status/VG_MAIN_GROUP/STATUS"
echo "1700000000" > "${TDIR}/status/VG_MAIN_GROUP/TIME"

rm -f "${TDIR}/logs/keepalived.running" "${TDIR}/logs/nginx.running"
set +e
OUT=$(run_kf reconcile --json)
RC=$?
set -e
[ "$RC" -eq 1 ]
echo "$OUT" | jq -e '.ok == false and .keepalived_running == false and .error == "keepalived_not_running"' >/dev/null
[ ! -f "${TDIR}/logs/nginx.running" ]
echo "PASS"

echo "=== 5. reconcile when keepalived is running (dry-run + live) ==="
touch "${TDIR}/logs/keepalived.running"
OUT=$(run_kf reconcile --json --dry-run || true)
echo "$OUT" | jq -e '.ok == false and .keepalived_running == true and .dry_run == true' >/dev/null
echo "$OUT" | jq -e '.results | map(select(.service == "nginx")) | .[0].outcome == "would_start"' >/dev/null
echo "$OUT" | jq -e '.results | map(select(.service == "dnsmasq")) | .[0].outcome == "would_restart"' >/dev/null
echo "$OUT" | jq -e '.results | map(select(.service == "..")) | .[0].outcome == "invalid_service"' >/dev/null
echo "$OUT" | jq -e '.results | map(select(.service == "keepalived")) | .[0].outcome == "invalid_service"' >/dev/null
[ ! -f "${TDIR}/logs/nginx.running" ]

cat > "${TDIR}/config/keepalived-failover" <<'EOF'
config globals 'globals'
	option enabled '1'

config service
	option enabled '1'
	option service 'dnsmasq'
	option target_type 'instance'
	option target_name 'VI_1'
	option on_master 'start_or_restart'
	option on_backup 'stop'

config service
	option enabled '1'
	option service 'nginx'
	option target_type 'group'
	option target_name 'VG_MAIN'
	option on_master 'start'
	option on_backup 'stop'
EOF

OUT=$(run_kf reconcile --json)
echo "$OUT" | jq -e '.ok == true and .keepalived_running == true' >/dev/null
[ -f "${TDIR}/logs/nginx.running" ]
echo "PASS"

echo "=== 6. reverse_on_demote (handle + reconcile) ==="
cat > "${TDIR}/config/keepalived-failover" <<'EOF'
config globals 'globals'
	option enabled '1'
	option reverse_on_demote '1'

config service
	option enabled '1'
	option service 'dnsmasq'
	option target_type 'instance'
	option target_name 'VI_1'
	option on_master 'start'
	option on_backup 'stop'

config service
	option enabled '1'
	option service 'nginx'
	option target_type 'instance'
	option target_name 'VI_1'
	option on_master 'start'
	option on_backup 'stop'

config service
	option enabled '1'
	option service 'haproxy'
	option target_type 'instance'
	option target_name 'VI_1'
	option on_master 'start'
	option on_backup 'stop'
EOF

rm -f "${TDIR}/logs/actions.log" "${TDIR}/logs/dnsmasq.running" "${TDIR}/logs/nginx.running" "${TDIR}/logs/haproxy.running"
run_kf handle NOTIFY_MASTER INSTANCE VI_1
[ "$(tr '\n' ',' < "${TDIR}/logs/actions.log")" = "dnsmasq:start,nginx:start,haproxy:start," ]

rm -f "${TDIR}/logs/actions.log"
run_kf handle NOTIFY_BACKUP INSTANCE VI_1
[ "$(tr '\n' ',' < "${TDIR}/logs/actions.log")" = "haproxy:stop,nginx:stop,dnsmasq:stop," ]

# Also test reconcile reverse order on BACKUP
touch "${TDIR}/logs/dnsmasq.running" "${TDIR}/logs/nginx.running" "${TDIR}/logs/haproxy.running"
echo "NOTIFY_BACKUP" > "${TDIR}/status/VI_1_INSTANCE/STATUS"
rm -f "${TDIR}/logs/actions.log"
OUT=$(run_kf reconcile --json)
echo "$OUT" | jq -e '.ok == true and (.results | map(.service)) == ["haproxy", "nginx", "dnsmasq"]' >/dev/null
[ "$(tr '\n' ',' < "${TDIR}/logs/actions.log")" = "haproxy:stop,nginx:stop,dnsmasq:stop," ]
echo "PASS"

echo "=== 7. reconcile --no-wait returns busy when locked ==="
ucode -e 'import { open } from "fs"; let f = open(ARGV[0], "we"); f.lock("x"); sleep(1500); f.close();' "${KEEPALIVED_FAILOVER_LOCK_FILE}" &
LOCK_PID=$!
sleep 0.2
set +e
OUT=$(run_kf reconcile --json --no-wait)
RC=$?
set -e
wait "$LOCK_PID" || true
[ "$RC" -eq 1 ]
echo "$OUT" | jq -e '.ok == false and .error == "busy"' >/dev/null
echo "PASS"

echo "=== 8. sorted targets + state pruning after rule reorder ==="
cat > "${TDIR}/config/keepalived-failover" <<'EOF'
config globals 'globals'
	option enabled '1'

config service
	option enabled '1'
	option service 'haproxy'
	option target_type 'instance'
	option target_name 'VI_1'
	option on_master 'start'
	option on_backup 'stop'

config service
	option enabled '1'
	option service 'dnsmasq'
	option target_type 'instance'
	option target_name 'VI_1'
	option on_master 'start'
	option on_backup 'stop'
EOF
STATUS_OUT=$(run_kf status)
echo "$STATUS_OUT" | jq -e '.sections | length == 0' >/dev/null
echo "$STATUS_OUT" | jq -e '.targets[0].type == "group" and .targets[1].type == "instance"' >/dev/null
echo "PASS"

echo "=== 9. rpcd exec plugin (list, call status, unknown method) ==="
rm -f "${TDIR}/config/keepalived-failover" "${TDIR}/logs/keepalived.running"
RPCD_LIST=$(run_rpcd list)
echo "$RPCD_LIST" | jq -e '.status == {} and .reconcile.dry_run == true' >/dev/null

RPCD_OUT=$(run_rpcd call status)
echo "$RPCD_OUT" | jq -e '.enabled == false and .keepalived_running == false' >/dev/null

RPCD_ERR=$(run_rpcd call bogus)
echo "$RPCD_ERR" | jq -e '.ok == false and .error == "unknown_method"' >/dev/null
echo "PASS"

echo "=== 10. Validate LuCI JSON files ==="
jq . "${LUCI}/root/usr/share/luci/menu.d/luci-app-keepalived-failover.json" >/dev/null
jq . "${LUCI}/root/usr/share/rpcd/acl.d/luci-app-keepalived-failover.json" >/dev/null
echo "PASS"

echo "ALL 10 TEST SUITES PASSED!"
