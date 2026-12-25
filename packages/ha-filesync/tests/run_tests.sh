#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG="$(cd "${SCRIPT_DIR}/.." && pwd)"
MOCK_DIR="${SCRIPT_DIR}/mock"
UCODE_LIB_PATH="${PKG}/files/usr/share/ucode"
BIN="${PKG}/files/usr/bin/ha-filesync"
RPCD="${PKG}/files/usr/libexec/rpcd/ha-filesync"

TDIR="$(mktemp -d)"
trap 'rm -rf "${TDIR}"' EXIT

export HA_FILESYNC_QUIET=1
export HA_FILESYNC_NO_SYNC=1

run_uc() {
	ucode -L "${MOCK_DIR}/*.uc" -L "${UCODE_LIB_PATH}/*.uc" "$@"
}

assert_json() {
	local expr="$1"
	run_uc -e "import { stdin } from 'fs'; let d = json(stdin.read('all')); if (!(${expr})) { warn('JSON assertion failed: ${expr}\\n' + sprintf('%.2J\\n', d)); exit(1); }"
}

echo "=== 1. Ucode syntax checks ==="
run_uc -e "import * as hf from 'ha_filesync'; import * as m from 'ha_filesync.manifest'; exit(0);"
run_uc -c "${BIN}"
run_uc -c "${RPCD}"
echo "PASS: all ucode files compile cleanly"

echo "=== 2. Path security, blacklist & service spec checks ==="
run_uc -e '
import { is_safe_path, is_safe_key_path, parse_service_spec } from "ha_filesync.config";
import { matches_exclude } from "ha_filesync.util";

let bad = [
	"/", "/etc", "/etc/config", "/etc/config/ha-filesync",
	"/etc/shadow", "/etc/passwd", "/etc/dropbear", "/etc/dropbear/authorized_keys",
	"/etc/ha-filesync", "/etc/ha-filesync/id_ed25519",
	"/root/.ssh", "/root/.ssh/authorized_keys",
	"/proc/cpuinfo", "/sys/class", "/dev/null",
	"/usr/bin/ha-filesync", "/usr/share/ucode/ha_filesync/agent.uc",
	"/etc/config/../shadow", "relative/path", "/etc/hosts\nfoo"
];
for (let p in bad) {
	if (is_safe_path(p)) {
		warn(`FAIL: expected unsafe path: ${p}\n`);
		exit(1);
	}
}
let good = [ "/etc/hosts", "/etc/config/dhcp", "/etc/config/firewall", "/etc/wireguard", "/etc/dnsmasq.d" ];
for (let p in good) {
	if (!is_safe_path(p)) {
		warn(`FAIL: expected safe path: ${p}\n`);
		exit(1);
	}
}
if (!is_safe_key_path("/etc/ha-filesync/id_ed25519")) {
	warn("FAIL: expected default key path to be allowed\n");
	exit(1);
}
if (is_safe_key_path("/etc/ha-filesync") || is_safe_key_path("/etc/shadow") || is_safe_key_path("/etc/dropbear/key")) {
	warn("FAIL: expected unsafe key path to be blocked\n");
	exit(1);
}

// Exclude glob checks
if (!matches_exclude("foo.pid", ["*.pid"], false)) { warn("FAIL: *.pid\n"); exit(1); }
if (!matches_exclude("sub/bar.pid", ["*.pid"], false)) { warn("FAIL: sub/bar.pid\n"); exit(1); }
if (matches_exclude("sub/bar.conf", ["*.pid"], false)) { warn("FAIL: sub/bar.conf\n"); exit(1); }
if (!matches_exclude("cache/a.dat", ["cache/"], false)) { warn("FAIL: cache/a.dat\n"); exit(1); }
if (!matches_exclude("cache", ["cache/"], true)) { warn("FAIL: cache dir\n"); exit(1); }
if (matches_exclude("cache", ["cache/"], false)) { warn("FAIL: cache file vs cache/\n"); exit(1); }
if (!matches_exclude("sub/local.conf", ["sub/*.conf"], false)) { warn("FAIL: sub/*.conf\n"); exit(1); }

// Service spec parser checks
let sp1 = parse_service_spec("dnsmasq:reload");
if (!sp1 || sp1.service != "dnsmasq" || sp1.action != "reload" || sp1.skip_running_check !== false) { warn("FAIL: dnsmasq:reload\n"); exit(1); }
let sp2 = parse_service_spec("odhcpd:restart");
if (!sp2 || sp2.service != "odhcpd" || sp2.action != "restart" || sp2.skip_running_check !== false) { warn("FAIL: odhcpd:restart\n"); exit(1); }
let sp3 = parse_service_spec("firewall:reload:always");
if (!sp3 || sp3.service != "firewall" || sp3.action != "reload" || sp3.skip_running_check !== true) { warn("FAIL: firewall:reload:always\n"); exit(1); }
for (let bad_sp in ["", "dnsmasq", "dnsmasq:none", "dnsmasq:stop", "dnsmasq:reload:1", "dnsmasq:reload:always:extra", "..:reload", "bad/svc:reload", ":reload"]) {
	if (parse_service_spec(bad_sp) !== null) {
		warn(`FAIL: expected invalid service spec: ${bad_sp}\n`);
		exit(1);
	}
}
'
echo "PASS: path blacklist, glob exclude and service spec checks"

# Setup sender and receiver isolated environments
mkdir -p \
	"${TDIR}/sender_conf" "${TDIR}/sender_state" "${TDIR}/sender_fs/etc/config" "${TDIR}/sender_fs/etc/myapp/sub" \
	"${TDIR}/receiver_conf" "${TDIR}/receiver_state" "${TDIR}/receiver_fs/etc/config" "${TDIR}/receiver_fs/etc/myapp" \
	"${TDIR}/receiver_initd" "${TDIR}/logs" "${TDIR}/tmp"

# Fake init scripts on receiver
cat > "${TDIR}/receiver_initd/dnsmasq" <<EOF
#!/bin/sh
LOG="${TDIR}/logs/initd.log"
case "\$1" in
	running) exit 0 ;;
	reload|restart)
		echo "dnsmasq:\$1" >> "\$LOG"
		[ ! -f "${TDIR}/logs/fail_dnsmasq" ]
		exit \$?
		;;
	*) exit 1 ;;
esac
EOF
chmod +x "${TDIR}/receiver_initd/dnsmasq"

cat > "${TDIR}/receiver_initd/odhcpd" <<EOF
#!/bin/sh
LOG="${TDIR}/logs/initd.log"
case "\$1" in
	running) exit 0 ;;
	reload|restart)
		echo "odhcpd:\$1" >> "\$LOG"
		exit 0
		;;
	*) exit 1 ;;
esac
EOF
chmod +x "${TDIR}/receiver_initd/odhcpd"

cat > "${TDIR}/receiver_initd/firewall" <<EOF
#!/bin/sh
LOG="${TDIR}/logs/initd.log"
case "\$1" in
	running) exit 1 ;;
	reload|restart)
		echo "firewall:\$1" >> "\$LOG"
		exit 0
		;;
	*) exit 1 ;;
esac
EOF
chmod +x "${TDIR}/receiver_initd/firewall"

cat > "${TDIR}/receiver_initd/stopped_svc" <<EOF
#!/bin/sh
LOG="${TDIR}/logs/initd.log"
case "\$1" in
	running) exit 1 ;;
	reload|restart)
		echo "stopped_svc:\$1" >> "\$LOG"
		exit 0
		;;
	*) exit 1 ;;
esac
EOF
chmod +x "${TDIR}/receiver_initd/stopped_svc"

# Receiver UCI config
cat > "${TDIR}/receiver_conf/ha-filesync" <<'EOF'
config globals 'globals'
	option enabled '1'
	option role 'receiver'
	option allow_service_reload '1'
	list authorized_key 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey sender@router1'
EOF

# Sender UCI config
cat > "${TDIR}/sender_conf/ha-filesync" <<EOF
config globals 'globals'
	option enabled '1'
	option role 'sender'
	option sync_interval '60'
	option ssh_key '${TDIR}/dummy.key'
	option ssh_timeout '10'

config peer 'peer1'
	option enabled '1'
	option name 'backup1'
	option address '192.168.1.2'
	option ssh_port '22'
	option ssh_user 'root'

config file 'f_hosts'
	option enabled '1'
	option path '${TDIR}/sender_fs/etc/hosts'
	list service 'dnsmasq:reload'

config file 'f_dhcp'
	option enabled '1'
	option path '${TDIR}/sender_fs/etc/config/dhcp'
	list service 'dnsmasq:reload'
	list service 'odhcpd:restart'

config file 'f_dir'
	option enabled '1'
	option path '${TDIR}/sender_fs/etc/myapp'
	option delete_extra '1'
	list exclude '*.tmp'
	list exclude 'ignored/'
	list service 'firewall:reload:always'
	list service 'stopped_svc:restart'

config file 'f_missing_svc'
	option enabled '1'
	option path '${TDIR}/sender_fs/etc/extra.conf'
	list service 'nonexistent_svc:reload'
EOF

touch "${TDIR}/dummy.key"

# Populate sender files
printf "127.0.0.1 localhost\n10.0.0.1 router1\n" > "${TDIR}/sender_fs/etc/hosts"
chmod 0644 "${TDIR}/sender_fs/etc/hosts"

cat > "${TDIR}/sender_fs/etc/config/dhcp" <<'EOF'
config dnsmasq
	option domainneeded '1'
	option local '/lan/'

config host
	option name 'server1'
	option ip '10.0.0.10'
EOF
chmod 0600 "${TDIR}/sender_fs/etc/config/dhcp"

printf "main=1\n" > "${TDIR}/sender_fs/etc/myapp/app.conf"
printf "sub=2\n" > "${TDIR}/sender_fs/etc/myapp/sub/nested.conf"
printf "skipme\n" > "${TDIR}/sender_fs/etc/myapp/junk.tmp"
mkdir -p "${TDIR}/sender_fs/etc/myapp/ignored"
printf "ignored\n" > "${TDIR}/sender_fs/etc/myapp/ignored/secret.conf"
# Empty file edge case
: > "${TDIR}/sender_fs/etc/myapp/empty.txt"
# Symlink on sender (must be skipped, never followed)
ln -s /etc/hosts "${TDIR}/sender_fs/etc/myapp/bad_link"

printf "extra=yes\n" > "${TDIR}/sender_fs/etc/extra.conf"

# Extra file on receiver that should be removed by delete_extra, plus excluded file that must survive
printf "stale\n" > "${TDIR}/receiver_fs/etc/myapp/stale.conf"
printf "keep-excluded\n" > "${TDIR}/receiver_fs/etc/myapp/local.tmp"

# Mock SSH bridge: translates sender_fs <-> receiver_fs paths and counts SSH calls
SSH_CALL_LOG="${TDIR}/logs/ssh_calls.log"
cat > "${TDIR}/mock_ssh.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
TARGET="\$1"
REMOTE_CMD="\$2"
echo "\${REMOTE_CMD}" >> "${SSH_CALL_LOG}"
OUT_BUF="\$(sed "s|${TDIR}/sender_fs|${TDIR}/receiver_fs|g" | \
	SSH_ORIGINAL_COMMAND="\${REMOTE_CMD}" \
	HA_FILESYNC_CONF_DIR="${TDIR}/receiver_conf" \
	HA_FILESYNC_STATE_DIR="${TDIR}/receiver_state" \
	HA_FILESYNC_LOCK_FILE="${TDIR}/receiver.lock" \
	HA_FILESYNC_RECEIVER_LOCK_FILE="${TDIR}/receiver-agent.lock" \
	HA_FILESYNC_INITD_DIR="${TDIR}/receiver_initd" \
	HA_FILESYNC_TMP_DIR="${TDIR}/tmp" \
	HA_FILESYNC_UCI_PREFIX="${TDIR}/receiver_fs/etc/config" \
	HA_FILESYNC_QUIET=1 \
	HA_FILESYNC_NO_SYNC=1 \
	ucode -L "${MOCK_DIR}/*.uc" -L "${UCODE_LIB_PATH}/*.uc" -- "${BIN}" agent)" || true
printf '%s\n' "\${OUT_BUF}" | sed "s|${TDIR}/receiver_fs|${TDIR}/sender_fs|g"
EOF
chmod +x "${TDIR}/mock_ssh.sh"

run_sender() {
	HA_FILESYNC_CONF_DIR="${TDIR}/sender_conf" \
	HA_FILESYNC_STATE_DIR="${TDIR}/sender_state" \
	HA_FILESYNC_LOCK_FILE="${TDIR}/sender.lock" \
	HA_FILESYNC_SSH_CMD="${TDIR}/mock_ssh.sh" \
	run_uc -- "${BIN}" "$@"
}

run_rpcd() {
	HA_FILESYNC_CONF_DIR="${TDIR}/sender_conf" \
	HA_FILESYNC_STATE_DIR="${TDIR}/sender_state" \
	HA_FILESYNC_LOCK_FILE="${TDIR}/sender.lock" \
	HA_FILESYNC_SSH_CMD="${TDIR}/mock_ssh.sh" \
	run_uc -- "${RPCD}" "$@"
}

echo "=== 3. Receiver setup (authorized_keys management) ==="
HA_FILESYNC_CONF_DIR="${TDIR}/receiver_conf" \
HA_FILESYNC_RECEIVER_LOCK_FILE="${TDIR}/receiver-agent.lock" \
HA_FILESYNC_AUTH_KEYS="${TDIR}/auth_keys" \
	run_uc -- "${BIN}" setup
grep -q 'command="/usr/bin/ha-filesync agent"' "${TDIR}/auth_keys"
grep -q 'no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty' "${TDIR}/auth_keys"
HA_FILESYNC_CONF_DIR="${TDIR}/receiver_conf" \
HA_FILESYNC_RECEIVER_LOCK_FILE="${TDIR}/receiver-agent.lock" \
HA_FILESYNC_AUTH_KEYS="${TDIR}/auth_keys" \
	run_uc -- "${BIN}" setup --clear
[ ! -s "${TDIR}/auth_keys" ]
echo "PASS: authorized_keys setup and clear"

echo "=== 4. Test peer (ping) & dry-run (diff) ==="
: > "${SSH_CALL_LOG}"
PING_OUT="$(run_sender test-peer peer1 --json)"
echo "${PING_OUT}" | assert_json 'd.ok && d.role == "receiver" && d.protocol == 1'

: > "${SSH_CALL_LOG}"
DRY_OUT="$(run_sender sync --dry-run --json)"
echo "${DRY_OUT}" | assert_json 'd.ok && d.files.f_hosts.peers.peer1.status == "missing_remote"'
# Dry-run must use exactly 1 SSH call (diff only) and leave receiver untouched
[ "$(wc -l < "${SSH_CALL_LOG}")" -eq 1 ]
grep -qx "ha-filesync diff" "${SSH_CALL_LOG}"
[ ! -f "${TDIR}/receiver_fs/etc/hosts" ]
[ -f "${TDIR}/receiver_fs/etc/myapp/stale.conf" ]
echo "PASS: ping and dry-run used 1 SSH call with 0 writes"

echo "=== 5. Initial 2-step sync (diff + apply + deduped reload + delete_extra + exclude) ==="
: > "${SSH_CALL_LOG}"
: > "${TDIR}/logs/initd.log"
SYNC_OUT="$(run_sender sync --json)"
echo "${SYNC_OUT}" | assert_json 'd.ok && d.peers.peer1.synced_count == 4'

# Exactly 2 SSH calls: 1 diff + 1 apply (replacing ping + 4 rsyncs + reload!)
[ "$(wc -l < "${SSH_CALL_LOG}")" -eq 2 ]
[ "$(sed -n '1p' "${SSH_CALL_LOG}")" = "ha-filesync diff" ]
[ "$(sed -n '2p' "${SSH_CALL_LOG}")" = "ha-filesync apply" ]

# Verify synced content, permissions, empty file, excludes, symlink skip, delete_extra
cmp -s "${TDIR}/sender_fs/etc/hosts" "${TDIR}/receiver_fs/etc/hosts"
cmp -s "${TDIR}/sender_fs/etc/config/dhcp" "${TDIR}/receiver_fs/etc/config/dhcp"
cmp -s "${TDIR}/sender_fs/etc/myapp/app.conf" "${TDIR}/receiver_fs/etc/myapp/app.conf"
cmp -s "${TDIR}/sender_fs/etc/myapp/sub/nested.conf" "${TDIR}/receiver_fs/etc/myapp/sub/nested.conf"
[ -f "${TDIR}/receiver_fs/etc/myapp/empty.txt" ] && [ ! -s "${TDIR}/receiver_fs/etc/myapp/empty.txt" ]
[ ! -e "${TDIR}/receiver_fs/etc/myapp/junk.tmp" ]
[ ! -e "${TDIR}/receiver_fs/etc/myapp/ignored/secret.conf" ]
[ ! -e "${TDIR}/receiver_fs/etc/myapp/bad_link" ]
[ ! -e "${TDIR}/receiver_fs/etc/myapp/stale.conf" ]
[ -f "${TDIR}/receiver_fs/etc/myapp/local.tmp" ]
[ "$(stat -c '%a' "${TDIR}/receiver_fs/etc/config/dhcp")" = "600" ]

# dnsmasq referenced by 2 rules must be reloaded only once; odhcpd restarted once;
# firewall reloaded via :always while stopped_svc on the same entry is skipped (not_running)
[ "$(grep -cx 'dnsmasq:reload' "${TDIR}/logs/initd.log")" -eq 1 ]
[ "$(grep -cx 'odhcpd:restart' "${TDIR}/logs/initd.log")" -eq 1 ]
[ "$(grep -cx 'firewall:reload' "${TDIR}/logs/initd.log")" -eq 1 ]
[ "$(grep -c '^stopped_svc:' "${TDIR}/logs/initd.log")" -eq 0 ]
echo "${SYNC_OUT}" | assert_json '
	length(d.files.f_dhcp.peers.peer1.service_results) == 2 &&
	d.files.f_dhcp.peers.peer1.service_results[0].service == "dnsmasq" &&
	d.files.f_dhcp.peers.peer1.service_results[0].action == "reload" &&
	d.files.f_dhcp.peers.peer1.service_results[0].outcome == "ok" &&
	d.files.f_dhcp.peers.peer1.service_results[1].service == "odhcpd" &&
	d.files.f_dhcp.peers.peer1.service_results[1].action == "restart" &&
	d.files.f_dhcp.peers.peer1.service_results[1].outcome == "ok" &&
	length(d.files.f_dir.peers.peer1.service_results) == 2 &&
	d.files.f_dir.peers.peer1.service_results[0].service == "firewall" &&
	d.files.f_dir.peers.peer1.service_results[0].outcome == "ok" &&
	d.files.f_dir.peers.peer1.service_results[1].service == "stopped_svc" &&
	d.files.f_dir.peers.peer1.service_results[1].outcome == "not_running" &&
	d.files.f_missing_svc.peers.peer1.service_results[0].outcome == "missing"
'
# No leftover staging/backup dirs in tmp
[ -z "$(ls -A "${TDIR}/tmp")" ]
echo "PASS: initial 2-step sync, excludes, delete_extra, permissions, multi-service reloads, tmp cleanup"

echo "=== 6. No-op sync when already in sync (1 SSH call, 0 writes, 0 reloads) ==="
: > "${SSH_CALL_LOG}"
: > "${TDIR}/logs/initd.log"
NOOP_OUT="$(run_sender sync --json)"
echo "${NOOP_OUT}" | assert_json 'd.ok && d.peers.peer1.synced_count == 0'
[ "$(wc -l < "${SSH_CALL_LOG}")" -eq 1 ]
grep -qx "ha-filesync diff" "${SSH_CALL_LOG}"
[ ! -s "${TDIR}/logs/initd.log" ]
echo "PASS: no-op sync skipped apply and reload"

echo "=== 7. Metadata-only change (chmod without content change) ==="
chmod 0640 "${TDIR}/sender_fs/etc/config/dhcp"
: > "${SSH_CALL_LOG}"
META_OUT="$(run_sender sync --json)"
echo "${META_OUT}" | assert_json 'd.ok && d.peers.peer1.synced_count == 1'
[ "$(stat -c '%a' "${TDIR}/receiver_fs/etc/config/dhcp")" = "640" ]
echo "PASS: metadata-only chmod synced cleanly"

echo "=== 8. UCI syntax validation rejects invalid config before touching live file ==="
cp "${TDIR}/sender_fs/etc/config/dhcp" "${TDIR}/dhcp.good"
printf "this is invalid uci syntax !!!\n" > "${TDIR}/sender_fs/etc/config/dhcp"
set +e
BAD_UCI_OUT="$(run_sender sync --json)"
BAD_UCI_RC=$?
set -e
[ "${BAD_UCI_RC}" -ne 0 ]
echo "${BAD_UCI_OUT}" | assert_json '!d.ok && index(d.peers.peer1.error || "", "Parse error") >= 0'
# Receiver file must remain unchanged (good version)
cmp -s "${TDIR}/dhcp.good" "${TDIR}/receiver_fs/etc/config/dhcp"
cp "${TDIR}/dhcp.good" "${TDIR}/sender_fs/etc/config/dhcp"
echo "PASS: invalid UCI rejected in staging with 0 live changes"

echo "=== 9. Failed service reload reports error cleanly ==="
printf "127.0.0.1 localhost\n10.0.0.99 updated\n" > "${TDIR}/sender_fs/etc/hosts"
touch "${TDIR}/logs/fail_dnsmasq"
: > "${TDIR}/logs/initd.log"
set +e
SVC_FAIL_OUT="$(run_sender sync --json)"
SVC_FAIL_RC=$?
set -e
rm -f "${TDIR}/logs/fail_dnsmasq"
[ "${SVC_FAIL_RC}" -ne 0 ]
echo "${SVC_FAIL_OUT}" | assert_json '!d.ok && d.peers.peer1.error == "service_reload_failed" && d.files.f_hosts.peers.peer1.service_results[0].outcome == "failed"'
cmp -s "${TDIR}/sender_fs/etc/hosts" "${TDIR}/receiver_fs/etc/hosts"
[ -z "$(ls -A "${TDIR}/tmp")" ]
echo "PASS: failed service reload reported cleanly and staging cleaned up"

echo "=== 10. Receiver security checks (forbidden command, path traversal, checksum mismatch, symlink target) ==="
run_agent_raw() {
	local cmd="$1"
	local body="$2"
	printf '%s' "${body}" | \
		SSH_ORIGINAL_COMMAND="${cmd}" \
		HA_FILESYNC_CONF_DIR="${TDIR}/receiver_conf" \
		HA_FILESYNC_STATE_DIR="${TDIR}/receiver_state" \
		HA_FILESYNC_RECEIVER_LOCK_FILE="${TDIR}/receiver-agent.lock" \
		HA_FILESYNC_INITD_DIR="${TDIR}/receiver_initd" \
		HA_FILESYNC_TMP_DIR="${TDIR}/tmp" \
		run_uc -- "${BIN}" agent || true
}

# Arbitrary command rejected
OUT="$(run_agent_raw 'rm -rf /' '')"
echo "${OUT}" | assert_json '!d.ok && d.error == "forbidden_command"'

# Path traversal rejected
BAD_TRAV='{"type":"header","protocol":1,"total_bytes":4,"entries":[{"id":"e1","path":"'"${TDIR}"'/receiver_fs/etc/myapp","type":"dir","delete_extra":false}],"services":[]}
{"type":"file","entry_id":"e1","rel":"../escape.txt","sha256":"0000000000000000000000000000000000000000000000000000000000000000","size":4,"mode":420,"data_b64":"dGVzdA=="}
{"type":"commit","deletes":[]}
'
OUT="$(run_agent_raw 'ha-filesync apply' "${BAD_TRAV}")"
echo "${OUT}" | assert_json '!d.ok && d.error == "invalid_rel_path"'

# Checksum mismatch rejected
BAD_HASH='{"type":"header","protocol":1,"total_bytes":4,"entries":[{"id":"e1","path":"'"${TDIR}"'/receiver_fs/etc/myapp/hash_test.txt","type":"file","delete_extra":false}],"services":[]}
{"type":"file","entry_id":"e1","rel":"","sha256":"0000000000000000000000000000000000000000000000000000000000000000","size":4,"mode":420,"data_b64":"dGVzdA=="}
{"type":"commit","deletes":[]}
'
OUT="$(run_agent_raw 'ha-filesync apply' "${BAD_HASH}")"
echo "${OUT}" | assert_json '!d.ok && d.error == "checksum_mismatch"'
[ ! -e "${TDIR}/receiver_fs/etc/myapp/hash_test.txt" ]

# Blacklist target rejected on receiver even if sender tries to push it
BAD_BL='{"type":"header","protocol":1,"total_bytes":4,"entries":[{"id":"e1","path":"/etc/shadow","type":"file","delete_extra":false}],"services":[]}
{"type":"commit","deletes":[]}
'
OUT="$(run_agent_raw 'ha-filesync apply' "${BAD_BL}")"
echo "${OUT}" | assert_json '!d.ok && d.error == "forbidden_path"'

# Symlink pointing into blacklisted path rejected on receiver
ln -sf /etc/shadow "${TDIR}/receiver_fs/etc/symlink_escape"
BAD_SYM='{"type":"header","protocol":1,"total_bytes":4,"entries":[{"id":"e1","path":"'"${TDIR}"'/receiver_fs/etc/symlink_escape","type":"file","delete_extra":false}],"services":[]}
{"type":"commit","deletes":[]}
'
OUT="$(run_agent_raw 'ha-filesync apply' "${BAD_SYM}")"
echo "${OUT}" | assert_json '!d.ok && d.error == "forbidden_path"'
rm -f "${TDIR}/receiver_fs/etc/symlink_escape"

# Dangling symlink and symlink loop fail closed in resolve_symlink_path
ln -sf /etc/dropbear/nonexistent "${TDIR}/receiver_fs/etc/dangling_link"
ln -sf "${TDIR}/receiver_fs/etc/loop_b" "${TDIR}/receiver_fs/etc/loop_a"
ln -sf "${TDIR}/receiver_fs/etc/loop_a" "${TDIR}/receiver_fs/etc/loop_b"
TDIR_ENV="${TDIR}" run_uc -e '
import { resolve_symlink_path } from "ha_filesync.util";
import { is_safe_receiver_path } from "ha_filesync.config";
let t = getenv("TDIR_ENV");
if (resolve_symlink_path(`${t}/receiver_fs/etc/dangling_link`) !== null) exit(1);
if (resolve_symlink_path(`${t}/receiver_fs/etc/dangling_link/child`) !== null) exit(1);
if (resolve_symlink_path(`${t}/receiver_fs/etc/loop_a`) !== null) exit(1);
if (is_safe_receiver_path(`${t}/receiver_fs/etc/dangling_link/child`)) exit(1);
// Non-existent deep path under existing directory resolves cleanly
let deep = `${t}/receiver_fs/etc/a/b/c/d/e/new.conf`;
if (resolve_symlink_path(deep) != deep) exit(1);
'
rm -f "${TDIR}/receiver_fs/etc/dangling_link" "${TDIR}/receiver_fs/etc/loop_a" "${TDIR}/receiver_fs/etc/loop_b"
echo "PASS: receiver security hardening checks"

echo "=== 11. Missing local directory guardrail (never wipes receiver) ==="
rm -rf "${TDIR}/sender_fs/etc/myapp"
GUARD_OUT="$(run_sender sync --json)"
echo "${GUARD_OUT}" | assert_json 'd.ok && d.files.f_dir.peers.peer1.status == "missing_local"'
[ -f "${TDIR}/receiver_fs/etc/myapp/app.conf" ]
echo "PASS: missing local directory did not wipe receiver"

echo "=== 12. RPCD interface compatibility ==="
run_rpcd list | assert_json 'd.status && d.check && d.sync && d.test_peer && d.reset_host && d.keygen'
run_rpcd call status | assert_json 'd.version == "1.0.0" && d.role == "sender" && type(d.sender) == "object"'
printf '{}' | run_rpcd call check | assert_json 'd.ok && type(d.peers.peer1) == "object"'
echo "PASS: rpcd list/status/check verified"

echo "=== 13. known_hosts removal ==="
KH_TEST="${TDIR}/known_hosts_test"
cat > "${KH_TEST}" <<'EOF'
10.0.90.253 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIold
10.0.90.254 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIkeep
EOF
KH_TEST="${KH_TEST}" run_uc -e '
import { reset_known_host } from "ha_filesync.ssh";
let n = reset_known_host("10.0.90.253", 22, { known_hosts: getenv("KH_TEST") });
if (n < 1) exit(1);
'
! grep -q '10\.0\.90\.253' "${KH_TEST}"
grep -q '10\.0\.90\.254' "${KH_TEST}"
echo "PASS: known_hosts removal verified"

echo "ALL TESTS PASSED"
