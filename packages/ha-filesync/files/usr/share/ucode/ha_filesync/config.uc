'use strict';

import { LOG_DAEMON, LOG_ERR, LOG_INFO, LOG_PID, LOG_WARNING, openlog, syslog } from 'log';
import { cursor } from 'uci';
import { has_forbidden_chars, normalize_path, resolve_symlink_path } from 'ha_filesync.util';

const VERSION = '1.0.0';
const PROTOCOL_VERSION = 1;
const CONFIG_NAME = 'ha-filesync';
const UCI_CONF_DIR = getenv('HA_FILESYNC_CONF_DIR') || null;
const STATE_DIR = getenv('HA_FILESYNC_STATE_DIR') || '/var/run/ha-filesync';
const SENDER_STATE_FILE = `${STATE_DIR}/state.json`;
const RECEIVER_STATE_FILE = `${STATE_DIR}/receiver-state.json`;
const LOCK_FILE = getenv('HA_FILESYNC_LOCK_FILE') || '/var/lock/ha-filesync.lock';
const RECEIVER_LOCK_FILE = getenv('HA_FILESYNC_RECEIVER_LOCK_FILE') || '/var/lock/ha-filesync-receiver.lock';
const TMP_BASE_DIR = getenv('HA_FILESYNC_TMP_DIR') || '/tmp';
const INITD_DIR = getenv('HA_FILESYNC_INITD_DIR') || '/etc/init.d';
const AUTH_KEYS_ENV = getenv('HA_FILESYNC_AUTH_KEYS') || null;
const DEFAULT_SSH_KEY = '/etc/ha-filesync/id_ed25519';

// Maximum total payload bytes accepted per apply transaction (8 MiB).
const MAX_STAGING_BYTES = 8388608;

const AUTH_BEGIN = '# BEGIN ha-filesync';
const AUTH_END = '# END ha-filesync';
const AGENT_CMD = '/usr/bin/ha-filesync agent';
const SERVICE_NAME_RE = /^[a-zA-Z0-9._-]+$/;

// Hard-coded non-overridable blacklist of critical host identity and tool paths.
const FORBIDDEN_EXACT = {
	'/': true,
	'/etc/board.json': true,
	'/etc/config/ha-filesync': true,
	'/etc/group': true,
	'/etc/gshadow': true,
	'/etc/init.d/ha-filesync': true,
	'/etc/passwd': true,
	'/etc/shadow': true,
	'/etc/uhttpd.key': true,
	'/usr/bin/ha-filesync': true,
	'/usr/libexec/rpcd/ha-filesync': true,
	'/usr/share/ucode/ha_filesync.uc': true
};

const FORBIDDEN_EXACT_KEYS = keys(FORBIDDEN_EXACT);

const FORBIDDEN_PREFIXES = [
	'/dev',
	'/etc/dropbear',
	'/etc/ha-filesync',
	'/proc',
	'/root/.ssh',
	'/sys',
	'/usr/share/ucode/ha_filesync'
];

const LOG_LEVELS = { err: LOG_ERR, warn: LOG_WARNING, info: LOG_INFO };
let _log_opened = false;

function log(level, msg) {
	if (getenv('HA_FILESYNC_QUIET') == '1')
		return;
	if (!_log_opened) {
		openlog('ha-filesync', LOG_PID, LOG_DAEMON);
		_log_opened = true;
	}
	syslog(LOG_LEVELS[level] ?? LOG_INFO, '%s', msg);
}

function is_safe_path(path) {
	let p = normalize_path(path);
	if (!p || FORBIDDEN_EXACT[p])
		return false;
	for (let fpath in FORBIDDEN_EXACT_KEYS) {
		if (fpath != '/' && substr(fpath, 0, length(p) + 1) == p + '/')
			return false;
	}
	for (let pref in FORBIDDEN_PREFIXES) {
		if (p == pref || substr(p, 0, length(pref) + 1) == pref + '/' ||
			substr(pref, 0, length(p) + 1) == p + '/')
			return false;
	}
	return true;
}

function is_safe_receiver_path(path) {
	let p = normalize_path(path);
	if (!p || !is_safe_path(p))
		return false;
	let resolved = resolve_symlink_path(p);
	return resolved ? (resolved == p || is_safe_path(resolved)) : false;
}

// Allow storing the tool's own SSH key under /etc/ha-filesync/ while blocking system paths.
function is_safe_key_path(path) {
	let p = normalize_path(path);
	if (!p || p == '/etc/ha-filesync')
		return false;
	if (substr(p, 0, length('/etc/ha-filesync/')) == '/etc/ha-filesync/')
		return true;
	return is_safe_path(p);
}

function to_list(v) {
	if (type(v) == 'array')
		return v;
	return length(trim(v || '')) ? [ v ] : [];
}

function parse_service_spec(raw) {
	let s = trim(raw || '');
	if (!length(s))
		return null;
	let parts = split(s, ':');
	if (length(parts) != 2 && length(parts) != 3)
		return null;
	let name = trim(parts[0]);
	let action = trim(parts[1]);
	if (!length(name) || name == '.' || name == '..' || !match(name, SERVICE_NAME_RE))
		return null;
	if (action != 'reload' && action != 'restart')
		return null;
	let skip_running_check = false;
	if (length(parts) == 3) {
		if (trim(parts[2]) != 'always')
			return null;
		skip_running_check = true;
	}
	return { service: name, action, skip_running_check };
}

function load_config() {
	let ctx = UCI_CONF_DIR ? cursor(UCI_CONF_DIR) : cursor();
	let cfg = {
		enabled: true, role: 'sender', sync_interval: 600,
		ssh_key: DEFAULT_SSH_KEY, ssh_timeout: 10,
		allow_service_reload: true, authorized_keys: [],
		peers: [], files: []
	};

	if (!ctx.load(CONFIG_NAME))
		return cfg;

	let g = ctx.get_all(CONFIG_NAME, 'globals') || {};
	cfg.enabled = (g.enabled ?? '1') != '0';
	cfg.role = (g.role == 'receiver') ? 'receiver' : 'sender';
	cfg.sync_interval = max(0, int(g.sync_interval ?? '600'));
	cfg.ssh_key = trim(g.ssh_key || '') || DEFAULT_SSH_KEY;
	cfg.ssh_timeout = min(120, max(3, int(g.ssh_timeout ?? '10')));
	cfg.allow_service_reload = (g.allow_service_reload ?? '1') != '0';
	cfg.authorized_keys = to_list(g.authorized_key);

	ctx.foreach(CONFIG_NAME, 'peer', (s) => {
		let port = int(s.ssh_port ?? '22');
		if (!port || port < 1 || port > 65535)
			port = 22;
		push(cfg.peers, {
			id: s['.name'],
			enabled: (s.enabled ?? '1') != '0',
			name: s.name || s.address || s['.name'],
			address: trim(s.address || ''),
			ssh_port: port,
			ssh_user: trim(s.ssh_user || 'root') || 'root'
		});
	});

	ctx.foreach(CONFIG_NAME, 'file', (s) => {
		let excludes = filter(map(to_list(s.exclude), (p) => trim(p || '')), (p) => length(p) > 0 && !has_forbidden_chars(p));
		let services = [];
		let seen_svc = {};
		for (let raw in to_list(s.service)) {
			let spec = parse_service_spec(raw);
			if (!spec) {
				if (length(trim(raw || '')))
					log('warn', `ignoring invalid service spec "${raw}" in file entry ${s['.name']}`);
				continue;
			}
			if (!seen_svc[spec.service]) {
				seen_svc[spec.service] = spec;
				push(services, spec);
			} else {
				if (spec.action == 'restart')
					seen_svc[spec.service].action = 'restart';
				if (spec.skip_running_check)
					seen_svc[spec.service].skip_running_check = true;
			}
		}
		push(cfg.files, {
			id: s['.name'],
			enabled: (s.enabled ?? '1') != '0',
			path: normalize_path(s.path || '') || trim(s.path || ''),
			valid_path: is_safe_path(s.path || ''),
			delete_extra: (s.delete_extra ?? '0') == '1',
			exclude: excludes,
			services
		});
	});

	return cfg;
}

function find_peer(cfg, pid) {
	return filter(cfg.peers, (p) => p.id == pid || p.name == pid)[0] || null;
}

function ssh_opts_for_peer(cfg, peer, timeout_override) {
	return {
		peer,
		ssh_key: cfg.ssh_key,
		ssh_port: peer.ssh_port,
		ssh_timeout: cfg.ssh_timeout,
		custom_cmd: getenv('HA_FILESYNC_SSH_CMD') || null,
		timeout: timeout_override || (cfg.ssh_timeout + 5),
		tmp_dir: STATE_DIR
	};
}

export {
	AGENT_CMD,
	AUTH_BEGIN,
	AUTH_END,
	AUTH_KEYS_ENV,
	DEFAULT_SSH_KEY,
	INITD_DIR,
	LOCK_FILE,
	MAX_STAGING_BYTES,
	PROTOCOL_VERSION,
	RECEIVER_LOCK_FILE,
	RECEIVER_STATE_FILE,
	SENDER_STATE_FILE,
	SERVICE_NAME_RE,
	TMP_BASE_DIR,
	VERSION,
	find_peer,
	is_safe_key_path,
	is_safe_path,
	is_safe_receiver_path,
	load_config,
	log,
	parse_service_spec,
	ssh_opts_for_peer
};
