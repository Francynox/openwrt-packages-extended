'use strict';

import { cursor } from 'uci';
import { access, lsdir, readfile, stat } from 'fs';

const CONFIG_NAME = 'keepalived-failover';
const DEFAULT_KEEPALIVED_STATUS_DIR = '/var/run/keepalived';
const DEFAULT_STATE_DIR = '/var/run/keepalived-failover';
const DEFAULT_LOCK_FILE = '/var/lock/keepalived-failover.lock';
const DEFAULT_INITD_DIR = '/etc/init.d';

const ACTION_MAP = {
	NOTIFY_MASTER: 'on_master',
	NOTIFY_BACKUP: 'on_backup',
	NOTIFY_FAULT: 'on_fault',
	NOTIFY_STOP: 'on_stop',
	shutdown: 'on_stop'
};

const DEMOTE_EVENTS = {
	NOTIFY_BACKUP: true,
	NOTIFY_FAULT: true,
	NOTIFY_STOP: true,
	shutdown: true
};

const VALID_SERVICE_ACTIONS = [
	'ignore',
	'start',
	'stop',
	'restart',
	'reload',
	'start_or_restart'
];

const SERVICE_NAME_RE = /^[a-zA-Z0-9._-]+$/;

function is_valid_service_name(name) {
	if (type(name) != 'string')
		return false;

	if (name == '.' || name == '..' || name == 'keepalived')
		return false;

	return match(name, SERVICE_NAME_RE) != null;
}

function run_init(rc, cmd) {
	return system(['/bin/sh', '-c', 'exec "$1" "$2" </dev/null >/dev/null 2>&1', '--', rc, cmd]);
}

function is_keepalived_running(initd_dir) {
	let dir = initd_dir || DEFAULT_INITD_DIR;
	let rc = `${dir}/keepalived`;
	let st = stat(rc);
	if (!st || st.type != 'file' || !access(rc, 'x'))
		return false;

	return run_init(rc, 'running') == 0;
}

function load_config(conf_dir) {
	let ctx = conf_dir ? cursor(conf_dir) : cursor();
	if (!ctx.load(CONFIG_NAME))
		return { enabled: false, reverse_on_demote: false, rules: [] };

	let enabled = ctx.get(CONFIG_NAME, 'globals', 'enabled');
	if (enabled === '0')
		return { enabled: false, reverse_on_demote: false, rules: [] };

	let reverse_on_demote = ctx.get(CONFIG_NAME, 'globals', 'reverse_on_demote') == '1';

	let rules = [];
	ctx.foreach(CONFIG_NAME, 'service', (s) => {
		push(rules, {
			id: s['.name'],
			enabled: s.enabled != '0',
			service: s.service || '',
			target_type: lc(s.target_type || 'any'),
			target_name: s.target_name || '',
			on_master: s.on_master || 'ignore',
			on_backup: s.on_backup || 'ignore',
			on_fault: s.on_fault || 'ignore',
			on_stop: s.on_stop || 'ignore',
			skip_running_check: s.skip_running_check == '1'
		});
	});

	return { enabled: true, reverse_on_demote, rules };
}

function read_state(state_file) {
	let raw = readfile(state_file || `${DEFAULT_STATE_DIR}/state.json`);
	if (!raw)
		return { updated: 0, sections: {} };

	try {
		let parsed = json(raw);
		if (type(parsed) == 'object' && type(parsed.sections) == 'object')
			return parsed;
	} catch (e) {}

	return { updated: 0, sections: {} };
}

function read_vrrp_targets(status_dir) {
	let base = status_dir || DEFAULT_KEEPALIVED_STATUS_DIR;
	let targets = [];
	let entries = lsdir(base);
	if (!entries)
		return targets;

	for (let entry in entries) {
		let m = match(entry, /^(.+)_(INSTANCE|GROUP)$/);
		if (!m)
			continue;

		let dir = `${base}/${entry}`;
		let status = trim(readfile(`${dir}/STATUS`) || '');
		if (!status)
			continue;

		let ts = int(trim(readfile(`${dir}/TIME`) || '0')) || 0;

		push(targets, {
			name: m[1],
			type: lc(m[2]),
			status,
			time: ts
		});
	}

	sort(targets, (a, b) => {
		if (a.type != b.type)
			return a.type < b.type ? -1 : 1;
		if (a.name != b.name)
			return a.name < b.name ? -1 : 1;
		return 0;
	});

	return targets;
}

function filter_sections(sections, rules) {
	let valid_services = {};
	for (let rule in rules)
		valid_services[rule.id] = rule.service;

	let cleaned = {};
	for (let id in sections) {
		let entry = sections[id];
		if (exists(valid_services, id) && entry?.service == valid_services[id])
			cleaned[id] = entry;
	}
	return cleaned;
}

function build_status(conf_dir, initd_dir, status_dir, state_file) {
	let cfg = load_config(conf_dir);
	let state = read_state(state_file);
	return {
		enabled: cfg.enabled,
		keepalived_running: is_keepalived_running(initd_dir),
		updated: state.updated || 0,
		targets: read_vrrp_targets(status_dir),
		sections: filter_sections(state.sections || {}, cfg.rules)
	};
}

export {
	ACTION_MAP,
	DEFAULT_INITD_DIR,
	DEFAULT_KEEPALIVED_STATUS_DIR,
	DEFAULT_LOCK_FILE,
	DEFAULT_STATE_DIR,
	DEMOTE_EVENTS,
	VALID_SERVICE_ACTIONS,
	build_status,
	filter_sections,
	is_keepalived_running,
	is_valid_service_name,
	load_config,
	read_state,
	read_vrrp_targets,
	run_init
};
