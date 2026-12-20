'use strict';

import { normalize_path, read_json, with_lock_file } from 'ha_filesync.util';
import {
	AGENT_CMD, AUTH_BEGIN, AUTH_END, AUTH_KEYS_ENV, DEFAULT_SSH_KEY,
	RECEIVER_LOCK_FILE, RECEIVER_STATE_FILE, SENDER_STATE_FILE, VERSION,
	find_peer, is_safe_key_path, load_config as _load_config, log, ssh_opts_for_peer
} from 'ha_filesync.config';
import {
	call_remote_json, generate_key, get_public_key,
	is_valid_peer, reset_known_host, sync_auth_keys
} from 'ha_filesync.ssh';
import { run_agent as _run_agent } from 'ha_filesync.agent';
import { run_sender_op as _run_sender_op } from 'ha_filesync.sender';

const load_config = _load_config;
const run_agent = _run_agent;
const run_sender_op = _run_sender_op;

function setup(clear) {
	return with_lock_file(RECEIVER_LOCK_FILE, () => {
		let cfg = load_config();
		let keys = (!clear && cfg.enabled && cfg.role == 'receiver') ? cfg.authorized_keys : [];
		let ok = sync_auth_keys(keys, {
			auth_keys_path: AUTH_KEYS_ENV,
			begin_marker: AUTH_BEGIN,
			end_marker: AUTH_END,
			forced_cmd: AGENT_CMD
		});
		return { ok };
	}, 3000);
}

function keygen(force) {
	let raw_path = load_config().ssh_key || DEFAULT_SSH_KEY;
	let key_path = normalize_path(raw_path);
	if (!key_path || !is_safe_key_path(key_path))
		return { ok: false, error: 'invalid_key_path' };

	return generate_key(key_path, force);
}

function test_peer(pid) {
	let cfg = load_config();
	let peer = find_peer(cfg, pid);
	if (!peer)
		return { ok: false, error: 'peer_not_found' };

	let res = call_remote_json(ssh_opts_for_peer(cfg, peer), 'ha-filesync ping');
	if (res.ok) {
		res.peer = peer.id;
		res.address = peer.address;
	}
	return res;
}

function reset_host(pid) {
	let cfg = load_config();
	let peer = find_peer(cfg, pid);
	if (!peer)
		return { ok: false, error: 'peer_not_found' };

	let perr = is_valid_peer(peer);
	if (perr)
		return { ok: false, error: perr };

	let removed = reset_known_host(peer.address, peer.ssh_port);
	log('info', `reset SSH known_hosts entries for peer ${peer.name} (${peer.address}), removed=${removed}`);
	return { ok: true, peer: peer.id, address: peer.address, removed };
}

function get_status() {
	let cfg = load_config();
	return {
		version: VERSION,
		enabled: cfg.enabled,
		role: cfg.role,
		sync_interval: cfg.sync_interval,
		ssh_key: cfg.ssh_key,
		public_key: cfg.role == 'sender' ? get_public_key(cfg.ssh_key) : null,
		authorized_key_count: length(cfg.authorized_keys),
		allow_service_reload: cfg.allow_service_reload,
		sender: read_json(SENDER_STATE_FILE, { updated: 0, peers: {}, files: {} }),
		receiver: read_json(RECEIVER_STATE_FILE, { updated: 0, history: [] })
	};
}

export {
	get_status,
	keygen,
	load_config,
	reset_host,
	run_agent,
	run_sender_op,
	setup,
	test_peer
};
