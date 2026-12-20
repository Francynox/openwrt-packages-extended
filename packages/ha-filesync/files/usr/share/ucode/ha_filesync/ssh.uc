'use strict';

import { access, chmod, dirname, popen, readfile, stat, unlink } from 'fs';
import {
	atomic_write, ensure_dir, has_forbidden_chars, normalize_path,
	run_cmd, shellquote
} from 'ha_filesync.util';

const USER_NAME_RE = /^[a-zA-Z0-9._-]+$/;
const ADDR_RE = /^[]a-zA-Z0-9._:[-]+$/;
const PUBKEY_RE = /^(ssh-|ecdsa-|sk-)/;
const DEFAULT_RESTRICTIONS = 'no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty';
const KNOWN_HOSTS_FILE = '/root/.ssh/known_hosts';

function is_valid_peer(peer) {
	if (!peer || !peer.address || substr(peer.address, 0, 1) == '-' || !match(peer.address, ADDR_RE))
		return 'invalid_peer_address';
	if (!peer.ssh_user || substr(peer.ssh_user, 0, 1) == '-' || !match(peer.ssh_user, USER_NAME_RE))
		return 'invalid_ssh_user';
	return null;
}

function dropbearkey_bin() {
	if (access('/usr/bin/dropbearkey', 'x'))
		return '/usr/bin/dropbearkey';
	if (access('/usr/sbin/dropbearkey', 'x'))
		return '/usr/sbin/dropbearkey';
	return null;
}

function ssh_base_cmd(opts) {
	if (opts.custom_cmd)
		return opts.custom_cmd;
	let t = opts.ssh_timeout || 10;
	let port = opts.ssh_port || opts.peer?.ssh_port || 22;
	if (access('/usr/bin/dbclient', 'x')) {
		ensure_dir('/root/.ssh', 0o700);
		return `env HOME='/root' /usr/bin/dbclient -y -T -I ${t} -i ${shellquote(opts.ssh_key)} -p ${port}`;
	}
	let kh = opts.known_hosts || KNOWN_HOSTS_FILE;
	ensure_dir(dirname(kh), 0o700);
	return `ssh -T -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=${shellquote(kh)} -o ConnectTimeout=${t} -i ${shellquote(opts.ssh_key)} -p ${port}`;
}

function call_remote_raw(opts, remote_cmd, stdin_data) {
	let peer = opts.peer;
	if (!peer || !peer.address)
		return { ok: false, error: 'missing_peer_address' };
	let perr = is_valid_peer(peer);
	if (perr)
		return { ok: false, error: perr };
	if (!opts.custom_cmd && !stat(opts.ssh_key))
		return { ok: false, error: 'missing_ssh_key' };

	let target = `${peer.ssh_user}@${peer.address}`;
	let cmd = `${ssh_base_cmd(opts)} ${shellquote(target)} ${shellquote(remote_cmd)}`;
	let r = run_cmd(cmd, stdin_data, opts.timeout || ((opts.ssh_timeout || 10) + 5), opts.tmp_dir);

	let out = trim(r.out);
	if (length(out)) {
		try {
			let parsed = json(out);
			if (type(parsed) == 'object')
				return parsed;
		} catch (e) {}
	}
	return { ok: false, error: 'ssh_failed', detail: r.err || `ssh_exit_${r.rc}` };
}

function call_remote_json(opts, remote_cmd, stdin_json) {
	return call_remote_raw(opts, remote_cmd, stdin_json != null ? sprintf('%J\n', stdin_json) : '');
}

function get_public_key(key_path) {
	let raw_pub = trim(readfile(`${key_path}.pub`) || '');
	if (length(raw_pub))
		return raw_pub;
	if (!stat(key_path))
		return null;
	let bin = dropbearkey_bin() || 'ssh-keygen';
	let p = popen(`${shellquote(bin)} -y -f ${shellquote(key_path)} 2>/dev/null`, 'r');
	if (!p)
		return null;
	let out = p.read('all') || '';
	if (p.close() != 0)
		return null;
	for (let line in split(out, '\n')) {
		let t = trim(line);
		if (match(t, PUBKEY_RE))
			return t;
	}
	return null;
}

function generate_key(raw_path, force) {
	let key_path = normalize_path(raw_path);
	if (!key_path)
		return { ok: false, error: 'invalid_key_path' };

	if (stat(key_path) && !force) {
		let pub = get_public_key(key_path);
		return { ok: !!pub, created: false, path: key_path, public_key: pub };
	}

	if (!ensure_dir(dirname(key_path), 0o700))
		return { ok: false, error: 'keygen_failed' };
	unlink(key_path);
	unlink(`${key_path}.pub`);

	let db_key = dropbearkey_bin();
	let rc = db_key
		? system(['/bin/sh', '-c', 'exec "$1" -t ed25519 -f "$2" </dev/null >/dev/null 2>&1', '--', db_key, key_path])
		: system(['/bin/sh', '-c', 'exec ssh-keygen -t ed25519 -N "" -f "$1" </dev/null >/dev/null 2>&1', '--', key_path]);

	let pub = rc == 0 ? get_public_key(key_path) : null;
	if (!pub || chmod(key_path, 0o600) !== true || !atomic_write(`${key_path}.pub`, `${pub}\n`, 0o644, 0o700))
		return { ok: false, error: 'keygen_failed' };

	return { ok: true, created: true, path: key_path, public_key: pub };
}

function target_auth_keys_files(override_path) {
	if (override_path)
		return [ override_path ];
	let files = [];
	if (stat('/etc/dropbear')?.type == 'directory' || access('/usr/sbin/dropbear', 'x'))
		push(files, '/etc/dropbear/authorized_keys');
	if (access('/usr/sbin/sshd', 'x') || stat('/root/.ssh/authorized_keys'))
		push(files, '/root/.ssh/authorized_keys');
	if (!length(files))
		push(files, '/etc/dropbear/authorized_keys');
	return files;
}

function format_auth_key_line(key, opts) {
	let parts = [];
	if (opts.forced_cmd)
		push(parts, `command="${opts.forced_cmd}"`);
	let restrictions = opts.restrictions ?? DEFAULT_RESTRICTIONS;
	if (length(restrictions))
		push(parts, restrictions);
	return length(parts) ? `${join(',', parts)} ${key}` : key;
}

function update_auth_keys_block(path, keys, opts) {
	let begin_marker = opts.begin_marker;
	let end_marker = opts.end_marker;
	let lines = [], raw = readfile(path);
	if (raw) {
		lines = split(raw, '\n');
		let begin_idx = -1, end_idx = -1;
		for (let i = 0; i < length(lines); i++) {
			let t = trim(lines[i]);
			if (t == begin_marker && begin_idx < 0)
				begin_idx = i;
			else if (t == end_marker && begin_idx >= 0) {
				end_idx = i;
				break;
			}
		}
		if (begin_idx >= 0 && end_idx >= 0)
			splice(lines, begin_idx, end_idx - begin_idx + 1);
		while (length(lines) && lines[length(lines) - 1] == '') pop(lines);
	}

	if (length(keys)) {
		if (length(lines)) push(lines, '');
		push(lines, begin_marker);
		for (let k in keys)
			push(lines, format_auth_key_line(k, opts));
		push(lines, end_marker);
	}

	if (!length(lines) && !stat(path))
		return true;

	return atomic_write(path, length(lines) ? join('\n', lines) + '\n' : '', 0o600, 0o700);
}

function sync_auth_keys(raw_keys, opts) {
	let keys = filter(
		map(raw_keys || [], (k) => trim(k || '')),
		(k) => match(k, PUBKEY_RE) && !has_forbidden_chars(k)
	);
	let ok = true;
	for (let f in target_auth_keys_files(opts.auth_keys_path)) {
		if (!update_auth_keys_block(f, keys, opts))
			ok = false;
	}
	return ok;
}

function remove_host_from_known_hosts(path, targets) {
	let raw = readfile(path);
	if (!raw)
		return 0;

	let removed = 0;
	if (access('/usr/bin/ssh-keygen', 'x')) {
		for (let t in targets)
			system(['/bin/sh', '-c', 'exec /usr/bin/ssh-keygen -R "$1" -f "$2" </dev/null >/dev/null 2>&1', '--', t, path]);
		unlink(`${path}.old`);
		let after = readfile(path);
		if (after != raw) {
			removed = 1;
			raw = after;
		}
		if (!raw)
			return removed;
	}

	let kept = [];
	let plain_removed = 0;
	for (let line in split(raw, '\n')) {
		let t = trim(line);
		if (!length(t) || substr(t, 0, 1) == '#') {
			push(kept, line);
			continue;
		}
		let host_field = match(t, /^[^ \t]+/)?.[0] || t;
		let hosts = split(host_field, ',');
		let matched = false;
		for (let h in hosts) {
			if (index(targets, h) >= 0) {
				matched = true;
				break;
			}
		}
		if (matched)
			plain_removed++;
		else
			push(kept, line);
	}

	if (plain_removed > 0) {
		while (length(kept) && kept[length(kept) - 1] == '') pop(kept);
		if (!atomic_write(path, length(kept) ? join('\n', kept) + '\n' : '', 0o600, 0o700))
			return removed;
		removed += plain_removed;
	}
	return removed;
}

function reset_known_host(address, port, opts) {
	let targets = [ address, `[${address}]:${port || 22}` ];
	return remove_host_from_known_hosts(opts?.known_hosts || KNOWN_HOSTS_FILE, targets);
}

export {
	call_remote_json,
	call_remote_raw,
	generate_key,
	get_public_key,
	is_valid_peer,
	reset_known_host,
	sync_auth_keys
};
