'use strict';

import { sha256_file } from 'digest';
import { access, lstat, readfile, stdin, unlink } from 'fs';
import {
	MODE_PERM_MASK, atomic_copy, ensure_dir, normalize_path,
	read_json, rm_rf, unique_id, with_lock_file, write_json, write_new_file
} from 'ha_filesync.util';
import {
	INITD_DIR, MAX_STAGING_BYTES, PROTOCOL_VERSION, RECEIVER_LOCK_FILE,
	RECEIVER_STATE_FILE, TMP_BASE_DIR, VERSION,
	is_safe_receiver_path, load_config, log
} from 'ha_filesync.config';
import {
	diff_entry, is_valid_rel_path, join_target_path, validate_staged_file
} from 'ha_filesync.manifest';

const SERVICE_NAME_RE = /^[a-zA-Z0-9._-]+$/;

function sync_fs() {
	if (getenv('HA_FILESYNC_NO_SYNC') != '1')
		system(['sync']);
}

function exec_service_reload(svc) {
	let name = svc.service || '';
	let action = svc.action || 'none';
	if (action == 'none' || !length(name))
		return { service: name, action, ok: true, executed: false, outcome: 'none' };
	if ((action != 'reload' && action != 'restart') || name == '.' || name == '..' || !match(name, SERVICE_NAME_RE))
		return { service: name, action, ok: false, executed: false, outcome: 'invalid' };

	let rc = `${INITD_DIR}/${name}`;
	if (!access(rc, 'x')) {
		log('warn', `skipping post-sync reload for missing service "${name}"`);
		return { service: name, action, ok: true, executed: false, outcome: 'missing' };
	}

	let run = (c) => system(['/bin/sh', '-c', 'exec "$1" "$2" </dev/null >/dev/null 2>&1', '--', rc, c], 30000);
	if (!svc.skip_running_check && run('running') != 0)
		return { service: name, action, ok: true, executed: false, outcome: 'not_running' };

	log('info', `post-sync executing "${rc} ${action}"`);
	let code = run(action);
	return { service: name, action, ok: code == 0, executed: true, outcome: code == 0 ? 'ok' : 'failed', code };
}

function dedup_services(svcs) {
	let dedup = {}, order = [];
	for (let s in svcs) {
		if (!s || !s.service || s.action == 'none') continue;
		if (!dedup[s.service]) {
			dedup[s.service] = { service: s.service, action: s.action, skip_running_check: !!s.skip_running_check };
			push(order, s.service);
		} else {
			if (s.action == 'restart') dedup[s.service].action = 'restart';
			if (s.skip_running_check) dedup[s.service].skip_running_check = true;
		}
	}
	return map(order, (name) => dedup[name]);
}

function record_receiver_history_unlocked(entry) {
	let rstate = read_json(RECEIVER_STATE_FILE, { updated: 0, history: [] });
	if (type(rstate.history) != 'array')
		rstate.history = [];
	unshift(rstate.history, entry);
	if (length(rstate.history) > 50)
		rstate.history = slice(rstate.history, 0, 50);
	rstate.updated = time();
	write_json(RECEIVER_STATE_FILE, rstate);
}

function read_ndjson_line() {
	let line = stdin.read('line');
	return line === null ? null : trim(line);
}

function agent_info(cfg) {
	return {
		ok: true,
		version: VERSION,
		protocol: PROTOCOL_VERSION,
		enabled: cfg.enabled,
		role: cfg.role,
		allow_service_reload: cfg.allow_service_reload,
		hostname: trim(readfile('/proc/sys/kernel/hostname') || '')
	};
}

function handle_diff(cfg) {
	let req = null;
	try { req = json(trim(stdin.read('all') || '')); } catch (e) {}
	if (type(req) != 'object') {
		print(sprintf('%J\n', { ok: false, error: 'invalid_json' }));
		return 1;
	}
	if (req.protocol != PROTOCOL_VERSION) {
		print(sprintf('%J\n', { ok: false, error: 'protocol_mismatch', expected: PROTOCOL_VERSION, got: req.protocol }));
		return 1;
	}

	let force = !!req.force;
	let results = {};
	for (let em in (type(req.entries) == 'array' ? req.entries : [])) {
		let r = diff_entry(em, force);
		if (r.id)
			results[r.id] = r;
	}

	let resp = agent_info(cfg);
	resp.entries = results;
	print(sprintf('%J\n', resp));
	return 0;
}

function handle_apply_locked(cfg) {
	let staging_dir = `${TMP_BASE_DIR}/ha-filesync-staging.${unique_id()}`;

	let finish = (res, hist_files, hist_svcs) => {
		rm_rf(staging_dir);
		if (hist_files) {
			record_receiver_history_unlocked({
				time: time(),
				ok: !!res.ok,
				files: hist_files,
				services: hist_svcs || []
			});
		}
		print(sprintf('%J\n', res));
		return res.ok ? 0 : 1;
	};

	let hdr_line = read_ndjson_line();
	if (!hdr_line || !length(hdr_line))
		return finish({ ok: false, error: 'missing_header' });

	let hdr = null;
	try { hdr = json(hdr_line); } catch (e) {}
	if (type(hdr) != 'object' || hdr.type != 'header')
		return finish({ ok: false, error: 'invalid_header' });
	if (hdr.protocol != PROTOCOL_VERSION)
		return finish({ ok: false, error: 'protocol_mismatch', expected: PROTOCOL_VERSION, got: hdr.protocol });

	let declared_bytes = int(hdr.total_bytes || 0);
	if (declared_bytes < 0 || declared_bytes > MAX_STAGING_BYTES)
		return finish({ ok: false, error: 'payload_too_large', max_bytes: MAX_STAGING_BYTES });

	let entries_by_id = {};
	let hist_files = [];
	for (let e in (type(hdr.entries) == 'array' ? hdr.entries : [])) {
		let eid = e?.id;
		let root = normalize_path(e?.path || '');
		let etype = e?.type;
		if (!eid || !root || (etype != 'file' && etype != 'dir'))
			return finish({ ok: false, error: 'invalid_entry_header' });
		if (!is_safe_receiver_path(root))
			return finish({ ok: false, error: 'forbidden_path', failed_path: root });

		let cur_st = lstat(root);
		if (cur_st && (cur_st.type == 'link' ||
			(etype == 'file' && cur_st.type != 'file') ||
			(etype == 'dir' && cur_st.type != 'directory')))
			return finish({ ok: false, error: 'type_mismatch', failed_path: root });

		entries_by_id[eid] = { id: eid, path: root, type: etype, delete_extra: !!e.delete_extra };
		push(hist_files, { path: root, type: etype });
	}

	if (!ensure_dir(staging_dir, 0o700))
		return finish({ ok: false, error: 'staging_dir_failed' });

	// Stage and validate all incoming files before modifying any live destination.
	let staged_files = [];
	let deletes = [];
	let staged_bytes = 0;
	let saw_commit = false;
	let file_idx = 0;

	while (true) {
		let line = read_ndjson_line();
		if (line === null)
			break;
		if (!length(line))
			continue;

		let msg = null;
		try { msg = json(line); } catch (e) {}
		if (type(msg) != 'object' || !msg.type)
			return finish({ ok: false, error: 'invalid_frame' }, hist_files);

		if (msg.type == 'file') {
			let entry = entries_by_id[msg.entry_id || ''];
			if (!entry)
				return finish({ ok: false, error: 'unknown_entry_id' }, hist_files);
			if (!is_valid_rel_path(msg.rel, entry.type == 'file'))
				return finish({ ok: false, error: 'invalid_rel_path' }, hist_files);

			let target = join_target_path(entry.path, msg.rel);
			if (!is_safe_receiver_path(target))
				return finish({ ok: false, error: 'forbidden_path', failed_path: target }, hist_files);
			let tgt_st = lstat(target);
			if (tgt_st && tgt_st.type != 'file')
				return finish({ ok: false, error: tgt_st.type == 'link' ? 'symlink_target_forbidden' : 'type_mismatch', failed_path: target }, hist_files);

			let size = int(msg.size ?? -1);
			if (size < 0 || staged_bytes + size > MAX_STAGING_BYTES)
				return finish({ ok: false, error: 'payload_too_large', failed_path: target }, hist_files);

			let b64 = msg.data_b64;
			if (type(b64) != 'string')
				return finish({ ok: false, error: 'invalid_file_data', failed_path: target }, hist_files);
			let decoded = length(b64) ? b64dec(b64) : '';
			if (decoded === null || length(decoded) != size)
				return finish({ ok: false, error: 'corrupt_file_data', failed_path: target }, hist_files);

			file_idx++;
			let staged_path = `${staging_dir}/f_${file_idx}`;
			if (!write_new_file(staged_path, decoded, 0o600))
				return finish({ ok: false, error: 'staging_write_failed', failed_path: target }, hist_files);

			staged_bytes += size;

			let actual_hash = sha256_file(staged_path);
			if (!actual_hash || lc(actual_hash) != lc(msg.sha256 || ''))
				return finish({ ok: false, error: 'checksum_mismatch', failed_path: target }, hist_files);

			let vres = validate_staged_file(target, staged_path, staging_dir);
			if (!vres.ok)
				return finish({ ok: false, error: vres.error, detail: vres.detail, failed_path: target }, hist_files);

			push(staged_files, {
				target,
				staged_path,
				mode: (msg.mode ?? 0o644) & MODE_PERM_MASK,
				uid: msg.uid,
				gid: msg.gid
			});
		} else if (msg.type == 'commit') {
			saw_commit = true;
			for (let d in (type(msg.deletes) == 'array' ? msg.deletes : [])) {
				let entry = entries_by_id[d?.entry_id || ''];
				if (!entry || entry.type != 'dir' || !entry.delete_extra)
					return finish({ ok: false, error: 'delete_not_allowed' }, hist_files);
				if (!is_valid_rel_path(d?.rel, false))
					return finish({ ok: false, error: 'invalid_rel_path' }, hist_files);
				let target = join_target_path(entry.path, d.rel);
				if (!is_safe_receiver_path(target))
					return finish({ ok: false, error: 'forbidden_path', failed_path: target }, hist_files);
				push(deletes, target);
			}
			break;
		} else {
			return finish({ ok: false, error: 'unknown_frame_type' }, hist_files);
		}
	}

	if (!saw_commit)
		return finish({ ok: false, error: 'truncated_stream' }, hist_files);

	// Ensure empty root directories still get created when synced.
	for (let eid in keys(entries_by_id)) {
		let entry = entries_by_id[eid];
		if (entry.type == 'dir' && !ensure_dir(entry.path, 0o755))
			return finish({ ok: false, error: 'mkdir_failed', failed_path: entry.path }, hist_files);
	}

	// Atomically install each staged file and process requested deletions.
	let applied_count = 0;
	for (let sf in staged_files) {
		if (!atomic_copy(sf.staged_path, sf.target, sf.mode, 0o755, sf.uid, sf.gid))
			return finish({ ok: false, error: 'install_failed', failed_path: sf.target }, hist_files);
		applied_count++;
	}

	for (let target in deletes) {
		if (lstat(target)?.type == 'file') {
			if (unlink(target) !== true)
				return finish({ ok: false, error: 'delete_failed', failed_path: target }, hist_files);
			applied_count++;
		}
	}

	sync_fs();

	// Reload deduplicated services synchronously.
	let svcs = dedup_services(type(hdr.services) == 'array' ? hdr.services : []);
	let svc_results = [];
	let svc_ok = true;
	if (cfg.allow_service_reload) {
		for (let s in svcs) {
			let r = exec_service_reload(s);
			push(svc_results, r);
			if (!r.ok)
				svc_ok = false;
		}
	} else {
		for (let s in svcs)
			push(svc_results, { service: s.service, action: s.action, ok: true, executed: false, outcome: 'reload_disabled' });
	}

	return finish({
		ok: svc_ok,
		error: svc_ok ? null : 'service_reload_failed',
		applied_count,
		services: svc_results
	}, hist_files, svc_results);
}

function run_agent() {
	let orig = trim(getenv('SSH_ORIGINAL_COMMAND') || '');
	let cfg = load_config();

	if (orig == 'ha-filesync ping') {
		print(sprintf('%J\n', agent_info(cfg)));
		return 0;
	}

	if (!cfg.enabled || cfg.role != 'receiver') {
		let err = !cfg.enabled ? 'receiver_disabled' : 'remote_not_receiver';
		print(sprintf('%J\n', { ok: false, error: err }));
		return 1;
	}

	if (orig == 'ha-filesync diff')
		return handle_diff(cfg);

	if (orig == 'ha-filesync apply') {
		let locked_res = with_lock_file(RECEIVER_LOCK_FILE, () => {
			return { rc: handle_apply_locked(cfg) };
		}, 10000);
		if (locked_res?.error) {
			print(sprintf('%J\n', { ok: false, error: locked_res.error }));
			return 1;
		}
		return locked_res.rc;
	}

	print(sprintf('%J\n', { ok: false, error: 'forbidden_command' }));
	return 1;
}

export {
	run_agent
};
