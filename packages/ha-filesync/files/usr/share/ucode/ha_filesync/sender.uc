'use strict';

import { sha256 } from 'digest';
import { lstat, readfile } from 'fs';
import {
	MODE_PERM_MASK, read_json, with_lock_file, write_json
} from 'ha_filesync.util';
import {
	LOCK_FILE, PROTOCOL_VERSION, SENDER_STATE_FILE,
	load_config, log, ssh_opts_for_peer
} from 'ha_filesync.config';
import { call_remote_json, call_remote_raw } from 'ha_filesync.ssh';
import { build_entry_manifest, join_target_path } from 'ha_filesync.manifest';

function prune_sender_state(state, cfg) {
	let active_peers = {}, active_files = {};
	for (let p in cfg.peers) if (p.enabled) active_peers[p.id] = true;
	for (let f in cfg.files) if (f.enabled) active_files[f.id] = true;

	for (let pid in keys(state.peers)) {
		if (!active_peers[pid])
			delete state.peers[pid];
	}
	for (let fid in keys(state.files)) {
		if (!active_files[fid]) {
			delete state.files[fid];
			continue;
		}
		let fpeers = state.files[fid]?.peers;
		if (type(fpeers) == 'object') {
			for (let pid in keys(fpeers)) {
				if (!active_peers[pid])
					delete fpeers[pid];
			}
		}
	}
}

// Build the NDJSON apply stream containing only changed files and requested deletions.
function build_apply_ndjson(apply_entries, manifests, diff_entries) {
	let header_entries = [];
	let file_frames = [];
	let deletes = [];
	let services = [];
	let total_bytes = 0;

	for (let f in apply_entries) {
		let m = manifests[f.id];
		let dr = diff_entries[f.id];
		if (!m || !dr)
			continue;

		let by_rel = {};
		for (let mf in m.files)
			by_rel[mf.rel] = true;

		push(header_entries, {
			id: f.id,
			path: m.path,
			type: m.type,
			delete_extra: !!m.delete_extra
		});

		for (let rel in (dr.need_files || [])) {
			if (!by_rel[rel])
				continue;
			let abs = join_target_path(m.path, rel);
			let st = lstat(abs);
			if (!st || st.type != 'file')
				return { ok: false, error: 'source_changed', failed_path: abs };

			let raw = readfile(abs);
			if (raw === null)
				return { ok: false, error: 'read_failed', failed_path: abs };

			let digest = sha256(raw);
			if (!digest)
				return { ok: false, error: 'hash_failed', failed_path: abs };

			let size = length(raw);
			total_bytes += size;
			push(file_frames, {
				type: 'file',
				entry_id: f.id,
				rel,
				sha256: lc(digest),
				size,
				mode: st.mode & MODE_PERM_MASK,
				uid: st.uid,
				gid: st.gid,
				data_b64: size > 0 ? b64enc(raw) : ''
			});
		}

		if (m.type == 'dir' && m.delete_extra) {
			for (let drel in (dr.delete_files || []))
				push(deletes, { entry_id: f.id, rel: drel });
		}

		for (let svc in (f.services || [])) {
			push(services, {
				service: svc.service,
				action: svc.action,
				skip_running_check: !!svc.skip_running_check
			});
		}
	}

	let lines = [
		sprintf('%J', {
			type: 'header',
			protocol: PROTOCOL_VERSION,
			total_bytes,
			entries: header_entries,
			services
		})
	];
	for (let frame in file_frames)
		push(lines, sprintf('%J', frame));
	push(lines, sprintf('%J', { type: 'commit', deletes }));

	return { ok: true, payload: join('\n', lines) + '\n' };
}

function run_sender_op(mode, opts) {
	opts = opts || {};
	return with_lock_file(LOCK_FILE, () => {
		let cfg = load_config();
		if (!cfg.enabled)
			return { ok: true, enabled: false, role: cfg.role, peers: {}, files: {} };
		if (cfg.role != 'sender')
			return { ok: false, error: 'not_sender', role: cfg.role };

		let peers = filter(cfg.peers, (p) => p.enabled && (!opts.peer || p.id == opts.peer || p.name == opts.peer));
		let files = filter(cfg.files, (f) => f.enabled && (!opts.id || f.id == opts.id || f.path == opts.id));
		let state = read_json(SENDER_STATE_FILE, { updated: 0, peers: {}, files: {} });
		state.peers = state.peers || {};
		state.files = state.files || {};
		prune_sender_state(state, cfg);

		let manifests = {};
		let valid_manifests = [];
		for (let f in files) {
			let m = build_entry_manifest(f);
			manifests[f.id] = m;
			if (m.ok && m.status != 'missing_local')
				push(valid_manifests, m);
		}

		let now = time(), all_ok = true;
		let summary = { ok: true, mode, force: !!opts.force, peers: {}, files: {} };

		let set_file_status = (f, p, status, err, changed_count, mtype) => {
			let sf = state.files[f.id] || { path: f.path, peers: {} };
			sf.path = f.path;
			if (mtype)
				sf.type = mtype;
			let prev = sf.peers[p.id] || {};
			sf.peers[p.id] = {
				peer_name: p.name,
				status,
				error: err,
				changed_count: changed_count || 0,
				checked_at: now,
				synced_at: prev.synced_at || 0,
				service_results: type(prev.service_results) == 'array' ? prev.service_results : []
			};
			state.files[f.id] = sf;
		};

		for (let p in peers) {
			let peer_ok = true, peer_err = null, synced_count = 0;
			let svc_results = [];

			// Step 1: Single SSH diff call.
			let diff_resp = call_remote_json(
				ssh_opts_for_peer(cfg, p, max(cfg.ssh_timeout * 3, 30)),
				'ha-filesync diff',
				{
					protocol: PROTOCOL_VERSION,
					force: mode == 'sync' && !!opts.force,
					entries: valid_manifests
				}
			);

			if (!diff_resp.ok || !diff_resp.enabled || diff_resp.role != 'receiver') {
				all_ok = false;
				peer_ok = false;
				peer_err = !diff_resp.ok
					? (diff_resp.detail || diff_resp.error)
					: (!diff_resp.enabled ? 'receiver_disabled' : 'remote_not_receiver');
				log('err', `peer ${p.name} (${p.address}) unreachable: ${peer_err}`);
				state.peers[p.id] = { name: p.name, address: p.address, ok: false, error: peer_err, checked_at: now };
				summary.peers[p.id] = state.peers[p.id];
				for (let f in files)
					set_file_status(f, p, 'error', peer_err, 0);
				continue;
			}

			let diff_entries = type(diff_resp.entries) == 'object' ? diff_resp.entries : {};
			let apply_entries = [];

			for (let f in files) {
				let m = manifests[f.id];

				if (!m.ok) {
					all_ok = false;
					peer_ok = false;
					set_file_status(f, p, 'error', m.error || 'manifest_error', 0, m.type);
					continue;
				}

				if (m.status == 'missing_local') {
					set_file_status(f, p, 'missing_local', null, 0, m.type);
					continue;
				}

				let dr = diff_entries[f.id];
				if (!dr || !dr.ok) {
					all_ok = false;
					peer_ok = false;
					let err = dr ? (dr.error || dr.status) : 'missing_diff_entry';
					log('err', `${mode} ${f.path} -> ${p.name} failed: ${err}`);
					set_file_status(f, p, dr?.status || 'error', err, 0, m.type);
					continue;
				}

				set_file_status(f, p, dr.status, null, dr.changed_count, m.type);

				if (mode == 'sync' && ((dr.changed_count || 0) > 0 || opts.force))
					push(apply_entries, f);
			}

			// Step 2: Single SSH apply call (only when sync mode has pending changes).
			if (mode == 'sync' && length(apply_entries) > 0) {
				let built = build_apply_ndjson(apply_entries, manifests, diff_entries);
				if (!built.ok) {
					all_ok = false;
					peer_ok = false;
					peer_err = built.error;
					log('err', `failed to build apply payload for ${p.name}: ${built.error}`);
					for (let f in apply_entries) {
						state.files[f.id].peers[p.id].status = 'error';
						state.files[f.id].peers[p.id].error = built.error;
					}
				} else {
					let aresp = call_remote_raw(
						ssh_opts_for_peer(cfg, p, max(cfg.ssh_timeout * 6, 120)),
						'ha-filesync apply',
						built.payload
					);
					svc_results = type(aresp.services) == 'array' ? aresp.services : [];

					let by_svc = {};
					for (let sr in svc_results)
						by_svc[sr.service] = sr;

					let collect_svc_results = (f) => {
						let out = [];
						for (let svc in (f.services || [])) {
							if (by_svc[svc.service])
								push(out, by_svc[svc.service]);
						}
						return out;
					};

					if (aresp.ok) {
						synced_count = length(apply_entries);
						for (let f in apply_entries) {
							let fp = state.files[f.id].peers[p.id];
							fp.status = 'in_sync';
							fp.error = null;
							fp.changed_count = 0;
							fp.synced_at = now;
							fp.service_results = collect_svc_results(f);
						}
						log('info', `synced ${synced_count} item(s) to ${p.name} (${p.address})`);
					} else {
						all_ok = false;
						peer_ok = false;
						peer_err = aresp.detail || aresp.error || 'apply_failed';
						log('err', `apply to ${p.name} (${p.address}) failed: ${peer_err}`);
						for (let f in apply_entries) {
							let fp = state.files[f.id].peers[p.id];
							fp.status = 'error';
							fp.error = peer_err;
							fp.service_results = collect_svc_results(f);
						}
					}
				}
			}

			state.peers[p.id] = {
				name: p.name,
				address: p.address,
				ok: peer_ok,
				error: peer_err,
				checked_at: now,
				synced_count,
				services: svc_results,
				synced_at: (mode == 'sync' && synced_count > 0 && peer_ok) ? now : (state.peers[p.id]?.synced_at || 0)
			};
			summary.peers[p.id] = state.peers[p.id];
		}

		state.updated = now;
		write_json(SENDER_STATE_FILE, state);
		summary.ok = all_ok;
		for (let f in files)
			summary.files[f.id] = state.files[f.id];
		return summary;
	});
}

export {
	run_sender_op
};
