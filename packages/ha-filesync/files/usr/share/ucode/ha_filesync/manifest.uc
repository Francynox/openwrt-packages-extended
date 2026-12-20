'use strict';

import { sha256_file } from 'digest';
import { basename, dirname, lsdir, lstat } from 'fs';
import { cursor } from 'uci';
import {
	MODE_PERM_MASK, TEMP_SUFFIX, atomic_copy, ensure_dir, has_forbidden_chars,
	matches_exclude, normalize_path, rm_rf, unique_id
} from 'ha_filesync.util';
import { is_safe_receiver_path } from 'ha_filesync.config';

const UCI_PKG_RE = /^[a-zA-Z0-9_-]+$/;

function is_internal_temp_name(name) {
	let slen = length(TEMP_SUFFIX);
	return length(name) > slen &&
		substr(name, 0, 1) == '.' &&
		substr(name, length(name) - slen) == TEMP_SUFFIX;
}

// Validate a relative path within a directory entry (empty string allowed only for single files).
function is_valid_rel_path(rel, allow_empty) {
	if (type(rel) != 'string')
		return false;
	if (!length(rel))
		return !!allow_empty;
	if (has_forbidden_chars(rel) || substr(rel, 0, 1) == '/' || substr(rel, length(rel) - 1) == '/')
		return false;
	for (let seg in split(rel, '/')) {
		if (!length(seg) || seg == '.' || seg == '..')
			return false;
	}
	return true;
}

function join_target_path(root_path, rel) {
	return length(rel) ? `${root_path}/${rel}` : root_path;
}

// Recursively scan regular files inside a directory without following symlinks.
function walk_directory(root_path, excludes) {
	let files = [];
	let hash_err = null;

	function visit(cur_abs, cur_rel) {
		let names = sort(lsdir(cur_abs) || []);
		for (let name in names) {
			if (hash_err)
				return;
			if (is_internal_temp_name(name) || has_forbidden_chars(name))
				continue;

			let rel = length(cur_rel) ? `${cur_rel}/${name}` : name;
			let abs = `${cur_abs}/${name}`;
			let st = lstat(abs);
			if (!st || st.type == 'link')
				continue;

			let is_dir = (st.type == 'directory');
			if (matches_exclude(rel, excludes, is_dir) || !is_safe_receiver_path(abs))
				continue;

			if (is_dir) {
				visit(abs, rel);
			} else if (st.type == 'file') {
				let h = sha256_file(abs);
				if (!h) {
					hash_err = abs;
					return;
				}
				push(files, {
					rel,
					sha256: lc(h),
					size: st.size,
					mode: st.mode & MODE_PERM_MASK,
					uid: st.uid,
					gid: st.gid
				});
			}
		}
	}

	visit(root_path, '');
	if (hash_err)
		return { ok: false, error: 'hash_failed', failed_path: hash_err };

	return { ok: true, files };
}

// Build a sender-side manifest for one configured file or directory entry.
function build_entry_manifest(entry) {
	let root = normalize_path(entry.path || '');
	if (!root || !is_safe_receiver_path(root))
		return { id: entry.id, path: entry.path, ok: false, status: 'error', error: 'invalid_path' };

	let st = lstat(root);
	if (!st)
		return { id: entry.id, path: root, ok: true, status: 'missing_local' };

	if (st.type == 'file') {
		let h = sha256_file(root);
		if (!h)
			return { id: entry.id, path: root, ok: false, status: 'error', error: 'hash_failed' };
		return {
			id: entry.id,
			path: root,
			ok: true,
			type: 'file',
			delete_extra: false,
			exclude: [],
			files: [{
				rel: '',
				sha256: lc(h),
				size: st.size,
				mode: st.mode & MODE_PERM_MASK,
				uid: st.uid,
				gid: st.gid
			}]
		};
	}

	if (st.type == 'directory') {
		let walked = walk_directory(root, entry.exclude || []);
		if (!walked.ok)
			return { id: entry.id, path: root, ok: false, status: 'error', error: walked.error };
		return {
			id: entry.id,
			path: root,
			ok: true,
			type: 'dir',
			delete_extra: !!entry.delete_extra,
			exclude: entry.exclude || [],
			files: walked.files
		};
	}

	return { id: entry.id, path: root, ok: false, status: 'error', error: 'unsupported_type' };
}

// Compute the receiver-side diff for one entry manifest without modifying disk.
function diff_entry(manifest, force) {
	let id = manifest?.id || '';
	let root = normalize_path(manifest?.path || '');
	let mtype = manifest?.type;

	if (!root || (mtype != 'file' && mtype != 'dir'))
		return { id, path: manifest?.path || '', ok: false, status: 'error', error: 'invalid_manifest' };

	if (!is_safe_receiver_path(root))
		return { id, path: root, ok: false, status: 'error', error: 'forbidden_path' };

	let mfiles = type(manifest.files) == 'array' ? manifest.files : [];
	let excludes = type(manifest.exclude) == 'array' ? manifest.exclude : [];

	if (mtype == 'file' && length(mfiles) != 1)
		return { id, path: root, ok: false, status: 'error', error: 'invalid_manifest' };

	for (let f in mfiles) {
		if (!is_valid_rel_path(f?.rel, mtype == 'file'))
			return { id, path: root, ok: false, status: 'error', error: 'invalid_rel_path' };
		if (!is_safe_receiver_path(join_target_path(root, f.rel)))
			return { id, path: root, ok: false, status: 'error', error: 'forbidden_path' };
	}

	let st = lstat(root);
	if (!st) {
		let need_files = map(mfiles, (f) => f.rel);
		return {
			id,
			path: root,
			ok: true,
			type: mtype,
			status: 'missing_remote',
			changed_count: max(1, length(need_files)),
			need_files,
			delete_files: []
		};
	}

	if ((mtype == 'file' && st.type != 'file') || (mtype == 'dir' && st.type != 'directory')) {
		return {
			id, path: root, ok: false, type: mtype,
			status: 'type_mismatch', error: 'type_mismatch',
			changed_count: 0, need_files: [], delete_files: []
		};
	}

	if (mtype == 'file') {
		let mf = mfiles[0];
		let local_hash = sha256_file(root);
		if (!local_hash)
			return { id, path: root, ok: false, type: 'file', status: 'error', error: 'hash_failed' };
		let local_mode = st.mode & MODE_PERM_MASK;
		let want_mode = (mf.mode ?? 0o644) & MODE_PERM_MASK;
		let owner_changed = (mf.uid != null && mf.gid != null) && (st.uid != mf.uid || st.gid != mf.gid);
		let changed = force || lc(local_hash) != lc(mf.sha256 || '') || local_mode != want_mode || owner_changed;
		return {
			id,
			path: root,
			ok: true,
			type: 'file',
			status: changed ? 'out_of_sync' : 'in_sync',
			changed_count: changed ? 1 : 0,
			need_files: changed ? [''] : [],
			delete_files: []
		};
	}

	// Directory diff.
	let local = walk_directory(root, excludes);
	if (!local.ok)
		return { id, path: root, ok: false, type: 'dir', status: 'error', error: local.error };

	let local_files = {};
	for (let lf in local.files)
		local_files[lf.rel] = lf;

	let sender_files = {};
	let need_files = [];
	for (let mf in mfiles) {
		sender_files[mf.rel] = true;
		let lf = local_files[mf.rel];
		let want_mode = (mf.mode ?? 0o644) & MODE_PERM_MASK;
		let owner_changed = lf && (mf.uid != null && mf.gid != null) && (lf.uid != mf.uid || lf.gid != mf.gid);
		if (!lf || force || lf.sha256 != lc(mf.sha256 || '') || lf.mode != want_mode || owner_changed)
			push(need_files, mf.rel);
	}

	let delete_files = [];
	if (manifest.delete_extra) {
		for (let lf in local.files) {
			if (!sender_files[lf.rel])
				push(delete_files, lf.rel);
		}
	}

	let changed_count = length(need_files) + length(delete_files);
	return {
		id,
		path: root,
		ok: true,
		type: 'dir',
		status: changed_count > 0 ? 'out_of_sync' : 'in_sync',
		changed_count,
		need_files,
		delete_files
	};
}

// Validate a staged file before installing it. Checks UCI syntax for files under /etc/config/.
function validate_staged_file(target_path, staged_path, tmp_root) {
	let uci_prefix = normalize_path(getenv('HA_FILESYNC_UCI_PREFIX') || '/etc/config');
	if (!uci_prefix || dirname(target_path) != uci_prefix)
		return { ok: true };

	let pkg = basename(target_path);
	if (!match(pkg, UCI_PKG_RE))
		return { ok: true };

	let check_dir = `${tmp_root}/uci-check-${unique_id()}`;
	if (!ensure_dir(check_dir, 0o700))
		return { ok: false, error: 'validation_dir_failed', path: target_path };

	if (!atomic_copy(staged_path, `${check_dir}/${pkg}`, 0o600, 0o700)) {
		rm_rf(check_dir);
		return { ok: false, error: 'validation_copy_failed', path: target_path };
	}

	let ctx = cursor(check_dir);
	let loaded = false;
	let err_detail = null;
	try {
		loaded = ctx.load(pkg);
		if (!loaded && type(ctx.error) == 'function')
			err_detail = ctx.error();
	} catch (e) {
		loaded = false;
		err_detail = `${e}`;
	}
	rm_rf(check_dir);

	if (!loaded) {
		return {
			ok: false,
			error: 'uci_syntax_error',
			path: target_path,
			detail: err_detail || 'invalid UCI syntax'
		};
	}
	return { ok: true };
}

export {
	build_entry_manifest,
	diff_entry,
	is_valid_rel_path,
	join_target_path,
	validate_staged_file
};
