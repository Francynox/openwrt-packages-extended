'use strict';

import {
	basename, chmod, chown, dirname, lsdir, lstat, mkdir, open,
	readfile, readlink, realpath, rename, rmdir, stat, unlink
} from 'fs';

const MODE_PERM_MASK = 0o777;
const TEMP_SUFFIX = '.ha-filesync.tmp';

let _tmp_seq = 0;

function unique_id() {
	let pid = readlink('/proc/self') || '0';
	let clk = clock();
	_tmp_seq++;
	return `${pid}.${clk[0]}.${clk[1]}.${_tmp_seq}`;
}

function shellquote(s) {
	return `'${replace(s ?? '', "'", "'\\''")}'`;
}

function ensure_dir(path, mode) {
	if (!path)
		return false;
	if (stat(path)?.type == 'directory')
		return true;

	let parent = dirname(path);
	if (parent && parent != path && !ensure_dir(parent, mode))
		return false;

	return mkdir(path, mode ?? 0o755) === true || stat(path)?.type == 'directory';
}

// Recursively remove a file or directory tree without following symlinks.
function rm_rf(path) {
	if (!path || path == '/')
		return false;
	let st = lstat(path);
	if (!st)
		return true;
	if (st.type != 'directory')
		return unlink(path) === true;

	let ok = true;
	for (let name in (lsdir(path) || [])) {
		if (!rm_rf(`${path}/${name}`))
			ok = false;
	}
	return rmdir(path) === true && ok;
}

// Build a hidden temp path inside the same directory as target for atomic rename().
function staging_tmp_path(target_path) {
	let dir = dirname(target_path);
	let base = basename(target_path);
	return `${dir}/.${base}.${unique_id()}${TEMP_SUFFIX}`;
}

function apply_file_meta(path, mode, uid, gid) {
	if (mode != null && chmod(path, mode & MODE_PERM_MASK) !== true)
		return false;
	if (uid != null && gid != null && chown(path, uid, gid) !== true)
		return false;
	return true;
}

function write_new_file(path, content, mode) {
	let fd = open(path, 'wxe', mode);
	if (!fd)
		return false;
	let ok = (content == null || !length(content) || fd.write(content) === length(content));
	if (ok)
		fd.flush();
	fd.close();
	if (!ok)
		unlink(path);
	return ok;
}

function atomic_write(path, content, mode, dir_mode, uid, gid) {
	if (!ensure_dir(dirname(path), dir_mode))
		return false;
	let tmp = staging_tmp_path(path);
	if (!write_new_file(tmp, content, mode != null ? 0o600 : 0o666))
		return false;
	if (apply_file_meta(tmp, mode, uid, gid) && rename(tmp, path) === true)
		return true;
	unlink(tmp);
	return false;
}

// Copy a file and install it atomically at dst (works across /tmp -> /etc).
function atomic_copy(src, dst, mode, dir_mode, uid, gid) {
	let content = readfile(src);
	if (content === null)
		return false;
	return atomic_write(dst, content, mode, dir_mode, uid, gid);
}

function read_json(path, fallback) {
	let raw = readfile(path);
	if (!raw)
		return fallback;
	try {
		let parsed = json(raw);
		if (type(parsed) == 'object')
			return parsed;
	} catch (e) {}
	return fallback;
}

function write_json(path, data) {
	return atomic_write(path, sprintf('%.2J\n', data));
}

function with_lock_file(lock_path, fn, wait_ms) {
	ensure_dir(dirname(lock_path));
	let fd = open(lock_path, 'ae');
	if (!fd)
		return { ok: false, error: 'lock_failed' };

	let locked = false;
	let budget = wait_ms ?? 5000;
	let waited = 0;
	while (true) {
		if (fd.lock('xn') === true) {
			locked = true;
			break;
		}
		if (waited >= budget)
			break;
		sleep(200);
		waited += 200;
	}
	if (!locked) {
		fd.close();
		return { ok: false, error: 'busy' };
	}

	let res, failed = false, err = null;
	try {
		res = fn();
	} catch (e) {
		failed = true;
		err = e;
	}
	fd.lock('u');
	fd.close();
	if (failed)
		die(err);
	return res;
}

function has_forbidden_chars(s) {
	return index(s, '\r') >= 0 || index(s, '\n') >= 0 || index(s, '\x00') >= 0;
}

function normalize_path(path) {
	if (!path || type(path) != 'string')
		return null;
	if (has_forbidden_chars(path))
		return null;
	let p = trim(path);
	if (substr(p, 0, 1) != '/')
		return null;
	p = replace(p, /\/+/g, '/');
	if (length(p) > 1 && substr(p, length(p) - 1) == '/')
		p = substr(p, 0, length(p) - 1);
	for (let seg in split(p, '/')) {
		if (seg == '..' || seg == '.')
			return null;
	}
	return p;
}

// Resolve symlinks via realpath(), walking up to the nearest existing ancestor for new paths.
function resolve_symlink_path(path) {
	let p = normalize_path(path);
	if (!p)
		return null;

	let tail = [];
	let cur = p;
	while (cur && cur != '/') {
		let rp = realpath(cur);
		if (rp)
			return normalize_path(length(tail) ? `${rp == '/' ? '' : rp}/${join('/', tail)}` : rp);
		// Fail closed if cur exists (e.g. dangling symlink or loop) yet realpath() failed.
		if (lstat(cur))
			return null;
		unshift(tail, basename(cur));
		cur = dirname(cur);
	}
	return p;
}

// Match an exclude pattern against a directory-relative path using ucode's built-in wildcard().
function matches_exclude(rel_path, patterns, is_dir) {
	if (!patterns || !length(patterns))
		return false;
	let base = basename(rel_path);
	for (let raw in patterns) {
		let pat = trim(raw || '');
		if (!length(pat))
			continue;

		let dir_only = (substr(pat, length(pat) - 1) == '/');
		pat = ltrim(rtrim(pat, '/'), '/');
		if (!length(pat))
			continue;

		let has_slash = (index(pat, '/') >= 0);
		if (dir_only) {
			let segs = split(rel_path, '/');
			let acc = '';
			for (let i = 0; i < length(segs) - (is_dir ? 0 : 1); i++) {
				acc = length(acc) ? `${acc}/${segs[i]}` : segs[i];
				if (wildcard(acc, pat) || (!has_slash && wildcard(segs[i], pat)))
					return true;
			}
		} else if (has_slash) {
			if (wildcard(rel_path, pat))
				return true;
		} else {
			if (wildcard(base, pat) || wildcard(rel_path, pat))
				return true;
		}
	}
	return false;
}

function run_cmd(cmd, stdin_data, timeout_sec, tmp_dir) {
	let dir = tmp_dir || '/tmp';
	ensure_dir(dir);
	let tag = unique_id();
	let in_f = `${dir}/in.${tag}.tmp`;
	let out_f = `${dir}/out.${tag}.tmp`;
	let err_f = `${dir}/err.${tag}.tmp`;
	if (!write_new_file(in_f, stdin_data || '', 0o600) ||
		!write_new_file(out_f, '', 0o600) ||
		!write_new_file(err_f, '', 0o600)) {
		unlink(in_f);
		unlink(out_f);
		unlink(err_f);
		return { rc: -1, out: '', err: 'tmp_file_failed' };
	}

	let wrapped = `exec ${cmd} < ${shellquote(in_f)} > ${shellquote(out_f)} 2> ${shellquote(err_f)}`;
	let rc = system(['/bin/sh', '-c', wrapped], (timeout_sec ?? 15) * 1000);
	let out = readfile(out_f) || '';
	let err = trim(readfile(err_f) || '');
	unlink(in_f);
	unlink(out_f);
	unlink(err_f);
	return { rc, out, err };
}

export {
	MODE_PERM_MASK,
	TEMP_SUFFIX,
	atomic_copy,
	atomic_write,
	ensure_dir,
	has_forbidden_chars,
	matches_exclude,
	normalize_path,
	read_json,
	resolve_symlink_path,
	rm_rf,
	run_cmd,
	shellquote,
	unique_id,
	with_lock_file,
	write_json,
	write_new_file
};
