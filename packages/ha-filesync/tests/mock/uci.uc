'use strict';

import { readfile } from 'fs';

// Minimal UCI parser mock for offline ucode testing (supports option, list, and syntax errors).
function parse_uci_file(path) {
	let raw = readfile(path);
	if (raw === null)
		return { ok: false, error: 'file not found' };

	let sections = {};
	let order = [];
	let cur = null;
	let anon_idx = 0;
	let lineno = 0;

	for (let line in split(raw, '\n')) {
		lineno++;
		let t = trim(line);
		if (!length(t) || substr(t, 0, 1) == '#')
			continue;

		let m = match(t, /^config[[:space:]]+([a-zA-Z0-9_-]+)([[:space:]]+['"]?([^'"]+)['"]?)?$/);
		if (m) {
			anon_idx++;
			let name = m[3] || sprintf('cfg%02x%04x', anon_idx, 0x1000);
			cur = { '.type': m[1], '.name': name };
			sections[name] = cur;
			push(order, cur);
			continue;
		}

		m = match(t, /^option[[:space:]]+([a-zA-Z0-9_-]+)[[:space:]]+['"]?([^'"]*)['"]?$/);
		if (m && cur) {
			cur[m[1]] = m[2];
			continue;
		}

		m = match(t, /^list[[:space:]]+([a-zA-Z0-9_-]+)[[:space:]]+['"]?([^'"]*)['"]?$/);
		if (m && cur) {
			if (type(cur[m[1]]) != 'array')
				cur[m[1]] = [];
			push(cur[m[1]], m[2]);
			continue;
		}

		return { ok: false, error: `Parse error at line ${lineno}` };
	}

	return { ok: true, sections, order };
}

function cursor(conf_dir) {
	let base = conf_dir || getenv('MOCK_UCI_DIR') || '/etc/config';
	let loaded = {};
	let last_err = null;

	return {
		load: function(pkg) {
			let res = parse_uci_file(`${base}/${pkg}`);
			if (!res.ok) {
				last_err = res.error;
				return false;
			}
			last_err = null;
			loaded[pkg] = res;
			return true;
		},
		error: function() {
			return last_err;
		},
		get: function(pkg, sid, opt) {
			let data = loaded[pkg];
			if (!data || !data.sections[sid])
				return null;
			return data.sections[sid][opt] ?? null;
		},
		get_all: function(pkg, sid) {
			let data = loaded[pkg];
			if (!data)
				return null;
			if (sid)
				return data.sections[sid] ?? null;
			return data.sections;
		},
		foreach: function(pkg, stype, cb) {
			let data = loaded[pkg];
			if (!data)
				return false;
			for (let s in data.order) {
				if (!stype || s['.type'] == stype)
					cb(s);
			}
			return true;
		}
	};
}

export { cursor };
