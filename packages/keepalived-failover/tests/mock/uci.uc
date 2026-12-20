'use strict';

import { readfile } from 'fs';

// Minimal UCI parser mock for offline ucode testing
function parse_uci_file(path) {
	let raw = readfile(path);
	if (raw === null)
		return null;

	let sections = {};
	let order = [];
	let cur = null;
	let anon_idx = 0;

	for (let line in split(raw, '\n')) {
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
	}

	return { sections, order };
}

function cursor(conf_dir) {
	let base = conf_dir || getenv('MOCK_UCI_DIR') || '/etc/config';
	let loaded = {};

	return {
		load: function(pkg) {
			let data = parse_uci_file(`${base}/${pkg}`);
			if (!data)
				return false;
			loaded[pkg] = data;
			return true;
		},
		get: function(pkg, sid, opt) {
			let data = loaded[pkg];
			if (!data || !data.sections[sid])
				return null;
			return data.sections[sid][opt] ?? null;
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
