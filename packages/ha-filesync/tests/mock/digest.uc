'use strict';

import { popen, unlink, writefile } from 'fs';
import { shellquote } from 'ha_filesync.util';

// Minimal ucode-mod-digest mock for offline host testing.

function sha256_file(path) {
	if (type(path) != 'string' || !length(path))
		return null;
	let p = popen(`sha256sum -- ${shellquote(path)} 2>/dev/null`, 'r');
	if (!p)
		return null;
	let line = trim(p.read('line') || '');
	if (p.close() != 0)
		return null;
	let m = match(line, /^\\?([0-9a-fA-F]{64})\s+/);
	return m ? lc(m[1]) : null;
}

function sha256(str) {
	if (type(str) != 'string')
		return null;
	let tmp = `/tmp/.mock-digest.${clock()[0]}.${clock()[1]}.tmp`;
	if (writefile(tmp, str) === null)
		return null;
	let h = sha256_file(tmp);
	unlink(tmp);
	return h;
}

export { sha256, sha256_file };
