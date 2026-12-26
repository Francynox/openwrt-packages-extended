'use strict';
'require baseclass';
'require dom';
'require ui';
'require uci';
'require form';
'require rpc';
'require network';
'require validation';
'require firewall as fwmodel';

const callNetworkDevices = rpc.declare({
	object: 'luci-rpc',
	method: 'getNetworkDevices',
	expect: { '': {} }
});

function fetchNetworkDevices() {
	return (typeof network.fetchNetworkDevices === 'function')
		? network.fetchNetworkDevices()
		: callNetworkDevices();
}

function hasMacRangeSupport() {
	return Boolean(validation.types.macrange);
}

const protocols = [
	'ip', 0, 'IP',
	'hopopt', 0, 'HOPOPT',
	'icmp', 1, 'ICMP',
	'igmp', 2, 'IGMP',
	'ggp', 3, 'GGP',
	'ipencap', 4, 'IP-ENCAP',
	'st', 5, 'ST',
	'tcp', 6, 'TCP',
	'egp', 8, 'EGP',
	'igp', 9, 'IGP',
	'pup', 12, 'PUP',
	'udp', 17, 'UDP',
	'hmp', 20, 'HMP',
	'xns-idp', 22, 'XNS-IDP',
	'rdp', 27, 'RDP',
	'iso-tp4', 29, 'ISO-TP4',
	'dccp', 33, 'DCCP',
	'xtp', 36, 'XTP',
	'ddp', 37, 'DDP',
	'idpr-cmtp', 38, 'IDPR-CMTP',
	'ipv6', 41, 'IPv6',
	'ipv6-route', 43, 'IPv6-Route',
	'ipv6-frag', 44, 'IPv6-Frag',
	'idrp', 45, 'IDRP',
	'rsvp', 46, 'RSVP',
	'gre', 47, 'GRE',
	'esp', 50, 'IPSEC-ESP',
	'ah', 51, 'IPSEC-AH',
	'skip', 57, 'SKIP',
	'icmpv6', 58, 'IPv6-ICMP',
	'ipv6-icmp', 58, 'IPv6-ICMP',
	'ipv6-nonxt', 59, 'IPv6-NoNxt',
	'ipv6-opts', 60, 'IPv6-Opts',
	'rspf', 73, 'RSPF',
	'vmtp', 81, 'VMTP',
	'eigrp', 88, 'EIGRP',
	'ospf', 89, 'OSPFIGP',
	'ax.25', 93, 'AX.25',
	'ipip', 94, 'IPIP',
	'etherip', 97, 'ETHERIP',
	'encap', 98, 'ENCAP',
	'pim', 103, 'PIM',
	'ipcomp', 108, 'IPCOMP',
	'vrrp', 112, 'VRRP',
	'l2tp', 115, 'L2TP',
	'isis', 124, 'ISIS',
	'sctp', 132, 'SCTP',
	'fc', 133, 'FC',
	'mh', 135, 'Mobility-Header',
	'ipv6-mh', 135, 'Mobility-Header',
	'mobility-header', 135, 'Mobility-Header',
	'udplite', 136, 'UDPLite',
	'mpls-in-ip', 137, 'MPLS-in-IP',
	'manet', 138, 'MANET',
	'hip', 139, 'HIP',
	'shim6', 140, 'Shim6',
	'wesp', 141, 'WESP',
	'rohc', 142, 'ROHC'
];

function lookupProto(x) {
	if (x == null || x === '')
		return null;

	const s = String(x).toLowerCase();

	for (let i = 0; i < protocols.length; i += 3)
		if (s == protocols[i] || s == protocols[i + 1])
			return [protocols[i + 1], protocols[i + 2], protocols[i]];

	return [-1, x, x];
}

function map_invert(v, fn) {
	return L.toArray(v).map(function(item) {
		item = String(item);

		if (fn != null && typeof(item[fn]) === 'function')
			item = item[fn].call(item);

		return {
			ival: item,
			inv: item.charAt(0) === '!',
			val: item.replace(/^!\s*/, '')
		};
	});
}

function parseProto(protoVal, icmpTypes) {
	return L.toArray(protoVal || 'tcp udp')
		.filter(p => p !== '*' && p !== 'any' && p !== 'all')
		.map(p => {
			const pr = lookupProto(p);
			return {
				num: pr[0],
				name: pr[1],
				types: (icmpTypes && (pr[0] === 1 || pr[0] === 58)) ? L.toArray(icmpTypes) : null
			};
		});
}

function parseMark(markVal) {
	if (!markVal) return null;
	const m = String(markVal).match(/^(!\s*)?(0x[0-9a-f]{1,8}|[0-9]{1,10})(?:\/(0x[0-9a-f]{1,8}|[0-9]{1,10}))?$/i);
	return m ? {
		val: m[0].toUpperCase().replace(/X/g, 'x'),
		inv: Boolean(m[1]),
		num: '0x%02X'.format(+m[2]),
		mask: m[3] ? '0x%02X'.format(+m[3]) : null
	} : null;
}

function parseHelper(helperVal, ctHelpers) {
	if (!helperVal) return null;
	const m = String(helperVal).match(/^(!\s*)?(\S+)$/);
	return m ? {
		val: m[2].toUpperCase(),
		inv: Boolean(m[1]),
		name: (ctHelpers || []).find(ctH => ctH.name.toLowerCase() === m[2].toLowerCase())?.description
	} : null;
}

function parseDscp(dscpVal) {
	if (!dscpVal) return null;
	const m = String(dscpVal).match(/^(!\s*)?(?:(CS[0-7]|BE|AF[1234][123]|EF)|(0x[0-9a-f]{1,2}|[0-9]{1,2}))$/i);
	return m ? {
		val: (m[2] || m[3]).toUpperCase(),
		inv: Boolean(m[1]),
		name: m[2] ? m[2].toUpperCase() : null,
		num: m[3] ? '0x%02X'.format(+m[3]) : null
	} : null;
}

function toZoneList(val) {
	if (val == null || val === '')
		return [];

	const raw = Array.isArray(val) ? val : [val];
	const out = [];

	for (let item of raw) {
		if (item == null)
			continue;
		for (let tok of String(item).trim().split(/\s+/)) {
			if (tok && out.indexOf(tok) === -1)
				out.push(tok);
		}
	}

	return out;
}

function writeZoneList(config, sid, opt, values, forceList) {
	const arr = toZoneList(values);

	if (arr.length === 0)
		uci.unset(config, sid, opt);
	else if (arr.length === 1 && !forceList)
		uci.set(config, sid, opt, arr[0]);
	else
		uci.set(config, sid, opt, arr);
}

function getZones() {
	const zones = uci.sections('firewall', 'zone').slice();
	zones.sort((a, b) => L.naturalCompare(a.name || '', b.name || ''));
	return zones;
}

function getZoneGroups() {
	const groups = uci.sections('firewall', 'zone_group').slice();
	groups.sort((a, b) => L.naturalCompare(a.name || a['.name'] || '', b.name || b['.name'] || ''));
	return groups;
}

function getZoneMap() {
	const map = {};
	for (let z of getZones()) {
		if (z.name)
			map[z.name] = z;
	}
	return map;
}

function getZoneGroupMap() {
	const zMap = getZoneMap();
	const map = {};

	for (let g of getZoneGroups()) {
		const name = g.name || g['.name'];
		if (!name)
			continue;
		const enabled = g.enabled !== '0';
		const rawMembers = toZoneList(g.zone);
		const validMembers = rawMembers.filter(m => Boolean(zMap[m]));
		map[name] = {
			section: g,
			sid: g['.name'],
			name: name,
			description: g.description || '',
			enabled: enabled,
			rawMembers: rawMembers,
			members: enabled ? validMembers : [],
			empty: validMembers.length === 0
		};
	}

	return map;
}

function isZoneNameTaken(name, excludeSid) {
	if (!name)
		return null;

	for (let z of uci.sections('firewall', 'zone')) {
		if (z['.name'] !== excludeSid && z.name === name)
			return 'zone';
	}

	for (let g of uci.sections('firewall', 'zone_group')) {
		if (g['.name'] !== excludeSid && (g.name || g['.name']) === name)
			return 'zone_group';
	}

	return null;
}

function expandZoneRefs(refs, groupMap) {
	const out = [];
	const gMap = groupMap || getZoneGroupMap();

	for (let r of toZoneList(refs)) {
		if (r === '*') {
			if (out.indexOf('*') === -1)
				out.push('*');
		}
		else if (gMap[r]) {
			if (gMap[r].enabled) {
				for (let m of gMap[r].members) {
					if (out.indexOf(m) === -1)
						out.push(m);
				}
			}
		}
		else if (out.indexOf(r) === -1) {
			out.push(r);
		}
	}

	return out;
}

function matchesZoneFilter(sectionRefs, filterVal, includeAny, groupMap) {
	if (!filterVal)
		return true;

	const refs = toZoneList(sectionRefs);
	const gMap = groupMap || getZoneGroupMap();

	if (filterVal === '__device__')
		return refs.length === 0;

	if (filterVal === '*')
		return refs.indexOf('*') !== -1;

	if (gMap[filterVal]) {
		if (refs.indexOf(filterVal) !== -1)
			return true;
		return Boolean(includeAny && refs.indexOf('*') !== -1);
	}

	if (refs.indexOf(filterVal) !== -1)
		return true;

	for (let r of refs) {
		const grp = gMap[r];
		if (grp && grp.enabled && grp.members.indexOf(filterVal) !== -1)
			return true;
	}

	return Boolean(includeAny && refs.indexOf('*') !== -1);
}

function zoneHasDevices(zoneSec) {
	if (!zoneSec)
		return false;
	return toZoneList(zoneSec.network).length > 0 || toZoneList(zoneSec.device).length > 0;
}

function getNatZones(sid) {
	const src = toZoneList(uci.get('firewall', sid, 'src'));
	const dest = toZoneList(uci.get('firewall', sid, 'dest'));

	if (dest.length > 0) {
		return {
			ingress: src.filter(v => v !== '*'),
			egress: dest,
			dual: true
		};
	}

	return {
		ingress: [],
		egress: src,
		dual: false
	};
}

function setNatZones(sid, ingressVals, egressVals) {
	const ingress = toZoneList(ingressVals).filter(v => v !== '*');
	const egress = toZoneList(egressVals);

	if (ingress.length === 0) {
		writeZoneList('firewall', sid, 'src', egress, false);
		uci.unset('firewall', sid, 'dest');
	}
	else {
		writeZoneList('firewall', sid, 'src', ingress, false);
		writeZoneList('firewall', sid, 'dest', egress, false);
	}
}

function collectLocalAddrs(devs) {
	const set = new Set();
	if (!devs)
		return set;

	for (let devName of Object.keys(devs)) {
		const dev = devs[devName];
		if (!dev)
			continue;
		for (let a of (dev.ipaddrs || [])) {
			if (a && a.address)
				set.add(String(a.address).toLowerCase());
		}
		for (let a of (dev.ip6addrs || [])) {
			if (a && a.address)
				set.add(String(a.address).toLowerCase());
		}
	}

	return set;
}

function isLoopbackAddr(addr) {
	if (!addr)
		return false;
	const clean = String(addr).trim().replace(/^!\s*/, '').split('/')[0].toLowerCase();
	return clean === '::1' || clean === '0:0:0:0:0:0:0:1' || clean.indexOf('127.') === 0;
}

function isPortRedirection(sid, localAddrs) {
	const target = (uci.get('firewall', sid, 'target') || 'dnat').toLowerCase();
	if (target === 'redirect')
		return true;

	const rawDip = uci.get('firewall', sid, 'dest_ip');
	if (!rawDip)
		return true;

	const cleanIp = String(rawDip).trim().split('/')[0].toLowerCase();
	if (!cleanIp)
		return true;

	if (isLoopbackAddr(cleanIp))
		return true;

	return Boolean(localAddrs && localAddrs.has(cleanIp));
}

function evaluateRedirectReflection(sid, zoneMap, groupMap, localAddrs) {
	const destZone = uci.get('firewall', sid, 'dest');
	const destIp = String(uci.get('firewall', sid, 'dest_ip') || '').trim();

	if (!destZone || !destIp)
		return { state: 'na', rzones: [], reflSrc: 'internal' };

	const redirRefl = uci.get('firewall', sid, 'reflection');
	if (redirRefl === '0')
		return { state: 'off', reason: 'disabled', rzones: [], reflSrc: 'internal' };

	const zMap = zoneMap || getZoneMap();
	const gMap = groupMap || getZoneGroupMap();
	const rzoneRefs = toZoneList(uci.get('firewall', sid, 'reflection_zone'));
	const explicitRefl = (redirRefl === '1' || rzoneRefs.length > 0);
	const reflSrc = uci.get('firewall', sid, 'reflection_src') === 'external' ? 'external' : 'internal';
	const negSrcDip = String(uci.get('firewall', sid, 'src_dip') || '').trim().indexOf('!') === 0;

	const fam = (uci.get('firewall', sid, 'family') || '').toLowerCase();
	const dipIsV6 = destIp.indexOf(':') !== -1;
	const isV4 = !dipIsV6 && fam !== 'ipv6';
	const isV6 = dipIsV6 && fam !== 'ipv4';

	const srcNames = expandZoneRefs(uci.get('firewall', sid, 'src'), gMap).filter(n => n !== '*');
	const rzones = rzoneRefs.length > 0
		? expandZoneRefs(rzoneRefs, gMap).filter(n => n !== '*')
		: [destZone];

	if (srcNames.length === 0 || rzones.length === 0)
		return { state: 'off', reason: 'no_zones', rzones: rzones, reflSrc: reflSrc };

	let reflectingSrcCount = 0;
	let activePairs = 0;
	let sameZonePairs = 0;
	let crossZonePairs = 0;
	let blockedCrossByNegSrcDip = 0;
	let blockedSameExtByNegSrcDip = 0;
	const activeZones = [];
	const hairpinZones = [];

	for (let sName of srcNames) {
		const sz = zMap[sName];
		if (!sz)
			continue;

		const zoneRefl = sz.reflection;
		const v4On = isV4 && (explicitRefl || (zoneRefl != null && zoneRefl !== '' ? zoneRefl === '1' : sz.masq === '1'));
		const v6On = isV6 && (explicitRefl || (zoneRefl != null && zoneRefl !== '' ? zoneRefl === '1' : sz.masq6 === '1'));

		if (!v4On && !v6On)
			continue;

		reflectingSrcCount++;

		for (let rName of rzones) {
			const isSame = (rName === sName);
			if (negSrcDip && (!isSame || reflSrc === 'external')) {
				if (isSame)
					blockedSameExtByNegSrcDip++;
				else
					blockedCrossByNegSrcDip++;
				continue;
			}
			activePairs++;
			if (activeZones.indexOf(rName) === -1)
				activeZones.push(rName);
			if (isSame) {
				sameZonePairs++;
				if (hairpinZones.indexOf(rName) === -1)
					hairpinZones.push(rName);
			}
			else {
				crossZonePairs++;
			}
		}
	}

	const blockedByNegSrcDip = blockedCrossByNegSrcDip + blockedSameExtByNegSrcDip;
	const multiExternalWarn = (!negSrcDip && reflSrc === 'external' && reflectingSrcCount > 1);

	if (reflectingSrcCount === 0) {
		return {
			state: 'off',
			reason: 'zone_unmasq',
			rzones: rzones,
			reflSrc: reflSrc,
			explicit: explicitRefl
		};
	}

	if (activePairs === 0 && blockedByNegSrcDip > 0) {
		let reason = 'neg_src_dip_cross';
		if (blockedSameExtByNegSrcDip > 0)
			reason = blockedCrossByNegSrcDip > 0 ? 'neg_src_dip_mixed_external' : 'neg_src_dip_same_external';

		return {
			state: 'off',
			reason: reason,
			rzones: rzones,
			reflSrc: reflSrc,
			explicit: explicitRefl
		};
	}

	if (activePairs === 0) {
		return {
			state: 'off',
			reason: 'no_pairs',
			rzones: rzones,
			reflSrc: reflSrc,
			explicit: explicitRefl
		};
	}

	return {
		state: (reflectingSrcCount < srcNames.length || blockedByNegSrcDip > 0) ? 'partial' : 'on',
		hairpinOnly: (sameZonePairs > 0 && crossZonePairs === 0),
		hasHairpin: sameZonePairs > 0,
		hasCrossZone: crossZonePairs > 0,
		rzones: rzones,
		activeZones: activeZones,
		hairpinZones: hairpinZones,
		reflSrc: reflSrc,
		explicit: explicitRefl,
		blockedByNegSrcDip: blockedByNegSrcDip > 0,
		multiExternalWarn: multiExternalWarn
	};
}

function renameZoneOrGroup(oldName, newName) {
	if (!oldName || !newName || oldName === newName)
		return;

	const replaceInList = (sid, opt, forceList) => {
		const list = toZoneList(uci.get('firewall', sid, opt));
		if (list.indexOf(oldName) === -1)
			return;
		const updated = list.map(v => (v === oldName) ? newName : v);
		writeZoneList('firewall', sid, opt, updated, forceList);
	};

	for (let g of uci.sections('firewall', 'zone_group'))
		replaceInList(g['.name'], 'zone', true);

	for (let f of uci.sections('firewall', 'forwarding')) {
		replaceInList(f['.name'], 'src', false);
		replaceInList(f['.name'], 'dest', false);
	}

	for (let r of uci.sections('firewall', 'rule')) {
		replaceInList(r['.name'], 'src', false);
		replaceInList(r['.name'], 'dest', false);
	}

	for (let red of uci.sections('firewall', 'redirect')) {
		replaceInList(red['.name'], 'src', false);
		replaceInList(red['.name'], 'dest', false);
		replaceInList(red['.name'], 'reflection_zone', false);
	}

	for (let n of uci.sections('firewall', 'nat')) {
		replaceInList(n['.name'], 'src', false);
		replaceInList(n['.name'], 'dest', false);
	}

	for (let d of uci.sections('firewall', 'defaults'))
		replaceInList(d['.name'], 'log_invalid_zone', false);
}

function findReferences(name) {
	const prune = [];
	const remove = [];

	if (!name)
		return { prune, remove };

	const addRef = (bucket, sec, fieldLabel, opt) => {
		const sid = sec['.name'];
		let entry = bucket.find(e => e.sid === sid);
		if (!entry) {
			entry = {
				sid: sid,
				type: sec['.type'],
				name: sec.name || sec['.name'],
				fields: []
			};
			bucket.push(entry);
		}
		entry.fields.push({ label: fieldLabel, opt: opt });
	};

	for (let d of uci.sections('firewall', 'defaults')) {
		const list = toZoneList(d.log_invalid_zone);
		if (list.indexOf(name) !== -1)
			addRef(prune, d, _('Log invalid zones'), 'log_invalid_zone');
	}

	for (let g of uci.sections('firewall', 'zone_group')) {
		const members = toZoneList(g.zone);
		if (members.indexOf(name) !== -1)
			addRef(prune, g, _('Member zones'), 'zone');
	}

	for (let f of uci.sections('firewall', 'forwarding')) {
		const src = toZoneList(f.src);
		const dest = toZoneList(f.dest);
		const srcHit = src.indexOf(name) !== -1;
		const destHit = dest.indexOf(name) !== -1;
		if (!srcHit && !destHit)
			continue;

		const willEmptySrc = srcHit && src.filter(v => v !== name).length === 0;
		const willEmptyDest = destHit && dest.filter(v => v !== name).length === 0;

		if (willEmptySrc || willEmptyDest) {
			if (srcHit) addRef(remove, f, _('Source'), 'src');
			if (destHit) addRef(remove, f, _('Destination'), 'dest');
		}
		else {
			if (srcHit) addRef(prune, f, _('Source'), 'src');
			if (destHit) addRef(prune, f, _('Destination'), 'dest');
		}
	}

	for (let r of uci.sections('firewall', 'rule')) {
		const src = toZoneList(r.src);
		const dest = toZoneList(r.dest);
		const srcHit = src.indexOf(name) !== -1;
		const destHit = dest.indexOf(name) !== -1;
		if (!srcHit && !destHit)
			continue;

		const willEmptySrc = srcHit && src.filter(v => v !== name).length === 0;
		const willEmptyDest = destHit && dest.filter(v => v !== name).length === 0;

		if (willEmptySrc || willEmptyDest) {
			if (srcHit) addRef(remove, r, _('Source'), 'src');
			if (destHit) addRef(remove, r, _('Destination'), 'dest');
		}
		else {
			if (srcHit) addRef(prune, r, _('Source'), 'src');
			if (destHit) addRef(prune, r, _('Destination'), 'dest');
		}
	}

	for (let red of uci.sections('firewall', 'redirect')) {
		const src = toZoneList(red.src);
		const dest = toZoneList(red.dest);
		const rzones = toZoneList(red.reflection_zone);
		const srcHit = src.indexOf(name) !== -1;
		const destHit = dest.indexOf(name) !== -1;
		const rzHit = rzones.indexOf(name) !== -1;
		if (!srcHit && !destHit && !rzHit)
			continue;

		const willEmptySrc = srcHit && src.filter(v => v !== name).length === 0;
		const willEmptyDest = destHit && dest.filter(v => v !== name).length === 0;

		if (willEmptySrc || willEmptyDest) {
			if (srcHit) addRef(remove, red, _('Source'), 'src');
			if (destHit) addRef(remove, red, _('Internal zone'), 'dest');
			if (rzHit) addRef(remove, red, _('Reflection zones'), 'reflection_zone');
		}
		else {
			if (srcHit) addRef(prune, red, _('Source'), 'src');
			if (destHit) addRef(prune, red, _('Internal zone'), 'dest');
			if (rzHit) addRef(prune, red, _('Reflection zones'), 'reflection_zone');
		}
	}

	for (let n of uci.sections('firewall', 'nat')) {
		const natZ = getNatZones(n['.name']);
		const ingHit = natZ.ingress.indexOf(name) !== -1;
		const egrHit = natZ.egress.indexOf(name) !== -1;
		if (!ingHit && !egrHit)
			continue;

		const willEmptyIng = ingHit && natZ.ingress.filter(v => v !== name).length === 0;
		const willEmptyEgr = egrHit && natZ.egress.filter(v => v !== name).length === 0;

		/* Never silently drop the sole ingress zone of a dual-zone NAT (widens scope) or sole egress zone */
		if (willEmptyIng || willEmptyEgr) {
			if (ingHit) addRef(remove, n, _('Source (Ingress)'), '_ingress');
			if (egrHit) addRef(remove, n, _('Outbound (Egress)'), '_egress');
		}
		else {
			if (ingHit) addRef(prune, n, _('Source (Ingress)'), '_ingress');
			if (egrHit) addRef(prune, n, _('Outbound (Egress)'), '_egress');
		}
	}

	return { prune, remove };
}

function applySafeDelete(sectionSid, name) {
	const refs = findReferences(name);

	for (let item of refs.remove)
		uci.remove('firewall', item.sid);

	for (let item of refs.prune) {
		if (item.type === 'nat') {
			const natZ = getNatZones(item.sid);
			const newIng = natZ.ingress.filter(v => v !== name);
			const newEgr = natZ.egress.filter(v => v !== name);
			setNatZones(item.sid, newIng, newEgr);
		}
		else {
			for (let f of item.fields) {
				const cur = toZoneList(uci.get('firewall', item.sid, f.opt));
				const next = cur.filter(v => v !== name);
				writeZoneList('firewall', item.sid, f.opt, next, item.type === 'zone_group' && f.opt === 'zone');
			}
		}
	}

	uci.remove('firewall', sectionSid);
}

function addDSCPOption(s, is_target) {
	const o = s.taboption(is_target ? 'general' : 'advanced', form.Value, is_target ? 'set_dscp' : 'dscp',
		is_target ? _('DSCP mark') : _('Match DSCP'),
		is_target ? _('Apply the given DSCP class or value to established connections.') : _('Matches traffic carrying the specified DSCP marking.'));

	o.modalonly = true;
	o.rmempty = !is_target;
	o.placeholder = _('any');

	if (is_target)
		o.depends('target', 'DSCP');

	['CS0', 'CS1', 'CS2', 'CS3', 'CS4', 'CS5', 'CS6', 'CS7',
	 'BE', 'AF11', 'AF12', 'AF13', 'AF21', 'AF22', 'AF23',
	 'AF31', 'AF32', 'AF33', 'AF41', 'AF42', 'AF43', 'EF'].forEach(v => o.value(v));

	o.validate = function(section_id, value) {
		if (value === '')
			return is_target ? _('DSCP mark required') : true;

		if (!is_target)
			value = String(value).replace(/^!\s*/, '');

		const m = value.match(/^(?:CS[0-7]|BE|AF[1234][123]|EF|(0x[0-9a-f]{1,2}|[0-9]{1,2}))$/i);
		if (!m || (m[1] != null && +m[1] > 0x3f))
			return _('Invalid DSCP mark');

		return true;
	};

	return o;
}

function addMarkOption(s, is_target) {
	const o = s.taboption(is_target ? 'general' : 'advanced', form.Value,
		(is_target > 1) ? 'set_xmark' : (is_target ? 'set_mark' : 'mark'),
		(is_target > 1) ? _('XOR mark') : (is_target ? _('Set mark') : _('Match mark')),
		(is_target > 1) ? _('Apply a bitwise XOR of the given value and the existing mark value on established connections. Format is value[/mask]. If a mask is specified then those bits set in the mask are zeroed out.') :
			(is_target ? _('Set the given mark value on established connections. Format is value[/mask]. If a mask is specified then only those bits set in the mask are modified.') :
				_('Matches a specific firewall mark or a range of different marks.')));

	o.modalonly = true;
	o.rmempty = true;

	if (is_target > 1)
		o.depends('target', 'MARK_XOR');
	else if (is_target)
		o.depends('target', 'MARK_SET');

	o.validate = function(section_id, value) {
		if (value === '')
			return is_target ? _('Valid firewall mark required') : true;

		if (!is_target)
			value = String(value).replace(/^!\s*/, '');

		const m = value.match(/^(0x[0-9a-f]{1,8}|[0-9]{1,10})(?:\/(0x[0-9a-f]{1,8}|[0-9]{1,10}))?$/i);
		if (!m || +m[1] > 0xffffffff || (m[2] != null && +m[2] > 0xffffffff))
			return _('Expecting: %s').format(_('valid firewall mark'));

		return true;
	};

	return o;
}

function addLimitOption(s) {
	const o = s.taboption('advanced', form.Value, 'limit',
		_('Limit matching'),
		_('Limits traffic matching to the specified rate. Prefix with ! to match packets exceeding the rate.'));

	o.modalonly = true;
	o.rmempty = true;
	o.placeholder = _('unlimited');
	o.value('10/second');
	o.value('!10/second');
	o.value('60/minute');
	o.value('3/hour');
	o.value('500/day');
	o.validate = function(section_id, value) {
		if (value === '')
			return true;

		const raw = String(value).replace(/^[ \t]*!/, '').trim();
		const m = raw.match(/^([0-9]{1,10})\/([a-z]+)$/);
		const units = ['second', 'minute', 'hour', 'day'];

		if (m && Number(m[1]) > 0) {
			for (let u of units) {
				if (u.indexOf(m[2]) === 0)
					return true;
			}
		}

		return _('Invalid limit value');
	};

	return o;
}

function addLimitBurstOption(s) {
	const o = s.taboption('advanced', form.Value, 'limit_burst',
		_('Limit burst'),
		_('Maximum initial number of packets to match: this number gets recharged by one every time the limit specified above is not reached, up to this number.'));

	o.modalonly = true;
	o.rmempty = true;
	o.placeholder = '5';
	o.datatype = 'uinteger';
	o.depends({ limit: null, '!reverse': true });

	return o;
}

function transformHostHints(family, hosts) {
	const choice_values = [];
	const choice_labels = {};
	const normFamily = (family === 'ipv4' || family === 'ipv6') ? family : '';

	if (hosts && typeof hosts.getIPHints === 'function') {
		for (const [val, txt] of hosts.getIPHints(normFamily)) {
			choice_values.push(val);
			choice_labels[val] = E([], [val, ' (', E('strong', {}, [txt]), ')']);
		}

		return [choice_values, choice_labels];
	}

	const rawHosts = (hosts && L.isObject(hosts.hosts)) ? hosts.hosts : (hosts || {});
	const ip6addrs = {};
	const ipaddrs = {};

	for (let mac in rawHosts) {
		L.toArray(rawHosts[mac].ipaddrs || rawHosts[mac].ipv4).forEach(function(ip) {
			ipaddrs[ip] = mac;
		});

		L.toArray(rawHosts[mac].ip6addrs || rawHosts[mac].ipv6).forEach(function(ip) {
			ip6addrs[ip] = mac;
		});
	}

	if (!normFamily || normFamily === 'ipv4') {
		L.sortedKeys(ipaddrs, null, 'addr').forEach(function(ip) {
			const txt = rawHosts[ipaddrs[ip]].name || ipaddrs[ip];
			choice_values.push(ip);
			choice_labels[ip] = E([], [ip, ' (', E('strong', {}, [txt]), ')']);
		});
	}

	if (!normFamily || normFamily === 'ipv6') {
		L.sortedKeys(ip6addrs, null, 'addr').forEach(function(ip) {
			const txt = rawHosts[ip6addrs[ip]].name || ip6addrs[ip];
			choice_values.push(ip);
			choice_labels[ip] = E([], [ip, ' (', E('strong', {}, [txt]), ')']);
		});
	}

	return [choice_values, choice_labels];
}

function updateHostHints(map, section_id, option, family, hosts) {
	const looked = map.lookupOption(option, section_id);
	if (!looked || !looked[0])
		return;
	const opt = looked[0].getUIElement(section_id);
	if (!opt)
		return;
	const choices = transformHostHints(family, hosts);
	opt.clearChoices();
	opt.addChoices(choices[0], choices[1]);
}

const CBIDynamicMultiValueList = form.DynamicList.extend({
	renderWidget(/* ... */) {
		const dl = form.DynamicList.prototype.renderWidget.apply(this, arguments);
		const inst = dom.findClassInstance(dl);

		inst.addItem = function(listEl, value, text, flash) {
			const values = L.toArray(value);
			for (let val of values)
				ui.DynamicList.prototype.addItem.call(this, listEl, val, null, true);
		};

		return dl;
	}
});

function addIPOption(s, tab, name, label, description, family, hosts, multiple) {
	const o = s.taboption(tab, multiple ? CBIDynamicMultiValueList : form.Value, name, label, description);

	o.modalonly = true;
	o.datatype = validation.types.iprange ? 'list(neg(or(ipmask("true"),iprange)))' : 'list(neg(ipmask("true")))';
	o.placeholder = multiple ? _('-- add IP --') : _('any');

	if (family != null) {
		const choices = transformHostHints(family, hosts);
		for (let ch of choices[0])
			o.value(ch, choices[1][ch]);
	}

	o.transformChoices = function() {
		return this.super('transformChoices', []) || {};
	};

	return o;
}

function addLocalIPOption(s, tab, name, label, description, devices) {
	const o = s.taboption(tab, form.Value, name, label, description);

	o.modalonly = true;
	o.datatype = 'ipaddr("nomask")';
	o.placeholder = _('any');

	L.sortedKeys(devices, 'name').forEach(function(dev) {
		const ip4addrs = devices[dev].ipaddrs;
		const ip6addrs = devices[dev].ip6addrs;

		if (!L.isObject(devices[dev].flags) || devices[dev].flags.loopback)
			return;

		for (let i = 0; Array.isArray(ip4addrs) && i < ip4addrs.length; i++) {
			if (!L.isObject(ip4addrs[i]) || !ip4addrs[i].address)
				continue;
			o.value(ip4addrs[i].address, E([], [
				ip4addrs[i].address, ' (', E('strong', {}, [dev]), ')'
			]));
		}

		for (let i = 0; Array.isArray(ip6addrs) && i < ip6addrs.length; i++) {
			if (!L.isObject(ip6addrs[i]) || !ip6addrs[i].address)
				continue;
			o.value(ip6addrs[i].address, E([], [
				ip6addrs[i].address, ' (', E('strong', {}, [dev]), ')'
			]));
		}
	});

	return o;
}

function addMACOption(s, tab, name, label, description, hosts) {
	const hasMacRange = hasMacRangeSupport();
	const o = s.taboption(tab, CBIDynamicMultiValueList, name, label, description);

	o.modalonly = true;
	o.datatype = hasMacRange ? 'list(neg(or(macaddr,macrange)))' : 'list(neg(macaddr))';
	o.placeholder = hasMacRange ? _('-- add MAC or MAC range --') : _('-- add MAC --');

	if (hosts && typeof hosts.getMACHints === 'function') {
		for (const [mac, hint] of hosts.getMACHints())
			o.value(mac, E([], [mac, ' (', E('strong', {}, [hint || '?']), ')']));
	}
	else {
		const rawHosts = (hosts && L.isObject(hosts.hosts)) ? hosts.hosts : (hosts || {});
		L.sortedKeys(rawHosts).forEach(function(mac) {
			o.value(mac, E([], [mac, ' (', E('strong', {}, [
				rawHosts[mac].name ||
				L.toArray(rawHosts[mac].ipaddrs || rawHosts[mac].ipv4)[0] ||
				L.toArray(rawHosts[mac].ip6addrs || rawHosts[mac].ipv6)[0] ||
				'?'
			]), ')']));
		});
	}

	return o;
}

const CBIProtocolSelect = form.MultiValue.extend({
	__name__: 'CBI.ProtocolSelect',

	addChoice(value, label) {
		if (!Array.isArray(this.keylist) || this.keylist.indexOf(value) === -1)
			this.value(value, label);
	},

	load(section_id) {
		const raw = L.toArray(this.super('load', [section_id]) || this.default);
		const cfgvalue = [];
		let m, p;

		for (let item of raw) {
			if (item === 'tcpudp') {
				if (cfgvalue.indexOf('tcp') === -1) cfgvalue.push('tcp');
				if (cfgvalue.indexOf('udp') === -1) cfgvalue.push('udp');
			}
			else if (item === '*' || item === 'any' || item === 'all') {
				if (cfgvalue.indexOf('all') === -1) cfgvalue.push('all');
			}
			else if (cfgvalue.indexOf(item) === -1) {
				cfgvalue.push(item);
			}
		}
		cfgvalue.sort();

		['all', 'tcp', 'udp', 'icmp'].concat(cfgvalue).forEach(L.bind(function(value) {
			switch (value) {
			case 'all':
			case 'any':
			case '*':
				this.addChoice('all', _('Any'));
				break;

			case 'tcpudp':
				this.addChoice('tcp', 'TCP');
				this.addChoice('udp', 'UDP');
				break;

			default:
				m = value.match(/^(0x[0-9a-f]{1,2}|[0-9]{1,3})$/);
				p = lookupProto(m ? +m[1] : value);
				this.addChoice(p[2], p[1]);
				break;
			}
		}, this));

		return cfgvalue;
	},

	renderWidget(section_id, option_index, cfgvalue) {
		const value = (cfgvalue != null) ? cfgvalue : this.default;
		const choices = this.transformChoices();

		const widget = new ui.Dropdown(L.toArray(value), choices, {
			id: this.cbid(section_id),
			sort: this.keylist,
			multiple: true,
			optional: false,
			display_items: 10,
			dropdown_items: -1,
			create: true,
			disabled: (this.readonly != null) ? this.readonly : this.map.readonly,
			validate(val) {
				const vals = L.toArray(val);
				for (let v of vals) {
					if (v === 'all')
						continue;
					const m = v.match(/^(0x[0-9a-f]{1,2}|[0-9]{1,3})$/);
					if (m ? (+m[1] > 255) : (lookupProto(v)[0] === -1))
						return _('Unrecognized protocol');
				}
				return true;
			}
		});

		widget.createChoiceElement = function(sb, val) {
			const p = lookupProto(val);
			return ui.Dropdown.prototype.createChoiceElement.call(this, sb, p[2], p[1]);
		};

		widget.createItems = function(sb, val) {
			const values = L.toArray(val).map(function(v) {
				const m = v.match(/^(0x[0-9a-f]{1,2}|[0-9]{1,3})$/);
				const p = lookupProto(m ? +m[1] : v);
				return (p[0] > -1) ? p[2] : p[1];
			});

			values.sort();
			return ui.Dropdown.prototype.createItems.call(this, sb, values.join(' '));
		};

		widget.toggleItem = function(sb, li) {
			const val = li.getAttribute('data-value');
			const toggleFn = ui.Dropdown.prototype.toggleItem;

			toggleFn.call(this, sb, li);

			if (val === 'all') {
				const items = li.parentNode.querySelectorAll('li[data-value]');
				for (let i of items)
					if (i !== li)
						toggleFn.call(this, sb, i, false);
			}
			else {
				const allLi = li.parentNode.querySelector('li[data-value="all"]');
				if (allLi)
					toggleFn.call(this, sb, allLi, false);
			}
		};

		return widget.render();
	}
});

function addTimeRestrictions(s) {
	let o;
	const writeSpaceSeparated = function(section_id, value) {
		const arr = L.toArray(value);
		return this.super('write', [section_id, arr.length ? arr.join(' ') : null]);
	};

	o = s.taboption('timed', form.MultiValue, 'weekdays', _('Week Days'));
	o.modalonly = true;
	o.multiple = true;
	o.display = 5;
	o.placeholder = _('Any day');
	[['Sun', _('Sunday')], ['Mon', _('Monday')], ['Tue', _('Tuesday')],
	 ['Wed', _('Wednesday')], ['Thu', _('Thursday')], ['Fri', _('Friday')],
	 ['Sat', _('Saturday')]].forEach(d => o.value(d[0], d[1]));
	o.write = writeSpaceSeparated;

	o = s.taboption('timed', form.Value, 'start_time', _('Start Time (hh:mm:ss)'));
	o.modalonly = true;
	o.datatype = 'timehhmmss';

	o = s.taboption('timed', form.Value, 'stop_time', _('Stop Time (hh:mm:ss)'));
	o.modalonly = true;
	o.datatype = 'timehhmmss';

	o = s.taboption('timed', form.Value, 'start_date', _('Start Date (yyyy-mm-dd)'));
	o.modalonly = true;
	o.datatype = 'dateyyyymmdd';

	o = s.taboption('timed', form.Value, 'stop_date', _('Stop Date (yyyy-mm-dd)'));
	o.modalonly = true;
	o.datatype = 'dateyyyymmdd';

	o = s.taboption('timed', form.Flag, 'utc_time', _('Time in UTC'));
	o.modalonly = true;
	o.default = o.disabled;
}

return baseclass.extend({
	fetchNetworkDevices,
	hasMacRangeSupport,
	lookupProto,
	map_invert,
	parseProto,
	parseMark,
	parseHelper,
	parseDscp,
	toZoneList,
	writeZoneList,
	getZones,
	getZoneGroups,
	getZoneMap,
	getZoneGroupMap,
	isZoneNameTaken,
	expandZoneRefs,
	matchesZoneFilter,
	zoneHasDevices,
	getNatZones,
	setNatZones,
	collectLocalAddrs,
	isLoopbackAddr,
	isPortRedirection,
	evaluateRedirectReflection,
	renameZoneOrGroup,
	findReferences,
	applySafeDelete,
	addDSCPOption,
	addMarkOption,
	addLimitOption,
	addLimitBurstOption,
	transformHostHints,
	updateHostHints,
	CBIDynamicMultiValueList,
	addIPOption,
	addLocalIPOption,
	addMACOption,
	CBIProtocolSelect,
	addTimeRestrictions
});
