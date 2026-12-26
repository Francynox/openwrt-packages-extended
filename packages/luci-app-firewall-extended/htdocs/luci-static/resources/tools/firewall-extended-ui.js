'use strict';
'require baseclass';
'require dom';
'require ui';
'require uci';
'require form';
'require network';
'require firewall as fwmodel';
'require tools.firewall-extended as fwx';

function ensureStylesheet() {
	if (document.getElementById('fw-extended-css'))
		return;

	document.head.appendChild(E('link', {
		id: 'fw-extended-css',
		rel: 'stylesheet',
		href: L.resource('view/firewall-extended/firewall-extended.css')
	}));
}

function renderCapsule(label, val, opts) {
	opts = opts || {};
	const classes = ['fwx-capsule'];
	if (opts.variant)
		classes.push('fwx-cap-' + opts.variant);
	if (opts.extraClass)
		classes.push(opts.extraClass);

	const attr = { class: classes.join(' ') };
	if (opts.hint)
		attr['data-tooltip'] = opts.hint;

	const children = [];
	if (label)
		children.push(E('span', { class: 'fwx-capsule-label' }, label + ':'));

	const valText = (opts.inv ? '! ' : '') + val;
	children.push(E('span', {
		class: opts.valueClass ? ('fwx-capsule-val ' + opts.valueClass) : 'fwx-capsule-val',
		style: opts.valueStyle || null
	}, valText));

	return E('span', attr, children);
}

function renderGroup(className, items, isVertical) {
	return E('div', {
		class: (isVertical ? 'fwx-col-stack ' : 'fwx-row-wrap ') + (className || '')
	}, items);
}

function renderZoneRefBadge(ref, label, groupMap) {
	const gMap = groupMap || fwx.getZoneGroupMap();
	const grp = gMap[ref];

	if (grp) {
		const isWarn = !grp.enabled || grp.empty;
		const statusHint = !grp.enabled
			? _('Disabled Zone Group')
			: (grp.empty ? _('Empty Zone Group (no valid member zones)') : _('Members: %s').format(grp.members.join(', ')));
		const fullHint = grp.description ? `${grp.description} — ${statusHint}` : statusHint;

		const badge = E('span', {
			class: 'fwx-group-badge' + (isWarn ? ' fwx-group-warn' : '')
		}, [
			E('i', { class: 'fwx-group-icon' }, '⊞'),
			E('span', {}, grp.name + (!grp.enabled ? ' (' + _('off') + ')' : (grp.empty ? ' (' + _('empty') + ')' : '')))
		]);

		return E('span', {
			class: 'fwx-capsule',
			'data-tooltip': fullHint
		}, [
			label ? E('span', { class: 'fwx-capsule-label' }, label + ':') : null,
			badge
		].filter(Boolean));
	}

	const isAny = (ref === '*');
	const isDev = (ref == null || ref === '');
	const zName = isAny ? _('Any') : (isDev ? _('Device') : ref);
	const zStyle = fwmodel.getZoneColorStyle(isAny ? null : (isDev ? null : ref));

	return renderCapsule(label || _('Zone'), zName, {
		valueClass: 'zonebadge',
		valueStyle: zStyle
	});
}

function renderZoneRefList(refs, label, groupMap, emptyText) {
	const list = fwx.toZoneList(refs);
	const gMap = groupMap || fwx.getZoneGroupMap();

	if (list.length === 0) {
		if (emptyText === 'device')
			return renderZoneRefBadge('', label, gMap);
		return E('span', { class: 'fwx-muted' }, emptyText || _('Any'));
	}

	return renderGroup('fwx-zone-list', list.map((r, idx) => renderZoneRefBadge(r, idx === 0 ? label : null, gMap)));
}

function renderLimitCapsule(sid) {
	const limit = uci.get('firewall', sid, 'limit');
	const m = limit ? String(limit).match(/^[ \t]*(!)?[ \t]*(\d+)\/([smhd])\w*$/i) : null;
	if (!m)
		return null;

	const num = +m[2];
	const inv = Boolean(m[1]);
	const unit = ({ s: _('sec'), m: _('min'), h: _('hour'), d: _('day') })[m[3].toLowerCase()] || m[3];
	const rate = (inv ? '>' : '') + num;
	const burst = uci.get('firewall', sid, 'limit_burst');
	const text = burst ? _('%s/%s (burst %s)').format(rate, unit, burst) : _('%s/%s').format(rate, unit);

	return renderCapsule(_('Limit'), text);
}

function renderTimeCapsule(sid) {
	const weekdays = uci.get('firewall', sid, 'weekdays');
	const start_time = uci.get('firewall', sid, 'start_time');
	const stop_time = uci.get('firewall', sid, 'stop_time');
	const start_date = uci.get('firewall', sid, 'start_date');
	const stop_date = uci.get('firewall', sid, 'stop_date');
	const utc = uci.get('firewall', sid, 'utc_time') === '1';

	if (!weekdays && !start_time && !stop_time && !start_date && !stop_date)
		return null;

	const parts = [];
	if (start_time && stop_time)
		parts.push(_('Time: %s - %s').format(start_time, stop_time));
	else if (start_time)
		parts.push(_('From %s').format(start_time));
	else if (stop_time)
		parts.push(_('Until %s').format(stop_time));

	if (weekdays)
		parts.push(_('Weekdays: %s').format(weekdays));

	if (start_date && stop_date)
		parts.push(_('Dates: %s - %s').format(start_date, stop_date));
	else if (start_date)
		parts.push(_('From %s').format(start_date));
	else if (stop_date)
		parts.push(_('Until %s').format(stop_date));

	if (utc)
		parts.push(_('UTC'));

	let displayVal = _('Scheduled');
	if (start_time && stop_time)
		displayVal = '%s–%s'.format(start_time.substring(0, 5), stop_time.substring(0, 5));
	else if (weekdays) {
		const wd = String(weekdays).trim().split(/\s+/);
		displayVal = wd.length <= 3 ? wd.join(',') : _('Scheduled');
	}

	return renderCapsule(_('Time'), displayVal, {
		variant: 'time',
		hint: parts.join(', ')
	});
}

function renderLogCapsule(sid) {
	const logVal = uci.get('firewall', sid, 'log');
	if (!logVal || logVal === '0')
		return null;

	const limit = uci.get('firewall', sid, 'log_limit');
	return renderCapsule(_('Log'), limit ? limit : _('On'), {
		variant: 'log',
		hint: limit ? _('Syslog logging enabled (limit %s)').format(limit) : _('Syslog logging enabled')
	});
}

function renderIpsetCapsule(sid) {
	const ipset = uci.get('firewall', sid, 'ipset');
	if (!ipset)
		return null;
	return renderCapsule(_('IP Set'), ipset, { variant: 'info' });
}

function renderProtoCapsules(sid, ctHelpers, opts) {
	opts = opts || {};
	const rawFam = (uci.get('firewall', sid, 'family') || '').toLowerCase();
	let famLabel = null;
	if (rawFam === 'ipv4' || rawFam === 'inet')
		famLabel = 'IPv4';
	else if (rawFam === 'ipv6')
		famLabel = 'IPv6';
	else if (rawFam === 'any' || rawFam === 'all' || rawFam === '*')
		famLabel = 'IPv4+IPv6';
	else if (opts.inferFamily)
		famLabel = opts.inferFamily(sid);

	const proto = fwx.parseProto(uci.get('firewall', sid, 'proto') || opts.defaultProto, uci.get('firewall', sid, 'icmp_type'));
	const helper = fwx.parseHelper(uci.get('firewall', sid, 'helper'), ctHelpers);
	const mark = fwx.parseMark(uci.get('firewall', sid, 'mark'));
	const dscp = fwx.parseDscp(uci.get('firewall', sid, 'dscp'));

	const rows = [];
	if (famLabel)
		rows.push(renderGroup('fwx-family-group', [renderCapsule(_('Family'), famLabel)]));

	const protoItems = [];
	const icmpItems = [];
	if (proto.length) {
		for (let p of proto) {
			protoItems.push(renderCapsule(_('Proto'), p.name.toUpperCase()));
			for (let t of (p.types || []))
				icmpItems.push(renderCapsule('ICMP', t));
		}
	}
	else {
		protoItems.push(renderCapsule(_('Proto'), _('Any')));
	}
	rows.push(renderGroup('fwx-proto-group', protoItems));

	if (icmpItems.length)
		rows.push(renderGroup('fwx-icmp-group', icmpItems));

	const extraItems = [];
	if (mark)
		extraItems.push(renderCapsule(_('Mark'), mark.val, { inv: mark.inv }));
	if (dscp)
		extraItems.push(renderCapsule('DSCP', dscp.val, { inv: dscp.inv }));
	if (helper)
		extraItems.push(renderCapsule(_('Helper'), helper.val, { inv: helper.inv, hint: helper.name }));

	if (extraItems.length)
		rows.push(renderGroup('fwx-match-group', extraItems));

	return renderGroup('fwx-proto-col', rows, true);
}

const CBIZoneGroupSelect = form.ListValue.extend({
	__name__: 'CBI.ZoneGroupSelect',

	__init__(...args) {
		this.super('__init__', args);
		this.allowgroups = true;
		this.allowany = false;
		this.allowlocal = false;
		this.multiple = false;
		this.forceList = false;
	},

	load(section_id) {
		return Promise.all([
			network.getNetworks()
		]).then(L.bind(function(res) {
			this.networks = res[0] || [];
			this.zones = fwx.getZones();
			this.zoneGroups = fwx.getZoneGroups();
			this.zoneGroupMap = fwx.getZoneGroupMap();
			return this.super('load', section_id);
		}, this));
	},

	filter(section_id, value) {
		return true;
	},

	cfgvalue(section_id) {
		const val = uci.get(this.uciconfig || this.map.config, section_id, this.option);
		if (this.multiple)
			return fwx.toZoneList(val);
		const arr = fwx.toZoneList(val);
		return arr.length ? arr[0] : '';
	},

	formvalue(section_id) {
		const el = this.getUIElement(section_id);
		if (el) {
			const v = el.getValue();
			if (this.multiple)
				return fwx.toZoneList(v).filter(x => x !== '__device__');
			return (v != null && v !== '__device__') ? v : '';
		}
		return this.cfgvalue(section_id);
	},

	write(section_id, value) {
		const cfg = this.uciconfig || this.map.config;
		fwx.writeZoneList(cfg, section_id, this.option, value, Boolean(this.forceList));
	},

	remove(section_id) {
		const cfg = this.uciconfig || this.map.config;
		uci.unset(cfg, section_id, this.option);
	},

	lookupNetwork(name) {
		return (this.networks || []).find(net => net.getName() === name);
	},

	renderZoneBadge(z) {
		const name = z.name;
		const nets = fwx.toZoneList(z.network);
		const ifaces = [];

		for (let n of nets) {
			const net = this.lookupNetwork(n);
			if (!net)
				continue;

			const span = E('span', {
				class: 'ifacebadge' + (net.isUp() ? ' ifacebadge-active' : '')
			}, net.getName());
			ifaces.push(span);
		}

		if (!ifaces.length) {
			const devs = fwx.toZoneList(z.device);
			if (devs.length)
				ifaces.push(E('span', { class: 'ifacebadge' }, devs.join(', ')));
			else
				ifaces.push(E('em', _('(empty)')));
		}

		return E('span', {
			class: 'zonebadge',
			style: fwmodel.getZoneColorStyle(name)
		}, [E('strong', name)].concat(ifaces));
	},

	renderWidget(section_id, option_index, cfgvalue) {
		const rawVal = (cfgvalue != null) ? cfgvalue : this.default;
		const choices = {};
		const keyOrder = [];
		let isOutputOnly = false;

		if (this.option === 'dest' && this.allowlocal) {
			const srcOpt = this.section.children.find(c => c.option === 'src');
			if (srcOpt) {
				const sVal = fwx.toZoneList(srcOpt.cfgvalue(section_id) || srcOpt.default);
				isOutputOnly = (sVal.length === 0);
			}
			this.title = isOutputOnly ? _('Output zone') : _('Destination zone');
		}

		let values = this.multiple ? fwx.toZoneList(rawVal) : (rawVal != null ? String(rawVal) : '');
		if (this.multiple && this.allowlocal && !isOutputOnly && values.length === 0)
			values = ['__device__'];

		if (this.allowlocal) {
			const devKey = this.multiple ? '__device__' : '';
			choices[devKey] = E('span', {
				class: 'zonebadge',
				style: fwmodel.getZoneColorStyle(null)
			}, [
				E('strong', _('Device')),
				E('span', ' (%s)'.format(this.option !== 'dest' ? _('output') : _('input')))
			]);
			keyOrder.push(devKey);
		}
		else if (!this.multiple && (this.rmempty || this.optional)) {
			choices[''] = E('span', {
				class: 'zonebadge',
				style: fwmodel.getZoneColorStyle(null)
			}, E('em', this.emptyLabel || _('unspecified')));
			keyOrder.push('');
		}

		if (this.allowany) {
			choices['*'] = E('span', {
				class: 'zonebadge',
				style: fwmodel.getZoneColorStyle(null)
			}, [
				E('strong', _('Any zone')),
				(this.allowany && this.allowlocal && !isOutputOnly) ? E('span', ' (%s)'.format(_('forward'))) : ''
			]);
			keyOrder.push('*');
		}

		if (this.allowgroups) {
			for (let g of (this.zoneGroups || [])) {
				const gName = g.name || g['.name'];
				if (!gName || !this.filter(section_id, gName))
					continue;
				const info = (this.zoneGroupMap || {})[gName];
				const memberText = info && info.rawMembers.length
					? info.rawMembers.join(', ')
					: _('empty');
				const stateNote = info && !info.enabled ? ' · ' + _('disabled') : '';

				choices[gName] = E('span', {
					class: 'fwx-group-badge' + (info && (!info.enabled || info.empty) ? ' fwx-group-warn' : '')
				}, [
					E('i', { class: 'fwx-group-icon' }, '⊞'),
					E('strong', gName),
					E('span', { style: 'font-weight:normal; opacity:0.8;' }, ` [${memberText}${stateNote}]`)
				]);
				keyOrder.push(gName);
			}
		}

		for (let z of (this.zones || [])) {
			const zName = z.name;
			if (!zName || !this.filter(section_id, zName))
				continue;
			choices[zName] = this.renderZoneBadge(z);
			keyOrder.push(zName);
		}

		/* Preserve unknown/custom values already stored in UCI */
		for (let v of fwx.toZoneList(rawVal)) {
			if (v && !choices.hasOwnProperty(v)) {
				choices[v] = E('span', {
					class: 'zonebadge',
					style: fwmodel.getZoneColorStyle(null)
				}, [E('strong', v), E('em', ' (' + _('unknown') + ')')]);
				keyOrder.push(v);
			}
		}

		const widget = new ui.Dropdown(values, choices, {
			id: this.cbid(section_id),
			sort: keyOrder,
			multiple: Boolean(this.multiple),
			optional: this.multiple && this.allowlocal ? false : Boolean(this.optional || this.rmempty),
			disabled: (this.readonly != null) ? this.readonly : this.map.readonly,
			select_placeholder: E('em', this.placeholder || _('unspecified')),
			display_items: this.display_size || this.size || 5,
			dropdown_items: this.dropdown_size || this.size || 8,
			validate: L.bind(this.validate, this, section_id),
			create: false
		});

		if (this.multiple) {
			widget.toggleItem = function(sb, li, forceState) {
				const val = li.getAttribute('data-value');
				const toggleFn = ui.Dropdown.prototype.toggleItem;
				const wasSelected = li.hasAttribute('selected');

				toggleFn.call(this, sb, li, forceState);

				const nowSelected = li.hasAttribute('selected');
				if (!wasSelected && nowSelected) {
					const items = li.parentNode.querySelectorAll('li[data-value]');
					if (val === '*' || val === '__device__') {
						for (let item of items) {
							if (item !== li && item.hasAttribute('selected'))
								toggleFn.call(this, sb, item, false);
						}
					}
					else {
						for (let item of items) {
							const iv = item.getAttribute('data-value');
							if ((iv === '*' || iv === '__device__') && item.hasAttribute('selected'))
								toggleFn.call(this, sb, item, false);
						}
					}
				}
			};
		}

		const elem = widget.render();

		if (this.allowlocal && isOutputOnly) {
			const devLi = elem.querySelector('li[data-value="__device__"], li[data-value=""]');
			if (devLi)
				devLi.style.display = 'none';
		}

		/* Keep Traffic Rules src/dest Device semantics consistent */
		if (this.option === 'src' && this.allowlocal) {
			elem.addEventListener('cbi-dropdown-change', L.bind(function(ev) {
				const destOpt = this.map.lookupOption('dest', section_id);
				if (!destOpt || !destOpt[0] || !destOpt[0].allowlocal)
					return;

				const vals = fwx.toZoneList(ev.detail.instance.getValue()).filter(v => v !== '__device__');
				const isDeviceSrc = (vals.length === 0);
				const destCbid = destOpt[0].cbid(section_id);
				const label = document.querySelector('label[for="widget.%s"]'.format(destCbid));
				const destNode = document.getElementById(destCbid);

				if (label)
					dom.content(label, isDeviceSrc ? _('Output zone') : _('Destination zone'));

				if (destNode) {
					const destInst = dom.findClassInstance(destNode);
					const devLi = destNode.querySelector('li[data-value="__device__"], li[data-value=""]');
					if (isDeviceSrc) {
						if (devLi)
							devLi.style.display = 'none';
						if (destInst) {
							const dv = fwx.toZoneList(destInst.getValue()).filter(v => v !== '__device__');
							if (dv.length === 0)
								destInst.setValues(destNode, { '*': true });
						}
					}
					else if (devLi) {
						devLi.style.display = '';
					}
				}
			}, this));
		}

		return elem;
	}
});

const CBIEffectiveZoneForwards = form.DummyValue.extend({
	__name__: 'CBI.EffectiveZoneForwards',

	load(section_id) {
		return Promise.all([
			fwmodel.getDefaults(),
			network.getNetworks(),
			network.getDevices()
		]).then(L.bind(function(res) {
			this.defaults = res[0];
			this.networks = res[1] || [];
			this.devices = res[2] || [];
			this.zones = fwx.getZones();
			this.zoneMap = fwx.getZoneMap();
			this.zoneGroupMap = fwx.getZoneGroupMap();
			this.forwardings = uci.sections('firewall', 'forwarding');
			return this.super('load', section_id);
		}, this));
	},

	renderZoneBadge(zoneSec) {
		const name = zoneSec.name;
		const nets = fwx.toZoneList(zoneSec.network);
		const devs = fwx.toZoneList(zoneSec.device);
		const subnets = fwx.toZoneList(zoneSec.subnet);
		const ifaces = [];

		for (let n of nets) {
			const net = this.networks.find(x => x.getName() === n);
			if (!net) continue;
			ifaces.push(E('span', { class: 'ifacebadge' + (net.isUp() ? ' ifacebadge-active' : '') }, net.getName()));
		}
		for (let d of devs) {
			const dev = this.devices.find(x => x.getName() === d);
			ifaces.push(E('span', { class: 'ifacebadge' }, dev ? dev.getName() : d));
		}
		if (subnets.length)
			ifaces.push(E('span', { class: 'ifacebadge' }, `{ ${subnets.join('; ')} }`));
		if (!ifaces.length)
			ifaces.push(E('span', { class: 'ifacebadge' }, E('em', _('(empty)'))));

		return E('label', {
			class: 'zonebadge cbi-tooltip-container',
			style: fwmodel.getZoneColorStyle(name)
		}, [
			E('strong', name),
			E('div', { class: 'cbi-tooltip' }, ifaces)
		]);
	},

	renderWidget(section_id, option_index, cfgvalue) {
		const zName = uci.get('firewall', section_id, 'name');
		const srcZone = (this.zoneMap || {})[zName];
		if (!srcZone)
			return E([]);

		const destReasons = {};
		const destOrder = [];
		const addDest = (dName, reason) => {
			if (dName === zName)
				return;
			if (!destReasons[dName]) {
				destReasons[dName] = [];
				destOrder.push(dName);
			}
			if (destReasons[dName].indexOf(reason) === -1)
				destReasons[dName].push(reason);
		};

		for (let f of (this.forwardings || [])) {
			if (f.enabled === '0')
				continue;

			const rawSrc = fwx.toZoneList(f.src);
			const rawDest = fwx.toZoneList(f.dest);
			const srcExpanded = fwx.expandZoneRefs(rawSrc, this.zoneGroupMap);
			const matchesSrc = srcExpanded.indexOf(zName) !== -1 || srcExpanded.indexOf('*') !== -1;

			if (!matchesSrc)
				continue;

			const srcCtx = rawSrc.join(', ');
			const destCtx = rawDest.join(', ');
			const isDirect = (rawSrc.indexOf(zName) !== -1 && rawSrc.length === 1 && rawDest.length === 1 && !this.zoneGroupMap[rawDest[0]]);
			const reason = isDirect
				? _('Direct: %s ⇒ %s').format(srcCtx, destCtx)
				: _('Forwarding%s: %s ⇒ %s').format(f.name ? ` "${f.name}"` : '', srcCtx, destCtx);

			for (let d of fwx.expandZoneRefs(rawDest, this.zoneGroupMap)) {
				if (d === '*')
					addDest('*', reason);
				else if (this.zoneMap[d])
					addDest(d, reason);
			}
		}

		const dzones = [];
		for (let dName of destOrder) {
			if (dName === '*') {
				dzones.push(E('label', {
					class: 'zonebadge cbi-tooltip-container',
					style: fwmodel.getZoneColorStyle(null)
				}, [
					E('strong', _('Any zone')),
					E('div', { class: 'cbi-tooltip' }, destReasons[dName].map(r => E('div', {}, r)))
				]));
			}
			else if (this.zoneMap[dName]) {
				const badge = this.renderZoneBadge(this.zoneMap[dName]);
				const tip = badge.querySelector('.cbi-tooltip');
				if (tip) {
					tip.appendChild(E('hr', { style: 'margin:3px 0; opacity:0.3;' }));
					destReasons[dName].forEach(r => tip.appendChild(E('div', {}, r)));
				}
				dzones.push(badge);
			}
		}

		const defFwd = this.defaults ? this.defaults.getForward() : 'DROP';
		dzones.push(E('label', { class: 'zonebadge zonebadge-empty' },
			E('strong', dzones.length ? '%s %s'.format(defFwd, _('all others')) : defFwd)));

		return E('div', { class: 'zone-forwards fwx-zone-summary' }, [
			E('div', { class: 'zone-src' }, this.renderZoneBadge(srcZone)),
			E('span', '⇒'),
			E('div', { class: 'zone-dest' }, dzones)
		]);
	}
});

function buildZoneFilterOptions(opts) {
	const list = [E('option', { value: '' }, opts.allLabel || _('All'))];
	if (opts.allowDevice)
		list.push(E('option', { value: '__device__' }, _('Device (Local)')));
	if (opts.allowAny)
		list.push(E('option', { value: '*' }, _('Any zone (*)')));

	const zones = fwx.getZones();
	const groups = fwx.getZoneGroups();

	if (groups.length && !opts.noGroups) {
		const og = E('optgroup', { label: _('Zone Groups') });
		for (let g of groups) {
			const gName = g.name || g['.name'];
			if (gName)
				og.appendChild(E('option', { value: gName }, '⊞ ' + gName));
		}
		list.push(og);
	}

	if (zones.length) {
		const og = E('optgroup', { label: _('Zones') });
		for (let z of zones) {
			if (z.name)
				og.appendChild(E('option', { value: z.name }, z.name));
		}
		list.push(og);
	}

	return list;
}

function createFilterBar(opts) {
	opts = opts || {};
	const state = {
		query: '',
		ingress: '',
		egress: '',
		includeAny: false,
		scope: (opts.scopePills && opts.scopePills[0]) ? opts.scopePills[0].id : 'all',
		action: '',
		type: '',
		family: '',
		status: ''
	};

	const row1 = E('div', { class: 'fwx-filter-row' });
	const row2 = E('div', { class: 'fwx-filter-row' });
	const pillButtons = [];

	let searchEl = null;
	if (opts.search !== false) {
		searchEl = E('input', {
			type: 'text',
			class: 'cbi-input-text',
			placeholder: opts.searchPlaceholder || _('Search name, IP, port, protocol, zone...'),
			input: ev => {
				clearTimeout(searchEl._timer);
				searchEl._timer = setTimeout(() => {
					state.query = ev.target.value.trim().toLowerCase();
					apply();
				}, 120);
			}
		});
		row1.appendChild(E('div', { class: 'fwx-filter-field fwx-filter-search' }, [searchEl]));
	}

	let ingressEl = null;
	let egressEl = null;
	let includeAnyEl = null;

	if (opts.zones) {
		ingressEl = E('select', {
			class: 'cbi-input-select fwx-filter-select',
			change: ev => { state.ingress = ev.target.value; apply(); }
		}, buildZoneFilterOptions({
			allLabel: _('All'),
			allowDevice: opts.allowDevice,
			allowAny: opts.allowAny
		}));
		row1.appendChild(E('div', { class: 'fwx-filter-field' }, [
			E('label', {}, opts.ingressLabel || _('Ingress')),
			ingressEl
		]));

		egressEl = E('select', {
			class: 'cbi-input-select fwx-filter-select',
			change: ev => { state.egress = ev.target.value; apply(); }
		}, buildZoneFilterOptions({
			allLabel: _('All'),
			allowDevice: opts.allowDevice,
			allowAny: opts.allowAny,
			/* Forward redirect destinations are always concrete zones */
			noGroups: opts.egressConcreteOnly
		}));
		row1.appendChild(E('div', { class: 'fwx-filter-field' }, [
			E('label', {}, opts.egressLabel || _('Egress')),
			egressEl
		]));

		if (opts.allowAny !== false) {
			includeAnyEl = E('input', {
				type: 'checkbox',
				change: ev => { state.includeAny = ev.target.checked; apply(); }
			});
			row1.appendChild(E('label', {
				class: 'fwx-filter-toggle',
				title: _('Also show Global (*) rules when filtering by a specific zone or group')
			}, [
				includeAnyEl,
				E('span', {}, _('Include Any (*)'))
			]));
		}
	}

	let actionEl = null;
	if (opts.actionOptions && opts.actionOptions.length) {
		actionEl = E('select', {
			class: 'cbi-input-select',
			change: ev => { state.action = ev.target.value; apply(); }
		}, [E('option', { value: '' }, _('All actions'))].concat(
			opts.actionOptions.map(o => E('option', { value: o.value }, o.label))
		));
		row2.appendChild(E('div', { class: 'fwx-filter-field' }, [
			E('label', {}, _('Action')),
			actionEl
		]));
	}

	let typeEl = null;
	if (opts.typeOptions && opts.typeOptions.length) {
		typeEl = E('select', {
			class: 'cbi-input-select',
			change: ev => { state.type = ev.target.value; apply(); }
		}, [E('option', { value: '' }, _('All types'))].concat(
			opts.typeOptions.map(o => E('option', { value: o.value }, o.label))
		));
		row2.appendChild(E('div', { class: 'fwx-filter-field' }, [
			E('label', {}, _('Type')),
			typeEl
		]));
	}

	let familyEl = null;
	if (opts.familyOptions && opts.familyOptions.length) {
		familyEl = E('select', {
			class: 'cbi-input-select',
			change: ev => { state.family = ev.target.value; apply(); }
		}, [E('option', { value: '' }, _('All families'))].concat(
			opts.familyOptions.map(o => E('option', { value: o.value }, o.label))
		));
		row2.appendChild(E('div', { class: 'fwx-filter-field' }, [
			E('label', {}, _('Family')),
			familyEl
		]));
	}

	let statusEl = null;
	if (opts.statusFilter !== false) {
		statusEl = E('select', {
			class: 'cbi-input-select',
			change: ev => { state.status = ev.target.value; apply(); }
		}, [
			E('option', { value: '' }, _('All states')),
			E('option', { value: 'enabled' }, _('Enabled')),
			E('option', { value: 'disabled' }, _('Disabled'))
		]);
		row2.appendChild(E('div', { class: 'fwx-filter-field' }, [
			E('label', {}, _('Status')),
			statusEl
		]));
	}

	if (opts.scopePills && opts.scopePills.length) {
		const pillsWrap = E('div', { class: 'fwx-filter-pills' });
		opts.scopePills.forEach((p, idx) => {
			const btn = E('button', {
				type: 'button',
				class: 'fwx-pill' + (idx === 0 ? ' active' : ''),
				click: () => {
					state.scope = p.id;
					pillButtons.forEach(b => b.classList.toggle('active', b._pillId === p.id));
					apply();
				}
			}, p.label);
			btn._pillId = p.id;
			pillButtons.push(btn);
			pillsWrap.appendChild(btn);
		});
		row2.appendChild(pillsWrap);
	}

	const countEl = E('span', { class: 'fwx-filter-count' }, '');
	const hintEl = E('span', { class: 'fwx-filter-hint' }, _('Clear filters to reorder'));
	const resetBtn = E('button', {
		type: 'button',
		class: 'btn cbi-button',
		click: () => reset()
	}, _('Reset'));

	const metaRow = E('div', { class: 'fwx-filter-meta' }, [
		E('div', { class: 'fwx-row-wrap' }, [countEl, hintEl]),
		resetBtn
	]);

	const barChildren = [row1];
	if (row2.childNodes.length)
		barChildren.push(row2);
	barChildren.push(metaRow);

	const element = E('div', { class: 'fwx-filter-bar' }, barChildren);

	let boundNode = null;
	let boundMatcher = null;

	function isFiltered() {
		return Boolean(
			state.query ||
			state.ingress ||
			state.egress ||
			state.includeAny ||
			state.action ||
			state.type ||
			state.family ||
			state.status ||
			(state.scope && state.scope !== 'all')
		);
	}

	function syncZoneDropdowns() {
		if (ingressEl) {
			const prev = ingressEl.value;
			dom.content(ingressEl, buildZoneFilterOptions({
				allLabel: _('All'),
				allowDevice: opts.allowDevice,
				allowAny: opts.allowAny
			}));
			ingressEl.value = prev;
			if (ingressEl.value !== prev)
				state.ingress = ingressEl.value = '';
		}
		if (egressEl) {
			const prev = egressEl.value;
			dom.content(egressEl, buildZoneFilterOptions({
				allLabel: _('All'),
				allowDevice: opts.allowDevice,
				allowAny: opts.allowAny,
				noGroups: opts.egressConcreteOnly
			}));
			egressEl.value = prev;
			if (egressEl.value !== prev)
				state.egress = egressEl.value = '';
		}
	}

	function updateSortLock(filtered) {
		if (!boundNode)
			return;
		boundNode.classList.toggle('fwx-sort-disabled', filtered);
		const touchSort = ('ontouchstart' in window);
		boundNode.querySelectorAll('.drag-handle').forEach(btn => {
			if (filtered) {
				btn.setAttribute('draggable', 'false');
				btn.setAttribute('title', _('Clear filters to reorder'));
			}
			else {
				btn.setAttribute('draggable', String(!touchSort));
				btn.setAttribute('title', _('Drag to reorder'));
			}
		});
	}

	function apply() {
		if (!boundNode || !boundMatcher)
			return;

		const rows = boundNode.querySelectorAll('tr.cbi-section-table-row[data-sid]');
		const filtered = isFiltered();
		let visible = 0;

		rows.forEach(row => {
			const sid = row.getAttribute('data-sid');
			const rowText = Array.from(row.querySelectorAll('td:not(.cbi-section-actions)'))
				.map(c => c.textContent).join(' ').toLowerCase();
			const ok = boundMatcher(sid, rowText, state);
			row.style.display = ok ? '' : 'none';
			if (ok) visible++;
		});

		countEl.textContent = _('Showing %d / %d').format(visible, rows.length);
		hintEl.classList.toggle('visible', filtered);
		updateSortLock(filtered);
	}

	function reset() {
		state.query = '';
		state.ingress = '';
		state.egress = '';
		state.includeAny = false;
		state.scope = (opts.scopePills && opts.scopePills[0]) ? opts.scopePills[0].id : 'all';
		state.action = '';
		state.type = '';
		state.family = '';
		state.status = '';

		if (searchEl) searchEl.value = '';
		if (ingressEl) ingressEl.value = '';
		if (egressEl) egressEl.value = '';
		if (includeAnyEl) includeAnyEl.checked = false;
		if (actionEl) actionEl.value = '';
		if (typeEl) typeEl.value = '';
		if (familyEl) familyEl.value = '';
		if (statusEl) statusEl.value = '';
		pillButtons.forEach((b, idx) => b.classList.toggle('active', idx === 0));

		apply();
	}

	function bindSection(sectionNode, matcherFn) {
		boundNode = sectionNode;
		boundMatcher = matcherFn;

		if (!sectionNode._fwxSortBlocker) {
			sectionNode._fwxSortBlocker = true;
			sectionNode.addEventListener('click', ev => {
				if (isFiltered() && ev.target.closest('tr.cbi-section-table-titles th[data-sortable-row]')) {
					ev.stopImmediatePropagation();
					ev.preventDefault();
				}
			}, true);

			let rafPending = false;
			const obs = new MutationObserver(() => {
				if (rafPending)
					return;
				rafPending = true;
				requestAnimationFrame(() => {
					rafPending = false;
					syncZoneDropdowns();
					apply();
				});
			});
			obs.observe(sectionNode, { childList: true, subtree: true });
		}

		apply();
	}

	return {
		element,
		getState: () => Object.assign({}, state),
		isFiltered,
		reset,
		apply,
		syncZoneDropdowns,
		bindSection
	};
}

function confirmSafeDelete(name, kindLabel, onConfirm) {
	const refs = fwx.findReferences(name);

	if (refs.prune.length === 0 && refs.remove.length === 0)
		return Promise.resolve(onConfirm());

	const typeNames = {
		defaults: _('General Settings'),
		zone_group: _('Zone Group'),
		forwarding: _('Forwarding'),
		rule: _('Traffic Rule'),
		redirect: _('Port Forward'),
		nat: _('NAT Rule')
	};

	const renderBucket = (title, items) => {
		if (!items.length)
			return null;
		return E('div', {}, [
			E('div', { class: 'fwx-ref-group-title' }, title),
			E('div', { class: 'fwx-ref-list' }, items.map(item =>
				E('div', { class: 'fwx-ref-item' }, [
					E('strong', {}, `[${typeNames[item.type] || item.type}] `),
					E('span', {}, item.name),
					E('span', { class: 'fwx-muted' }, ' — ' + item.fields.map(f => f.label).join(', '))
				])
			))
		]);
	};

	return new Promise(resolve => {
		ui.showModal(_('Confirm %s deletion: %s').format(kindLabel, name), [
			E('p', {}, _('"%s" is referenced by the following firewall sections:').format(name)),
			renderBucket(_('Will be pruned (other zones remain):'), refs.prune),
			renderBucket(_('Will be deleted (last remaining zone in required/semantic field):'), refs.remove),
			E('div', { class: 'right' }, [
				E('button', {
					class: 'btn cbi-button-neutral',
					style: 'margin-right:0.5em;',
					click: () => {
						ui.hideModal();
						resolve(false);
					}
				}, _('Cancel')),
				E('button', {
					class: 'btn cbi-button-negative important',
					click: () => {
						ui.hideModal();
						Promise.resolve(onConfirm()).then(() => resolve(true));
					}
				}, _('Remove references & delete'))
			])
		].filter(Boolean));
	});
}

return baseclass.extend({
	ensureStylesheet,
	renderCapsule,
	renderGroup,
	renderZoneRefBadge,
	renderZoneRefList,
	renderLimitCapsule,
	renderTimeCapsule,
	renderLogCapsule,
	renderIpsetCapsule,
	renderProtoCapsules,
	CBIZoneGroupSelect,
	CBIEffectiveZoneForwards,
	createFilterBar,
	confirmSafeDelete
});
