'use strict';
'require view';
'require rpc';
'require uci';
'require form';
'require tools.widgets as widgets';
'require tools.firewall-extended as fwx';
'require tools.firewall-extended-ui as fwxui';

function inferNatFamily(sid) {
	const sip = uci.get('firewall', sid, 'src_ip') || '';
	const dip = uci.get('firewall', sid, 'dest_ip') || '';
	const rwip = uci.get('firewall', sid, 'snat_ip') || '';
	const has6 = sip.indexOf(':') !== -1 || dip.indexOf(':') !== -1 || rwip.indexOf(':') !== -1;
	const has4 = (sip && sip.indexOf(':') === -1) || (dip && dip.indexOf(':') === -1) || (rwip && rwip.indexOf(':') === -1);
	if (has6 && !has4)
		return 'IPv6';
	if (has6 && has4)
		return 'IPv4+IPv6';
	return 'IPv4';
}

function renderNatIngress(sid, groupMap) {
	const natZ = fwx.getNatZones(sid);
	const items = [
		natZ.ingress.length
			? fwxui.renderZoneRefList(natZ.ingress, _('Zone'), groupMap)
			: fwxui.renderZoneRefBadge('*', _('Zone'), groupMap)
	];

	const addrItems = [];
	fwx.map_invert(uci.get('firewall', sid, 'src_ip'), 'toLowerCase').forEach(ip => {
		addrItems.push(fwxui.renderCapsule('IP', ip.val, { inv: ip.inv }));
	});
	fwx.map_invert(uci.get('firewall', sid, 'src_port')).forEach(p => {
		addrItems.push(fwxui.renderCapsule(_('Port'), p.val, { inv: p.inv }));
	});

	if (addrItems.length)
		items.push(fwxui.renderGroup('fwx-addr-group', addrItems));

	return fwxui.renderGroup('fwx-src-col', items, true);
}

function renderNatEgress(sid, groupMap) {
	const natZ = fwx.getNatZones(sid);
	const dev = uci.get('firewall', sid, 'device');
	const items = [fwxui.renderZoneRefList(natZ.egress, _('Zone'), groupMap, _('Unspecified'))];

	if (dev)
		items.push(fwxui.renderCapsule('IF', dev));

	const addrItems = [];
	fwx.map_invert(uci.get('firewall', sid, 'dest_ip'), 'toLowerCase').forEach(ip => {
		addrItems.push(fwxui.renderCapsule('IP', ip.val, { inv: ip.inv }));
	});
	fwx.map_invert(uci.get('firewall', sid, 'dest_port')).forEach(p => {
		addrItems.push(fwxui.renderCapsule(_('Port'), p.val, { inv: p.inv }));
	});

	if (addrItems.length)
		items.push(fwxui.renderGroup('fwx-addr-group', addrItems));

	const limitCap = fwxui.renderLimitCapsule(sid);
	if (limitCap)
		items.push(limitCap);

	return fwxui.renderGroup('fwx-dest-col', items, true);
}

function renderNatAction(sid) {
	const t = (uci.get('firewall', sid, 'target') || 'MASQUERADE').toUpperCase();
	const snatIp = uci.get('firewall', sid, 'snat_ip');
	const snatPort = uci.get('firewall', sid, 'snat_port');

	let variant = 'info';
	let val = t;
	let details = '';

	if (t === 'SNAT') {
		variant = 'info';
		val = _('SNAT');
		details = [snatIp, snatPort].filter(Boolean).join(':');
	}
	else if (t === 'MASQUERADE') {
		variant = 'accept';
		val = _('Masquerade');
	}
	else if (t === 'ACCEPT') {
		variant = null;
		val = _('Accept (No Rewrite)');
	}

	const items = [
		fwxui.renderCapsule(_('Action'), details ? `${val} (${details})` : val, { variant: variant })
	];

	const logCap = fwxui.renderLogCapsule(sid);
	if (logCap)
		items.push(logCap);

	const timeCap = fwxui.renderTimeCapsule(sid);
	if (timeCap)
		items.push(timeCap);

	return fwxui.renderGroup('fwx-action-col', items, true);
}

function validate_opt_family(m, section_id, opt) {
	const opts = {
		src_ip: m.section.getOption('src_ip'),
		dest_ip: m.section.getOption('dest_ip'),
		snat_ip: m.section.getOption('snat_ip'),
		family: m.section.getOption('family'),
		target: m.section.getOption('target')
	};

	for (const [k, o] of Object.entries(opts)) {
		if (o && !o.isValid(section_id) && opt !== k)
			return true;
	}

	const sip = opts.src_ip?.formvalue(section_id) || '';
	const dip = opts.dest_ip?.formvalue(section_id) || '';
	const tg = opts.target?.formvalue(section_id);
	const rwip = (tg === 'SNAT') ? (opts.snat_ip?.formvalue(section_id) || '') : '';
	const fm = opts.family?.formvalue(section_id) || '';

	const isV6 = (sip.indexOf(':') !== -1 || !sip) && (dip.indexOf(':') !== -1 || !dip) && (!rwip || rwip.indexOf(':') !== -1);
	const isV4 = (sip.indexOf(':') === -1) && (dip.indexOf(':') === -1) && (rwip.indexOf(':') === -1);

	if (fm === 'ipv6' && isV6) return true;
	if (fm === 'ipv4' && isV4) return true;
	if ((!fm || fm === 'any') && (isV6 || isV4)) return true;

	return _('Address family, source address, destination address, and rewrite IP address must match');
}

function validateNatZones(section, section_id) {
	const ingOpt = section.getOption('_ingress');
	const egrOpt = section.getOption('_egress');
	if (!ingOpt || !egrOpt)
		return true;

	const zMap = fwx.getZoneMap();
	const gMap = fwx.getZoneGroupMap();
	const ingRefs = fwx.toZoneList(ingOpt.formvalue(section_id)).filter(v => v !== '*');
	const egrRefs = fwx.toZoneList(egrOpt.formvalue(section_id));

	if (ingRefs.length > 0) {
		for (let ref of ingRefs) {
			if (gMap[ref]) {
				const members = gMap[ref].members;
				if (members.length > 0 && members.every(mName => !fwx.zoneHasDevices(zMap[mName]))) {
					return _('Source (Ingress) Zone Group "%s" has no members with configured networks or devices; fw4 skips deviceless dual-zone NAT').format(ref);
				}
			}
			else if (zMap[ref] && !fwx.zoneHasDevices(zMap[ref])) {
				return _('Source (Ingress) zone "%s" has no configured networks or devices; fw4 skips deviceless dual-zone NAT').format(ref);
			}
		}

		const ingExp = fwx.expandZoneRefs(ingRefs, gMap).filter(v => v !== '*');
		const egrExp = fwx.expandZoneRefs(egrRefs, gMap).filter(v => v !== '*');
		if (ingExp.length === 1 && egrExp.length === 1 && ingExp[0] === egrExp[0]) {
			return _('Ingress and Outbound zones resolve only to the same zone "%s" (skipped by fw4). Leave Ingress empty for Any, or use NAT Reflection on a Port Forward.').format(ingExp[0]);
		}
	}

	return true;
}

return view.extend({
	callHostHints: rpc.declare({
		object: 'luci-rpc',
		method: 'getHostHints',
		expect: { '': {} }
	}),

	callNetworkDevices: rpc.declare({
		object: 'luci-rpc',
		method: 'getNetworkDevices',
		expect: { '': {} }
	}),

	load() {
		return Promise.all([
			this.callHostHints(),
			this.callNetworkDevices(),
			uci.load('firewall')
		]);
	},

	render([hosts, devs]) {
		fwxui.ensureStylesheet();

		const m = new form.Map('firewall', _('Firewall - NAT Rules'),
			_('NAT rules control source address rewriting (SNAT, Masquerade, or bypass) for outbound or dual-zone forwarded traffic.'));

		const filterBar = fwxui.createFilterBar({
			search: true,
			searchPlaceholder: _('Search name, IP, port, protocol, zone...'),
			zones: true,
			ingressLabel: _('Source (Ingress)'),
			egressLabel: _('Outbound (Egress)'),
			allowAny: true,
			allowDevice: false,
			actionOptions: [
				{ value: 'SNAT', label: _('SNAT') },
				{ value: 'MASQUERADE', label: _('Masquerade') },
				{ value: 'ACCEPT', label: _('Accept (No Rewrite)') }
			],
			statusFilter: true
		});

		const s = m.section(form.GridSection, 'nat', _('NAT Rules'));
		s.addremove = true;
		s.anonymous = true;
		s.sortable = true;
		s.cloneable = true;

		s.tab('general', _('General Settings'));
		s.tab('advanced', _('Advanced Settings'));
		s.tab('timed', _('Time Restrictions'));

		s.sectiontitle = function(section_id) {
			return uci.get('firewall', section_id, 'name') || _('Unnamed NAT');
		};

		s.handleAdd = function(ev) {
			const st = filterBar.getState();
			const config_name = this.uciconfig || this.map.config;
			const section_id = uci.add(config_name, this.sectiontype);

			const ing = (st.ingress && st.ingress !== '*') ? [st.ingress] : [];
			const egr = st.egress ? [st.egress] : ['wan'];
			fwx.setNatZones(section_id, ing, egr);
			uci.set(config_name, section_id, 'target', 'SNAT');

			this.map.addedSection = section_id;
			this.renderMoreOptionsModal(section_id);
		};

		let o;

		o = s.taboption('general', form.Value, 'name', _('Name'));
		o.placeholder = _('Unnamed NAT');
		o.modalonly = true;

		o = s.option(form.DummyValue, '_proto', _('Protocol'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return fwxui.renderProtoCapsules(sid, [], {
				defaultProto: 'all',
				inferFamily: inferNatFamily
			});
		};

		o = s.option(form.DummyValue, '_src', _('Source (Ingress)'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return renderNatIngress(sid, fwx.getZoneGroupMap());
		};

		o = s.option(form.DummyValue, '_dest', _('Destination (Egress)'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return renderNatEgress(sid, fwx.getZoneGroupMap());
		};

		o = s.option(form.DummyValue, '_target', _('Action'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return renderNatAction(sid);
		};

		o = s.option(form.Flag, 'enabled', _('Enable'));
		o.modalonly = false;
		o.default = o.enabled;
		o.editable = true;

		/* Modal options */
		o = s.taboption('general', form.ListValue, 'family', _('Restrict to address family'));
		o.modalonly = true;
		o.rmempty = true;
		o.value('any', _('IPv4 and IPv6'));
		o.value('ipv4', _('IPv4 only'));
		o.value('ipv6', _('IPv6 only'));
		o.value('', _('automatic'));
		o.cfgvalue = function(section_id) {
			const val = this.map.data.get(this.map.config, section_id, 'family');
			if (!val) return '';
			if (val === 'any' || val === 'all' || val === '*') return 'any';
			if (val === 'inet' || String(val).indexOf('4') !== -1) return 'ipv4';
			if (String(val).indexOf('6') !== -1) return 'ipv6';
			return '';
		};
		o.validate = function(section_id, value) {
			fwx.updateHostHints(this.map, section_id, 'src_ip', value, hosts);
			fwx.updateHostHints(this.map, section_id, 'dest_ip', value, hosts);
			return validate_opt_family(this, section_id, 'family');
		};

		o = s.taboption('general', fwx.CBIProtocolSelect, 'proto', _('Protocol'));
		o.modalonly = true;
		o.default = 'all';

		o = s.taboption('general', fwxui.CBIZoneGroupSelect, '_ingress', _('Source (Ingress) Zone(s)'),
			_('Optional. Leave empty to match traffic from any ingress zone. When specified, dual-zone NAT matches ingress devices inside the outbound zone srcnat chain.'));
		o.modalonly = true;
		o.multiple = true;
		o.allowgroups = true;
		o.allowany = false;
		o.rmempty = true;
		o.optional = true;
		o.placeholder = _('Any ingress zone');
		o.cfgvalue = function(section_id) {
			return fwx.getNatZones(section_id).ingress;
		};
		o.write = function() {};
		o.remove = function() {};
		o.validate = function(section_id) {
			return validateNatZones(this.section, section_id);
		};

		o = fwx.addIPOption(s, 'general', 'src_ip', _('Source address'),
			_('Match forwarded traffic from this IP or range.'), '', hosts, false);
		o.rmempty = true;
		o.datatype = 'neg(ipmask("true"))';
		o.validate = function(section_id, value) {
			return validate_opt_family(this, section_id, 'src_ip');
		};

		o = s.taboption('general', form.Value, 'src_port', _('Source port'),
			_('Match forwarded traffic originating from the given source port or port range.'));
		o.modalonly = true;
		o.rmempty = true;
		o.datatype = 'neg(portrange)';
		o.placeholder = _('any');
		o.depends({ proto: 'tcp', '!contains': true });
		o.depends({ proto: 'udp', '!contains': true });

		o = s.taboption('general', fwxui.CBIZoneGroupSelect, '_egress', _('Outbound (Egress) Zone(s)'));
		o.modalonly = true;
		o.multiple = true;
		o.allowgroups = true;
		o.allowany = true;
		o.rmempty = false;
		o.forcewrite = true;
		o.default = ['wan'];
		o.cfgvalue = function(section_id) {
			return fwx.getNatZones(section_id).egress;
		};
		o.write = function(section_id, value) {
			const ingOpt = this.section.getOption('_ingress');
			const ingVals = ingOpt ? ingOpt.formvalue(section_id) : [];
			fwx.setNatZones(section_id, ingVals, value);
		};
		o.remove = function(section_id) {
			this.write(section_id, []);
		};
		o.validate = function(section_id, value) {
			if (!fwx.toZoneList(value).length)
				return _('At least one outbound zone or Zone Group is required');
			return validateNatZones(this.section, section_id);
		};

		o = fwx.addIPOption(s, 'general', 'dest_ip', _('Destination address'),
			_('Match forwarded traffic directed at the given IP address.'), '', hosts, false);
		o.rmempty = true;
		o.datatype = 'neg(ipmask("true"))';
		o.validate = function(section_id, value) {
			return validate_opt_family(this, section_id, 'dest_ip');
		};

		o = s.taboption('general', form.Value, 'dest_port', _('Destination port'),
			_('Match forwarded traffic directed at the given destination port or port range.'));
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = _('any');
		o.datatype = 'neg(portrange)';
		o.depends({ proto: 'tcp', '!contains': true });
		o.depends({ proto: 'udp', '!contains': true });

		o = s.taboption('general', form.ListValue, 'target', _('Action'));
		o.modalonly = true;
		o.default = 'SNAT';
		o.value('SNAT', _('SNAT - Rewrite to specific source IP or port'));
		o.value('MASQUERADE', _('MASQUERADE - Automatically rewrite to outbound interface IP'));
		o.value('ACCEPT', _('ACCEPT - Disable address rewriting'));
		o.validate = function(section_id, value) {
			return validate_opt_family(this, section_id, 'target');
		};

		o = fwx.addLocalIPOption(s, 'general', 'snat_ip', _('Rewrite IP address'),
			_('Rewrite matched traffic to the specified source IP address.'), devs);
		o.placeholder = null;
		o.depends('target', 'SNAT');
		o.validate = function(section_id, value) {
			const a = this.formvalue(section_id);
			const p = this.section.formvalue(section_id, 'snat_port');
			if ((a == null || a === '') && (p == null || p === '') && value === '')
				return _('A rewrite IP or port must be specified!');
			return validate_opt_family(this, section_id, 'snat_ip');
		};

		o = s.taboption('general', form.Value, 'snat_port', _('Rewrite port'),
			_('Rewrite matched traffic to the specified source port or port range.'));
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = _('do not rewrite');
		o.datatype = 'portrange';
		o.depends({ target: 'SNAT', proto: 'tcp', '!contains': true });
		o.depends({ target: 'SNAT', proto: 'udp', '!contains': true });
		o.depends({ target: 'SNAT', proto: 'icmp', '!contains': true });
		o.depends({ target: 'SNAT', proto: 'icmpv6', '!contains': true });
		o.depends({ target: 'SNAT', proto: 'ipv6-icmp', '!contains': true });

		o = s.taboption('advanced', widgets.DeviceSelect, 'device', _('Outbound device'),
			_('Matches forwarded traffic using the specified outbound network device.'));
		o.noaliases = true;
		o.modalonly = true;
		o.rmempty = true;

		fwx.addMarkOption(s, false);
		fwx.addLimitOption(s);
		fwx.addLimitBurstOption(s);

		o = s.taboption('advanced', form.Flag, 'log', _('Enable logging'), _('Log matched packets to syslog.'));
		o.modalonly = true;

		fwx.addTimeRestrictions(s);

		return m.render().then(mapDom => {
			const secEl = mapDom.querySelector('#cbi-firewall-nat');
			if (secEl && secEl.parentNode) {
				secEl.parentNode.insertBefore(filterBar.element, secEl);
				filterBar.bindSection(secEl, (sid, rowText, st) => {
					const gMap = fwx.getZoneGroupMap();
					const natZ = fwx.getNatZones(sid);

					if (st.query && rowText.indexOf(st.query) === -1)
						return false;
					if (st.ingress) {
						const ingForFilter = natZ.ingress.length ? natZ.ingress : ['*'];
						if (!fwx.matchesZoneFilter(ingForFilter, st.ingress, st.includeAny, gMap))
							return false;
					}
					if (st.egress && !fwx.matchesZoneFilter(natZ.egress, st.egress, st.includeAny, gMap))
						return false;
					if (st.action && (uci.get('firewall', sid, 'target') || 'MASQUERADE').toUpperCase() !== st.action)
						return false;
					if (st.status) {
						const en = uci.get('firewall', sid, 'enabled') !== '0';
						if ((st.status === 'enabled') !== en)
							return false;
					}
					return true;
				});
			}

			return mapDom;
		});
	}
});
